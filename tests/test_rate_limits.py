import asyncio
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch

import httpx
from proxy_agent.app import RequestLimiter, _retry_after_seconds, create_app
from proxy_agent.config import MAX_CONCURRENCY, PORT
from proxy_agent.security import ValidatedTarget, canonical_hostname
from proxy_agent.storage import SQLiteStore


class FakeExecutor:
    def __init__(self):
        self.calls = []
        self.results = []

    async def __call__(self, payload, target, *, proxy_url=None):
        self.calls.append((payload, target, proxy_url))
        if self.results:
            return self.results.pop(0)
        return {
            "status_code": 200,
            "latency_ms": 8.0,
            "headers": {},
            "body": "ok",
            "body_encoding": "utf-8",
            "error": None,
        }


class ASGISyncClient:
    def __init__(self, app, base_url):
        self.app = app
        self.base_url = base_url

    def request(self, method, path, **kwargs):
        async def send():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.app),
                base_url=self.base_url,
            ) as client:
                return await client.request(method, path, **kwargs)
        return asyncio.run(send())

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)


class RateLimitMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp_dir.name) / "agent.sqlite3")
        self.store.initialize()
        self.executor = FakeExecutor()
        self.app = create_app(history_store=self.store, request_executor=self.executor)
        self.app.state.request_limiter = RequestLimiter(MAX_CONCURRENCY)
        self.client = ASGISyncClient(self.app, f"http://127.0.0.1:{PORT}")
        page = self.client.get("/playground")
        self.token = page.text.split('name="local-auth-token" content="', 1)[1].split('"', 1)[0]
        self.headers = {
            "X-Local-Auth-Token": self.token,
            "Origin": f"http://127.0.0.1:{PORT}",
        }
        self.target = ValidatedTarget(
            url=f"https://{canonical_hostname("provider.example.com")}/v1/monitor",
            hostname=canonical_hostname("provider.example.com"),
            scheme="https",
            port=443,
        )
        self.target_patch = patch("proxy_agent.app.validate_request_url", return_value=self.target)
        self.target_patch.start()

    def tearDown(self):
        self.target_patch.stop()
        self.temp_dir.cleanup()

    def request(self, max_retries=0, method="GET"):
        return self.client.post("/api/request", json={
            "url": self.target.url,
            "method": method,
            "max_retries": max_retries,
        }, headers=self.headers)

    def test_monitor_tracks_429_403_frequency_latency_and_scope(self):
        self.executor.results.extend([
            {
                "status_code": 429,
                "latency_ms": 3.5,
                "headers": {"retry-after": "4", "ratelimit-scope": "api-key"},
                "body": "limited",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 403,
                "latency_ms": 5.0,
                "headers": {"Retry-After": "6", "X-RateLimit-Scope": "account"},
                "body": "forbidden",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 200,
                "latency_ms": 2.0,
                "headers": {},
                "body": "ok",
                "body_encoding": "utf-8",
                "error": None,
            },
        ])

        responses = [self.request() for _ in range(3)]
        self.assertEqual([response.json()["status_code"] for response in responses], [429, 403, 200])
        self.assertEqual(responses[0].json()["retry_after_seconds"], 4)
        self.assertEqual(responses[0].json()["rate_limit_scope"], "api_key")
        self.assertEqual(responses[1].json()["retry_after_seconds"], 6)
        self.assertIsNone(responses[1].json()["rate_limit_scope"])
        self.assertEqual(len(self.executor.calls), 3)

        summary = self.client.get("/api/rate-limits?window_seconds=3600", headers=self.headers).json()
        self.assertEqual(summary["requests"], 3)
        self.assertEqual(summary["upstream_attempts"], 3)
        self.assertEqual(summary["http_429"], 1)
        self.assertEqual(summary["http_403"], 1)
        self.assertEqual(summary["errors"], 2)
        self.assertEqual(summary["requests_per_minute"], 0.05)
        self.assertEqual(summary["rate_limit_rate_percent"], 33.33)
        self.assertEqual(summary["error_rate_percent"], 66.67)
        self.assertEqual(summary["average_latency_ms"], 3.5)
        self.assertEqual(summary["retry_after_observations"], 2)
        self.assertEqual(summary["scope_counts"], {"api_key": 1})
        self.assertEqual({event["status_code"] for event in summary["events"]}, {403, 429})

        stored = self.store.get(responses[0].json()["request_id"])
        self.assertEqual(stored["retry_after_seconds"], 4)
        self.assertEqual(stored["rate_limit_scope"], "api_key")
        self.assertNotIn("headers", stored)

    def test_opt_in_retry_honors_retry_after_and_rejects_unsafe_methods(self):
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        self.app.state.retry_jitter = lambda low, high: 0.25
        self.executor.results.extend([
            {
                "status_code": 429,
                "latency_ms": 4.0,
                "headers": {"retry-after": "2", "ratelimit-scope": "global"},
                "body": "limited",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 200,
                "latency_ms": 3.0,
                "headers": {},
                "body": "ok",
                "body_encoding": "utf-8",
                "error": None,
            },
        ])
        response = self.request(max_retries=1)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status_code"], 200)
        self.assertEqual(response.json()["retry_count"], 1)
        self.assertEqual(delays, [2])
        self.assertEqual(len(self.executor.calls), 2)

        summary = self.client.get("/api/rate-limits", headers=self.headers).json()
        self.assertEqual(summary["requests"], 1)
        self.assertEqual(summary["upstream_attempts"], 2)
        self.assertEqual(summary["retries"], 1)
        self.assertEqual(summary["http_429"], 1)
        self.assertEqual(summary["rate_limit_rate_percent"], 100)
        self.assertEqual(summary["events"][0]["attempt_number"], 1)
        self.assertEqual(summary["events"][0]["rate_limit_scope"], "global")

        unsafe = self.request(max_retries=1, method="POST")
        self.assertEqual(unsafe.status_code, 400)
        self.assertEqual(len(self.executor.calls), 2)

    def test_retries_use_exponential_jitter_without_retry_after(self):
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        self.app.state.retry_jitter = lambda low, high: high / 2
        self.executor.results.extend([
            {
                "status_code": 429,
                "latency_ms": 4.0,
                "headers": {},
                "body": "limited",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 429,
                "latency_ms": 5.0,
                "headers": {},
                "body": "limited",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 200,
                "latency_ms": 3.0,
                "headers": {},
                "body": "ok",
                "body_encoding": "utf-8",
                "error": None,
            },
        ])
        response = self.request(max_retries=2)
        self.assertEqual(response.json()["status_code"], 200)
        self.assertEqual(response.json()["retry_count"], 2)
        self.assertEqual(delays, [0.5, 1.0])
        self.assertEqual(len(self.executor.calls), 3)

    def test_retry_after_above_wait_cap_does_not_retry(self):
        self.executor.results.extend([
            {
                "status_code": 429,
                "latency_ms": 4.0,
                "headers": {"retry-after": "31"},
                "body": "limited",
                "body_encoding": "utf-8",
                "error": None,
            },
            {
                "status_code": 200,
                "latency_ms": 3.0,
                "headers": {},
                "body": "ok",
                "body_encoding": "utf-8",
                "error": None,
            },
        ])
        response = self.request(max_retries=1)
        self.assertEqual(response.json()["status_code"], 429)
        self.assertEqual(response.json()["retry_count"], 0)
        self.assertEqual(len(self.executor.calls), 1)

    def test_window_validation_and_empty_summary(self):
        summary = self.client.get("/api/rate-limits", headers=self.headers)
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.json()["requests"], 0)
        invalid = self.client.get("/api/rate-limits?window_seconds=59", headers=self.headers)
        self.assertEqual(invalid.status_code, 422)

    def test_retry_after_parses_delta_dates_and_bounds_values(self):
        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        self.assertEqual(_retry_after_seconds({"Retry-After": "9"}), 9)
        http_date = format_datetime(now + timedelta(seconds=5), usegmt=True)
        self.assertEqual(_retry_after_seconds({"retry-after": http_date}, now), 5)
        self.assertEqual(_retry_after_seconds({"retry-after": "999999999"}), 2_592_000)
        self.assertIsNone(_retry_after_seconds({"retry-after": "not-a-date"}))
        self.assertIsNone(_retry_after_seconds({"retry-after": "x" * 129}))


if __name__ == "__main__":
    unittest.main()
