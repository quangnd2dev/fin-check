import asyncio
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from proxy_agent.app import RequestLimiter, create_app
from proxy_agent.config import MAX_API_REQUEST_BYTES, MAX_CONCURRENCY, PORT, STAGING_API_HOST
from proxy_agent.engine import RequestPayload, execute_request, validate_request_payload
from proxy_agent.storage import SQLiteStore
from proxy_agent.security import (
    UnsafeDestination,
    ValidatedTarget,
    canonical_hostname,
    validate_request_url,
)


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

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)


class FakeExecutor:
    def __init__(self):
        self.calls = []

    async def __call__(self, payload, target, *, proxy_url=None):
        self.calls.append((payload, target, proxy_url))
        return {
            "status_code": 429,
            "latency_ms": 3.5,
            "headers": {"retry-after": "4"},
            "body": "rate limited",
            "body_encoding": "utf-8",
            "error": None,
        }


class AgentApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "history.sqlite3"
        self.executor = FakeExecutor()
        self.history_store = SQLiteStore(self.database_path)
        self.history_store.initialize()
        self.app = create_app(
            history_store=self.history_store,
            request_executor=self.executor,
        )
        self.app.state.request_limiter = RequestLimiter(MAX_CONCURRENCY)
        self.client = ASGISyncClient(self.app, f"http://127.0.0.1:{PORT}")
        self.url = f"https://{canonical_hostname(STAGING_API_HOST)}/v1/check?token=private-query"
        self.target = ValidatedTarget(
            url=self.url,
            hostname=canonical_hostname(STAGING_API_HOST),
            scheme="https",
            port=443,
        )
        self.target_patch = patch("proxy_agent.app.validate_request_url", return_value=self.target)
        self.target_patch.start()
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers.get("cache-control"), "no-store")
        marker = 'name="local-auth-token" content="'
        self.token = page.text.split(marker, 1)[1].split('"', 1)[0]
        self.headers = {
            "X-Local-Auth-Token": self.token,
            "Origin": f"http://127.0.0.1:{PORT}",
        }

    def tearDown(self):
        self.target_patch.stop()
        self.temp_dir.cleanup()

    def _request_payload(self):
        return {
            "url": self.url,
            "method": "POST",
            "headers": {"Authorization": "Bearer private-header", "X-Test": "yes"},
            "params": {"access_key": "private-param"},
            "body_type": "json",
            "body": {"password": "private-body"},
            "timeout": 5,
        }

    def test_api_requires_token_and_matching_origin(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 401)

        headers = {"X-Local-Auth-Token": self.token}
        response = self.client.post("/api/request", json=self._request_payload(), headers=headers)
        self.assertEqual(response.status_code, 403)

        headers["Origin"] = f"http://attacker.example:{PORT}"
        response = self.client.get("/api/health", headers=headers)
        self.assertEqual(response.status_code, 403)

    def test_api_rejects_non_local_host(self):
        response = self.client.get(
            "/api/health",
            headers={**self.headers, "Host": f"attacker.example:{PORT}"},
        )
        self.assertEqual(response.status_code, 403)

    def test_health_is_authenticated(self):
        response = self.client.get("/api/health", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")
        self.assertIn("version", response.json())

    def test_request_records_only_redacted_metadata(self):
        response = self.client.post(
            "/api/request",
            json=self._request_payload(),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(result["status_code"], 429)
        self.assertEqual(result["headers"]["retry-after"], "4")
        self.assertEqual(len(self.executor.calls), 1)

        history = self.client.get("/api/history", headers=self.headers).json()["items"]
        self.assertEqual(len(history), 1)
        item = history[0]
        self.assertEqual(item["method"], "POST")
        self.assertEqual(item["status_code"], 429)
        self.assertEqual(item["target_host"], self.target.hostname)
        self.assertNotIn("body", item)
        self.assertNotIn("headers", item)
        serialized = json.dumps(item)
        for secret in ("private-query", "private-param", "private-body", "private-header"):
            self.assertNotIn(secret, serialized)

        persisted = SQLiteStore(self.database_path).get(result["request_id"])
        self.assertEqual(persisted, item)
        detail = self.client.get(f"/api/history/{result['request_id']}", headers=self.headers)
        self.assertEqual(detail.json(), item)

    def test_history_can_be_deleted(self):
        response = self.client.post("/api/request", json=self._request_payload(), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        deleted = self.client.delete("/api/history", headers=self.headers)
        self.assertEqual(deleted.json()["deleted"], 1)
        self.assertEqual(self.client.get("/api/history", headers=self.headers).json()["items"], [])
        self.assertEqual(self.client.get("/api/rate-limits", headers=self.headers).json()["http_429"], 0)

    def test_unapproved_target_is_rejected_before_execution(self):
        with patch("proxy_agent.app.validate_request_url", side_effect=UnsafeDestination("blocked")):
            response = self.client.post("/api/request", json=self._request_payload(), headers=self.headers)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.executor.calls, [])

    def test_request_body_size_limit(self):
        response = self.client.post(
            "/api/request",
            content=b"x" * (MAX_API_REQUEST_BYTES + 1),
            headers={**self.headers, "Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.executor.calls, [])


class RequestEngineTests(unittest.TestCase):
    def _resolver_for(self, *addresses):
        def resolver(hostname, port, type):
            return [
                (
                    socket.AF_INET6 if ":" in address else socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    (address, port),
                )
                for address in addresses
            ]
        return resolver

    def test_target_allowlist_and_private_address_policy(self):
        hostname = canonical_hostname(STAGING_API_HOST)
        url = f"https://{hostname}/health"
        target = validate_request_url(url, resolver=self._resolver_for("8.8.8.8"))
        self.assertEqual(target.hostname, hostname)

        with self.assertRaises(UnsafeDestination):
            validate_request_url(url, resolver=self._resolver_for("10.0.0.9"), allowed_private_hosts=set())
        target = validate_request_url(
            url,
            resolver=self._resolver_for("10.0.0.9"),
            allowed_private_hosts={hostname},
        )
        self.assertEqual(target.hostname, hostname)

    def test_other_hostname_is_rejected_before_resolution(self):
        def unexpected_resolution(*args, **kwargs):
            self.fail("non-allowlisted host should not be resolved")

        with self.assertRaises(UnsafeDestination):
            validate_request_url("https://other.example/path", resolver=unexpected_resolution)

    def test_user_cannot_override_host_or_origin(self):
        payload = RequestPayload(
            url=f"https://{canonical_hostname(STAGING_API_HOST)}/",
            headers={"Host": "127.0.0.1"},
        )
        with self.assertRaises(ValueError):
            validate_request_payload(payload)

    def test_httpx_request_does_not_follow_redirects_or_override_headers(self):
        hostname = canonical_hostname(STAGING_API_HOST)
        target_url = f"https://{hostname}/start"
        target = ValidatedTarget(target_url, hostname, "https", 443)
        captured = []

        async def handler(request):
            captured.append(request)
            return httpx.Response(
                302,
                headers={
                    "Location": "http://127.0.0.1:9999/private",
                    "Retry-After": "3",
                    "Set-Cookie": "session=private",
                },
                content=b"redirect response",
                request=request,
            )

        payload = RequestPayload(
            url=target_url,
            method="POST",
            params={"q": "two words"},
            headers={"X-Test": "yes"},
            body_type="json",
            body={"ok": True},
            timeout=5,
        )
        result = asyncio.run(execute_request(payload, target, transport=httpx.MockTransport(handler)))
        self.assertEqual(len(captured), 1)
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(result["headers"]["retry-after"], "3")
        self.assertNotIn("set-cookie", result["headers"])
        self.assertEqual(captured[0].headers["host"], hostname)
        self.assertNotIn("origin", captured[0].headers)
        self.assertEqual(captured[0].url.params["q"], "two words")

    def test_binary_response_is_base64_encoded(self):
        hostname = canonical_hostname(STAGING_API_HOST)
        target_url = f"https://{hostname}/binary"
        target = ValidatedTarget(target_url, hostname, "https", 443)

        async def handler(request):
            return httpx.Response(200, content=b"\xff\x00", request=request)

        result = asyncio.run(
            execute_request(
                RequestPayload(url=target_url),
                target,
                transport=httpx.MockTransport(handler),
            )
        )
        self.assertEqual(result["body_encoding"], "base64")
        self.assertEqual(result["body"], "/wA=")


if __name__ == "__main__":
    unittest.main()
