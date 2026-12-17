import asyncio
import sqlite3
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
from proxy_agent.app import RequestLimiter, create_app
from proxy_agent.config import MAX_CONCURRENCY, PORT
from proxy_agent.credentials import CredentialStoreUnavailable
from proxy_agent.security import ValidatedTarget, canonical_hostname
from proxy_agent.storage import SQLiteStore


class MemoryCredentials:
    def get_credentials(self, credential_ref):
        raise CredentialStoreUnavailable("no test credentials")

    def set_credentials(self, credential_ref, username, password):
        raise AssertionError("session test must not store credentials")

    def delete_credentials(self, credential_ref):
        raise AssertionError("session test must not delete credentials")


class FakeExecutor:
    def __init__(self):
        self.calls = []
        self.response = {
            "status_code": 200,
            "latency_ms": 12.5,
            "headers": {},
            "body": "ok",
            "body_encoding": "utf-8",
            "error": None,
        }

    async def __call__(self, payload, target, *, proxy_url=None):
        self.calls.append((payload, target, proxy_url))
        return dict(self.response)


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

    def put(self, path, **kwargs):
        return self.request("PUT", path, **kwargs)

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)


class SessionManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp_dir.name) / "agent.sqlite3")
        self.store.initialize()
        self.executor = FakeExecutor()
        self.app = create_app(
            history_store=self.store,
            request_executor=self.executor,
            credential_store=MemoryCredentials(),
        )
        self.app.state.request_limiter = RequestLimiter(MAX_CONCURRENCY)
        self.client = ASGISyncClient(self.app, f"http://127.0.0.1:{PORT}")
        page = self.client.get("/playground")
        self.token = page.text.split('name="local-auth-token" content="', 1)[1].split('"', 1)[0]
        self.headers = {
            "X-Local-Auth-Token": self.token,
            "Origin": f"http://127.0.0.1:{PORT}",
        }
        self.target = ValidatedTarget(
            url=f"https://{canonical_hostname("provider.example.com")}/v1/check",
            hostname=canonical_hostname("provider.example.com"),
            scheme="https",
            port=443,
        )
        self.target_patch = patch("proxy_agent.app.validate_request_url", return_value=self.target)
        self.target_patch.start()

    def tearDown(self):
        self.target_patch.stop()
        self.temp_dir.cleanup()

    def add_proxy(self, name, *, enabled=True, health_latency=None):
        proxy_id = uuid.uuid4().hex
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        self.store.create_proxy({
            "id": proxy_id,
            "name": name,
            "protocol": "http",
            "host": f"{name.lower().replace(' ', '-')}.proxy.test",
            "port": 8080,
            "credential_ref": None,
            "enabled": enabled,
            "created_at": timestamp,
            "updated_at": timestamp,
        })
        if health_latency is not None:
            self.store.record_proxy_health({
                "proxy_id": proxy_id,
                "status": "healthy",
                "status_code": 204,
                "latency_ms": health_latency,
                "error": None,
                "checked_at": timestamp,
            })
        return proxy_id

    def create_session(self, mode, proxy_id=None, name="Session"):
        return self.client.post("/api/sessions", json={
            "name": name,
            "mode": mode,
            "proxy_id": proxy_id,
        }, headers=self.headers)

    def test_sticky_session_selects_once_and_reuses_proxy(self):
        slower_id = self.add_proxy("Slower", health_latency=90)
        faster_id = self.add_proxy("Faster", health_latency=30)
        session_response = self.create_session("sticky", name="Smoke session")
        self.assertEqual(session_response.status_code, 200)
        session = session_response.json()
        self.assertEqual(session["proxy_id"], faster_id)
        self.assertEqual(session["proxy_name"], "Faster")
        self.assertEqual(session["mode"], "sticky")

        for _ in range(2):
            response = self.client.post("/api/request", json={
                "url": self.target.url,
                "session_id": session["id"],
            }, headers=self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["proxy_id"], faster_id)
            self.assertEqual(response.json()["session_id"], session["id"])
            self.assertEqual(response.json()["proxy_mode"], "sticky")

        first_url, second_url = (call[2] for call in self.executor.calls)
        self.assertEqual(first_url, second_url)
        self.assertIn("faster.proxy.test:8080", first_url)
        history = self.store.list()[0]
        self.assertEqual(history["proxy_id"], faster_id)
        self.assertEqual(history["session_id"], session["id"])

        override = self.client.post("/api/request", json={
            "url": self.target.url,
            "session_id": session["id"],
            "proxy_id": slower_id,
        }, headers=self.headers)
        self.assertEqual(override.status_code, 400)
        self.assertEqual(len(self.executor.calls), 2)

    def test_sticky_auto_selection_requires_healthy_enabled_proxy(self):
        self.add_proxy("Unhealthy", enabled=True)
        disabled_id = self.add_proxy("Disabled", enabled=False, health_latency=10)
        response = self.create_session("sticky")
        self.assertEqual(response.status_code, 409)
        explicit_disabled = self.create_session("sticky", disabled_id)
        self.assertEqual(explicit_disabled.status_code, 409)
        self.assertEqual(self.store.list_sessions(), [])

    def test_sticky_sessions_keep_independent_explicit_proxy_bindings(self):
        first_id = self.add_proxy("First")
        second_id = self.add_proxy("Second")
        first = self.create_session("sticky", first_id, "First session").json()
        second = self.create_session("sticky", second_id, "Second session").json()

        for session, proxy_id, endpoint in (
            (first, first_id, "first.proxy.test:8080"),
            (second, second_id, "second.proxy.test:8080"),
        ):
            response = self.client.post("/api/request", json={
                "url": self.target.url,
                "session_id": session["id"],
            }, headers=self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["proxy_id"], proxy_id)
            self.assertEqual(response.json()["session_id"], session["id"])
            self.assertIn(endpoint, self.executor.calls[-1][2])

        history = {item["session_id"]: item for item in self.store.list()}
        self.assertEqual(history[first["id"]]["proxy_id"], first_id)
        self.assertEqual(history[second["id"]]["proxy_id"], second_id)

    def test_rotation_is_manual_and_stays_within_healthy_plan(self):
        first_id = self.add_proxy("Rotation first", health_latency=20)
        second_id = self.add_proxy("Rotation second", health_latency=30)
        response = self.client.post("/api/sessions", json={
            "name": "Rotation plan",
            "mode": "rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        session = response.json()
        self.assertEqual(session["proxy_id"], first_id)
        self.assertEqual([proxy["id"] for proxy in session["proxy_pool"]], [first_id, second_id])

        self.executor.response = {
            "status_code": 429,
            "latency_ms": 15,
            "headers": {"retry-after": "10", "x-ratelimit-scope": "ip"},
            "body": "rate limited",
            "body_encoding": "utf-8",
            "error": None,
        }
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        self.app.state.retry_jitter = lambda low, high: 0.25
        limited = self.client.post("/api/request", json={
            "url": self.target.url,
            "session_id": session["id"],
            "max_retries": 1,
        }, headers=self.headers)
        self.assertEqual(limited.status_code, 200)
        self.assertEqual(limited.json()["status_code"], 429)
        self.assertEqual(limited.json()["retry_after_seconds"], 10)
        self.assertEqual(limited.json()["rate_limit_scope"], "ip")
        self.assertEqual(limited.json()["retry_count"], 1)
        self.assertEqual(delays, [10])
        self.assertEqual(len(self.executor.calls), 2)
        self.assertEqual(self.executor.calls[0][2], self.executor.calls[1][2])
        self.assertIn("rotation-first.proxy.test:8080", self.executor.calls[0][2])
        still_pinned = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
        self.assertEqual(still_pinned["proxy_id"], first_id)
        self.assertEqual(still_pinned["rotation_count"], 0)

        rotated = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
        self.assertEqual(rotated.status_code, 200)
        self.assertEqual(rotated.json()["proxy_id"], second_id)
        self.assertEqual(rotated.json()["rotation_count"], 1)
        wrapped = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
        self.assertEqual(wrapped.json()["proxy_id"], first_id)
        self.assertEqual(wrapped.json()["rotation_count"], 2)

    def test_auto_rotation_session_rotates_after_request_but_not_after_429(self):
        first_id = self.add_proxy("Auto first", health_latency=20)
        second_id = self.add_proxy("Auto second", health_latency=30)
        session_response = self.client.post("/api/sessions", json={
            "name": "Auto rotation",
            "mode": "auto_rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(session_response.status_code, 200)
        session = session_response.json()

        self.executor.response = {
            "status_code": 200,
            "latency_ms": 10,
            "headers": {},
            "body": "ok",
            "body_encoding": "utf-8",
            "error": None,
        }
        response = self.client.post("/api/request", json={
            "url": self.target.url, "session_id": session["id"],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["proxy_id"], first_id)
        self.assertEqual(response.json()["proxy_mode"], "auto_rotation")
        self.assertEqual(response.json()["session_rotated_to"], "Auto second")
        current = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
        self.assertEqual(current["proxy_id"], second_id)
        self.assertEqual(current["rotation_count"], 1)

        self.executor.response = {
            "status_code": 429,
            "latency_ms": 12,
            "headers": {"retry-after": "10"},
            "body": "rate limited",
            "body_encoding": "utf-8",
            "error": None,
        }
        limited = self.client.post("/api/request", json={
            "url": self.target.url, "session_id": session["id"],
        }, headers=self.headers)
        self.assertEqual(limited.status_code, 200)
        self.assertEqual(limited.json()["proxy_id"], second_id)
        self.assertEqual(limited.json()["status_code"], 429)
        self.assertNotIn("session_rotated_to", limited.json())
        unchanged = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
        self.assertEqual(unchanged["proxy_id"], second_id)
        self.assertEqual(unchanged["rotation_count"], 1)

    def test_auto_rotation_bulk_calls_defer_until_round_rotation(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
            fg="test-fg", sign="test-sign",
        )
        first_id = self.add_proxy("Bulk auto first", health_latency=20)
        second_id = self.add_proxy("Bulk auto second", health_latency=30)
        session_response = self.client.post("/api/sessions", json={
            "name": "Bulk auto",
            "mode": "auto_rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(session_response.status_code, 200)
        session = session_response.json()
        self.executor.response = {
            "status_code": 200,
            "latency_ms": 10,
            "headers": {},
            "body": '{"status":"OK","code":200,"data":[{"main_balance":"8.00"}]}',
            "body_encoding": "utf-8",
            "error": None,
        }

        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            for username in ("qa-user-1", "qa-user-2", "qa-user-3"):
                response = self.client.post("/api/bulk-login", json={
                    "provider": "rikvip", "username": username, "password": "test-password",
                    "session_id": session["id"], "defer_auto_rotation": True,
                }, headers=self.headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["status"], "success")
                self.assertNotIn("session_rotation", response.json())
                self.assertIn("bulk-auto-first.proxy.test:8080", self.executor.calls[-1][2])

            still_pinned = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
            self.assertEqual(still_pinned["proxy_id"], first_id)
            self.assertEqual(still_pinned["rotation_count"], 0)
            rotated = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
            self.assertEqual(rotated.status_code, 200)
            self.assertEqual(rotated.json()["proxy_id"], second_id)

            standalone = self.client.post("/api/bulk-login", json={
                "provider": "rikvip", "username": "qa-user-4", "password": "test-password",
                "session_id": session["id"],
            }, headers=self.headers)
            self.assertEqual(standalone.status_code, 200)
            self.assertEqual(standalone.json()["session_rotation"], {"rotated_to": "Bulk auto first"})
            self.assertIn("bulk-auto-second.proxy.test:8080", self.executor.calls[-1][2])

    def test_bulk_login_uses_rotation_session_without_auto_rotating_on_429(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
            fg="test-fg", sign="test-sign",
        )
        first_id = self.add_proxy("Bulk rotation first", health_latency=20)
        second_id = self.add_proxy("Bulk rotation second", health_latency=30)
        session_response = self.client.post("/api/sessions", json={
            "name": "Bulk rotation",
            "mode": "rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(session_response.status_code, 200)
        session = session_response.json()
        self.executor.response = {
            "status_code": 429,
            "latency_ms": 15,
            "headers": {"retry-after": "10"},
            "body": "rate limited",
            "body_encoding": "utf-8",
            "error": None,
        }
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            limited = self.client.post("/api/bulk-login", json={
                "provider": "rikvip", "username": "qa-user", "password": "test-password",
                "session_id": session["id"],
            }, headers=self.headers)
            self.assertEqual(limited.status_code, 200)
            self.assertEqual(limited.json()["status"], "failure")
            self.assertEqual(limited.json()["http_status"], 429)
            self.assertEqual(len(self.executor.calls), 1)
            self.assertIn("bulk-rotation-first.proxy.test:8080", self.executor.calls[0][2])
            still_pinned = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
            self.assertEqual(still_pinned["proxy_id"], first_id)
            self.assertEqual(still_pinned["rotation_count"], 0)

            rotated = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
            self.assertEqual(rotated.status_code, 200)
            self.assertEqual(rotated.json()["proxy_id"], second_id)
            self.executor.response = {
                "status_code": 200,
                "latency_ms": 12,
                "headers": {},
                "body": '{"status":"OK","code":200,"data":[{"main_balance":"8.00"}]}',
                "body_encoding": "utf-8",
                "error": None,
            }
            passed = self.client.post("/api/bulk-login", json={
                "provider": "rikvip", "username": "qa-user", "password": "test-password",
                "session_id": session["id"],
            }, headers=self.headers)
            self.assertEqual(passed.status_code, 200)
            self.assertEqual(passed.json(), {
                "status": "success", "http_status": 200, "balance": "8.00",
            })
            self.assertIn("bulk-rotation-second.proxy.test:8080", self.executor.calls[1][2])

        history = [item for item in self.store.list() if item["session_id"] == session["id"]]
        self.assertEqual(len(history), 2)
        self.assertEqual({item["proxy_id"] for item in history}, {first_id, second_id})
        self.assertEqual({item["proxy_mode"] for item in history}, {"rotation"})

    def test_rotation_skips_members_without_healthy_status(self):
        first_id = self.add_proxy("Rotation one", health_latency=10)
        second_id = self.add_proxy("Rotation two")
        third_id = self.add_proxy("Rotation three", health_latency=30)
        response = self.client.post("/api/sessions", json={
            "name": "Skip unhealthy",
            "mode": "rotation",
            "proxy_ids": [first_id, second_id, third_id],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        session = response.json()
        rotated = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
        self.assertEqual(rotated.status_code, 200)
        self.assertEqual(rotated.json()["proxy_id"], third_id)

    def test_rotation_requires_healthy_pool_and_protects_every_member(self):
        first_id = self.add_proxy("Rotation healthy one", health_latency=10)
        second_id = self.add_proxy("Rotation unavailable")
        invalid = self.client.post("/api/sessions", json={
            "name": "Invalid rotation",
            "mode": "rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(invalid.status_code, 409)

        self.store.record_proxy_health({
            "proxy_id": second_id,
            "status": "healthy",
            "status_code": 204,
            "latency_ms": 15,
            "error": None,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        })
        created = self.client.post("/api/sessions", json={
            "name": "Rotation plan",
            "mode": "rotation",
            "proxy_ids": [first_id, second_id],
        }, headers=self.headers)
        self.assertEqual(created.status_code, 200)
        session = created.json()

        update = self.client.put(f"/api/proxies/{second_id}", json={
            "name": "Changed", "protocol": "http", "host": "changed.proxy.test",
            "port": 8080, "enabled": False,
        }, headers=self.headers)
        self.assertEqual(update.status_code, 409)
        delete = self.client.delete(f"/api/proxies/{second_id}", headers=self.headers)
        self.assertEqual(delete.status_code, 409)

        self.store.record_proxy_health({
            "proxy_id": second_id,
            "status": "unavailable",
            "status_code": None,
            "latency_ms": 0,
            "error": "ConnectError",
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        })
        blocked = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
        self.assertEqual(blocked.status_code, 409)
        unchanged = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
        self.assertEqual(unchanged["proxy_id"], first_id)
        self.assertEqual(unchanged["rotation_count"], 0)

    def test_non_rotation_sessions_cannot_rotate(self):
        session = self.create_session("direct").json()
        response = self.client.post(f"/api/sessions/{session['id']}/rotate", headers=self.headers)
        self.assertEqual(response.status_code, 409)

    def test_previous_session_schema_migrates_to_auto_rotation_mode(self):
        legacy_path = Path(self.temp_dir.name) / "legacy.sqlite3"
        connection = sqlite3.connect(legacy_path)
        connection.executescript(
            """
            CREATE TABLE proxies (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, protocol TEXT NOT NULL,
                host TEXT NOT NULL, port INTEGER NOT NULL, credential_ref TEXT,
                enabled INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('direct', 'fixed', 'sticky')),
                proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
                proxy_name TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT
            );
            INSERT INTO sessions (id, name, mode, started_at)
            VALUES ('legacy-session', 'Legacy', 'direct', '2025-01-01T00:00:00+00:00');
            """
        )
        connection.close()

        legacy_store = SQLiteStore(legacy_path)
        legacy_store.initialize()
        migrated = legacy_store.get_session("legacy-session")
        self.assertEqual(migrated["mode"], "direct")
        self.assertEqual(migrated["rotation_count"], 0)
        legacy_store.create_session({
            "id": "rotation-session",
            "name": "Rotation",
            "mode": "rotation",
            "proxy_id": None,
            "proxy_name": None,
            "proxy_pool": [],
            "started_at": "2025-01-02T00:00:00+00:00",
        })
        legacy_store.create_session({
            "id": "auto-rotation-session",
            "name": "Auto rotation",
            "mode": "auto_rotation",
            "proxy_id": None,
            "proxy_name": None,
            "proxy_pool": [],
            "started_at": "2025-01-03T00:00:00+00:00",
        })
        self.assertEqual(legacy_store.get_session("auto-rotation-session")["mode"], "auto_rotation")
        self.assertEqual(legacy_store.get_session("rotation-session")["mode"], "rotation")

    def test_rotation_schema_migration_preserves_proxy_pool(self):
        legacy_path = Path(self.temp_dir.name) / "rotation.sqlite3"
        connection = sqlite3.connect(legacy_path)
        connection.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE proxies (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, protocol TEXT NOT NULL,
                host TEXT NOT NULL, port INTEGER NOT NULL, credential_ref TEXT,
                enabled INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            INSERT INTO proxies VALUES
                ('proxy-a', 'Proxy A', 'http', 'a.proxy.test', 8080, NULL, 1, 'now', 'now'),
                ('proxy-b', 'Proxy B', 'http', 'b.proxy.test', 8080, NULL, 1, 'now', 'now');
            CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('direct', 'fixed', 'sticky', 'rotation')),
                proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
                proxy_name TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                rotation_count INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO sessions VALUES
                ('existing-rotation', 'Existing', 'rotation', 'proxy-a', 'Proxy A',
                 '2025-01-01T00:00:00+00:00', NULL, 2);
            CREATE TABLE session_proxies (
                session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                proxy_id TEXT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
                proxy_name TEXT NOT NULL,
                position INTEGER NOT NULL CHECK(position >= 0),
                PRIMARY KEY(session_id, proxy_id),
                UNIQUE(session_id, position)
            );
            INSERT INTO session_proxies VALUES
                ('existing-rotation', 'proxy-a', 'Proxy A', 0),
                ('existing-rotation', 'proxy-b', 'Proxy B', 1);
            """
        )
        connection.close()

        migrated_store = SQLiteStore(legacy_path)
        migrated_store.initialize()
        migrated = migrated_store.get_session("existing-rotation")
        self.assertEqual(migrated["rotation_count"], 2)
        self.assertEqual([item["id"] for item in migrated["proxy_pool"]], ["proxy-a", "proxy-b"])
        migrated_store.create_session({
            "id": "new-auto",
            "name": "New auto",
            "mode": "auto_rotation",
            "proxy_id": "proxy-a",
            "proxy_name": "Proxy A",
            "proxy_pool": [
                {"id": "proxy-a", "name": "Proxy A"},
                {"id": "proxy-b", "name": "Proxy B"},
            ],
            "started_at": "2025-01-02T00:00:00+00:00",
        })
        self.assertEqual(migrated_store.get_session("new-auto")["mode"], "auto_rotation")

    def test_direct_and_fixed_session_validation(self):
        proxy_id = self.add_proxy("Selected")
        direct_with_proxy = self.create_session("direct", proxy_id)
        self.assertEqual(direct_with_proxy.status_code, 400)
        missing_fixed_proxy = self.create_session("fixed")
        self.assertEqual(missing_fixed_proxy.status_code, 400)

        direct = self.create_session("direct")
        fixed = self.create_session("fixed", proxy_id, "Fixed session")
        self.assertEqual(direct.status_code, 200)
        self.assertEqual(direct.json()["proxy_id"], None)
        self.assertEqual(fixed.status_code, 200)
        self.assertEqual(fixed.json()["proxy_id"], proxy_id)

        response = self.client.post("/api/request", json={
            "url": self.target.url,
            "session_id": direct.json()["id"],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.executor.calls[-1][2], "")
        self.assertEqual(response.json()["proxy_mode"], "direct")

    def test_closed_session_cannot_be_reused_and_lifecycle_api_is_idempotent(self):
        direct = self.create_session("direct").json()
        closed = self.client.delete(f"/api/sessions/{direct['id']}", headers=self.headers)
        self.assertEqual(closed.status_code, 200)
        self.assertIsNotNone(closed.json()["ended_at"])
        again = self.client.delete(f"/api/sessions/{direct['id']}", headers=self.headers)
        self.assertEqual(again.status_code, 200)
        self.assertEqual(again.json()["ended_at"], closed.json()["ended_at"])

        request = self.client.post("/api/request", json={
            "url": self.target.url,
            "session_id": direct["id"],
        }, headers=self.headers)
        self.assertEqual(request.status_code, 409)
        detail = self.client.get(f"/api/sessions/{direct['id']}", headers=self.headers)
        self.assertEqual(detail.json()["id"], direct["id"])
        self.assertEqual(self.client.get("/api/sessions?active_only=true", headers=self.headers).json()["items"], [])

    def test_active_session_pins_proxy_configuration_until_closed(self):
        proxy_id = self.add_proxy("Pinned")
        session = self.create_session("fixed", proxy_id).json()
        update = self.client.put(f"/api/proxies/{proxy_id}", json={
            "name": "Changed", "protocol": "https", "host": "changed.proxy.test",
            "port": 8443, "enabled": False,
        }, headers=self.headers)
        self.assertEqual(update.status_code, 409)
        delete = self.client.delete(f"/api/proxies/{proxy_id}", headers=self.headers)
        self.assertEqual(delete.status_code, 409)

        self.client.delete(f"/api/sessions/{session['id']}", headers=self.headers)
        deleted = self.client.delete(f"/api/proxies/{proxy_id}", headers=self.headers)
        self.assertEqual(deleted.status_code, 200)
        closed = self.client.get(f"/api/sessions/{session['id']}", headers=self.headers).json()
        self.assertIsNone(closed["proxy_id"])
        self.assertEqual(closed["proxy_name"], "Pinned")


if __name__ == "__main__":
    unittest.main()
