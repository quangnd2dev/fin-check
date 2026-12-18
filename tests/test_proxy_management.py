import asyncio
import hashlib
import json
import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import httpx
from proxy_agent.app import RequestLimiter, create_app
from proxy_agent.config import MAX_CONCURRENCY, PORT
from proxy_agent.credentials import (
    CredentialStoreUnavailable,
    OSKeyringCredentialStore,
    build_proxy_url,
)
from proxy_agent.engine import RequestPayload, execute_request, validate_request_payload
from proxy_agent.security import ValidatedTarget, canonical_hostname
from proxy_agent.storage import SQLiteStore


class MemoryCredentials:
    def __init__(self):
        self.values = {}

    def set_credentials(self, credential_ref, username, password):
        self.values[credential_ref] = (username, password)

    def get_credentials(self, credential_ref):
        if credential_ref not in self.values:
            raise CredentialStoreUnavailable("missing test credential")
        return self.values[credential_ref]

    def delete_credentials(self, credential_ref):
        self.values.pop(credential_ref, None)


class FakeExecutor:
    def __init__(self, results=None):
        self.calls = []
        self.results = list(results or [])

    async def __call__(self, payload, target, *, proxy_url=None):
        self.calls.append((payload, target, proxy_url))
        if self.results:
            return self.results.pop(0)
        return {
            "status_code": 204,
            "latency_ms": 125.0,
            "headers": {},
            "body": "",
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

    def put(self, path, **kwargs):
        return self.request("PUT", path, **kwargs)

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)


class ProxyManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp_dir.name) / "agent.sqlite3")
        self.store.initialize()
        self.vault = MemoryCredentials()
        self.executor = FakeExecutor()
        self.app = create_app(
            history_store=self.store,
            request_executor=self.executor,
            credential_store=self.vault,
        )
        self.app.state.request_limiter = RequestLimiter(MAX_CONCURRENCY)
        self.client = ASGISyncClient(self.app, f"http://127.0.0.1:{PORT}")
        self.store.save_provider("rikvip", "provider.example.com", "2025-01-01T00:00:00+00:00")
        page = self.client.get("/playground")
        self.token = page.text.split('name="local-auth-token" content="', 1)[1].split('"', 1)[0]
        self.headers = {
            "X-Local-Auth-Token": self.token,
            "Origin": f"http://127.0.0.1:{PORT}",
        }
        self.target = ValidatedTarget(
            url=f"https://{canonical_hostname("provider.example.com")}/",
            hostname=canonical_hostname("provider.example.com"),
            scheme="https",
            port=443,
        )
        self.target_patch = patch("proxy_agent.app.validate_request_url", return_value=self.target)
        self.target_patch.start()

    def tearDown(self):
        self.target_patch.stop()
        self.temp_dir.cleanup()

    def _create_proxy(self, **overrides):
        proxy = {
            "name": "QA proxy",
            "protocol": "http",
            "host": "proxy.example.test",
            "port": 8080,
            "username": "qa user",
            "password": "p@ss:word",
            "enabled": "1",
            "auth_token": self.token,
        }
        proxy.update(overrides)
        response = self.client.post("/api/proxies", data=proxy, headers={
            "Origin": f"http://127.0.0.1:{PORT}",
        })
        return response

    def test_proxy_credentials_are_separate_and_never_returned(self):
        created = self._create_proxy()
        self.assertEqual(created.status_code, 303)
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        stored = self.store.get_proxy_for_use(proxy_id)
        self.assertEqual(stored["credential_ref"], proxy_id)
        self.assertEqual(self.vault.values[proxy_id], ("qa user", "p@ss:word"))

        listed = self.client.get("/api/proxies", headers=self.headers).json()["items"][0]
        serialized = json.dumps(listed)
        self.assertTrue(listed["has_credentials"])
        self.assertNotIn("credential_ref", listed)
        self.assertNotIn("password", listed)
        self.assertNotIn("username", listed)
        self.assertNotIn("p@ss:word", serialized)
        self.assertNotIn("qa user", serialized)

    def test_invalid_proxy_config_and_incomplete_credentials_are_rejected(self):
        response = self._create_proxy(host="http://proxy.example.test/path")
        self.assertEqual(response.status_code, 400)
        response = self._create_proxy(password="")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.store.list_proxies(), [])

    def test_native_proxy_form_requires_body_token_and_origin(self):
        response = self.client.post("/api/proxies", data={
            "name": "No token", "protocol": "http", "host": "proxy.example.test", "port": "8080",
        }, headers={"Origin": f"http://127.0.0.1:{PORT}"})
        self.assertEqual(response.status_code, 401)
        response = self.client.post("/api/proxies", data={
            "name": "Bad origin", "protocol": "http", "host": "proxy.example.test", "port": "8080",
            "auth_token": self.token,
        }, headers={"Origin": "http://attacker.example"})
        self.assertEqual(response.status_code, 403)

    def test_proxy_form_can_replace_and_remove_credentials(self):
        created = self._create_proxy()
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        changed = self.client.post(f"/api/proxies/{proxy_id}/edit", data={
            "auth_token": self.token,
            "name": "Renamed proxy",
            "protocol": "https",
            "host": "proxy.example.test",
            "port": "8443",
            "enabled": "1",
            "username": "new user",
            "password": "new password",
        }, headers={"Origin": f"http://127.0.0.1:{PORT}"})
        self.assertEqual(changed.status_code, 303)
        self.assertEqual(self.vault.values[proxy_id], ("new user", "new password"))
        self.assertEqual(self.store.get_proxy_for_use(proxy_id)["protocol"], "https")

        removed = self.client.post(f"/api/proxies/{proxy_id}/edit", data={
            "auth_token": self.token,
            "name": "Renamed proxy",
            "protocol": "https",
            "host": "proxy.example.test",
            "port": "8443",
            "enabled": "1",
            "remove_credentials": "1",
        }, headers={"Origin": f"http://127.0.0.1:{PORT}"})
        self.assertEqual(removed.status_code, 303)
        self.assertIsNone(self.store.get_proxy_for_use(proxy_id)["credential_ref"])
        self.assertNotIn(proxy_id, self.vault.values)

    def test_proxy_update_disable_delete_and_secret_cleanup(self):
        created = self._create_proxy()
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        response = self.client.put(f"/api/proxies/{proxy_id}", json={
            "name": "Disabled QA proxy", "protocol": "https", "host": "proxy.example.test",
            "port": 8443, "enabled": False,
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        updated = response.json()
        self.assertFalse(updated["enabled"])
        self.assertEqual(updated["protocol"], "https")
        self.assertTrue(updated["has_credentials"])

        deleted = self.client.delete(f"/api/proxies/{proxy_id}", headers=self.headers)
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json()["deleted"], 1)
        self.assertNotIn(proxy_id, self.vault.values)

    def test_request_uses_managed_proxy_and_records_id_without_credentials(self):
        created = self._create_proxy()
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        response = self.client.post("/api/request", json={
            "url": self.target.url,
            "method": "GET",
            "proxy_id": proxy_id,
            "timeout": 4,
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.executor.calls[-1][2], "http://qa%20user:p%40ss%3Aword@proxy.example.test:8080")
        self.assertEqual(response.json()["proxy_id"], proxy_id)
        item = self.store.get(response.json()["request_id"])
        self.assertEqual(item["proxy_mode"], "managed")
        self.assertNotIn("p@ss:word", json.dumps(item))

    def test_disabled_proxy_cannot_be_used(self):
        created = self._create_proxy(enabled="")
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        response = self.client.post("/api/request", json={
            "url": self.target.url, "proxy_id": proxy_id,
        }, headers=self.headers)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.executor.calls, [])

    def test_health_check_records_latency_status_and_error(self):
        created = self._create_proxy()
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        healthy = self.client.post(f"/api/proxies/{proxy_id}/health-check?provider=rikvip", headers=self.headers)
        self.assertEqual(healthy.status_code, 200)
        self.assertEqual(healthy.json()["status"], "healthy")
        self.assertEqual(self.executor.calls[-1][0].method, "HEAD")

        self.executor.results.append({
            "status_code": None, "latency_ms": 20, "headers": {}, "body": "",
            "body_encoding": "utf-8", "error": "ConnectError",
        })
        failed = self.client.post(f"/api/proxies/{proxy_id}/health-check?provider=rikvip", headers=self.headers)
        self.assertEqual(failed.json()["status"], "unavailable")
        checks = self.client.get(f"/api/proxies/{proxy_id}/health-checks", headers=self.headers).json()["items"]
        self.assertEqual(len(checks), 2)
        self.assertEqual(checks[0]["status"], "unavailable")
        self.assertEqual(checks[0]["error"], "ConnectError")

    def test_health_check_uses_degraded_latency_and_407_status(self):
        created = self._create_proxy()
        proxy_id = created.headers["location"].split("proxy_result=created&proxy_id=", 1)[1]
        self.executor.results.extend([
            {"status_code": 200, "latency_ms": 2500, "headers": {}, "body": "", "body_encoding": "utf-8", "error": None},
            {"status_code": 407, "latency_ms": 25, "headers": {}, "body": "", "body_encoding": "utf-8", "error": None},
        ])
        slow = self.client.post(f"/api/proxies/{proxy_id}/health-check?provider=rikvip", headers=self.headers)
        auth = self.client.post(f"/api/proxies/{proxy_id}/health-check?provider=rikvip", headers=self.headers)
        self.assertEqual(slow.json()["status"], "degraded")
        self.assertEqual(auth.json()["status"], "unavailable")
        self.assertEqual(auth.json()["error"], "proxy_auth_required")

    def test_history_schema_migrates_existing_rows(self):
        old_path = Path(self.temp_dir.name) / "old.sqlite3"
        import sqlite3
        with closing(sqlite3.connect(old_path)) as connection:
            connection.execute("""
                CREATE TABLE request_history (
                    request_id TEXT PRIMARY KEY, method TEXT NOT NULL, target_host TEXT NOT NULL,
                    status_code INTEGER, latency_ms REAL NOT NULL, error TEXT, created_at TEXT NOT NULL
                )
            """)
            connection.execute(
                "INSERT INTO request_history VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("old-429", "GET", "staging.example.test", 429, 9.0, None, "2025-01-01T00:00:00+00:00"),
            )
            connection.commit()
        store = SQLiteStore(old_path)
        store.initialize()
        with closing(sqlite3.connect(old_path)) as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(request_history)")}
        self.assertIn("proxy_id", columns)
        self.assertIn("proxy_mode", columns)
        self.assertIn("session_id", columns)
        self.assertIn("retry_after_seconds", columns)
        self.assertIn("rate_limit_scope", columns)
        self.assertIn("retry_count", columns)
        summary = store.rate_limit_summary("2024-01-01T00:00:00+00:00", 3600)
        self.assertEqual(summary["http_429"], 1)
        self.assertEqual(summary["events"][0]["request_id"], "old-429")


class ProxyEngineTests(unittest.TestCase):
    def test_socks5_proxy_and_explicit_direct_selection(self):
        target = ValidatedTarget("https://target.example/", "target.example", "https", 443)
        seen = []

        async def handler(request):
            seen.append(request)
            return httpx.Response(200, request=request)

        payload = RequestPayload(url=target.url, direct=True)
        direct = asyncio.run(execute_request(payload, target, transport=httpx.MockTransport(handler)))
        self.assertEqual(direct["status_code"], 200)
        self.assertIsNone(seen[0].extensions.get("proxy"))
        validate_request_payload(RequestPayload(url=target.url, proxy_id="proxy-id"))
        with self.assertRaises(ValueError):
            validate_request_payload(RequestPayload(url=target.url, proxy_id="proxy-id", direct=True))

    def test_socks5_url_and_auth_are_encoded(self):
        url = build_proxy_url({"protocol": "socks5", "host": "proxy.example", "port": 1080}, ("a:b", "p@ss"))
        self.assertEqual(url, "socks5://a%3Ab:p%40ss@proxy.example:1080")

    def test_socks5_transport_backend_is_installed(self):
        async def create_transport():
            transport = httpx.AsyncHTTPTransport(proxy="socks5://127.0.0.1:1080")
            await transport.aclose()

        asyncio.run(create_transport())

    def test_keyring_rejects_non_os_backend(self):
        import keyring

        class InsecureBackend:
            priority = 1

        with patch.object(keyring, "get_keyring", return_value=InsecureBackend()):
            with self.assertRaises(CredentialStoreUnavailable):
                OSKeyringCredentialStore().set_credentials("proxy", "user", "password")


if __name__ == "__main__":
    unittest.main()


class ProviderConfigTests(unittest.TestCase):
    setUp = ProxyManagementTests.setUp
    tearDown = ProxyManagementTests.tearDown

    def _form(self, **overrides):
        data = {"auth_token": self.token, "provider": "rikvip", "hostname": "Api.Example.com",
                "app_id": "rik.vip", "aff_id": "RIKVIP", "version": "2.241.3"}
        return {**data, **overrides}

    def test_default_page_is_bulk_login_with_provider_config_and_playground(self):
        page = self.client.get("/").text
        self.assertIn("Bulk login", page)
        self.assertIn("Add provider", page)
        self.assertLess(page.index('id="provider-config-heading"'), page.index('id="page-title"'))
        self.assertIn('"app_id": "rik.vip", "aff_id": "RIKVIP", "version": "2.241.3"', page)
        self.assertIn("Request playground", self.client.get("/playground").text)

    def test_save_provider_stores_only_static_fields(self):
        origin = {"Origin": f"http://127.0.0.1:{PORT}"}
        saved = self.client.post("/api/providers", data=self._form(), headers=origin, follow_redirects=False)
        self.assertEqual(saved.status_code, 303)
        self.assertEqual(self.vault.values, {})
        page = self.client.get("/").text
        self.assertIn("<details", page)
        self.assertIn("<dd>api.example.com</dd>", page)
        config = self.store.get_provider("rikvip")
        self.assertEqual(config["aff_id"], "RIKVIP")
        self.assertNotIn("fg", config)
        self.assertNotIn("sign", config)
        self.assertNotIn('name="fg"', page)
        self.assertNotIn('name="sign"', page)

    def test_save_provider_rejects_bad_input(self):
        origin = {"Origin": f"http://127.0.0.1:{PORT}"}
        for bad in ({"provider": "other"}, {"hostname": "https://x.com/path"}, {"version": " "}, {"auth_token": "nope"}):
            response = self.client.post("/api/providers", data=self._form(**bad), headers=origin)
            self.assertIn(response.status_code, {400, 401}, bad)
        self.assertEqual(self.vault.values, {})

    def test_health_check_requires_provider_hostname(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("DELETE FROM provider_configs")
            db.commit()
        headers = {"X-Local-Auth-Token": self.token, "Origin": f"http://127.0.0.1:{PORT}"}
        self.vault.set_credentials("x", "u", "p")
        proxy_id = "p1"
        self.store.create_proxy({"id": proxy_id, "name": "n", "protocol": "http", "host": "h.example.com", "port": 80,
                                 "created_at": "t", "updated_at": "t"})
        response = self.client.post(f"/api/proxies/{proxy_id}/health-check?provider=rikvip", headers=headers)
        self.assertEqual(response.status_code, 409)

    def test_multiple_providers_are_stored_independently(self):
        origin = {"Origin": f"http://127.0.0.1:{PORT}"}
        with patch.dict("proxy_agent.app.PROVIDERS", {"other": {"app_id": "o.app", "aff_id": "OTHER", "version": "1.0"}}):
            self.assertIn("Not configured", self.client.get("/").text)
            form = self._form(provider="other", hostname="other.example.com",
                              app_id="o.app", aff_id="OTHER", version="1.0")
            self.client.post("/api/providers", data=form, headers=origin)
            self.client.post("/api/providers", data=self._form(), headers=origin)
        self.assertEqual({p["provider"]: p["app_id"] for p in self.store.list_providers()},
                         {"other": "o.app", "rikvip": "rik.vip"})
        self.assertEqual({p["provider"]: p["hostname"] for p in self.store.list_providers()},
                         {"other": "other.example.com", "rikvip": "api.example.com"})
        self.assertIn("other.example.com", self.client.get("/playground").text)

    def test_bulk_login_uses_configured_fixed_endpoint_and_returns_summary_only(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [{
            "status_code": 200,
            "latency_ms": 12.5,
            "headers": {},
            "body": json.dumps({"status": "OK", "code": 200, "data": [{"main_balance": "19.50"}]}),
            "body_encoding": "utf-8",
            "error": None,
        }]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            page = self.client.get("/bulk-login").text
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
            }, headers=self.headers)

        self.assertIn('<option value="rikvip">rikvip</option>', page)
        self.assertNotIn('name="fg"', page)
        self.assertNotIn('name="sign"', page)
        self.assertIn('id="proxyListInput"', page)
        self.assertNotIn("bulkSessionSelect", page)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            "items": [{
                "status": "success", "http_status": 200, "balance": "19.50",
                "error_message": None,
            }],
            "next_rotation_index": 0,
            "stop": False,
            "stop_reason": None,
        })
        request_payload, target, proxy_url = self.executor.calls[0]
        self.assertEqual(request_payload.url, "https://staging.provider.example.com/user/login.aspx")
        self.assertEqual(target.url, request_payload.url)
        self.assertEqual(proxy_url, "")
        body = request_payload.body
        self.assertEqual(
            {key: value for key, value in body.items() if key not in {"fg", "sign"}},
            {
                "username": "qa-user", "password": "test-password",
                "app_id": "rik.vip", "aff_id": "RIKVIP", "version": "2.241.3",
                "browser": "chrome", "os": "Windows", "device": "Computer",
            },
        )
        self.assertEqual(
            body["fg"],
            hashlib.md5(b"qa-user", usedforsecurity=False).hexdigest(),
        )
        self.assertRegex(body["sign"], r"^[0-9a-f]{32}$")
        self.assertNotIn("test-password", response.text)
        self.assertNotIn(body["sign"], response.text)

        repeat = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "rikvip", "username": "qa-user", "password": "test-password",
            }],
        }, headers=self.headers)
        self.assertEqual(repeat.status_code, 200)
        self.assertNotEqual(body["sign"], self.executor.calls[-1][0].body["sign"])
        with closing(sqlite3.connect(self.store.path)) as db:
            row = db.execute("SELECT * FROM request_history").fetchone()
        self.assertEqual(len(row), 13)
        self.assertNotIn("qa-user", repr(row))
        self.assertNotIn("test-password", repr(row))

    def test_legacy_provider_fields_are_cleared(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("ALTER TABLE provider_configs ADD COLUMN fg TEXT NOT NULL DEFAULT ''")
            db.execute("ALTER TABLE provider_configs ADD COLUMN sign TEXT NOT NULL DEFAULT ''")
            db.execute(
                "UPDATE provider_configs SET fg = ?, sign = ? WHERE provider = ?",
                ("obsolete-fg", "obsolete-sign", "rikvip"),
            )
            db.commit()

        self.store.initialize()
        config = self.store.get_provider("rikvip")
        self.assertEqual(config["fg"], "")
        self.assertEqual(config["sign"], "")

    def test_bulk_login_marks_unrecognized_provider_response_as_failure(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [{
            "status_code": 200, "latency_ms": 1.0, "headers": {},
            "body": '{"status":"NO","code":401}',
            "body_encoding": "utf-8", "error": None,
        }]
        response = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "rikvip", "username": "qa-user", "password": "bad-password",
            }],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["items"], [{
            "status": "failure", "http_status": 200, "balance": None,
            "error_message": 'Target response (HTTP 200):\n{\n  "status": "NO",\n  "code": 401\n}',
        }])

    def test_bulk_login_rotates_proxy_list_per_round_and_keeps_secrets_out_of_history(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        success = {
            "status_code": 200,
            "latency_ms": 12.5,
            "headers": {},
            "body": '{"status":"OK","code":200,"data":[{"main_balance":"19.50"}]}',
            "body_encoding": "utf-8",
            "error": None,
        }
        self.executor.results = [dict(success), dict(success), dict(success)]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            first = self.client.post("/api/bulk-login", json={
                "accounts": [
                    {"provider": "rikvip", "username": "qa-user-1", "password": "test-password"},
                    {"provider": "rikvip", "username": "qa-user-2", "password": "test-password"},
                ],
                "proxy_list": (
                    "proxy-one.example:8080:private-user:private-pass:with-colon\n"
                    "socks5://proxy-two.example:1080"
                ),
                "rotation_index": 0,
            }, headers=self.headers)
            self.assertEqual(first.status_code, 200)
            self.assertEqual(first.json()["next_rotation_index"], 1)
            self.assertFalse(first.json()["stop"])
            self.assertEqual(len(first.json()["items"]), 2)

            second = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user-3", "password": "test-password",
                }],
                "proxy_list": (
                    "proxy-one.example:8080:private-user:private-pass:with-colon\n"
                    "socks5://proxy-two.example:1080"
                ),
                "rotation_index": first.json()["next_rotation_index"],
            }, headers=self.headers)
            self.assertEqual(second.status_code, 200)
            self.assertEqual(second.json()["next_rotation_index"], 0)

        self.assertEqual(
            [call[2] for call in self.executor.calls],
            [
                "http://private-user:private-pass%3Awith-colon@proxy-one.example:8080",
                "http://private-user:private-pass%3Awith-colon@proxy-one.example:8080",
                "socks5://proxy-two.example:1080",
            ],
        )
        with closing(sqlite3.connect(self.store.path)) as db:
            rows = db.execute("SELECT * FROM request_history").fetchall()
        history = repr(rows)
        for secret in ("private-user", "private-pass", "proxy-one.example", "test-password"):
            self.assertNotIn(secret, history)

    def test_bulk_login_diagnostics_label_proxy_errors_and_dump_target_data(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [
            {
                "status_code": None, "latency_ms": 2.0, "headers": {},
                "body": "", "body_encoding": "utf-8", "error": "ProxyError",
            },
            {
                "status_code": 502, "latency_ms": 3.0, "headers": {},
                "body": '{"message":"bad gateway"}', "body_encoding": "utf-8",
                "error": None,
            },
        ]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            proxy_response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user-proxy", "password": "test-password",
                }],
                "proxy_list": "proxy.example:8080",
            }, headers=self.headers)
            target_response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user-target", "password": "test-password",
                }],
            }, headers=self.headers)
        self.assertEqual(
            proxy_response.json()["items"][0]["error_message"],
            "Proxy request failed: ProxyError",
        )
        self.assertEqual(
            target_response.json()["items"][0]["error_message"],
            'Target response (HTTP 502):\n{\n  "message": "bad gateway"\n}',
        )
        with closing(sqlite3.connect(self.store.path)) as db:
            history = repr(db.execute("SELECT * FROM request_history").fetchall())
        self.assertNotIn("bad gateway", history)

    def test_bulk_login_empty_proxy_list_uses_direct_connection(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "",
            }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["next_rotation_index"], 0)
        self.assertFalse(response.json()["stop"])
        self.assertEqual(self.executor.calls[0][2], "")

    def test_bulk_login_accepts_host_port_without_credentials_as_http(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "proxy-no-auth.example:8080",
            }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.executor.calls[0][2], "http://proxy-no-auth.example:8080")
        self.assertEqual(response.json()["next_rotation_index"], 0)

    def test_bulk_login_retries_429_after_retry_after_on_same_proxy(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        limited = {
            "status_code": 429, "latency_ms": 15,
            "headers": {"retry-after": "2"}, "body": "rate limited",
            "body_encoding": "utf-8", "error": None,
        }
        success = {
            "status_code": 200, "latency_ms": 12.5, "headers": {},
            "body": '{"status":"OK","code":200,"data":[{"main_balance":"19.50"}]}',
            "body_encoding": "utf-8", "error": None,
        }
        self.executor.results = [dict(limited), dict(success), dict(success)]
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
            }, headers=self.headers)

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["stop"])
        self.assertIsNone(response.json()["stop_reason"])
        self.assertEqual(response.json()["next_rotation_index"], 0)
        self.assertEqual(delays, [2])
        second = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "rikvip", "username": "qa-user-next", "password": "test-password",
            }],
            "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
            "rotation_index": response.json()["next_rotation_index"],
        }, headers=self.headers)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(
            [call[2] for call in self.executor.calls],
            [
                "http://proxy-one.example:8080",
                "http://proxy-one.example:8080",
                "http://proxy-one.example:8080",
            ],
        )
        self.assertNotEqual(
            self.executor.calls[0][0].body["sign"],
            self.executor.calls[1][0].body["sign"],
        )
        with closing(sqlite3.connect(self.store.path)) as db:
            history = db.execute(
                "SELECT retry_count, retry_after_seconds FROM request_history ORDER BY rowid LIMIT 1"
            ).fetchone()
            events = db.execute(
                "SELECT attempt_number, status_code, retry_after_seconds FROM rate_limit_events"
            ).fetchall()
        self.assertEqual(tuple(history), (1, 2))
        self.assertEqual([tuple(event) for event in events], [(1, 429, 2)])

    def test_bulk_login_429_stops_round_without_advancing_proxy(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        limited = {
            "status_code": 429, "latency_ms": 15,
            "headers": {"retry-after": "10"}, "body": "rate limited",
            "body_encoding": "utf-8", "error": None,
        }
        self.executor.results = [dict(limited) for _ in range(4)]
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [
                    {"provider": "rikvip", "username": "qa-user-1", "password": "test-password"},
                    {"provider": "rikvip", "username": "qa-user-2", "password": "test-password"},
                ],
                "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
                "rotation_index": 1,
            }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["stop"])
        self.assertEqual(response.json()["stop_reason"], "rate_limited")
        self.assertEqual(response.json()["next_rotation_index"], 1)
        self.assertEqual(len(self.executor.calls), 4)
        self.assertEqual(
            {call[2] for call in self.executor.calls},
            {"http://proxy-two.example:8080"},
        )
        self.assertEqual(sorted(delays), [10, 10])

    def test_bulk_login_stops_when_retry_after_exceeds_cap(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [{
            "status_code": 429, "latency_ms": 15,
            "headers": {"retry-after": "31"}, "body": "rate limited",
            "body_encoding": "utf-8", "error": None,
        }]
        delays = []

        async def record_sleep(delay):
            delays.append(delay)

        self.app.state.retry_sleeper = record_sleep
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
            }, headers=self.headers)

        self.assertTrue(response.json()["stop"])
        self.assertEqual(response.json()["stop_reason"], "rate_limited")
        self.assertEqual(response.json()["next_rotation_index"], 0)
        self.assertEqual(delays, [])
        self.assertEqual([call[2] for call in self.executor.calls], [
            "http://proxy-one.example:8080",
        ])

    def test_bulk_login_falls_back_on_proxy_failures(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        proxy_error = {
            "status_code": None, "latency_ms": 2.0, "headers": {},
            "body": "", "body_encoding": "utf-8", "error": "ProxyError",
        }
        proxy_auth_error = {
            "status_code": 407, "latency_ms": 3.0, "headers": {},
            "body": "", "body_encoding": "utf-8", "error": None,
        }
        success = {
            "status_code": 200, "latency_ms": 12.5, "headers": {},
            "body": '{"status":"OK","code":200,"data":[{"main_balance":"19.50"}]}',
            "body_encoding": "utf-8", "error": None,
        }
        self.executor.results = [proxy_error, proxy_auth_error, success]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": (
                    "http://proxy-one.example:8080\n"
                    "http://proxy-two.example:8080\n"
                    "http://proxy-three.example:8080"
                ),
            }, headers=self.headers)

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["stop"])
        self.assertIsNone(response.json()["stop_reason"])
        self.assertEqual(response.json()["next_rotation_index"], 0)
        self.assertEqual(response.json()["items"][0]["status"], "success")
        self.assertEqual(
            [call[2] for call in self.executor.calls],
            [
                "http://proxy-one.example:8080",
                "http://proxy-two.example:8080",
                "http://proxy-three.example:8080",
            ],
        )
        self.assertNotEqual(
            self.executor.calls[0][0].body["sign"],
            self.executor.calls[1][0].body["sign"],
        )

    def test_bulk_login_stops_when_all_proxies_fail(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [
            {
                "status_code": None, "latency_ms": 2.0, "headers": {},
                "body": "", "body_encoding": "utf-8", "error": "ProxyError",
            },
            {
                "status_code": None, "latency_ms": 3.0, "headers": {},
                "body": "", "body_encoding": "utf-8", "error": "ConnectError",
            },
        ]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
            }, headers=self.headers)

        self.assertTrue(response.json()["stop"])
        self.assertEqual(response.json()["stop_reason"], "proxies_exhausted")
        self.assertEqual(response.json()["next_rotation_index"], 0)
        self.assertEqual(len(self.executor.calls), 2)
        self.assertEqual(response.json()["items"][0]["status"], "error")
        self.assertEqual(
            response.json()["items"][0]["error_message"],
            "Proxy request failed: ConnectError",
        )

    def test_bulk_login_does_not_fail_over_for_target_errors(self):
        self.store.save_provider(
            "rikvip", "staging.provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
        )
        self.executor.results = [
            {
                "status_code": 502, "latency_ms": 4.0, "headers": {},
                "body": '{"message":"upstream unavailable"}',
                "body_encoding": "utf-8", "error": None,
            },
            {
                "status_code": 200, "latency_ms": 12.5, "headers": {},
                "body": '{"status":"OK","code":200,"data":[{"main_balance":"19.50"}]}',
                "body_encoding": "utf-8", "error": None,
            },
        ]
        hostname = canonical_hostname("staging.provider.example.com")
        with patch(
            "proxy_agent.app.validate_request_url",
            side_effect=lambda url: ValidatedTarget(
                url=url, hostname=hostname, scheme="https", port=443,
            ),
        ):
            response = self.client.post("/api/bulk-login", json={
                "accounts": [{
                    "provider": "rikvip", "username": "qa-user", "password": "test-password",
                }],
                "proxy_list": "http://proxy-one.example:8080\nhttp://proxy-two.example:8080",
            }, headers=self.headers)

        self.assertEqual(response.json()["items"][0]["http_status"], 502)
        self.assertEqual(len(self.executor.calls), 1)
        self.assertEqual(self.executor.calls[0][2], "http://proxy-one.example:8080")


    def test_bulk_login_rejects_invalid_proxy_list_without_echoing_credentials(self):
        response = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "rikvip", "username": "qa-user", "password": "test-password",
            }],
            "proxy_list": "ftp://private-user:private-pass@proxy.example:21",
        }, headers=self.headers)
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("private-user", response.text)
        self.assertNotIn("private-pass", response.text)
        self.assertEqual(self.executor.calls, [])

    def test_bulk_login_rejects_non_test_hostname_before_request(self):
        self.store.save_provider(
            "rikvip", "provider.example.com", "2025-01-01T00:00:00+00:00",
            app_id="rik.vip", aff_id="RIKVIP", version="2.241.3",
            fg="private-fg", sign="private-sign",
        )
        response = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "rikvip", "username": "qa-user", "password": "test-password",
            }],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.executor.calls, [])

    def test_bulk_login_rejects_unknown_provider_before_request(self):
        response = self.client.post("/api/bulk-login", json={
            "accounts": [{
                "provider": "unknown", "username": "qa-user", "password": "test-password",
            }],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.executor.calls, [])
