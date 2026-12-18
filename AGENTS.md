# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
python3 -m pip install -r requirements.txt   # deps (a .venv/ exists locally)
[ -e .env ] || cp .env.example .env           # config template
python3 server.py                             # serve UI + API at http://127.0.0.1:$PORT (default 8000)

python3 -m unittest discover -s tests -v      # all tests (stdlib unittest, no pytest)
python3 -m unittest tests.test_sessions -v    # one file
python3 -m unittest tests.test_sessions.SessionManagementTests.<test_name> -v   # one test
```

No build step, linter, or Node runtime. The frontend is plain static files in `static/`.

## Architecture

Local-only FastAPI app (`proxy_agent/`) that runs constrained HTTP requests against user-supplied hosts directly, via a managed proxy, or via a persistent session. `server.py` just launches uvicorn on `127.0.0.1`.

- `app.py` — `create_app(history_store, request_executor, credential_store)` is the factory; **all routes are defined inside it** as closures, and the module-level `app = create_app()` is what `server.py` runs. Dependencies live on `app.state` (store, credential store, executor, retry sleeper/jitter), so tests inject fakes through the factory args. Also holds `RequestLimiter` (concurrency cap), `RequestBodyLimitMiddleware`, rate-limit/`Retry-After` parsing, and health-check classification.
- `engine.py` — `execute_request`: payload validation and the HTTPX call (`trust_env=False`, no redirects, 2 MiB response cap, streamed). Returns a result dict rather than raising on network errors.
- `security.py` — destination validation (default ports only, DNS must resolve public unless listed in `ALLOWED_PRIVATE_TARGETS`) and loopback `Host`/`Origin` checks.
- `storage.py` — `SQLiteStore`: request history, proxies, sessions, health checks, rate-limit events. Deliberately stores no URLs, query strings, headers, bodies, or credentials.
- `credentials.py` — `OSKeyringCredentialStore` (keyring). Proxy usernames/passwords live only in the OS credential store; SQLite keeps a reference. Fails closed if no store is available.
- `config.py` — loads `.env` with its own parser (uses `os.environ.setdefault`, so real env wins), and defines limits and `LOCAL_AUTH_TOKEN`, generated per process.

Auth model (middleware in `create_app`): every request needs a loopback `Host`; `/api/*` requires the `X-Local-Auth-Token` header (token is injected into the served page); non-GET API calls also need a matching loopback `Origin`. The one exception is the native HTML form POST to `/api/proxies` and `/api/proxies/{id}/edit`, so credentials never pass through frontend JS. Preserve this when touching proxy forms or `static/app.js`.

Sessions (direct / fixed / sticky / controlled-rotation) have an immutable route; rotation is manual only and a 429 never rotates or fails over. Active sessions block editing/deleting their proxies. See README "Sessions" and "Request playground and security" for exact rules.

## Tests

Tests build the app via `create_app(...)` with a fake executor, in-memory-style credential store, and temp SQLite, and call it through `httpx.ASGITransport` (see `ASGISyncClient` in `tests/test_sessions.py`). Pass a `ValidatedTarget`/resolver stub rather than hitting DNS or the network.
