# Proxy Testing Agent

A local browser UI backed by a Python FastAPI agent. It executes constrained HTTP/HTTPS requests through a direct connection, a managed proxy, or a persistent test session. Request, session, and health-check metadata persist in SQLite; managed proxy credentials live in the operating-system credential store.

## Requirements

- Python 3.10+
- Permission to test the configured target
- A supported OS credential store for saving proxy credentials (macOS Keychain, Windows Credential Manager, or Linux Secret Service/KWallet)

No Node.js runtime is required.

## Setup

1. Create `.env` from the template if it does not exist:

   ```sh
   [ -e .env ] || cp .env.example .env
   ```

   Any hostname is accepted as a request target. Only default HTTP/HTTPS ports are accepted. DNS must resolve to public addresses unless that exact hostname is included in `ALLOWED_PRIVATE_TARGETS` for an explicitly authorized internal test.

   Legacy `FIXED_PROXY_URL` configuration is no longer read. Recreate any proxy configured there in Proxy Manager; managed credentials use the OS credential store. The agent ignores system proxy environment variables.

2. Install Python dependencies:

   ```sh
   python3 -m pip install -r requirements.txt
   ```

3. Start the agent and open <http://127.0.0.1:8000>:

   ```sh
   python3 server.py
   ```

The agent binds only to `127.0.0.1`. Set `PORT` in `.env` if the default is occupied. The browser UI is served by FastAPI from the same origin; no separate frontend server or CORS configuration is needed.

## Proxy Manager

Create, edit, enable/disable, test, and delete HTTP, HTTPS, and SOCKS5 proxies. Health checks send a HEAD request to `/` on the hostname saved on the Provider config page (`/`); redirects are not followed. Any upstream HTTP response except proxy-authentication failure (407) indicates connectivity. Latency above 2 seconds is `degraded`; connection errors, timeouts, and 407 are `unavailable`.

Proxy credentials are accepted through a native same-origin form. Frontend JavaScript does not read or echo credential fields. The local agent stores managed credentials only in a supported OS credential store and fails closed if one is unavailable; SQLite keeps only a credential reference. The proxy list and health history never return credentials.

One-off requests can use a managed proxy or direct connection; session requests use their immutable session route. A disabled managed proxy cannot execute requests or health checks. SOCKS5 support is provided by HTTPX's SOCKS extra.

## Bulk login

Bulk login checks up to 50 explicitly supplied test accounts against the configured provider's fixed HTTPS `/user/login.aspx` endpoint. The configured hostname must contain a `staging`, `stage`, `test`, `qa`, or `sandbox` label. Paste `username|password|provider` rows or upload CSV; the selected provider is used when a row omits its provider. Each login is a separate POST, with at most three concurrent requests. An auto-rotation session sends groups of up to three accounts through its current proxy, then rotates once before the next group. A controlled-rotation session remains manual. HTTP 429 stops later auto-rotation rounds without rotating or retrying; requests already started in that round may finish. Manual rotation remains available when no bulk run is active. Use only hosts and accounts you are authorized to test; the hostname label is a guard, not proof of a staging environment.

Credentials are submitted to the local agent and then to that configured provider. Passwords remain in page memory and are displayed in the result table until results are cleared or the page closes; the input is cleared after parsing. They are not persisted in browser storage or SQLite. Passwords and raw provider responses are omitted from CSV exports; SQLite records request metadata only.

## Sessions

Create direct, fixed-proxy, sticky, controlled-rotation, and auto-rotation sessions. Fixed sessions pin the selected enabled proxy. Sticky sessions pin an explicitly selected proxy, or choose the enabled proxy with the lowest latency among proxies whose latest health state is healthy. Both rotation modes require an explicitly ordered pool of 2–20 enabled proxies, with at least two currently healthy. The initial route is the first healthy pool member; **Rotate** advances to the next healthy enabled member. Controlled rotation is manual. Auto-rotation sessions advance after completed requests only when no attempt returned HTTP 429; bulk login advances once after each round of up to three accounts with no 429. A 429 never rotates or triggers failover; it stops later bulk rounds, while requests already started in the current round may finish. Requests using a session cannot override its route. Closing a session prevents further use; active sessions block edits and deletion of every proxy in their pool.

## Request playground and security

The UI supports GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS; scalar query parameters, custom headers, JSON/form/text bodies, and a 1–60 second timeout. Responses are capped at 2 MiB. Redirects are returned but never followed. `Host` is derived from the URL and `Origin` is not added; custom `Host` and `Origin` headers are rejected.

Do not use this local agent as an unrestricted proxy. Configure only authorized test targets. The rate-limit monitor summarizes upstream attempt frequency, latency, error rate, HTTP 403/429 counts, known rate-limit scope, and parsed `Retry-After` values over a selected window. It stores only recognized scope labels (`ip`, `api_key`, `account`, `global`), never raw response headers. 429 retries are opt-in, limited to GET/HEAD/OPTIONS, capped at three retries and 30 seconds per wait, and use `Retry-After` or exponential backoff with jitter. Retries stay on the same route; a 429 never rotates proxies.

The local page receives a per-process authentication token and is served with `Cache-Control: no-store`. API calls require that token and a valid loopback `Host`; state-changing requests require a matching loopback `Origin`. Managed proxy credentials are not returned by any API response or persisted in browser storage.

## Local storage

SQLite is stored in `data/request_history.sqlite3` by default (`DATA_DIR` can change the directory). Request history contains request ID, method, target host, status, latency, error type, timestamp, proxy mode/ID, session ID, retry count, parsed `Retry-After` seconds, and recognized rate-limit scope only. Attempt-level 403/429 events are also recorded without raw headers. It omits URLs, query parameters, headers, request/response bodies, and credentials. Proxy configuration, session lifecycle and rotation counts, and health checks persist locally; passwords and usernames remain in the OS credential store.

Run focused tests with:

```sh
python3 -m unittest discover -s tests -v
```

## Current scope

Implemented: local authentication, destination and redirect restrictions, FastAPI/HTTPX request execution, SQLite request/session/proxy-health/rate-limit history, proxy CRUD, HTTP/HTTPS/SOCKS5 proxies, OS credential storage, direct/fixed/sticky/controlled-rotation/auto-rotation sessions, health checks, rate-limit monitoring, and opt-in bounded 429 retries. WebSockets, batch testing, and standalone packaging remain later phases.
