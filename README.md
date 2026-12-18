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
Positive-integer runtime limits can be overridden in `.env`; `.env.example` lists every setting and its default. `MAX_CONCURRENCY` configures both server request capacity and browser bulk-login groups. Request-size caps, health-check timeout and latency threshold, 429 wait cap, and bulk-login limits are also configurable.

## Proxy Manager

Create, edit, enable/disable, test, and delete HTTP, HTTPS, and SOCKS5 proxies. Health checks send a HEAD request to `/` on the hostname saved in the provider configuration section at the top of the bulk-login page; redirects are not followed. Any upstream HTTP response except proxy-authentication failure (407) indicates connectivity. Latency above the configured threshold (2 seconds by default) is `degraded`; connection errors, timeouts, and 407 are `unavailable`.

Proxy credentials are accepted through a native same-origin form. Frontend JavaScript does not read or echo credential fields. The local agent stores managed credentials only in a supported OS credential store and fails closed if one is unavailable; SQLite keeps only a credential reference. The proxy list and health history never return credentials.

One-off requests can use a managed proxy or direct connection; session requests use their immutable session route. A disabled managed proxy cannot execute requests or health checks. SOCKS5 support is provided by HTTPX's SOCKS extra.

## Bulk login
The default page (`/`) is the bulk-login page, with provider configuration at the top; the former standalone provider page is removed.
Rikvip provider configuration only stores `app_id`, `aff_id`, `version`, and hostname. Its bulk-login request body includes default `browser`, `os`, and `device` values (`chrome`, `Windows`, and `Computer`), derives `fg` as the MD5 hex digest of the username, and generates a fresh random MD5 hex `sign` for each request.

Bulk login checks up to the configured account limit (50 by default) of explicitly supplied test accounts against the configured provider's fixed HTTPS `/user/login.aspx` endpoint. The configured hostname must contain a `staging`, `stage`, `test`, `qa`, or `sandbox` label. Paste `username|password|provider` rows or upload CSV; the selected provider is used when a row omits its provider. Enter one proxy per line in the optional proxy list: a full HTTP, HTTPS, or SOCKS5 URL, `hostname:port` (HTTP without authentication), or `hostname:port:username:password` (HTTP); blank lines are ignored and an empty list uses a direct connection. The backend sends each group of up to the configured concurrency limit (3 by default) through one proxy URL, then advances to the next line. HTTP 429 is retried once on the same proxy only when `Retry-After` is within the configured wait cap; after a recovered 429, later rounds stay on that proxy. A persistent or uncapped 429 stops the run without proxy failover. `ProxyError`, `ConnectError`, and HTTP 407 retry through the next configured proxy; the run stops after all configured proxies fail. Each login remains a separate POST, and no proxy session or managed proxy configuration is required.

Account passwords remain in page memory and are displayed in the result table until results are cleared or the page closes; the account input remains populated after runs. Failed response data appears in the results table but is omitted from exports and SQLite. Proxy URLs remain in the textarea until cleared or the page closes. Neither is persisted in browser storage or SQLite; proxy URLs and credentials are not written to request history. Passwords and raw provider responses are omitted from CSV exports; SQLite records request metadata only.

## Sessions

Create direct, fixed-proxy, sticky, controlled-rotation, and auto-rotation sessions. Fixed sessions pin the selected enabled proxy. Sticky sessions pin an explicitly selected proxy, or choose the enabled proxy with the lowest latency among proxies whose latest health state is healthy. Both rotation modes require an explicitly ordered pool of 2–20 enabled proxies, with at least two currently healthy. The initial route is the first healthy pool member; **Rotate** advances to the next healthy enabled member. Controlled rotation is manual. Auto-rotation sessions advance after completed requests only when no attempt returned HTTP 429. A 429 never rotates or triggers failover. Requests using a session cannot override its route. Closing a session prevents further use; active sessions block edits and deletion of every proxy in their pool.

## Request playground and security

The UI supports GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS; scalar query parameters, custom headers, JSON/form/text bodies, and a 1–60 second timeout. Responses are capped at 2 MiB by default (`MAX_RESPONSE_BYTES`). Redirects are returned but never followed. `Host` is derived from the URL and `Origin` is not added; custom `Host` and `Origin` headers are rejected.

Do not use this local agent as an unrestricted proxy. Configure only authorized test targets. The rate-limit monitor summarizes upstream attempt frequency, latency, error rate, HTTP 403/429 counts, known rate-limit scope, and parsed `Retry-After` values over a selected window. It stores only recognized scope labels (`ip`, `api_key`, `account`, `global`), never raw response headers. Playground 429 retries are opt-in, limited to GET/HEAD/OPTIONS and three retries, and use `Retry-After` or exponential backoff with jitter. The per-wait cap defaults to 30 seconds (`MAX_RETRY_DELAY_SECONDS`). Retries stay on the same route; a 429 never rotates proxies.

The local page receives a per-process authentication token and is served with `Cache-Control: no-store`. API calls require that token and a valid loopback `Host`; state-changing requests require a matching loopback `Origin`. Managed proxy credentials are not returned by any API response or persisted in browser storage.

## Local storage

SQLite is stored in `data/request_history.sqlite3` by default (`DATA_DIR` can change the directory). Request history contains request ID, method, target host, status, latency, error type, timestamp, proxy mode/ID, session ID, retry count, parsed `Retry-After` seconds, and recognized rate-limit scope only. Attempt-level 403/429 events are also recorded without raw headers. It omits URLs, query parameters, headers, request/response bodies, and credentials. Proxy configuration, session lifecycle and rotation counts, and health checks persist locally; passwords and usernames remain in the OS credential store.

Run focused tests with:

```sh
python3 -m unittest discover -s tests -v
```

## Current scope

Implemented: local authentication, destination and redirect restrictions, FastAPI/HTTPX request execution, SQLite request/session/proxy-health/rate-limit history, proxy CRUD, HTTP/HTTPS/SOCKS5 proxies, bulk login with transient proxy-list rotation, OS credential storage, direct/fixed/sticky/controlled-rotation/auto-rotation sessions, health checks, rate-limit monitoring, and opt-in bounded 429 retries. WebSockets, batch testing, and standalone packaging remain later phases.
