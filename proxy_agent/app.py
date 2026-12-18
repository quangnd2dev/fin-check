import asyncio
import hashlib
import hmac
import html
import json
import math
import random
import re
import secrets
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, unquote, urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .config import (
    DB_PATH,
    DEGRADED_LATENCY_MS,
    HEALTH_CHECK_TIMEOUT,
    LOCAL_AUTH_TOKEN,
    MAX_API_REQUEST_BYTES,
    MAX_BULK_ERROR_MESSAGE_LENGTH,
    MAX_BULK_LOGIN_ACCOUNTS,
    MAX_BULK_PROXY_LINES,
    MAX_BULK_PROXY_LIST_LENGTH,
    MAX_CONCURRENCY,
    MAX_RETRY_DELAY_SECONDS,
    PORT,
    ROOT,
    VERSION,
)
from .credentials import (
    CredentialStoreUnavailable,
    OSKeyringCredentialStore,
    build_proxy_url,
    validate_proxy_host,
)
from .engine import RequestPayload, execute_request, validate_request_payload
from .security import (
    UnsafeDestination,
    canonical_hostname,
    is_allowed_local_host,
    is_allowed_local_origin,
    validate_request_url,
)
from .storage import PROVIDER_FIELDS, SQLiteStore  # ponytail: one field set for all providers; per-provider fields if one differs

STATIC_ROOT = ROOT / "static"
# Registry of supported providers -> form defaults. Add a provider by adding an entry.
PROVIDERS = {
    "rikvip": {"app_id": "rik.vip", "aff_id": "RIKVIP", "version": "2.241.3"},
}
PROXY_EDIT_FORM_PATH = re.compile(r"^/api/proxies/[^/]+/edit$")
BULK_LOGIN_TEST_HOST_PATTERN = re.compile(r"(?:^|[.-])(?:staging|stage|test|qa|sandbox)(?:[.-]|$)")


class ProxyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    protocol: str = Field(pattern=r"^(http|https|socks5)$")
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    enabled: bool = True


class SessionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="Test session", min_length=1, max_length=100)
    mode: str = Field(pattern=r"^(direct|fixed|sticky|rotation|auto_rotation)$")
    proxy_id: str | None = Field(default=None, min_length=1, max_length=64)
    proxy_ids: list[str] = Field(default_factory=list, max_length=20)


class BulkLoginAccount(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, max_length=64)
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=256)


class BulkLoginPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accounts: list[BulkLoginAccount] = Field(min_length=1, max_length=MAX_CONCURRENCY)
    proxy_list: str = Field(default="", max_length=MAX_BULK_PROXY_LIST_LENGTH)
    rotation_index: int = Field(default=0, ge=0, le=1_000_000)


def _parse_bulk_proxy_list(value):
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if len(lines) > MAX_BULK_PROXY_LINES:
        raise HTTPException(
            status_code=400,
            detail=f"Proxy list supports at most {MAX_BULK_PROXY_LINES} entries.",
        )

    proxy_urls = []
    for line in lines:
        try:
            if len(line) > 2048 or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in line):
                raise ValueError("Proxy URL contains invalid characters.")
            if "://" in line:
                parsed = urlsplit(line)
                protocol = parsed.scheme.lower()
                hostname = parsed.hostname
                port = parsed.port
                username = parsed.username
                password = parsed.password
                if (
                    protocol not in {"http", "https", "socks5"}
                    or not hostname
                    or port is None
                    or not 1 <= port <= 65535
                    or parsed.path not in {"", "/"}
                    or parsed.query
                    or parsed.fragment
                    or (username is None) != (password is None)
                ):
                    raise ValueError("Proxy URL is invalid.")

                host = validate_proxy_host(hostname)
                credentials = None
                if username is not None:
                    decoded_credentials = (
                        unquote(username, errors="strict"),
                        unquote(password, errors="strict"),
                    )
                    if not all(decoded_credentials):
                        raise ValueError("Proxy credentials are incomplete.")
                    credentials = decoded_credentials
            else:
                parts = line.split(":", 3)
                if len(parts) == 2:
                    hostname, raw_port = parts
                    credentials = None
                elif len(parts) == 4:
                    hostname, raw_port, username, password = parts
                    if not username or not password:
                        raise ValueError("Proxy credentials are incomplete.")
                    credentials = (username, password)
                else:
                    raise ValueError("Proxy entry must have two or four fields.")
                if (
                    not hostname
                    or not raw_port.isascii()
                    or not raw_port.isdigit()
                ):
                    raise ValueError("Proxy entry is incomplete.")
                protocol = "http"
                port = int(raw_port)
                if not 1 <= port <= 65535:
                    raise ValueError("Proxy port is invalid.")
                host = validate_proxy_host(hostname)
            proxy_urls.append(build_proxy_url(
                {"protocol": protocol, "host": host, "port": port},
                credentials,
            ))
        except (UnicodeError, ValueError) as error:
            raise HTTPException(
                status_code=400,
                detail="Invalid proxy entry. Use a full HTTP, HTTPS, or SOCKS5 URL, hostname:port, or hostname:port:username:password.",
            ) from error
    return proxy_urls


def _bulk_login_error_message(result, proxy_url, response_payload):
    error = result.get("error")
    if error:
        source = "Proxy" if proxy_url else "Target"
        return f"{source} request failed: {error}"

    status_code = result.get("status_code")
    source = "Proxy" if proxy_url and status_code == 407 else "Target"
    if result.get("body_encoding") == "base64":
        response_data = f"[base64-encoded response body]\n{result.get('body') or ''}"
    elif response_payload is not None:
        response_data = json.dumps(response_payload, ensure_ascii=False, indent=2)
    else:
        response_data = result.get("body") or ""

    if response_data:
        truncated = len(response_data) > MAX_BULK_ERROR_MESSAGE_LENGTH
        response_data = response_data[:MAX_BULK_ERROR_MESSAGE_LENGTH]
        if truncated:
            response_data += "\n...[truncated]"
        status = f" (HTTP {status_code})" if status_code is not None else ""
        return f"{source} response{status}:\n{response_data}"
    if status_code is not None:
        return f"{source} response: HTTP {status_code}"
    return f"{source} request failed."


def _is_bulk_proxy_failure(result):
    return (
        result.get("error") in {"ProxyError", "ConnectError"}
        or result.get("status_code") == 407
    )


def _validated_proxy_config(data):
    try:
        config = ProxyConfig.model_validate(data)
        name = config.name.strip()
        host = validate_proxy_host(config.host)
    except (ValidationError, ValueError) as error:
        raise HTTPException(status_code=400, detail="Invalid proxy configuration.") from error
    if not name:
        raise HTTPException(status_code=400, detail="Proxy name cannot be empty.")
    return {
        "name": name,
        "protocol": config.protocol,
        "host": host,
        "port": config.port,
        "enabled": config.enabled,
    }


def _credentials_from_form(form):
    username = form.get("username", "")
    password = form.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(status_code=400, detail="Invalid proxy credentials.")
    if len(username) > 1024 or len(password) > 4096:
        raise HTTPException(status_code=400, detail="Proxy credentials exceed the size limit.")
    if bool(username) != bool(password):
        raise HTTPException(status_code=400, detail="Enter both a username and password.")
    return (username, password) if username else None


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _retry_after_seconds(headers, now=None):
    value = next(
        (value for name, value in headers.items() if str(name).lower() == "retry-after"),
        None,
    )
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        return None
    value = value.strip()
    if re.fullmatch(r"[0-9]{1,9}", value):
        return min(int(value), 2_592_000)
    try:
        retry_at = parsedate_to_datetime(value)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        remaining = (retry_at - now).total_seconds()
    except (TypeError, ValueError, OverflowError):
        return None
    return min(max(0, math.ceil(remaining)), 2_592_000)


def _rate_limit_scope(headers, status_code):
    if status_code != 429:
        return None
    values = {
        str(name).lower(): str(value).strip().lower()
        for name, value in headers.items()
    }
    value = values.get("ratelimit-scope") or values.get("x-ratelimit-scope")
    if not value:
        return None
    normalized = re.sub(r"[^a-z0-9_-]", "", value)
    aliases = {
        "ip": "ip",
        "ip-based": "ip",
        "client-ip": "ip",
        "api-key": "api_key",
        "apikey": "api_key",
        "api_key": "api_key",
        "key": "api_key",
        "account": "account",
        "account-based": "account",
        "global": "global",
    }
    return aliases.get(normalized)


def _health_entry(proxy_id, result):
    status_code = result.get("status_code")
    latency_ms = float(result.get("latency_ms") or 0)
    error = result.get("error")
    if error or status_code is None:
        status = "unavailable"
    elif status_code == 407:
        status = "unavailable"
        error = "proxy_auth_required"
    elif latency_ms > DEGRADED_LATENCY_MS:
        status = "degraded"
    else:
        status = "healthy"
    return {
        "proxy_id": proxy_id,
        "status": status,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "error": error,
        "checked_at": _now(),
    }


class RequestLimiter:
    def __init__(self, limit):
        self.limit = limit
        self.active = 0
        self.lock = asyncio.Lock()

    async def acquire(self, count=1):
        async with self.lock:
            if count < 1 or count > self.limit or self.active + count > self.limit:
                return False
            self.active += count
            return True

    async def release(self, count=1):
        async with self.lock:
            self.active -= count


class RequestBodyLimitMiddleware:
    def __init__(self, app, max_body_size):
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or not scope.get("path", "").startswith("/api/")
            or scope.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}
        ):
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                content_length = int(raw_length)
            except ValueError:
                response = JSONResponse({"detail": "Invalid Content-Length."}, status_code=400)
                await response(scope, receive, send)
                return
            if content_length > self.max_body_size:
                response = JSONResponse({"detail": "Request body exceeds the size limit."}, status_code=413)
                await response(scope, receive, send)
                return

        buffered = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                size += len(message.get("body", b""))
                if size > self.max_body_size:
                    response = JSONResponse({"detail": "Request body exceeds the size limit."}, status_code=413)
                    await response(scope, receive, send)
                    return
                buffered.append(message)
                if not message.get("more_body", False):
                    break
            else:
                buffered.append(message)
                break

        async def replay():
            if buffered:
                return buffered.pop(0)
            return await receive()

        await self.app(scope, replay, send)


def create_app(history_store=None, request_executor=None, credential_store=None):
    store = history_store or SQLiteStore(DB_PATH)
    credential_store = credential_store or OSKeyringCredentialStore()

    @asynccontextmanager
    async def lifespan(app):
        app.state.history_store.initialize()
        app.state.request_limiter = RequestLimiter(MAX_CONCURRENCY)
        yield

    app = FastAPI(
        title="Proxy Testing Agent",
        version=VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.history_store = store
    app.state.credential_store = credential_store
    app.state.request_executor = request_executor or execute_request
    app.state.retry_sleeper = asyncio.sleep
    app.state.retry_jitter = random.uniform
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=MAX_API_REQUEST_BYTES)

    @app.middleware("http")
    async def protect_local_agent(request: Request, call_next):
        if not is_allowed_local_host(request.headers.get("host"), PORT):
            return JSONResponse({"detail": "Invalid local Host header."}, status_code=403)

        origin = request.headers.get("origin")
        if origin and not is_allowed_local_origin(origin, PORT):
            return JSONResponse({"detail": "Invalid local Origin header."}, status_code=403)

        is_api = request.url.path == "/api" or request.url.path.startswith("/api/")
        if is_api:
            if request.method not in {"GET", "HEAD"} and not is_allowed_local_origin(origin, PORT):
                return JSONResponse({"detail": "A matching local Origin header is required."}, status_code=403)
            content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            native_proxy_form = (
                request.method == "POST"
                and content_type == "application/x-www-form-urlencoded"
                and (
                    request.url.path in {"/api/proxies", "/api/providers"}
                    or PROXY_EDIT_FORM_PATH.fullmatch(request.url.path) is not None
                )
            )
            supplied_token = request.headers.get("x-local-auth-token", "")
            if not native_proxy_form and not hmac.compare_digest(supplied_token, LOCAL_AUTH_TOKEN):
                return JSONResponse({"detail": "Local authentication required."}, status_code=401)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if is_api or request.url.path in {"/", "/index.html", "/playground", "/bulk-login"}:
            response.headers["Cache-Control"] = "no-store"
        return response

    async def read_proxy_form(request):
        try:
            encoded = (await request.body()).decode("utf-8")
            pairs = parse_qsl(encoded, keep_blank_values=True, strict_parsing=True, max_num_fields=16)
        except (UnicodeDecodeError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid proxy form data.") from error
        form = {}
        for key, value in pairs:
            if key in form:
                raise HTTPException(status_code=400, detail="Duplicate proxy form fields are not allowed.")
            form[key] = value
        supplied_token = form.get("auth_token", "")
        if not hmac.compare_digest(supplied_token, LOCAL_AUTH_TOKEN):
            raise HTTPException(status_code=401, detail="Local authentication required.")
        return form

    def safe_proxy_record(proxy_id):
        for item in store.list_proxies():
            if item["id"] == proxy_id:
                return item
        return None

    @app.get("/")
    @app.get("/index.html")
    @app.get("/bulk-login")
    async def bulk_login_page(saved: str = ""):
        configured = {item["provider"]: item for item in store.list_providers()}
        provider_data, provider_items = {}, []
        for name, defaults in PROVIDERS.items():
            saved_config = configured.get(name) or {}
            provider_data[name] = {"hostname": saved_config.get("hostname", ""), **{
                field: saved_config.get(field) or defaults.get(field, "")
                for field in PROVIDER_FIELDS
            }}
            esc = lambda value: html.escape(str(value), quote=True)
            if saved_config:
                rows = "".join(
                    f"<dt>{label}</dt><dd>{esc(value)}</dd>"
                    for label, value in (
                        ("Hostname", saved_config["hostname"]),
                        *((field, provider_data[name][field]) for field in PROVIDER_FIELDS),
                        ("Updated", saved_config["updated_at"]),
                    )
                )
                provider_items.append(
                    f'<details class="provider-item"><summary><strong>{esc(name)}</strong>'
                    f'<span class="count-badge">{esc(saved_config["hostname"])}</span></summary>'
                    f'<dl>{rows}</dl><button class="button button-quiet" type="button" data-open="{esc(name)}">Edit</button></details>'
                )
            else:
                provider_items.append(
                    f'<div class="provider-item"><div class="provider-row"><strong>{esc(name)}</strong>'
                    f'<span class="count-badge">Not configured</span>'
                    f'<button class="button button-quiet" type="button" data-open="{esc(name)}">Configure</button></div></div>'
                )

        configured_names = [name for name in PROVIDERS if name in configured]
        provider_options = "".join(
            f'<option value="{html.escape(name, quote=True)}">{html.escape(name)}</option>'
            for name in configured_names
        )
        if not provider_options:
            provider_options = '<option value="" disabled selected>No configured providers</option>'
        config_provider_options = "".join(
            f'<option value="{html.escape(name, quote=True)}">{html.escape(name)}</option>'
            for name in PROVIDERS
        )
        source = (STATIC_ROOT / "bulk-login.html").read_text(encoding="utf-8")
        replacements = {
            "__LOCAL_AUTH_TOKEN__": LOCAL_AUTH_TOKEN,
            "__MAX_BULK_LOGIN_ACCOUNTS__": str(MAX_BULK_LOGIN_ACCOUNTS),
            "__MAX_CONCURRENCY__": str(MAX_CONCURRENCY),
            "__PROVIDER_OPTIONS__": provider_options,
            "__PROVIDER_CONFIG_OPTIONS__": config_provider_options,
            "__PROVIDER_CONFIG_ITEMS__": "".join(provider_items),
            "__PROVIDER_CONFIG_DATA__": json.dumps(provider_data).replace("<", "\\u003c"),
            "__PROVIDER_FLASH__": "Saved." if saved == "1" else "",
        }
        for key, value in replacements.items():
            source = source.replace(key, value)
        return HTMLResponse(source, headers={"Cache-Control": "no-store"})

    @app.post("/api/providers")
    async def provider_save(request: Request):
        form = await read_proxy_form(request)
        provider = form.get("provider", "")
        if provider not in PROVIDERS:
            raise HTTPException(status_code=400, detail="Unknown provider.")
        try:
            hostname = canonical_hostname(form.get("hostname", ""))
        except UnsafeDestination as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        extras = {name: form.get(name, "").strip() for name in PROVIDER_FIELDS}
        if not all(extras.values()) or any(len(value) > 4096 for value in extras.values()):
            raise HTTPException(status_code=400, detail="All fields are required (max 4096 characters).")
        store.save_provider(provider, hostname, _now(), **extras)
        return RedirectResponse("/?saved=1", status_code=303)

    def advance_session_rotation(session_id):
        session = store.get_session(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found.")
        if session["ended_at"] is not None:
            raise HTTPException(status_code=409, detail="Session is closed.")
        if session["mode"] not in {"rotation", "auto_rotation"}:
            raise HTTPException(status_code=409, detail="Only rotation sessions can rotate.")
        pool = session["proxy_pool"]
        current_index = next(
            (index for index, proxy in enumerate(pool) if proxy["id"] == session["proxy_id"]),
            None,
        )
        if current_index is None:
            raise HTTPException(status_code=409, detail="Session's current proxy is unavailable.")
        proxies_by_id = {item["id"]: item for item in store.list_proxies()}
        selected = None
        for offset in range(1, len(pool)):
            candidate = pool[(current_index + offset) % len(pool)]
            proxy = proxies_by_id.get(candidate["id"])
            if proxy and proxy["enabled"] and proxy["health_status"] == "healthy":
                selected = proxy
                break
        if selected is None:
            raise HTTPException(status_code=409, detail="No other healthy enabled proxy is available in this rotation plan.")
        updated = store.rotate_session(
            session_id,
            session["proxy_id"],
            selected["id"],
            selected["name"],
        )
        if not updated:
            raise HTTPException(status_code=409, detail="Session changed or closed; refresh before rotating again.")
        return store.get_session(session_id)

    @app.post("/api/bulk-login")
    async def bulk_login(request: Request):
        try:
            values = await request.json()
        except (UnicodeDecodeError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid bulk-login request.") from error
        try:
            payload = BulkLoginPayload.model_validate(values)
        except ValidationError as error:
            raise HTTPException(status_code=400, detail="Invalid bulk-login request.") from error

        proxy_urls = _parse_bulk_proxy_list(payload.proxy_list)
        proxy_index = payload.rotation_index % len(proxy_urls) if proxy_urls else 0
        proxy_mode = "bulk_list" if proxy_urls else "direct"

        jobs = []
        for account in payload.accounts:
            username = account.username.strip()
            provider_name = account.provider.strip().lower()
            if not username:
                raise HTTPException(status_code=400, detail="Username cannot be empty.")
            if provider_name not in PROVIDERS:
                raise HTTPException(status_code=400, detail="Unknown provider.")
            provider_config = store.get_provider(provider_name)
            if provider_config is None or not all(provider_config.get(field) for field in PROVIDER_FIELDS):
                raise HTTPException(status_code=409, detail="Configure this provider before bulk login.")
            if not BULK_LOGIN_TEST_HOST_PATTERN.search(provider_config["hostname"]):
                raise HTTPException(status_code=409, detail="Bulk login requires a staging/test hostname.")

            login_url = f"https://{provider_config['hostname']}/user/login.aspx"
            try:
                target = validate_request_url(login_url)
            except UnsafeDestination as error:
                raise HTTPException(status_code=403, detail="Configured target is not permitted.") from error

            request_body = {
                "username": username,
                "password": account.password,
                **{field: provider_config[field] for field in PROVIDER_FIELDS},
            }
            if provider_name == "rikvip":
                request_body.update({
                    "browser": "chrome",
                    "os": "Windows",
                    "device": "Computer",
                })
                request_body["fg"] = hashlib.md5(
                    username.encode("utf-8"), usedforsecurity=False,
                ).hexdigest()
                request_body["sign"] = hashlib.md5(
                    secrets.token_bytes(16), usedforsecurity=False,
                ).hexdigest()
            request_payload = RequestPayload(
                url=login_url,
                method="POST",
                headers={"Accept": "application/json"},
                body_type="json",
                body=request_body,
                timeout=30,
                max_retries=0,
            )
            try:
                validate_request_payload(request_payload)
            except ValueError as error:
                raise HTTPException(status_code=400, detail="Bulk-login request exceeds the size limit.") from error
            jobs.append((request_payload, target))

        limiter = request.app.state.request_limiter
        if not await limiter.acquire(len(jobs)):
            raise HTTPException(status_code=429, detail="Request concurrency limit reached.")

        results = [None] * len(jobs)
        result_proxy_urls = [""] * len(jobs)
        attempt_counts = [0] * len(jobs)
        total_latencies = [0.0] * len(jobs)
        rate_limit_events_by_job = [[] for _ in jobs]
        request_ids = [uuid.uuid4().hex for _ in jobs]
        stop_reason = None
        rate_limited_proxy_index = None
        last_proxy_index = proxy_index
        proxy_attempt_limit = len(proxy_urls) or 1

        def next_attempt_payload(payload):
            if "sign" not in payload.body:
                return payload
            return payload.model_copy(update={
                "body": {
                    **payload.body,
                    "sign": hashlib.md5(
                        secrets.token_bytes(16), usedforsecurity=False,
                    ).hexdigest(),
                },
            })

        def rate_limit_event(job_index, result, attempt_number):
            response_headers = result.get("headers") or {}
            return {
                "request_id": request_ids[job_index],
                "attempt_number": attempt_number,
                "target_host": jobs[job_index][1].hostname,
                "status_code": 429,
                "latency_ms": result["latency_ms"],
                "retry_after_seconds": _retry_after_seconds(response_headers),
                "rate_limit_scope": _rate_limit_scope(response_headers, 429),
                "created_at": _now(),
            }

        async def execute_on_proxy(job_index, selected_proxy_index):
            request_payload, target = jobs[job_index]
            selected_proxy_url = (
                proxy_urls[selected_proxy_index] if proxy_urls else ""
            )
            first_attempt_number = attempt_counts[job_index] + 1
            payload_for_attempt = (
                request_payload
                if first_attempt_number == 1
                else next_attempt_payload(request_payload)
            )
            result = await request.app.state.request_executor(
                payload_for_attempt, target, proxy_url=selected_proxy_url,
            )
            attempt_results = [result]
            events = []
            saw_rate_limit = result.get("status_code") == 429
            stop_for_rate_limit = False
            if saw_rate_limit:
                retry_after_seconds = _retry_after_seconds(result.get("headers") or {})
                events.append(rate_limit_event(
                    job_index, result, first_attempt_number,
                ))
                if (
                    retry_after_seconds is None
                    or retry_after_seconds > MAX_RETRY_DELAY_SECONDS
                ):
                    return result, attempt_results, events, True, True

                await request.app.state.retry_sleeper(retry_after_seconds)
                result = await request.app.state.request_executor(
                    next_attempt_payload(request_payload),
                    target,
                    proxy_url=selected_proxy_url,
                )
                attempt_results.append(result)
                if result.get("status_code") == 429:
                    events.append(rate_limit_event(
                        job_index, result, first_attempt_number + 1,
                    ))
                    stop_for_rate_limit = True
            return (
                result,
                attempt_results,
                events,
                saw_rate_limit,
                stop_for_rate_limit,
            )

        try:
            pending = list(range(len(jobs)))
            for proxy_offset in range(proxy_attempt_limit):
                current_proxy_index = (
                    (proxy_index + proxy_offset) % len(proxy_urls)
                    if proxy_urls else 0
                )
                last_proxy_index = current_proxy_index
                current_proxy_url = (
                    proxy_urls[current_proxy_index] if proxy_urls else ""
                )
                outcomes = await asyncio.gather(*(
                    execute_on_proxy(job_index, current_proxy_index)
                    for job_index in pending
                ))

                next_pending = []
                rate_limited_this_round = False
                proxies_exhausted_this_round = False
                for job_index, outcome in zip(pending, outcomes):
                    (
                        result,
                        attempt_results,
                        events,
                        saw_rate_limit,
                        stop_for_rate_limit,
                    ) = outcome
                    results[job_index] = result
                    result_proxy_urls[job_index] = current_proxy_url
                    attempt_counts[job_index] += len(attempt_results)
                    total_latencies[job_index] += sum(
                        attempt["latency_ms"] for attempt in attempt_results
                    )
                    rate_limit_events_by_job[job_index].extend(events)
                    if saw_rate_limit:
                        rate_limited_proxy_index = current_proxy_index

                    if stop_for_rate_limit or (
                        proxy_urls
                        and saw_rate_limit
                        and _is_bulk_proxy_failure(result)
                    ):
                        rate_limited_this_round = True
                        rate_limited_proxy_index = current_proxy_index
                    elif proxy_urls and _is_bulk_proxy_failure(result):
                        if proxy_offset + 1 < len(proxy_urls):
                            next_pending.append(job_index)
                        else:
                            proxies_exhausted_this_round = True

                if rate_limited_this_round:
                    stop_reason = "rate_limited"
                    break
                if proxies_exhausted_this_round:
                    stop_reason = "proxies_exhausted"
                    break

                pending = next_pending
                if not pending:
                    break
        finally:
            await limiter.release(len(jobs))

        items = []
        for job_index, ((request_payload, target), result) in enumerate(zip(jobs, results)):
            response_headers = result.get("headers") or {}
            status_code = result.get("status_code")
            retry_after_seconds = _retry_after_seconds(response_headers)
            rate_limit_scope = _rate_limit_scope(response_headers, status_code)
            created_at = _now()
            rate_limit_events = rate_limit_events_by_job[job_index]
            if retry_after_seconds is None and rate_limit_events:
                retry_after_seconds = rate_limit_events[-1]["retry_after_seconds"]
            if status_code == 403:
                rate_limit_events.append({
                    "request_id": request_ids[job_index],
                    "attempt_number": attempt_counts[job_index],
                    "target_host": target.hostname,
                    "status_code": 403,
                    "latency_ms": result["latency_ms"],
                    "retry_after_seconds": retry_after_seconds,
                    "rate_limit_scope": None,
                    "created_at": created_at,
                })
            request.app.state.history_store.record({
                "request_id": request_ids[job_index],
                "method": "POST",
                "target_host": target.hostname,
                "status_code": status_code,
                "latency_ms": total_latencies[job_index],
                "error": result.get("error"),
                "created_at": created_at,
                "proxy_id": None,
                "proxy_mode": proxy_mode,
                "session_id": None,
                "retry_after_seconds": retry_after_seconds,
                "rate_limit_scope": rate_limit_scope,
                "retry_count": attempt_counts[job_index] - 1,
            }, rate_limit_events)

            response_payload = None
            if result.get("body_encoding") != "base64":
                try:
                    response_payload = json.loads(result.get("body") or "")
                except (TypeError, ValueError):
                    pass
            code = response_payload.get("code") if isinstance(response_payload, dict) else None
            try:
                code_is_success = not isinstance(code, bool) and float(code) == 200
            except (TypeError, ValueError, OverflowError):
                code_is_success = False
            is_success = (
                isinstance(status_code, int)
                and 200 <= status_code < 300
                and result.get("error") is None
                and isinstance(response_payload, dict)
                and response_payload.get("status") == "OK"
                and code_is_success
            )

            balance = None
            data = response_payload.get("data") if isinstance(response_payload, dict) else None
            if is_success and isinstance(data, list) and data and isinstance(data[0], dict):
                value = data[0].get("main_balance")
                if isinstance(value, str) and value.strip():
                    try:
                        if math.isfinite(float(value)):
                            balance = value.strip()
                    except (ValueError, OverflowError):
                        pass
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    try:
                        if math.isfinite(float(value)):
                            balance = str(value)
                    except (ValueError, OverflowError):
                        pass

            items.append({
                "status": "success" if is_success else ("error" if status_code is None or result.get("error") else "failure"),
                "http_status": status_code,
                "balance": balance,
                "error_message": None if is_success else _bulk_login_error_message(
                    result, result_proxy_urls[job_index], response_payload,
                ),
            })

        if not proxy_urls:
            next_rotation_index = 0
        elif rate_limited_proxy_index is not None:
            next_rotation_index = rate_limited_proxy_index
        else:
            next_rotation_index = (last_proxy_index + 1) % len(proxy_urls)
        return {
            "items": items,
            "next_rotation_index": next_rotation_index,
            "stop": stop_reason is not None,
            "stop_reason": stop_reason,
        }

    @app.get("/playground")
    async def playground():
        source = (STATIC_ROOT / "playground.html").read_text(encoding="utf-8")
        options = "".join(
            f'<option value="{html.escape(item["provider"], quote=True)}">{html.escape(item["provider"])} ({html.escape(item["hostname"])})</option>'
            for item in store.list_providers()
        )
        source = source.replace("__PROVIDER_OPTIONS__", options)
        source = source.replace("__LOCAL_AUTH_TOKEN__", LOCAL_AUTH_TOKEN)
        return HTMLResponse(source, headers={"Cache-Control": "no-store"})

    @app.get("/bulk-login.js")
    async def bulk_login_js():
        return FileResponse(STATIC_ROOT / "bulk-login.js", media_type="text/javascript")

    @app.get("/app.js")
    async def app_js():
        return FileResponse(STATIC_ROOT / "app.js", media_type="text/javascript")

    @app.get("/styles.css")
    async def styles_css():
        return FileResponse(STATIC_ROOT / "styles.css", media_type="text/css")

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "version": VERSION}

    @app.get("/api/proxies")
    async def proxy_list():
        return {"items": store.list_proxies()}

    @app.post("/api/proxies")
    async def proxy_create(request: Request):
        form = await read_proxy_form(request)
        proxy_config = _validated_proxy_config({
            "name": form.get("name", ""),
            "protocol": form.get("protocol", ""),
            "host": form.get("host", ""),
            "port": form.get("port", ""),
            "enabled": str(form.get("enabled", "1")).lower() in {"1", "true", "on"},
        })
        credentials = _credentials_from_form(form)
        proxy_id = uuid.uuid4().hex
        timestamp = _now()
        credential_ref = proxy_id if credentials else None
        if credentials:
            try:
                credential_store.set_credentials(credential_ref, *credentials)
            except CredentialStoreUnavailable as error:
                raise HTTPException(status_code=503, detail=str(error)) from error
        try:
            store.create_proxy({
                "id": proxy_id,
                **proxy_config,
                "credential_ref": credential_ref,
                "created_at": timestamp,
                "updated_at": timestamp,
            })
        except sqlite3.Error as error:
            if credential_ref:
                try:
                    credential_store.delete_credentials(credential_ref)
                except CredentialStoreUnavailable:
                    pass
            raise HTTPException(status_code=503, detail="Could not save proxy configuration.") from error
        return RedirectResponse(f"/playground?proxy_result=created&proxy_id={proxy_id}", status_code=303)

    @app.put("/api/proxies/{proxy_id}")
    async def proxy_update(proxy_id: str, payload: ProxyConfig):
        existing = store.get_proxy_for_use(proxy_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        if store.active_sessions_for_proxy(proxy_id):
            raise HTTPException(status_code=409, detail="Close active sessions using this proxy before editing it.")
        proxy_config = _validated_proxy_config(payload.model_dump())
        updated = store.update_proxy(
            proxy_id,
            **proxy_config,
            credential_ref=existing["credential_ref"],
            updated_at=_now(),
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        return safe_proxy_record(proxy_id)

    @app.post("/api/proxies/{proxy_id}/edit")
    async def proxy_edit_form(proxy_id: str, request: Request):
        form = await read_proxy_form(request)
        existing = store.get_proxy_for_use(proxy_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        if store.active_sessions_for_proxy(proxy_id):
            raise HTTPException(status_code=409, detail="Close active sessions using this proxy before editing it.")
        proxy_config = _validated_proxy_config({
            "name": form.get("name", ""),
            "protocol": form.get("protocol", ""),
            "host": form.get("host", ""),
            "port": form.get("port", ""),
            "enabled": str(form.get("enabled", "")).lower() in {"1", "true", "on"},
        })
        credentials = _credentials_from_form(form)
        remove_credentials = form.get("remove_credentials") == "1"
        if credentials and remove_credentials:
            raise HTTPException(status_code=400, detail="Choose new credentials or remove saved credentials.")

        credential_ref = existing["credential_ref"]
        if credentials:
            credential_ref = credential_ref or proxy_id
            try:
                credential_store.set_credentials(credential_ref, *credentials)
            except CredentialStoreUnavailable as error:
                raise HTTPException(status_code=503, detail=str(error)) from error
        elif remove_credentials:
            credential_ref = None

        updated = store.update_proxy(
            proxy_id,
            **proxy_config,
            credential_ref=credential_ref,
            updated_at=_now(),
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        if remove_credentials and existing["credential_ref"]:
            try:
                credential_store.delete_credentials(existing["credential_ref"])
            except CredentialStoreUnavailable:
                return RedirectResponse(
                    f"/playground?proxy_result=credential_cleanup_failed&proxy_id={proxy_id}",
                    status_code=303,
                )
        return RedirectResponse(f"/playground?proxy_result=updated&proxy_id={proxy_id}", status_code=303)

    @app.delete("/api/proxies/{proxy_id}")
    async def proxy_delete(proxy_id: str):
        existing = store.get_proxy_for_use(proxy_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        if store.active_sessions_for_proxy(proxy_id):
            raise HTTPException(status_code=409, detail="Close active sessions using this proxy before deleting it.")
        deleted = store.delete_proxy(proxy_id)
        if existing["credential_ref"]:
            try:
                credential_store.delete_credentials(existing["credential_ref"])
            except CredentialStoreUnavailable as error:
                raise HTTPException(
                    status_code=503,
                    detail="Proxy was deleted, but its OS credential could not be removed.",
                ) from error
        return {"deleted": deleted}

    @app.post("/api/proxies/{proxy_id}/health-check")
    async def proxy_health_check(proxy_id: str, request: Request, provider: str = ""):
        proxy = store.get_proxy_for_use(proxy_id)
        if proxy is None:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        if not proxy["enabled"]:
            raise HTTPException(status_code=409, detail="Disabled proxies cannot be health-checked.")
        provider_config = store.get_provider(provider)
        if provider_config is None:
            raise HTTPException(status_code=409, detail="Choose a configured provider before running health checks.")
        try:
            target = validate_request_url(f"https://{provider_config['hostname']}/")
        except UnsafeDestination as error:
            raise HTTPException(status_code=403, detail="Configured health-check target is not permitted.") from error

        try:
            credentials = (
                credential_store.get_credentials(proxy["credential_ref"])
                if proxy["credential_ref"]
                else None
            )
            proxy_url = build_proxy_url(proxy, credentials)
        except CredentialStoreUnavailable:
            entry = store.record_proxy_health({
                "proxy_id": proxy_id,
                "status": "unavailable",
                "status_code": None,
                "latency_ms": 0.0,
                "error": "credential_store_unavailable",
                "checked_at": _now(),
            })
            return entry

        limiter = request.app.state.request_limiter
        if not await limiter.acquire():
            raise HTTPException(status_code=429, detail="Request concurrency limit reached.")
        payload = RequestPayload(
            url=target.url,
            method="HEAD",
            timeout=HEALTH_CHECK_TIMEOUT,
            proxy_id=proxy_id,
        )
        try:
            result = await request.app.state.request_executor(payload, target, proxy_url=proxy_url)
        finally:
            await limiter.release()
        return store.record_proxy_health(_health_entry(proxy_id, result))

    @app.get("/api/proxies/{proxy_id}/health-checks")
    async def proxy_health_history(
        proxy_id: str,
        request: Request,
        limit: int = Query(default=50, ge=1, le=100),
    ):
        if store.get_proxy_for_use(proxy_id) is None:
            raise HTTPException(status_code=404, detail="Proxy not found.")
        return {"items": store.list_proxy_health(proxy_id, limit=limit)}

    @app.post("/api/sessions")
    async def session_create(payload: SessionConfig):
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Session name cannot be empty.")

        proxy = None
        proxy_id = payload.proxy_id
        proxy_pool = []
        proxies = store.list_proxies()
        proxies_by_id = {item["id"]: item for item in proxies}
        if payload.mode == "direct":
            if proxy_id or payload.proxy_ids:
                raise HTTPException(status_code=400, detail="Direct sessions cannot select proxies.")
        elif payload.mode == "fixed":
            if payload.proxy_ids:
                raise HTTPException(status_code=400, detail="Fixed sessions accept one proxy.")
            if not proxy_id:
                raise HTTPException(status_code=400, detail="Fixed sessions require a proxy.")
        elif payload.mode == "sticky":
            if payload.proxy_ids:
                raise HTTPException(status_code=400, detail="Sticky sessions accept one proxy.")
            if not proxy_id:
                candidates = [
                    item for item in proxies
                    if item["enabled"] and item["health_status"] == "healthy"
                ]
                if not candidates:
                    raise HTTPException(status_code=409, detail="Sticky auto-selection requires a healthy enabled proxy.")
                proxy = min(
                    candidates,
                    key=lambda item: (
                        float("inf") if item["health_latency_ms"] is None else item["health_latency_ms"],
                        item["id"],
                    ),
                )
                proxy_id = proxy["id"]
        else:
            if proxy_id:
                raise HTTPException(status_code=400, detail="Rotation sessions use a proxy pool, not proxy_id.")
            if (
                len(payload.proxy_ids) < 2
                or len(set(payload.proxy_ids)) != len(payload.proxy_ids)
                or any(not item or len(item) > 64 for item in payload.proxy_ids)
            ):
                raise HTTPException(status_code=400, detail="Rotation sessions require 2–20 distinct proxy IDs.")
            for selected_id in payload.proxy_ids:
                selected = proxies_by_id.get(selected_id)
                if selected is None:
                    raise HTTPException(status_code=404, detail="A proxy in the rotation plan was not found.")
                if not selected["enabled"]:
                    raise HTTPException(status_code=409, detail="All proxies in the rotation plan must be enabled.")
                proxy_pool.append({"id": selected_id, "name": selected["name"]})
            healthy = [
                proxies_by_id[item["id"]] for item in proxy_pool
                if proxies_by_id[item["id"]]["health_status"] == "healthy"
            ]
            if len(healthy) < 2:
                raise HTTPException(status_code=409, detail="Rotation requires at least two healthy enabled proxies.")
            proxy = next(proxies_by_id[item["id"]] for item in proxy_pool
                         if proxies_by_id[item["id"]]["health_status"] == "healthy")
            proxy_id = proxy["id"]

        if proxy_id:
            if proxy is None:
                proxy = proxies_by_id.get(proxy_id) or store.get_proxy_for_use(proxy_id)
            if proxy is None:
                raise HTTPException(status_code=404, detail="Proxy not found.")
            if not proxy["enabled"]:
                raise HTTPException(status_code=409, detail="Disabled proxies cannot be assigned to a session.")

        session_id = uuid.uuid4().hex
        store.create_session({
            "id": session_id,
            "name": name,
            "mode": payload.mode,
            "proxy_id": proxy_id,
            "proxy_name": proxy["name"] if proxy else None,
            "proxy_pool": proxy_pool,
            "started_at": _now(),
        })
        return store.get_session(session_id)

    @app.get("/api/sessions")
    async def session_list(
        limit: int = Query(default=50, ge=1, le=100),
        active_only: bool = False,
    ):
        return {"items": store.list_sessions(limit=limit, active_only=active_only)}

    @app.get("/api/sessions/{session_id}")
    async def session_detail(session_id: str):
        session = store.get_session(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found.")
        return session

    @app.delete("/api/sessions/{session_id}")
    async def session_close(session_id: str):
        session = store.get_session(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found.")
        store.close_session(session_id, _now())
        return store.get_session(session_id)

    @app.post("/api/sessions/{session_id}/rotate")
    async def session_rotate(session_id: str):
        return advance_session_rotation(session_id)

    @app.post("/api/request")
    async def run_request(payload: RequestPayload, request: Request):
        try:
            validate_request_payload(payload)
            target = validate_request_url(payload.url)
        except UnsafeDestination as error:
            raise HTTPException(status_code=403, detail="Target is not permitted.") from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

        proxy_url = ""
        proxy_id = payload.proxy_id
        proxy_mode = "managed" if proxy_id else "direct"
        session = None
        if payload.session_id:
            session = store.get_session(payload.session_id)
            if session is None:
                raise HTTPException(status_code=404, detail="Session not found.")
            if session["ended_at"] is not None:
                raise HTTPException(status_code=409, detail="Session is closed.")
            if session["mode"] == "direct":
                proxy_id = None
                proxy_mode = "direct"
            else:
                proxy_id = session["proxy_id"]
                proxy_mode = session["mode"]
                if not proxy_id:
                    raise HTTPException(status_code=409, detail="Session proxy is unavailable.")
        if proxy_id:
            proxy = store.get_proxy_for_use(proxy_id)
            if proxy is None:
                raise HTTPException(status_code=409, detail="Session proxy is unavailable.")
            if not proxy["enabled"]:
                raise HTTPException(status_code=409, detail="Selected proxy is disabled.")
            try:
                credentials = (
                    credential_store.get_credentials(proxy["credential_ref"])
                    if proxy["credential_ref"]
                    else None
                )
                proxy_url = build_proxy_url(proxy, credentials)
            except CredentialStoreUnavailable as error:
                raise HTTPException(status_code=503, detail=str(error)) from error

        limiter = request.app.state.request_limiter
        request_id = uuid.uuid4().hex
        created_at = _now()
        result = None
        completed_attempts = 0
        rate_limit_events = []
        for attempt_number in range(1, payload.max_retries + 2):
            if not await limiter.acquire():
                if result is None:
                    raise HTTPException(status_code=429, detail="Request concurrency limit reached.")
                break
            try:
                result = await request.app.state.request_executor(payload, target, proxy_url=proxy_url)
            finally:
                await limiter.release()
            completed_attempts += 1

            attempt_headers = result.get("headers") or {}
            attempt_status = result["status_code"]
            attempt_retry_after = _retry_after_seconds(attempt_headers)
            attempt_scope = _rate_limit_scope(attempt_headers, attempt_status)
            attempt_created_at = _now()
            if attempt_status in {403, 429}:
                rate_limit_events.append({
                    "request_id": request_id,
                    "attempt_number": attempt_number,
                    "target_host": target.hostname,
                    "status_code": attempt_status,
                    "latency_ms": result["latency_ms"],
                    "retry_after_seconds": attempt_retry_after,
                    "rate_limit_scope": attempt_scope,
                    "created_at": attempt_created_at,
                })
            if attempt_status != 429 or attempt_number > payload.max_retries:
                break

            backoff_cap = min(MAX_RETRY_DELAY_SECONDS, 2 ** (attempt_number - 1))
            jitter_delay = request.app.state.retry_jitter(0, backoff_cap)
            delay = max(attempt_retry_after or 0, jitter_delay)
            if delay > MAX_RETRY_DELAY_SECONDS:
                break
            await request.app.state.retry_sleeper(delay)

        response_headers = result.get("headers") or {}
        retry_after_seconds = _retry_after_seconds(response_headers)
        rate_limit_scope = _rate_limit_scope(response_headers, result["status_code"])
        retry_count = completed_attempts - 1
        entry = {
            "request_id": request_id,
            "method": payload.method,
            "target_host": target.hostname,
            "status_code": result["status_code"],
            "latency_ms": result["latency_ms"],
            "error": result["error"],
            "created_at": created_at,
            "proxy_id": proxy_id,
            "proxy_mode": proxy_mode,
            "session_id": payload.session_id,
            "retry_after_seconds": retry_after_seconds,
            "rate_limit_scope": rate_limit_scope,
            "retry_count": retry_count,
        }
        request.app.state.history_store.record(entry, rate_limit_events)
        response = {
            **entry,
            **{key: result[key] for key in ("headers", "body", "body_encoding")},
        }
        if session is not None and session["mode"] == "auto_rotation":
            if any(event["status_code"] == 429 for event in rate_limit_events):
                response["session_rotation_skipped"] = "http_429"
            else:
                try:
                    updated_session = advance_session_rotation(session["id"])
                    response["session_rotated_to"] = updated_session["proxy_name"]
                except HTTPException as error:
                    response["session_rotation_error"] = error.detail
        return response

    @app.get("/api/rate-limits")
    async def rate_limit_summary(
        window_seconds: int = Query(default=3600, ge=60, le=604800),
    ):
        since = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat(
            timespec="milliseconds"
        )
        return store.rate_limit_summary(since, window_seconds)

    @app.get("/api/history")
    async def history_list(
        request: Request,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ):
        items = request.app.state.history_store.list(limit=limit, offset=offset)
        return {"items": items, "limit": limit, "offset": offset}

    @app.get("/api/history/{request_id}")
    async def history_detail(request_id: str, request: Request):
        item = request.app.state.history_store.get(request_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Request history entry not found.")
        return item

    @app.delete("/api/history")
    async def history_clear(request: Request):
        return {"deleted": request.app.state.history_store.clear()}

    return app


app = create_app()
