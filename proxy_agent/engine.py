import base64
import json
import re
import time
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from .config import (
    MAX_API_REQUEST_BYTES,
    MAX_REQUEST_BODY_BYTES,
    MAX_REQUEST_HEADERS_BYTES,
    MAX_RESPONSE_BYTES,
)
from .security import ValidatedTarget


class RequestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    body_type: Literal["json", "form", "text"] = "json"
    body: Any = None
    timeout: float = Field(default=30, gt=0, le=60)
    max_retries: int = Field(default=0, ge=0, le=3)
    proxy_id: str | None = Field(default=None, min_length=1, max_length=64)
    session_id: str | None = Field(default=None, min_length=1, max_length=64)
    direct: bool = False


def validate_request_payload(payload):
    if payload.proxy_id and payload.direct:
        raise ValueError("Choose a managed proxy or a direct connection, not both.")
    if payload.session_id and (payload.proxy_id or payload.direct):
        raise ValueError("Session requests cannot override their pinned connection.")
    if payload.max_retries and payload.method not in {"GET", "HEAD", "OPTIONS"}:
        raise ValueError("429 retries are limited to GET, HEAD, and OPTIONS.")
    header_size = 0
    for name, value in payload.headers.items():
        if name.lower() in {"host", "origin"}:
            raise ValueError("Host and Origin are controlled by the request URL and agent.")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or "\r" in value or "\n" in value:
            raise ValueError("Request headers contain an invalid name or value.")
        header_size += len(name.encode("utf-8")) + len(value.encode("utf-8"))
    if header_size > MAX_REQUEST_HEADERS_BYTES:
        raise ValueError("Request headers exceed the size limit.")
    if any(
        value is not None and not isinstance(value, (str, int, float, bool))
        for value in payload.params.values()
    ):
        raise ValueError("Query parameter values must be scalar.")
    if payload.method in {"GET", "HEAD"} and payload.body not in (None, ""):
        raise ValueError(f"{payload.method} requests cannot include a body.")
    if payload.body_type == "form" and payload.body is not None:
        if not isinstance(payload.body, dict) or any(
            not isinstance(key, str) or not isinstance(value, (str, int, float, bool))
            for key, value in payload.body.items()
        ):
            raise ValueError("Form bodies must be an object with scalar values.")
    if payload.body_type == "text" and payload.body is not None and not isinstance(payload.body, str):
        raise ValueError("Text bodies must be strings.")
    if len(json.dumps(payload.model_dump(), ensure_ascii=False, default=str).encode("utf-8")) > MAX_API_REQUEST_BYTES:
        raise ValueError("Request exceeds the size limit.")
    if payload.body is not None:
        try:
            if payload.body_type == "json":
                body = json.dumps(payload.body, ensure_ascii=False).encode("utf-8")
            elif payload.body_type == "form":
                body = json.dumps(payload.body, ensure_ascii=False).encode("utf-8")
            else:
                body = payload.body.encode("utf-8")
        except (TypeError, ValueError, AttributeError) as error:
            raise ValueError("Request body is invalid.") from error
        if len(body) > MAX_REQUEST_BODY_BYTES:
            raise ValueError("Request body exceeds the size limit.")


def _safe_response_headers(headers):
    excluded = {"set-cookie", "set-cookie2", "proxy-authenticate"}
    return {
        name.lower(): value
        for name, value in headers.items()
        if name.lower() not in excluded
    }


def _response_body(raw_body, content_type, encoding):
    if not raw_body:
        return "", "utf-8"
    media_type = content_type.split(";", 1)[0].strip().lower()
    is_text = (
        media_type.startswith("text/")
        or media_type in {"application/json", "application/xml", "application/javascript", "application/x-www-form-urlencoded"}
        or media_type.endswith("+json")
        or media_type.endswith("+xml")
    )
    if is_text:
        return raw_body.decode(encoding or "utf-8", errors="replace"), "utf-8"
    try:
        return raw_body.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return base64.b64encode(raw_body).decode("ascii"), "base64"


def _empty_result(started_at, error, status_code=None, headers=None):
    return {
        "status_code": status_code,
        "latency_ms": round((time.perf_counter() - started_at) * 1000, 1),
        "headers": headers or {},
        "body": "",
        "body_encoding": "utf-8",
        "error": error,
    }


async def execute_request(
    payload: RequestPayload,
    target: ValidatedTarget,
    transport=None,
    proxy_url=None,
):
    validate_request_payload(payload)
    started_at = time.perf_counter()
    request_kwargs = {
        "params": {key: "" if value is None else str(value) for key, value in payload.params.items()},
        "headers": payload.headers,
        "timeout": payload.timeout,
        "follow_redirects": False,
    }
    if payload.body is not None:
        if payload.body_type == "json":
            body = payload.body
            if isinstance(body, str):
                try:
                    body = json.loads(body)
                except json.JSONDecodeError as error:
                    raise ValueError("JSON request body is invalid.") from error
            request_kwargs["json"] = body
        elif payload.body_type == "form":
            request_kwargs["data"] = {
                key: "" if value is None else str(value)
                for key, value in payload.body.items()
            }
        else:
            request_kwargs["content"] = payload.body.encode("utf-8")

    client_options = {
        "trust_env": False,
        "follow_redirects": False,
    }
    if transport is not None:
        client_options["transport"] = transport
    elif proxy_url:
        client_options["proxy"] = proxy_url

    try:
        async with httpx.AsyncClient(**client_options) as client:
            async with client.stream(payload.method, target.url, **request_kwargs) as response:
                response_headers = _safe_response_headers(response.headers)
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        return _empty_result(
                            started_at,
                            "response_too_large",
                            status_code=response.status_code,
                            headers=response_headers,
                        )
                    body.extend(chunk)
                response_body, body_encoding = _response_body(
                    bytes(body),
                    response.headers.get("content-type", ""),
                    response.encoding,
                )
                return {
                    "status_code": response.status_code,
                    "latency_ms": round((time.perf_counter() - started_at) * 1000, 1),
                    "headers": response_headers,
                    "body": response_body,
                    "body_encoding": body_encoding,
                    "error": None,
                }
    except httpx.TimeoutException:
        return _empty_result(started_at, "timeout")
    except httpx.RequestError as error:
        return _empty_result(started_at, type(error).__name__)
