import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import ALLOWED_PRIVATE_TARGETS, PORT, STAGING_API_HOST


class UnsafeDestination(ValueError):
    """Raised when a target is outside the configured destination policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    hostname: str
    scheme: str
    port: int


def canonical_hostname(value):
    if not isinstance(value, str):
        raise UnsafeDestination("Target hostname is invalid.")
    candidate = value.strip()
    if not candidate or "://" in candidate:
        raise UnsafeDestination("Target hostname is invalid.")
    if candidate.count(":") > 1 and not candidate.startswith("["):
        candidate = f"[{candidate}]"
    try:
        parsed = urlsplit("//" + candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise UnsafeDestination("Target hostname is invalid.") from error
    if (
        not hostname
        or port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise UnsafeDestination("Configure a hostname only, without a port or path.")
    try:
        hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as error:
        raise UnsafeDestination("Target hostname is invalid.") from error
    if not hostname:
        raise UnsafeDestination("Target hostname is invalid.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if not re.fullmatch(rf"{label}(?:\.{label})*", hostname):
            raise UnsafeDestination("Target hostname is invalid.")
    return hostname


def _resolve_target_addresses(hostname, port, resolver=None, allowed_private_hosts=None):
    resolver = resolver or socket.getaddrinfo
    if allowed_private_hosts is None:
        allowed_private_hosts = ALLOWED_PRIVATE_TARGETS
    allowed = {canonical_hostname(value) for value in allowed_private_hosts}
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = {literal}
    except ValueError:
        if "." not in hostname and hostname not in allowed:
            raise UnsafeDestination("Single-label targets require explicit authorization.")
        try:
            records = resolver(hostname, port, type=socket.SOCK_STREAM)
            addresses = {
                ipaddress.ip_address(record[4][0].split("%", 1)[0])
                for record in records
            }
        except (OSError, IndexError, TypeError, ValueError) as error:
            raise UnsafeDestination("Target hostname did not resolve safely.") from error
    if not addresses:
        raise UnsafeDestination("Target hostname did not resolve.")
    for address in addresses:
        if address.is_global:
            continue
        if hostname in allowed and (
            address.is_private or address.is_loopback or address.is_link_local
        ):
            continue
        raise UnsafeDestination("Target resolves to a non-public address.")
    return addresses


def validate_request_url(url, resolver=None, allowed_private_hosts=None):
    if not isinstance(url, str) or not url or len(url) > 2048 or any(ord(char) < 0x20 for char in url):
        raise UnsafeDestination("Target URL is invalid.")
    try:
        parsed = urlsplit(url)
        hostname_value = parsed.hostname
        explicit_port = parsed.port
    except ValueError as error:
        raise UnsafeDestination("Target URL is invalid.") from error
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not hostname_value:
        raise UnsafeDestination("Only HTTP and HTTPS URLs are supported.")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise UnsafeDestination("Target URL credentials and fragments are not permitted.")
    hostname = canonical_hostname(hostname_value)
    configured_hostname = canonical_hostname(STAGING_API_HOST)
    if hostname != configured_hostname:
        raise UnsafeDestination("Target host is not in the configured allowlist.")
    port = 80 if scheme == "http" else 443
    if explicit_port not in (None, port):
        raise UnsafeDestination("Only the default HTTP or HTTPS port is permitted.")
    _resolve_target_addresses(
        hostname,
        port,
        resolver=resolver,
        allowed_private_hosts=allowed_private_hosts,
    )
    return ValidatedTarget(url=url, hostname=hostname, scheme=scheme, port=port)


def is_allowed_local_host(authority, expected_port=PORT):
    if not authority:
        return False
    try:
        parsed = urlsplit("//" + authority)
        return (
            parsed.hostname in {"localhost", "127.0.0.1"}
            and parsed.port == expected_port
            and parsed.username is None
            and parsed.password is None
            and not parsed.path
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def is_allowed_local_origin(origin, expected_port=PORT):
    if not origin:
        return False
    try:
        parsed = urlsplit(origin)
        return (
            parsed.scheme == "http"
            and parsed.hostname in {"localhost", "127.0.0.1"}
            and parsed.port == expected_port
            and parsed.username is None
            and parsed.password is None
            and not parsed.path
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False
