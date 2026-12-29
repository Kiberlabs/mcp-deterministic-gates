"""Typed domain models and strict SSRF URL guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlsplit

_RAW_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f\\]")
_BLOCKED_IPV6_NETWORKS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
)
_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.aws.internal",
        "instance-data",
    }
)
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".intranet",
    ".corp",
)
_CGNAT_MASK = 0xFFC00000
_CGNAT_PREFIX = 0x64400000


class GateError(Exception):
    """Structured error raised by SSRF guards, schema validation, or Apify calls."""

    __slots__ = ("message", "code", "status_code")

    def __init__(
        self,
        message: str,
        *,
        code: str = "GATE_ERROR",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": self.code,
            "message": self.message,
        }
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        return payload


@dataclass(frozen=True, slots=True)
class ActorToolSpec:
    """Metadata and JSON Schema definition for one KiberLabs Apify Actor tool."""

    name: str
    actor_id: str
    short_id: str
    title: str
    description: str
    pricing_event: str
    input_schema: dict[str, Any]
    required: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GateRunResult:
    """Normalized execution result from an Apify Actor or explicit offline demo."""

    tool_name: str
    actor_id: str
    mode: str  # "live" | "offline_demo"
    items: list[dict[str, Any]] = field(default_factory=list)
    endpoint_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool_name,
            "actorId": self.actor_id,
            "mode": self.mode,
            "itemCount": len(self.items),
            "items": self.items,
        }


@lru_cache(maxsize=256)
def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff the IP address is globally routable and non-internal."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.is_site_local:
            return False
        if any(ip in net for net in _BLOCKED_IPV6_NETWORKS):
            return False
        if ip.sixtofour is not None and not _is_public_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            client, server = ip.teredo
            if not _is_public_ip(client) or not _is_public_ip(server):
                return False
    else:
        if (int(ip) & _CGNAT_MASK) == _CGNAT_PREFIX:
            return False

    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


@lru_cache(maxsize=256)
def _is_obfuscated_ip_host(host: str) -> bool:
    """Detect decimal integer, hex, octal, or shorthand IPv4 hostnames."""
    if not host or (not ("0" <= host[0] <= "9") and (host.isascii() or not host[0].isdigit())):
        return False
    parts = host.split(".")
    n_parts = len(parts)
    if not 1 <= n_parts <= 4:
        return False

    has_non_decimal = False
    has_over_255 = False
    for part in parts:
        if not part:
            return False
        first = part[0]
        if not ("0" <= first <= "9") and (part.isascii() or not first.isdigit()):
            return False
        lower = part if part.islower() else part.lower()
        try:
            if lower.startswith("0x"):
                val = int(lower, 16)
                has_non_decimal = True
            elif len(lower) > 1 and first == "0":
                val = int(lower, 8)
                has_non_decimal = True
            elif lower.isdigit():
                val = int(lower, 10)
            else:
                return False
        except ValueError:
            return False
        if val < 0:
            return False
        if val > 255:
            has_over_255 = True

    return n_parts < 4 or has_non_decimal or has_over_255


@lru_cache(maxsize=256)
def _validate_url_static(cleaned: str) -> tuple[str, int | None, bool, str | None, str | None]:
    """Pure deterministic URL/SSRF lexical and IP-literal validation (never caches DNS)."""
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        return (
            "",
            None,
            False,
            "SSRF_INVALID_URL",
            "contains invalid control characters, whitespace, or exceeds length limit",
        )

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return ("", None, False, "SSRF_INVALID_URL", "is not a valid URL")

    scheme = parsed.scheme
    if scheme != "https" and scheme.lower() != "https":
        return ("", None, False, "SSRF_SCHEME_BLOCKED", "must use the https:// scheme")
    netloc = parsed.netloc
    if "@" in netloc or parsed.username is not None or parsed.password is not None:
        return ("", None, False, "SSRF_CREDENTIALS_BLOCKED", "must not contain embedded credentials")
    if not netloc.isascii():
        return ("", None, False, "SSRF_INVALID_URL", "must use an ASCII/punycode hostname")

    if "[" not in netloc and ":" not in netloc:
        port = None
        raw_host = netloc
    else:
        try:
            port = parsed.port
        except ValueError:
            return ("", None, False, "SSRF_INVALID_URL", "specifies an invalid port")

        if port is None:
            after_bracket = netloc.rsplit("]", 1)[-1]
            if ":" in after_bracket:
                return ("", None, False, "SSRF_INVALID_URL", "specifies an empty port")
        elif not (1 <= port <= 65535):
            return ("", None, False, "SSRF_INVALID_URL", f"specifies an out-of-range port: {port}")

        raw_host = parsed.hostname

    if not raw_host:
        return ("", None, False, "SSRF_INVALID_URL", "is missing a valid hostname")
    if "%" in raw_host:
        return ("", None, False, "SSRF_PRIVATE_HOST_BLOCKED", "must not contain an IPv6 zone identifier")

    host = raw_host.rstrip(".") if raw_host.endswith(".") else raw_host
    if not host:
        return ("", None, False, "SSRF_INVALID_URL", "is missing a valid hostname")
    if not host.islower():
        host = host.lower()

    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return (
            "",
            None,
            False,
            "SSRF_PRIVATE_HOST_BLOCKED",
            f"targets a blocked internal or metadata hostname: {host}",
        )

    # Fast-path for standard DNS hostnames: cannot be obfuscated IPv4 or direct IP literal.
    if ":" not in host and not ("0" <= host[0] <= "9") and (host.isascii() or not host[0].isdigit()):
        if "." not in host:
            return (
                "",
                None,
                False,
                "SSRF_PRIVATE_HOST_BLOCKED",
                f"must use a fully qualified public domain name: {host}",
            )
        try:
            host.encode("idna")
        except UnicodeError:
            return ("", None, False, "SSRF_INVALID_URL", "has an invalid hostname encoding")
        return (host, port, False, None, None)

    if _is_obfuscated_ip_host(host):
        return (
            "",
            None,
            False,
            "SSRF_OBFUSCATED_IP_BLOCKED",
            f"uses an obfuscated or shorthand IP hostname: {host}",
        )

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not _is_public_ip(ip_literal):
            return ("", None, False, "SSRF_PRIVATE_IP_BLOCKED", f"targets a non-public IP address: {host}")
        return (host, port, True, None, None)

    if "." not in host:
        return (
            "",
            None,
            False,
            "SSRF_PRIVATE_HOST_BLOCKED",
            f"must use a fully qualified public domain name: {host}",
        )

    try:
        host.encode("idna")
    except UnicodeError:
        return ("", None, False, "SSRF_INVALID_URL", "has an invalid hostname encoding")

    return (host, port, False, None, None)


@lru_cache(maxsize=256)
def _is_public_ip_str(ip_str: str) -> bool:
    """Return True iff ip_str parses as a globally routable IP (fails closed)."""
    try:
        resolved_ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return _is_public_ip(resolved_ip)


def _resolve_https_url(
    url: str,
    *,
    field_name: str = "url",
    expected_origin: tuple[str, str, int] | None = None,
) -> tuple[str, str, int, tuple[str, ...]]:
    """Validate URL and return (cleaned_url, normalized_host, port, vetted_public_ips)."""
    if not isinstance(url, str):
        raise GateError(f"{field_name} must be a string", code="SSRF_INVALID_URL")

    if len(url) > 4096 or _RAW_CONTROL_RE.search(url):
        raise GateError(
            f"{field_name} contains invalid control characters, whitespace, or exceeds length limit",
            code="SSRF_INVALID_URL",
        )

    cleaned = url.strip(" ")
    if not cleaned:
        raise GateError(f"{field_name} cannot be empty", code="SSRF_INVALID_URL")
    if len(cleaned) > 2048:
        raise GateError(
            f"{field_name} contains invalid control characters, whitespace, or exceeds length limit",
            code="SSRF_INVALID_URL",
        )

    host, port, is_ip_literal, err_code, err_suffix = _validate_url_static(cleaned)
    if err_code is not None:
        raise GateError(f"{field_name} {err_suffix}", code=err_code)

    eff_port = port if port is not None else 443
    if expected_origin is not None and ("https", host, eff_port) != expected_origin:
        orig_scheme, orig_host, orig_port = expected_origin
        raise GateError(
            f"Cross-origin redirect blocked ({orig_scheme}://{orig_host}:{orig_port} -> https://{host}:{eff_port})",
            code="SSRF_REDIRECT_BLOCKED",
        )
    if is_ip_literal:
        return (cleaned, host, eff_port, (host,))

    # Always perform live DNS resolution guard (never cached) and fail closed on lookup errors.
    try:
        addr_infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
    except UnicodeError as exc:
        raise GateError(
            f"{field_name} has an invalid hostname encoding",
            code="SSRF_INVALID_URL",
        ) from exc
    except OSError as exc:
        raise GateError(
            f"{field_name} failed DNS resolution for host: {host}",
            code="SSRF_DNS_RESOLUTION_FAILED",
        ) from exc

    resolved_ips: list[str] = []
    seen_ips: set[str] = set()
    for info in addr_infos:
        if info[0] not in (socket.AF_INET, socket.AF_INET6):
            raise GateError(
                f"{field_name} resolved to an unsupported address family ({info[0]})",
                code="SSRF_DNS_REBIND_BLOCKED",
            )
        sockaddr = info[4]
        if not sockaddr:
            raise GateError(
                f"{field_name} resolved to an empty socket address",
                code="SSRF_DNS_REBIND_BLOCKED",
            )
        raw_ip = sockaddr[0]
        ip_str = raw_ip if isinstance(raw_ip, str) else str(raw_ip)
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if not _is_public_ip_str(ip_str):
            raise GateError(
                f"{field_name} resolved to a non-public IP address ({ip_str})",
                code="SSRF_DNS_REBIND_BLOCKED",
            )
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise GateError(
            f"{field_name} did not resolve to any public IP address: {host}",
            code="SSRF_DNS_RESOLUTION_FAILED",
        )

    return (cleaned, host, eff_port, tuple(resolved_ips))


def validate_https_url(url: str, *, field_name: str = "url") -> str:
    """Validate that *url* is a public HTTPS URL free of SSRF vectors.

    Rejects non-HTTPS schemes, userinfo credentials, control characters,
    private/loopback/link-local/CGNAT/metadata IPs, obfuscated IP literals,
    internal hostnames, and DNS resolutions pointing to non-global IPs.
    """
    cleaned, _, _, _ = _resolve_https_url(url, field_name=field_name)
    return cleaned
