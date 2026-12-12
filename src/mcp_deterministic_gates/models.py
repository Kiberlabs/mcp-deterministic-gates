"""Typed domain models and strict SSRF URL guard."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f\\]")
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
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class GateError(Exception):
    """Structured error raised by SSRF guards, schema validation, or Apify calls."""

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


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff the IP address is globally routable and non-internal."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and not _is_public_ip(ip.ipv4_mapped):
            return False
        if ip.sixtofour is not None and not _is_public_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            client, server = ip.teredo
            if not _is_public_ip(client) or not _is_public_ip(server):
                return False
    else:
        if ip in _CGNAT_NET:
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


def _is_obfuscated_ip_host(host: str) -> bool:
    """Detect decimal integer, hex, octal, or shorthand IPv4 hostnames."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return False

    parsed_parts: list[int] = []
    has_non_decimal = False
    for part in parts:
        if not part:
            return False
        lower = part.lower()
        try:
            if lower.startswith("0x"):
                val = int(lower, 16)
                has_non_decimal = True
            elif len(lower) > 1 and lower.startswith("0"):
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
        parsed_parts.append(val)

    if len(parts) < 4 or has_non_decimal:
        return True
    return any(val > 255 for val in parsed_parts)


def validate_https_url(url: str, *, field_name: str = "url") -> str:
    """Validate that *url* is a public HTTPS URL free of SSRF vectors.

    Rejects non-HTTPS schemes, userinfo credentials, control characters,
    private/loopback/link-local/CGNAT/metadata IPs, obfuscated IP literals,
    internal hostnames, and DNS resolutions pointing to non-global IPs.
    """
    if not isinstance(url, str):
        raise GateError(f"{field_name} must be a string", code="SSRF_INVALID_URL")

    cleaned = url.strip()
    if not cleaned:
        raise GateError(f"{field_name} cannot be empty", code="SSRF_INVALID_URL")
    if len(cleaned) > 2048 or _CONTROL_OR_SPACE_RE.search(cleaned):
        raise GateError(
            f"{field_name} contains invalid control characters, whitespace, or exceeds length limit",
            code="SSRF_INVALID_URL",
        )

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise GateError(
            f"{field_name} must use the https:// scheme",
            code="SSRF_SCHEME_BLOCKED",
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise GateError(
            f"{field_name} must not contain embedded credentials",
            code="SSRF_CREDENTIALS_BLOCKED",
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise GateError(
            f"{field_name} specifies an invalid port",
            code="SSRF_INVALID_URL",
        ) from exc

    after_bracket = parsed.netloc.rsplit("]", 1)[-1]
    if port is None and ":" in after_bracket:
        raise GateError(
            f"{field_name} specifies an empty port",
            code="SSRF_INVALID_URL",
        )
    if port is not None and not (1 <= port <= 65535):
        raise GateError(
            f"{field_name} specifies an out-of-range port: {port}",
            code="SSRF_INVALID_URL",
        )

    raw_host = parsed.hostname
    if not raw_host:
        raise GateError(f"{field_name} is missing a valid hostname", code="SSRF_INVALID_URL")
    if "%" in raw_host:
        raise GateError(
            f"{field_name} must not contain an IPv6 zone identifier",
            code="SSRF_PRIVATE_HOST_BLOCKED",
        )

    host = raw_host.rstrip(".").lower()
    if not host:
        raise GateError(f"{field_name} is missing a valid hostname", code="SSRF_INVALID_URL")

    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise GateError(
            f"{field_name} targets a blocked internal or metadata hostname: {host}",
            code="SSRF_PRIVATE_HOST_BLOCKED",
        )

    if _is_obfuscated_ip_host(host):
        raise GateError(
            f"{field_name} uses an obfuscated or shorthand IP hostname: {host}",
            code="SSRF_OBFUSCATED_IP_BLOCKED",
        )

    # Check direct IP literal
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not _is_public_ip(ip_literal):
            raise GateError(
                f"{field_name} targets a non-public IP address: {host}",
                code="SSRF_PRIVATE_IP_BLOCKED",
            )
        return cleaned

    if "." not in host:
        raise GateError(
            f"{field_name} must use a fully qualified public domain name: {host}",
            code="SSRF_PRIVATE_HOST_BLOCKED",
        )

    # Best-effort DNS resolution guard to block internal rebinding when resolvable
    try:
        addr_infos = socket.getaddrinfo(host, port if port is not None else 443, type=socket.SOCK_STREAM)
    except OSError:
        addr_infos = []

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if not _is_public_ip(resolved_ip):
            raise GateError(
                f"{field_name} resolved to a non-public IP address ({ip_str})",
                code="SSRF_DNS_REBIND_BLOCKED",
            )

    return cleaned
