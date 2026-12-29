"""Zero-dependency Apify Actor HTTP client with strict SSRF and bearer-auth enforcement."""

from __future__ import annotations

import contextvars
from functools import lru_cache
import http.client
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from mcp_deterministic_gates.models import (
    GateError,
    GateRunResult,
    _RAW_CONTROL_RE,
    _resolve_https_url,
    validate_https_url,
)
from mcp_deterministic_gates.tools import TOOLS_BY_NAME, _validate_tool_args_dict, validate_tool_arguments

DEFAULT_APIFY_BASE_URL = "https://api.apify.com"
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB cap on live Apify responses
_ACTOR_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)\S+")
_APIFY_KEY_RE = re.compile(r"apify_api_[A-Za-z0-9_-]+")
_COMPACT_ENCODER = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)
_COMPACT_ENCODE = _COMPACT_ENCODER.encode
_PINNED_IPS: contextvars.ContextVar[dict[tuple[str, int], tuple[str, ...]] | None] = (
    contextvars.ContextVar("_pinned_ips", default=None)
)


def _scrub_token(text: str, token: str) -> str:
    """Redact raw token, URL-encoded token, Bearer values, Apify keys, and truncated token tails."""
    if not text:
        return ""
    if token:
        text = text.replace(token, "[REDACTED]")
        quoted = urllib.parse.quote(token, safe="")
        if quoted != token:
            text = text.replace(quoted, "[REDACTED]")
        if len(token) >= 8:
            for prefix_len in range(len(token) - 1, 5, -1):
                if text.endswith(token[:prefix_len]):
                    text = text[:-prefix_len] + "[REDACTED]"
                    break
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _APIFY_KEY_RE.sub("[REDACTED]", text)
    return text


def _read_bounded_bytes(stream: Any, max_bytes: int) -> tuple[bytes, bool]:
    """Read at most max_bytes + 1 bytes from stream; return (data, exceeded)."""
    try:
        data = stream.read(max_bytes + 1)
    except TypeError:
        data = stream.read()
    if not isinstance(data, (bytes, bytearray)):
        raise GateError("Apify returned non-bytes response body", code="INVALID_RESPONSE")
    if len(data) > max_bytes:
        return bytes(data[:max_bytes]), True
    return bytes(data), False


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float: {token}")
    return val


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to SSRF-validated IP addresses with preserved SNI/Host."""

    def connect(self) -> None:
        if self._tunnel_host:
            raise GateError("HTTPS proxy tunneling is blocked by SSRF guard", code="SSRF_PROXY_BLOCKED")
        host = self.host
        port = self.port or 443
        norm_host = host.rstrip(".").lower()
        pinned_map = _PINNED_IPS.get()
        pinned_ips = pinned_map.pop((norm_host, port), None) if pinned_map is not None else None
        if pinned_ips is None:
            url = f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
            _, norm_host, port, pinned_ips = _resolve_https_url(url, field_name="endpoint_url")

        has_timeout = (
            isinstance(self.timeout, (int, float))
            and not isinstance(self.timeout, bool)
            and math.isfinite(self.timeout)
        )
        deadline = time.monotonic() + float(self.timeout) if has_timeout else None

        last_err: OSError | None = None
        sock: socket.socket | None = None
        total_ips = len(pinned_ips)
        for idx, ip_str in enumerate(pinned_ips):
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    last_err = TimeoutError("Connection timed out across pinned IPs")
                    break
                attempt_timeout: Any = remaining / (total_ips - idx)
            else:
                attempt_timeout = self.timeout
            try:
                sock = socket.create_connection((ip_str, port), attempt_timeout, self.source_address)
                break
            except OSError as exc:
                last_err = exc
        if sock is None:
            if last_err is not None:
                raise last_err
            raise GateError(
                "endpoint_url did not resolve to a connectable public IP",
                code="SSRF_DNS_RESOLUTION_FAILED",
            )

        self.sock = sock
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            if deadline is not None:
                tls_remaining = deadline - time.monotonic()
                if tls_remaining <= 0:
                    raise TimeoutError("Connection timed out before TLS handshake")
                settimeout = getattr(self.sock, "settimeout", None)
                if callable(settimeout):
                    settimeout(tls_remaining)
            self.sock = self._context.wrap_socket(self.sock, server_hostname=norm_host)
            if has_timeout:
                settimeout = getattr(self.sock, "settimeout", None)
                if callable(settimeout):
                    settimeout(float(self.timeout))
        except Exception:
            try:
                self.sock.close()
            except OSError:
                pass
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        super().__init__(context=context if context is not None else ssl.create_default_context())

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _SSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate every HTTP redirect target against SSRF rules before following."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        try:
            if not isinstance(newurl, str) or _RAW_CONTROL_RE.search(newurl):
                raise GateError(
                    "redirect_url contains invalid control characters, whitespace, or exceeds length limit",
                    code="SSRF_INVALID_URL",
                )
            resolved = urllib.parse.urljoin(req.full_url, newurl)
            orig_parts = urllib.parse.urlsplit(req.full_url)
            expected_origin = (
                orig_parts.scheme.lower(),
                (orig_parts.hostname or "").rstrip(".").lower(),
                orig_parts.port or 443,
            )
            cleaned_url, next_host, next_port, next_ips = _resolve_https_url(
                resolved,
                field_name="redirect_url",
                expected_origin=expected_origin,
            )
        except GateError:
            if fp is not None:
                try:
                    fp.close()
                except OSError:
                    pass
            raise
        pinned_map = _PINNED_IPS.get()
        if pinned_map is not None:
            pinned_map[(next_host, next_port)] = next_ips
        return super().redirect_request(req, fp, code, msg, headers, cleaned_url)


def _build_safe_opener() -> urllib.request.OpenerDirector:
    """Build an HTTPS-only OpenerDirector excluding HTTP/FTP/File/Data/Proxy handlers."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(_PinnedHTTPSHandler())
    opener.add_handler(_SSRFRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


_SAFE_OPENER = _build_safe_opener()
_STDLIB_URLOPEN = urllib.request.urlopen


@lru_cache(maxsize=128)
def _normalize_actor_id_cached(cleaned: str) -> str:
    if "/" in cleaned:
        seg0, _, seg1 = cleaned.partition("/")
        if "/" in seg1 or "~" in cleaned:
            raise GateError(f"Invalid actor_id format: {cleaned}", code="INVALID_ACTOR_ID")
        if (
            seg0 in (".", "..")
            or seg1 in (".", "..")
            or ".." in seg0
            or ".." in seg1
            or not _ACTOR_SEGMENT_RE.match(seg0)
            or not _ACTOR_SEGMENT_RE.match(seg1)
        ):
            raise GateError(f"Invalid actor_id segment: {cleaned}", code="INVALID_ACTOR_ID")
        return f"{seg0}~{seg1}"

    if "~" in cleaned:
        seg0, _, seg1 = cleaned.partition("~")
        if "~" in seg1:
            raise GateError(f"Invalid actor_id format: {cleaned}", code="INVALID_ACTOR_ID")
        if (
            seg0 in (".", "..")
            or seg1 in (".", "..")
            or ".." in seg0
            or ".." in seg1
            or not _ACTOR_SEGMENT_RE.match(seg0)
            or not _ACTOR_SEGMENT_RE.match(seg1)
        ):
            raise GateError(f"Invalid actor_id segment: {cleaned}", code="INVALID_ACTOR_ID")
        return cleaned

    if cleaned in (".", "..") or ".." in cleaned or not _ACTOR_SEGMENT_RE.match(cleaned):
        raise GateError(f"Invalid actor_id segment: {cleaned}", code="INVALID_ACTOR_ID")
    return cleaned


def normalize_actor_id(actor_id: str) -> str:
    """Normalize an Apify Actor identifier (`user/actor` -> `user~actor`) safely."""
    if not isinstance(actor_id, str):
        raise GateError("actor_id must be a string", code="INVALID_ACTOR_ID")
    if _RAW_CONTROL_RE.search(actor_id):
        raise GateError("actor_id contains invalid control characters", code="INVALID_ACTOR_ID")
    cleaned = actor_id.strip(" ")
    if not cleaned:
        raise GateError("actor_id cannot be empty", code="INVALID_ACTOR_ID")
    if len(cleaned) <= 256:
        return _normalize_actor_id_cached(cleaned)
    return _normalize_actor_id_cached.__wrapped__(cleaned)


@lru_cache(maxsize=128)
def _build_run_url_cached(
    base_url: str,
    actor_id: str,
    timeout_seconds: int,
    memory_mbytes: int,
) -> str:
    normalized = normalize_actor_id(actor_id)
    return (
        f"{base_url}/v2/acts/{normalized}/run-sync-get-dataset-items"
        f"?timeout={timeout_seconds}&memory={memory_mbytes}"
    )


def _offline_demo_items(tool_name: str, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """Deterministic synthetic payloads returned ONLY when offline demo mode is explicitly requested."""
    if tool_name == "spain_eu_b2b_tenders":
        country = arguments.get("country", "ESP")
        query = arguments.get("query", "software")
        return [
            {
                "mode": "offline_demo",
                "recordType": "tender-record",
                "noticeId": "TED-2026-ESP-009182",
                "title": f"Plataforma cloud y automatizacion B2B ({query})",
                "country": country,
                "cpv": "72200000",
                "estimatedBudgetEur": 145000.0,
                "publicationDate": "2026-12-10",
                "buyer": "Ministerio de Transformacion Digital (Demo)",
                "ssrfValidated": True,
            },
            {
                "mode": "offline_demo",
                "recordType": "market-valuation",
                "country": country,
                "query": query,
                "trimmedCount": 12,
                "medianBudgetEur": 120000.0,
                "p40BudgetEur": 98500.0,
                "liquidityScore": 78,
                "lowLiquidity": False,
            },
        ]

    if tool_name == "eu_invoice_verifactu_gate":
        return [
            {
                "mode": "offline_demo",
                "recordType": "invoice-audit",
                "invoiceNumber": "INV-2026-001",
                "vendorVat": "ESB12345674",
                "ibanValid": True,
                "verifactuReady": True,
                "verdict": "PASS",
                "riskScore": 0,
                "flags": [],
            },
            {
                "mode": "offline_demo",
                "recordType": "audit-summary",
                "processed": 1,
                "passCount": 1,
                "reviewCount": 0,
                "blockedCount": 0,
                "sha256": "demo_e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        ]

    if tool_name == "rag_citation_hallucination_gate":
        suite_name = arguments.get("suiteName", "rag-eval-suite")
        return [
            {
                "mode": "offline_demo",
                "recordType": "eval-case",
                "caseId": "demo-pass-gdpr",
                "verdict": "PASS",
                "citedSections": ["POL-GDPR-2026#art-33"],
                "unsupportedClaims": [],
            },
            {
                "mode": "offline_demo",
                "recordType": "eval-case",
                "caseId": "demo-blocked-hallucination",
                "verdict": "HALLUCINATION_BLOCKED",
                "citedSections": ["OPS-PROFIT-2026#sec-2.1"],
                "unsupportedClaims": ["19% commission (source: 12%)", "250 USD (source: 250 EUR)"],
            },
            {
                "mode": "offline_demo",
                "recordType": "eval-scorecard",
                "suiteName": suite_name,
                "totalCases": 2,
                "passCount": 1,
                "abstainCount": 0,
                "blockedCount": 1,
                "faithfulnessRate": 0.5,
            },
        ]

    if tool_name == "b2b_lead_triage_gdpr_gate":
        return [
            {
                "mode": "offline_demo",
                "recordType": "lead-triage",
                "senderId": "es-lead-001",
                "lang": "es",
                "state": "QUALIFIED",
                "estimatedBudgetEur": 2500.0,
                "gdprOptOut": False,
                "spamBlocked": False,
            },
            {
                "mode": "offline_demo",
                "recordType": "lead-triage",
                "senderId": "ca-optout-003",
                "lang": "ca",
                "state": "OPTED_OUT",
                "estimatedBudgetEur": None,
                "gdprOptOut": True,
                "spamBlocked": False,
            },
            {
                "mode": "offline_demo",
                "recordType": "triage-summary",
                "processed": 2,
                "qualifiedCount": 1,
                "optedOutCount": 1,
                "spamBlockedCount": 0,
            },
        ]

    if tool_name == "ecommerce_tukey_margin_sieve":
        return [
            {
                "mode": "offline_demo",
                "recordType": "sku-sieve",
                "sku": "MAK-DRILL-18V",
                "verdict": "APPROVED",
                "p40BenchmarkEur": 84.4,
                "netMarginPct": 28.4,
                "netProfitEur": 24.4,
                "liquidityScore": 84,
                "priceDropAlert": False,
            },
            {
                "mode": "offline_demo",
                "recordType": "sieve-summary",
                "evaluated": 1,
                "approvedCount": 1,
                "rejectedCount": 0,
                "priceDropAlerts": 0,
            },
        ]

    raise GateError(f"Unknown tool: {tool_name}", code="UNKNOWN_TOOL")


class ApifyGateClient:
    """Typed stdlib client for executing KiberLabs deterministic Apify Actors."""

    __slots__ = (
        "base_url",
        "timeout_seconds",
        "memory_mbytes",
        "_explicit_token",
        "_explicit_offline_demo",
        "_opener",
    )

    def __init__(
        self,
        *,
        token: str | None = None,
        base_url: str | None = None,
        timeout_seconds: int = 60,
        memory_mbytes: int = 256,
        offline_demo: bool | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        raw_base = base_url if base_url is not None else os.environ.get("APIFY_API_BASE_URL", DEFAULT_APIFY_BASE_URL)
        self._explicit_offline_demo = offline_demo
        # Skip live DNS for the built-in default host in offline demo mode so air-gapped CLI runs work.
        if raw_base == DEFAULT_APIFY_BASE_URL and self.is_offline_demo():
            self.base_url = DEFAULT_APIFY_BASE_URL
        else:
            self.base_url = validate_https_url(raw_base, field_name="APIFY_API_BASE_URL").rstrip("/")
        if timeout_seconds < 1 or timeout_seconds > 300:
            raise GateError("timeout_seconds must be between 1 and 300", code="INVALID_CONFIG")
        if memory_mbytes < 256 or memory_mbytes > 4096:
            raise GateError("memory_mbytes must be between 256 and 4096", code="INVALID_CONFIG")
        self.timeout_seconds = timeout_seconds
        self.memory_mbytes = memory_mbytes
        self._explicit_token = token
        self._opener = opener

    def is_offline_demo(self) -> bool:
        if self._explicit_offline_demo is not None:
            return self._explicit_offline_demo
        return os.environ.get("MCP_GATES_OFFLINE_DEMO", "").strip() == "1"

    def _resolve_token(self) -> str:
        raw = self._explicit_token if self._explicit_token is not None else os.environ.get("APIFY_TOKEN", "")
        token = raw.strip()
        if not token:
            raise GateError(
                "APIFY_TOKEN is not set. Set APIFY_TOKEN for live Apify execution or pass "
                "offline_demo=True / MCP_GATES_OFFLINE_DEMO=1 / --demo explicitly.",
                code="MISSING_APIFY_TOKEN",
            )
        if _RAW_CONTROL_RE.search(token):
            raise GateError("APIFY_TOKEN contains invalid control characters", code="INVALID_CONFIG")
        return token

    def build_run_url(self, actor_id: str) -> str:
        return _build_run_url_cached(self.base_url, actor_id, self.timeout_seconds, self.memory_mbytes)

    @staticmethod
    def _validate_endpoint_overrides(arguments: dict[str, Any]) -> dict[str, Any]:
        updated = arguments
        for key in ("customEndpointUrl", "sourceEndpointUrl"):
            val = updated.get(key)
            if not isinstance(val, str) or not val:
                continue
            if _RAW_CONTROL_RE.search(val):
                raise GateError(
                    f"{key} contains invalid control characters, whitespace, or exceeds length limit",
                    code="SSRF_INVALID_URL",
                )
            if not val.strip(" "):
                if updated is arguments:
                    updated = dict(arguments)
                updated[key] = ""
                continue
            cleaned = validate_https_url(val, field_name=key)
            if cleaned != val:
                if updated is arguments:
                    updated = dict(arguments)
                updated[key] = cleaned
        return updated

    def run_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> GateRunResult:
        """Validate arguments + SSRF overrides and execute the target Apify Actor."""
        spec = TOOLS_BY_NAME.get(tool_name)
        if spec is None:
            raise GateError(f"Unknown tool: {tool_name}", code="UNKNOWN_TOOL")

        validated_args = _validate_tool_args_dict(tool_name, arguments)
        if validated_args:
            validated_args = self._validate_endpoint_overrides(validated_args)

        if self.is_offline_demo():
            return GateRunResult(
                tool_name=tool_name,
                actor_id=spec.actor_id,
                mode="offline_demo",
                items=_offline_demo_items(tool_name, validated_args),
                endpoint_url="offline://demo",
            )

        token = self._resolve_token()
        _, base_host, base_port, base_ips = _resolve_https_url(
            self.base_url,
            field_name="APIFY_API_BASE_URL",
        )
        endpoint_url = self.build_run_url(spec.actor_id)
        try:
            payload_bytes = _COMPACT_ENCODE(validated_args).encode("utf-8")
        except ValueError as exc:
            raise GateError(
                "Tool arguments contain non-finite numeric values",
                code="INVALID_PARAMS",
            ) from exc

        request = urllib.request.Request(
            endpoint_url,
            data=payload_bytes,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "mcp-deterministic-gates/0.1.0",
            },
        )
        request.add_unredirected_header("Authorization", f"Bearer {token}")

        try:
            timeout_val = float(self.timeout_seconds + 5)
            if self._opener is not None:
                response_cm = self._opener.open(request, timeout=timeout_val)
            elif urllib.request.urlopen is _STDLIB_URLOPEN:
                pin_token = _PINNED_IPS.set({(base_host, base_port): base_ips})
                try:
                    response_cm = _SAFE_OPENER.open(request, timeout=timeout_val)
                finally:
                    _PINNED_IPS.reset(pin_token)
            else:
                response_cm = urllib.request.urlopen(request, timeout=timeout_val)

            with response_cm as response:
                status = getattr(response, "status", 200)
                if status not in (200, 201):
                    raise GateError(
                        f"Unexpected Apify HTTP status {status}",
                        code="UPSTREAM_ERROR",
                        status_code=status,
                    )
                raw_bytes, exceeded = _read_bounded_bytes(response, _MAX_RESPONSE_BYTES)
                if exceeded:
                    raise GateError(
                        f"Apify response exceeded {_MAX_RESPONSE_BYTES} byte limit",
                        code="RESPONSE_TOO_LARGE",
                    )
        except urllib.error.HTTPError as exc:
            raise self._map_http_error(exc, token) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise GateError(
                f"Apify synchronous run timed out after {self.timeout_seconds}s",
                code="TIMEOUT",
            ) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise GateError(
                    f"Apify synchronous run timed out after {self.timeout_seconds}s",
                    code="TIMEOUT",
                ) from exc
            msg = _scrub_token(str(reason), token)
            raise GateError(f"Apify network error: {msg}", code="NETWORK_ERROR") from exc
        except (http.client.HTTPException, OSError) as exc:
            msg = _scrub_token(str(exc), token)
            raise GateError(f"Apify network error: {msg}", code="NETWORK_ERROR") from exc

        try:
            raw_body = raw_bytes.decode("utf-8")
            parsed = json.loads(
                raw_body,
                parse_constant=_reject_constant,
                parse_float=_parse_finite_float,
            )
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise GateError("Apify returned invalid JSON response", code="INVALID_RESPONSE") from exc

        if isinstance(parsed, list):
            items = [item if isinstance(item, dict) else {"value": item} for item in parsed]
        elif isinstance(parsed, dict):
            items = [parsed]
        else:
            raise GateError("Apify dataset response must be a JSON array or object", code="INVALID_RESPONSE")

        return GateRunResult(
            tool_name=tool_name,
            actor_id=spec.actor_id,
            mode="live",
            items=items,
            endpoint_url=endpoint_url,
        )

    @staticmethod
    def _map_http_error(exc: urllib.error.HTTPError, token: str) -> GateError:
        code = int(exc.code)
        raw_detail = ""
        read_limit = max(4096, len(token.encode("utf-8")) + 1536)
        try:
            if exc.fp is not None:
                try:
                    raw_bytes = exc.fp.read(read_limit)
                except TypeError:
                    raw_bytes = exc.fp.read()
                if isinstance(raw_bytes, (bytes, bytearray)):
                    raw_detail = bytes(raw_bytes[:read_limit]).decode("utf-8", errors="replace")
        except (http.client.HTTPException, OSError):
            raw_detail = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        detail = _scrub_token(raw_detail, token)[:300].strip()
        suffix = f": {detail}" if detail else ""

        if code == 402:
            return GateError(
                f"Apify payment or usage quota exceeded (HTTP 402){suffix}",
                code="PAYMENT_REQUIRED",
                status_code=402,
            )
        if code == 429:
            return GateError(
                f"Apify rate limit exceeded (HTTP 429){suffix}",
                code="RATE_LIMITED",
                status_code=429,
            )
        if code in (401, 403):
            return GateError(
                f"Apify authentication/authorization failed (HTTP {code}){suffix}",
                code="AUTH_ERROR",
                status_code=code,
            )
        if code == 404:
            return GateError(
                f"Apify Actor not found (HTTP 404){suffix}",
                code="ACTOR_NOT_FOUND",
                status_code=404,
            )
        if code >= 500:
            return GateError(
                f"Apify upstream error (HTTP {code}){suffix}",
                code="UPSTREAM_ERROR",
                status_code=code,
            )
        return GateError(
            f"Apify request error (HTTP {code}){suffix}",
            code="BAD_REQUEST",
            status_code=code,
        )
