"""Tests for ApifyGateClient, actor ID normalization, SSRF guard, and offline demo."""

from __future__ import annotations

import io
import json
import socket
import urllib.error
import urllib.request
from typing import Any

import pytest

from mcp_deterministic_gates.client import ApifyGateClient, normalize_actor_id
from mcp_deterministic_gates.models import GateError, validate_https_url
from mcp_deterministic_gates.tools import TOOLS_BY_NAME


class _DummyHTTPResponse:
    def __init__(self, payload: Any, status: int = 200) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _DummyHTTPResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


def test_normalize_actor_id_converts_slash_to_tilde() -> None:
    assert normalize_actor_id("amagalhaes/spain-eu-b2b-tenders-intelligence") == (
        "amagalhaes~spain-eu-b2b-tenders-intelligence"
    )
    assert normalize_actor_id("amagalhaes~eu-invoice-iban-verifactu-gate") == (
        "amagalhaes~eu-invoice-iban-verifactu-gate"
    )
    assert normalize_actor_id("2OHKbcDriRbWenfUu") == "2OHKbcDriRbWenfUu"


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "../secret",
        "user/actor/extra",
        "user/actor?token=123",
        "user/actor#frag",
        "user/..actor",
    ],
)
def test_normalize_actor_id_rejects_traversal_and_junk(bad_id: str) -> None:
    with pytest.raises(GateError) as exc:
        normalize_actor_id(bad_id)
    assert exc.value.code == "INVALID_ACTOR_ID"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.apify.com/v2",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https://user:pass@api.apify.com",
        "https://localhost/v2",
        "https://127.0.0.1/v2",
        "https://0.0.0.0/v2",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.5/hook",
        "https://172.16.4.1/hook",
        "https://192.168.1.50/hook",
        "https://100.64.10.1/hook",
        "https://[::1]/hook",
        "https://[fe80::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://2130706433/hook",
        "https://0x7f000001/hook",
        "https://0177.0.0.1/hook",
        "https://127.1/hook",
        "https://internal-service/hook",
        "https://api.apify.com\nX-Injected: 1",
    ],
)
def test_ssrf_guard_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(GateError) as exc:
        validate_https_url(bad_url)
    assert exc.value.code.startswith("SSRF_")


def test_ssrf_guard_blocks_private_dns_rebinding(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.24.0.8", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(GateError) as exc:
        validate_https_url("https://rebind.public-example.org/hook")
    assert exc.value.code == "SSRF_DNS_REBIND_BLOCKED"


def test_client_rejects_ssrf_apify_base_url() -> None:
    with pytest.raises(GateError) as exc:
        ApifyGateClient(token="tok", base_url="http://169.254.169.254")
    assert exc.value.code.startswith("SSRF_")


def test_client_enforces_ssrf_on_input_overrides_even_with_mocked_urlopen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    def fake_urlopen(req: Any, timeout: float = 0) -> Any:
        nonlocal called
        called = True
        return _DummyHTTPResponse([])

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = ApifyGateClient(token="apify_test_tok", base_url="https://api.apify.com", offline_demo=False)

    with pytest.raises(GateError) as exc1:
        client.run_tool(
            "spain_eu_b2b_tenders",
            {"country": "ESP", "maxItems": 5, "customEndpointUrl": "https://127.0.0.1/steal"},
        )
    assert exc1.value.code.startswith("SSRF_")

    with pytest.raises(GateError) as exc2:
        client.run_tool(
            "eu_invoice_verifactu_gate",
            {"sourceEndpointUrl": "https://metadata.google.internal/computeMetadata/v1/"},
        )
    assert exc2.value.code.startswith("SSRF_")
    assert called is False


def test_client_missing_token_fails_closed_never_falls_back_to_demo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("APIFY_TOKEN", raising=False)
    monkeypatch.delenv("MCP_GATES_OFFLINE_DEMO", raising=False)
    client = ApifyGateClient()
    with pytest.raises(GateError) as exc:
        client.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 5})
    assert exc.value.code == "MISSING_APIFY_TOKEN"


@pytest.mark.parametrize("http_status", [200, 201])
def test_client_live_call_uses_bearer_header_tilde_id_and_accepts_200_201(
    monkeypatch: pytest.MonkeyPatch,
    http_status: int,
) -> None:
    captured: dict[str, Any] = {}

    def fake_urlopen(req: urllib.request.Request, timeout: float = 0) -> _DummyHTTPResponse:
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        captured["body"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout
        return _DummyHTTPResponse([{"noticeId": "TED-1", "country": "ESP"}], status=http_status)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = ApifyGateClient(token="apify_secret_xyz", base_url="https://api.apify.com", offline_demo=False)
    res = client.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 5})

    assert res.mode == "live"
    assert len(res.items) == 1
    assert captured["method"] == "POST"
    assert captured["url"] == (
        "https://api.apify.com/v2/acts/amagalhaes~spain-eu-b2b-tenders-intelligence/"
        "run-sync-get-dataset-items?timeout=60&memory=256"
    )
    assert "token=" not in captured["url"]
    assert captured["headers"]["authorization"] == "Bearer apify_secret_xyz"
    assert captured["body"] == {"country": "ESP", "maxItems": 5}


@pytest.mark.parametrize(
    ("status_code", "expected_code"),
    [
        (401, "AUTH_ERROR"),
        (402, "PAYMENT_REQUIRED"),
        (404, "ACTOR_NOT_FOUND"),
        (429, "RATE_LIMITED"),
        (502, "UPSTREAM_ERROR"),
    ],
)
def test_client_maps_http_errors_and_redacts_token(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
    expected_code: str,
) -> None:
    secret = "apify_super_secret_token"

    def fake_urlopen(req: Any, timeout: float = 0) -> Any:
        fp = io.BytesIO(f"error echoing {secret}".encode("utf-8"))
        raise urllib.error.HTTPError(req.full_url, status_code, "Error", {}, fp)  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = ApifyGateClient(token=secret, base_url="https://api.apify.com", offline_demo=False)

    with pytest.raises(GateError) as exc:
        client.run_tool("eu_invoice_verifactu_gate", {})
    assert exc.value.code == expected_code
    assert exc.value.status_code == status_code
    assert secret not in exc.value.message


def test_client_handles_timeout_and_malformed_json(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_timeout(req: Any, timeout: float = 0) -> Any:
        raise TimeoutError("timed out")

    monkeypatch.setattr(urllib.request, "urlopen", raise_timeout)
    client = ApifyGateClient(token="tok", base_url="https://api.apify.com", offline_demo=False)
    with pytest.raises(GateError) as exc_t:
        client.run_tool("rag_citation_hallucination_gate", {})
    assert exc_t.value.code == "TIMEOUT"

    class _BadJsonResp:
        status = 200

        def read(self) -> bytes:
            return b"not-json{"

        def __enter__(self) -> _BadJsonResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: _BadJsonResp())
    with pytest.raises(GateError) as exc_j:
        client.run_tool("rag_citation_hallucination_gate", {})
    assert exc_j.value.code == "INVALID_RESPONSE"


@pytest.mark.parametrize("tool_name", list(TOOLS_BY_NAME.keys()))
def test_explicit_offline_demo_mode_for_all_5_tools(
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
) -> None:
    def forbid_urlopen(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("urlopen must not be called in offline_demo mode")

    monkeypatch.setattr(urllib.request, "urlopen", forbid_urlopen)
    monkeypatch.setenv("MCP_GATES_OFFLINE_DEMO", "1")
    client = ApifyGateClient(base_url="https://api.apify.com")
    args = {"country": "ESP", "maxItems": 5} if tool_name == "spain_eu_b2b_tenders" else {}
    res = client.run_tool(tool_name, args)

    assert res.mode == "offline_demo"
    assert len(res.items) >= 2
    assert all(item["mode"] == "offline_demo" for item in res.items)


@pytest.mark.parametrize(
    "bad_port_url",
    [
        "https://example.com:99999/hook",
        "https://example.com:abc/hook",
        "https://example.com:0/hook",
        "https://example.com:/hook",
        "https://8.8.8.8:0/hook",
        "https://8.8.8.8:70000/hook",
    ],
)
def test_ssrf_guard_rejects_invalid_and_zero_ports(bad_port_url: str) -> None:
    with pytest.raises(GateError) as exc:
        validate_https_url(bad_port_url, field_name="customEndpointUrl")
    assert exc.value.code == "SSRF_INVALID_URL"


def test_ssrf_guard_accepts_valid_non_default_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    assert validate_https_url("https://api.apify.com:8443/v2") == "https://api.apify.com:8443/v2"


@pytest.mark.parametrize(
    ("location", "expected_prefix"),
    [
        ("http://127.0.0.1/steal", "SSRF_SCHEME_BLOCKED"),
        ("https://169.254.169.254/latest/meta-data/", "SSRF_PRIVATE_IP_BLOCKED"),
        ("https://evil.example.org/steal", "SSRF_REDIRECT_BLOCKED"),
    ],
)
def test_client_blocks_ssrf_and_cross_host_http_redirects(
    location: str,
    expected_prefix: str,
) -> None:
    from email.message import Message
    from mcp_deterministic_gates.client import _SSRFRedirectHandler

    class _FakeRedirectResponse(io.BytesIO):
        def __init__(self, loc: str) -> None:
            super().__init__(b"")
            self.code = 302
            self.status = 302
            self.msg = "Found"
            self.headers = Message()
            self.headers["Location"] = loc

        def info(self) -> Message:
            return self.headers

    created_responses: list[_FakeRedirectResponse] = []

    class _RedirectResponder(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            resp = _FakeRedirectResponse(location)
            created_responses.append(resp)
            return resp

    opener = urllib.request.build_opener(_RedirectResponder(), _SSRFRedirectHandler())
    client = ApifyGateClient(
        token="apify_secret_tok",
        base_url="https://api.apify.com",
        offline_demo=False,
        opener=opener,
    )
    try:
        with pytest.raises(GateError) as exc:
            client.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 5})
        assert exc.value.code == expected_prefix
    finally:
        for resp in created_responses:
            resp.close()
