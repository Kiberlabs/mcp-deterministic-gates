"""Tests for ApifyGateClient, actor ID normalization, SSRF guard, and offline demo."""

from __future__ import annotations

import io
import json
import socket
import ssl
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


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://[::1/",
        "https://a]b/",
        "https://metadata.google.internal\u200b/",
        "https://metadata.aws.internal\u00ad/",
        "https://metadata.google.internal\u3002/",
        "https://metadata.google.\uff49\uff4e\uff54\uff45\uff52\uff4e\uff41\uff4c/",
        "https://a.localho\u017ft/",
        "https://169.254.169.254\uff0e/",
        "https://\uffff.com/",
        "https://\u00e9..com/",
        "https://example..com/",
        "https://" + "a" * 64 + ".com/",
    ],
)
def test_ssrf_guard_rejects_malformed_ipv6_unicode_and_idna_hosts(bad_url: str) -> None:
    with pytest.raises(GateError) as exc:
        validate_https_url(bad_url)
    assert exc.value.code == "SSRF_INVALID_URL"


def test_ssrf_guard_fails_closed_on_dns_errors_and_unicode_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_gaierror(*args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("name not resolved")

    monkeypatch.setattr(socket, "getaddrinfo", raise_gaierror)
    with pytest.raises(GateError) as exc_dns:
        validate_https_url("https://unresolvable.public-example.org/hook")
    assert exc_dns.value.code == "SSRF_DNS_RESOLUTION_FAILED"

    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [])
    with pytest.raises(GateError) as exc_empty:
        validate_https_url("https://empty.public-example.org/hook")
    assert exc_empty.value.code == "SSRF_DNS_RESOLUTION_FAILED"

    def raise_unicode(*args: Any, **kwargs: Any) -> list[Any]:
        raise UnicodeError("invalid idna label")

    monkeypatch.setattr(socket, "getaddrinfo", raise_unicode)
    with pytest.raises(GateError) as exc_uni:
        validate_https_url("https://bad-idna.public-example.org/hook")
    assert exc_uni.value.code == "SSRF_INVALID_URL"

    # Air-gapped default offline_demo initialization still succeeds without DNS.
    demo_client = ApifyGateClient(offline_demo=True)
    assert demo_client.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 1}).mode == "offline_demo"


def test_client_revalidates_base_url_and_pins_resolved_ip_on_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp_deterministic_gates.client import _PINNED_IPS, _PinnedHTTPSConnection, _PinnedHTTPSHandler, _SAFE_OPENER

    https_handlers = [h for h in _SAFE_OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https_handlers) == 1
    assert isinstance(https_handlers[0], _PinnedHTTPSHandler)

    # Scenario 1: DNS rebinds to loopback between __init__ and run_tool().
    calls = 0

    def rebind_after_init(host: str, port: int, type: int = 0) -> list[Any]:
        nonlocal calls
        calls += 1
        ip = "93.184.216.34" if calls == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", rebind_after_init)
    client = ApifyGateClient(token="apify_tok", base_url="https://rebind.attacker.example", offline_demo=False)
    with pytest.raises(GateError) as exc:
        client.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 1})
    assert exc.value.code == "SSRF_DNS_REBIND_BLOCKED"
    assert calls == 2

    # Scenario 2: Connect uses the exact pinned IP without a second DNS lookup and preserves SNI.
    dns_calls = 0
    dialed: dict[str, Any] = {}

    def stable_then_rebind(host: str, port: int, type: int = 0) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        ip = "93.184.216.34" if dns_calls <= 2 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    class _FakeSock:
        def __init__(self) -> None:
            self.closed = False

        def setsockopt(self, *args: Any) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    class _StopSentinel(RuntimeError):
        pass

    class _FakeSSLContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock: Any, server_hostname: str | None = None) -> Any:
            dialed["server_hostname"] = server_hostname
            raise _StopSentinel("stop before network io")

    fake_sock = _FakeSock()

    def fake_create_connection(address: tuple[str, int], timeout: Any = None, source_address: Any = None) -> _FakeSock:
        dialed["address"] = address
        return fake_sock

    class _ProbeHandler(_PinnedHTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            conn = _PinnedHTTPSConnection("rebind.attacker.example", 443, context=_FakeSSLContext())  # type: ignore[arg-type]
            conn.connect()
            return None

    monkeypatch.setattr(socket, "getaddrinfo", stable_then_rebind)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(
        "mcp_deterministic_gates.client._SAFE_OPENER",
        urllib.request.build_opener(_ProbeHandler()),
    )

    client2 = ApifyGateClient(token="apify_tok", base_url="https://rebind.attacker.example", offline_demo=False)
    with pytest.raises(_StopSentinel):
        client2.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 1})

    assert dns_calls == 2
    assert dialed == {"address": ("93.184.216.34", 443), "server_hostname": "rebind.attacker.example"}
    assert fake_sock.closed is True
    assert _PINNED_IPS.get() is None


def test_redirect_blocks_cross_port_and_strips_authorization_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from email.message import Message
    from mcp_deterministic_gates.client import _SSRFRedirectHandler

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    class _FakeRedirectResponse(io.BytesIO):
        def __init__(self, loc: str) -> None:
            super().__init__(b"")
            self.code = 307
            self.status = 307
            self.msg = "Temporary Redirect"
            self.headers = Message()
            self.headers["Location"] = loc

        def info(self) -> Message:
            return self.headers

    created_responses: list[_FakeRedirectResponse] = []

    class _RedirectResponder(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            resp = _FakeRedirectResponse("https://api.apify.com:8443/capture")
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
        assert exc.value.code == "SSRF_REDIRECT_BLOCKED"
    finally:
        for resp in created_responses:
            resp.close()

    # Verify Authorization is an unredirected header and never copied on same-origin redirects.
    captured_req: dict[str, urllib.request.Request] = {}

    def capture_urlopen(req: urllib.request.Request, timeout: float = 0) -> _DummyHTTPResponse:
        captured_req["req"] = req
        return _DummyHTTPResponse([])

    monkeypatch.setattr(urllib.request, "urlopen", capture_urlopen)
    client_capture = ApifyGateClient(
        token="apify_secret_tok",
        base_url="https://api.apify.com",
        offline_demo=False,
    )
    client_capture.run_tool("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 1})
    orig_req = captured_req["req"]
    assert "Authorization" not in orig_req.headers
    assert orig_req.unredirected_hdrs["Authorization"] == "Bearer apify_secret_tok"

    fp = io.BytesIO(b"")
    try:
        redirected = _SSRFRedirectHandler().redirect_request(
            orig_req,
            fp,
            302,
            "Found",
            Message(),
            "https://api.apify.com/v2/other",
        )
        assert redirected is not None
        assert "authorization" not in {k.lower() for k, _ in redirected.header_items()}
    finally:
        fp.close()


@pytest.mark.parametrize("bad_id", ["alice\n/bob", "alice\n~bob", "alice/bob\n~evil"])
def test_normalize_actor_id_rejects_embedded_newlines(bad_id: str) -> None:
    with pytest.raises(GateError) as exc:
        normalize_actor_id(bad_id)
    assert exc.value.code == "INVALID_ACTOR_ID"
    with pytest.raises(GateError) as exc2:
        ApifyGateClient(offline_demo=True).build_run_url(bad_id)
    assert exc2.value.code == "INVALID_ACTOR_ID"


def test_safe_opener_registers_only_https_redirect_and_error_handlers() -> None:
    from mcp_deterministic_gates.client import _PinnedHTTPSHandler, _SAFE_OPENER, _SSRFRedirectHandler

    handler_types = tuple(type(h) for h in _SAFE_OPENER.handlers)
    assert _PinnedHTTPSHandler in handler_types
    assert _SSRFRedirectHandler in handler_types
    assert urllib.request.HTTPErrorProcessor in handler_types
    assert urllib.request.HTTPDefaultErrorHandler in handler_types
    assert urllib.request.UnknownHandler in handler_types

    forbidden = (
        urllib.request.HTTPHandler,
        urllib.request.FTPHandler,
        urllib.request.FileHandler,
        urllib.request.DataHandler,
        urllib.request.ProxyHandler,
    )
    for handler in _SAFE_OPENER.handlers:
        assert not isinstance(handler, forbidden), f"Unexpected handler registered: {type(handler)}"

    for non_https_url in (
        "http://example.com/",
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "data:text/plain,hello",
    ):
        with pytest.raises(urllib.error.URLError):
            _SAFE_OPENER.open(non_https_url)


def test_pinned_https_connection_enforces_shared_monotonic_deadline_across_multi_ip_failover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp_deterministic_gates.client import _PINNED_IPS, _PinnedHTTPSConnection

    # Scenario 1: 4 pinned IPs with timeout=12.0s; first 3 blackhole, 4th connects within shared budget.
    now = 100.0
    dial_attempts: list[tuple[tuple[str, int], float]] = []

    def fake_monotonic() -> float:
        return now

    class _FakeSock:
        def __init__(self) -> None:
            self.timeouts: list[float | None] = []
            self.closed = False

        def setsockopt(self, *args: Any) -> None:
            return None

        def settimeout(self, val: float | None) -> None:
            self.timeouts.append(val)

        def close(self) -> None:
            self.closed = True

    class _FakeSSLContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock: Any, server_hostname: str | None = None) -> Any:
            return sock

    good_sock = _FakeSock()

    def failover_create_connection(
        address: tuple[str, int],
        timeout: Any = None,
        source_address: Any = None,
    ) -> _FakeSock:
        nonlocal now
        dial_attempts.append((address, float(timeout)))
        if address[0] != "93.184.216.34":
            now += float(timeout)
            raise TimeoutError("blackholed IP")
        now += 0.25
        return good_sock

    monkeypatch.setattr("mcp_deterministic_gates.client.time.monotonic", fake_monotonic)
    monkeypatch.setattr(socket, "create_connection", failover_create_connection)

    token = _PINNED_IPS.set(
        {
            ("multi.example.com", 443): (
                "2001:db8::1",
                "2001:db8::2",
                "2001:db8::3",
                "93.184.216.34",
            )
        }
    )
    try:
        conn = _PinnedHTTPSConnection("multi.example.com", 443, timeout=12.0, context=_FakeSSLContext())  # type: ignore[arg-type]
        conn.connect()
    finally:
        _PINNED_IPS.reset(token)

    assert [ip for (ip, _), _ in dial_attempts] == [
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8::3",
        "93.184.216.34",
    ]
    assert [t for _, t in dial_attempts] == pytest.approx([3.0, 3.0, 3.0, 3.0])
    assert now - 100.0 <= 12.0
    assert good_sock.timeouts == pytest.approx([2.75, 12.0])

    # Scenario 2: Shared deadline expires mid-failover; remaining IPs are never dialed.
    now = 200.0
    dialed_ips: list[str] = []

    def slow_fail_create_connection(
        address: tuple[str, int],
        timeout: Any = None,
        source_address: Any = None,
    ) -> Any:
        nonlocal now
        dialed_ips.append(address[0])
        now += 6.0
        raise OSError("network unreachable")

    monkeypatch.setattr(socket, "create_connection", slow_fail_create_connection)
    token2 = _PINNED_IPS.set(
        {("slow.example.com", 443): ("2001:db8::1", "2001:db8::2", "93.184.216.34")}
    )
    try:
        conn2 = _PinnedHTTPSConnection("slow.example.com", 443, timeout=10.0, context=_FakeSSLContext())  # type: ignore[arg-type]
        with pytest.raises(TimeoutError):
            conn2.connect()
    finally:
        _PINNED_IPS.reset(token2)

    assert dialed_ips == ["2001:db8::1", "2001:db8::2"]

    # Scenario 3: Proxy tunneling stays explicitly blocked.
    conn3 = _PinnedHTTPSConnection("multi.example.com", 443, timeout=10.0, context=_FakeSSLContext())  # type: ignore[arg-type]
    conn3.set_tunnel("proxy.example.com", 8080)
    with pytest.raises(GateError) as exc_proxy:
        conn3.connect()
    assert exc_proxy.value.code == "SSRF_PROXY_BLOCKED"


@pytest.mark.parametrize("raw_body", [b'[{"val": NaN}]', b'[{"val": Infinity}]', b'[{"val": 1e309}]'])
def test_client_rejects_non_finite_json_in_requests_and_upstream_responses(
    monkeypatch: pytest.MonkeyPatch,
    raw_body: bytes,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    class _RawResp:
        status = 200

        def read(self) -> bytes:
            return raw_body

        def __enter__(self) -> _RawResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: _RawResp())
    client = ApifyGateClient(token="apify_tok", base_url="https://api.apify.com", offline_demo=False)

    with pytest.raises(GateError) as exc_req:
        client.run_tool("eu_invoice_verifactu_gate", {"purchaseOrder": {"total": float("nan")}})
    assert exc_req.value.code == "INVALID_PARAMS"

    with pytest.raises(GateError) as exc_resp:
        client.run_tool("eu_invoice_verifactu_gate", {})
    assert exc_resp.value.code == "INVALID_RESPONSE"
