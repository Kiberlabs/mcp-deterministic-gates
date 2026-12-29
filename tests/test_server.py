"""Tests for MCP stdio NDJSON JSON-RPC 2.0 server and CLI modes."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_deterministic_gates.client import ApifyGateClient
from mcp_deterministic_gates.server import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
    MCPServer,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_ndjson(server: MCPServer, lines: list[str]) -> list[dict[str, Any]]:
    stdin = io.StringIO("\n".join(lines) + "\n")
    stdout = io.StringIO()
    exit_code = server.serve_stdio(stdin=stdin, stdout=stdout)
    assert exit_code == 0
    raw = stdout.getvalue()
    if not raw:
        return []
    assert raw.endswith("\n")
    parsed: list[dict[str, Any]] = []
    for line in raw.splitlines():
        assert line.strip() == line  # single-line NDJSON, no extra trailing/leading whitespace
        parsed.append(json.loads(line))
    return parsed


def test_initialize_ping_and_tools_list() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(
        server,
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ],
    )
    assert len(responses) == 3
    assert responses[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert responses[0]["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert responses[1]["result"] == {}
    assert len(responses[2]["result"]["tools"]) == 5


def test_notifications_emit_zero_bytes_on_stdout() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}})
        + "\n"
    )
    stdout = io.StringIO()
    assert server.serve_stdio(stdin=stdin, stdout=stdout) == 0
    assert stdout.getvalue() == ""


def test_falsy_ids_zero_and_empty_string_are_preserved() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(
        server,
        [
            json.dumps({"jsonrpc": "2.0", "id": 0, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": "", "method": "ping"}),
        ],
    )
    assert responses[0]["id"] == 0
    assert type(responses[0]["id"]) is int
    assert responses[1]["id"] == ""


@pytest.mark.parametrize(
    ("raw_line", "expected_code"),
    [
        ("{not valid json", PARSE_ERROR),
        ("[]", INVALID_REQUEST),
        (json.dumps({"jsonrpc": "1.0", "id": 1, "method": "ping"}), INVALID_REQUEST),
        (json.dumps({"jsonrpc": "2.0", "id": True, "method": "ping"}), INVALID_REQUEST),
        (json.dumps({"jsonrpc": "2.0", "id": 1}), INVALID_REQUEST),
        (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "unknown/method"}), METHOD_NOT_FOUND),
        (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}), INVALID_PARAMS),
        (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "missing_tool"}}),
            INVALID_PARAMS,
        ),
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "spain_eu_b2b_tenders", "arguments": {"country": "ESP"}},
                }
            ),
            INVALID_PARAMS,
        ),
    ],
)
def test_jsonrpc_error_codes(raw_line: str, expected_code: int) -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(server, [raw_line])
    assert len(responses) == 1
    assert responses[0]["error"]["code"] == expected_code


def test_tools_call_runtime_errors_set_is_error_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APIFY_TOKEN", raising=False)
    monkeypatch.delenv("MCP_GATES_OFFLINE_DEMO", raising=False)
    server = MCPServer(ApifyGateClient(offline_demo=False))

    responses = _run_ndjson(
        server,
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "spain_eu_b2b_tenders",
                        "arguments": {"country": "ESP", "maxItems": 5},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "eu_invoice_verifactu_gate",
                        "arguments": {"sourceEndpointUrl": "https://127.0.0.1/hook"},
                    },
                }
            ),
        ],
    )
    assert responses[0]["result"]["isError"] is True
    err0 = json.loads(responses[0]["result"]["content"][0]["text"])
    assert err0["error"] == "MISSING_APIFY_TOKEN"

    assert responses[1]["result"]["isError"] is True
    err1 = json.loads(responses[1]["result"]["content"][0]["text"])
    assert err1["error"].startswith("SSRF_")


def test_tools_call_offline_demo_success() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(
        server,
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {
                        "name": "rag_citation_hallucination_gate",
                        "arguments": {"suiteName": "ci-smoke"},
                    },
                }
            )
        ],
    )
    res = responses[0]["result"]
    assert res["isError"] is False
    body = json.loads(res["content"][0]["text"])
    assert body["mode"] == "offline_demo"
    assert body["tool"] == "rag_citation_hallucination_gate"
    assert body["itemCount"] == 3


def test_stdout_never_receives_non_json_log_lines(capsys: pytest.CaptureFixture[str]) -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/custom_debug"})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        + "\n"
    )
    stdout = io.StringIO()
    server.serve_stdio(stdin=stdin, stdout=stdout)
    lines = stdout.getvalue().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["id"] == 7
    captured = capsys.readouterr()
    assert captured.out == ""


def test_cli_list_tools_and_demo(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-tools"]) == 0
    out_list = json.loads(capsys.readouterr().out)
    assert len(out_list["tools"]) == 5

    assert main(["--demo", "ecommerce_tukey_margin_sieve"]) == 0
    out_demo = json.loads(capsys.readouterr().out)
    assert out_demo["mode"] == "offline_demo"
    assert out_demo["tool"] == "ecommerce_tukey_margin_sieve"


def test_live_stdio_subprocess_pipe_end_to_end() -> None:
    env = dict(os.environ)
    env["MCP_GATES_OFFLINE_DEMO"] = "1"
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    requests = (
        json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"})
        + "\n"
        + json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "call-1",
                "method": "tools/call",
                "params": {
                    "name": "b2b_lead_triage_gdpr_gate",
                    "arguments": {"vertical": "legal_tax"},
                },
            }
        )
        + "\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_deterministic_gates.server", "--stdio"],
        input=requests,
        text=True,
        encoding="utf-8",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=15,
        check=True,
    )
    lines = proc.stdout.splitlines()
    assert len(lines) == 3  # notification emitted 0 lines
    r0, r1, r2 = (json.loads(line) for line in lines)
    assert r0["id"] == 0
    assert r0["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert len(r1["result"]["tools"]) == 5
    assert r2["result"]["isError"] is False
    payload = json.loads(r2["result"]["content"][0]["text"])
    assert payload["mode"] == "offline_demo"


@pytest.mark.parametrize(
    "bad_port_url",
    [
        "https://example.com:99999/hook",
        "https://example.com:abc/hook",
        "https://example.com:0/hook",
    ],
)
def test_stdio_tools_call_handles_invalid_port_without_crashing(bad_port_url: str) -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(
        server,
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "spain_eu_b2b_tenders",
                        "arguments": {
                            "country": "ESP",
                            "maxItems": 5,
                            "customEndpointUrl": bad_port_url,
                        },
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 100, "method": "ping"}),
        ],
    )
    assert len(responses) == 2
    assert responses[0]["id"] == 99
    assert responses[0]["result"]["isError"] is True
    err_payload = json.loads(responses[0]["result"]["content"][0]["text"])
    assert err_payload["error"] == "SSRF_INVALID_URL"
    assert responses[1] == {"jsonrpc": "2.0", "id": 100, "result": {}}


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "https://[::1/",
        "https://a]b/",
        "https://metadata.google.internal\u200b/",
        "https://\uffff.com/",
    ],
)
def test_stdio_tools_call_handles_malformed_ipv6_and_unicode_hosts_without_crashing(
    bad_endpoint: str,
) -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    responses = _run_ndjson(
        server,
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {
                        "name": "spain_eu_b2b_tenders",
                        "arguments": {
                            "country": "ESP",
                            "maxItems": 1,
                            "customEndpointUrl": bad_endpoint,
                        },
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 102, "method": "ping"}),
        ],
    )
    assert len(responses) == 2
    assert responses[0]["result"]["isError"] is True
    assert json.loads(responses[0]["result"]["content"][0]["text"])["error"] == "SSRF_INVALID_URL"
    assert responses[1] == {"jsonrpc": "2.0", "id": 102, "result": {}}


def test_stdio_handles_deep_nesting_huge_json_int_and_number_overflow_without_crashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    deep_line = '{"jsonrpc":"2.0","id":1,"method":"ping","params":' + "[" * 2000 + "]" * 2000 + "}"
    huge_id_line = '{"jsonrpc":"2.0","id":' + "9" * 5000 + ',"method":"ping"}'
    overflow_num_line = (
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":'
        '{"name":"eu_invoice_verifactu_gate","arguments":{"priceTolerancePct":'
        + "1"
        + "0" * 309
        + "}}}"
    )

    responses = _run_ndjson(
        server,
        [deep_line, huge_id_line, overflow_num_line, json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"})],
    )
    assert len(responses) == 4
    # Python 3.15 parses deep arrays iteratively (returning INVALID_PARAMS); <=3.14 raises RecursionError (PARSE_ERROR).
    assert responses[0]["error"]["code"] in (PARSE_ERROR, INVALID_PARAMS)
    assert responses[1]["error"]["code"] == PARSE_ERROR
    assert responses[2]["error"]["code"] == INVALID_PARAMS
    assert responses[3] == {"jsonrpc": "2.0", "id": 3, "result": {}}

    # Verify handle_line() path matches _handle_line_ndjson().
    assert server.handle_line(huge_id_line)["error"]["code"] == PARSE_ERROR  # type: ignore[index]

    # Deterministically verify RecursionError handling across all Python versions.
    def raise_recursion(_raw: str) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("mcp_deterministic_gates.server._JSON_LOADS", raise_recursion)
    assert server.handle_line("{}")["error"]["code"] == PARSE_ERROR  # type: ignore[index]
    assert json.loads(server._handle_line_ndjson("{}"))["error"]["code"] == PARSE_ERROR  # type: ignore[arg-type]
    assert main(["--demo", "eu_invoice_verifactu_gate", "--input-json", "{}"]) == 2

    monkeypatch.undo()
    assert main(["--demo", "eu_invoice_verifactu_gate", "--input-json", "9" * 5000]) == 2


def test_rejects_non_finite_ids_and_non_standard_json_constants() -> None:
    from mcp_deterministic_gates.server import _COMPACT_ENCODER

    assert _COMPACT_ENCODER.allow_nan is False

    def _strict_reject(token: str) -> Any:
        raise AssertionError(f"Emitted non-RFC-8259 JSON constant: {token}")

    server = MCPServer(ApifyGateClient(offline_demo=True))
    cases = [
        ('{"jsonrpc":"2.0","id":1e309,"method":"ping"}', INVALID_REQUEST),
        ('{"jsonrpc":"2.0","id":-1e309,"method":"ping"}', INVALID_REQUEST),
        ('{"jsonrpc":"2.0","id":NaN,"method":"ping"}', PARSE_ERROR),
        ('{"jsonrpc":"2.0","id":Infinity,"method":"ping"}', PARSE_ERROR),
        ('{"jsonrpc":"2.0","id":-Infinity,"method":"ping"}', PARSE_ERROR),
    ]
    stdin_lines = [raw for raw, _ in cases] + [
        '{"jsonrpc":"2.0","id":1.5,"method":"ping"}',
        '{"jsonrpc":"2.0","id":99,"method":"ping"}',
    ]
    stdout = io.StringIO()
    assert server.serve_stdio(stdin=io.StringIO("\n".join(stdin_lines) + "\n"), stdout=stdout) == 0

    raw_out_lines = stdout.getvalue().splitlines()
    assert len(raw_out_lines) == len(stdin_lines)
    parsed = [json.loads(line, parse_constant=_strict_reject) for line in raw_out_lines]

    for idx, (raw_in, expected_code) in enumerate(cases):
        assert parsed[idx]["id"] is None
        assert parsed[idx]["error"]["code"] == expected_code
        # handle_line() path must match _handle_line_ndjson().
        direct = server.handle_line(raw_in)
        assert direct is not None
        assert direct["id"] is None
        assert direct["error"]["code"] == expected_code

    assert parsed[-2] == {"jsonrpc": "2.0", "id": 1.5, "result": {}}
    assert parsed[-1] == {"jsonrpc": "2.0", "id": 99, "result": {}}
    assert main(["--demo", "eu_invoice_verifactu_gate", "--input-json", '{"priceTolerancePct":NaN}']) == 2


def test_malformed_objects_without_id_return_invalid_request_while_notifications_stay_silent() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    malformed = [
        "{}",
        json.dumps({"jsonrpc": "1.0", "method": "ping"}),
        json.dumps({"jsonrpc": "2.0"}),
        json.dumps({"jsonrpc": "2.0", "method": ""}),
        json.dumps({"jsonrpc": "2.0", "method": 1, "params": "bar"}),
    ]
    for raw in malformed:
        direct = server.handle_line(raw)
        assert direct is not None
        assert direct["id"] is None
        assert direct["error"]["code"] == INVALID_REQUEST

        ndjson = server._handle_line_ndjson(raw)
        assert ndjson is not None
        decoded = json.loads(ndjson)
        assert decoded["id"] is None
        assert decoded["error"]["code"] == INVALID_REQUEST

    # Structurally valid notifications without "id" still emit 0 bytes.
    valid_notifications = [
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/custom"}),
    ]
    responses = _run_ndjson(server, malformed + valid_notifications)
    assert len(responses) == len(malformed)
    assert all(r["id"] is None and r["error"]["code"] == INVALID_REQUEST for r in responses)


def test_stdio_strict_utf8_input_and_lf_only_output_without_crashing() -> None:
    server = MCPServer(ApifyGateClient(offline_demo=True))
    raw_in = io.BytesIO(
        b'{"jsonrpc":"2.0","id":1,"method":"ping","bad":"\xff\xfe"}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
    )
    in_wrapper = io.TextIOWrapper(raw_in, encoding="utf-8", errors="replace")
    raw_out = io.BytesIO()
    out_wrapper = io.TextIOWrapper(raw_out, encoding="utf-8", errors="replace", newline="\r\n")

    assert server.serve_stdio(stdin=in_wrapper, stdout=out_wrapper) == 0
    assert in_wrapper.errors == "strict"
    assert out_wrapper.errors == "strict"
    out_wrapper.flush()

    out_bytes = raw_out.getvalue()
    assert b"\r\n" not in out_bytes
    lines = out_bytes.decode("utf-8", errors="strict").splitlines()
    assert len(lines) == 2
    r0, r1 = (json.loads(line) for line in lines)
    assert r0["id"] is None
    assert r0["error"]["code"] == PARSE_ERROR
    assert r1 == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # Verify real subprocess stdio pipe: strict UTF-8 recovery, surrogate resilience, and LF-only output.
    env = dict(os.environ)
    env["MCP_GATES_OFFLINE_DEMO"] = "1"
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_deterministic_gates.server", "--stdio"],
        input=(
            b'{"bad":"\xff"}\n'
            b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}\n'
            b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n'
        ),
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=15,
        check=True,
    )
    assert b"\r\n" not in proc.stdout
    sub_lines = proc.stdout.decode("utf-8", errors="strict").splitlines()
    assert len(sub_lines) == 3
    s0, s1, s2 = (json.loads(line) for line in sub_lines)
    assert s0["error"]["code"] == PARSE_ERROR
    assert s1["error"]["code"] == PARSE_ERROR
    assert s2 == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_stdio_survives_transport_exceptions_and_returns_is_error_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import http.client
    import socket
    import ssl
    import urllib.request

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    secret = "tok_stdio_secret_abc123"
    errors = iter(
        [
            http.client.IncompleteRead(b"partial", expected=100),
            ssl.SSLError(f"ssl failure {secret}"),
            ConnectionResetError(f"reset {secret}"),
        ]
    )

    class _BoomResp:
        status = 200

        def read(self, amt: int | None = None) -> bytes:
            raise next(errors)

        def __enter__(self) -> _BoomResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: _BoomResp())
    server = MCPServer(ApifyGateClient(token=secret, base_url="https://api.apify.com", offline_demo=False))
    call_req = lambda rid: json.dumps(
        {
            "jsonrpc": "2.0",
            "id": rid,
            "method": "tools/call",
            "params": {"name": "eu_invoice_verifactu_gate", "arguments": {}},
        }
    )
    responses = _run_ndjson(
        server,
        [
            call_req(1),
            call_req(2),
            call_req(3),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
        ],
    )
    assert len(responses) == 4
    for idx in range(3):
        assert responses[idx]["result"]["isError"] is True
        raw_text = responses[idx]["result"]["content"][0]["text"]
        assert secret not in raw_text
        assert json.loads(raw_text)["error"] == "NETWORK_ERROR"
    assert responses[3] == {"jsonrpc": "2.0", "id": 4, "result": {}}
