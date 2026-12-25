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
