"""MCP stdio JSON-RPC 2.0 server (NDJSON) and CLI entrypoint."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from functools import lru_cache, partial
import json
import logging
import math
import sys
from typing import Any, TextIO

from mcp_deterministic_gates.client import ApifyGateClient, _offline_demo_items
from mcp_deterministic_gates.models import GateError, GateRunResult
from mcp_deterministic_gates.tools import (
    DEMO_DEFAULT_ARGUMENTS,
    TOOL_DEFINITIONS,
    TOOLS_BY_NAME,
    _validate_tool_args_dict,
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "mcp-deterministic-gates"
SERVER_VERSION = "0.1.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

logger = logging.getLogger("mcp_deterministic_gates")

def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


_JSON_LOADS = partial(json.loads, parse_constant=_reject_constant)
_COMPACT_ENCODER = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)
_COMPACT_ENCODE = _COMPACT_ENCODER.encode
_MISSING = object()

_INITIALIZE_RESULT_JSON = _COMPACT_ENCODE(
    {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
        },
    }
)
_TOOLS_LIST_RESULT_JSON = _COMPACT_ENCODE({"tools": TOOL_DEFINITIONS})
_LIST_TOOLS_CLI_JSON = _TOOLS_LIST_RESULT_JSON + "\n"
_EMPTY_RESULT_JSON = "{}"


@lru_cache(maxsize=64)
def _offline_demo_text_pair(tool_name: str, arg1: str, arg2: str) -> tuple[str, str]:
    spec = TOOLS_BY_NAME[tool_name]
    args: dict[str, Any] = {}
    if tool_name == "spain_eu_b2b_tenders":
        args = {"country": arg1, "query": arg2}
    elif tool_name == "rag_citation_hallucination_gate":
        args = {"suiteName": arg1}
    res = GateRunResult(
        tool_name=tool_name,
        actor_id=spec.actor_id,
        mode="offline_demo",
        items=_offline_demo_items(tool_name, args),
        endpoint_url="offline://demo",
    )
    raw_text = _COMPACT_ENCODE(res.to_dict())
    return raw_text, _COMPACT_ENCODE(raw_text)


def _offline_demo_cache_key(tool_name: str, args: dict[str, Any]) -> tuple[str, str, str] | None:
    if tool_name == "spain_eu_b2b_tenders":
        country = args.get("country", "ESP")
        query = args.get("query", "software")
        if len(query) <= 128:
            return (tool_name, country, query)
        return None
    if tool_name == "rag_citation_hallucination_gate":
        suite = args.get("suiteName", "rag-eval-suite")
        if len(suite) <= 128:
            return (tool_name, suite, "")
        return None
    if tool_name in (
        "eu_invoice_verifactu_gate",
        "b2b_lead_triage_gdpr_gate",
        "ecommerce_tukey_margin_sieve",
    ):
        return (tool_name, "", "")
    return None


def _configure_stderr_logging() -> None:
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def _reconfigure_utf8(
    stream: TextIO,
    *,
    errors: str = "strict",
    newline: str | None = None,
) -> None:
    reconf = getattr(stream, "reconfigure", None)
    if callable(reconf):
        try:
            if newline is not None:
                reconf(encoding="utf-8", errors=errors, newline=newline)
            else:
                reconf(encoding="utf-8", errors=errors)
        except (OSError, ValueError):
            pass


def _iter_strict_lines(in_stream: TextIO) -> Iterator[str | None]:
    """Yield decoded UTF-8 lines, or None when an input line fails strict UTF-8 decoding."""
    raw_buf = getattr(in_stream, "buffer", None)
    if raw_buf is not None and callable(getattr(raw_buf, "readline", None)):
        readline_bytes = raw_buf.readline
        while True:
            raw_bytes = readline_bytes()
            if not raw_bytes:
                break
            try:
                yield raw_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                yield None
        return

    readline = getattr(in_stream, "readline", None)
    if callable(readline):
        while True:
            try:
                raw_line = readline()
            except UnicodeDecodeError:
                yield None
                continue
            if not raw_line:
                break
            yield raw_line
        return

    iterator = iter(in_stream)
    while True:
        try:
            raw_line = next(iterator)
        except StopIteration:
            break
        except UnicodeDecodeError:
            yield None
            continue
        yield raw_line


def _jsonrpc_result(req_id: str | int | float, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: str | int | float | None,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


_UTF8_PARSE_ERROR_NDJSON = (
    _COMPACT_ENCODE(_jsonrpc_error(None, PARSE_ERROR, "Parse error: invalid UTF-8 input")) + "\n"
)
_SURROGATE_PARSE_ERROR_NDJSON = (
    _COMPACT_ENCODE(
        _jsonrpc_error(None, PARSE_ERROR, "Parse error: non-UTF-8 surrogate codepoints")
    )
    + "\n"
)


def _is_valid_id(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, float):
        return math.isfinite(val)
    return isinstance(val, (str, int))


class MCPServer:
    """Stateless NDJSON MCP server handling JSON-RPC 2.0 requests."""

    __slots__ = ("client",)

    def __init__(self, client: ApifyGateClient | None = None) -> None:
        self.client = client if client is not None else ApifyGateClient()

    def handle_line(self, raw_line: str) -> dict[str, Any] | None:
        """Process one NDJSON line and return a JSON-RPC response dict, or None for notifications."""
        try:
            payload = _JSON_LOADS(raw_line)
        except json.JSONDecodeError as exc:
            return _jsonrpc_error(None, PARSE_ERROR, f"Parse error: {exc.msg}")
        except (ValueError, RecursionError):
            return _jsonrpc_error(None, PARSE_ERROR, "Parse error: invalid or overly complex JSON")

        if not isinstance(payload, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: expected JSON object")

        req_id = payload.get("id", _MISSING)
        has_id = req_id is not _MISSING
        if not has_id:
            req_id = None
        elif not _is_valid_id(req_id):
            return _jsonrpc_error(
                None,
                INVALID_REQUEST,
                "Invalid Request: 'id' must be a string or number",
            )

        if payload.get("jsonrpc") != "2.0":
            return _jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'")

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'method' must be a non-empty string")

        params = payload.get("params", _MISSING)
        if params is _MISSING:
            params = None
        elif params is not None and not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: expected JSON object")

        # Notifications (no "id" key) MUST emit zero bytes on stdout
        if not has_id:
            if method not in ("notifications/initialized", "notifications/cancelled"):
                logger.debug("Ignoring unknown notification: %s", method)
            return None

        assert req_id is not None  # preserved even when req_id == 0 or req_id == ""

        if method == "tools/call":
            return self._handle_tools_call(req_id, params)

        if method == "initialize":
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            )

        if method == "notifications/initialized":
            return _jsonrpc_result(req_id, {})

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        return _jsonrpc_error(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def _handle_tools_call(
        self,
        req_id: str | int | float,
        params: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'params' object is required")

        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string")

        if tool_name not in TOOLS_BY_NAME:
            return _jsonrpc_error(req_id, INVALID_PARAMS, f"Unknown tool: {tool_name}")

        arguments = params.get("arguments", {})
        if arguments is not None and not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'arguments' must be an object")

        try:
            client = self.client
            if (
                type(client) is ApifyGateClient
                and type(client).run_tool is ApifyGateClient.run_tool
                and (client._explicit_offline_demo if client._explicit_offline_demo is not None else client.is_offline_demo())
            ):
                validated = _validate_tool_args_dict(tool_name, arguments or {})
                if validated:
                    validated = client._validate_endpoint_overrides(validated)
                cache_key = _offline_demo_cache_key(tool_name, validated)
                if cache_key is not None:
                    raw_text, _ = _offline_demo_text_pair(*cache_key)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": raw_text}],
                            "isError": False,
                        },
                    }
            result = client.run_tool(tool_name, arguments or {})
        except GateError as exc:
            if exc.code in ("INVALID_PARAMS", "UNKNOWN_TOOL"):
                return _jsonrpc_error(req_id, INVALID_PARAMS, exc.message, data=exc.to_dict())
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": _COMPACT_ENCODE(exc.to_dict()),
                        }
                    ],
                    "isError": True,
                },
            )

        return _jsonrpc_result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": _COMPACT_ENCODE(result.to_dict()),
                    }
                ],
                "isError": False,
            },
        )

    def _handle_line_ndjson(self, raw_line: str) -> str | None:
        """Fast NDJSON framing path avoiding wrapper dict allocations and static re-serialization."""
        try:
            payload = _JSON_LOADS(raw_line)
        except json.JSONDecodeError as exc:
            return _COMPACT_ENCODE(_jsonrpc_error(None, PARSE_ERROR, f"Parse error: {exc.msg}")) + "\n"
        except (ValueError, RecursionError):
            return (
                _COMPACT_ENCODE(_jsonrpc_error(None, PARSE_ERROR, "Parse error: invalid or overly complex JSON"))
                + "\n"
            )

        if not isinstance(payload, dict):
            return _COMPACT_ENCODE(_jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: expected JSON object")) + "\n"

        req_id = payload.get("id", _MISSING)
        has_id = req_id is not _MISSING
        if not has_id:
            req_id = None
        elif not _is_valid_id(req_id):
            return (
                _COMPACT_ENCODE(
                    _jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: 'id' must be a string or number")
                )
                + "\n"
            )

        if payload.get("jsonrpc") != "2.0":
            return (
                _COMPACT_ENCODE(_jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'"))
                + "\n"
            )

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return (
                _COMPACT_ENCODE(
                    _jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'method' must be a non-empty string")
                )
                + "\n"
            )

        params = payload.get("params", _MISSING)
        if params is _MISSING:
            params = None
        elif params is not None and not isinstance(params, dict):
            if not has_id:
                return None
            return _COMPACT_ENCODE(_jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: expected JSON object")) + "\n"

        if not has_id:
            if method not in ("notifications/initialized", "notifications/cancelled"):
                logger.debug("Ignoring unknown notification: %s", method)
            return None

        encoded_id = _COMPACT_ENCODE(req_id)

        if method == "tools/call":
            if not isinstance(params, dict):
                return (
                    _COMPACT_ENCODE(
                        _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'params' object is required")
                    )
                    + "\n"
                )
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return (
                    _COMPACT_ENCODE(
                        _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string")
                    )
                    + "\n"
                )
            if tool_name not in TOOLS_BY_NAME:
                return _COMPACT_ENCODE(_jsonrpc_error(req_id, INVALID_PARAMS, f"Unknown tool: {tool_name}")) + "\n"
            arguments = params.get("arguments", {})
            if arguments is not None and not isinstance(arguments, dict):
                return (
                    _COMPACT_ENCODE(
                        _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'arguments' must be an object")
                    )
                    + "\n"
                )
            try:
                client = self.client
                if (
                    type(client) is ApifyGateClient
                    and type(client).run_tool is ApifyGateClient.run_tool
                    and (client._explicit_offline_demo if client._explicit_offline_demo is not None else client.is_offline_demo())
                ):
                    validated = _validate_tool_args_dict(tool_name, arguments or {})
                    if validated:
                        validated = client._validate_endpoint_overrides(validated)
                    cache_key = _offline_demo_cache_key(tool_name, validated)
                    if cache_key is not None:
                        _, escaped_inner = _offline_demo_text_pair(*cache_key)
                        return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{{"content":[{{"type":"text","text":{escaped_inner}}}],"isError":false}}}}\n'
                result = client.run_tool(tool_name, arguments or {})
            except GateError as exc:
                if exc.code in ("INVALID_PARAMS", "UNKNOWN_TOOL"):
                    return (
                        _COMPACT_ENCODE(_jsonrpc_error(req_id, INVALID_PARAMS, exc.message, data=exc.to_dict()))
                        + "\n"
                    )
                inner = _COMPACT_ENCODE(_COMPACT_ENCODE(exc.to_dict()))
                return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{{"content":[{{"type":"text","text":{inner}}}],"isError":true}}}}\n'

            inner = _COMPACT_ENCODE(_COMPACT_ENCODE(result.to_dict()))
            return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{{"content":[{{"type":"text","text":{inner}}}],"isError":false}}}}\n'

        if method == "ping" or method == "notifications/initialized":
            return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{_EMPTY_RESULT_JSON}}}\n'

        if method == "initialize":
            return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{_INITIALIZE_RESULT_JSON}}}\n'

        if method == "tools/list":
            return f'{{"jsonrpc":"2.0","id":{encoded_id},"result":{_TOOLS_LIST_RESULT_JSON}}}\n'

        return _COMPACT_ENCODE(_jsonrpc_error(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")) + "\n"

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the NDJSON stdio loop until EOF."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        _reconfigure_utf8(in_stream, errors="strict")
        _reconfigure_utf8(out_stream, errors="strict", newline="\n")

        fast_dispatch = type(self).handle_line is MCPServer.handle_line
        write = out_stream.write
        flush = out_stream.flush

        if fast_dispatch:
            handle_ndjson = self._handle_line_ndjson
            for raw_line in _iter_strict_lines(in_stream):
                if raw_line is None:
                    write(_UTF8_PARSE_ERROR_NDJSON)
                    flush()
                    continue
                if not raw_line or raw_line.isspace():
                    continue
                encoded = handle_ndjson(raw_line)
                if encoded is not None:
                    try:
                        write(encoded)
                    except UnicodeEncodeError:
                        write(_SURROGATE_PARSE_ERROR_NDJSON)
                    flush()
        else:
            for raw_line in _iter_strict_lines(in_stream):
                if raw_line is None:
                    write(_UTF8_PARSE_ERROR_NDJSON)
                    flush()
                    continue
                stripped = raw_line.strip()
                if not stripped:
                    continue
                response = self.handle_line(stripped)
                if response is None:
                    continue
                try:
                    write(_COMPACT_ENCODE(response) + "\n")
                except UnicodeEncodeError:
                    write(_SURROGATE_PARSE_ERROR_NDJSON)
                flush()
        return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-deterministic-gates",
        description="KiberLabs deterministic MCP stdio server for 5 Apify verification gates.",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run the NDJSON MCP JSON-RPC 2.0 server over stdin/stdout (default).",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print the 5 MCP tool definitions as JSON and exit.",
    )
    parser.add_argument(
        "--demo",
        metavar="TOOL_NAME",
        help="Run a single tool in explicit offline_demo mode and print the deterministic output.",
    )
    parser.add_argument(
        "--input-json",
        default="",
        help="Optional JSON object string passed as tool arguments with --demo.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {SERVER_VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stderr_logging()
    _reconfigure_utf8(sys.stdout, errors="strict", newline="\n")
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_tools:
        sys.stdout.write(_LIST_TOOLS_CLI_JSON)
        sys.stdout.flush()
        return 0

    if args.demo:
        if args.demo not in TOOLS_BY_NAME:
            sys.stderr.write(f"Unknown demo tool '{args.demo}'. Available: {', '.join(TOOLS_BY_NAME)}\n")
            return 2
        if args.input_json.strip():
            try:
                tool_args = _JSON_LOADS(args.input_json)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"Invalid --input-json: {exc.msg}\n")
                return 2
            except (ValueError, RecursionError):
                sys.stderr.write("Invalid --input-json: invalid or overly complex JSON\n")
                return 2
        else:
            tool_args = dict(DEMO_DEFAULT_ARGUMENTS[args.demo])

        try:
            client = ApifyGateClient(offline_demo=True)
            result = client.run_tool(args.demo, tool_args)
        except GateError as exc:
            sys.stderr.write(_COMPACT_ENCODE(exc.to_dict()) + "\n")
            return 1

        sys.stdout.write(_COMPACT_ENCODE(result.to_dict()) + "\n")
        sys.stdout.flush()
        return 0

    try:
        server = MCPServer()
    except GateError as exc:
        sys.stderr.write(f"Startup configuration error: {exc.message}\n")
        return 1
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
