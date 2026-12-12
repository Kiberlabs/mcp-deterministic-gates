"""MCP stdio JSON-RPC 2.0 server (NDJSON) and CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Any, TextIO

from mcp_deterministic_gates.client import ApifyGateClient
from mcp_deterministic_gates.models import GateError
from mcp_deterministic_gates.tools import (
    DEMO_DEFAULT_ARGUMENTS,
    TOOL_DEFINITIONS,
    TOOLS_BY_NAME,
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "mcp-deterministic-gates"
SERVER_VERSION = "0.1.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

logger = logging.getLogger("mcp_deterministic_gates")


def _configure_stderr_logging() -> None:
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def _reconfigure_utf8(stream: TextIO) -> None:
    reconf = getattr(stream, "reconfigure", None)
    if callable(reconf):
        try:
            reconf(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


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


def _is_valid_id(val: Any) -> bool:
    return isinstance(val, (str, int, float)) and not isinstance(val, bool)


class MCPServer:
    """Stateless NDJSON MCP server handling JSON-RPC 2.0 requests."""

    def __init__(self, client: ApifyGateClient | None = None) -> None:
        self.client = client if client is not None else ApifyGateClient()

    def handle_line(self, raw_line: str) -> dict[str, Any] | None:
        """Process one NDJSON line and return a JSON-RPC response dict, or None for notifications."""
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return _jsonrpc_error(None, PARSE_ERROR, f"Parse error: {exc.msg}")

        if not isinstance(payload, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: expected JSON object")

        has_id = "id" in payload
        req_id = payload.get("id")
        if has_id and not _is_valid_id(req_id):
            return _jsonrpc_error(
                None,
                INVALID_REQUEST,
                "Invalid Request: 'id' must be a string or number",
            )

        if payload.get("jsonrpc") != "2.0":
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'")

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'method' must be a non-empty string")

        params = payload.get("params")
        if "params" in payload and params is not None and not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: expected JSON object")

        # Notifications (no "id" key) MUST emit zero bytes on stdout
        if not has_id:
            if method not in ("notifications/initialized", "notifications/cancelled"):
                logger.debug("Ignoring unknown notification: %s", method)
            return None

        assert req_id is not None  # preserved even when req_id == 0 or req_id == ""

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

        if method == "tools/call":
            return self._handle_tools_call(req_id, params)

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
            result = self.client.run_tool(tool_name, arguments or {})
        except GateError as exc:
            if exc.code in ("INVALID_PARAMS", "UNKNOWN_TOOL"):
                return _jsonrpc_error(req_id, INVALID_PARAMS, exc.message, data=exc.to_dict())
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(exc.to_dict(), ensure_ascii=False),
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
                        "text": json.dumps(result.to_dict(), ensure_ascii=False),
                    }
                ],
                "isError": False,
            },
        )

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the NDJSON stdio loop until EOF."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        _reconfigure_utf8(in_stream)
        _reconfigure_utf8(out_stream)

        for raw_line in in_stream:
            stripped = raw_line.strip()
            if not stripped:
                continue
            response = self.handle_line(stripped)
            if response is None:
                continue
            out_stream.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
            out_stream.flush()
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
    _reconfigure_utf8(sys.stdout)
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_tools:
        sys.stdout.write(json.dumps({"tools": TOOL_DEFINITIONS}, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if args.demo:
        if args.demo not in TOOLS_BY_NAME:
            sys.stderr.write(f"Unknown demo tool '{args.demo}'. Available: {', '.join(TOOLS_BY_NAME)}\n")
            return 2
        if args.input_json.strip():
            try:
                tool_args = json.loads(args.input_json)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"Invalid --input-json: {exc.msg}\n")
                return 2
        else:
            tool_args = dict(DEMO_DEFAULT_ARGUMENTS[args.demo])

        try:
            client = ApifyGateClient(offline_demo=True)
            result = client.run_tool(args.demo, tool_args)
        except GateError as exc:
            sys.stderr.write(json.dumps(exc.to_dict(), ensure_ascii=False) + "\n")
            return 1

        sys.stdout.write(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")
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
