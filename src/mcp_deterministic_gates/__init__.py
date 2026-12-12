"""Deterministic KiberLabs MCP stdio server and typed Apify Actor client."""

from __future__ import annotations

from typing import Any

from mcp_deterministic_gates.client import ApifyGateClient, normalize_actor_id
from mcp_deterministic_gates.models import (
    ActorToolSpec,
    GateError,
    GateRunResult,
    validate_https_url,
)
from mcp_deterministic_gates.tools import TOOL_DEFINITIONS, TOOLS_BY_NAME

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ActorToolSpec",
    "ApifyGateClient",
    "GateError",
    "GateRunResult",
    "MCPServer",
    "TOOL_DEFINITIONS",
    "TOOLS_BY_NAME",
    "main",
    "normalize_actor_id",
    "validate_https_url",
]


def __getattr__(name: str) -> Any:
    # Lazy import avoids runpy RuntimeWarning when executing `python -m mcp_deterministic_gates.server`
    if name in ("MCPServer", "main"):
        from mcp_deterministic_gates import server

        return getattr(server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
