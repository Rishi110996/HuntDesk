"""HuntDesk MCP Server — entry point.

Registers all tools and starts the server.
Default transport is Streamable HTTP (native OpenWebUI support).

Usage:
    python -m backend.mcp                   # Streamable HTTP (default, for OpenWebUI)
    python -m backend.mcp --sse             # SSE transport
    python -m backend.mcp --stdio           # stdio (for local testing / MCP Inspector)
"""
from __future__ import annotations
import sys
import logging

# Support both MCP v1.x (FastMCP) and v2.x (MCPServer)
_MCP_V2 = False
try:
    from mcp.server.fastmcp import FastMCP as _MCPServer  # v1.x
except ImportError:
    from mcp.server.mcpserver import MCPServer as _MCPServer  # v2.x
    _MCP_V2 = True

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
logger = logging.getLogger("huntdesk.mcp")

_DESC = (
    "HuntDesk — LLM-assisted malware intelligence and hunting platform. "
    "Tools for blog processing, IOC extraction, VirusTotal, MalwareBazaar, "
    "URLhaus, ThreatFox, urlscan, Hybrid Analysis, AndroAI analysis, "
    "enrichment, sample acquisition, and database queries."
)

# Create the MCP server instance — API differs between v1 and v2
# v1.x FastMCP takes host/port at init; v2.x MCPServer takes them at run time.
def _create_server() -> _MCPServer:
    from backend.core.config import settings
    if _MCP_V2:
        return _MCPServer(name="HuntDesk", description=_DESC)
    else:
        return _MCPServer(
            name="HuntDesk", instructions=_DESC,
            host=settings.mcp_server_host, port=settings.mcp_server_port,
            # stateless_http=True: each tool call is a self-contained POST→JSON.
            # No persistent SSE sessions needed. Required for OpenWebUI in Docker
            # behind NAT. Zero quality difference — results are identical.
            stateless_http=True,
        )

mcp = _create_server()

# ── Register all tool modules ─────────────────────────────────────────────────
from backend.mcp.tools import blog_tools       # noqa: E402, F401
from backend.mcp.tools import vt_tools          # noqa: E402, F401
from backend.mcp.tools import enrichment_tools  # noqa: E402, F401
from backend.mcp.tools import sample_tools      # noqa: E402, F401
from backend.mcp.tools import androai_tools     # noqa: E402, F401
from backend.mcp.tools import db_tools          # noqa: E402, F401
from backend.mcp.tools import workflow_tools    # noqa: E402, F401
from backend.mcp.tools import zfabric_tools     # noqa: E402, F401


def main():
    """Run the MCP server."""
    from backend.core.config import settings
    from backend.core.database import init_db

    settings.ensure_directories()
    init_db()
    logger.info("HuntDesk MCP Server starting...")
    logger.info("Config: %s", settings.summary())

    if "--stdio" in sys.argv:
        logger.info("Running in stdio mode")
        mcp.run(transport="stdio")

    elif "--sse" in sys.argv:
        logger.info("Running SSE on %s:%d", settings.mcp_server_host, settings.mcp_server_port)
        mcp.run(transport="sse")

    else:
        # Default: Streamable HTTP stateless — native OpenWebUI support.
        # When OpenWebUI runs on the same Ubuntu server (native or Docker with
        # --network host), use: http://localhost:8765/mcp
        # If OpenWebUI runs in Docker on Ubuntu: http://172.17.0.1:8765/mcp
        logger.info(
            "Running Streamable HTTP (stateless) on %s:%d",
            settings.mcp_server_host, settings.mcp_server_port,
        )
        logger.info(
            "OpenWebUI MCP URL: http://localhost:%d/mcp  "
            "(or http://172.17.0.1:%d/mcp if OpenWebUI is in Docker on this machine)",
            settings.mcp_server_port, settings.mcp_server_port,
        )
        mcp.run(transport="streamable-http")


if __name__ == "__main__":
    main()
