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
        # We drive uvicorn directly (instead of mcp.run) so we can set
        # timeout_keep_alive=0, which fixes the "empty reply" issue when
        # OpenWebUI runs in Docker on Windows connecting to this Ubuntu server.
        # Docker's HTTP client gets confused by keep-alive connections across
        # the Windows→Ubuntu NAT boundary — disabling keep-alive makes every
        # request fully self-contained and solves the empty reply problem.
        import uvicorn
        import anyio

        logger.info(
            "Running Streamable HTTP (stateless, no keep-alive) on %s:%d  →  http://<host>:%d/mcp",
            settings.mcp_server_host, settings.mcp_server_port, settings.mcp_server_port,
        )

        starlette_app = mcp.streamable_http_app()

        config = uvicorn.Config(
            starlette_app,
            host=settings.mcp_server_host,
            port=settings.mcp_server_port,
            log_level="info",
            # Disable keep-alive — each request gets its own connection.
            # Fixes Docker/NAT "empty reply" issue on Windows host → Ubuntu server.
            timeout_keep_alive=0,
            # h2 disabled — plain HTTP/1.1 only, most compatible with Docker
            http="h11",
        )
        server = uvicorn.Server(config)
        anyio.run(server.serve)


if __name__ == "__main__":
    main()
