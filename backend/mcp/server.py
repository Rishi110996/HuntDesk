"""HuntDesk MCP Server — entry point.

Registers all tools and starts the server.
Can run via SSE (for OpenWebUI) or stdio (for local testing).

Usage:
    python -m backend.mcp           # SSE mode (for OpenWebUI)
    python -m backend.mcp --stdio   # stdio mode (for testing)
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
if _MCP_V2:
    mcp = _MCPServer(name="HuntDesk", description=_DESC)
else:
    mcp = _MCPServer(name="HuntDesk", instructions=_DESC)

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
    else:
        host = settings.mcp_server_host
        port = settings.mcp_server_port
        logger.info("Running SSE on %s:%d", host, port)
        mcp.run(transport="sse", host=host, port=port)


if __name__ == "__main__":
    main()
