"""ThreatDesk MCP Server — entry point.

Registers all tools and starts the server.
Can run via SSE (for OpenWebUI) or stdio (for local testing).

Usage:
    # SSE mode (for OpenWebUI integration)
    python -m backend.mcp.server

    # Stdio mode (for testing with MCP Inspector)
    python -m backend.mcp.server --stdio
"""
from __future__ import annotations
import sys
import logging
from mcp.server.mcpserver import MCPServer

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
logger = logging.getLogger("threatdesk.mcp")

# Create the MCP server instance
mcp = MCPServer(
    name="ThreatDesk",
    version="0.1.0",
    description=(
        "ThreatDesk — LLM-assisted malware intelligence and hunting platform. "
        "Tools for blog processing, IOC extraction, VirusTotal, MalwareBazaar, "
        "URLhaus, ThreatFox, urlscan, Hybrid Analysis, AndroAI analysis, "
        "enrichment, sample acquisition, and database queries."
    ),
)

# ── Register all tool modules ─────────────────────────────────────────────────
# Each module registers its tools on import by calling mcp.tool()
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

    # Initialise database
    settings.ensure_directories()
    init_db()
    logger.info("ThreatDesk MCP Server starting...")
    logger.info("Config: %s", settings.summary())

    if "--stdio" in sys.argv:
        logger.info("Running in stdio mode")
        import asyncio
        asyncio.run(mcp.run_stdio_async())
    else:
        host = settings.mcp_server_host
        port = settings.mcp_server_port
        logger.info("Running SSE on %s:%d", host, port)
        import asyncio
        asyncio.run(mcp.run_sse_async(host=host, port=port))


if __name__ == "__main__":
    main()
