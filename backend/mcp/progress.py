"""Progress reporting helpers for MCP tools.

FastMCP Context lets tools send real-time log messages back to OpenWebUI
while running. The user sees these as streaming output during long tasks
instead of a blank spinner.

Usage in a tool:
    from mcp.server.fastmcp import Context
    from backend.mcp.progress import progress

    @mcp.tool(...)
    async def my_tool(query: str, ctx: Context) -> dict:
        await progress(ctx, 1, 5, "🔍 Fetching blog...")
        result = await fetch_blog(query)
        await progress(ctx, 2, 5, "🧠 Extracting IOCs...")
        ...

Context is OPTIONAL — FastMCP only injects it if the parameter is present.
Tools without ctx still work normally, they just don't emit progress.
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)


async def progress(ctx, step: int, total: int, message: str) -> None:
    """Emit a progress update to the MCP client (OpenWebUI).

    Shows as a log message in the chat and updates the progress indicator.
    Safe to call even if ctx is None (graceful no-op).

    Args:
        ctx:     FastMCP Context object injected by the tool decorator.
        step:    Current step number (1-based).
        total:   Total number of steps.
        message: Human-readable status message shown to the user.
    """
    if ctx is None:
        logger.info("[Progress %d/%d] %s", step, total, message)
        return
    try:
        # Send a log message — shown as streaming text in OpenWebUI
        ctx.info(f"[{step}/{total}] {message}")
        # Also update the progress bar if OpenWebUI supports it
        ctx.report_progress(progress=float(step), total=float(total), message=message)
    except Exception:
        # Progress is best-effort — never fail the tool because of it
        logger.info("[Progress %d/%d] %s", step, total, message)


async def emit(ctx, message: str) -> None:
    """Emit a plain status message without step counting.

    Use for sub-step updates within a larger step.
    """
    if ctx is None:
        logger.info("[Status] %s", message)
        return
    try:
        ctx.info(message)
    except Exception:
        logger.info("[Status] %s", message)


async def warn(ctx, message: str) -> None:
    """Emit a warning message."""
    if ctx is None:
        logger.warning("[Warning] %s", message)
        return
    try:
        ctx.warning(message)
    except Exception:
        logger.warning("[Warning] %s", message)
