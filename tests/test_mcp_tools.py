"""Tests for Phase 1E — MCP server and tool registration."""
from __future__ import annotations


def test_mcp_server_creates():
    """MCPServer instance is created successfully."""
    from backend.mcp.server import mcp
    assert mcp is not None
    assert mcp.name == "ThreatDesk"


def _get_tool_list():
    """Helper — get the list of registered tools from MCP server."""
    from backend.mcp.server import mcp
    import asyncio

    async def _get():
        result = await mcp.list_tools()
        # MCP v2 returns a list directly or a result object with .tools
        if isinstance(result, list):
            return result
        return getattr(result, "tools", result)

    return asyncio.run(_get())


def test_all_tools_registered():
    """All expected tools are registered on the MCP server."""
    tools = _get_tool_list()
    names = {t.name for t in tools}

    expected = {
        "process_blog", "extract_iocs_from_text",
        "vt_file_report", "vt_file_behaviour", "vt_file_relations",
        "vt_search", "vt_domain_report", "vt_ip_report",
        "enrich_hash", "enrich_domain", "enrich_ip", "enrich_ioc",
        "lookup_malwarebazaar", "lookup_threatfox", "lookup_urlhaus",
        "search_malware_family",
        "download_sample", "search_samples_bazaar", "check_sample_exists",
        "submit_to_androai", "check_analysis_status",
        "get_analysis_report", "wait_for_analysis",
        "get_androai_yara_rules", "list_active_submissions",
        "list_recent_androai_analyses",
        "query_sample", "search_samples_db", "search_iocs_db",
        "list_hunt_jobs", "search_androai_family",
        # Workflow tools
        "workflow_process_blog", "workflow_hunt_family", "workflow_investigate_sample",
    }
    missing = expected - names
    assert not missing, f"Missing tools: {missing}"


def test_tool_count():
    """Verify total tool count matches what we expect."""
    tools = _get_tool_list()
    assert len(tools) >= 34, f"Expected >= 34 tools, got {len(tools)}"


def test_tool_descriptions_not_empty():
    """Every registered tool has a non-empty description."""
    tools = _get_tool_list()
    for tool in tools:
        assert tool.description, f"Tool {tool.name} has no description"


def test_extract_iocs_tool_callable():
    """The extract_iocs_from_text tool can be called directly."""
    from backend.mcp.tools.blog_tools import extract_iocs_from_text
    import asyncio

    text = "Malware C2 at 45.33.32.156 and hash aabbccdd" * 2
    result = asyncio.run(extract_iocs_from_text(text))
    assert isinstance(result, dict)
    assert "iocs" in result
    assert "total" in result
    # Should find the IP
    found_types = {i["type"] for i in result["iocs"]}
    assert "ipv4" in found_types


def test_check_sample_exists_tool():
    """check_sample_exists returns not-found for a fake hash."""
    from backend.mcp.tools.sample_tools import check_sample_exists
    import asyncio

    result = asyncio.run(check_sample_exists("ff" * 32))
    assert isinstance(result, dict)
    assert result["exists"] is False


def test_list_active_submissions_tool():
    """list_active_submissions returns empty list initially."""
    from backend.mcp.tools.androai_tools import list_active_submissions
    import asyncio

    result = asyncio.run(list_active_submissions())
    assert result["count"] == 0
    assert result["hashes"] == []
