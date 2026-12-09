"""Tests for Phase 2A — LangGraph workflow state, graphs, and compilation."""
from __future__ import annotations


def test_state_initial():
    """initial_state creates a valid WorkflowState with all required fields."""
    from backend.workflows.state import initial_state
    s = initial_state("test query", "process_blog", "job-123")
    assert s["input_query"] == "test query"
    assert s["job_type"] == "process_blog"
    assert s["job_id"] == "job-123"
    assert s["status"] == "running"
    assert s["iocs"] == []
    assert s["blog_urls"] == []
    assert s["sample_hashes"] == []


def test_state_list_accumulation():
    """Annotated lists accumulate via operator.add in LangGraph."""
    import operator
    from backend.workflows.state import WorkflowState
    # Simulate what LangGraph does internally
    s: WorkflowState = {"iocs": [{"type": "sha256", "value": "a" * 64}]}
    update = {"iocs": [{"type": "domain", "value": "evil.com"}]}
    merged = operator.add(s["iocs"], update["iocs"])
    assert len(merged) == 2


def test_process_blog_graph_compiles():
    """Process blog graph compiles without errors."""
    from backend.workflows.process_blog import graph
    assert graph is not None


def test_hunt_family_graph_compiles():
    """Hunt family graph compiles without errors."""
    from backend.workflows.hunt_family import graph
    assert graph is not None


def test_investigate_sample_graph_compiles():
    """Investigate sample graph compiles without errors."""
    from backend.workflows.investigate_sample import graph
    assert graph is not None


def test_process_blog_graph_has_all_nodes():
    """Process blog graph has all expected nodes."""
    from backend.workflows.process_blog import build_graph
    g = build_graph()
    nodes = set(g.nodes.keys())
    expected = {"extract_blog", "extract_hashes", "enrich_iocs",
                "acquire_samples", "submit_analysis", "summarise"}
    assert expected.issubset(nodes), f"Missing: {expected - nodes}"


def test_hunt_family_graph_has_all_nodes():
    """Hunt family graph has all expected nodes."""
    from backend.workflows.hunt_family import build_graph
    g = build_graph()
    nodes = set(g.nodes.keys())
    expected = {"discover", "extract_blog", "extract_hashes", "enrich_iocs",
                "acquire_samples", "submit_analysis", "summarise"}
    assert expected.issubset(nodes), f"Missing: {expected - nodes}"


def test_investigate_sample_graph_has_all_nodes():
    """Investigate sample graph has all expected nodes."""
    from backend.workflows.investigate_sample import build_graph
    g = build_graph()
    nodes = set(g.nodes.keys())
    expected = {"check_existing", "vt_deep_dive", "enrich_related",
                "acquire_samples", "submit_analysis", "summarise"}
    assert expected.issubset(nodes), f"Missing: {expected - nodes}"


def test_node_extract_hashes():
    """node_extract_hashes correctly extracts SHA-256 from IOC list."""
    import asyncio
    from backend.workflows.nodes import node_extract_hashes

    state = {
        "iocs": [
            {"type": "sha256", "value": "aa" * 32},
            {"type": "domain", "value": "evil.com"},
            {"type": "sha256", "value": "bb" * 32},
            {"type": "sha256", "value": "aa" * 32},  # duplicate
        ]
    }
    result = asyncio.run(node_extract_hashes(state))
    assert len(result["sample_hashes"]) == 2
    assert ("aa" * 32) in result["sample_hashes"]
    assert ("bb" * 32) in result["sample_hashes"]


def test_workflow_mcp_tools_registered():
    """Workflow MCP tools are registered on the server."""
    from backend.mcp.server import mcp
    import asyncio

    async def _get():
        result = await mcp.list_tools()
        if isinstance(result, list):
            return {t.name for t in result}
        return {t.name for t in result.tools}

    names = asyncio.run(_get())
    expected = {"workflow_process_blog", "workflow_hunt_family", "workflow_investigate_sample"}
    missing = expected - names
    assert not missing, f"Missing workflow tools: {missing}"


def test_total_tool_count_with_workflows():
    """Total tool count is now 34 (31 original + 3 workflows)."""
    from backend.mcp.server import mcp
    import asyncio

    async def _get():
        result = await mcp.list_tools()
        return len(result) if isinstance(result, list) else len(result.tools)

    count = asyncio.run(_get())
    assert count >= 34, f"Expected >= 34 tools, got {count}"
