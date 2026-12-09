# HuntDesk

**LLM-assisted malware intelligence and threat hunting platform.**

A conversational hub (OpenWebUI + ZLlama) where an analyst can do anything from "check this hash" to "hunt Anubis end-to-end" — and the system uses **35 MCP tools** backed by real services to execute.

## Architecture

```
┌──────────────────────────────────────────────────┐
│              OpenWebUI Chat                       │
│         (ZLlama / Claude / any model)             │
└──────────────────────┬───────────────────────────┘
                       │ MCP protocol
          ┌────────────▼──────────────────┐
          │    HuntDesk MCP Server        │
          │    (35 tools, 3 workflows)    │
          └────┬───┬───┬───┬───┬───┬─────┘
               │   │   │   │   │   │
     Blog    VT  MBazaar URLhaus  AndroAI
     Extract API  API    API     (native)
                  ThreatFox       submit→poll→fetch
                  urlscan         YARA/Suricata rules
                  HybridAnalysis
                       │
              ┌────────▼─────────┐
              │  Central DB      │
              │  + AndroAI DBs   │
              │  (read-only)     │
              └──────────────────┘
```

## Features

### 35 MCP Tools
| Category | Tools |
|---|---|
| **Blog Processing** | `process_blog`, `extract_iocs_from_text` |
| **VirusTotal** | `vt_file_report`, `vt_file_behaviour`, `vt_file_relations`, `vt_search`, `vt_domain_report`, `vt_ip_report` |
| **Enrichment** | `enrich_hash`, `enrich_domain`, `enrich_ip`, `enrich_ioc`, `lookup_malwarebazaar`, `lookup_threatfox`, `lookup_urlhaus`, `search_malware_family` |
| **Samples** | `download_sample`, `download_samples_bulk` (VT CLI fast path), `search_samples_bazaar`, `check_sample_exists` |
| **AndroAI** | `submit_to_androai`, `check_analysis_status`, `get_analysis_report`, `wait_for_analysis`, `get_androai_yara_rules`, `list_active_submissions`, `list_recent_androai_analyses` |
| **Database** | `query_sample`, `search_samples_db`, `search_iocs_db`, `list_hunt_jobs`, `search_androai_family` |
| **Workflows** | `workflow_process_blog`, `workflow_hunt_family`, `workflow_investigate_sample` |

### 3 LangGraph Workflows
- **Process Blog** — URL → IOCs → enrich → download → AndroAI → YARA/Suricata → report
- **Hunt Family** — "Hunt Anubis" → discover blogs + ThreatFox → process → samples → analysis → report  
- **Investigate Sample** — hash → VT deep-dive + relations → enrich → download → AndroAI → report

### Android-First, Platform-Generic
Default LLM persona is an **Android malware researcher** (configurable to IoT/Linux or generic). Extracts Android-specific indicators: APK package names, abused permissions, overlay targets, Telegram tokens, certificate fingerprints.

## Setup

```bash
# Clone
git clone https://github.com/Rishi110996/HuntDesk.git
cd HuntDesk

# Virtual environment
python -m venv venv
source venv/bin/activate  # Linux
# or: .\venv\Scripts\activate  # Windows

# Install dependencies
pip install -e ".[dev]"

# Configure
cp .env.example .env
# Edit .env with your API keys, paths, ZLlama config

# Initialise database + directories
python -m backend.init_app

# Run MCP server
python -m backend.mcp           # SSE mode (for OpenWebUI)
python -m backend.mcp --stdio   # stdio mode (for testing)

# Run tests
pytest tests/ -v
```

## Project Structure

```
backend/
├── core/           # Config, database engine
├── models/         # 6 ORM models (sample, ioc, analysis, rule, blog_report, hunt_job)
├── services/
│   ├── providers/  # VT, MalwareBazaar, URLhaus, ThreatFox, urlscan, Hybrid Analysis, VT CLI
│   ├── blog/       # Blog extraction engine (fetch, parse, regex, defang, LLM, context, normalise)
│   ├── androai/    # AndroAI adapter (submit, poll, fetch, ledger reader)
│   ├── enrichment/ # Multi-provider IOC enrichment fan-out
│   ├── acquisition/# Sample download (single + bulk with VT CLI fast path)
│   └── llm/        # ZLlama client (OpenAI-compatible, guardrail retry)
├── mcp/            # MCP server + 7 tool modules (35 tools)
└── workflows/      # 3 LangGraph pipelines (process_blog, hunt_family, investigate_sample)
tests/              # 71 tests
```

## License

Private — Zscaler internal use.
