"""ThreatDesk — central configuration.
All settings are loaded from environment variables (or a .env file).
Import `settings` anywhere: from backend.core.config import settings
"""
from __future__ import annotations
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8",
        case_sensitive=False, extra="ignore",
    )

    # App
    app_env: str = "development"

    # Storage root — all ThreatDesk data lives under here on Ubuntu
    threatdesk_storage_root: Path = Path("/mnt/ext_storage2/threatdesk")

    @property
    def data_dir(self) -> Path:
        return self.threatdesk_storage_root / "data"

    @property
    def samples_dir(self) -> Path:
        return self.threatdesk_storage_root / "storage" / "samples"

    @property
    def reports_dir(self) -> Path:
        return self.threatdesk_storage_root / "storage" / "reports"

    @property
    def blogs_dir(self) -> Path:
        return self.threatdesk_storage_root / "storage" / "blogs"

    @property
    def workbench_dir(self) -> Path:
        return self.threatdesk_storage_root / "workbench"

    @property
    def logs_dir(self) -> Path:
        return self.threatdesk_storage_root / "logs"

    # ThreatDesk's own SQLite database
    threatdesk_db_path: Path = Path("/mnt/ext_storage2/threatdesk/data/threatdesk.sqlite")

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.threatdesk_db_path}"

    # AndroAI paths — read-only, never written to by ThreatDesk
    androai_base_dir: Path = Path("/mnt/ext_storage2/androAiV2")
    androai_llm_dir: Path = Path("/mnt/ext_storage2/androAiV2/llm_V1")
    androai_ledger_db: Path = Path(
        "/mnt/ext_storage2/androAiV2/llm_V1/generated_rules/androai_ledger.sqlite"
    )
    androai_yara_registry_db: Path = Path(
        "/mnt/ext_storage2/androAiV2/llm_V1/generated_rules/yara_rule_registry.sqlite"
    )
    androai_yara_dir: Path = Path(
        "/mnt/ext_storage2/androAiV2/llm_V1/generated_rules/yara"
    )
    androai_snort_dir: Path = Path(
        "/mnt/ext_storage2/androAiV2/llm_V1/generated_rules/snort"
    )
    androai_samples_dir: Path = Path("/mnt/ext_storage2/androAiV2/samples")
    androai_script: Path = Path(
        "/mnt/ext_storage2/androAiV2/llm_V1/modified_trial8_multiple_models.py"
    )
    androai_venv: Path = Path("/mnt/ext_storage2/androAiV2/venv")

    # ZLlama — OpenAI-compatible endpoint (Zscaler's LLM gateway)
    zllama_base_url: str = "https://zllama.corp.zscaler.com"
    zllama_api_key: str = ""
    zllama_model_default: str = "claude-sonnet-4-6"
    zllama_model_fast: str = "claude-sonnet-4-6"
    zllama_model_deep: str = "claude-sonnet-4-6"
    zllama_disable_guardrails_on_policy_error: bool = True
    zllama_runner_name: str = "threatdesk"

    @property
    def zllama_disabled_guardrails_metadata(self) -> dict:
        return {"guardrails": {"custom-pre-guard": False, "custom-post-guard": False}}

    # VirusTotal CLI tool (for fast bulk downloads)
    # The `vt` CLI must be installed on the Ubuntu server and configured with API key.
    # It is MUCH faster than the API for downloading multiple files (parallel connections).
    # Set to empty string to disable CLI downloads and use API only.
    vt_cli_path: str = "vt"  # assumes `vt` is in PATH; set full path if needed
    # Threshold: use CLI for bulk downloads with more hashes than this
    vt_cli_bulk_threshold: int = 5

    # External APIs
    virustotal_api_key: str = ""
    abusech_auth_key: str = ""
    malwarebazaar_api_base: str = "https://mb-api.abuse.ch/api/v1/"
    urlhaus_api_base: str = "https://urlhaus-api.abuse.ch"
    threatfox_api_base: str = "https://threatfox-api.abuse.ch/api/v1/"
    yaraify_api_base: str = "https://yaraify-api.abuse.ch/api/v1/"
    urlscan_api_key: str = ""
    hybrid_analysis_api_key: str = ""

    # ZFabric / Avalor — Zscaler production log queries
    zfabric_private_key_path: str = ""
    zfabric_kid: str = ""
    zfabric_client_id: str = ""
    zfabric_audience_jwt: str = "https://sso.zslogin.net"
    zfabric_token_url: str = "https://sso.zslogin.net/oauth2/v1/token"
    zfabric_audience_token: str = "fabric.app.avalor.io"
    zfabric_scopes: str = "zfabric.passthrough.read zfabric.global.read zfabric.named_queries.sigeffic"
    zfabric_graphql_url: str = "https://api.us01.app.avalor.io/api/graphql"
    zfabric_graphql_name: str = "querySql"
    zfabric_authority: str = "app.avalor.io"
    zfabric_origin: str = "SIGEFFIC"
    zfabric_verify_tls: bool = True
    zfabric_timeout: int = 120

    @property
    def zfabric_configured(self) -> bool:
        return bool(self.zfabric_private_key_path and self.zfabric_kid and self.zfabric_client_id)

    # Research focus — the LLM uses this as its area of expertise.
    # The platform is fully generic, but the LLM tailors its extraction
    # and analysis to this domain. Change to "iot_linux" / "windows" / "generic"
    # to shift focus. "android" is the current primary focus.
    research_focus: str = "android"

    # MCP server
    mcp_server_host: str = "0.0.0.0"
    mcp_server_port: int = 8765

    # Safety limits
    androai_max_concurrent: int = 3
    acquisition_max_samples: int = 25
    acquisition_max_disk_gb: int = 50

    @property
    def vt_configured(self) -> bool:
        return bool(self.virustotal_api_key)

    @property
    def abusech_configured(self) -> bool:
        return bool(self.abusech_auth_key)

    @property
    def llm_configured(self) -> bool:
        return bool(self.zllama_api_key)

    def ensure_directories(self) -> None:
        """Create all required server-side directories. Call once at startup."""
        for d in [self.data_dir, self.samples_dir, self.reports_dir,
                  self.blogs_dir, self.workbench_dir, self.logs_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def summary(self) -> dict:
        return {
            "app_env": self.app_env,
            "storage_root": str(self.threatdesk_storage_root),
            "db_path": str(self.threatdesk_db_path),
            "zllama_base_url": self.zllama_base_url,
            "zllama_model_default": self.zllama_model_default,
            "mcp_server": f"{self.mcp_server_host}:{self.mcp_server_port}",
            "apis_configured": {
                "virustotal": self.vt_configured,
                "abusech": self.abusech_configured,
                "llm": self.llm_configured,
            },
        }


settings = Settings()
