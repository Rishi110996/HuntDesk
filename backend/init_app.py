"""ThreatDesk startup — initialise directories, database, and log config summary.

Run this once before starting the MCP server:
    python -m backend.init_app

Safe to run multiple times (idempotent).
"""
from __future__ import annotations

import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("threatdesk.init")


def main() -> None:
    from backend.core.config import settings
    from backend.core.database import init_db

    logger.info("=== ThreatDesk Startup ===")
    logger.info("Environment : %s", settings.app_env)
    logger.info("Storage root: %s", settings.threatdesk_storage_root)
    logger.info("Database    : %s", settings.threatdesk_db_path)
    logger.info("ZLlama URL  : %s", settings.zllama_base_url)

    # 1. Create required directories
    logger.info("Creating storage directories...")
    settings.ensure_directories()
    logger.info("  ✓ data     : %s", settings.data_dir)
    logger.info("  ✓ samples  : %s", settings.samples_dir)
    logger.info("  ✓ reports  : %s", settings.reports_dir)
    logger.info("  ✓ blogs    : %s", settings.blogs_dir)
    logger.info("  ✓ workbench: %s", settings.workbench_dir)
    logger.info("  ✓ logs     : %s", settings.logs_dir)

    # 2. Initialise ThreatDesk's own database
    logger.info("Initialising ThreatDesk database...")
    init_db()
    logger.info("  ✓ Database ready.")

    # 3. Verify AndroAI databases are accessible (read-only)
    logger.info("Checking AndroAI database access (read-only)...")
    from backend.services.androai.ledger_reader import list_recent_samples
    recent = list_recent_samples(limit=1)
    if recent:
        logger.info("  ✓ AndroAI ledger accessible. Latest sample: %s", recent[0].get("sha256", "?")[:12])
    else:
        logger.warning(
            "  ⚠ AndroAI ledger returned 0 samples. "
            "DB may be empty or path may be wrong: %s", settings.androai_ledger_db
        )

    # 4. Log API config summary (no secrets)
    summary = settings.summary()
    logger.info("API keys configured: %s", summary["apis_configured"])
    logger.info("Safety limits: max_samples=%d, max_disk_gb=%d",
                settings.acquisition_max_samples, settings.acquisition_max_disk_gb)

    logger.info("=== ThreatDesk ready. ===")


if __name__ == "__main__":
    main()
