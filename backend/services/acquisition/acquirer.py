"""Sample acquisition — download samples from multiple sources.

Single sample: VT API → MalwareBazaar → URLhaus → Hybrid Analysis.
Bulk (>threshold): VT CLI tool (fast parallel download) → fallback to API.
Saves to samples_dir with disk space safety checks.
"""
from __future__ import annotations
import hashlib, logging, shutil
from dataclasses import dataclass, field
from pathlib import Path
from backend.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class AcquiredSample:
    sha256: str; source: str; file_path: str; file_size: int
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.file_path)


def _check_disk_limit() -> bool:
    """Return True if samples_dir is below the configured disk limit."""
    try:
        total = sum(f.stat().st_size for f in settings.samples_dir.rglob("*") if f.is_file())
        limit = settings.acquisition_max_disk_gb * 1024 * 1024 * 1024
        return total < limit
    except Exception:
        return True  # if we can't check, allow it


def _save_sample(data: bytes, sha256: str) -> Path:
    """Save sample bytes to disk. Returns the file path."""
    settings.samples_dir.mkdir(parents=True, exist_ok=True)
    # Subdirectory by first 2 chars of hash (avoids huge flat dirs)
    subdir = settings.samples_dir / sha256[:2]
    subdir.mkdir(exist_ok=True)
    path = subdir / sha256
    path.write_bytes(data)
    return path


async def acquire_sample(sha256: str) -> AcquiredSample:
    """Try to download a sample by SHA-256 from all configured sources.

    Order: VT → MalwareBazaar → URLhaus → Hybrid Analysis.
    Stops at the first successful download. Verifies SHA-256 after download.
    """
    sha256 = sha256.strip().lower()
    if len(sha256) != 64:
        return AcquiredSample(sha256=sha256, source="", file_path="",
                              file_size=0, error="Invalid SHA-256 length")

    # Check if already on disk
    existing = settings.samples_dir / sha256[:2] / sha256
    if existing.exists():
        logger.info("[Acquire] Already on disk: %s", sha256[:16])
        return AcquiredSample(sha256=sha256, source="cache",
                              file_path=str(existing), file_size=existing.stat().st_size)

    # Check disk limit
    if not _check_disk_limit():
        return AcquiredSample(sha256=sha256, source="", file_path="", file_size=0,
                              error=f"Disk limit reached ({settings.acquisition_max_disk_gb}GB)")

    # Try VT CLI first (most reliable for VT downloads — handles redirects natively)
    if settings.vt_cli_path and settings.vt_configured:
        try:
            from backend.services.providers.vt_downloader import vt_cli_available, vt_bulk_download
            if await vt_cli_available():
                logger.info("[Acquire] Trying VT CLI for %s", sha256[:16])
                result = await vt_bulk_download([sha256])
                if result.files:
                    f = result.files[0]
                    logger.info("[Acquire] ✓ %s from vt_cli (%d bytes)", sha256[:16], f["file_size"])
                    return AcquiredSample(sha256=sha256, source="vt_cli",
                                          file_path=f["file_path"], file_size=f["file_size"])
        except Exception as e:
            logger.debug("[Acquire] VT CLI failed: %s", e)

    # Try API sources in order
    sources = []

    if settings.vt_configured:
        sources.append(("virustotal_api", _try_vt))
    if settings.abusech_configured:
        sources.append(("malwarebazaar", _try_mb))
        sources.append(("urlhaus", _try_uh))
    if settings.hybrid_analysis_api_key:
        sources.append(("hybrid_analysis", _try_ha))

    for source_name, fetch_fn in sources:
        try:
            data, err = await fetch_fn(sha256)
            if data and not err:
                # Verify hash
                actual = hashlib.sha256(data).hexdigest().lower()
                if actual != sha256:
                    logger.warning("[Acquire] Hash mismatch from %s: expected %s got %s",
                                   source_name, sha256[:16], actual[:16])
                    continue
                # Save
                path = _save_sample(data, sha256)
                logger.info("[Acquire] ✓ %s from %s (%d bytes)", sha256[:16], source_name, len(data))
                return AcquiredSample(sha256=sha256, source=source_name,
                                      file_path=str(path), file_size=len(data))
            elif err:
                logger.debug("[Acquire] %s: %s", source_name, err)
        except Exception as e:
            logger.warning("[Acquire] %s failed: %s", source_name, e)

    return AcquiredSample(sha256=sha256, source="", file_path="", file_size=0,
                          error="Sample not found in any source")


async def _try_vt(sha256: str) -> tuple[bytes | None, str | None]:
    from backend.services.providers.virustotal import download_file
    return await download_file(sha256)

async def _try_mb(sha256: str) -> tuple[bytes | None, str | None]:
    from backend.services.providers.malwarebazaar import download_sample
    return await download_sample(sha256)

async def _try_uh(sha256: str) -> tuple[bytes | None, str | None]:
    from backend.services.providers.urlhaus import download_payload
    return await download_payload(sha256)

async def _try_ha(sha256: str) -> tuple[bytes | None, str | None]:
    from backend.services.providers.hybrid_analysis import download_sample
    return await download_sample(sha256)


@dataclass
class BulkAcquisitionResult:
    """Result of acquiring multiple samples."""
    total_requested: int = 0
    acquired: list[AcquiredSample] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    method: str = ""  # "vt_cli" | "api" | "mixed"

    @property
    def ok(self) -> bool:
        return len(self.acquired) > 0


async def acquire_samples_bulk(
    hashes: list[str],
    *,
    max_samples: int | None = None,
) -> BulkAcquisitionResult:
    """Download multiple samples — uses VT CLI for speed when available.

    Decision logic:
      - If len(hashes) >= vt_cli_bulk_threshold AND vt CLI is available → use VT CLI
      - Otherwise → fall back to per-hash API acquisition
      - Any hashes VT CLI misses → try other sources (MBazaar, URLhaus, HA)

    Args:
        hashes: List of SHA-256 hashes to download.
        max_samples: Override settings.acquisition_max_samples.
    """
    limit = max_samples or settings.acquisition_max_samples
    hashes = [h.strip().lower() for h in hashes if h.strip() and len(h.strip()) == 64]
    hashes = hashes[:limit]

    result = BulkAcquisitionResult(total_requested=len(hashes))

    if not hashes:
        return result

    if not _check_disk_limit():
        result.errors.append(f"Disk limit reached ({settings.acquisition_max_disk_gb}GB)")
        return result

    # Decide: VT CLI or API?
    use_cli = (
        len(hashes) >= settings.vt_cli_bulk_threshold
        and settings.vt_cli_path
        and settings.vt_configured
    )

    if use_cli:
        from backend.services.providers.vt_downloader import vt_cli_available, vt_bulk_download
        if await vt_cli_available():
            logger.info("[BulkAcquire] Using VT CLI for %d hashes (threshold=%d)",
                        len(hashes), settings.vt_cli_bulk_threshold)
            result.method = "vt_cli"
            vt_result = await vt_bulk_download(hashes)
            for f in vt_result.files:
                result.acquired.append(AcquiredSample(
                    sha256=f["sha256"], source=f["source"],
                    file_path=f["file_path"], file_size=f["file_size"],
                ))
            result.errors.extend(vt_result.errors)

            # Find hashes that VT CLI missed — try other sources for those
            acquired_set = {s.sha256 for s in result.acquired}
            missed = [h for h in hashes if h not in acquired_set]
            if missed:
                logger.info("[BulkAcquire] VT CLI missed %d, trying other sources", len(missed))
                for h in missed:
                    r = await acquire_sample(h)
                    if r.ok:
                        result.acquired.append(r)
                    else:
                        result.failed.append(h)
                result.method = "mixed"
        else:
            use_cli = False  # vt CLI not actually available

    if not use_cli:
        # API path: download each hash one-by-one
        logger.info("[BulkAcquire] Using API path for %d hashes", len(hashes))
        result.method = "api"
        for h in hashes:
            r = await acquire_sample(h)
            if r.ok:
                result.acquired.append(r)
            else:
                result.failed.append(h)
                if r.error:
                    result.errors.append(f"{h[:16]}: {r.error}")

    logger.info("[BulkAcquire] Done: %d acquired, %d failed, method=%s",
                len(result.acquired), len(result.failed), result.method)
    return result

