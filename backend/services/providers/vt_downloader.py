"""VirusTotal CLI bulk downloader — uses the `vt` command-line tool.

The `vt download` command is MUCH faster than the HTTP API for bulk
downloads (parallel connections, automatic rate limiting, resume support).

Requires: `vt` CLI installed and configured (`vt init` with API key).
"""
from __future__ import annotations
import asyncio, hashlib, logging, shutil
from pathlib import Path
from dataclasses import dataclass, field
from backend.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class BulkDownloadResult:
    total_requested: int = 0
    downloaded: int = 0
    already_existed: int = 0
    failed: int = 0
    files: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    @property
    def ok(self) -> bool:
        return self.downloaded > 0 or self.already_existed > 0


async def vt_cli_available() -> bool:
    """Check if the `vt` CLI tool is installed and reachable."""
    vt = settings.vt_cli_path
    if not vt:
        return False
    return bool(shutil.which(vt) or Path(vt).exists())


def _collect_downloaded(staging: Path, dest: Path, hashes: list[str], result: BulkDownloadResult):
    """Move downloaded files from staging to final dest with hash verification."""
    for h in hashes:
        candidates = [staging / h, staging / h / h]
        hdir = staging / h
        if hdir.is_dir():
            candidates.extend(hdir.iterdir())
        found = False
        for c in candidates:
            if c.is_file() and c.stat().st_size > 0:
                actual = hashlib.sha256(c.read_bytes()).hexdigest().lower()
                if actual != h:
                    logger.warning("[VT CLI] Hash mismatch %s: got %s", h[:16], actual[:16])
                    continue
                subdir = dest / h[:2]
                subdir.mkdir(exist_ok=True)
                final = subdir / h
                shutil.move(str(c), str(final))
                result.downloaded += 1
                result.files.append({"sha256": h, "file_path": str(final),
                                      "file_size": final.stat().st_size, "source": "vt_cli"})
                found = True; break
        if not found:
            result.failed += 1


async def vt_bulk_download(
    hashes: list[str],
    output_dir: Path | None = None,
) -> BulkDownloadResult:
    """Download multiple files from VT using the `vt` CLI (fast bulk path).

    For each hash: checks if already on disk → skips. Otherwise downloads
    via `vt download <hash> -d <staging>`, verifies SHA-256, moves to final dir.
    """
    result = BulkDownloadResult(total_requested=len(hashes))
    if not hashes:
        return result
    if not await vt_cli_available():
        result.errors.append("vt CLI not available")
        return result

    dest = output_dir or settings.samples_dir
    dest.mkdir(parents=True, exist_ok=True)
    staging = settings.workbench_dir / f"vt_bulk_{id(hashes)}"
    staging.mkdir(parents=True, exist_ok=True)

    # Filter already-downloaded
    to_download: list[str] = []
    for h in hashes:
        h = h.strip().lower()
        if not h or len(h) != 64:
            continue
        final = dest / h[:2] / h
        if final.exists():
            result.already_existed += 1
            result.files.append({"sha256": h, "file_path": str(final),
                                  "file_size": final.stat().st_size, "source": "cache"})
        else:
            to_download.append(h)

    if not to_download:
        logger.info("[VT CLI] All %d files already on disk", result.already_existed)
        return result

    logger.info("[VT CLI] Downloading %d files via vt CLI", len(to_download))

    # Download each hash — `vt download <hash> -d <staging>`
    # We run them concurrently with bounded parallelism
    sem = asyncio.Semaphore(8)  # max 8 parallel vt CLI processes

    async def _dl_one(h: str) -> None:
        async with sem:
            try:
                cmd = [settings.vt_cli_path, "download", h, "-d", str(staging)]
                proc = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                await asyncio.wait_for(proc.communicate(), timeout=120)
            except asyncio.TimeoutError:
                result.errors.append(f"{h[:16]}: timeout")
            except Exception as e:
                result.errors.append(f"{h[:16]}: {e}")

    await asyncio.gather(*[_dl_one(h) for h in to_download])

    # Collect and verify downloaded files
    _collect_downloaded(staging, dest, to_download, result)

    # Cleanup staging
    try:
        shutil.rmtree(str(staging), ignore_errors=True)
    except Exception:
        pass

    logger.info("[VT CLI] Done: %d downloaded, %d cached, %d failed / %d total",
                result.downloaded, result.already_existed, result.failed, result.total_requested)
    return result

