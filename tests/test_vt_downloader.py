"""Tests for VT CLI downloader and bulk acquisition."""
from __future__ import annotations
import tempfile, hashlib
from pathlib import Path


def test_vt_downloader_imports():
    from backend.services.providers.vt_downloader import (
        vt_bulk_download, vt_cli_available, BulkDownloadResult,
    )
    assert callable(vt_bulk_download)
    assert callable(vt_cli_available)


def test_bulk_download_result_dataclass():
    from backend.services.providers.vt_downloader import BulkDownloadResult
    r = BulkDownloadResult(total_requested=10, downloaded=5, already_existed=3, failed=2)
    assert r.ok  # downloaded + already_existed > 0
    r2 = BulkDownloadResult(total_requested=5, downloaded=0, already_existed=0, failed=5)
    assert not r2.ok


def test_collect_downloaded_moves_files():
    """_collect_downloaded correctly moves verified files to dest."""
    from backend.services.providers.vt_downloader import _collect_downloaded, BulkDownloadResult

    with tempfile.TemporaryDirectory() as tmpdir:
        staging = Path(tmpdir) / "staging"
        dest = Path(tmpdir) / "dest"
        staging.mkdir()
        dest.mkdir()

        # Create a fake downloaded file with correct hash
        content = b"fake malware sample content"
        sha = hashlib.sha256(content).hexdigest().lower()
        (staging / sha).write_bytes(content)

        result = BulkDownloadResult()
        _collect_downloaded(staging, dest, [sha], result)

        assert result.downloaded == 1
        assert result.failed == 0
        final_path = dest / sha[:2] / sha
        assert final_path.exists()
        assert final_path.read_bytes() == content


def test_collect_downloaded_rejects_bad_hash():
    """_collect_downloaded rejects files with hash mismatch."""
    from backend.services.providers.vt_downloader import _collect_downloaded, BulkDownloadResult

    with tempfile.TemporaryDirectory() as tmpdir:
        staging = Path(tmpdir) / "staging"
        dest = Path(tmpdir) / "dest"
        staging.mkdir()
        dest.mkdir()

        # Create a file with wrong name (hash doesn't match content)
        fake_hash = "aa" * 32
        (staging / fake_hash).write_bytes(b"wrong content")

        result = BulkDownloadResult()
        _collect_downloaded(staging, dest, [fake_hash], result)

        assert result.downloaded == 0
        assert result.failed == 1


def test_collect_downloaded_handles_subdir():
    """_collect_downloaded finds files in hash-named subdirectories (vt CLI format)."""
    from backend.services.providers.vt_downloader import _collect_downloaded, BulkDownloadResult

    with tempfile.TemporaryDirectory() as tmpdir:
        staging = Path(tmpdir) / "staging"
        dest = Path(tmpdir) / "dest"
        staging.mkdir()
        dest.mkdir()

        content = b"sample in subdir"
        sha = hashlib.sha256(content).hexdigest().lower()
        subdir = staging / sha
        subdir.mkdir()
        (subdir / sha).write_bytes(content)

        result = BulkDownloadResult()
        _collect_downloaded(staging, dest, [sha], result)

        assert result.downloaded == 1
        assert (dest / sha[:2] / sha).exists()


def test_bulk_acquisition_imports():
    from backend.services.acquisition.acquirer import (
        acquire_samples_bulk, BulkAcquisitionResult,
    )
    assert callable(acquire_samples_bulk)


def test_bulk_acquisition_result_dataclass():
    from backend.services.acquisition.acquirer import BulkAcquisitionResult, AcquiredSample
    r = BulkAcquisitionResult(
        total_requested=10,
        acquired=[AcquiredSample("a"*64, "vt_cli", "/tmp/a", 1000)],
        method="vt_cli",
    )
    assert r.ok
    assert r.method == "vt_cli"


def test_config_has_vt_cli_settings():
    from backend.core.config import settings
    assert hasattr(settings, "vt_cli_path")
    assert hasattr(settings, "vt_cli_bulk_threshold")
    assert settings.vt_cli_bulk_threshold >= 1


def test_bulk_download_mcp_tool_registered():
    """download_samples_bulk is registered as an MCP tool."""
    from backend.mcp.server import mcp
    import asyncio

    async def _get():
        result = await mcp.list_tools()
        names = {t.name for t in (result if isinstance(result, list) else result.tools)}
        return names

    names = asyncio.run(_get())
    assert "download_samples_bulk" in names
