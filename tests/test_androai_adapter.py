"""Tests for Phase 1D — AndroAI adapter (submit, poll, fetch)."""
from __future__ import annotations
import tempfile, json, sqlite3
from pathlib import Path


def test_adapter_imports():
    from backend.services.androai.adapter import (
        submit_sample, SubmissionResult, AnalysisResult,
    )
    assert callable(submit_sample)


def test_result_fetcher_imports():
    from backend.services.androai.result_fetcher import (
        poll_until_complete, fetch_result, get_active_submissions,
    )
    assert callable(poll_until_complete)
    assert callable(fetch_result)
    assert callable(get_active_submissions)


def test_analysis_result_dataclass():
    from backend.services.androai.adapter import AnalysisResult
    r = AnalysisResult(
        sha256="a" * 64, status="done", verdict="Malicious",
        risk_score=85, family="Anubis", summary="Banking trojan",
        yara_rules=[{"rule_name": "test_rule"}],
        snort_rules=["alert tcp any any -> any any (msg:\"test\";)"],
    )
    assert r.is_complete
    assert r.verdict == "Malicious"
    d = r.to_dict()
    assert d["yara_count"] == 1
    assert d["snort_count"] == 1
    assert d["family"] == "Anubis"


def test_analysis_result_not_complete():
    from backend.services.androai.adapter import AnalysisResult
    r = AnalysisResult(sha256="b" * 64, status="in_progress")
    assert not r.is_complete


def test_submission_result_dataclass():
    from backend.services.androai.adapter import SubmissionResult
    r = SubmissionResult(sha256="c" * 64, ok=True, staging_dir="/tmp/test",
                          report_dir="/tmp/reports")
    assert r.ok
    assert r.staging_dir == "/tmp/test"


def test_active_submissions_tracking():
    from backend.services.androai.adapter import _active
    from backend.services.androai.result_fetcher import get_active_submissions
    # Initially empty
    _active.clear()
    assert get_active_submissions() == []
    # Add one
    _active.add("test_hash")
    assert "test_hash" in get_active_submissions()
    # Clean up
    _active.discard("test_hash")
    assert get_active_submissions() == []


def test_find_verdict_json_from_file():
    """Test that _find_verdict_json can parse a verdict file."""
    from backend.services.androai.result_fetcher import _find_verdict_json
    with tempfile.TemporaryDirectory() as tmpdir:
        sha = "ab" * 32
        verdict = {
            "Malicious": True,
            "Verdict": "Malicious",
            "Risk-Score": 85,
            "Summary": "Banking trojan targeting financial apps",
            "IOCs": [{"type": "domain", "value": "evil.com"}],
        }
        vpath = Path(tmpdir) / f"{sha[:8]}_test_verdict.json"
        vpath.write_text(json.dumps(verdict), encoding="utf-8")

        result = _find_verdict_json(sha, tmpdir)
        assert result is not None
        assert result["Verdict"] == "Malicious"
        assert result["Risk-Score"] == 85
        assert result["Summary"] == "Banking trojan targeting financial apps"


def test_find_yara_rules_from_disk():
    """Test that _find_yara_rules can find rules by hash prefix."""
    from backend.services.androai.result_fetcher import _find_yara_rules
    import backend.core.config as cfg

    with tempfile.TemporaryDirectory() as tmpdir:
        yara_dir = Path(tmpdir) / "yara"
        yara_dir.mkdir()
        sha = "ab" * 32
        rule_text = 'rule test_rule { strings: $a = "malware" condition: $a }'
        (yara_dir / f"Android_Trojan_Test_{sha[:8]}_20261201.yara").write_text(rule_text)

        original = cfg.settings.androai_yara_dir
        cfg.settings.androai_yara_dir = yara_dir

        # Also need to handle ledger_reader returning empty
        rules = _find_yara_rules(sha)
        assert len(rules) >= 1
        assert "test_rule" in rules[0]["rule_text"]

        cfg.settings.androai_yara_dir = original


def test_find_snort_rules_from_disk():
    """Test that _find_snort_rules can find rules by hash prefix."""
    from backend.services.androai.result_fetcher import _find_snort_rules
    import backend.core.config as cfg

    with tempfile.TemporaryDirectory() as tmpdir:
        snort_dir = Path(tmpdir) / "snort"
        snort_dir.mkdir()
        sha = "cd" * 32
        rule = 'alert tcp any any -> any any (msg:"Test C2"; sid:9900001; rev:1;)'
        (snort_dir / f"Android_Test_{sha[:8]}_20261201.rules").write_text(rule)

        original = cfg.settings.androai_snort_dir
        cfg.settings.androai_snort_dir = snort_dir

        rules = _find_snort_rules(sha)
        assert len(rules) == 1
        assert "sid:9900001" in rules[0]

        cfg.settings.androai_snort_dir = original
