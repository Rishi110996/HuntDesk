"""Tests for Phase 1C — provider imports, enrichment, acquisition structure."""
from __future__ import annotations


def test_virustotal_imports():
    from backend.services.providers.virustotal import (
        get_file_report, get_parsed_report, download_file,
        get_file_behaviour, search_intelligence, get_full_file_relations,
        VTFileReport,
    )
    assert callable(get_file_report)
    assert callable(search_intelligence)

def test_malwarebazaar_imports():
    from backend.services.providers.malwarebazaar import (
        lookup_hash, download_sample, search_tag, search_signature,
        BazaarSample, BazaarResult,
    )
    assert callable(lookup_hash)

def test_urlhaus_imports():
    from backend.services.providers.urlhaus import (
        lookup_url, lookup_payload, download_payload, lookup_host,
        URLhausResult,
    )
    assert callable(lookup_url)

def test_threatfox_imports():
    from backend.services.providers.threatfox import (
        lookup_ioc, search_malware, search_tag, get_recent,
        ThreatFoxIOC, ThreatFoxResult,
    )
    assert callable(lookup_ioc)

def test_urlscan_imports():
    from backend.services.providers.urlscan import (
        search, submit_scan, get_result, enrich_domain, enrich_ip,
        URLScanResponse,
    )
    assert callable(search)

def test_hybrid_analysis_imports():
    from backend.services.providers.hybrid_analysis import (
        get_overview, get_summary, download_sample,
        HAReport, HAResult,
    )
    assert callable(get_overview)

def test_enricher_imports():
    from backend.services.enrichment.enricher import (
        enrich_hash, enrich_domain, enrich_ip,
        enrich_ioc, enrich_iocs_batch,
        IOCEnrichment, EnrichmentRecord,
    )
    assert callable(enrich_ioc)

def test_acquirer_imports():
    from backend.services.acquisition.acquirer import (
        acquire_sample, AcquiredSample,
    )
    assert callable(acquire_sample)

def test_vt_file_report_from_api():
    from backend.services.providers.virustotal import VTFileReport
    mock_data = {
        "attributes": {
            "sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32,
            "meaningful_name": "malware.apk", "size": 12345,
            "type_description": "Android", "type_tag": "apk",
            "last_analysis_stats": {"malicious": 30, "undetected": 40, "suspicious": 2},
            "popular_threat_classification": {"suggested_threat_label": "trojan.anubis"},
            "tags": ["apk", "android"],
            "first_submission_date": "1700000000",
            "last_analysis_date": "1700100000",
        }
    }
    report = VTFileReport.from_api(mock_data)
    assert report.sha256 == "a" * 64
    assert report.detection_count == 30
    assert report.total_engines == 72  # 30 + 40 + 2
    assert report.popular_threat_name == "trojan.anubis"
    assert report.file_name == "malware.apk"

def test_bazaar_sample_from_api():
    from backend.services.providers.malwarebazaar import BazaarSample
    mock = {"sha256_hash": "a"*64, "sha1_hash": "b"*40, "md5_hash": "c"*32,
            "file_name": "test.apk", "file_size": 999, "file_type": "apk",
            "signature": "Anubis", "tags": ["banker", "android"], "first_seen": "2026-01-01"}
    s = BazaarSample.from_api(mock)
    assert s.sha256 == "a" * 64
    assert s.signature == "Anubis"
    assert "banker" in s.tags

def test_enrichment_record_structure():
    from backend.services.enrichment.enricher import IOCEnrichment, EnrichmentRecord
    e = IOCEnrichment(ioc_value="test.com", ioc_type="domain",
        records=[EnrichmentRecord("virustotal", found=True, verdict="malicious")])
    d = e.to_dict()
    assert d["ioc_value"] == "test.com"
    assert len(d["records"]) == 1
    assert d["records"][0]["verdict"] == "malicious"
