"""Tests for Phase 1B — blog extraction engine (defang, regex, normalizer, parser)."""
from __future__ import annotations


# ── Defanging ─────────────────────────────────────────────────────────────────

def test_refang_basic():
    from backend.services.blog.defang import refang
    assert refang("hxxp://evil[.]com/path") == "http://evil.com/path"
    assert refang("192[.]168[.]1[.]1") == "192.168.1.1"

def test_refang_hxxps():
    from backend.services.blog.defang import refang
    assert refang("hxxps://malware[.]xyz/c2") == "https://malware.xyz/c2"

def test_refang_dot_variants():
    from backend.services.blog.defang import refang
    r = refang("evil(.)com and bad[.]org")
    assert "evil.com" in r and "bad.org" in r

def test_find_defanged_indicators():
    from backend.services.blog.defang import find_defanged_indicators
    mappings = find_defanged_indicators("C2 at hxxp://evil[.]com and 10[.]20[.]30[.]40")
    assert len(mappings) >= 1
    assert any("hxxp" in m["original"] for m in mappings)

# ── Regex extraction ──────────────────────────────────────────────────────────

def test_extract_sha256():
    from backend.services.blog.regex_extractor import extract_iocs
    sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    result = extract_iocs(f"Hash: {sha} found")
    assert any(i.ioc_type == "sha256" and i.value == sha for i in result.iocs)

def test_extract_ipv4():
    from backend.services.blog.regex_extractor import extract_iocs
    result = extract_iocs("C2 at 45.33.32.156")
    assert any(i.ioc_type == "ipv4" and i.value == "45.33.32.156" for i in result.iocs)

def test_extract_domain():
    from backend.services.blog.regex_extractor import extract_iocs
    result = extract_iocs("Contacts evil-c2.example.xyz for instructions")
    assert any(i.ioc_type == "domain" and "evil-c2.example.xyz" in i.value for i in result.iocs)

def test_extract_url():
    from backend.services.blog.regex_extractor import extract_iocs
    result = extract_iocs("Downloads from https://malware.bad/stage2.bin")
    assert any(i.ioc_type == "url" for i in result.iocs)

def test_extract_cve():
    from backend.services.blog.regex_extractor import extract_iocs
    result = extract_iocs("Exploits CVE-2024-12345 in routers")
    assert any(i.ioc_type == "cve" and i.value == "CVE-2024-12345" for i in result.iocs)

def test_extract_mitre():
    from backend.services.blog.regex_extractor import extract_iocs
    result = extract_iocs("Uses T1059.001 for execution")
    assert any(i.ioc_type == "attack_technique" and i.value == "T1059.001" for i in result.iocs)

def test_fp_domain_suppression():
    from backend.services.blog.regex_extractor import extract_iocs
    domains = [i.value for i in extract_iocs("Visit google.com").iocs if i.ioc_type == "domain"]
    assert "google.com" not in domains

def test_fp_private_ip_suppression():
    from backend.services.blog.regex_extractor import extract_iocs
    ips = [i.value for i in extract_iocs("192.168.1.1 and 45.33.32.156").iocs if i.ioc_type == "ipv4"]
    assert "192.168.1.1" not in ips and "45.33.32.156" in ips

def test_evidence_snippet():
    from backend.services.blog.regex_extractor import extract_iocs
    iocs = [i for i in extract_iocs("Malware at 45.33.32.156 port 443").iocs if i.value == "45.33.32.156"]
    assert iocs and "45.33.32.156" in iocs[0].context

# ── Normalizer ────────────────────────────────────────────────────────────────

def test_dedup_across_sources():
    from backend.services.blog.regex_extractor import ExtractedIOC
    from backend.services.blog.normalizer import normalize_and_deduplicate
    r = normalize_and_deduplicate(
        [ExtractedIOC("sha256", "AA" * 32, 90, "regex", "regex")],
        [ExtractedIOC("sha256", "aa" * 32, 70, "llm", "llm")],
    )
    assert len(r) == 1 and r[0].confidence == 90

def test_validation_rejects_bad_hash():
    from backend.services.blog.regex_extractor import ExtractedIOC
    from backend.services.blog.normalizer import normalize_and_deduplicate
    assert len(normalize_and_deduplicate([ExtractedIOC("sha256", "not-a-hash", 80)])) == 0

def test_validation_accepts_good_hash():
    from backend.services.blog.regex_extractor import ExtractedIOC
    from backend.services.blog.normalizer import normalize_and_deduplicate
    assert len(normalize_and_deduplicate([ExtractedIOC("sha256", "ab" * 32, 90)])) == 1

# ── HTML parser ───────────────────────────────────────────────────────────────

def test_parse_html_basic():
    from backend.services.blog.html_parser import parse_html
    html = "<html><head><title>Mirai Report</title></head><body><p>Mirai botnet targets IoT.</p></body></html>"
    r = parse_html(html, url="https://example.com/report")
    assert r.ok

def test_parse_html_ioc_appendix():
    from backend.services.blog.html_parser import parse_html
    html = ("<html><body><p>Article.</p><h3>Indicators of Compromise</h3>"
            "<p>evil-domain.com</p><p>aabbccdd11223344aabbccdd11223344</p></body></html>")
    r = parse_html(html)
    assert "evil-domain.com" in r.ioc_appendix_text
