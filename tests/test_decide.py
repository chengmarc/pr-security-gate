from security_gate.decide import AIResult, Override, ScanResult, decide
from security_gate.findings import Finding


def _finding(source: str, category: str = "secret") -> Finding:
    return Finding(source=source, rule="r", category=category, path="app.py", line=3, message="m")


def test_advisory_ai_findings_never_block():
    ai = AIResult("ok", advisory=[_finding("ai", "injection")])
    assert decide(ScanResult([]), ai, None).verdict == "pass"


def test_any_scanner_finding_blocks():
    assert decide(ScanResult([_finding("gitleaks")]), AIResult("ok"), None).verdict == "block"


def test_verified_ai_security_finding_blocks():
    ai = AIResult("ok", blocking=[_finding("ai", "authz_missing")])
    assert decide(ScanResult([]), ai, None).verdict == "block"


def test_model_outage_does_not_block_a_clean_pr():
    assert decide(ScanResult([]), AIResult("unavailable"), None).verdict == "pass"


def test_model_outage_is_reported_to_the_pr():
    notices = decide(ScanResult([]), AIResult("unavailable"), None).notices
    assert any("unavailable" in n for n in notices)


def test_scanner_that_did_not_run_blocks():
    assert decide(ScanResult([], errors=["gitleaks: exit 2"]), AIResult("ok"), None).verdict == "block"


def test_owner_override_releases_a_block_but_keeps_its_findings():
    d = decide(ScanResult([_finding("gitleaks")]), AIResult("ok"), Override("owner", "2026-12-01"))
    assert (d.verdict, len(d.blocking)) == ("override", 1)
