from security_gate.scanners import parse_gitleaks


def test_same_secret_seen_in_several_commits_is_reported_once():
    hit = {"RuleID": "generic-api-key", "File": "cfg.py", "StartLine": 4, "Description": "d", "Match": "REDACTED"}
    assert len(parse_gitleaks([hit, {**hit, "Commit": "other"}])) == 1
