import json
import shutil
import subprocess
from pathlib import Path

import pytest

from security_gate.findings import Finding
from security_gate.scanners import gitleaks_command, in_added_lines, parse_gitleaks

RULES = Path(__file__).resolve().parents[1] / "config" / "semgrep-rules.yml"


def test_same_secret_seen_in_several_commits_is_reported_once():
    hit = {"RuleID": "generic-api-key", "File": "cfg.py", "StartLine": 4, "Description": "d", "Match": "REDACTED"}
    assert len(parse_gitleaks([hit, {**hit, "Commit": "other"}])) == 1


def test_gitleaks_always_uses_the_trusted_config_not_one_from_the_pr():
    # Without --config, gitleaks reads .gitleaks.toml from the scanned PR checkout;
    # verified on 2026-11-30 that a PR-added `paths = [".*"]` silenced it completely.
    cmd = gitleaks_command(Path("pr"), "a", "b", Path("base/config/gitleaks.toml"), Path("r.json"))
    assert cmd[cmd.index("--config") + 1] == str(Path("base/config/gitleaks.toml").resolve())


def _hit(start: int, end: int) -> tuple[Finding, int]:
    return Finding("semgrep", "r", "injection", "db.py", start, "m"), end


def test_match_starting_on_an_unchanged_line_blocks_if_the_pr_added_a_line_inside_it():
    # Regression (2026-11-30): `conn.execute(` was unchanged and only the f-string
    # argument below it was new, so a start-line filter dropped the injection.
    kept = in_added_lines([_hit(10, 13)], {("db.py", 12)})
    assert [f.line for f in kept] == [12]


def test_match_with_no_added_line_inside_it_is_preexisting_and_ignored():
    assert in_added_lines([_hit(10, 13)], {("db.py", 14)}) == []


SQL_CASES = '''\
def concatenated_fstrings(conn, keyword, sort):
    conn.execute(
        f"SELECT id FROM courses "
        f"WHERE title LIKE '%{keyword}%' ORDER BY {sort}"
    )

def plus_in_a_variable(conn, keyword):
    q = "SELECT id FROM t WHERE x = '" + keyword + "'"
    conn.execute(q)

def parameterized(conn, keyword):
    conn.execute("SELECT id FROM t WHERE x LIKE ?", (f"%{keyword}%",))

def constant_fstring(conn):
    conn.execute(f"SELECT 1")
'''


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_sql_rules_flag_built_queries_and_leave_parameterized_ones(tmp_path):
    (tmp_path / "cases.py").write_text(SQL_CASES)
    out = subprocess.run(["semgrep", "scan", "--config", str(RULES), "--json", "--metrics=off",
                          "--disable-version-check", "--quiet", "cases.py"],
                         cwd=tmp_path, capture_output=True, text=True)
    lines = sorted(r["start"]["line"] for r in json.loads(out.stdout)["results"])
    assert lines == [2, 9]
