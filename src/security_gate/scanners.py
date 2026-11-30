"""Deterministic scanners. They only read the PR's files and git history; nothing
from the PR is ever executed."""

import json
import subprocess
import tempfile
from pathlib import Path

from . import diff
from .decide import ScanResult
from .findings import Finding


class ScannerError(RuntimeError):
    pass


def scan(pr_dir: Path, base_sha: str, head_sha: str, lines: list[diff.DiffLine],
         semgrep_rules: Path, trace_step: dict) -> ScanResult:
    findings: list[Finding] = []
    errors: list[str] = []

    try:
        leaks = run_gitleaks(pr_dir, base_sha, head_sha)
        trace_step["gitleaks"] = [f.to_dict() for f in leaks]
        findings += leaks
    except ScannerError as e:
        errors.append(f"gitleaks: {e}")

    try:
        hits = run_semgrep(pr_dir, diff.touched_paths(lines), semgrep_rules)
        new = diff.added(lines)
        # Only lines this PR adds can block it; pre-existing debt is not this PR's to pay.
        kept = [f for f in hits if (f.path, f.line) in new]
        trace_step["semgrep"] = [f.to_dict() for f in kept]
        trace_step["semgrep_preexisting_ignored"] = len(hits) - len(kept)
        findings += kept
    except ScannerError as e:
        errors.append(f"semgrep: {e}")

    trace_step["errors"] = errors
    return ScanResult(findings, errors)


def run_gitleaks(repo_dir: Path, base_sha: str, head_sha: str) -> list[Finding]:
    # Scans every commit in the PR, not just the final diff: a secret added in
    # one commit and deleted in the next is still in history, so still leaked.
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        proc = subprocess.run(
            ["gitleaks", "git", str(repo_dir), "--log-opts", f"{base_sha}..{head_sha}",
             "--report-format", "json", "--report-path", str(report),
             "--exit-code", "0", "--redact", "--no-banner"],
            capture_output=True, text=True,
        )
        if proc.returncode != 0 or not report.exists():
            raise ScannerError(f"exit {proc.returncode}: {proc.stderr.strip()[-300:]}")
        return parse_gitleaks(json.loads(report.read_text(encoding="utf-8") or "[]"))


def parse_gitleaks(items: list[dict]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for i in items:
        key = (i["RuleID"], i["File"], i.get("StartLine"))
        seen.setdefault(key, Finding(
            source="gitleaks", rule=i["RuleID"], category="secret", path=i["File"],
            line=i.get("StartLine"), message=i.get("Description", "secret detected"),
            evidence=i.get("Match", ""),
        ))
    return list(seen.values())


def run_semgrep(repo_dir: Path, paths: list[str], rules: Path) -> list[Finding]:
    files = [p for p in paths if (repo_dir / p).is_file()]
    if not files:
        return []
    proc = subprocess.run(
        ["semgrep", "scan", "--config", str(rules), "--json", "--metrics=off",
         "--disable-version-check", "--quiet", *files],
        cwd=repo_dir, capture_output=True, text=True,
    )
    if proc.returncode not in (0, 1):
        raise ScannerError(f"exit {proc.returncode}: {proc.stderr.strip()[-300:]}")
    return parse_semgrep(json.loads(proc.stdout), repo_dir)


def parse_semgrep(data: dict, repo_dir: Path) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        line = r["start"]["line"]
        out.append(Finding(
            source="semgrep", rule=r["check_id"].rsplit(".", 1)[-1],
            category=r["extra"].get("metadata", {}).get("category", "injection"),
            path=r["path"], line=line, message=r["extra"]["message"],
            # Semgrep OSS hides `extra.lines` unless logged in, so read the line ourselves.
            evidence=_line_at(repo_dir / r["path"], line),
        ))
    return out


def _line_at(path: Path, line: int) -> str:
    try:
        return path.read_text(encoding="utf-8").splitlines()[line - 1].strip()
    except (OSError, IndexError, UnicodeDecodeError):
        return ""
