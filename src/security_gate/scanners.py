"""Deterministic scanners. They only read the PR's files and git history; nothing
from the PR is ever executed."""

import json
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

from . import diff
from .decide import ScanResult
from .findings import Finding


class ScannerError(RuntimeError):
    pass


def scan(pr_dir: Path, base_sha: str, head_sha: str, lines: list[diff.DiffLine],
         semgrep_rules: Path, gitleaks_config: Path, trace_step: dict) -> ScanResult:
    findings: list[Finding] = []
    errors: list[str] = []

    try:
        leaks = run_gitleaks(pr_dir, base_sha, head_sha, gitleaks_config)
        trace_step["gitleaks"] = [f.to_dict() for f in leaks]
        findings += leaks
    except ScannerError as e:
        errors.append(f"gitleaks: {e}")

    try:
        hits = run_semgrep(pr_dir, diff.touched_paths(lines), semgrep_rules)
        kept = in_added_lines(hits, diff.added(lines))
        trace_step["semgrep"] = [f.to_dict() for f in kept]
        trace_step["semgrep_preexisting_ignored"] = len(hits) - len(kept)
        findings += kept
    except ScannerError as e:
        errors.append(f"semgrep: {e}")

    trace_step["errors"] = errors
    return ScanResult(findings, errors)


def gitleaks_command(repo_dir: Path, base_sha: str, head_sha: str, config: Path,
                     report: Path) -> list[str]:
    # Scans every commit in the PR, not just the final diff: a secret added in
    # one commit and deleted in the next is still in history, so still leaked.
    # --config is mandatory: without it gitleaks reads .gitleaks.toml from the
    # scanned repo, i.e. from the PR, which could allowlist everything.
    return ["gitleaks", "git", str(repo_dir), "--config", str(config.resolve()),
            "--log-opts", f"{base_sha}..{head_sha}",
            "--report-format", "json", "--report-path", str(report),
            "--exit-code", "0", "--redact", "--no-banner"]


def run_gitleaks(repo_dir: Path, base_sha: str, head_sha: str, config: Path) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        proc = subprocess.run(
            gitleaks_command(repo_dir, base_sha, head_sha, config, report),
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


def in_added_lines(hits: list[tuple[Finding, int]], added: set[tuple[str, int]]) -> list[Finding]:
    """Keep a finding if the PR added any line inside its span, and point it at
    the first such line. Only lines a PR adds can block it: pre-existing debt is
    not this PR's to pay. The span matters because a match starts where the call
    starts, which is often an unchanged line above the injected argument."""
    kept = []
    for f, end in hits:
        first_new = next((n for n in range(f.line, end + 1) if (f.path, n) in added), None)
        if first_new is not None:
            kept.append(replace(f, line=first_new))
    return kept


def run_semgrep(repo_dir: Path, paths: list[str], rules: Path) -> list[tuple[Finding, int]]:
    files = [p for p in paths if (repo_dir / p).is_file()]
    if not files:
        return []
    proc = subprocess.run(
        ["semgrep", "scan", "--config", str(rules.resolve()), "--json", "--metrics=off",
         "--disable-version-check", "--quiet", *files],
        cwd=repo_dir, capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        data = {}
    if proc.returncode not in (0, 1) or not data:
        # Semgrep reports config and scan errors in its JSON, not on stderr.
        errors = "; ".join(e.get("message", "")[:200] for e in data.get("errors", []))
        raise ScannerError(f"exit {proc.returncode}: {errors or proc.stderr.strip()[-300:]}")
    return parse_semgrep(data, repo_dir)


def parse_semgrep(data: dict, repo_dir: Path) -> list[tuple[Finding, int]]:
    out = []
    for r in data.get("results", []):
        line = r["start"]["line"]
        out.append((Finding(
            source="semgrep", rule=r["check_id"].rsplit(".", 1)[-1],
            category=r["extra"].get("metadata", {}).get("category", "injection"),
            path=r["path"], line=line, message=r["extra"]["message"],
            # Semgrep OSS hides `extra.lines` unless logged in, so read the code ourselves.
            evidence=_lines(repo_dir / r["path"], line, r["end"]["line"]),
        ), r["end"]["line"]))
    return out


def _lines(path: Path, start: int, end: int) -> str:
    try:
        text = path.read_text(encoding="utf-8").splitlines()[start - 1:end]
    except (OSError, UnicodeDecodeError):
        return ""
    return " ".join(t.strip() for t in text)[:300]
