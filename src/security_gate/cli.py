"""Entry point: runs the gate's steps in order for one pull-request event."""

import argparse
import datetime as dt
import os
import subprocess
import sys
import tomllib
from pathlib import Path

from . import ai_review, decide, diff, override, report, scanners
from .llm import LLMClient
from .platforms.github import GitHubPlatform
from .trace import Trace


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="security_gate")
    ap.add_argument("--base-dir", type=Path, required=True,
                    help="checkout of the base branch: trusted config is read from here")
    ap.add_argument("--pr-dir", type=Path, required=True,
                    help="checkout of the PR head, full history: scanned as data, never executed")
    ap.add_argument("--trace-out", type=Path, default=Path("trace.json"))
    args = ap.parse_args(argv)
    # Scanners run with their own working directories; relative paths would
    # resolve against those (this broke the first CI run: Semgrep exit 7).
    args.base_dir, args.pr_dir = args.base_dir.resolve(), args.pr_dir.resolve()

    cfg = tomllib.loads((args.base_dir / "config" / "security-gate.toml").read_text(encoding="utf-8"))
    gate_cfg, llm_cfg = cfg["gate"], cfg["llm"]
    owners, label = gate_cfg["security_owners"], gate_cfg["override_label"]

    platform = GitHubPlatform.from_env()
    pr = platform.pull_request()
    trace = Trace({
        "repo": platform.repo, "pr": pr.number, "title": pr.title, "url": pr.url,
        "head_sha": pr.head_sha, "event": pr.event_action,
        "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    })
    notices: list[str] = []

    with trace.step("reset_stale_override") as s:
        # An owner's ack covers the code they looked at; new commits need a new look.
        s["reset"] = pr.event_action == "synchronize" and label in pr.labels
        if s["reset"]:
            platform.remove_label(pr, label)
            pr.labels.remove(label)
            notices.append(f"New commits were pushed, so the `{label}` override was reset.")

    with trace.step("diff") as s:
        diff_text = platform.diff(pr)
        lines = diff.parse(diff_text)
        s["files"] = diff.touched_paths(lines)
        s["added"] = sum(1 for d in lines if d.kind == "+")
        s["removed"] = sum(1 for d in lines if d.kind == "-")
        s["text"] = diff_text[:20000]

    with trace.step("scanners") as s:
        base = _merge_base(args.pr_dir, pr.base_sha, pr.head_sha)
        s["range"] = f"{base[:7]}..{pr.head_sha[:7]}"
        scan = scanners.scan(args.pr_dir, base, pr.head_sha, lines,
                             args.base_dir / cfg["scanners"]["semgrep_rules"],
                             args.base_dir / cfg["scanners"]["gitleaks_config"], s)

    with trace.step("ai_security") as s:
        key = os.environ.get(llm_cfg["api_key_env"], "")
        if not key:
            ai = decide.AIResult("disabled")
        else:
            client = LLMClient(llm_cfg["base_url"], key, llm_cfg["models"])
            ai = ai_review.review(client, lines, diff_text, _changed_files(args.pr_dir, lines),
                                  pr.title, gate_cfg["max_diff_chars"],
                                  gate_cfg["max_ai_findings"], s)
        s["status"] = ai.status

    with trace.step("override") as s:
        ack, why_not = override.find(platform.label_events(pr), pr.labels, label, owners)
        s["override"] = None if ack is None else {"actor": ack.actor, "at": ack.at}
        if why_not:
            notices.append(why_not)
            s["ignored"] = why_not

    with trace.step("decision") as s:
        decision = decide.decide(scan, ai, ack)
        decision.notices = notices + decision.notices
        s["verdict"] = decision.verdict
        s["reasons"] = decision.reasons
        s["notices"] = decision.notices
        s["blocking"] = [f.to_dict() for f in decision.blocking]
        s["advisory"] = [f.to_dict() for f in decision.advisory]

    body = report.render(decision, label, owners)
    platform.upsert_comment(pr, report.MARKER, body)
    platform.write_summary(body)
    trace.data["report"] = body
    trace.save(args.trace_out)
    print(f"security-gate verdict: {decision.verdict}")
    return 1 if decision.verdict == "block" else 0


def _changed_files(pr_dir: Path, lines: list[diff.DiffLine]) -> dict[str, str]:
    """Full post-PR text of every file the diff touches. The upstream reviewer
    explores the repo with tools; a plain API call gets the context up front."""
    out = {}
    for path in sorted({d.path for d in lines if d.path}):
        try:
            out[path] = (pr_dir / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # deleted or binary
    return out


def _merge_base(repo: Path, base_sha: str, head_sha: str) -> str:
    out = subprocess.run(["git", "merge-base", base_sha, head_sha], cwd=repo,
                         capture_output=True, text=True)
    return out.stdout.strip() or base_sha


if __name__ == "__main__":
    sys.exit(main())
