"""The AI security pass. The model proposes; this module decides whether a proposal
is concrete enough to block. A finding blocks only if all of these hold:
its category is on the security list, it is not LOW severity, the finder's own
confidence clears MIN_FINDER_CONFIDENCE, its evidence quote is found verbatim in
the diff, it states an exploit scenario, and an independent false-positive filter
keeps it with a score of at least MIN_VERIFIER_SCORE.

Prompts are adapted from anthropics/claude-code-security-review; see prompts/."""

import json
import secrets
from pathlib import Path

from . import diff
from .decide import AIResult
from .findings import MIN_FINDER_CONFIDENCE, MIN_VERIFIER_SCORE, SECURITY_CATEGORIES, Finding
from .llm import LLMClient, LLMUnavailable

_PROMPTS = Path(__file__).with_name("prompts")
_SYSTEM = "You are a precise application-security reviewer. You answer only with JSON."


def _template(name: str) -> str:
    text = (_PROMPTS / name).read_text(encoding="utf-8")
    # Drop the attribution comment: it is for maintainers, not the model.
    if text.startswith("<!--"):
        text = text.split("-->", 1)[1].lstrip()
    return text


def _fill(template: str, **values: str) -> str:
    # Plain replacement, not str.format: code is full of braces.
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", str(value))
    return template


def numbered(text: str) -> str:
    return "\n".join(f"{n:>4} | {line}" for n, line in enumerate(text.splitlines(), 1))


def files_block(files: dict[str, str], max_chars: int) -> tuple[str, bool]:
    parts, used, truncated = [], 0, False
    for path, text in files.items():
        part = f"=== {path}\n{numbered(text)}"
        if used + len(part) > max_chars:
            truncated = True
            continue
        parts.append(part)
        used += len(part)
    return "\n\n".join(parts), truncated


def review(client: LLMClient, lines: list[diff.DiffLine], diff_text: str, files: dict[str, str],
           title: str, max_chars: int, max_findings: int, trace_step: dict) -> AIResult:
    nonce = secrets.token_hex(6)
    files_text, files_truncated = files_block(files, max_chars)
    trace_step["diff_truncated"] = len(diff_text) > max_chars
    trace_step["files_in_context"] = [p for p in files if f"=== {p}\n" in files_text]
    trace_step["files_truncated"] = files_truncated
    prompt = _fill(_template("find.md"), title=title, max_findings=max_findings, nonce=nonce,
                   diff=diff_text[:max_chars], files=files_text)
    try:
        resp = client.complete_json(_SYSTEM, prompt)
    except LLMUnavailable as e:
        trace_step["attempts"] = str(e)
        return AIResult("unavailable", detail="all models failed")
    trace_step["model"] = resp.model
    trace_step["attempts"] = resp.attempts
    raw = resp.data.get("findings", [])
    candidates = [c for c in raw if isinstance(c, dict)][:max_findings] if isinstance(raw, list) else []
    trace_step["candidates"] = candidates

    result = AIResult("ok")
    trace_step["checks"] = []
    for c in candidates:
        finding, check = _check(client, lines, files, title, c, nonce)
        trace_step["checks"].append(check)
        (result.blocking if finding.verified else result.advisory).append(finding)
    return result


def _confidence(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _check(client: LLMClient, lines: list[diff.DiffLine], files: dict[str, str], title: str,
           c: dict, nonce: str) -> tuple[Finding, dict]:
    category = str(c.get("category", "")).strip()
    evidence = str(c.get("evidence", ""))
    scenario = str(c.get("exploit_scenario", "")).strip()
    severity = str(c.get("severity", "")).strip().upper()
    confidence = _confidence(c.get("confidence"))
    anchor = diff.locate(lines, evidence)
    base = dict(
        source="ai", rule="ai-security", category=category or "unknown",
        path=anchor.path if anchor else str(c.get("file", "")),
        line=anchor.line if anchor else None, side=anchor.kind if anchor else "+",
        message=str(c.get("description", "")).strip(), evidence=evidence.strip(),
        attack_path=scenario,
    )
    check = {"category": category, "severity": severity, "confidence": confidence,
             "evidence": evidence.strip()}

    if category not in SECURITY_CATEGORIES:
        return _advisory(base, check, "category is not on the security list")
    if severity == "LOW":
        return _advisory(base, check, "severity LOW")
    if confidence < MIN_FINDER_CONFIDENCE:
        return _advisory(base, check, f"finder confidence {confidence} below {MIN_FINDER_CONFIDENCE}")
    if anchor is None:
        return _advisory(base, check, "evidence quote not found in the diff")
    if len(scenario) < 15:
        return _advisory(base, check, "no concrete exploit scenario")

    finding_json = json.dumps({k: c.get(k) for k in
                               ("file", "evidence", "category", "severity", "description",
                                "exploit_scenario", "confidence")}, indent=2, ensure_ascii=False)
    prompt = _fill(_template("verify.md"), title=title, nonce=nonce, finding=finding_json,
                   context=diff.context(lines, anchor), file=anchor.path,
                   file_content=numbered(files.get(anchor.path, "(file deleted by this PR)")))
    try:
        resp = client.complete_json(_SYSTEM, prompt)
    except LLMUnavailable:
        # Same rule as the whole AI layer: an outage downgrades, never blocks.
        return _advisory(base, check, "false-positive filter unavailable")
    score = _confidence(resp.data.get("confidence_score"))
    keep = resp.data.get("keep_finding") is True
    reason = str(resp.data.get("justification") or resp.data.get("exclusion_reason") or "").strip()
    check.update(verifier_model=resp.model, verifier_score=score, verifier_keep=keep,
                 verifier_reason=reason)
    if not keep or score < MIN_VERIFIER_SCORE:
        why = "filter excluded it" if not keep else f"filter score {score:g} below {MIN_VERIFIER_SCORE}"
        return _advisory(base, check, f"{why}: {reason}", verified=False)
    check["outcome"] = "blocking"
    return Finding(**base, verified=True, note=f"filter kept it ({score:g}/10): {reason}"), check


def _advisory(base: dict, check: dict, why: str, verified: bool | None = None) -> tuple[Finding, dict]:
    check["outcome"] = f"advisory: {why}"
    return Finding(**base, verified=verified, note=why), check
