"""The AI security pass. The model proposes; this module decides whether a proposal
is concrete enough to block. A finding blocks only if all of these hold:
its category is on the security list, its evidence quote is found verbatim in the
diff, it states an attack path, and a second, independent call confirms it."""

import secrets
from pathlib import Path

from . import diff
from .decide import AIResult
from .findings import SECURITY_CATEGORIES, Finding
from .llm import LLMClient, LLMUnavailable

_PROMPTS = Path(__file__).with_name("prompts")
_SYSTEM = "You are a precise application-security reviewer. You answer only with JSON."


def _fill(template: str, **values: str) -> str:
    # Plain replacement, not str.format: the diff is full of braces.
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", str(value))
    return template


def review(client: LLMClient, lines: list[diff.DiffLine], diff_text: str,
           max_chars: int, max_findings: int, trace_step: dict) -> AIResult:
    nonce = secrets.token_hex(6)
    truncated = len(diff_text) > max_chars
    trace_step["diff_truncated"] = truncated
    prompt = _fill((_PROMPTS / "find.md").read_text(encoding="utf-8"),
                   max_findings=max_findings, nonce=nonce, diff=diff_text[:max_chars])
    try:
        resp = client.complete_json(_SYSTEM, prompt)
    except LLMUnavailable as e:
        trace_step["attempts"] = str(e)
        return AIResult("unavailable", detail="all models failed")
    trace_step["model"] = resp.model
    trace_step["attempts"] = resp.attempts
    raw = resp.data.get("findings", [])
    candidates = raw[:max_findings] if isinstance(raw, list) else []
    trace_step["candidates"] = candidates

    result = AIResult("ok")
    trace_step["checks"] = []
    for c in candidates:
        if not isinstance(c, dict):
            continue
        finding, check = _check(client, lines, c, nonce)
        trace_step["checks"].append(check)
        (result.blocking if finding.verified else result.advisory).append(finding)
    return result


def _check(client: LLMClient, lines: list[diff.DiffLine], c: dict, nonce: str) -> tuple[Finding, dict]:
    category = str(c.get("category", "")).strip()
    evidence = str(c.get("evidence", ""))
    attack_path = str(c.get("attack_path", "")).strip()
    anchor = diff.locate(lines, evidence)
    base = dict(
        source="ai", rule="ai-security", category=category or "unknown",
        path=anchor.path if anchor else str(c.get("file", "")),
        line=anchor.line if anchor else None, side=anchor.kind if anchor else "+",
        message=str(c.get("explanation", "")).strip(), evidence=evidence.strip(),
        attack_path=attack_path,
    )
    check = {"category": category, "evidence": evidence.strip()}

    if category not in SECURITY_CATEGORIES:
        return _advisory(base, check, "category is not on the security list")
    if anchor is None:
        return _advisory(base, check, "evidence quote not found in the diff")
    if len(attack_path) < 15:
        return _advisory(base, check, "no concrete attack path given")

    prompt = _fill((_PROMPTS / "verify.md").read_text(encoding="utf-8"),
                   category=category, file=anchor.path, evidence=evidence.strip(),
                   attack_path=attack_path, nonce=nonce,
                   context=diff.context(lines, anchor))
    try:
        resp = client.complete_json(_SYSTEM, prompt)
    except LLMUnavailable:
        # Same rule as the whole AI layer: an outage downgrades, never blocks.
        return _advisory(base, check, "verifier unavailable")
    confirmed = resp.data.get("exploitable") is True
    reason = str(resp.data.get("reason", "")).strip()
    check.update(verifier_model=resp.model, verifier_reason=reason)
    if not confirmed:
        return _advisory(base, check, f"verifier rejected it: {reason}", verified=False)
    check["outcome"] = "blocking"
    return Finding(**base, verified=True, note=f"verifier confirmed: {reason}"), check


def _advisory(base: dict, check: dict, why: str, verified: bool | None = None) -> tuple[Finding, dict]:
    check["outcome"] = f"advisory: {why}"
    return Finding(**base, verified=verified, note=why), check
