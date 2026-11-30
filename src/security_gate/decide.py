"""The merge decision. A pure function with no I/O and no model calls, so the rule
that blocks merges is plain code that unit tests pin down."""

from dataclasses import dataclass, field

from .findings import Finding


@dataclass
class ScanResult:
    findings: list[Finding]
    errors: list[str] = field(default_factory=list)


@dataclass
class AIResult:
    status: str  # "ok" | "unavailable" | "disabled"
    blocking: list[Finding] = field(default_factory=list)
    advisory: list[Finding] = field(default_factory=list)
    detail: str = ""


@dataclass(frozen=True)
class Override:
    actor: str
    at: str


@dataclass
class Decision:
    verdict: str  # "pass" | "block" | "override"
    blocking: list[Finding]
    advisory: list[Finding]
    reasons: list[str]
    notices: list[str]


def decide(scan: ScanResult, ai: AIResult, override: Override | None) -> Decision:
    blocking = [*scan.findings, *ai.blocking]
    reasons = [f"{f.source}: {f.category} in {f.path}:{f.line}" for f in blocking]
    notices: list[str] = []

    # Scanners fail closed: a scanner that did not run cannot vouch for the PR.
    for err in scan.errors:
        reasons.append(f"scanner did not complete: {err}")

    # The AI layer fails open: a model outage must not freeze every merge.
    # Scanners still ran, so secrets and known-bad patterns stay enforced.
    if ai.status == "unavailable":
        notices.append(
            "AI security pass unavailable"
            + (f" ({ai.detail})" if ai.detail else "")
            + "; scanner checks were still enforced."
        )
    elif ai.status == "disabled":
        notices.append("AI security pass disabled: no model credentials configured.")

    if not reasons:
        verdict = "pass"
    elif override is not None:
        verdict = "override"
        notices.append(f"Block overridden by security owner @{override.actor} at {override.at}.")
    else:
        verdict = "block"
    return Decision(verdict, blocking, list(ai.advisory), reasons, notices)
