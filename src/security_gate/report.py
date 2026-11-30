from .decide import Decision
from .findings import Finding

MARKER = "<!-- security-gate -->"

_HEADLINE = {
    "pass": "🟢 **Security gate passed**",
    "block": "🔴 **Security gate blocked this merge**",
    "override": "🟡 **Security gate passed by owner override**",
}


def _where(f: Finding) -> str:
    if f.line is None:
        return f"`{f.path}`"
    side = "" if f.side == "+" else " (removed line)"
    return f"`{f.path}:{f.line}`{side}"


def _cell(text: str, limit: int = 140) -> str:
    text = " ".join(text.split()).replace("|", "\\|")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render(decision: Decision, override_label: str, owners: list[str]) -> str:
    out = [_HEADLINE[decision.verdict], ""]

    if decision.blocking:
        out += ["### Blocking findings", "",
                "| Source | Category | Where | Why |", "|---|---|---|---|"]
        for f in decision.blocking:
            why = f.message or f.rule
            if f.source == "ai":
                why = f"{f.message} Attack: {f.attack_path} ({f.note})"
            out.append(f"| {f.source} | {f.category} | {_where(f)} | {_cell(why, 220)} |")
        out.append("")

    if decision.reasons and not decision.blocking:
        out += ["### Why", ""] + [f"- {r}" for r in decision.reasons] + [""]

    if decision.advisory:
        out += ["<details><summary>Advisory AI notes (never block)</summary>", "",
                "| Category | Where | Note | Kept advisory because |", "|---|---|---|---|"]
        for f in decision.advisory:
            out.append(f"| {f.category} | {_where(f)} | {_cell(f.message)} | {_cell(f.note)} |")
        out += ["", "</details>", ""]

    for n in decision.notices:
        out.append(f"> {n}")
    if decision.notices:
        out.append("")

    if decision.verdict == "block":
        owner_list = ", ".join(f"@{o}" for o in owners)
        out.append(f"False positive? Fix the code, or a security owner ({owner_list}) can add the "
                   f"`{override_label}` label. The override is recorded here and resets on new commits.")
        out.append("")
    out.append("<sub>Blocking comes only from scanners and verified AI security findings. "
               "General AI review (PR-Agent) is advisory and never blocks.</sub>")
    return "\n".join(out)
