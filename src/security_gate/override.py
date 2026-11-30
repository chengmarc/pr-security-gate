"""The escape hatch for a false-positive block. A label alone proves nothing (anyone
with triage access can add one), so the label counts only if its latest
`labeled` event came from a listed security owner and it is still on the PR."""

from .decide import Override
from .platforms.base import LabelEvent


def find(events: list[LabelEvent], current_labels: list[str], label: str,
         owners: list[str]) -> tuple[Override | None, str | None]:
    if label not in current_labels:
        return None, None
    added = [e for e in events if e.label == label and e.action == "labeled"]
    if not added:
        return None, None
    last = added[-1]
    if last.actor.casefold() not in {o.casefold() for o in owners}:
        return None, f"`{label}` was added by @{last.actor}, who is not a security owner; ignored."
    return Override(actor=last.actor, at=last.at), None
