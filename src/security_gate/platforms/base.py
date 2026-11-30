from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class PullRequest:
    number: int
    title: str
    base_sha: str
    head_sha: str
    event_action: str
    labels: list[str] = field(default_factory=list)
    url: str = ""


@dataclass(frozen=True)
class LabelEvent:
    action: str  # "labeled" | "unlabeled"
    label: str
    actor: str
    at: str


class Platform(Protocol):
    """What the gate needs from a code host. Everything platform-specific lives
    behind this; the decision logic never sees an API."""

    def pull_request(self) -> PullRequest: ...
    def diff(self, pr: PullRequest) -> str: ...
    def label_events(self, pr: PullRequest) -> list[LabelEvent]: ...
    def remove_label(self, pr: PullRequest, label: str) -> None: ...
    def upsert_comment(self, pr: PullRequest, marker: str, body: str) -> None: ...
    def write_summary(self, body: str) -> None: ...
