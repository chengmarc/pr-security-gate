from security_gate import override
from security_gate.platforms.base import LabelEvent

OWNERS = ["sec-owner"]


def _events(*actors):
    return [LabelEvent("labeled", "security-ack", a, f"2026-12-01T0{i}:00:00Z") for i, a in enumerate(actors)]


def test_label_from_a_non_owner_does_not_override():
    ack, why = override.find(_events("pr-author"), ["security-ack"], "security-ack", OWNERS)
    assert ack is None and "not a security owner" in why


def test_label_from_an_owner_overrides():
    ack, _ = override.find(_events("sec-owner"), ["security-ack"], "security-ack", OWNERS)
    assert ack.actor == "sec-owner"


def test_latest_labeler_decides_when_the_label_was_re_added():
    ack, _ = override.find(_events("sec-owner", "pr-author"), ["security-ack"], "security-ack", OWNERS)
    assert ack is None


def test_removed_label_no_longer_overrides():
    ack, _ = override.find(_events("sec-owner"), [], "security-ack", OWNERS)
    assert ack is None
