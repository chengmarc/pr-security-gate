"""Unified-diff parsing. Everything downstream locates findings through these
lines, so line numbers here must match what the platform shows in its diff view."""

import re
from dataclasses import dataclass

_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class DiffLine:
    path: str
    kind: str  # "+" or "-"
    line: int  # new-file number for "+", old-file number for "-"
    text: str


def parse(diff_text: str) -> list[DiffLine]:
    out: list[DiffLine] = []
    old_path = new_path = None
    in_hunk = False
    old_no = new_no = 0
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            old_path = new_path = None
            in_hunk = False
            continue
        hunk = _HUNK.match(raw)
        if hunk:
            in_hunk = True
            old_no, new_no = int(hunk[1]), int(hunk[2])
            continue
        if not in_hunk:
            # File headers only count before the first hunk: inside a hunk,
            # a removed line reading "-- x" shows up as "--- x".
            if raw.startswith("--- "):
                old_path = _path(raw[4:], "a/")
            elif raw.startswith("+++ "):
                new_path = _path(raw[4:], "b/")
            continue
        if raw.startswith("+"):
            out.append(DiffLine(new_path, "+", new_no, raw[1:]))
            new_no += 1
        elif raw.startswith("-"):
            out.append(DiffLine(old_path, "-", old_no, raw[1:]))
            old_no += 1
        elif raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        else:
            old_no += 1
            new_no += 1
    return out


def _path(header: str, prefix: str) -> str | None:
    header = header.split("\t")[0].strip()
    return None if header == "/dev/null" else header.removeprefix(prefix)


def added(lines: list[DiffLine]) -> set[tuple[str, int]]:
    return {(d.path, d.line) for d in lines if d.kind == "+"}


def touched_paths(lines: list[DiffLine]) -> list[str]:
    return sorted({d.path for d in lines if d.kind == "+" and d.path})


def _normalize(text: str) -> str:
    return " ".join(text.split())


def locate(lines: list[DiffLine], quote: str) -> DiffLine | None:
    """Find the changed line a quoted snippet comes from. Matching is on text,
    not on line numbers, because models are unreliable at counting lines.
    Added lines win over removed ones when both match."""
    first = next((q for q in quote.splitlines() if q.strip()), "")
    # Models often copy the diff marker despite being told not to (seen live with
    # gemini-3.5-flash-lite on 2026-11-30): "-    require_teacher(user)".
    if first[:1] in "+-":
        first = first[1:]
    needle = _normalize(first)
    if len(needle) < 8:
        return None
    for kind in ("+", "-"):
        for d in lines:
            if d.kind == kind and needle in _normalize(d.text):
                return d
    return None


def context(lines: list[DiffLine], anchor: DiffLine, radius: int = 15) -> str:
    near = [
        d
        for d in lines
        if d.path == anchor.path and abs(d.line - anchor.line) <= radius
    ]
    return "\n".join(f"{d.kind} {d.line:>4} | {d.text}" for d in near)
