from dataclasses import asdict, dataclass

# The only categories that can block a merge. An AI finding outside this list is
# advisory by construction, so the model cannot promote a style nit to a blocker.
SECURITY_CATEGORIES = (
    "injection",
    "authz",
    "secret",
    "crypto",
    "unsafe_deserialization",
    "path_traversal",
    "ssrf",
    "xss",
    "data_exposure",
)

# A finding blocks only above both bars. Stricter than the upstream reviewer,
# which only comments: here a kept finding stops a merge.
MIN_FINDER_CONFIDENCE = 0.8  # model's own 0-1 score
MIN_VERIFIER_SCORE = 8  # false-positive filter's 1-10 score


@dataclass(frozen=True)
class Finding:
    source: str  # "gitleaks" | "semgrep" | "ai"
    rule: str
    category: str
    path: str
    line: int | None
    message: str
    evidence: str = ""
    side: str = "+"  # "+" an added line (new-file numbering), "-" a removed line (old-file numbering)
    attack_path: str = ""
    verified: bool | None = None  # AI only: did the independent verifier pass confirm it
    note: str = ""  # AI only: why it was kept advisory

    def to_dict(self) -> dict:
        return asdict(self)
