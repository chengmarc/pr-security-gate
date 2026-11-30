"""A step-by-step record of one gate run. The replay viewer (index.html) reads
these files, so the field names here are its contract."""

import json
import time
from contextlib import contextmanager
from pathlib import Path


class Trace:
    def __init__(self, meta: dict):
        self.data = {"meta": meta, "steps": []}

    @contextmanager
    def step(self, name: str):
        record: dict = {"name": name}
        start = time.monotonic()
        try:
            yield record
        finally:
            record["ms"] = round((time.monotonic() - start) * 1000)
            self.data["steps"].append(record)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
