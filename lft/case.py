"""Loading a case: a folder with case.json and an evidence/ tree."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo

from .model import Event
from .parsers import parse_bash_history, parse_body, parse_syslog, parse_wtmp


@dataclass
class Artifact:
    path: str  # relative to evidence/
    type: str  # syslog | bash_history | wtmp | body
    sha256: str | None = None
    year: int | None = None  # syslog only
    tz: str | None = None  # syslog only: the host's local zone
    user: str | None = None  # bash_history only


class Case:
    def __init__(self, root: Path):
        self.root = Path(root)
        meta = json.loads((self.root / "case.json").read_text(encoding="utf-8"))
        self.name: str = meta["name"]
        self.host_tz: str = meta.get("host_tz", "UTC")
        self.artifacts = [Artifact(**a) for a in meta["artifacts"]]
        self.evidence = self.root / "evidence"

    def file(self, rel: str) -> Path:
        p = (self.evidence / rel).resolve()
        if self.evidence.resolve() not in p.parents:
            raise ValueError(f"path escapes the evidence folder: {rel}")
        return p

    def check_hashes(self) -> list[str]:
        """Compare each artifact with the SHA-256 recorded at acquisition."""
        problems = []
        for a in self.artifacts:
            if not a.sha256:
                problems.append(f"{a.path}: no acquisition hash recorded")
                continue
            got = hashlib.sha256(self.file(a.path).read_bytes()).hexdigest()
            if got != a.sha256:
                problems.append(f"{a.path}: hash mismatch (recorded {a.sha256[:12]}…, now {got[:12]}…)")
        return problems

    def events(self) -> Iterator[Event]:
        for a in self.artifacts:
            p = self.file(a.path)
            if a.type == "syslog":
                yield from parse_syslog(p, a.path, a.year, ZoneInfo(a.tz or self.host_tz))
            elif a.type == "bash_history":
                yield from parse_bash_history(p, a.path, a.user or "?")
            elif a.type == "wtmp":
                yield from parse_wtmp(p, a.path)
            elif a.type == "body":
                yield from parse_body(p, a.path)
            else:
                raise ValueError(f"unknown artifact type: {a.type}")

    def timeline(self) -> list[Event]:
        return sorted(self.events(), key=lambda e: (e.ts, e.source, e.line))
