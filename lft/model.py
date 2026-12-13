"""The one record every parser produces."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, order=True)
class Event:
    """A single timestamped fact taken from one artifact.

    `source` and `line` point back to the exact place in the evidence, so
    every row of the timeline can be checked by hand.
    """

    ts: datetime  # always timezone-aware, UTC
    source: str  # artifact path, relative to the evidence folder
    line: int  # 1-based line number, or record number for binary files
    kind: str  # short type, e.g. "ssh_fail", "cmd", "file_m"
    summary: str  # human readable
    raw: str = field(default="", compare=False)
    attrs: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def ref(self) -> str:
        return f"{self.source}:{self.line}"
