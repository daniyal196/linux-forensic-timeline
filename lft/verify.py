"""Check a written report against the evidence.

Every finding in findings.json must:
  1. cite at least one piece of evidence as "path:line";
  2. quote text that really is on that line;
  3. state a time that matches a parsed event on a cited line
     (this catches the classic mistake of reading a local-time log as UTC);
and the evidence itself must still match its acquisition hash.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .case import Case

TOLERANCE = timedelta(seconds=60)


@dataclass
class Result:
    fid: str
    ok: bool
    problems: list[str] = field(default_factory=list)


def _line(case: Case, rel: str, n: int) -> str | None:
    art = next((a for a in case.artifacts if a.path == rel), None)
    if art is None:
        return None
    if art.type == "wtmp":  # binary: compare against the parsed record text
        ev = next((e for e in case.events() if e.source == rel and e.line == n), None)
        return ev.raw if ev else None
    lines = case.file(rel).read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[n - 1] if 1 <= n <= len(lines) else None


def verify(case: Case) -> tuple[list[str], list[Result]]:
    general = case.check_hashes()
    data = json.loads((case.root / "findings.json").read_text(encoding="utf-8"))
    by_ref: dict[str, list] = {}
    for e in case.events():
        by_ref.setdefault(e.ref, []).append(e)

    results = []
    prev_time = None
    for f in data["findings"]:
        r = Result(f["id"], True)
        stated = datetime.fromisoformat(f["time"].replace("Z", "+00:00"))
        if not f.get("evidence"):
            r.problems.append("no evidence cited")
        times = []
        for ev in f.get("evidence", []):
            rel, _, n = ev["ref"].rpartition(":")
            text = _line(case, rel, int(n)) if n.isdigit() else None
            if text is None:
                r.problems.append(f"{ev['ref']}: no such file or line")
                continue
            if ev.get("contains") and ev["contains"] not in text:
                r.problems.append(f"{ev['ref']}: line does not contain {ev['contains']!r}")
            times += [e.ts for e in by_ref.get(ev["ref"], [])]
        if times and not any(abs(t - stated) <= TOLERANCE for t in times):
            closest = min(times, key=lambda t: abs(t - stated))
            r.problems.append(
                f"stated time {stated:%Y-%m-%d %H:%M:%S}Z does not match the evidence "
                f"(closest {closest:%Y-%m-%d %H:%M:%S}Z, off by {abs(closest - stated)})")
        if prev_time and stated < prev_time:
            r.problems.append("finding is out of chronological order")
        prev_time = stated
        r.ok = not r.problems
        results.append(r)
    return general, results
