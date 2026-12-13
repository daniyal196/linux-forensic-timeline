"""Command line: python -m lft <command> <case-folder>"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .case import Case
from .leads import all_leads
from .verify import verify


def cmd_timeline(case: Case, args) -> int:
    events = case.timeline()
    if args.since:
        events = [e for e in events if e.ts.isoformat() >= args.since]
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["time_utc", "kind", "summary", "evidence"])
            for e in events:
                w.writerow([e.ts.strftime("%Y-%m-%d %H:%M:%S"), e.kind, e.summary, e.ref])
        print(f"wrote {len(events)} events to {args.csv}")
    else:
        for e in events:
            print(f"{e.ts:%Y-%m-%d %H:%M:%S}Z  {e.kind:<14} {e.summary}   <{e.ref}>")
    return 0


def cmd_leads(case: Case, args) -> int:
    leads = all_leads(case.timeline())
    for l in leads:
        print(f"{l.start:%Y-%m-%d %H:%M:%S}Z  [{l.rule}] {l.title}")
        for e in l.events[:3]:
            print(f"      <{e.ref}>")
        if len(l.events) > 3:
            print(f"      … and {len(l.events) - 3} more")
    print(f"\n{len(leads)} leads")
    return 0


def cmd_verify(case: Case, args) -> int:
    general, results = verify(case)
    for p in general:
        print(f"EVIDENCE  {p}")
    for r in results:
        print(f"{'PASS' if r.ok else 'FAIL'}  {r.fid}")
        for p in r.problems:
            print(f"      - {p}")
    bad = len(general) + sum(not r.ok for r in results)
    print(f"\n{len(results) - sum(not r.ok for r in results)}/{len(results)} findings verified"
          + ("" if not general else f", {len(general)} evidence problem(s)"))
    return 1 if bad else 0


def cmd_report(case: Case, args) -> int:
    data = json.loads((case.root / "findings.json").read_text(encoding="utf-8"))
    out = [f"# Incident report: {case.name}", "", data.get("summary", ""), "",
           "| Time (UTC) | Finding | Evidence |", "|---|---|---|"]
    for f in data["findings"]:
        refs = "<br>".join(f"`{e['ref']}`" for e in f["evidence"])
        out.append(f"| {f['time'].replace('T', ' ').rstrip('Z')} | **{f['id']}** {f['claim']} | {refs} |")
    if data.get("open_questions"):
        out += ["", "## Open questions", *[f"- {q}" for q in data["open_questions"]]]
    text = "\n".join(out) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lft", description="Linux forensic timeline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("timeline", help="merged timeline of every artifact")
    t.add_argument("case"); t.add_argument("--csv"); t.add_argument("--since")
    sub.add_parser("leads", help="suspicious activity to look at").add_argument("case")
    sub.add_parser("verify", help="check findings.json against the evidence").add_argument("case")
    r = sub.add_parser("report", help="markdown report from findings.json")
    r.add_argument("case"); r.add_argument("--out")
    args = ap.parse_args(argv)
    case = Case(Path(args.case))
    return {"timeline": cmd_timeline, "leads": cmd_leads,
            "verify": cmd_verify, "report": cmd_report}[args.cmd](case, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. piped into `head`
        sys.exit(0)
