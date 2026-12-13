import json
import shutil
import struct
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from lft.case import Case
from lft.leads import all_leads, brute_force
from lft.parsers import parse_bash_history, parse_body, parse_syslog, parse_wtmp
from lft.verify import verify

UTC = timezone.utc
CASE = Path(__file__).resolve().parent.parent / "case"


# ------------------------------------------------------------------ parsers

def test_syslog_local_time_is_converted_to_utc(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("Dec  9 01:09:52 web01 sshd[1]: Accepted password for deploy from 203.0.113.45 port 1 ssh2\n")
    (e,) = parse_syslog(p, "auth.log", 2026, ZoneInfo("Asia/Dubai"))
    assert e.ts == datetime(2026, 12, 8, 21, 9, 52, tzinfo=UTC)  # 01:09 in Dubai is 21:09 UTC the day before
    assert e.kind == "ssh_ok" and e.attrs["user"] == "deploy" and e.attrs["ip"] == "203.0.113.45"


def test_syslog_skips_lines_it_cannot_read(tmp_path):
    p = tmp_path / "x.log"
    p.write_text("garbage\nDec  1 00:00:00 h sudo:   bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n")
    (e,) = parse_syslog(p, "x.log", 2026, ZoneInfo("UTC"))
    assert e.line == 2 and e.kind == "sudo" and e.attrs["cmd"] == "/bin/ls"


def test_bash_history_timestamps_and_untimed_lines(tmp_path):
    p = tmp_path / "h"
    p.write_text("#1796764230\nid\nwhoami\n#1796764241\nuname -a\n")
    evs = list(parse_bash_history(p, "h", "deploy"))
    assert [(e.kind, e.attrs["cmd"], e.line) for e in evs] == [
        ("cmd", "id", 2), ("cmd_untimed", "whoami", 3), ("cmd", "uname -a", 5)]
    assert evs[0].ts == datetime.fromtimestamp(1796764230, UTC)


def test_wtmp_record_layout(tmp_path):
    rec = struct.Struct("<h2xi32s4s32s256shhiii4i20x")
    assert rec.size == 384  # glibc x86_64 struct utmp
    p = tmp_path / "wtmp"
    p.write_bytes(rec.pack(7, 42, b"pts/1", b"s/1", b"deploy", b"203.0.113.45", 0, 0, 0, 1796764193, 0, 0, 0, 0, 0))
    (e,) = parse_wtmp(p, "wtmp")
    assert e.kind == "login" and e.attrs["user"] == "deploy" and e.attrs["host"] == "203.0.113.45"


def test_wtmp_rejects_truncated_file(tmp_path):
    p = tmp_path / "wtmp"
    p.write_bytes(b"\0" * 100)
    with pytest.raises(ValueError):
        list(parse_wtmp(p, "wtmp"))


def test_body_groups_equal_times_into_macb(tmp_path):
    # fields: md5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime
    p = tmp_path / "body"
    p.write_text("0|/tmp/.x|9|r/rrwxr-xr-x|1001|1001|10|300|100|200|100\n")
    evs = list(parse_body(p, "body"))
    assert [(e.attrs["flags"], int(e.ts.timestamp())) for e in evs] == [("m..b", 100), ("..c.", 200), (".a..", 300)]


# ------------------------------------------------------------------ leads

def test_sample_case_leads():
    rules = {l.rule for l in all_leads(Case(CASE).timeline())}
    assert {"brute_force", "login_after_failures", "download", "exec_from_tmp", "make_executable",
            "persistence", "scheduled_from_tmp", "archive", "transfer_out", "anti_forensics"} <= rules


def test_normal_cron_is_not_flagged():
    for l in all_leads(Case(CASE).timeline()):
        assert "cron.hourly" not in l.title
    # alice's routine admin work raises nothing either
    assert not [l for l in all_leads(Case(CASE).timeline()) if any("alice" in e.summary for e in l.events)]


def test_brute_force_threshold(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("".join(
        f"Dec  1 00:0{i}:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n" for i in range(5)))
    evs = list(parse_syslog(p, "auth.log", 2026, ZoneInfo("UTC")))
    assert brute_force(evs, threshold=5)
    assert not brute_force(evs, threshold=6)


# ------------------------------------------------------------------ verify

def _copy_case(tmp_path) -> Path:
    dst = tmp_path / "case"
    shutil.copytree(CASE, dst)
    return dst


def test_sample_findings_all_verify():
    general, results = verify(Case(CASE))
    assert general == []
    assert all(r.ok for r in results), [(r.fid, r.problems) for r in results if not r.ok]


def test_verify_catches_local_time_reported_as_utc(tmp_path):
    root = _copy_case(tmp_path)
    data = json.loads((root / "findings.json").read_text())
    data["findings"][1]["time"] = "2026-12-09T01:09:52Z"  # read straight off auth.log, zone ignored
    (root / "findings.json").write_text(json.dumps(data))
    _, results = verify(Case(root))
    bad = next(r for r in results if r.fid == "F2")
    # closest cited event is the wtmp record one second later, so ~4 hours off
    assert not bad.ok and "off by 3:59:59" in bad.problems[0]


def test_verify_catches_misquoted_evidence(tmp_path):
    root = _copy_case(tmp_path)
    data = json.loads((root / "findings.json").read_text())
    data["findings"][0]["evidence"][0]["contains"] = "Accepted password"
    (root / "findings.json").write_text(json.dumps(data))
    _, results = verify(Case(root))
    assert not results[0].ok


def test_verify_catches_changed_evidence(tmp_path):
    root = _copy_case(tmp_path)
    with (root / "evidence/var/log/auth.log").open("a") as fh:
        fh.write("tampered\n")
    general, _ = verify(Case(root))
    assert any("hash mismatch" in g for g in general)


def test_evidence_path_cannot_escape(tmp_path):
    with pytest.raises(ValueError):
        Case(CASE).file("../../etc/passwd")


def test_sample_case_is_reproducible(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_case", CASE.parent / "scripts/make_case.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path / "case")
    monkeypatch.setattr(mod, "EV", tmp_path / "case/evidence")
    mod.build()
    fresh = json.loads((tmp_path / "case/case.json").read_text())["artifacts"]
    shipped = json.loads((CASE / "case.json").read_text())["artifacts"]
    assert [a["sha256"] for a in fresh] == [a["sha256"] for a in shipped]
