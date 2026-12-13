"""Parsers for common Linux evidence.

Each parser takes a path (and, where needed, how to read its clock) and
yields Event objects with timestamps converted to UTC.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from .model import Event

UTC = timezone.utc

# ---------------------------------------------------------------- syslog style

# "Dec  8 02:14:07 web01 sshd[1201]: message"
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)
MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}

SSH_FAIL = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+")
SSH_OK = re.compile(
    r"Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
SUDO = re.compile(
    r"^\s*(?P<user>\S+) : .*?USER=(?P<as>\S+) ; COMMAND=(?P<cmd>.*)$")
CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$")
USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")
SESSION = re.compile(
    r"session (?P<state>opened|closed) for user (?P<user>\S+)")


def _syslog_time(m: re.Match, year: int, tz: ZoneInfo) -> datetime:
    """Syslog lines carry no year and no zone; the caller must supply both."""
    h, mi, s = (int(x) for x in m["time"].split(":"))
    local = datetime(year, MONTHS[m["mon"]], int(m["day"]), h, mi, s, tzinfo=tz)
    return local.astimezone(UTC)


def _classify(prog: str, msg: str) -> tuple[str, str, dict]:
    """Turn one syslog message into (kind, summary, attrs)."""
    if prog == "sshd":
        if m := SSH_FAIL.search(msg):
            return "ssh_fail", f"SSH failed password for {m['user']} from {m['ip']}", m.groupdict()
        if m := SSH_OK.search(msg):
            return "ssh_ok", f"SSH login OK ({m['method']}) for {m['user']} from {m['ip']}", m.groupdict()
        if m := SSH_INVALID.search(msg):
            return "ssh_invalid", f"SSH attempt for unknown user {m['user']} from {m['ip']}", m.groupdict()
    if prog == "sudo" and (m := SUDO.search(msg)):
        return "sudo", f"sudo by {m['user']} as {m['as']}: {m['cmd']}", m.groupdict()
    if prog in ("CRON", "cron") and (m := CRON_CMD.search(msg)):
        return "cron_run", f"cron ran for {m['user']}: {m['cmd']}", m.groupdict()
    if prog == "useradd" and (m := USERADD.search(msg)):
        return "useradd", f"new user created: {m['user']}", m.groupdict()
    if m := SESSION.search(msg):
        return f"session_{m['state']}", f"{prog} session {m['state']} for {m['user']}", m.groupdict()
    return "log", f"{prog}: {msg}", {}


def parse_syslog(path: Path, rel: str, year: int, tz: ZoneInfo) -> Iterator[Event]:
    """auth.log, syslog, secure, messages: classic BSD syslog text."""
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, start=1):
            line = line.rstrip("\n")
            m = SYSLOG_RE.match(line)
            if not m:
                continue
            kind, summary, attrs = _classify(m["prog"], m["msg"])
            attrs = {**attrs, "host": m["host"], "prog": m["prog"]}
            yield Event(_syslog_time(m, year, tz), rel, n, kind, summary, line, attrs)


# ---------------------------------------------------------------- bash history

def parse_bash_history(path: Path, rel: str, user: str) -> Iterator[Event]:
    """bash_history with HISTTIMEFORMAT set: '#<epoch>' line, then the command.

    Commands without a preceding timestamp have no reliable time and are
    reported under kind 'cmd_untimed' with the time of the last stamp seen,
    so they are never silently dropped.
    """
    stamp: datetime | None = None
    fresh = False
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, start=1):
            line = line.rstrip("\n")
            if re.fullmatch(r"#\d{9,11}", line):
                stamp = datetime.fromtimestamp(int(line[1:]), UTC)
                fresh = True
                continue
            if not line.strip() or stamp is None:
                continue
            kind = "cmd" if fresh else "cmd_untimed"
            fresh = False
            yield Event(stamp, rel, n, kind, f"{user}$ {line}", line,
                        {"user": user, "cmd": line})


# ---------------------------------------------------------------- wtmp / btmp

# struct utmp on Linux x86_64 / glibc: 384 bytes per record.
UTMP = struct.Struct("<h2xi32s4s32s256shhiii4i20x")
UT_TYPES = {7: "USER_PROCESS", 8: "DEAD_PROCESS", 2: "BOOT_TIME", 1: "RUN_LVL"}


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def parse_wtmp(path: Path, rel: str) -> Iterator[Event]:
    """Binary login records. `line` is the record number (1-based)."""
    data = path.read_bytes()
    if len(data) % UTMP.size:
        raise ValueError(f"{rel}: size {len(data)} is not a multiple of {UTMP.size}")
    for n in range(len(data) // UTMP.size):
        f = UTMP.unpack_from(data, n * UTMP.size)
        ut_type, pid, tty, _id, user, host = f[0], f[1], _cstr(f[2]), f[3], _cstr(f[4]), _cstr(f[5])
        ts = datetime.fromtimestamp(f[9], UTC)
        tname = UT_TYPES.get(ut_type, str(ut_type))
        if ut_type == 7:
            summary = f"login {user} on {tty} from {host or 'local'}"
            kind = "login"
        elif ut_type == 8:
            summary = f"logout on {tty}"
            kind = "logout"
        elif ut_type == 2:
            summary = "system boot"
            kind = "boot"
        else:
            summary = f"utmp {tname}"
            kind = "utmp"
        yield Event(ts, rel, n + 1, kind, summary, f"{tname} pid={pid} tty={tty} user={user} host={host}",
                    {"user": user, "tty": tty, "host": host, "pid": pid})


# ---------------------------------------------------------------- mactime body

def parse_body(path: Path, rel: str) -> Iterator[Event]:
    """Sleuth Kit body file (fls -m / -r output), TSK 3.x format:

    MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime

    One file gives one event per distinct timestamp, labelled with the
    MACB letters that share it (as mactime does).
    """
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, start=1):
            line = line.rstrip("\n")
            parts = line.split("|")
            if len(parts) != 11:
                continue
            _md5, name, inode, mode, uid, _gid, size = parts[:7]
            # body field order is atime|mtime|ctime|crtime; display order is MACB
            times = dict(zip("amcb", (int(x or 0) for x in parts[7:11])))
            order = "macb"
            by_time: dict[int, str] = {}
            for letter in order:
                t = times[letter]
                if t > 0:
                    by_time.setdefault(t, "")
                    by_time[t] += letter
            for t, letters in sorted(by_time.items()):
                flags = "".join(c if c in letters else "." for c in order)
                yield Event(
                    datetime.fromtimestamp(t, UTC), rel, n, f"file_{flags}",
                    f"[{flags}] {name} (inode {inode}, {mode}, uid {uid}, {size} B)",
                    line, {"path": name, "inode": inode, "flags": flags, "uid": uid},
                )
