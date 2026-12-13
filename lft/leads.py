"""Rules that point the analyst at suspicious activity.

A lead is not a conclusion. Each one lists the events that triggered it,
so the analyst can open the evidence and decide.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .model import Event


@dataclass
class Lead:
    rule: str
    title: str
    events: list[Event] = field(default_factory=list)

    @property
    def start(self):
        return min(e.ts for e in self.events)


def brute_force(events: list[Event], threshold: int = 10, window: timedelta = timedelta(minutes=10)) -> list[Lead]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        # sshd logs "Invalid user" and then "Failed password" for the same
        # attempt, so only the failures are counted
        if e.kind == "ssh_fail":
            by_ip[e.attrs["ip"]].append(e)
    leads = []
    for ip, fails in by_ip.items():
        fails.sort()
        i = 0
        for j in range(len(fails)):
            while fails[j].ts - fails[i].ts > window:
                i += 1
            if j - i + 1 >= threshold:
                burst = [f for f in fails if fails[i].ts <= f.ts <= fails[i].ts + window]
                users = sorted({f.attrs["user"] for f in burst})
                leads.append(Lead("brute_force",
                                  f"{len(burst)} failed SSH logins from {ip} within {window} (users: {', '.join(users)})",
                                  burst))
                break
    return leads


def login_after_failures(events: list[Event]) -> list[Lead]:
    failed_ips = {e.attrs["ip"] for e in events if e.kind in ("ssh_fail", "ssh_invalid")}
    return [Lead("login_after_failures",
                 f"successful SSH login for {e.attrs['user']} from {e.attrs['ip']}, an address that had failed logins",
                 [e])
            for e in events if e.kind == "ssh_ok" and e.attrs["ip"] in failed_ips]


PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("download", "file downloaded from the internet",
     re.compile(r"\b(wget|curl)\b.*\bhttps?://")),
    ("exec_from_tmp", "program run from a world-writable folder",
     re.compile(r"^\s*(sudo\s+)?((ba)?sh\s+)?(\./|/tmp/|/dev/shm/|/var/tmp/)\S+")),
    ("make_executable", "file made executable",
     re.compile(r"\bchmod\s+(\+x|[0-7]*[1357][0-7]{0,2}\b)")),
    ("persistence", "persistence (cron, systemd, ssh keys, shell profile)",
     re.compile(r"crontab|/etc/cron|systemctl\s+enable|authorized_keys|\.bashrc|/etc/rc\.local")),
    ("archive", "data packed into an archive",
     re.compile(r"\b(tar\s+-?[a-z]*c|zip\s|7z\s+a|gzip\s)")),
    ("transfer_out", "data sent to another host",
     re.compile(r"\b(scp|rsync|sftp)\b.*@|curl\b.*(-T|--upload-file|-F|--data-binary)|\bnc\b.*<")),
    ("anti_forensics", "attempt to hide tracks",
     re.compile(r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|shred|>\s*/var/log/|rm\s+.*(\.bash_history|/var/log/)|truncate\s.*log")),
    ("new_account", "user account created or changed",
     re.compile(r"\b(useradd|adduser|usermod|passwd)\b")),
]


def command_patterns(events: list[Event]) -> list[Lead]:
    """Typed commands (shell history, sudo). Scheduled jobs are handled below."""
    leads = []
    for e in events:
        if e.kind in ("cmd", "cmd_untimed", "sudo"):
            cmd = e.attrs.get("cmd", "")
            for rule, title, rx in PATTERNS:
                if rx.search(cmd):
                    leads.append(Lead(rule, f"{title}: {cmd}", [e]))
        elif e.kind == "useradd":
            leads.append(Lead("new_account", e.summary, [e]))
    return leads


def scheduled_from_tmp(events: list[Event]) -> list[Lead]:
    """Cron jobs that run something from a world-writable folder: one lead
    per (user, command), however many times it fired."""
    rx = PATTERNS[1][2]
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "cron_run" and rx.search(e.attrs["cmd"]):
            groups[(e.attrs["user"], e.attrs["cmd"])].append(e)
    return [Lead("scheduled_from_tmp",
                 f"cron runs {cmd!r} as {user}: {len(evs)} times, "
                 f"{min(evs).ts:%H:%M:%S} to {max(evs).ts:%H:%M:%S}Z",
                 sorted(evs))
            for (user, cmd), evs in groups.items()]


SENSITIVE_PATHS = re.compile(r"^(/etc/cron|/var/spool/cron|/etc/systemd/system|/root/\.ssh|/home/[^/]+/\.ssh|/tmp/|/dev/shm/)")


def file_changes(events: list[Event]) -> list[Lead]:
    """Files born or modified in places attackers like to use."""
    return [Lead("sensitive_file", f"file {e.attrs['flags']} in sensitive location: {e.attrs['path']}", [e])
            for e in events
            if e.kind.startswith("file_") and SENSITIVE_PATHS.match(e.attrs["path"])
            and ("b" in e.attrs["flags"] or "m" in e.attrs["flags"])]


def log_gaps(events: list[Event], source_hint: str = "auth.log", gap: timedelta = timedelta(hours=1)) -> list[Lead]:
    """A silent log while other sources stay busy can mean deleted lines."""
    log = sorted(e for e in events if source_hint in e.source)
    others = [e for e in events if source_hint not in e.source]
    leads = []
    for a, b in zip(log, log[1:]):
        if b.ts - a.ts >= gap:
            busy = [e for e in others if a.ts < e.ts < b.ts]
            if busy:
                leads.append(Lead("log_gap",
                                  f"{source_hint} is silent for {b.ts - a.ts} while {len(busy)} events exist in other sources",
                                  [a, b, *busy[:3]]))
    return leads


def all_leads(events: list[Event]) -> list[Lead]:
    found = (brute_force(events) + login_after_failures(events) + command_patterns(events)
             + scheduled_from_tmp(events) + file_changes(events) + log_gaps(events))
    return sorted(found, key=lambda l: l.start)
