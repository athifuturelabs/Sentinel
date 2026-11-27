"""Auth log analysis: SSH brute force, invalid users, root logins, sudo abuse."""
from __future__ import annotations

import os
import re
import time
from collections import defaultdict, deque
from typing import Iterable

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
FAIL_PATTERNS = [
    re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from {IP}"),
    re.compile(rf"Invalid user (?P<user>\S+) from {IP}"),
    re.compile(rf"authentication failure;.*rhost={IP}(?:\s+user=(?P<user>\S+))?"),
    re.compile(rf"Connection closed by authenticating user (?P<user>\S+) {IP}"),
    re.compile(rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from {IP}"),
]
SUCCESS = re.compile(rf"Accepted (?P<method>\S+) for (?P<user>\S+) from {IP}")
SUDO_FAIL = re.compile(r"sudo:\s+(?P<user>\S+) : (?:\d+ incorrect password attempts|user NOT in sudoers)")
USER_ADD = re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,]+)")


class LogTail:
    """Follows a file across rotation/truncation, starting at the end."""

    def __init__(self, path: str):
        self.path = path
        self.inode = None
        self.pos = 0
        self._open(seek_end=True)

    def _open(self, seek_end: bool) -> None:
        try:
            st = os.stat(self.path)
            self.inode = st.st_ino
            self.pos = st.st_size if seek_end else 0
        except OSError:
            self.inode, self.pos = None, 0

    def read(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        if st.st_ino != self.inode or st.st_size < self.pos:  # rotated / truncated
            self._open(seek_end=False)
        with open(self.path, encoding="utf-8", errors="replace") as fh:
            fh.seek(self.pos)
            lines = fh.readlines()
            self.pos = fh.tell()
        return lines


class LogWatcher(Monitor):
    name = "logwatch"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.files = cfg.get("files", [])
        self.threshold = cfg.get("bruteforce_threshold", 5)
        self.window = cfg.get("bruteforce_window", 300)
        self.tails: list[LogTail] = []
        self.failures: dict[str, deque] = defaultdict(deque)
        self.users_tried: dict[str, set] = defaultdict(set)

    def setup(self) -> None:
        self.tails = [LogTail(f) for f in self.files if os.path.exists(f)]
        if not self.tails:
            self.log.info("no auth logs found (%s); journald-only systems: "
                          "pipe `journalctl -fu ssh` to a file and add it here", self.files)

    def process_line(self, line: str, now: float | None = None) -> Iterable[Alert]:
        now = now or time.time()
        for rx in FAIL_PATTERNS:
            m = rx.search(line)
            if m:
                ip = m.group("ip")
                q = self.failures[ip]
                q.append(now)
                if m.groupdict().get("user"):
                    self.users_tried[ip].add(m.group("user"))
                while q and now - q[0] > self.window:
                    q.popleft()
                if len(q) >= self.threshold:
                    users = sorted(self.users_tried[ip])
                    yield Alert("high", self.name, "SSH brute force detected",
                                {"attempts": len(q), "window_s": self.window,
                                 "users": ",".join(users[:10])}, {"ip": ip})
                    q.clear()
                return
        m = SUCCESS.search(line)
        if m:
            ip, user = m.group("ip"), m.group("user")
            if len(self.failures.get(ip, ())) > 0 or ip in self.users_tried:
                yield Alert("critical", self.name, "Successful login after failed attempts",
                            {"user": user, "method": m.group("method")}, {"ip": ip})
            elif user == "root":
                yield Alert("medium", self.name, "Direct root login", {"method": m.group("method")}, {"ip": ip})
            else:
                yield Alert("info", self.name, "Login", {"user": user, "method": m.group("method")}, {"ip": ip})
            return
        m = SUDO_FAIL.search(line)
        if m:
            yield Alert("medium", self.name, "sudo failure / unauthorized sudo", {"user": m.group("user")})
            return
        m = USER_ADD.search(line)
        if m:
            yield Alert("high", self.name, "New user account created", {"user": m.group("user")})

    def check(self) -> Iterable[Alert]:
        for t in self.tails:
            for line in t.read():
                yield from self.process_line(line)
