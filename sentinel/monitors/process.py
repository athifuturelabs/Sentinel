"""Process monitoring: known-bad tools, reverse shells, temp-dir execution, miners."""
from __future__ import annotations

import fnmatch
import os
import pwd
import re
import stat
from collections import defaultdict
from typing import Iterable

import psutil

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor


class ProcessMonitor(Monitor):
    name = "process"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.bad_names = {n.lower() for n in cfg.get("suspicious_names", [])}
        self.bad_paths = [p.lower() for p in cfg.get("suspicious_paths", [])]
        self.bad_cmd = [re.compile(r, re.I) for r in cfg.get("suspicious_cmdline", [])]
        self.cpu_threshold = cfg.get("cpu_threshold", 90.0)
        self.cpu_sustain = cfg.get("cpu_sustain_checks", 4)
        self._cpu_hits: dict[int, int] = defaultdict(int)
        self._seen: set[tuple[int, float]] = set()
        self._procs: dict[int, psutil.Process] = {}
        self.trusted = []
        for r in cfg.get("trusted", []) or []:
            try:
                self.trusted.append(self._rule(r))
            except (ValueError, TypeError) as e:  # a bad rule must not stop monitoring
                self.log.error("ignoring %s", e)
        self._trusted_pids: set[int] = set()

    @staticmethod
    def _rule(r) -> dict:
        rule = {"exe": r} if isinstance(r, str) else dict(r)
        if not rule.get("exe") or not str(rule["exe"]).startswith("/"):
            raise ValueError(f"trusted program rule needs an absolute 'exe' path or glob: {r!r}")
        return rule

    @staticmethod
    def _exe_file_safe(exe: str, user: str | None, pid: int | None = None) -> bool:
        """The binary must not be writable by group/others and must belong to root or the process owner.

        Otherwise anyone able to write that file could run code under the trusted label.
        The file is looked up through /proc/<pid>/root first: snaps and containers have their own
        /tmp, so the same path can name a different file (or nothing) outside the process.
        """
        st = None
        candidates = ([f"/proc/{pid}/root{exe}"] if pid else []) + [exe]
        for path in candidates:
            try:
                st = os.stat(path)
                break
            except OSError:
                continue
        if st is None:
            return False
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        if st.st_uid == 0:
            return True
        try:
            return pwd.getpwuid(st.st_uid).pw_name == user
        except KeyError:
            return False

    def trusted_rule(self, info: dict) -> str | None:
        """Return the matching rule's exe pattern if this process is a trusted program."""
        exe = info.get("exe") or ""
        if not exe or not self.trusted or info.get("exe_deleted"):
            return None
        for rule in self.trusted:
            if not fnmatch.fnmatchcase(exe, rule["exe"]):
                continue
            if rule.get("user") and info.get("username") != rule["user"]:
                continue
            if rule.get("name") and not fnmatch.fnmatchcase(info.get("name") or "", rule["name"]):
                continue
            if not self._exe_file_safe(exe, info.get("username"), info.get("pid")):
                self.log.warning("trusted rule %s matched %s but the file is writable by others; not trusting it",
                                 rule["exe"], exe)
                continue
            return rule["exe"]
        return None

    def replaced_by_update(self, path: str) -> bool:
        """True when a deleted executable was swapped for a new file at the same system path.

        That is what package managers do. memfd/anonymous executables, files that are simply
        gone, and anything in temp directories still count as fileless.
        """
        if not path.startswith(("/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/snap/")):
            return False
        if any(bp in path.lower() for bp in self.bad_paths):
            return False
        return os.path.isfile(path)

    def analyze(self, info: dict) -> list[tuple[str, str, dict]]:
        """Pure function over process info -> list of (severity, title, details)."""
        findings = []
        name = (info.get("name") or "").lower()
        exe_orig = info.get("exe") or ""
        exe = exe_orig.lower()
        cmd = " ".join(info.get("cmdline") or [])
        base = os.path.splitext(name)[0]
        # Trusted programs skip only the noisy heuristics (name, temp-dir location, CPU);
        # reverse-shell command lines, fileless execution and YARA still apply.
        trusted = info.get("trusted", False)
        if base in self.bad_names and not trusted:
            findings.append(("high", "Suspicious tool running", {"name": name}))
        for rx in self.bad_cmd:
            if rx.search(cmd):
                findings.append(("critical", "Malicious command line pattern",
                                 {"pattern": rx.pattern, "cmdline": cmd[:300]}))
                break
        if exe and any(p in exe for p in self.bad_paths) and not trusted:
            findings.append(("high", "Process executing from temp/world-writable dir", {"exe": exe_orig}))
        if info.get("exe_deleted") or exe.endswith(" (deleted)"):
            if info.get("exe_replaced"):
                # A package update swapped the file while the program ran; a fresh copy is on disk.
                findings.append(("info", "Process running outdated binary (restart after update)", {"exe": exe}))
            else:
                findings.append(("critical", "Process running from deleted binary (fileless)", {"exe": exe}))
        return findings

    def check(self) -> Iterable[Alert]:
        live = set()
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "create_time"]):
            info = proc.info
            pid = info["pid"]
            live.add(pid)
            ident = (pid, info.get("create_time") or 0)
            if ident not in self._seen:
                self._seen.add(ident)
                try:  # psutil strips " (deleted)"; read the raw link on Linux
                    raw = os.readlink(f"/proc/{pid}/exe")
                    info["exe_deleted"] = raw.endswith(" (deleted)")
                    if info["exe_deleted"]:
                        info["exe_replaced"] = self.replaced_by_update(raw[: -len(" (deleted)")])
                except OSError:
                    pass
                info["trusted"] = bool(self.trusted_rule(info))
                if info["trusted"]:
                    self._trusted_pids.add(pid)
                for sev, title, details in self.analyze(info):
                    yield Alert(sev, self.name, title,
                                {**details, "user": info.get("username")},
                                {"pid": pid, "process": info.get("name")})
            # CPU: psutil needs the same Process object across calls for deltas.
            p = self._procs.setdefault(pid, proc)
            try:
                cpu = p.cpu_percent(None)
            except psutil.Error:
                continue
            if cpu >= self.cpu_threshold and pid not in self._trusted_pids:
                self._cpu_hits[pid] += 1
                if self._cpu_hits[pid] == self.cpu_sustain:
                    yield Alert("medium", self.name, "Sustained high CPU (possible cryptominer)",
                                {"cpu": cpu, "cmdline": " ".join(info.get("cmdline") or [])[:200]},
                                {"pid": pid, "process": info.get("name")})
            else:
                self._cpu_hits.pop(pid, None)
        for pid in list(self._procs):
            if pid not in live:
                self._procs.pop(pid, None)
                self._cpu_hits.pop(pid, None)
                self._trusted_pids.discard(pid)
        self._seen = {s for s in self._seen if s[0] in live}
