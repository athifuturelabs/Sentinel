"""Process monitoring: known-bad tools, reverse shells, temp-dir execution, miners."""
from __future__ import annotations

import os
import re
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
        exe = (info.get("exe") or "").lower()
        cmd = " ".join(info.get("cmdline") or [])
        base = os.path.splitext(name)[0]
        if base in self.bad_names:
            findings.append(("high", "Suspicious tool running", {"name": name}))
        for rx in self.bad_cmd:
            if rx.search(cmd):
                findings.append(("critical", "Malicious command line pattern",
                                 {"pattern": rx.pattern, "cmdline": cmd[:300]}))
                break
        if exe and any(p in exe for p in self.bad_paths):
            findings.append(("high", "Process executing from temp/world-writable dir", {"exe": exe}))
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
            if cpu >= self.cpu_threshold:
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
        self._seen = {s for s in self._seen if s[0] in live}
