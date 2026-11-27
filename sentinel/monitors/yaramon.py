"""Periodic YARA scanning of drop zones and of new processes' executables."""
from __future__ import annotations

import glob
import os
from typing import Iterable

import psutil

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor
from sentinel.yarascan import Match, YaraScanner


def match_alert(m: Match, source: str = "yara") -> Alert:
    ind = {"pid": int(m.target[4:])} if m.target.startswith("pid:") else {"path": m.target}
    return Alert(m.severity, source, f"Malware signature: {m.rule}",
                 {"description": m.description, "strings": ",".join(m.strings), "yara": True}, ind)


class YaraMonitor(Monitor):
    name = "yara"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.paths = [os.path.expanduser(p) for p in cfg.get("paths", [])]
        self.scan_processes = cfg.get("scan_processes", True)
        self.scanner: YaraScanner | None = None
        self._file_cache: dict[str, tuple[float, int]] = {}   # path -> (mtime, size) already scanned
        self._exe_cache: dict[str, tuple[float, int]] = {}
        self._seen_pids: set[tuple[int, float]] = set()

    def setup(self) -> None:
        try:
            self.scanner = YaraScanner(self.cfg.get("rule_dirs", []), self.cfg.get("include_bundled", True),
                                       self.cfg.get("max_file_mb", 64), self.cfg.get("exclude", []))
        except RuntimeError as e:
            self.log.error("%s - YARA monitor disabled", e)

    @staticmethod
    def _changed(cache: dict, path: str) -> bool:
        try:
            st = os.stat(path)
        except OSError:
            return False
        key = (st.st_mtime, st.st_size)
        if cache.get(path) == key:
            return False
        cache[path] = key
        return True

    def check(self) -> Iterable[Alert]:
        if not self.scanner:
            return
        live = set()
        roots = [m for r in self.paths for m in (sorted(glob.glob(r)) if glob.has_magic(r) else [r])]
        for root in roots:
            for p in self.scanner.iter_files(root):
                live.add(p)
                if self._changed(self._file_cache, p):  # only new/modified files
                    for m in self.scanner.scan_file(p):
                        yield match_alert(m)
        self._file_cache = {k: v for k, v in self._file_cache.items() if k in live}
        if not self.scan_processes:
            return
        pids = set()
        for proc in psutil.process_iter(["pid", "exe", "create_time"]):
            ident = (proc.info["pid"], proc.info.get("create_time") or 0)
            pids.add(ident)
            exe = proc.info.get("exe")
            if ident in self._seen_pids or not exe:
                continue
            self._seen_pids.add(ident)
            if self._changed(self._exe_cache, exe):
                for m in self.scanner.scan_file(exe):
                    a = match_alert(m)
                    a.indicators["pid"] = proc.info["pid"]
                    yield a
        self._seen_pids &= pids
