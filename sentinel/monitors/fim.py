"""File Integrity Monitoring: SHA-256 + metadata baseline of critical paths."""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Iterable

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor

CRITICAL_HINTS = ("passwd", "shadow", "sudoers", "sshd_config", "authorized_keys", "crontab",
                  "/bin/", "/sbin/", "hosts", "System32")


def hash_file(path: str, max_bytes: int) -> str | None:
    try:
        if os.path.getsize(path) > max_bytes:
            return "too-large"
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class FileIntegrityMonitor(Monitor):
    name = "fim"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.paths = cfg.get("paths", [])
        self.exclude = cfg.get("exclude", [])
        self.max_bytes = int(cfg.get("max_file_mb", 50) * 1024 * 1024)
        self.baseline_file = Path(ctx.state_dir) / "fim_baseline.json"
        self.baseline: dict[str, dict] = {}

    def _excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatch(os.path.basename(path), pat) for pat in self.exclude)

    def _iter_files(self) -> Iterable[str]:
        roots, seen = [], set()
        expanded = [m for r in self.paths for m in (sorted(glob.glob(r)) if glob.has_magic(r) else [r])]
        for r in expanded:  # collapse /bin -> /usr/bin style aliases
            real = os.path.realpath(r)
            if real not in seen:
                seen.add(real)
                roots.append(real)
        for root in roots:
            if os.path.isfile(root):
                yield root
            elif os.path.isdir(root):
                for dirpath, _, files in os.walk(root, onerror=lambda e: None):
                    for f in files:
                        p = os.path.join(dirpath, f)
                        if not self._excluded(p) and not os.path.islink(p):
                            yield p

    def snapshot(self) -> dict[str, dict]:
        snap = {}
        for p in self._iter_files():
            try:
                st = os.stat(p)
            except OSError:
                continue
            snap[p] = {
                "sha256": hash_file(p, self.max_bytes),
                "mode": stat.filemode(st.st_mode),
                "uid": st.st_uid, "gid": st.st_gid,
                "size": st.st_size, "mtime": st.st_mtime,
            }
        return snap

    def save_baseline(self, snap: dict | None = None) -> int:
        self.baseline = snap if snap is not None else self.snapshot()
        self.baseline_file.write_text(json.dumps(self.baseline))
        return len(self.baseline)

    def setup(self) -> None:
        try:
            self.baseline = json.loads(self.baseline_file.read_text())
            self.log.info("loaded FIM baseline: %d files", len(self.baseline))
        except (OSError, ValueError):
            n = self.save_baseline()
            self.log.info("created FIM baseline: %d files", n)

    @staticmethod
    def _severity(path: str) -> str:
        return "high" if any(h in path for h in CRITICAL_HINTS) else "medium"

    def check(self) -> Iterable[Alert]:
        current = self.snapshot()
        old, new = set(self.baseline), set(current)
        for p in sorted(new - old):
            info = current[p]
            sev = self._severity(p)
            # New SUID/SGID binary is a classic persistence/privesc trick.
            if "s" in info["mode"][1:]:
                sev = "critical"
            yield Alert(sev, self.name, "File created", {"mode": info["mode"]}, {"path": p})
        for p in sorted(old - new):
            yield Alert(self._severity(p), self.name, "File deleted", {}, {"path": p})
        for p in sorted(old & new):
            a, b = self.baseline[p], current[p]
            changes = [k for k in ("sha256", "mode", "uid", "gid") if a.get(k) != b.get(k)]
            if not changes:
                continue
            sev = self._severity(p)
            if "mode" in changes and "s" in b["mode"][1:] and "s" not in a["mode"][1:]:
                sev = "critical"
            yield Alert(sev, self.name, "File modified",
                        {"changed": ",".join(changes), "old_mode": a["mode"], "new_mode": b["mode"]},
                        {"path": p})
        # Roll the baseline forward so each change is reported once.
        self.save_baseline(current)
