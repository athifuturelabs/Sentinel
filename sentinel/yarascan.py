"""YARA malware scanning: files, directories and (Linux, root) process memory."""
from __future__ import annotations

import fnmatch
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

log = logging.getLogger("sentinel.yara")

BUNDLED_RULES = Path(__file__).parent / "rules"
RULE_EXTS = (".yar", ".yara")


@dataclass
class Match:
    target: str                    # file path or "pid:<n>"
    rule: str
    severity: str
    description: str = ""
    tags: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)


def _import_yara():
    try:
        import yara  # type: ignore
        return yara
    except ImportError as e:
        raise RuntimeError("YARA scanning needs yara-python: pip install 'sentinel-defense[yara]'") from e


def collect_rule_files(rule_dirs: Iterable[str], include_bundled: bool = True) -> dict[str, str]:
    files: dict[str, str] = {}
    dirs = ([str(BUNDLED_RULES)] if include_bundled else []) + [os.path.expanduser(d) for d in rule_dirs]
    for d in dirs:
        p = Path(d)
        candidates = [p] if p.is_file() else sorted(p.rglob("*")) if p.is_dir() else []
        for f in candidates:
            if f.suffix.lower() in RULE_EXTS and f.is_file():
                files[f"{f.parent.name}_{f.stem}_{len(files)}"] = str(f)
    return files


def compile_rules(rule_dirs: Iterable[str] = (), include_bundled: bool = True):
    """Compile all rule files; a broken file is skipped instead of failing everything."""
    yara = _import_yara()
    good: dict[str, str] = {}
    for ns, path in collect_rule_files(rule_dirs, include_bundled).items():
        try:
            yara.compile(filepath=path, externals={"filename": "", "filepath": "", "extension": ""})
            good[ns] = path
        except yara.Error as e:
            log.warning("skipping rule file %s: %s", path, e)
    if not good:
        raise RuntimeError("no valid YARA rules found")
    rules = yara.compile(filepaths=good, externals={"filename": "", "filepath": "", "extension": ""})
    log.info("compiled %d YARA rule file(s)", len(good))
    return rules


def _to_matches(target: str, raw) -> list[Match]:
    out = []
    for m in raw:
        sev = str(m.meta.get("severity", "high")).lower()
        if sev not in ("info", "low", "medium", "high", "critical"):
            sev = "high"
        idents = []
        for s in m.strings[:5]:
            idents.append(getattr(s, "identifier", str(s)))
        out.append(Match(target, m.rule, sev, str(m.meta.get("description", "")), list(m.tags), idents))
    return out


class YaraScanner:
    def __init__(self, rule_dirs: Iterable[str] = (), include_bundled: bool = True,
                 max_file_mb: float = 64, exclude: Iterable[str] = (), timeout: int = 30):
        rule_dirs = list(rule_dirs)
        self.rules = compile_rules(rule_dirs, include_bundled)
        # Rule files contain the very strings they hunt for; never flag them.
        self.rule_roots = [os.path.realpath(d) for d in [str(BUNDLED_RULES)] + [os.path.expanduser(r) for r in rule_dirs]]
        self.max_bytes = int(max_file_mb * 1024 * 1024)
        self.exclude = list(exclude)
        self.timeout = timeout

    def _excluded(self, path: str) -> bool:
        real = os.path.realpath(path)
        if real.lower().endswith(RULE_EXTS) and any(
                real == r or real.startswith(r + os.sep) for r in self.rule_roots):
            return True
        return any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(os.path.basename(path), pat)
                   for pat in self.exclude)

    def scan_file(self, path: str) -> list[Match]:
        try:
            st = os.stat(path)
        except OSError:
            return []
        if not os.path.isfile(path) or st.st_size == 0 or st.st_size > self.max_bytes or self._excluded(path):
            return []
        p = Path(path)
        try:
            raw = self.rules.match(path, timeout=self.timeout, externals={
                "filename": p.name, "filepath": str(p.parent), "extension": p.suffix.lower()})
        except Exception as e:  # yara.Error: permission, timeout, ...
            log.debug("scan %s: %s", path, e)
            return []
        return _to_matches(path, raw)

    def iter_files(self, root: str, recursive: bool = True) -> Iterator[str]:
        if os.path.isfile(root):
            yield root
            return
        for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
            dirs[:] = [d for d in dirs if not self._excluded(os.path.join(dirpath, d))]
            for f in files:
                p = os.path.join(dirpath, f)
                if not os.path.islink(p):
                    yield p
            if not recursive:
                break

    def scan_path(self, root: str, recursive: bool = True) -> Iterator[Match]:
        for p in self.iter_files(root, recursive):
            yield from self.scan_file(p)

    def scan_pid(self, pid: int) -> list[Match]:
        try:
            raw = self.rules.match(pid=pid, timeout=self.timeout)
        except Exception as e:
            log.debug("scan pid %d: %s", pid, e)
            return []
        return _to_matches(f"pid:{pid}", raw)
