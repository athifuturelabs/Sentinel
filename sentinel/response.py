"""Active response: block IPs, kill processes, quarantine files.

Safety: everything is gated by `response.enabled`, and `dry_run` (default on)
only logs the action. Whitelisted networks are never blocked.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import platform
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import psutil

from sentinel.alerts import SEVERITIES, Alert

log = logging.getLogger("sentinel.response")

NFT_TABLE = "sentinel"
NFT_SETUP_SCRIPT = f"""
table inet {NFT_TABLE} {{
  set blocked4 {{
    type ipv4_addr; flags interval;
  }}
  set blocked6 {{
    type ipv6_addr; flags interval;
  }}
  chain input {{
    type filter hook input priority -10; policy accept;
    ip saddr @blocked4 drop
    ip6 saddr @blocked6 drop
  }}
  chain output {{
    type filter hook output priority -10; policy accept;
    ip daddr @blocked4 drop
    ip6 daddr @blocked6 drop
  }}
}}
"""


def _run(cmd: list[str]) -> bool:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        log.error("%s: %s", " ".join(cmd), e)
        return False
    if r.returncode != 0:
        log.error("%s failed: %s", " ".join(cmd), r.stderr.strip())
    return r.returncode == 0


def detect_backend() -> str:
    system = platform.system()
    if system == "Windows":
        return "netsh"
    if system == "Darwin":
        return "pf"
    if shutil.which("nft"):
        return "nftables"
    if shutil.which("iptables"):
        return "iptables"
    return "none"


class Responder:
    def __init__(self, cfg: dict[str, Any], state_dir: str):
        self.enabled = cfg.get("enabled", False)
        self.dry_run = cfg.get("dry_run", True)
        self.ttl = cfg.get("block_ttl_seconds", 3600)
        self.kill_enabled = cfg.get("kill_malicious_processes", False)
        self.quarantine_enabled = cfg.get("quarantine_malware", False)
        self.quarantine_dir = Path(cfg.get("quarantine_dir", os.path.join(state_dir, "quarantine")))
        backend = cfg.get("block_backend", "auto")
        self.backend = detect_backend() if backend == "auto" else backend
        self.whitelist = [ipaddress.ip_network(n, strict=False) for n in cfg.get("whitelist", [])]
        self.state_file = Path(state_dir) / "blocks.json"
        self._blocks: dict[str, float] = self._load_state()  # ip -> expiry (0 = permanent)
        self._lock = threading.Lock()
        self._nft_ready = False

    # ---------- persistence ----------
    def _load_state(self) -> dict[str, float]:
        try:
            return json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        try:
            self.state_file.write_text(json.dumps(self._blocks, indent=2))
        except OSError:
            log.exception("cannot persist block state")

    # ---------- policy ----------
    def is_whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # never act on garbage
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            return True
        return any(addr.version == n.version and addr in n for n in self.whitelist)

    def handle(self, alert: Alert) -> None:
        """Alert subscriber: decide on automatic response."""
        if not self.enabled:
            return
        sev = SEVERITIES.index(alert.severity)
        ip = alert.indicators.get("ip")
        if ip and sev >= SEVERITIES.index("high"):
            self.block_ip(ip, reason=alert.title)
        pid = alert.indicators.get("pid")
        if pid and self.kill_enabled and sev >= SEVERITIES.index("critical"):
            self.kill_process(int(pid), reason=alert.title)
        path = alert.indicators.get("path")
        if path and alert.details.get("yara") and self.quarantine_enabled and sev >= SEVERITIES.index("high"):
            self.quarantine(path)

    # ---------- actions ----------
    def block_ip(self, ip: str, reason: str = "", ttl: int | None = None) -> bool:
        if self.is_whitelisted(ip):
            log.info("not blocking whitelisted %s", ip)
            return False
        with self._lock:
            self._blocks = self._load_state()
            if ip in self._blocks:
                return True
            ttl = self.ttl if ttl is None else ttl
            if self.dry_run:
                log.warning("[DRY-RUN] would block %s via %s (%s)", ip, self.backend, reason)
                return True
            ok = self._fw_block(ip)
            if ok:
                self._blocks[ip] = time.time() + ttl if ttl else 0
                self._save_state()
                log.warning("BLOCKED %s via %s (%s)", ip, self.backend, reason)
            return ok

    def unblock_ip(self, ip: str) -> bool:
        with self._lock:
            if self.dry_run:
                log.warning("[DRY-RUN] would unblock %s", ip)
                return True
            self._blocks = self._load_state()
            ok = self._fw_unblock(ip)
            self._blocks.pop(ip, None)
            self._save_state()
            return ok

    def expire_blocks(self) -> None:
        now = time.time()
        for ip, exp in list(self._load_state().items()):
            if exp and exp < now:
                log.info("block on %s expired", ip)
                self.unblock_ip(ip)

    def list_blocks(self) -> dict[str, float]:
        self._blocks = self._load_state()
        return dict(self._blocks)

    def kill_process(self, pid: int, reason: str = "") -> bool:
        try:
            proc = psutil.Process(pid)
            name = proc.name()
        except psutil.Error:
            return False
        if pid in (0, 1, os.getpid()):
            return False
        if self.dry_run:
            log.warning("[DRY-RUN] would kill pid=%d (%s): %s", pid, name, reason)
            return True
        try:
            proc.suspend()  # freeze first so it can't react, then terminate
            proc.kill()
            log.warning("KILLED pid=%d (%s): %s", pid, name, reason)
            return True
        except psutil.Error as e:
            log.error("kill %d failed: %s", pid, e)
            return False

    def quarantine(self, path: str) -> str | None:
        src = Path(path)
        if not src.is_file():
            return None
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        dest = self.quarantine_dir / f"{int(time.time())}_{src.name}.quarantine"
        if self.dry_run:
            log.warning("[DRY-RUN] would quarantine %s -> %s", src, dest)
            return str(dest)
        shutil.move(str(src), dest)
        os.chmod(dest, 0o400)
        (dest.with_suffix(".meta.json")).write_text(json.dumps({"original": str(src), "time": time.time()}))
        log.warning("QUARANTINED %s -> %s", src, dest)
        return str(dest)

    # ---------- firewall backends ----------
    def _nft_setup(self) -> bool:
        if self._nft_ready:
            return True
        script = NFT_SETUP_SCRIPT
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True)
        # Table already existing is fine; nft re-declaring identical objects succeeds.
        self._nft_ready = r.returncode == 0 or "exists" in r.stderr
        if not self._nft_ready:
            log.error("nft setup failed: %s", r.stderr.strip())
        return self._nft_ready

    def _fw_block(self, ip: str) -> bool:
        v6 = ":" in ip
        b = self.backend
        if b == "nftables":
            return self._nft_setup() and _run(
                ["nft", "add", "element", "inet", NFT_TABLE, "blocked6" if v6 else "blocked4", f"{{ {ip} }}"])
        if b == "iptables":
            tool = "ip6tables" if v6 else "iptables"
            return (_run([tool, "-I", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "sentinel"])
                    and _run([tool, "-I", "OUTPUT", "-d", ip, "-j", "DROP", "-m", "comment", "--comment", "sentinel"]))
        if b == "netsh":
            name = f"Sentinel block {ip}"
            return (_run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                          "action=block", f"remoteip={ip}"])
                    and _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=out",
                              "action=block", f"remoteip={ip}"]))
        if b == "pf":
            return _run(["pfctl", "-t", "sentinel", "-T", "add", ip])
        log.error("no firewall backend available")
        return False

    def _fw_unblock(self, ip: str) -> bool:
        v6 = ":" in ip
        b = self.backend
        if b == "nftables":
            return _run(["nft", "delete", "element", "inet", NFT_TABLE, "blocked6" if v6 else "blocked4", f"{{ {ip} }}"])
        if b == "iptables":
            tool = "ip6tables" if v6 else "iptables"
            a = _run([tool, "-D", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "sentinel"])
            c = _run([tool, "-D", "OUTPUT", "-d", ip, "-j", "DROP", "-m", "comment", "--comment", "sentinel"])
            return a and c
        if b == "netsh":
            return _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=Sentinel block {ip}"])
        if b == "pf":
            return _run(["pfctl", "-t", "sentinel", "-T", "delete", ip])
        return False
