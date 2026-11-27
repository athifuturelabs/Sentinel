"""Socket-level monitoring: bad-reputation peers, backdoor ports, new listeners."""
from __future__ import annotations

import json
import socket
from collections import Counter
from pathlib import Path
from typing import Iterable

import psutil

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor


def _pname(pid: int | None) -> str | None:
    if not pid:
        return None
    try:
        return psutil.Process(pid).name()
    except psutil.Error:
        return None


class NetworkMonitor(Monitor):
    name = "network"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.bad_ports = set(cfg.get("suspicious_ports", []))
        self.max_per_remote = cfg.get("max_connections_per_remote", 100)
        self.allowed = cfg.get("allowed_listen_ports")
        self.listen_file = Path(ctx.state_dir) / "listen_baseline.json"

    def _conns(self):
        try:
            return psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            self.log.warning("need root/admin for full socket visibility")
            return []

    @staticmethod
    def _listen_key(c) -> str:
        return f"{c.laddr.port}/{'tcp' if c.type == socket.SOCK_STREAM else 'udp'}"

    def setup(self) -> None:
        if self.allowed is not None:
            self.allowed = {str(p) if "/" in str(p) else f"{p}/tcp" for p in self.allowed}
            return
        try:
            self.allowed = set(json.loads(self.listen_file.read_text()))
        except (OSError, ValueError):
            self.allowed = {self._listen_key(c) for c in self._conns() if c.status == psutil.CONN_LISTEN}
            self.listen_file.write_text(json.dumps(sorted(self.allowed)))
            self.log.info("learned %d listening ports", len(self.allowed))

    def check(self) -> Iterable[Alert]:
        self.ctx.intel.maybe_refresh()
        per_remote: Counter[str] = Counter()
        for c in self._conns():
            if c.status == psutil.CONN_LISTEN:
                key = self._listen_key(c)
                if key not in self.allowed:
                    sev = "high" if c.laddr.port in self.bad_ports else "medium"
                    yield Alert(sev, self.name, "New listening port",
                                {"addr": c.laddr.ip}, {"port": key, "pid": c.pid, "process": _pname(c.pid)})
                continue
            if not c.raddr:
                continue
            rip, rport = c.raddr.ip, c.raddr.port
            per_remote[rip] += 1
            if self.ctx.intel.is_malicious(rip):
                yield Alert("critical", self.name, "Connection to known-malicious IP",
                            {"remote_port": rport, "status": c.status},
                            {"ip": rip, "pid": c.pid, "process": _pname(c.pid)})
            elif rport in self.bad_ports or (c.laddr.port in self.bad_ports and c.status == "ESTABLISHED"):
                yield Alert("high", self.name, "Connection on backdoor/C2-associated port",
                            {"local_port": c.laddr.port, "remote_port": rport},
                            {"ip": rip, "pid": c.pid, "process": _pname(c.pid)})
        for rip, n in per_remote.items():
            if n > self.max_per_remote and not self.ctx.responder.is_whitelisted(rip):
                yield Alert("medium", self.name, "Excessive connections from single host",
                            {"connections": n}, {"ip": rip})
