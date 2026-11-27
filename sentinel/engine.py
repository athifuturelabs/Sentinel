"""Runs all enabled monitors concurrently and wires alerts to the responder."""
from __future__ import annotations

import json
import logging
import os
import platform
import signal
import socket
import threading
import time

from sentinel.alerts import AlertManager
from sentinel.monitors import REGISTRY
from sentinel.monitors.base import Context
from sentinel.response import Responder
from sentinel.threatintel import ThreatIntel

log = logging.getLogger("sentinel.engine")


class Engine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.alerts = AlertManager(cfg["alerts"])
        self.intel = ThreatIntel(cfg["threat_intel"])
        self.responder = Responder(cfg["response"], cfg["state_dir"])
        self.alerts.subscribe(self.responder.handle)
        self.ctx = Context(cfg, self.alerts.emit, self.intel, self.responder)
        self.stop = threading.Event()
        self.started = time.time()
        self.monitors = [cls(cfg["monitors"][name], self.ctx)
                         for name, cls in REGISTRY.items()
                         if cfg["monitors"].get(name, {}).get("enabled")]

    def write_status(self) -> None:
        r = self.responder
        status = {
            "heartbeat": time.time(), "started": self.started, "pid": os.getpid(),
            "hostname": socket.gethostname(), "platform": f"{platform.system()} {platform.release()}",
            "monitors": [m.name for m in self.monitors],
            "response_mode": "off" if not r.enabled else ("dry-run" if r.dry_run else "armed"),
            "backend": r.backend, "intel": len(self.intel),
        }
        path = os.path.join(self.cfg["state_dir"], "status.json")
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(status, fh)
        os.replace(tmp, path)

    def _housekeeping(self) -> None:
        tick = 0
        while not self.stop.wait(10):
            tick += 1
            try:
                self.write_status()
                if tick % 3 == 0:
                    self.responder.expire_blocks()
                    self.intel.maybe_refresh()
            except Exception:
                log.exception("housekeeping failed")

    def run(self) -> None:
        self.intel.load()
        mode = "DISABLED" if not self.responder.enabled else ("DRY-RUN" if self.responder.dry_run else "ARMED")
        log.info("Sentinel starting: monitors=%s response=%s backend=%s intel=%d",
                 [m.name for m in self.monitors], mode, self.responder.backend, len(self.intel))
        threads = [threading.Thread(target=m.run, args=(self.stop,), name=m.name, daemon=True)
                   for m in self.monitors]
        threads.append(threading.Thread(target=self._housekeeping, name="housekeeping", daemon=True))
        if self.cfg["dashboard"].get("enabled"):
            from sentinel.dashboard import serve
            threads.append(threading.Thread(target=serve, args=(self.cfg, self.stop), name="dashboard", daemon=True))
        self.write_status()
        for t in threads:
            t.start()

        def _sig(*_):
            log.info("shutting down")
            self.stop.set()

        signal.signal(signal.SIGINT, _sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _sig)
        while not self.stop.is_set():
            self.stop.wait(1)
        for t in threads:
            t.join(timeout=5)
