"""Runs all enabled monitors concurrently and wires alerts to the responder."""
from __future__ import annotations

import logging
import signal
import threading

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
        self.monitors = [cls(cfg["monitors"][name], self.ctx)
                         for name, cls in REGISTRY.items()
                         if cfg["monitors"].get(name, {}).get("enabled")]

    def _housekeeping(self) -> None:
        while not self.stop.wait(30):
            try:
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
