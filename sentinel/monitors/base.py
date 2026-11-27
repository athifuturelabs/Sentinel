from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Iterable

from sentinel.alerts import Alert


class Monitor:
    """A periodic check. Subclasses implement `check()` returning alerts.

    Continuous monitors (e.g. the packet IDS) override `run()` instead.
    """

    name = "monitor"

    def __init__(self, cfg: dict[str, Any], ctx: "Context"):
        self.cfg = cfg
        self.ctx = ctx
        self.interval = cfg.get("interval", 30)
        self.log = logging.getLogger(f"sentinel.{self.name}")

    def setup(self) -> None:
        """One-time initialisation (e.g. learning a baseline)."""

    def check(self) -> Iterable[Alert]:
        return []

    def run(self, stop: threading.Event) -> None:
        self.setup()
        while not stop.is_set():
            try:
                for alert in self.check():
                    self.ctx.emit(alert)
            except Exception:
                self.log.exception("check failed")
            stop.wait(self.interval)


class Context:
    """Shared services handed to every monitor."""

    def __init__(self, cfg: dict, emit: Callable[[Alert], bool], intel, responder):
        self.cfg = cfg
        self.emit = emit
        self.intel = intel
        self.responder = responder
        self.state_dir = cfg["state_dir"]
