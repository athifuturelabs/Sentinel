"""Alert model and fan-out to sinks (console, JSONL file, webhook)."""
from __future__ import annotations

import json
import logging
import sys
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

log = logging.getLogger("sentinel.alerts")

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_COLORS = {"info": "\033[37m", "low": "\033[36m", "medium": "\033[33m",
           "high": "\033[31m", "critical": "\033[1;41m"}


@dataclass
class Alert:
    severity: str
    source: str                 # monitor name
    title: str
    details: dict[str, Any] = field(default_factory=dict)
    # Indicators the responder may act on: {"ip": ..., "pid": ..., "path": ...}
    indicators: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")

    @property
    def key(self) -> str:
        return f"{self.source}|{self.title}|{json.dumps(self.indicators, sort_keys=True, default=str)}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["time"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.timestamp))
        return d


class AlertManager:
    def __init__(self, cfg: dict[str, Any]):
        self.min_level = SEVERITIES.index(cfg.get("min_severity", "low"))
        self.console = cfg.get("console", True)
        self.jsonl_path = cfg.get("jsonl_path")
        self.webhook_url = cfg.get("webhook_url")
        self.dedup_seconds = cfg.get("dedup_seconds", 300)
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._subscribers: list[Callable[[Alert], None]] = []

    def subscribe(self, fn: Callable[[Alert], None]) -> None:
        self._subscribers.append(fn)

    def emit(self, alert: Alert) -> bool:
        """Dispatch an alert. Returns False if filtered or deduplicated."""
        if SEVERITIES.index(alert.severity) < self.min_level:
            return False
        with self._lock:
            now = time.time()
            last = self._seen.get(alert.key)
            if last and now - last < self.dedup_seconds:
                return False
            self._seen[alert.key] = now
            if len(self._seen) > 10000:  # bound memory
                cutoff = now - self.dedup_seconds
                self._seen = {k: t for k, t in self._seen.items() if t > cutoff}
            self._write(alert)
        for fn in self._subscribers:
            try:
                fn(alert)
            except Exception:  # never let a subscriber kill the pipeline
                log.exception("alert subscriber failed")
        return True

    def _write(self, alert: Alert) -> None:
        d = alert.to_dict()
        if self.console:
            color = _COLORS[alert.severity] if sys.stdout.isatty() else ""
            reset = "\033[0m" if color else ""
            extra = " ".join(f"{k}={v}" for k, v in {**alert.indicators, **alert.details}.items())
            print(f"{d['time']} {color}[{alert.severity.upper():8}]{reset} "
                  f"{alert.source:10} {alert.title}  {extra}", flush=True)
        if self.jsonl_path:
            try:
                with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(d, default=str) + "\n")
            except OSError:
                log.exception("cannot write alert log")
        if self.webhook_url and SEVERITIES.index(alert.severity) >= SEVERITIES.index("medium"):
            threading.Thread(target=self._post_webhook, args=(d,), daemon=True).start()

    def _post_webhook(self, d: dict[str, Any]) -> None:
        text = f"[{d['severity'].upper()}] {d['source']}: {d['title']} {d['indicators']}"
        body = json.dumps({"text": text, "content": text, "alert": d}, default=str).encode()
        req = urllib.request.Request(self.webhook_url, data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10).close()
        except Exception as e:
            log.warning("webhook failed: %s", e)
