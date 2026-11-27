"""IP reputation from local files and public feeds (one IP/CIDR per line)."""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
import urllib.request
from typing import Iterable

log = logging.getLogger("sentinel.intel")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_list(lines: Iterable[str]) -> tuple[set[str], list[Network]]:
    ips: set[str] = set()
    nets: list[Network] = []
    for raw in lines:
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0].split(",")[0]
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if net.num_addresses == 1:
                    ips.add(str(net.network_address))
                else:
                    nets.append(net)
            else:
                ips.add(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return ips, nets


class ThreatIntel:
    def __init__(self, cfg: dict):
        self.files = cfg.get("ip_blocklist_files", [])
        self.urls = cfg.get("ip_blocklist_urls", [])
        self.refresh = cfg.get("refresh_seconds", 21600)
        self._ips: set[str] = set()
        self._nets: list[Network] = []
        self._lock = threading.Lock()
        self._loaded_at = 0.0

    def load(self) -> None:
        ips: set[str] = set()
        nets: list[Network] = []
        for path in self.files:
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    i, n = parse_list(fh)
                ips |= i
                nets += n
            except OSError as e:
                log.warning("blocklist %s: %s", path, e)
        for url in self.urls:
            try:
                with urllib.request.urlopen(url, timeout=30) as resp:
                    i, n = parse_list(resp.read().decode("utf-8", "ignore").splitlines())
                ips |= i
                nets += n
            except Exception as e:
                log.warning("feed %s: %s", url, e)
        with self._lock:
            self._ips, self._nets, self._loaded_at = ips, nets, time.time()
        log.info("threat intel loaded: %d IPs, %d networks", len(ips), len(nets))

    def maybe_refresh(self) -> None:
        if (self.files or self.urls) and time.time() - self._loaded_at > self.refresh:
            self.load()

    def add(self, ip: str) -> None:
        with self._lock:
            self._ips.add(ip)

    def is_malicious(self, ip: str) -> bool:
        with self._lock:
            if ip in self._ips:
                return True
            if not self._nets:
                return False
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return False
            return any(addr.version == n.version and addr in n for n in self._nets)

    def __len__(self) -> int:
        return len(self._ips) + len(self._nets)
