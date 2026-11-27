"""Packet-level IDS (requires root + scapy).

Detects: TCP port scans (SYN/FIN/NULL/XMAS), SYN floods, ICMP floods,
ARP spoofing / MITM, DNS tunneling, and traffic to threat-intel IPs.
"""
from __future__ import annotations

import math
import threading
import time
from collections import Counter, defaultdict, deque
from typing import Any

from sentinel.alerts import Alert
from sentinel.monitors.base import Monitor


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Detector:
    """Pure detection state machine, fed with simple event tuples (testable without scapy)."""

    def __init__(self, cfg: dict[str, Any]):
        self.scan_ports = cfg.get("portscan_ports", 15)
        self.scan_window = cfg.get("portscan_window", 10)
        self.syn_rate = cfg.get("synflood_rate", 200)
        self.icmp_rate = cfg.get("icmpflood_rate", 100)
        self.dns_label_max = cfg.get("dns_label_max", 50)
        self.dns_entropy_min = cfg.get("dns_entropy_min", 4.0)
        self.port_hits: dict[str, deque] = defaultdict(deque)   # src -> (t, port)
        self.syn_times: dict[str, deque] = defaultdict(deque)
        self.icmp_times: dict[str, deque] = defaultdict(deque)
        self.arp_table: dict[str, str] = {}                      # ip -> mac

    @staticmethod
    def _rate(q: deque, now: float, window: float = 1.0) -> int:
        q.append(now)
        while q and now - q[0] > window:
            q.popleft()
        return len(q)

    def tcp(self, src: str, dport: int, flags: str, now: float) -> list[Alert]:
        out = []
        if flags in ("F", "", "FPU"):  # FIN, NULL, XMAS stealth scans
            name = {"F": "FIN", "": "NULL", "FPU": "XMAS"}[flags]
            out.append(Alert("high", "ids", f"Stealth {name} scan packet", {"dport": dport}, {"ip": src}))
        if "S" in flags and "A" not in flags:
            q = self.port_hits[src]
            q.append((now, dport))
            while q and now - q[0][0] > self.scan_window:
                q.popleft()
            ports = {p for _, p in q}
            if len(ports) >= self.scan_ports:
                out.append(Alert("high", "ids", "Port scan detected",
                                 {"distinct_ports": len(ports), "window_s": self.scan_window}, {"ip": src}))
                q.clear()
            if self._rate(self.syn_times[src], now) >= self.syn_rate:
                out.append(Alert("critical", "ids", "SYN flood", {"rate_per_s": self.syn_rate}, {"ip": src}))
                self.syn_times[src].clear()
        return out

    def icmp(self, src: str, now: float) -> list[Alert]:
        if self._rate(self.icmp_times[src], now) >= self.icmp_rate:
            self.icmp_times[src].clear()
            return [Alert("high", "ids", "ICMP flood", {"rate_per_s": self.icmp_rate}, {"ip": src})]
        return []

    def arp(self, ip: str, mac: str) -> list[Alert]:
        mac = mac.lower()
        old = self.arp_table.get(ip)
        self.arp_table[ip] = mac
        if old and old != mac:
            return [Alert("critical", "ids", "ARP spoofing: IP changed MAC (possible MITM)",
                          {"old_mac": old, "new_mac": mac}, {"arp_ip": ip})]
        return []

    def dns(self, src: str, qname: str) -> list[Alert]:
        labels = [l for l in qname.rstrip(".").split(".") if l]
        if len(labels) < 3:
            return []
        sub = labels[0]
        if len(sub) > self.dns_label_max or (len(sub) >= 20 and shannon_entropy(sub) >= self.dns_entropy_min):
            return [Alert("high", "ids", "Possible DNS tunneling / exfiltration",
                          {"qname": qname[:120], "entropy": round(shannon_entropy(sub), 2)},
                          {"src": src, "domain": ".".join(labels[-2:])})]
        return []


class NetworkIDS(Monitor):
    name = "ids"

    def __init__(self, cfg, ctx):
        super().__init__(cfg, ctx)
        self.det = Detector(cfg)
        self.iface = cfg.get("interface")

    def _handle(self, pkt) -> None:
        from scapy.layers.dns import DNSQR
        from scapy.layers.inet import ICMP, IP, TCP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import ARP

        now = time.time()
        alerts: list[Alert] = []
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:  # is-at reply
            alerts += self.det.arp(pkt[ARP].psrc, pkt[ARP].hwsrc)
        ip = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
        if ip is not None:
            src, dst = ip.src, ip.dst
            for peer in (src, dst):
                if self.ctx.intel.is_malicious(peer):
                    alerts.append(Alert("critical", "ids", "Traffic with known-malicious IP",
                                        {"src": src, "dst": dst}, {"ip": peer}))
            if pkt.haslayer(TCP):
                alerts += self.det.tcp(src, int(pkt[TCP].dport), str(pkt[TCP].flags), now)
            elif pkt.haslayer(ICMP) and pkt[ICMP].type == 8:
                alerts += self.det.icmp(src, now)
            if pkt.haslayer(DNSQR):
                qn = pkt[DNSQR].qname
                alerts += self.det.dns(src, qn.decode(errors="ignore") if isinstance(qn, bytes) else str(qn))
        for a in alerts:
            self.ctx.emit(a)

    def run(self, stop: threading.Event) -> None:
        try:
            from scapy.all import sniff
        except ImportError:
            self.log.error("IDS needs scapy: pip install 'sentinel-defense[ids]'")
            return
        self.log.info("IDS sniffing on %s", self.iface or "default interface")
        while not stop.is_set():
            try:
                sniff(iface=self.iface, prn=self._handle, store=False, timeout=5,
                      filter="tcp or icmp or arp or udp port 53 or icmp6")
            except PermissionError:
                self.log.error("IDS requires root/administrator privileges")
                return
            except Exception:
                self.log.exception("sniffer error")
                stop.wait(5)
