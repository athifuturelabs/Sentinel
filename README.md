# Sentinel — Host & Network Defense System

A modular, self-hosted defense agent for Linux (primary), with macOS/Windows support for most modules.
It **detects**, **alerts**, and optionally **responds** (blocks IPs, kills processes, quarantines files).

| Layer | Module | Detects |
|---|---|---|
| Host | `fim` – File Integrity Monitoring | Tampering with `/etc/passwd`, `sudoers`, `sshd_config`, cron, systemd units, system binaries; new SUID binaries |
| Host | `process` | Reverse shells, `curl \| sh`, encoded PowerShell, hacking tools (mimikatz, nc, hydra…), execution from `/tmp`/`/dev/shm`, fileless (deleted / memfd) binaries, cryptominers (sustained CPU) |
| Host | `logwatch` | SSH brute force, **successful login after failures**, direct root logins, sudo abuse, new user accounts |
| Network | `network` | Connections to threat-intel IPs, backdoor/C2 ports (4444, 31337, Tor…), new listening ports vs learned baseline, connection floods |
| Network | `ids` – packet IDS (root + scapy) | Port scans, FIN/NULL/XMAS stealth scans, SYN & ICMP floods, **ARP spoofing / MITM**, DNS tunneling (entropy) |
| Posture | `audit` | Firewall, SSH config, exposed risky services, UID-0/empty-password accounts, file perms, kernel sysctls, GTFOBins SUID, pending updates, Defender/SMBv1 (Windows) |
| Prevention | `firewall` | Generates a default-deny stateful nftables ruleset with scan-flag drops, ICMP rate limits and an SSH brute-force meter |

## Install
```bash
pip install ".[ids]"          # scapy is only needed for the packet IDS
```

## Usage
```bash
sentinel audit                      # posture check + score (/100); exit 1 on any FAIL
sentinel scan                       # one-shot process + network threat sweep
sentinel baseline                   # (re)build file-integrity baseline after legit changes
sudo sentinel run                   # continuous monitoring (response in DRY-RUN by default)
sudo sentinel run --ids --arm       # + packet IDS, + real blocking
sentinel firewall --tcp 22 443      # print hardened nftables ruleset
sudo sentinel firewall --tcp 22 443 --apply
sudo sentinel block add 203.0.113.5 --ttl 3600
sentinel block list
sentinel alerts -n 20
```

Run as a service:
```bash
sudo cp deploy/sentinel.service /etc/systemd/system/ && sudo mkdir -p /etc/sentinel
sudo cp config.example.yaml /etc/sentinel/config.yaml
sudo systemctl enable --now sentinel
```

## Active response — safety model
* `response.enabled: false` and `dry_run: true` by default: nothing is blocked until you opt in (`--arm`).
* `high`+ alerts with an IP → firewall block (nftables set / iptables / netsh / pf) with TTL auto-expiry.
* `critical` alerts with a PID → kill (only if `kill_malicious_processes: true`).
* Loopback and `response.whitelist` CIDRs are never blocked — **add your own admin IP/LAN there**.
* `firewall --apply` refuses to run without port 22 allowed unless `--force`, and validates with `nft -c` first.

## Alerts
Console (colored), JSONL (`~/.sentinel/alerts.jsonl` — easy to ship to a SIEM / Loki / Elastic),
and an optional webhook (Slack/Discord/generic JSON) for `medium`+. Identical alerts are deduplicated for 5 min.

## Threat intelligence
Add IP/CIDR blocklists in `threat_intel.ip_blocklist_files` or `ip_blocklist_urls`, e.g.
`https://feodotracker.abuse.ch/downloads/ipblocklist.txt`, `https://www.spamhaus.org/drop/drop.txt`.
Refreshed every 6h.

## Tuning
* The network monitor learns listening ports on first run (`~/.sentinel/listen_baseline.json`); delete it or run `sentinel baseline` to re-learn.
* Admin tooling that legitimately matches patterns (e.g. `nc` used by scripts) → edit `monitors.process.suspicious_names`.
* journald-only distros: auth logs may not exist as files; enable `rsyslog` or point `logwatch.files` at an exported log.

## Scope / limitations
This is a host-based IDS/IPS + hardening toolkit — a strong layer, not a replacement for an EDR, patching, backups and MFA.
Signature lists are heuristics; review alerts before enabling automatic kill.

## Tests
```bash
pip install ".[dev]" && pytest -q
```
