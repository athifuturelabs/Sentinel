# Sentinel — Host & Network Defense System

A modular, self-hosted defense agent for Linux (primary), with macOS/Windows support for most modules.
It **detects**, **alerts**, and optionally **responds** (blocks IPs, kills processes, quarantines files).

| Layer | Module | Detects |
|---|---|---|
| Host | `fim` – File Integrity Monitoring | Tampering with `/etc/passwd`, `sudoers`, `sshd_config`, cron, systemd units, system binaries; new SUID binaries |
| Host | `process` | Reverse shells, `curl \| sh`, encoded PowerShell, hacking tools (mimikatz, nc, hydra…), execution from `/tmp`/`/dev/shm`, fileless (deleted / memfd) binaries, cryptominers (sustained CPU) |
| Host | `logwatch` | SSH brute force, **successful login after failures**, direct root logins, sudo abuse, new user accounts |
| Network | `network` | Connections to threat-intel IPs, backdoor/C2 ports (4444, 31337, Tor…), new listening ports vs learned baseline, connection floods |
| Host | `yara` – malware scanning | Webshells (PHP/JSP/ASPX), reverse-shell scripts, cryptominers, credential dumpers, PowerShell download cradles, ransom notes, shadow-copy deletion, UPX-packed ELF droppers, EICAR — in drop zones (`/tmp`, `/dev/shm`, Downloads, `/var/www`) and in every newly started process's executable. Plug in any community rule set. |
| Network | `ids` – packet IDS (root + scapy) | Port scans, FIN/NULL/XMAS stealth scans, SYN & ICMP floods, **ARP spoofing / MITM**, DNS tunneling (entropy) |
| Posture | `audit` | Firewall, SSH config, exposed risky services, UID-0/empty-password accounts, file perms, kernel sysctls, GTFOBins SUID, pending updates, Defender/SMBv1 (Windows) |
| Prevention | `firewall` | Generates a default-deny stateful nftables ruleset with scan-flag drops, ICMP rate limits and an SSH brute-force meter |

![Sentinel dashboard](docs/dashboard-dark.png)

## Install

### Ubuntu / Debian package (recommended)
Installs the background service and the **Sentinel desktop app**.
```bash
./packaging/build-deb.sh                         # -> dist/sentinel-defense_<version>_all.deb
sudo apt install ./dist/sentinel-defense_*_all.deb
```
* The service starts right away in **dry-run** mode, with its config in `/etc/sentinel/config.yaml`.
* Open **Sentinel** from the app grid, or run `sentinel app`. The dashboard opens in a native window (GTK + WebKit)
  and signs in automatically for members of the `sentinel` group. The admin who installed the package is added
  to that group; log out and back in once.
* `sudo apt remove sentinel-defense` stops the service and lifts any blocks. `purge` also deletes config, alerts and the group.

### pip
```bash
pip install ".[all]"          # + scapy (packet IDS) and yara-python (malware scanning)
```

## Usage
```bash
sentinel audit                      # posture check + score (/100); exit 1 on any FAIL
sentinel scan                       # one-shot process + network threat sweep
sentinel baseline                   # (re)build file-integrity baseline after legit changes
sudo sentinel run                   # continuous monitoring (response in DRY-RUN by default)
sudo sentinel run --dashboard       # + web console on http://localhost:8765 (token printed in the log)
sudo sentinel run --ids --arm       # + packet IDS, + real blocking
sentinel dashboard                  # console only (reads the same state files as a running engine)
sentinel yara-scan /var/www ~/Downloads          # exit 3 if anything matched
sudo sentinel yara-scan /tmp --quarantine        # move matches to ~/.sentinel/quarantine
sudo sentinel yara-scan --pid 1234               # scan a live process's memory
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
* YARA `high`+ file matches → quarantine (only if `quarantine_malware: true`).
* Loopback and `response.whitelist` CIDRs are never blocked — **add your own admin IP/LAN there**.
* `firewall --apply` refuses to run without port 22 allowed unless `--force`, and validates with `nft -c` first.

## Web dashboard & desktop app
![Sentinel desktop app](docs/desktop-app.png)

Live KPIs, a 24-hour severity timeline, a searchable and filterable alert feed (click a row for details or to block its IP),
block/unblock management, a hardening audit you can run from the page, and on-demand YARA scans. It refreshes every 5 seconds
and supports light and dark themes and phone screens.

Security: binds to `127.0.0.1` by default; every API call needs the token from `~/.sentinel/dashboard_token`
(sent as a header, which also blocks CSRF and DNS rebinding); strict CSP; all alert text is rendered as text, never HTML,
because alert fields (command lines, usernames) are attacker-controlled. For remote access use an SSH tunnel:
```bash
ssh -L 8765:127.0.0.1:8765 you@server
```

## YARA rules
Bundled rules live in `sentinel/rules/`. Add more via `monitors.yara.rule_dirs` (files or folders of `.yar`/`.yara`), for example the
[YARA-Forge](https://github.com/YARAHQ/yara-forge) core set or [signature-base](https://github.com/Neo23x0/signature-base).
A rule file that fails to compile is skipped with a warning rather than disabling scanning. Set `meta: severity = "critical"` in a rule
to control alert severity. With `response.quarantine_malware: true`, `high`+ matches are moved to quarantine (read-only, with
a `.meta.json` recording the original path).

## Trusted programs
Some legitimate software runs from temp folders: AppImages mount at `/tmp/.mount_*`, and Nextcloud Office extracts
Collabora to `/tmp/appimage_extracted_*`. Mark them as known in `monitors.process.trusted`:
```yaml
monitors:
  process:
    trusted:
      - {exe: "/tmp/.mount_Nextcl*/usr/bin/nextcloud", user: alice}
      - {exe: "/tmp/appimage_extracted_*/usr/bin/coolwsd", user: root}
      - {exe: "/tmp/appimage_extracted_*/usr/bin/coolforkit-ns", user: root}
```
A rule matches the full executable path (glob, case-sensitive), optionally the user and the process name.
It only applies when the executable is not writable by group or others and is owned by root or the process's
own user, so a dropped or tampered file can't borrow the trust. Trusted programs skip the temp-folder, tool-name and
high-CPU checks only: reverse-shell command lines, fileless execution and YARA malware scans still apply.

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
