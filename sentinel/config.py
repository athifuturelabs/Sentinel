"""Configuration loading with sane defaults deep-merged under the user's YAML."""
from __future__ import annotations

import copy
import os
import platform
from pathlib import Path
from typing import Any

import yaml

IS_WINDOWS = platform.system() == "Windows"

_DEFAULT_WATCH = (
    [r"C:\Windows\System32\drivers\etc\hosts", r"C:\Windows\System32\config"]
    if IS_WINDOWS
    else ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
          "/etc/ssh/sshd_config", "/etc/hosts", "/etc/crontab", "/etc/cron.d",
          "/etc/systemd/system", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/root/.ssh"]
)

DEFAULTS: dict[str, Any] = {
    "state_dir": os.path.expanduser("~/.sentinel"),
    "dashboard": {
        "enabled": False,
        "host": "127.0.0.1",          # keep local; use an SSH tunnel for remote access
        "port": 8765,
        "token": None,                # null = generate one into {state_dir}/dashboard_token
    },
    "alerts": {
        "min_severity": "low",
        "console": True,
        "jsonl_path": "{state_dir}/alerts.jsonl",
        "webhook_url": None,          # Slack/Discord/generic JSON webhook
        "dedup_seconds": 300,         # suppress identical alerts for this long
    },
    "response": {
        "enabled": False,             # master switch for active response
        "dry_run": True,              # log actions instead of performing them
        "block_backend": "auto",      # auto | nftables | iptables | netsh | pf
        "block_ttl_seconds": 3600,    # auto-unblock after this; 0 = permanent
        "kill_malicious_processes": False,
        "quarantine_malware": False,  # move files matching YARA rules (high+) into quarantine
        "quarantine_dir": "{state_dir}/quarantine",
        "whitelist": ["127.0.0.0/8", "::1/128"],
    },
    "threat_intel": {
        "ip_blocklist_files": [],
        "ip_blocklist_urls": [],       # e.g. https://feodotracker.abuse.ch/downloads/ipblocklist.txt
        "refresh_seconds": 21600,
    },
    "monitors": {
        "fim": {
            "enabled": True,
            "interval": 300,
            "paths": _DEFAULT_WATCH,
            "exclude": ["*.swp", "*.tmp", "*~"],
            "max_file_mb": 50,
        },
        "process": {
            "enabled": True,
            "interval": 15,
            "suspicious_names": ["nc", "ncat", "netcat", "socat", "mimikatz", "xmrig",
                                 "minerd", "cpuminer", "hydra", "masscan", "chisel",
                                 "ngrok", "psexec", "lazagne", "procdump"],
            "suspicious_paths": ["/tmp/", "/var/tmp/", "/dev/shm/", "\\AppData\\Local\\Temp\\"],
            "suspicious_cmdline": [
                r"bash -i\s*>&\s*/dev/tcp/", r"/dev/tcp/\d", r"nc(at)?\s+.*-e\s",
                r"python[23]?\s+-c\s+.*socket", r"powershell.*-enc(odedcommand)?\s",
                r"powershell.*downloadstring", r"curl[^|]*\|\s*(ba)?sh", r"wget[^|]*\|\s*(ba)?sh",
                r"base64\s+-d[^|]*\|\s*(ba)?sh", r"certutil.*-urlcache", r"stratum\+tcp://",
            ],
            # Known programs that legitimately run from temp dirs (AppImages etc.). Each entry is an
            # absolute exe path/glob, or {exe, user, name}. See README "Trusted programs".
            "trusted": [],
            "cpu_threshold": 90.0,     # sustained CPU % (possible miner)
            "cpu_sustain_checks": 4,
        },
        "network": {
            "enabled": True,
            "interval": 20,
            "suspicious_ports": [4444, 5555, 6666, 6667, 1337, 31337, 3333, 14444, 9001, 9050],
            "allowed_listen_ports": None,  # null = learn on first run; list = strict allowlist
            "max_connections_per_remote": 100,
        },
        "logwatch": {
            "enabled": not IS_WINDOWS,
            "interval": 10,
            "files": ["/var/log/auth.log", "/var/log/secure"],
            "bruteforce_threshold": 5,
            "bruteforce_window": 300,
        },
        "yara": {
            "enabled": True,           # requires yara-python; disables itself if missing
            "interval": 120,
            "paths": ([r"~\Downloads", r"C:\Users\Public", r"C:\Windows\Temp"] if IS_WINDOWS
                      else ["/tmp", "/var/tmp", "/dev/shm", "~/Downloads", "/var/www"]),
            "rule_dirs": [],           # extra .yar/.yara files or folders (e.g. YARA-Forge core set)
            "include_bundled": True,
            "scan_processes": True,    # scan executables of newly started processes
            "max_file_mb": 64,
            "exclude": ["*/.git/*", "*.iso", "*/node_modules/*"],
        },
        "ids": {
            "enabled": False,          # requires root + scapy
            "interface": None,
            "portscan_ports": 15,      # distinct ports from one source...
            "portscan_window": 10,     # ...within N seconds
            "synflood_rate": 200,      # SYNs/sec from one source
            "icmpflood_rate": 100,
            "dns_label_max": 50,       # long DNS labels -> tunneling
            "dns_entropy_min": 4.0,
        },
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _expand(obj: Any, state_dir: str) -> Any:
    if isinstance(obj, str):
        return os.path.expanduser(obj.replace("{state_dir}", state_dir))
    if isinstance(obj, dict):
        return {k: _expand(v, state_dir) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand(v, state_dir) for v in obj]
    return obj


def load_config(path: str | None = None) -> dict[str, Any]:
    user: dict[str, Any] = {}
    if path:
        with open(path, encoding="utf-8") as fh:
            user = yaml.safe_load(fh) or {}
    cfg = _deep_merge(DEFAULTS, user)
    state_dir = os.path.expanduser(cfg["state_dir"])
    cfg = _expand(cfg, state_dir)
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    return cfg
