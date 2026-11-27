"""Security posture audit: checks configuration weaknesses and prints a score."""
from __future__ import annotations

import os
import platform
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from typing import Callable

import psutil

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
RISKY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 111: "rpcbind", 135: "MSRPC", 139: "NetBIOS",
               445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh", 1433: "MSSQL", 2375: "Docker API (unauth)",
               3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
               9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"}


@dataclass
class Finding:
    status: str
    check: str
    detail: str
    fix: str = ""


def _sh(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def sshd_effective(text: str) -> dict[str, str]:
    opts: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.lower().startswith("match "):
            if line.lower().startswith("match "):
                break  # Match blocks are conditional; stop at the first one
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            opts.setdefault(parts[0].lower(), parts[1].strip().lower())  # first wins in sshd
    return opts


def check_ssh() -> list[Finding]:
    text = _read("/etc/ssh/sshd_config")
    if text is None:
        return [Finding(SKIP, "SSH server", "sshd_config not found")]
    for inc in sorted(os.listdir("/etc/ssh/sshd_config.d")) if os.path.isdir("/etc/ssh/sshd_config.d") else []:
        text = (_read(os.path.join("/etc/ssh/sshd_config.d", inc)) or "") + "\n" + text
    o = sshd_effective(text)
    out = []
    root = o.get("permitrootlogin", "prohibit-password")
    out.append(Finding(PASS if root in ("no", "prohibit-password", "without-password") else FAIL,
                       "SSH root login", f"PermitRootLogin {root}", "Set 'PermitRootLogin no'"))
    pw = o.get("passwordauthentication", "yes")
    out.append(Finding(PASS if pw == "no" else WARN, "SSH password auth", f"PasswordAuthentication {pw}",
                       "Use keys and set 'PasswordAuthentication no'"))
    empty = o.get("permitemptypasswords", "no")
    out.append(Finding(PASS if empty == "no" else FAIL, "SSH empty passwords", f"PermitEmptyPasswords {empty}",
                       "Set 'PermitEmptyPasswords no'"))
    tries = int(o.get("maxauthtries", "6") or 6)
    out.append(Finding(PASS if tries <= 4 else WARN, "SSH MaxAuthTries", str(tries), "Set 'MaxAuthTries 3'"))
    x11 = o.get("x11forwarding", "no")
    out.append(Finding(PASS if x11 == "no" else WARN, "SSH X11 forwarding", x11, "Set 'X11Forwarding no'"))
    return out


def check_firewall() -> list[Finding]:
    system = platform.system()
    if system == "Windows":
        out = _sh(["netsh", "advfirewall", "show", "allprofiles", "state"])
        off = out.upper().count("OFF")
        return [Finding(PASS if out and not off else FAIL, "Windows Firewall",
                        "all profiles on" if not off else f"{off} profile(s) off",
                        "netsh advfirewall set allprofiles state on")]
    if system == "Darwin":
        out = _sh(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        return [Finding(PASS if "enabled" in out.lower() else FAIL, "macOS firewall", out.strip() or "unknown",
                        "socketfilterfw --setglobalstate on")]
    if shutil.which("ufw"):
        # `ufw status` needs root; the config files are world-readable.
        conf = _read("/etc/ufw/ufw.conf") or ""
        default = _read("/etc/default/ufw") or ""
        enabled = re.search(r"^\s*ENABLED\s*=\s*yes", conf, re.M | re.I)
        deny_in = re.search(r'^\s*DEFAULT_INPUT_POLICY\s*=\s*"?(DROP|REJECT)', default, re.M)
        if enabled and deny_in:
            return [Finding(PASS, "Host firewall", "ufw enabled, default deny incoming")]
        if enabled:
            return [Finding(WARN, "Host firewall", "ufw enabled but default input policy is not deny",
                            "ufw default deny incoming")]
        out = _sh(["ufw", "status"])
        if "status: active" in out.lower():
            return [Finding(PASS, "Host firewall", "ufw active")]
    if shutil.which("nft"):
        out = _sh(["nft", "list", "ruleset"])
        if re.search(r"hook input .*policy drop", out):
            return [Finding(PASS, "Host firewall", "nftables input policy drop")]
    if shutil.which("iptables"):
        out = _sh(["iptables", "-S", "INPUT"])
        if "-P INPUT DROP" in out:
            return [Finding(PASS, "Host firewall", "iptables INPUT policy DROP")]
    return [Finding(FAIL, "Host firewall", "no default-deny inbound firewall detected",
                    "Run `sentinel firewall --apply` or enable ufw: ufw default deny incoming && ufw enable")]


def check_listeners() -> list[Finding]:
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [Finding(SKIP, "Exposed services", "need root to enumerate sockets")]
    out = []
    seen = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or c.laddr.ip in ("127.0.0.1", "::1"):
            continue
        port = c.laddr.port
        if port in RISKY_PORTS and port not in seen:
            seen.add(port)
            out.append(Finding(FAIL if port in (23, 21, 512, 513, 514, 2375) else WARN,
                               f"Exposed {RISKY_PORTS[port]}", f"listening on {c.laddr.ip}:{port}",
                               "Bind to localhost or restrict with firewall"))
    if not out:
        out.append(Finding(PASS, "Exposed services", "no high-risk services on public interfaces"))
    return out


def check_accounts() -> list[Finding]:
    out = []
    passwd = _read("/etc/passwd")
    if passwd:
        uid0 = [l.split(":")[0] for l in passwd.splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0"]
        extra = [u for u in uid0 if u != "root"]
        out.append(Finding(FAIL if extra else PASS, "UID 0 accounts",
                           ", ".join(uid0), "Only root should have UID 0"))
    shadow = _read("/etc/shadow")
    if shadow:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 1 and l.split(":")[1] == ""]
        out.append(Finding(FAIL if empty else PASS, "Empty passwords",
                           ", ".join(empty) or "none", "passwd -l <user>"))
    elif passwd:
        out.append(Finding(SKIP, "Empty passwords", "need root to read /etc/shadow"))
    return out


def check_permissions() -> list[Finding]:
    out = []
    for path, maxmode in [("/etc/shadow", 0o640), ("/etc/passwd", 0o644), ("/etc/sudoers", 0o440),
                          ("/etc/ssh/sshd_config", 0o644)]:
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            continue
        ok = mode & ~maxmode == 0
        out.append(Finding(PASS if ok else FAIL, f"Permissions {path}", oct(mode),
                           f"chmod {oct(maxmode)[2:]} {path}"))
    ww = []
    for d in ("/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        for root, dirs, files in os.walk(d, onerror=lambda e: None):
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_IWOTH:
                    ww.append(p)
    out.append(Finding(FAIL if ww else PASS, "World-writable system files",
                       ", ".join(ww[:5]) + (f" (+{len(ww) - 5})" if len(ww) > 5 else "") if ww else "none",
                       "chmod o-w <file>"))
    for tmp in ("/tmp", "/var/tmp"):
        try:
            sticky = os.stat(tmp).st_mode & stat.S_ISVTX
        except OSError:
            continue
        out.append(Finding(PASS if sticky else FAIL, f"Sticky bit {tmp}", "set" if sticky else "missing",
                           f"chmod +t {tmp}"))
    return out


def check_kernel() -> list[Finding]:
    want = {
        "net/ipv4/tcp_syncookies": ("1", "SYN flood protection"),
        "net/ipv4/conf/all/rp_filter": ("1", "reverse-path filtering (anti-spoof)"),
        "net/ipv4/conf/all/accept_redirects": ("0", "ignore ICMP redirects"),
        "net/ipv4/conf/all/send_redirects": ("0", "don't send redirects"),
        "net/ipv4/conf/all/accept_source_route": ("0", "drop source-routed packets"),
        "net/ipv4/icmp_echo_ignore_broadcasts": ("1", "smurf protection"),
        "kernel/randomize_va_space": ("2", "full ASLR"),
        "kernel/kptr_restrict": ("1", "hide kernel pointers"),
        "kernel/dmesg_restrict": ("1", "restrict dmesg"),
        "fs/protected_symlinks": ("1", "symlink attack protection"),
        "fs/protected_hardlinks": ("1", "hardlink attack protection"),
    }
    out = []
    for key, (val, desc) in want.items():
        cur = _read(f"/proc/sys/{key}")
        if cur is None:
            continue
        cur = cur.strip()
        ok = cur == val or (key.endswith(("kptr_restrict", "rp_filter")) and cur in ("1", "2"))
        out.append(Finding(PASS if ok else WARN, f"sysctl {key.replace('/', '.')}", f"{cur} ({desc})",
                           f"sysctl -w {key.replace('/', '.')}={val}"))
    return out


def check_updates() -> list[Finding]:
    if shutil.which("apt-get"):
        out = _sh(["apt-get", "-s", "upgrade"])
        n = len([l for l in out.splitlines() if l.startswith("Inst ")])
        sec = len([l for l in out.splitlines() if l.startswith("Inst ") and "security" in l.lower()])
        return [Finding(FAIL if sec else (WARN if n else PASS), "Pending updates",
                        f"{n} upgradable, {sec} security", "apt-get update && apt-get upgrade")]
    if shutil.which("dnf"):
        out = _sh(["dnf", "-q", "updateinfo", "list", "--security"])
        n = len([l for l in out.splitlines() if l.strip()])
        return [Finding(FAIL if n else PASS, "Pending security updates", str(n), "dnf upgrade --security")]
    return [Finding(SKIP, "Pending updates", "unsupported package manager")]


def check_suid() -> list[Finding]:
    known = {"sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "ping",
             "pkexec", "fusermount", "fusermount3", "ssh-keysign", "dbus-daemon-launch-helper",
             "polkit-agent-helper-1", "unix_chkpwd", "crontab", "at", "expiry", "chage", "wall",
             "write", "ssh-agent", "Xorg.wrap", "ntfs-3g", "snap-confine", "staprun", "sudo.ws",
             "newuidmap", "newgidmap", "pppd", "pam_extrausers_chkpwd", "utempter", "chrome-sandbox",
             "Xorg", "ksu", "mount.nfs", "mount.cifs", "dmcrypt-get-device", "vmware-user-suid-wrapper"}
    odd = []
    seen_dirs = set()
    for d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/lib", "/usr/libexec"):
        real = os.path.realpath(d)
        if real in seen_dirs:  # /bin -> /usr/bin on merged-usr systems
            continue
        seen_dirs.add(real)
        for root, _, files in os.walk(real, onerror=lambda e: None):
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID) and f not in known:
                    odd.append(p)
    gtfo = {"find", "vim", "vi", "nano", "bash", "sh", "python", "python3", "perl", "env", "cp", "tar",
            "less", "more", "awk", "nmap", "docker", "node", "php", "ruby", "zsh", "dash"}
    bad = [p for p in odd if os.path.basename(p) in gtfo]
    if bad:
        return [Finding(FAIL, "Dangerous SUID binaries", ", ".join(bad), "chmod u-s <file> (GTFOBins privesc)")]
    return [Finding(WARN if odd else PASS, "Unusual SUID/SGID binaries",
                    ", ".join(odd[:8]) + (f" (+{len(odd) - 8})" if len(odd) > 8 else "") if odd else "none",
                    "Review and remove setuid where not needed")]


def check_windows() -> list[Finding]:
    out = []
    av = _sh(["powershell", "-NoProfile", "-Command",
              "(Get-MpComputerStatus).RealTimeProtectionEnabled"]).strip()
    out.append(Finding(PASS if av.lower() == "true" else FAIL, "Defender real-time protection", av or "unknown",
                       "Set-MpPreference -DisableRealtimeMonitoring $false"))
    smb1 = _sh(["powershell", "-NoProfile", "-Command",
                "(Get-SmbServerConfiguration).EnableSMB1Protocol"]).strip()
    out.append(Finding(PASS if smb1.lower() == "false" else FAIL, "SMBv1 disabled", smb1 or "unknown",
                       "Set-SmbServerConfiguration -EnableSMB1Protocol $false"))
    return out


def all_checks() -> list[Callable[[], list[Finding]]]:
    if platform.system() == "Windows":
        return [check_firewall, check_listeners, check_windows]
    if platform.system() == "Darwin":
        return [check_firewall, check_listeners, check_ssh, check_permissions]
    return [check_firewall, check_listeners, check_ssh, check_accounts, check_permissions,
            check_kernel, check_suid, check_updates]


def run_audit() -> list[Finding]:
    findings = []
    for fn in all_checks():
        try:
            findings += fn()
        except Exception as e:
            findings.append(Finding(SKIP, fn.__name__, f"error: {e}"))
    return findings


def score(findings: list[Finding]) -> int:
    scored = [f for f in findings if f.status != SKIP]
    if not scored:
        return 0
    pts = sum({PASS: 1.0, WARN: 0.5, FAIL: 0.0}[f.status] for f in scored)
    return round(100 * pts / len(scored))
