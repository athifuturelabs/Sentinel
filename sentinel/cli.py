"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

from sentinel import __version__
from sentinel.config import load_config

SYSTEM_CONFIG = "/etc/sentinel/config.yaml"


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", datefmt="%H:%M:%S")


def cmd_run(cfg, args) -> int:
    from sentinel.engine import Engine
    if args.arm:
        cfg["response"]["enabled"] = True
        cfg["response"]["dry_run"] = False
    if args.ids:
        cfg["monitors"]["ids"]["enabled"] = True
    if args.dashboard:
        cfg["dashboard"]["enabled"] = True
    Engine(cfg).run()
    return 0


def cmd_audit(cfg, args) -> int:
    from sentinel.audit import FAIL, PASS, SKIP, WARN, run_audit, score
    findings = run_audit()
    if args.json:
        print(json.dumps([f.__dict__ for f in findings], indent=2))
        return 0
    color = sys.stdout.isatty()
    c = {PASS: "\033[32m", WARN: "\033[33m", FAIL: "\033[31m", SKIP: "\033[90m"}
    for f in findings:
        tag = f"{c[f.status]}{f.status}\033[0m" if color else f.status
        print(f"[{tag}] {f.check:38} {f.detail}")
        if f.status in (FAIL, WARN) and f.fix:
            print(f"        fix: {f.fix}")
    s = score(findings)
    print(f"\nSecurity score: {s}/100  "
          f"({sum(f.status == FAIL for f in findings)} fail, {sum(f.status == WARN for f in findings)} warn)")
    return 1 if any(f.status == FAIL for f in findings) else 0


def cmd_baseline(cfg, args) -> int:
    from sentinel.monitors.base import Context
    from sentinel.monitors.fim import FileIntegrityMonitor
    ctx = Context(cfg, lambda a: True, None, None)
    n = FileIntegrityMonitor(cfg["monitors"]["fim"], ctx).save_baseline()
    lb = os.path.join(cfg["state_dir"], "listen_baseline.json")
    if os.path.exists(lb):
        os.remove(lb)  # re-learn listening ports on next run
    print(f"FIM baseline saved: {n} files -> {cfg['state_dir']}/fim_baseline.json")
    return 0


def cmd_scan(cfg, args) -> int:
    """One-shot sweep: run every periodic monitor once and print findings."""
    from sentinel.alerts import AlertManager
    from sentinel.monitors import REGISTRY
    from sentinel.monitors.base import Context
    from sentinel.response import Responder
    from sentinel.threatintel import ThreatIntel
    am = AlertManager({**cfg["alerts"], "dedup_seconds": 0, "min_severity": "low"})
    intel = ThreatIntel(cfg["threat_intel"])
    intel.load()
    resp = Responder({**cfg["response"], "enabled": False}, cfg["state_dir"])
    ctx = Context(cfg, am.emit, intel, resp)
    count = 0
    for name in ("process", "network"):
        mon = REGISTRY[name](cfg["monitors"][name], ctx)
        mon.setup()
        for a in mon.check():
            count += am.emit(a)
    print(f"\nScan complete: {count} finding(s).")
    return 0


def cmd_block(cfg, args) -> int:
    from sentinel.response import Responder
    r = Responder({**cfg["response"], "enabled": True, "dry_run": args.dry_run}, cfg["state_dir"])
    if args.action == "list":
        for ip, exp in r.list_blocks().items():
            left = "permanent" if not exp else f"{int(exp - time.time())}s left"
            print(f"{ip:40} {left}")
        return 0
    if not args.ip:
        print("IP required", file=sys.stderr)
        return 2
    ok = r.block_ip(args.ip, "manual", ttl=args.ttl) if args.action == "add" else r.unblock_ip(args.ip)
    print("ok" if ok else "failed")
    return 0 if ok else 1


def cmd_firewall(cfg, args) -> int:
    from sentinel.firewall import apply_nftables, generate_nftables
    rules = generate_nftables(args.tcp, args.udp, trusted=args.trusted)
    if not args.apply:
        print(rules)
        print("# Review, then re-run with --apply (keeps SSH open if you passed --tcp 22).", file=sys.stderr)
        return 0
    if 22 not in args.tcp:
        print("Refusing to apply without SSH (22) allowed - pass --tcp 22 or --force", file=sys.stderr)
        if not args.force:
            return 2
    ok, err = apply_nftables(rules)
    print("firewall applied" if ok else f"failed: {err}")
    return 0 if ok else 1


def cmd_dashboard(cfg, args) -> int:
    from sentinel.dashboard import serve
    if args.host:
        cfg["dashboard"]["host"] = args.host
    if args.port:
        cfg["dashboard"]["port"] = args.port
    serve(cfg)
    return 0


def cmd_yara(cfg, args) -> int:
    from sentinel.alerts import AlertManager
    from sentinel.monitors.yaramon import match_alert
    from sentinel.response import Responder
    from sentinel.yarascan import YaraScanner
    ycfg = cfg["monitors"]["yara"]
    try:
        sc = YaraScanner(ycfg["rule_dirs"] + (args.rules or []), ycfg["include_bundled"],
                         ycfg["max_file_mb"], ycfg["exclude"])
    except RuntimeError as e:
        print(e, file=sys.stderr)
        return 2
    am = AlertManager({**cfg["alerts"], "dedup_seconds": 0, "min_severity": "info"})
    resp = Responder({**cfg["response"], "dry_run": not args.quarantine}, cfg["state_dir"])
    hits = files = 0
    for target in args.paths:
        if args.pid:
            matches = sc.scan_pid(int(target))
            files += 1
        else:
            matches = []
            for p in sc.iter_files(target):
                files += 1
                matches += sc.scan_file(p)
        for m in matches:
            hits += 1
            am.emit(match_alert(m))
            if args.quarantine and not m.target.startswith("pid:"):
                resp.quarantine(m.target)
    print(f"\nYARA: scanned {files} target(s), {hits} match(es).")
    return 3 if hits else 0


def cmd_app(cfg, args) -> int:
    from sentinel.desktop import main as app_main
    return app_main(args.config, force_browser=args.browser)


def cmd_alerts(cfg, args) -> int:
    path = cfg["alerts"]["jsonl_path"]
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()[-args.n:]
    except OSError:
        print("no alerts yet")
        return 0
    for line in lines:
        a = json.loads(line)
        print(f"{a['time']} [{a['severity'].upper():8}] {a['source']:10} {a['title']} {a['indicators']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel", description="Host & network defense system")
    p.add_argument("-c", "--config", help="YAML config file")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="start continuous monitoring")
    r.add_argument("--arm", action="store_true", help="enable active response for real (not dry-run)")
    r.add_argument("--ids", action="store_true", help="enable packet IDS (root + scapy)")
    r.add_argument("--dashboard", action="store_true", help="serve the web dashboard alongside")
    r.set_defaults(fn=cmd_run)

    a = sub.add_parser("audit", help="security hardening audit with score")
    a.add_argument("--json", action="store_true")
    a.set_defaults(fn=cmd_audit)

    sub.add_parser("baseline", help="(re)build file-integrity baseline").set_defaults(fn=cmd_baseline)
    sub.add_parser("scan", help="one-shot process + network threat sweep").set_defaults(fn=cmd_scan)

    b = sub.add_parser("block", help="manage IP blocks")
    b.add_argument("action", choices=["add", "remove", "list"])
    b.add_argument("ip", nargs="?")
    b.add_argument("--ttl", type=int, default=0, help="seconds, 0 = permanent")
    b.add_argument("--dry-run", action="store_true")
    b.set_defaults(fn=cmd_block)

    f = sub.add_parser("firewall", help="generate/apply hardened nftables ruleset")
    f.add_argument("--tcp", type=int, nargs="*", default=[22], help="inbound TCP ports to allow")
    f.add_argument("--udp", type=int, nargs="*", default=[])
    f.add_argument("--trusted", nargs="*", default=[], help="trusted source CIDRs")
    f.add_argument("--apply", action="store_true")
    f.add_argument("--force", action="store_true")
    f.set_defaults(fn=cmd_firewall)

    d = sub.add_parser("dashboard", help="serve the web dashboard (standalone)")
    d.add_argument("--host")
    d.add_argument("--port", type=int)
    d.set_defaults(fn=cmd_dashboard)

    y = sub.add_parser("yara-scan", help="scan files/dirs (or --pid process memory) with YARA rules")
    y.add_argument("paths", nargs="+")
    y.add_argument("--rules", nargs="*", help="extra rule files/dirs")
    y.add_argument("--pid", action="store_true", help="treat targets as PIDs and scan memory (root)")
    y.add_argument("--quarantine", action="store_true", help="move matching files to quarantine")
    y.set_defaults(fn=cmd_yara)

    ap = sub.add_parser("app", help="open the dashboard in a desktop window")
    ap.add_argument("--browser", action="store_true", help="use a browser window instead of the native one")
    ap.set_defaults(fn=cmd_app)

    al = sub.add_parser("alerts", help="show recent alerts")
    al.add_argument("-n", type=int, default=50)
    al.set_defaults(fn=cmd_alerts)

    args = p.parse_args(argv)
    _setup_logging(args.verbose)
    if args.cmd == "app":  # GUI reads the system config itself; must not need root
        return args.fn(None, args)
    if args.config is None and os.geteuid() == 0 and os.path.exists(SYSTEM_CONFIG):
        args.config = SYSTEM_CONFIG  # root uses the service's config and state by default
    cfg = load_config(args.config)
    return args.fn(cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
