"""Web dashboard: token-protected JSON API + single-page UI (stdlib only).

Works standalone (`sentinel dashboard`) or inside the engine (`sentinel run --dashboard`).
All state is read from files in state_dir, so both modes see the same data.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from sentinel.response import Responder

log = logging.getLogger("sentinel.dashboard")
INDEX = Path(__file__).parent / "web" / "index.html"
MAX_BODY = 64 * 1024


def load_token(cfg: dict) -> str:
    tok = cfg["dashboard"].get("token")
    if tok:
        return str(tok)
    path = Path(cfg["state_dir"]) / "dashboard_token"
    try:
        return path.read_text().strip()
    except OSError:
        tok = secrets.token_urlsafe(24)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w") as fh:
            fh.write(tok)
        os.chmod(path, 0o640)  # owner + service group (`sentinel` when installed from the .deb)
        return tok


def tail_jsonl(path: str, limit: int, max_bytes: int = 4 * 1024 * 1024) -> list[dict]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read()
    except OSError:
        return []
    lines = data.splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # first line is probably partial
    out = []
    for raw in lines[-limit:]:
        try:
            out.append(json.loads(raw))
        except ValueError:
            continue
    return out


class DashboardState:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.state_dir = Path(cfg["state_dir"])
        self.token = load_token(cfg)
        self.responder = Responder({**cfg["response"], "enabled": True}, cfg["state_dir"])
        self.audit_cache: dict[str, Any] | None = None
        self.audit_lock = threading.Lock()
        self.yara_lock = threading.Lock()

    def status(self) -> dict[str, Any]:
        try:
            st = json.loads((self.state_dir / "status.json").read_text())
            st["engine_running"] = time.time() - st.get("heartbeat", 0) < 90
        except (OSError, ValueError):
            st = {"engine_running": False}
        r = self.cfg["response"]
        st.setdefault("response_mode", "off" if not r["enabled"] else ("dry-run" if r["dry_run"] else "armed"))
        st["blocked"] = len(self.responder.list_blocks())
        st["now"] = time.time()
        if self.audit_cache:
            st["audit_score"] = self.audit_cache["score"]
        return st

    def alerts(self, limit: int) -> list[dict]:
        return tail_jsonl(self.cfg["alerts"]["jsonl_path"], limit)

    def blocks(self) -> list[dict]:
        return [{"ip": ip, "expires": exp} for ip, exp in sorted(self.responder.list_blocks().items())]

    def run_audit(self) -> dict[str, Any]:
        from sentinel.audit import run_audit, score
        with self.audit_lock:
            f = run_audit()
            self.audit_cache = {"score": score(f), "time": time.time(), "findings": [x.__dict__ for x in f]}
            return self.audit_cache

    def yara_scan(self, path: str) -> dict[str, Any]:
        from sentinel.yarascan import YaraScanner
        ycfg = self.cfg["monitors"]["yara"]
        if not os.path.exists(path):
            return {"error": "path does not exist"}
        with self.yara_lock:
            sc = YaraScanner(ycfg.get("rule_dirs", []), ycfg.get("include_bundled", True),
                             ycfg.get("max_file_mb", 64), ycfg.get("exclude", []))
            files, matches, t0 = 0, [], time.time()
            for p in sc.iter_files(path):
                files += 1
                matches += [m.__dict__ for m in sc.scan_file(p)]
                if files >= 20000 or time.time() - t0 > 120:
                    break
            return {"path": path, "files": files, "matches": matches, "seconds": round(time.time() - t0, 1)}


def make_handler(state: DashboardState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Sentinel"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.debug("%s - %s", self.address_string(), fmt % args)

        def _headers(self, code: int, ctype: str, length: int) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()

        def _json(self, obj: Any, code: int = 200) -> None:
            body = json.dumps(obj, default=str).encode()
            self._headers(code, "application/json", len(body))
            self.wfile.write(body)

        def _authorized(self) -> bool:
            # Header-only token: browsers can't attach it cross-site, which blocks CSRF and DNS rebinding.
            given = self.headers.get("X-Sentinel-Token", "")
            return hmac.compare_digest(given.encode(), state.token.encode())

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                body = INDEX.read_bytes()
                self._headers(200, "text/html; charset=utf-8", len(body))
                self.wfile.write(body)
                return
            if not url.path.startswith("/api/"):
                return self._json({"error": "not found"}, 404)
            if not self._authorized():
                return self._json({"error": "unauthorized"}, 401)
            q = parse_qs(url.query)
            if url.path == "/api/status":
                return self._json(state.status())
            if url.path == "/api/alerts":
                limit = max(1, min(int(q.get("limit", ["1000"])[0]), 10000))
                return self._json(state.alerts(limit))
            if url.path == "/api/blocks":
                return self._json(state.blocks())
            if url.path == "/api/audit":
                return self._json(state.audit_cache or {})
            return self._json({"error": "not found"}, 404)

        def do_POST(self):
            url = urlparse(self.path)
            if not self._authorized():
                return self._json({"error": "unauthorized"}, 401)
            try:
                body = self._body()
            except ValueError as e:
                return self._json({"error": str(e)}, 400)
            r = state.responder
            if url.path == "/api/block":
                ip = str(body.get("ip", "")).strip()
                ttl = int(body.get("ttl") or 0)
                if r.is_whitelisted(ip):
                    return self._json({"ok": False, "error": "invalid or whitelisted IP"}, 400)
                ok = r.block_ip(ip, reason="dashboard", ttl=ttl)
                return self._json({"ok": ok, "dry_run": r.dry_run})
            if url.path == "/api/unblock":
                return self._json({"ok": r.unblock_ip(str(body.get("ip", "")).strip()), "dry_run": r.dry_run})
            if url.path == "/api/audit":
                return self._json(state.run_audit())
            if url.path == "/api/yara-scan":
                try:
                    return self._json(state.yara_scan(str(body.get("path", ""))))
                except RuntimeError as e:
                    return self._json({"error": str(e)}, 400)
            return self._json({"error": "not found"}, 404)

    return Handler


def serve(cfg: dict, stop: threading.Event | None = None) -> None:
    state = DashboardState(cfg)
    host, port = cfg["dashboard"]["host"], int(cfg["dashboard"]["port"])
    try:
        httpd = ThreadingHTTPServer((host, port), make_handler(state))
    except OSError as e:
        log.error("dashboard: cannot listen on %s:%d (%s) - is another Sentinel running? "
                  "Change dashboard.port in the config.", host, port, e.strerror or e)
        return
    httpd.daemon_threads = True
    shown = "localhost" if host in ("127.0.0.1", "::1") else host
    if cfg["dashboard"].get("token"):
        log.info("dashboard: http://%s:%d/ (token from config)", shown, port)
    else:  # never write the token itself to logs/journal
        log.info("dashboard: http://%s:%d/  token: %s", shown, port,
                 Path(cfg["state_dir"]) / "dashboard_token")
    if host not in ("127.0.0.1", "::1", "localhost"):
        log.warning("dashboard bound to %s without TLS - prefer 127.0.0.1 + SSH tunnel", host)
    if stop is None:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        return
    t = threading.Thread(target=httpd.serve_forever, name="dashboard", daemon=True)
    t.start()
    stop.wait()
    httpd.shutdown()
