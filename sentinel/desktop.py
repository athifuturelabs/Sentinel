"""Sentinel desktop app: the dashboard in a native window.

Uses GTK 3 + WebKit2GTK 4.1 (or GTK 4 + WebKitGTK 6.0) through PyGObject.
Falls back to a browser in app mode when neither is installed.
The window signs in automatically when the user can read the dashboard token
(members of the `sentinel` group); otherwise the page asks for the token.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import webbrowser
from pathlib import Path

import yaml

APP_ID = "io.github.athifuturelabs.Sentinel"
SYSTEM_CONFIG = "/etc/sentinel/config.yaml"
TOKEN_CANDIDATES = ["/var/lib/sentinel/dashboard_token", os.path.expanduser("~/.sentinel/dashboard_token")]


def _read_yaml(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError):
        return {}


def resolve_target(config_path: str | None = None) -> tuple[str, int, str | None, str]:
    """Return (host, port, token or None, hint) for the running dashboard."""
    cfg = _read_yaml(config_path or SYSTEM_CONFIG)
    dash = cfg.get("dashboard") or {}
    host = str(dash.get("host") or "127.0.0.1")
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    port = int(dash.get("port") or 8765)
    if dash.get("token"):
        return host, port, str(dash["token"]), ""
    candidates = list(TOKEN_CANDIDATES)
    if cfg.get("state_dir"):
        candidates.insert(0, os.path.join(os.path.expanduser(cfg["state_dir"]), "dashboard_token"))
    denied = False
    for path in candidates:
        try:
            return host, port, Path(path).read_text().strip(), ""
        except PermissionError:
            denied = True
        except OSError:
            continue
    hint = ("Your account can't read the dashboard token. Run: sudo usermod -aG sentinel $USER "
            "then log out and back in." if denied else "")
    return host, port, None, hint


def dashboard_url(host: str, port: int, token: str | None) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"http://{h}:{port}/" + (f"#token={token}" if token else "")


def is_up(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


WAITING_PAGE = """<!doctype html><html><head><meta charset="utf-8"><style>
:root{{--bg:#f4f5f7;--fg:#16181d;--mu:#6a7180;--line:#e3e5e9;--panel:#fff;--accent:#2f6fde}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0c0e12;--fg:#e6e8ec;--mu:#8b93a1;--line:#252a33;--panel:#14171d;--accent:#5b93f5}}}}
html,body{{margin:0;height:100%;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,sans-serif}}
.c{{height:100%;display:grid;place-items:center;padding:24px;box-sizing:border-box}}
.card{{max-width:520px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px}}
h1{{font-size:19px;margin:0 0 8px}} p{{color:var(--mu);margin:0 0 14px}}
code{{display:block;font:13px ui-monospace,monospace;background:var(--bg);border:1px solid var(--line);
border-radius:8px;padding:10px 12px;color:var(--fg);user-select:all}}
.s{{display:flex;align-items:center;gap:10px;margin-top:18px;color:var(--mu);font-size:13px}}
.d{{width:10px;height:10px;border-radius:50%;background:var(--accent);animation:p 1.2s infinite}}
@keyframes p{{50%{{opacity:.25}}}}
</style></head><body><div class="c"><div class="card">
<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#5b93f5" stroke-width="2" stroke-linecap="round"
stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z"/></svg>
<h1>The Sentinel service isn't running</h1>
<p>The dashboard is served by the background service on {where}. Start it with:</p>
<code>sudo systemctl enable --now sentinel</code>
<div class="s"><span class="d"></span>Waiting for the service; this window connects automatically.</div>
</div></div></body></html>"""


# ---------------------------------------------------------------- native window
def _load_gtk():
    import gi
    for gtk, wk_ns, wk in (("3.0", "WebKit2", "4.1"), ("4.0", "WebKit", "6.0"), ("3.0", "WebKit2", "4.0")):
        try:
            gi.require_version("Gtk", gtk)
            gi.require_version(wk_ns, wk)
            from gi.repository import GLib, Gtk  # noqa: F401
            webkit = __import__("gi.repository." + wk_ns, fromlist=[wk_ns])
            return gtk, Gtk, GLib, webkit
        except (ValueError, ImportError):
            continue
    raise ImportError("no GTK/WebKit combination available")


def run_native(host: str, port: int, token: str | None, hint: str) -> int:
    gtk_ver, Gtk, GLib, WebKit = _load_gtk()
    gtk4 = gtk_ver.startswith("4")
    GLib.set_prgname(APP_ID)       # matches the .desktop file, so Wayland shows the right icon
    GLib.set_application_name("Sentinel")
    url = dashboard_url(host, port, token)
    origin = f"http://{host}:{port}" if ":" not in host else f"http://[{host}]:{port}"

    app = Gtk.Application(application_id=APP_ID)
    state = {"window": None, "view": None, "waiting": False}

    def open_external(uri: str) -> None:
        try:
            subprocess.Popen(["xdg-open", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass

    def on_decide_policy(view, decision, decision_type):
        # Keep the window on the dashboard; send any other link to the default browser.
        if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
            req = decision.get_navigation_action().get_request()
            uri = req.get_uri() or ""
            if uri.startswith(origin) or uri.startswith("about:") or uri.startswith("data:"):
                return False
            decision.ignore()
            open_external(uri)
            return True
        if decision_type == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION:
            decision.ignore()
            open_external(decision.get_navigation_action().get_request().get_uri())
            return True
        return False

    def show_dashboard() -> None:
        state["waiting"] = False
        state["view"].load_uri(url)

    def poll_service() -> bool:
        if not state["waiting"]:
            return False
        if is_up(host, port):
            show_dashboard()
            return False
        return True

    def show_waiting() -> None:
        state["waiting"] = True
        state["view"].load_html(WAITING_PAGE.format(where=f"{host}:{port}"), "about:blank")
        GLib.timeout_add_seconds(2, poll_service)

    def on_load_failed(view, event, failing_uri, error):
        if failing_uri.startswith(origin):
            show_waiting()
            return True
        return False

    def on_activate(application):
        if state["window"]:
            state["window"].present()
            return
        win = Gtk.ApplicationWindow(application=application, title="Sentinel")
        win.set_default_size(1380, 900)
        if not gtk4:
            win.set_icon_name(APP_ID)
        view = WebKit.WebView()
        settings = view.get_settings()
        settings.set_enable_developer_extras(False)
        settings.set_javascript_can_open_windows_automatically(False)
        view.connect("decide-policy", on_decide_policy)
        view.connect("load-failed", on_load_failed)
        if gtk4:
            win.set_child(view)
        else:
            win.add(view)
        state.update(window=win, view=view)

        def on_key(_w, event):
            from gi.repository import Gdk
            ctrl = event.state & Gdk.ModifierType.CONTROL_MASK
            if ctrl and event.keyval in (Gdk.KEY_r, Gdk.KEY_R) or event.keyval == Gdk.KEY_F5:
                view.reload()
                return True
            if ctrl and event.keyval in (Gdk.KEY_q, Gdk.KEY_Q, Gdk.KEY_w, Gdk.KEY_W):
                win.close()
                return True
            if ctrl and event.keyval in (Gdk.KEY_plus, Gdk.KEY_equal):
                view.set_zoom_level(min(view.get_zoom_level() + 0.1, 2.0))
            elif ctrl and event.keyval == Gdk.KEY_minus:
                view.set_zoom_level(max(view.get_zoom_level() - 0.1, 0.5))
            elif ctrl and event.keyval == Gdk.KEY_0:
                view.set_zoom_level(1.0)
            return False

        if not gtk4:
            win.connect("key-press-event", on_key)
        if is_up(host, port):
            show_dashboard()
        else:
            show_waiting()
        if gtk4:
            win.present()
        else:
            win.show_all()
        if hint:
            print("sentinel: " + hint, file=sys.stderr)

    app.connect("activate", on_activate)
    return app.run([sys.argv[0]])


# ---------------------------------------------------------------- fallback
def run_browser(host: str, port: int, token: str | None) -> int:
    url = dashboard_url(host, port, token)
    for exe in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge",
                "brave-browser"):
        path = shutil.which(exe)
        if path:
            subprocess.Popen([path, f"--app={url}", f"--class={APP_ID}"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return 0
    webbrowser.open(url)
    return 0


def main(config_path: str | None = None, force_browser: bool = False) -> int:
    host, port, token, hint = resolve_target(config_path)
    if not force_browser:
        try:
            return run_native(host, port, token, hint)
        except ImportError as e:
            print(f"sentinel: native window unavailable ({e}); opening in browser. "
                  "Install python3-gi gir1.2-webkit2-4.1 for the desktop app.", file=sys.stderr)
    if hint:
        print("sentinel: " + hint, file=sys.stderr)
    return run_browser(host, port, token)


if __name__ == "__main__":
    raise SystemExit(main())
