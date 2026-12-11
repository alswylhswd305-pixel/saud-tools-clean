# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_tools_app.py -- "SAUD Hub Tools": the engineering-manager window of the hub (tool inventory by area, permission levels,
freeze diagnosis, fix memory).  A SEPARATE program on its own port and token, so it touches no existing hub file and cannot
disturb a running hub session.  It starts no game and changes no file of a build; it reads hub_cache and writes only to hub_cache.

  START_TOOLS.bat   or   python hub_tools_app.py [--game KEY|TITLE_ID] [--no-window] [--port N]
"""
import argparse, json, os, secrets, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_core as HC  # noqa: E402
import hub_levels as HL  # noqa: E402
import hub_memory as MEM  # noqa: E402
import hub_pipeline as PIPE  # noqa: E402
import hub_toolbox as TB  # noqa: E402

UI = os.path.join(HERE, "hub_tools_ui.html")


class ToolsApp:
    def __init__(self, game=""):
        self.hc = HC.cfg_paths()
        HL.attach(HC)
        self.token = secrets.token_urlsafe(18)
        self.game_key = game

    def game(self):
        games = HC.discover(self.hc)
        key = self.game_key or (HC.rj(os.path.join(self.hc["cache"], "hub_state.json"), {}) or {}).get("game") or ""
        try:
            return HC.get_game(key, games, self.hc) if key else {}
        except Exception:
            return {}

    def handle(self, method, path, q, body):
        g = self.game()
        if path == "/api/toolbox":
            r = TB.toolbox_for(g, self.hc, HC, refresh=q.get("refresh", ["0"])[0] == "1")
            r["game_name"] = g.get("title") or g.get("key") or ""
            return r
        if path == "/api/tool":
            return TB.tool_info(q.get("id", [""])[0], self.hc, HC)
        if path == "/api/memory":
            if q.get("refresh", ["0"])[0] == "1":
                MEM.build(HC, self.hc["cache"], log=lambda *a: None)
            return MEM.ask(q.get("q", [""])[0], HC, self.hc["cache"], g.get("title_id", ""), int(q.get("limit", ["8"])[0]))
        if path == "/api/tool_action" and method == "POST":
            act = body.get("action")
            if act == "folder":
                return TB.open_folder(body.get("id", ""), self.hc, HC)
            if act == "launch":
                return TB.launch(body.get("id", ""), self.hc, HC)
            raise ValueError("unknown action")
        if path == "/api/diagnose" and method == "POST":
            return PIPE.diagnose_run(self.hc, HC, g, body.get("tag", ""), body.get("rpcs3_log", ""))
        raise KeyError(path)


def make_handler(app):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, ctype="application/json; charset=utf-8"):
            data = obj.encode("utf-8") if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _go(self, method):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            tok = self.headers.get("X-FCG-Token", "") or (q.get("t") or [""])[0]
            if not secrets.compare_digest(tok, app.token):
                return self._send(403, {"error": "bad token"})
            if method == "GET" and u.path == "/":
                html = open(UI, encoding="utf-8").read().replace("/*@@BOOT@@*/", "window.FCG_TOKEN=" + json.dumps(app.token) + ";")
                return self._send(200, html, "text/html; charset=utf-8")
            try:
                body = {}
                if method == "POST":
                    n = int(self.headers.get("Content-Length", "0") or 0)
                    body = json.loads(self.rfile.read(n) or b"{}")
                return self._send(200, app.handle(method, u.path, q, body))
            except HL.LevelRefused as e:
                return self._send(403, {"error": str(e), "refused": True})
            except KeyError as e:
                return self._send(404, {"error": "not found: %s" % e})
            except Exception as e:
                return self._send(400, {"error": str(e)})

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")
    return H


def edge_path():
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.isfile(p):
            return p
    return ""


def open_window(url, cache):
    e = edge_path()
    if not e:
        import webbrowser
        webbrowser.open(url)
        return
    prof = os.path.join(os.environ.get("LOCALAPPDATA") or cache, "SAUD", "SaudHub", "tools-profile")
    os.makedirs(prof, exist_ok=True)
    subprocess.Popen([e, "--app=" + url, "--user-data-dir=" + prof, "--no-first-run", "--no-default-browser-check", "--disable-sync",
                      "--disable-features=Translate,TranslateUI", "--window-position=0,0", "--window-size=1900,1060", "--start-maximized"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--game", default=""); ap.add_argument("--no-window", action="store_true"); ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--open", default="", help="areas to open at start, e.g. Diagnose,Manager")
    a = ap.parse_args(argv)
    app = ToolsApp(a.game)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(app))
    url = "http://127.0.0.1:%d/?t=%s" % (srv.server_address[1], app.token)
    if a.open:
        url += "&open=" + urllib.parse.quote(a.open)
    print(url, flush=True)
    if not a.no_window:
        threading.Timer(0.5, open_window, (url, app.hc["cache"])).start()
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
