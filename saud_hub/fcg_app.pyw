# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
"""fcg_app.pyw (SAUD Hub copy) -- SAUD Hub: one window for every game: function map (First Connection Game),
original vs converted coverage, file open / drag-and-drop, Part Switch, AutoConverter launch, history.
Start: START_HUB.bat (or: pythonw fcg_app.pyw [--game KEY]). Command line for AI agents: saud_hub.py.
Based on First Connection Game (the window of the function map).

  pythonw fcg_app.pyw [--config FILE]        open the map in its own window (Edge/Chrome app window, no tabs)
  python  fcg_app.pyw --demo                 build the synthetic demo workspace and open it
  python  fcg_app.pyw --no-window            only print the local address (open it in any browser)
  python  fcg_app.pyw --shortcut             put a "First Connection Game" shortcut on the desktop
  python  fcg_app.pyw --export-static OUT.html [--with-code]
                                             one read-only HTML snapshot of the map (names, colours, reasons; the lifted
                                             C is left out unless --with-code: never publish lifted game code)

How it works: a small local web server (Python standard library only, bound to 127.0.0.1, random port, a random token
on every request) serves fcg_ui.html and the map from fcg_engine.py. The window is Microsoft Edge (on every Windows 10/11)
started in --app mode with its own profile, so it looks and closes like a normal program; when the window closes,
the server stops. No install, no internet: the optional "Ask local AI" button only talks to Ollama on this PC.
"""
import argparse, gzip, json, os, secrets, subprocess, sys, tempfile, threading, time, traceback, urllib.parse, urllib.request, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fcg_engine as F  # noqa: E402
import fcg_partswitch as PS  # noqa: E402  [partswitch] switch off one part at a time
import hub_core as HC  # noqa: E402  [hub] games, coverage, detection, history, tools index
import game_scanner as GS  # noqa: E402  [picker] finds every PS3 game on this PC (PARAM.SFO), names them
import hub_unified as HU  # noqa: E402  [sword] Run All, Live panel, Play, Hermes (Local AI) status, Live Game
import hub_zword as HZ  # noqa: E402
import hub_usersettings as US  # noqa: E402  [settings_clean] user Settings panel  [zword] run Zword on the game's ELF copy, import results, per-function info

UI = os.path.join(HERE, "fcg_ui.html")
LOG = os.path.join(HERE, "hub_app.log")



def _setup_log():
    if sys.stdout is None or sys.stderr is None:            # pythonw: no console
        try:
            f = open(LOG, "a", encoding="utf-8", buffering=1)
        except OSError:
            f = open(os.path.join(tempfile.gettempdir(), "fcg_app.log"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = f


def log(*a):
    try:
        print(time.strftime("%H:%M:%S"), *a, flush=True)
    except Exception:
        pass


class FuncmapRunner:
    """[unified 2026-12-11] runs `hub_funcmap.py run --game KEY` as a separate background process (never blocks the UI).
    Writes only hub_cache/<key>/funcmap_result.json (+ funcmap_run.log). One run per game at a time."""
    def __init__(self):
        self.jobs = {}; self.lock = threading.Lock()

    def _py(self):
        exe = sys.executable or "python"
        d, b = os.path.split(exe)
        if b.lower() == "pythonw.exe" and os.path.isfile(os.path.join(d, "python.exe")):
            exe = os.path.join(d, "python.exe")
        return exe

    def start(self, g, hc, force=False):
        import hub_funcmap as FM
        with self.lock:
            j = self.jobs.get(g["key"])
            if j and j["proc"].poll() is None:
                return dict(self.status(g["key"]), note="already running")
            rs = FM.resolve_result(g, hc)
            if rs["how"] != "missing" and not force:
                return {"ok": False, "state": "has_map", "resolved": rs["how"], "map_key": rs["key"],
                        "note": "this game already has a verified funcmap (%s); send force=true to rebuild it" % rs["key"]}
            d = os.path.join(hc["cache"], g["key"]); os.makedirs(d, exist_ok=True)
            lp = os.path.join(d, "funcmap_run.log")
            lf = open(lp, "a", encoding="utf-8")
            lf.write("\n=== %s run --game %s ===\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), g["key"])); lf.flush()
            flags = 0x08000000 if os.name == "nt" else 0                 # CREATE_NO_WINDOW
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            pr = subprocess.Popen([self._py(), os.path.join(HERE, "hub_funcmap.py"), "run", "--game", g["key"], "--json"],
                                  cwd=HERE, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, creationflags=flags, env=env)
            self.jobs[g["key"]] = {"proc": pr, "start": time.time(), "log": lp, "file": lf}
            log("[funcmap run] started pid", pr.pid, "for", g["key"])
            return dict(self.status(g["key"]), ok=True)

    def status(self, key):
        j = self.jobs.get(key)
        if not j:
            return {"state": "idle", "game": key}
        rc = j["proc"].poll()
        if rc is not None and not j["file"].closed:
            j["file"].close()
        tail = ""
        try:
            with open(j["log"], encoding="utf-8", errors="replace") as f:
                tail = f.read()[-600:]
        except OSError:
            pass
        return {"state": "running" if rc is None else ("done" if rc == 0 else "failed"), "game": key, "pid": j["proc"].pid,
                "rc": rc, "seconds": round(time.time() - j["start"], 1), "log": j["log"], "tail": tail}


FMRUN = FuncmapRunner()


class App:
    def __init__(self, config=None, game=None):
        self.hc = HC.cfg_paths()
        self.games = HC.discover(self.hc)
        HU.set_extra_exe_names(self.games)               # [lock] per-game exe_names from the registry
        self.game = None
        if not config:                                   # [hub] pick the game: --game, last used, first found [generic]
            key = game or HC.default_game_key(self.hc, self.games)
            try:
                self.game = HC.get_game(key, self.games)
            except KeyError:
                self.game = self.games[0] if self.games else None
            if self.game:
                config = HC.fcg_config(self.game, self.hc)
        self.cfg_path = config
        self.fm = F.FunctionMap(F.load_config(config), log=log)
        self.live = {"file": "", "since": 0}
        self._cov = {}
        self._pick_lock = threading.Lock()
        self.token = os.environ.get("SAUD_HUB_FIXED_TOKEN") or secrets.token_urlsafe(18)  # [live side 2026-12-11] keep open side windows valid across a server restart
        self.error = ""
        self.building = False
        self.last_ping = time.time()
        self.pinged = False
        self._map_cache = None
        # [partswitch] the Part Switch panel (fcg_partswitch.py); profile from fcg_config.json "partswitch_profile"
        self.ps = self._make_ps()

    # ---- [hub] ------------------------------------------------------------------------------------------------------
    def _make_ps(self):
        p = (self.fm.cfg or {}).get("partswitch_profile") or ""
        if self.game is None and not p:
            p = PS.DEFAULT_PROFILE                       # plain FCG config: old behaviour
        return PS.Controller(p, log=log) if p and os.path.isfile(p) else None

    def _ps(self):
        if self.ps is None:
            st = {}
            try:
                st = HC.profile_status(self.game, self.hc).get("partswitch", {}) if self.game else {}
            except Exception:
                pass
            raise RuntimeError("Part Switch: not configured for this game. It only lists kill switches that really exist in the code; "
                               + ("a template is ready at %s - " % st["template"] if st.get("template") else "")
                               + "fill it in and save it as partswitch_profiles/<TITLE_ID>.json to enable it.")
        return self.ps

    def switch(self, key):
        if self.building:
            raise RuntimeError("the map is still building; try again in a moment")
        g = HC.get_game(key, HC.discover(self.hc))
        self.games = HC.discover(self.hc)
        HU.set_extra_exe_names(self.games)
        self.game = g
        self.cfg_path = HC.fcg_config(g, self.hc)
        self.fm = F.FunctionMap(F.load_config(self.cfg_path), log=log)
        self._map_cache = None
        self.ps = self._make_ps()
        self.live = {"file": "", "since": 0}
        HC.wj(os.path.join(self.hc["cache"], "hub_state.json"), {"game": g["key"]})
        try:
            US.remember(g.get("title_id") or g["key"], g.get("title") or g.get("label") or g["key"], g.get("title_id") or "", "title")
        except Exception:
            pass
        self.build_async()
        return {"ok": True, "game": g}

    # ---- [zword] ----------------------------------------------------------------------------------------------------
    def zw_db(self):
        """The Hub's OWN index.db copy (hub_cache\\<game>\\index.db). Zword tables are never written to any file outside this folder."""
        db = self.fm.cfg["index_db"]
        if not HZ._inside(db, self.hc["cache"]):
            raise RuntimeError("refused: this index.db is outside the Hub's cache folder (%s); Zword tables are only written to the Hub's own copy" % os.path.basename(db))
        return db

    def zw_need_game(self):
        if not self.game:
            raise RuntimeError("no game selected")
        return self.game

    def zw_info(self):
        g = self.zw_need_game()
        return HZ.info(g, self.hc, self.zw_db(), self.hc["cache"])

    def zw_run(self, body):
        g = self.zw_need_game()
        if self.building:
            raise RuntimeError("the map is still building; try again in a moment")
        return HZ.start(g, self.hc, self.zw_db(), self.hc["cache"], budget=body.get("budget"))

    # ---- [sword] ---------------------------------------------------------------------------------------------------
    def recount(self, key=None):
        """Recompute the colour counts without a page reload: funcmap summary + coverage (fresh) + map counts."""
        import hub_funcmap as FM
        g = HC.get_game(key or (self.game or {}).get("key"), self.games)
        self._cov.pop(g["key"], None)
        cov = self.coverage(g["key"], refresh=True)
        fo = FM.overlay(g, self.hc, 0) if self.game and g["key"] == self.game["key"] else {"available": False}
        counts = None
        if fo.get("available"):
            sm = fo.get("summary") or {}
            counts = {"green": sm.get("green"), "yellow": sm.get("yellow"), "red": sm.get("red"), "data": fo.get("not_code"), "total": sm.get("total"),
                      "source": "funcmap " + str(sm.get("version") or "") + " " + str(fo.get("ts") or "")}
        elif self.fm.built:
            counts = dict(self.fm.counts()); counts["source"] = "map engine"
        return {"ok": True, "game": g["key"], "counts": counts, "ts": HU.now(),
                "coverage": {k: v for k, v in cov.items() if k not in ("rows", "extra")}}

    def game_info(self):
        g = self.game
        try:
            prof = HC.profile_status(g, self.hc) if g else {}  # [generic] configured / not configured (+ template in hub_cache)
        except Exception as e:
            prof = {"error": str(e)}
        return {"game": g, "games": [{"key": x["key"], "label": x["label"], "title_id": x["title_id"], "kind": x["kind"]} for x in self.games],
                "partswitch": bool(self.ps), "autoconverter": HC.autoconverter_entry(self.hc), "profiles": prof}

    def coverage(self, key, refresh=False):
        g = HC.get_game(key or (self.game or {}).get("key"), self.games)
        if refresh or g["key"] not in self._cov:
            self._cov[g["key"]] = HC.coverage(g, self.hc, log=log)
        return self._cov[g["key"]]

    def funcs(self, q):
        cov = self.coverage(q.get("game", [""])[0])
        st = q.get("status", ["all"])[0]; s = q.get("q", [""])[0].strip().lower().replace("func_", "0x")
        off = int(q.get("offset", ["0"])[0] or 0); lim = min(500, int(q.get("limit", ["200"])[0] or 200))
        rows = cov["rows"]
        if st == "ran":
            rows = [r for r in rows if r["ran"]]
        elif st != "all":
            rows = [r for r in rows if r["status"] == st]
        if s:
            rows = [r for r in rows if s in r["addr"].lower() or s in r["file"].lower()]
        return {"total": len(rows), "offset": off, "rows": rows[off:off + lim]}

    def pick(self, kind, name=""):
        """A real Windows file/folder dialog (the browser cannot give real paths).
        [hub gap 5] kind dropfile / dropdir: something named `name` was dropped on the window; the dialog starts in the
        folder that holds that name (HC.drop_guess_dirs) with the name filled in, so one click gives its real path."""
        with self._pick_lock:
            import tkinter as tk
            from tkinter import filedialog
            root = tk.Tk(); root.withdraw(); root.attributes("-topmost", True)
            try:
                if kind in ("dropfile", "dropdir"):
                    dirs = HC.drop_guess_dirs(name, self.hc, games=self.games)
                    start = dirs[0] if dirs else os.path.join(os.path.expanduser("~"), "Downloads")
                    if kind == "dropfile":
                        p = filedialog.askopenfilename(parent=root, initialdir=start, initialfile=name,
                                                       title="You dropped %s: press Open so the hub gets its real path" % name)
                    else:
                        p = filedialog.askdirectory(parent=root, initialdir=start, mustexist=True,
                                                    title="You dropped the folder %s: choose it here so the hub gets its real path" % name)
                elif kind == "file":
                    p = filedialog.askopenfilename(parent=root, title="Open an original or converted game file (EBOOT.BIN, EBOOT.elf, PARAM.SFO, functions.json, ppu_recomp_*.cpp)")
                elif kind == "image":
                    p = filedialog.askopenfilename(parent=root, title="Bug screenshot", filetypes=[("Pictures", "*.png;*.jpg;*.jpeg;*.bmp"), ("All", "*.*")])
                elif kind == "ps3":                      # [generic] Add PS3 game: a folder first; cancel it to pick an ISO/PKG/PARAM.SFO
                    p = filedialog.askdirectory(parent=root, mustexist=True, title="Add PS3 game: choose a PS3 game folder or a converter output folder (Cancel = pick an ISO / PKG / PARAM.SFO file)")
                    if not p:
                        p = filedialog.askopenfilename(parent=root, title="Add PS3 game: choose an .iso, .pkg or PARAM.SFO",
                                                       filetypes=[("PS3 game", "*.iso;*.pkg;PARAM.SFO"), ("All", "*.*")])
                elif kind == "gamefolder":               # [settings_clean] Settings panel: where converted games are saved
                    p = filedialog.askdirectory(parent=root, mustexist=True, title="Settings: folder where converted games are saved")
                elif kind == "hits":
                    p = filedialog.askopenfilename(parent=root, title="Per-function hits file (saud_func_hits.txt)")
                else:
                    p = filedialog.askdirectory(parent=root, title={"game": "Choose a converter output folder (has out\\EBOOT.functions.json)",
                                                                     "run": "Choose the run folder of the screenshot"}.get(kind, "Choose a game folder (PS3_GAME or converter output)"))
            finally:
                root.destroy()
            return os.path.normpath(p) if p else ""

    # ---- [picker] game picker in the top bar ------------------------------------------------------------------------
    def scan_games(self, refresh=False):
        """Every PS3 game found on this PC (name + TITLE_ID from PARAM.SFO), merged with the games that have converter data."""
        roots = [tuple(x) for x in self.hc["scan_roots"]] if self.hc.get("scan_roots") is not None else None
        r = GS.list_games(HC.discover(self.hc), self.hc["cache"], roots=roots, refresh=refresh)
        try:                                             # [generic] originals added with "Add PS3 game" are listed too
            have = {x["title_id"] for x in r["games"]}
            for o in HC.load_registry(self.hc)["originals"]:
                if o.get("title_id") and o["title_id"] not in have:
                    have.add(o["title_id"])
                    r["games"].append({"title_id": o["title_id"], "title": o.get("title") or o["title_id"], "has_map": False, "key": "",
                                       "category": o.get("category", ""), "where": [o.get("source_path", "")], "files": True,
                                       "registered": True, "label": "%s (%s)" % (o.get("title") or o["title_id"], o["title_id"])})
        except Exception:
            pass
        r["current"] = (self.game or {}).get("title_id", "")
        return r

    def pick_title(self, title_id):
        r = next((x for x in self.scan_games()["games"] if x["title_id"].lower() == str(title_id).lower()), None)
        if r is None:
            raise KeyError(f"no game with title id '{title_id}' was found on this PC")
        if not r["has_map"]:
            raise RuntimeError(GS.no_map_message(r))        # clear message, nothing is switched
        self.switch(r["key"])
        return {"ok": True, "key": r["key"], "title_id": r["title_id"]}

    def live_hits(self, since):
        f = self.live.get("file")
        hits = HC.read_hits(f, since) if f else {}
        rows = []
        for a, (n, t) in hits.items():
            i = self.fm.idx.get(a) if self.fm.built else None
            if i is not None:
                rows.append([i, n, t])
        return {"file": f, "exists": bool(f and os.path.isfile(f)), "hits": rows, "functions": len(hits),
                "note": "" if f else "no hits file chosen; no current build writes one (see LIVE_MODE_DESIGN.md)"}

    def build_async(self):
        if self.building:
            return
        self.building = True; self.error = ""

        def run():
            try:
                self.fm.cfg = F.load_config(self.cfg_path)
                self.fm.build()
                self._map_cache = None
                c = self.fm.counts()
                log(f"map ready: {c['total']} functions, GREEN {c['green']} YELLOW {c['yellow']} RED(real) {c['red']} DATA(harmless) {c.get('data', 0)} ({self.fm.build_secs:.1f} s)")
            except Exception:
                self.error = traceback.format_exc()
                log("build failed:\n" + self.error)
            finally:
                self.building = False
        threading.Thread(target=run, daemon=True).start()

    def status(self):
        p = dict(self.fm.progress)
        p.update(ready=self.fm.built and not self.building, building=self.building, error=self.error,
                 warnings=self.fm.warnings, paths=self.fm.paths(),
                 game=(self.game or {}).get("label", ""), game_key=(self.game or {}).get("key", ""))
        return p

    def map_bytes(self):
        if self._map_cache is None:
            self._map_cache = gzip.compress(json.dumps(self.fm.map_json(), separators=(",", ":")).encode(), 5)
        return self._map_cache

    def node_rows(self, touched):
        fm = self.fm
        rows = []
        for j in touched:
            a = fm.addrs[j]
            flags = (1 if fm.suspect[j] else 0) | (2 if fm.exact[j] else 0) | (4 if j in fm.seen else 0) \
                | (8 if fm.user.get(a) else 0) | (16 if fm.own_area[j] else 0)
            rows.append([j, fm.name[j], fm.status[j], flags])
        return rows

    def save(self, body):
        i = self._find(body.get("a"))
        touched = self.fm.save_user(i, name=body.get("name"), status=body.get("status"), explanation=body.get("explanation"),
                                    note=body.get("note"), verified=bool(body.get("verified")))
        self._map_cache = None
        return {"detail": self.fm.detail(i), "nodes": self.node_rows(touched), "counts": self.fm.counts()}

    def search(self, q):
        q = (q or "").strip().lower()
        if len(q) < 2:
            return []
        fm, out = self.fm, []
        with fm.lock:
            for i, a in enumerate(fm.addrs):
                hit = ""
                for s in fm.toc.get(a, []):
                    if q in s.lower():
                        hit = "string: " + s[:60]; break
                if not hit:
                    for n in fm.notes.get(a, []):
                        if q in n["text"].lower():
                            hit = "note: " + n["text"][:60]; break
                if not hit:
                    for e in fm.evidence.get(i, []):
                        if q in e["text"].lower():
                            hit = f"{e['kind']}: " + e["text"][:60]; break
                if not hit and fm.node_nid.get(i) is None:
                    if any(q in nm.lower() for _, nm, _ in fm._imports_called(i)):
                        hit = "calls " + ", ".join(nm for _, nm, _ in fm._imports_called(i) if q in nm.lower())[:60]
                if hit:
                    out.append({"i": i, "a": a, "n": fm.name[i], "s": fm.status[i], "hit": hit})
                    if len(out) >= 60:
                        break
        return out

    def _find(self, a):
        i = self.fm.find(str(a))
        if i is None:
            raise KeyError(f"no function at {a}")
        return i

    # ---- optional local AI (Ollama on this PC only) ----------------------------------------------------------------
    def ask_ai(self, a):
        o = self.fm.cfg.get("ollama") or {}
        if not o.get("enabled", True):
            raise RuntimeError("local AI is turned off in fcg_config.json (ollama.enabled)")
        host = (o.get("host") or "http://127.0.0.1:11434").rstrip("/")
        if urlparse(host).hostname not in ("127.0.0.1", "localhost", "::1"):
            raise RuntimeError("only an Ollama on this PC (127.0.0.1) is allowed: the map never leaves the machine")
        try:
            tags = json.load(urllib.request.urlopen(host + "/api/tags", timeout=4)).get("models", [])
        except Exception:
            raise RuntimeError(f"Ollama is not running at {host} (start it, or ignore this button: names work without it)")
        names = [m.get("name", "") for m in tags if not any(x in m.get("name", "") for x in ("embed", "-base", ":base"))]
        model = o.get("model") or next((n for pref in ("coder", "qwen", "hermes", "llama", "gemma") for n in names if pref in n), names[0] if names else "")
        if not model:
            raise RuntimeError("Ollama has no chat model installed (for example: ollama pull qwen2.5-coder:7b)")
        i = self._find(a); d = self.fm.detail(i)
        code = "\n".join(self.fm.code(i, limit=220).split("\n")[:220])
        prompt = (
            "You help port a PS3 game to PC. Below is ONE function of the game, lifted by ps3recomp from PowerPC to C++ "
            "(ctx->gpr = registers, vm_read/vm_write = guest memory, func_XXXXXXXX = other game functions, ps3_hle_call = "
            "firmware call, lv2_syscall with r11 = system call).\n"
            f"Callers: {', '.join(c['n'] for c in d['callers'][:12]) or 'none (called through a pointer)'}\n"
            f"Callees: {', '.join(c['n'] for c in d['callees'][:16]) or 'none'}\n"
            f"Firmware calls: {', '.join(d['imports_called']) or 'none'}; syscalls: {', '.join(d['syscalls']) or 'none'}\n"
            f"Strings: {', '.join(repr(s) for s in d['strings'][:6]) or 'none'}\nCurrent guess: {d['name']}\n\n{code}\n\n"
            'Answer with JSON only: {"name": "snake_case_name (max 40 chars, no address)", "explanation": "max 2 short '
            'sentences: what it does", "confidence": "low|medium|high"}')
        req = urllib.request.Request(host + "/api/generate", data=json.dumps(
            {"model": model, "prompt": prompt, "stream": False, "format": "json", "options": {"temperature": 0.2}}).encode(),
            headers={"Content-Type": "application/json"})
        raw = json.load(urllib.request.urlopen(req, timeout=float(o.get("timeout", 90)))).get("response", "")
        try:
            r = json.loads(raw)
        except ValueError:
            raise RuntimeError("the model did not answer with JSON; try again or pick another model in fcg_config.json")
        import re
        name = re.sub(r"[^A-Za-z0-9_]", "_", str(r.get("name", "")).strip())[:40].strip("_")
        return {"name": name, "explanation": str(r.get("explanation", ""))[:400], "confidence": str(r.get("confidence", "low")),
                "model": model}

    # ---- static snapshot -------------------------------------------------------------------------------------------
    def export_static(self, out, with_code=False):
        fm = self.fm
        data = {"map": fm.map_json(), "details": {}, "code": {}}
        for i, a in enumerate(fm.addrs):
            data["details"][str(a)] = fm.detail(i)
            if with_code and fm.info[i][0]:
                data["code"][str(a)] = fm.code(i, limit=400)
        html = F.read_text(UI)
        blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
        html = html.replace("/*@@BOOT@@*/", "window.FCG_STATIC=" + blob + ";")
        with open(out, "w", encoding="utf-8") as f:
            f.write(html)
        return out


def make_handler(app):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json", gz=False):
            if isinstance(body, (dict, list)):
                body = json.dumps(body, separators=(",", ":")).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if gz:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authed(self, q):
            return secrets.compare_digest(self.headers.get("X-FCG-Token", "") or (q.get("t") or [""])[0], app.token)

        def do_GET(self):
            u = urlparse(self.path); q = parse_qs(u.query)
            try:
                if u.path in ("/", "/index.html"):
                    if not self._authed(q):
                        return self._send(403, "Open the app with START_FCG.bat (the address carries a one-time key).", "text/plain")
                    html = F.read_text(UI).replace("/*@@BOOT@@*/", "window.FCG_TOKEN=" + json.dumps(app.token) + ";")
                    return self._send(200, html, "text/html")
                if not self._authed(q):
                    return self._send(403, {"error": "bad token"})
                if u.path == "/api/usersettings":        # [settings_clean]
                    return self._send(200, US.public())
                if u.path == "/api/ping":
                    app.last_ping = time.time(); app.pinged = True
                    return self._send(200, {"ok": True, "building": app.building})
                if u.path == "/api/status":
                    return self._send(200, app.status())
                if u.path == "/api/map":
                    if not app.fm.built:
                        return self._send(409, {"error": "not built yet"})
                    gz = "gzip" in self.headers.get("Accept-Encoding", "")
                    b = app.map_bytes()
                    return self._send(200, b if gz else gzip.decompress(b), gz=gz)
                if u.path == "/api/func":
                    return self._send(200, app.fm.detail(app._find(q["a"][0])))
                if u.path == "/api/code":
                    return self._send(200, {"code": app.fm.code(app._find(q["a"][0]))})
                if u.path == "/api/search":
                    return self._send(200, app.search(q.get("q", [""])[0]))
                # [funcmap] live colours from hub_funcmap's result + "what changed" timeline ---------------------
                if u.path in ("/api/funcmap/overlay", "/api/funcmap/changes", "/api/funcmap/func", "/api/funcmap/run_status", "/api/funcmap/resolve"):
                    import hub_funcmap as FM
                    if not app.game:
                        return self._send(200, {"available": False, "note": "no game selected"})
                    if u.path == "/api/funcmap/overlay":
                        return self._send(200, FM.overlay(app.game, app.hc, float(q.get("since", ["0"])[0] or 0)))
                    if u.path == "/api/funcmap/changes":
                        return self._send(200, FM.changes(app.game, app.hc))
                    if u.path == "/api/funcmap/run_status":                 # [unified 2026-12-11]
                        return self._send(200, FMRUN.status(app.game["key"]))
                    if u.path == "/api/funcmap/resolve":                    # [unified 2026-12-11] which map every game uses
                        return self._send(200, {"current": app.game["key"], "games": [dict(FM.resolve_result(x, app.hc), game=x["key"]) for x in app.games]})
                    return self._send(200, {"row": FM.func_row(app.game, int(q["a"][0], 0), app.hc)})
                # [zword] ---------------------------------------------------------------------------------------
                # [sword] ---------------------------------------------------------------------------------------
                if u.path == "/api/live/procs":
                    return self._send(200, HU.procs())
                if u.path == "/api/hermes/status":
                    return self._send(200, HU.hermes_status(app.hc))
                if u.path == "/api/runall/status":
                    return self._send(200, HU.RUNALL.status())
                if u.path == "/api/play/check":
                    g = HC.get_game(q["game"][0], app.games) if q.get("game") else app.game
                    zl = None
                    try:
                        zl = HZ.last_run(app.zw_db()) if g and app.game and g["key"] == app.game["key"] else None
                    except Exception:
                        zl = None
                    return self._send(200, HU.prelaunch(g, app.hc, zl))
                if u.path == "/api/livegame/status":
                    return self._send(200, HU.LIVEGAME.status())
                if u.path == "/api/hub/acreport":
                    g = HC.get_game(q["game"][0], app.games) if q.get("game") else app.game
                    return self._send(200, HU.ac_report(g))
                if u.path == "/api/zword/info":
                    return self._send(200, app.zw_info())
                if u.path == "/api/zword/status":
                    return self._send(200, HZ.job_for(app.zw_need_game()["key"]).status())
                if u.path == "/api/zword/overlay":
                    app.zw_need_game()
                    return self._send(200, HZ.overlay(app.zw_db(), float(q.get("since", ["0"])[0] or 0)))
                if u.path == "/api/zword/func":
                    app.zw_need_game()
                    return self._send(200, HZ.func_info(app.zw_db(), int(q["a"][0], 0)))
                # [hub] ----------------------------------------------------------------------------------------
                if u.path == "/api/hub/info":
                    return self._send(200, app.game_info())
                if u.path == "/api/hub/games":                   # [picker]
                    return self._send(200, app.scan_games(refresh=q.get("refresh", ["0"])[0] == "1"))
                if u.path == "/api/hub/coverage":
                    cov = app.coverage(q.get("game", [""])[0], refresh=q.get("refresh", ["0"])[0] == "1")
                    return self._send(200, {k: v for k, v in cov.items() if k not in ("rows", "extra")})
                if u.path == "/api/hub/funcs":
                    return self._send(200, app.funcs(q))
                if u.path == "/api/hub/tools":
                    return self._send(200, HC.find_tool(q.get("q", [""])[0], app.hc))
                if u.path == "/api/hub/live":
                    return self._send(200, app.live_hits(int(q.get("since", ["0"])[0] or 0)))
                if u.path == "/api/hub/history":
                    return self._send(200, {"game": app.game["key"], "entries": HC.history_get(app.game["key"], q["a"][0], app.hc),
                                            "file": HC.history_path(app.game["key"], app.hc)})
                # [partswitch] -------------------------------------------------------------------------------
                if u.path == "/api/ps/info":
                    try:
                        return self._send(200, app._ps().info())
                    except RuntimeError as e:
                        return self._send(409, {"error": str(e)})
                if u.path == "/api/ps/status":
                    return self._send(200, app.ps.status() if app.ps else {"state": "idle", "log": [], "result": None, "error": ""})
                if u.path == "/api/ps/result":
                    return self._send(200, app._ps().result(q.get("r", [""])[0]))
                if u.path == "/api/ps/img":
                    p = app._ps().file_path(q.get("r", [""])[0], q.get("f", [""])[0])
                    with open(p, "rb") as f:
                        return self._send(200, f.read(), "image/png")
                return self._send(404, {"error": "not found"})
            except KeyError as e:
                return self._send(404, {"error": str(e)})
            except Exception as e:
                log("GET error", self.path, traceback.format_exc())
                return self._send(500, {"error": f"{e.__class__.__name__}: {e}"})

        def do_POST(self):
            u = urlparse(self.path); q = parse_qs(u.query)
            if not self._authed(q):
                return self._send(403, {"error": "bad token"})
            try:
                n = int(self.headers.get("Content-Length", "0") or 0)
                if u.path == "/api/hub/upload":                  # [hub] a file dropped on the window (bytes, no real path)
                    if n > 256 * 1024 * 1024:
                        return self._send(413, {"error": "file too big to drop (max 256 MB); use Open file"})
                    data = self.rfile.read(n)
                    name = urllib.parse.unquote(self.headers.get("X-File-Name", "dropped.bin"))
                    p = HC.save_upload(name, data, app.hc)
                    r = HC.open_path(p, app.hc); r["dropped_name"] = name
                    return self._send(200, r)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                if u.path == "/api/funcmap/run":                 # [unified 2026-12-11] Run Function Identification (background)
                    if not app.game:
                        return self._send(400, {"error": "no game selected"})
                    return self._send(200, FMRUN.start(app.game, app.hc, force=bool(body.get("force"))))
                if u.path == "/api/func":
                    return self._send(200, app.save(body))
                if u.path == "/api/layout":
                    if body.get("hash") != app.fm.graph_hash:
                        return self._send(409, {"error": "the map changed; rebuild first"})
                    xy = body.get("xy")
                    app.fm.save_layout(xy if xy else None); app._map_cache = None
                    return self._send(200, {"ok": True})
                if u.path == "/api/rebuild":
                    app.build_async()
                    return self._send(200, {"ok": True})
                if u.path == "/api/ai":
                    return self._send(200, app.ask_ai(body.get("a")))
                # [hub] ------------------------------------------------------------------------------------------
                # [sword] ---------------------------------------------------------------------------------------
                if u.path == "/api/recount":
                    return self._send(200, app.recount(body.get("game")))
                if u.path == "/api/runall/start":
                    if not body.get("confirm"):
                        return self._send(400, {"error": "needs confirm=true"})
                    return self._send(200, HU.RUNALL.start(app, body.get("steps") or {}))
                if u.path == "/api/runall/stop":
                    HU.RUNALL.stop.set()
                    return self._send(200, HU.RUNALL.status())
                if u.path == "/api/hermes/ask":
                    ctx = body.get("context") or ""
                    if body.get("with_runall"):
                        ctx = (ctx + "\n" + json.dumps(HU.RUNALL.status().get("summary") or {}, ensure_ascii=False)).strip()
                    return self._send(200, HU.HERMES.ask(app.hc, body.get("question", "")[:4000], ctx))
                if u.path == "/api/play/launch":
                    if not body.get("confirm"):
                        return self._send(400, {"error": "needs confirm=true"})
                    g = HC.get_game(body["game"], app.games) if body.get("game") else app.game
                    return self._send(200, HU.play(g, app.hc))
                if u.path == "/api/play/release_lock":
                    return self._send(200, HU.release_lock(app.hc, HC.get_game(body["game"], app.games) if body.get("game") else app.game))
                if u.path == "/api/livegame/start":
                    if not body.get("confirm"):
                        return self._send(400, {"error": "needs confirm=true"})
                    g = HC.get_game(body["game"], app.games) if body.get("game") else app.game
                    lp = body.get("log_path") or None
                    if lp and not (os.path.isfile(lp) and lp.lower().endswith(".log")):
                        return self._send(400, {"error": "log_path must be an existing .log file"})
                    return self._send(200, HU.LIVEGAME.run(app, g, launch=bool(body.get("launch", True)), log_path=lp))
                if u.path == "/api/livegame/stop":
                    return self._send(200, HU.LIVEGAME.stop_tail())
                if u.path == "/api/zword/run":                  # [zword] runs the Zword CLI on a COPY of the ELF; never writes the game folder
                    if not body.get("confirm"):
                        return self._send(400, {"error": "needs confirm=true"})
                    return self._send(200, app.zw_run(body))
                if u.path == "/api/zword/stop":
                    return self._send(200, HZ.stop(app.zw_need_game()))
                if u.path == "/api/hub/select":
                    return self._send(200, app.switch(body.get("game", "")))
                if u.path == "/api/hub/select_title":           # [picker] by TITLE_ID; no converter data -> 400 with a clear message
                    tid = str(body.get("title_id", ""))
                    try:                                        # [settings_clean] remember every selected game, map or not
                        row = next((x for x in app.scan_games()["games"] if x["title_id"].lower() == tid.lower()), None)
                        if row:
                            US.remember(row["title_id"], row.get("title") or row.get("label") or tid, row["title_id"], "title")
                    except Exception:
                        pass
                    return self._send(200, app.pick_title(tid))
                if u.path == "/api/hub/pick":
                    return self._send(200, {"path": app.pick(body.get("kind", "file"), body.get("name", ""))})
                if u.path == "/api/hub/drop_guess":                  # [hub gap 5] folders that hold the dropped name
                    return self._send(200, {"name": body.get("name", ""), "dirs": HC.drop_guess_dirs(body.get("name", ""), app.hc, games=app.games)})
                if u.path == "/api/hub/open":
                    return self._send(200, HC.open_path(body["path"], app.hc))
                if u.path == "/api/hub/drop_folder":
                    return self._send(200, HC.open_dropped_folder(body.get("name", ""), body.get("files", []), body.get("sfo", ""), app.hc))
                if u.path == "/api/hub/add_game":
                    g = HC.add_game(body["path"], app.hc); app.games = HC.discover(app.hc); HU.set_extra_exe_names(app.games)
                    return self._send(200, {"ok": True, "game": g})
                if u.path == "/api/hub/add_ps3_game":        # [generic] folder / PARAM.SFO / ISO / PKG / converter output; no decrypt or convert
                    try:
                        r = HC.add_ps3_game(body["path"], app.hc)
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    app.games = HC.discover(app.hc); HU.set_extra_exe_names(app.games)
                    return self._send(200, r)
                if u.path == "/api/hub/autoconverter":
                    if not body.get("confirm"):
                        return self._send(400, {"error": "needs confirm=true"})
                    g = HC.get_game(body["game"], app.games) if body.get("game") else app.game
                    if body.get("title_id") and not body.get("game"):   # [generic] an original added with "Add PS3 game"
                        t = str(body["title_id"]).upper()
                        g = next((x for x in app.games if x["title_id"].upper() == t), None) or {"key": t, "title_id": t, "source_path": ""}
                    return self._send(200, US.before_convert(g, app.hc, HC.launch_autoconverter))   # [settings_clean]
                if u.path == "/api/hub/activity":
                    return self._send(200, HC.activity_for_shot(body["run_dir"], body.get("shot") or None, float(body.get("window", 30))))
                if u.path == "/api/hub/live_file":
                    app.live = {"file": body.get("file", ""), "since": 0}
                    return self._send(200, app.live_hits(0))
                if u.path == "/api/hub/history":
                    g = app.game["key"]
                    if "entries" in body:
                        return self._send(200, {"entries": HC.history_set(g, body["a"], body["entries"], app.hc)})
                    return self._send(200, {"entries": HC.history_add(g, body["a"], body.get("build"), body.get("note", ""), body.get("before", ""),
                                                                       body.get("after", ""), body.get("status", "fixed"), "Saud (hub)", app.hc)})
                # [partswitch] plan = dry run (launches nothing); analyse = compare runs that exist; run = live bisect
                if u.path == "/api/ps/plan":
                    return self._send(200, PS.plan(app._ps().profile(), body.get("parts"), body.get("secs"), body.get("at")))
                if u.path == "/api/ps/analyse":
                    return self._send(200, app._ps().start_analyse(body))
                if u.path == "/api/ps/run":
                    if not body.get("confirm"):
                        return self._send(400, {"error": "a live run needs confirm=true"})
                    try:
                        return self._send(200, app._ps().start_run(body))
                    except RuntimeError as e:
                        return self._send(409, {"error": str(e)})
                if u.path == "/api/ps/stop":
                    app._ps().stop.set()
                    return self._send(200, {"ok": True})
                if u.path == "/api/usersettings":        # [settings_clean] save the user settings
                    return self._send(200, (US.update(body.get("backup_before_convert"), body.get("game_folder")), US.public())[1])
                if u.path == "/api/quit":
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return self._send(200, {"ok": True})
                return self._send(404, {"error": "not found"})
            except (KeyError, ValueError, RuntimeError) as e:
                return self._send(400, {"error": str(e)})
            except Exception as e:
                log("POST error", self.path, traceback.format_exc())
                return self._send(500, {"error": f"{e.__class__.__name__}: {e}"})
    return H


def find_browser():
    roots = [os.environ.get(k, "") for k in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe", r"BraveSoftware\Brave-Browser\Application\brave.exe"):
        for r in roots:
            p = os.path.join(r, rel)
            if r and os.path.exists(p):
                return p
    return None


def work_area_dips():
    """Usable desktop size in device-independent pixels (what Edge's --window-size means), or None. At 300% scaling a fixed
    1680-wide window is 5040 real pixels, wider than a 4K screen: that is why the right side was off-screen."""
    try:
        import ctypes
        from ctypes import wintypes
        r = wintypes.RECT()
        if not ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0):      # SPI_GETWORKAREA
            return None
        try:
            dpi = ctypes.windll.user32.GetDpiForSystem() or 96
        except Exception:
            dpi = 96
        return max(640, (r.right - r.left) * 96 // dpi), max(480, (r.bottom - r.top) * 96 // dpi)
    except Exception:
        return None


def maximize_hub_window(title="SAUD Sword", wait=20.0):
    """Maximize the Edge app window of this hub once it exists (found by its exact title)."""
    try:
        import ctypes
        from ctypes import wintypes
        u = ctypes.windll.user32
        found = []
        cb_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def cb(h, _):
            if u.IsWindowVisible(h):
                n = u.GetWindowTextLengthW(h)
                if n:
                    b = ctypes.create_unicode_buffer(n + 1); u.GetWindowTextW(h, b, n + 1)
                    cls = ctypes.create_unicode_buffer(64); u.GetClassNameW(h, cls, 64)
                    if b.value.strip("\u202a\u202b\u202c\u202d\u202e\u200e\u200f ") == title and cls.value.startswith("Chrome_WidgetWin"):   # Edge adds direction marks
                        found.append(h)
            return True
        t0 = time.time()
        while time.time() - t0 < wait:
            found.clear(); u.EnumWindows(cb_t(cb), 0)
            if found:
                u.ShowWindow(found[0], 3)                                  # SW_MAXIMIZE
                log("window maximized")
                return True
            time.sleep(0.5)
        log("window not found to maximize")
    except Exception as e:
        log("maximize failed:", e)
    return False


def open_window(url):
    exe = find_browser()
    if exe:
        prof = os.path.join(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir(), "SAUD", "SaudHubUnified", "window-profile")
        os.makedirs(prof, exist_ok=True)
        log("window:", exe)
        w, h = work_area_dips() or (1680, 1000)
        w, h = min(w, 1920), min(h, 1200)                                  # never wider than the screen
        proc = subprocess.Popen([exe, f"--app={url}", f"--user-data-dir={prof}", f"--window-size={w},{h}", "--window-position=0,0",
                                 "--start-maximized", "--no-first-run", "--disable-sync", "--no-default-browser-check", "--disable-features=Translate", "--mute-audio"])
        if os.name == "nt":
            threading.Thread(target=maximize_hub_window, daemon=True).start()
        return proc
    log("no Edge/Chrome found: opening the default browser")
    webbrowser.open(url)
    return None


def make_shortcut():
    pyw = sys.executable.replace("python.exe", "pythonw.exe")
    script = os.path.join(HERE, "fcg_app.pyw")
    ps = ("$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\\SAUD Hub.lnk');"
          f"$s.TargetPath='{pyw}';$s.Arguments='\"{script}\"';$s.WorkingDirectory='{HERE}';"
          "$s.Description='SAUD Hub';$s.Save()")
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], capture_output=True, text=True)
    print("desktop shortcut created" if r.returncode == 0 else "could not create the shortcut: " + (r.stderr or r.stdout)[-300:])


def main(argv=None):
    _setup_log()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--game", help="[hub] game key or title id to open first (see: python saud_hub.py --list-games)")
    ap.add_argument("--demo", action="store_true", help="build the synthetic demo workspace in ./demo and open it")
    ap.add_argument("--no-window", action="store_true")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--shortcut", action="store_true")
    ap.add_argument("--export-static")
    ap.add_argument("--with-code", action="store_true")
    a = ap.parse_args(argv)
    if a.shortcut:
        return make_shortcut()
    config = a.config
    if a.demo:
        import make_demo
        d = os.path.join(HERE, "demo"); make_demo.make(d); config = os.path.join(d, "fcg_config.json")
    app = App(config, game=a.game)
    if a.export_static:
        app.fm.build()
        print("wrote", app.export_static(a.export_static, with_code=a.with_code))
        return
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(app))
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{srv.server_address[1]}/?t={app.token}"
    app.build_async()
    log("SAUD Sword on", url.split("?")[0], "(config:", app.fm.cfg.get("_config_path") or "defaults", ")")
    if a.no_window:
        print(url, flush=True)
        proc = None
    else:
        proc = open_window(url)
    started = time.time()
    watch = {"proc": proc}

    def watchdog():
        while True:
            time.sleep(2)
            # the window process ends when its window closes; a quick exit means it handed the URL to a window that was
            # already open (same profile), so from then on only the page's pings tell whether a window is still there
            p = watch["proc"]
            if p is not None and p.poll() is not None:
                if time.time() - started < 10:
                    watch["proc"] = None
                else:
                    log("window closed: stopping"); break
            if app.pinged and time.time() - app.last_ping > 240:
                log("no window has pinged for 4 minutes: stopping"); break
            if not app.pinged and not a.no_window and time.time() - started > 300:
                log("the window never connected: stopping"); break
        srv.shutdown()
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    log("bye")


if __name__ == "__main__":
    main()
