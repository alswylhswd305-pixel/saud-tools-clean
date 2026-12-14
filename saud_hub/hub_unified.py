# Copyright (C) 2026 Saud (SAUD tools)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
"""hub_unified.py -- SAUD Sword extras on top of SAUD Hub + Zword + 3D:

  * procs()            read-only list of the work processes (logic reused from SAUD Live Monitor, Saud's own code):
                       Hub instances, Zword, AutoConverter / ppu_lifter, SAUD_PS3_*.exe / MyGameRecomp.exe (FPS from title),
                       Basalt, Hermes. Never kills, closes or changes a process.
  * hermes_status()    read-only status of Hermes (Local AI): processes, RAM, uptime, model/backend from config.yaml (no keys).
  * hermes_ask()       one question to the EXISTING Hermes install through its documented one-shot CLI
                       (`hermes chat --query-file F -Q --source tool`), only when the Hermes gateway is running;
                       answer language is asked per request (simple Modern Standard Arabic). No Hermes file is edited.
  * play_*()           pre-launch checks + Play (newest PLAY_*.bat of the game; refuses when GAME_LOCK.txt is not free or
                       the game exe is already running).
  * LogTail            read-only tail of a game's play log: FPS, errors, func_XXXXXXXX hits, missing/unlinked functions.
  * RunAll             one-button pipeline (AutoConverter-if-missing, funcmap v2.2, Zword, refresh, [Hermes review], [Play]).

Writes only inside this Hub's hub_cache. [lock] Play takes a PER-GAME lock (hub_cache\\<game key>\\GAME_LOCK.txt, backup first);
the shared GAME_LOCK.txt of the AutoConverter folder is only READ (honoured: Play refuses while it is held) and never written.
"""
import ctypes, datetime, fnmatch, glob, json, os, re, shutil, subprocess, sys, threading, time

try:
    import psutil
except Exception:          # psutil is optional: procs() then reports it is missing
    psutil = None

HERE = os.path.dirname(os.path.abspath(__file__))
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
BELOW_NORMAL = 0x00004000 if os.name == "nt" else 0
NCPU = (psutil.cpu_count() if psutil else 1) or 1
HERMES_DIR_DEFAULT = os.environ.get("SAUD_HERMES_DIR", "")
# Language of the prompt SAUD Sword sends to Hermes. Default: English (worldwide release).
# To switch to the previous Arabic prompt, set HERMES_PROMPT_LANG = "ar" (or set the environment variable SAUD_HERMES_PROMPT_LANG=ar).
HERMES_PROMPT_LANG = os.environ.get("SAUD_HERMES_PROMPT_LANG", "en").strip().lower()
HERMES_PROMPTS = {
    "en": {"instruction": ("Answer in clear, simple English. Write numbers with English digits (0-9). "
                            "Be brief. Do not modify any file and do not save any memory; this is a review question only."),
            "context": "Context from SAUD Sword (read-only):\n",
            "question": "Question: ",
            "review": "Review the results of this SAUD Sword run and suggest 3 brief next steps."},
    "ar": {"instruction": ("\u0623\u062C\u0628 \u0628\u0627\u0644\u0639\u0631\u0628\u064A\u0629 \u0627\u0644\u0641\u0635\u062D\u0649 \u0627\u0644\u0628\u0633\u064A\u0637\u0629 \u0648\u0627\u0644\u0648\u0627\u0636\u062D\u0629\u060C \u0644\u0627 \u0628\u0627\u0644\u0644\u0647\u062C\u0629 \u0627\u0644\u0643\u0648\u064A\u062A\u064A\u0629. \u0627\u0643\u062A\u0628 \u0627\u0644\u0623\u0631\u0642\u0627\u0645 \u0628\u0627\u0644\u0623\u0631\u0642\u0627\u0645 \u0627\u0644\u0625\u0646\u062C\u0644\u064A\u0632\u064A\u0629 (0-9). "
                            "\u0643\u0646 \u0645\u062E\u062A\u0635\u0631\u064B\u0627. \u0644\u0627 \u062A\u0639\u062F\u0651\u0644 \u0623\u064A \u0645\u0644\u0641 \u0648\u0644\u0627 \u062A\u062D\u0641\u0638 \u0623\u064A \u0630\u0627\u0643\u0631\u0629\u061B \u0647\u0630\u0627 \u0633\u0624\u0627\u0644 \u0644\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0641\u0642\u0637."),
            "context": "\u0633\u064A\u0627\u0642 \u0645\u0646 SAUD Sword (\u0644\u0644\u0642\u0631\u0627\u0621\u0629 \u0641\u0642\u0637):\n",
            "question": "\u0627\u0644\u0633\u0624\u0627\u0644: ",
            "review": "\u0631\u0627\u062C\u0639 \u0646\u062A\u0627\u0626\u062C \u0647\u0630\u0627 \u0627\u0644\u062A\u0634\u063A\u064A\u0644 \u0644\u0623\u062F\u0627\u0629 SAUD Sword \u0648\u0627\u0642\u062A\u0631\u062D 3 \u062E\u0637\u0648\u0627\u062A \u062A\u0627\u0644\u064A\u0629 \u0645\u062E\u062A\u0635\u0631\u0629."},
}
_HP = HERMES_PROMPTS.get(HERMES_PROMPT_LANG) or HERMES_PROMPTS["en"]
MSA_INSTRUCTION = _HP["instruction"]
HERMES_REVIEW_QUESTION = _HP["review"]


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def inside(path, folder):
    try:
        return os.path.commonpath([os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(folder))]) == \
            os.path.normcase(os.path.abspath(folder))
    except ValueError:
        return False


def guard_cache(hc):
    """The cache of this tool must be inside this folder (never the original Hub's hub_cache)."""
    if not inside(hc["cache"], HERE):
        raise RuntimeError("refused: hub_cache %s is not inside this SAUD Sword folder" % hc["cache"])
    return hc["cache"]


# ------------------------------------------------------------------------------------------------ windows + processes
def list_windows():
    """pid -> [(hwnd, title)] of visible top-level windows (read-only, user32)."""
    out = {}
    if os.name != "nt":
        return out
    import ctypes.wintypes as wt
    user32 = ctypes.windll.user32
    proto = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n > 0:
                buf = ctypes.create_unicode_buffer(n + 1); user32.GetWindowTextW(hwnd, buf, n + 1)
                pid = wt.DWORD(); user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                out.setdefault(pid.value, []).append((hwnd, buf.value.replace("\u202a", "").replace("\u202c", "").strip()))
        return True
    user32.EnumWindows(proto(cb), 0)
    return out


def is_hung(hwnd):
    try:
        return bool(ctypes.windll.user32.IsHungAppWindow(hwnd))
    except Exception:
        return False


RX_FPS = re.compile(r"(\d+(?:\.\d+)?)\s*(?:game\s*)?fps", re.I)
GROUP_ORDER = ["Game", "SAUD Sword", "SAUD Hub original", "SAUD Hub side", "Zword", "AutoConverter", "Basalt", "Hermes"]


# [lock] game exe names: the defaults (SAUD_PS3_*.exe, MyGameRecomp.exe) plus the optional per-game registry field "exe_names"
DEFAULT_EXE_GLOBS = ("SAUD_PS3_*.exe", "MyGameRecomp.exe")
_EXTRA_EXE = frozenset()


def _clean_globs(names):
    """Only plain file-name globs ending in .exe are accepted (no path parts, so a bad entry can never match every process)."""
    out = []
    for x in (names or []):
        x = str(x).strip().lower()
        if x.endswith(".exe") and not re.search(r"[\\/:]", x) and x.replace("*", "").replace("?", "").replace(".exe", "").strip():
            out.append(x)
    return out


def set_extra_exe_names(games):
    """Replace the extra game-exe globs with those of these games (registry "exe_names")."""
    global _EXTRA_EXE
    s = set()
    for g in games or []:
        s.update(_clean_globs(g.get("exe_names")))
    _EXTRA_EXE = frozenset(s)


def use_game_exes(g):
    """Add one game's exe_names to the known set (used before Play / pre-launch checks)."""
    global _EXTRA_EXE
    _EXTRA_EXE = _EXTRA_EXE | frozenset(_clean_globs((g or {}).get("exe_names")))


def is_game_exe(name):
    n = (name or "").lower()
    if (n.startswith("saud_ps3_") and n.endswith(".exe")) or n == "mygamerecomp.exe":
        return True
    return any(fnmatch.fnmatchcase(n, p) for p in _EXTRA_EXE)


def classify(name, cmd):
    """Same groups as SAUD Live Monitor (saud_live_monitor.pyw) + SAUD Sword, ppu_lifter and the Strikeforce exe."""
    n = (name or "").lower(); c = (cmd or "").lower()
    if is_game_exe(n):
        return "Game"
    if "fcg_app.pyw" in c:
        if "hub_unified" in c:
            return "SAUD Sword"
        if re.search(r"sfauto\\tools\\saud_hub\\fcg_app\.pyw", c):
            return "SAUD Hub original"
        w = (os.environ.get("SAUD_WORK_DIR") or "").lower()
        return "SAUD Hub side" if (w and w in c) else "SAUD Hub original"
    if n == "zword.exe" or (n in ("powershell.exe", "pwsh.exe") and "zword" in c):
        return "Zword"
    if "hub_autoconv_open.py" in c or "autoconv_gui" in c or "ppu_lifter" in n or "ppu_lifter" in c:
        return "AutoConverter"
    if n == "basalt.exe" or "serve.server" in c:
        return "Basalt"
    if (n == "hermes.exe" or "hermes_cli" in c or "hermes.exe" in c) and "mudeeragent" in c:
        return "Hermes"
    return None


class Procs:
    def __init__(self):
        self.primed = set(); self.lock = threading.Lock()

    def sample(self):
        if psutil is None:
            return {"error": "psutil is not installed", "rows": [], "header": {}}
        with self.lock:
            wins = list_windows(); rows = []; seen = set()
            for p in psutil.process_iter(["pid", "name", "cmdline", "create_time"]):
                try:
                    info = p.info; cmd = " ".join(info["cmdline"] or []); g = classify(info["name"], cmd)
                    if not g:
                        continue
                    pid = info["pid"]; seen.add(pid)
                    if pid not in self.primed:
                        p.cpu_percent(None); self.primed.add(pid)
                    cpu = p.cpu_percent(None) / NCPU; ram = p.memory_info().rss / 2 ** 20
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                titles = [t for _, t in wins.get(pid, [])]
                hung = any(is_hung(h) for h, _ in wins.get(pid, []))
                fps = None
                for t in titles:
                    m = RX_FPS.search(t)
                    if m:
                        fps = float(m.group(1)); break
                role = "gateway" if "gateway run" in cmd.lower() else ("chat" if " chat" in cmd.lower() else "")
                rows.append({"group": g, "name": info["name"], "pid": pid, "role": role, "cpu": round(cpu, 1), "ram_mb": round(ram),
                             "start": datetime.datetime.fromtimestamp(info["create_time"]).strftime("%H:%M:%S"),
                             "up_s": int(time.time() - info["create_time"]), "status": "not responding" if hung else "responding",
                             "title": " | ".join(titles)[:160], "fps": fps})
            self.primed &= seen
            rows.sort(key=lambda r: (GROUP_ORDER.index(r["group"]) if r["group"] in GROUP_ORDER else 99, r["pid"]))
            vm = psutil.virtual_memory()
            return {"time": now(), "header": {"cpu": psutil.cpu_percent(None), "ram_used_gb": round(vm.used / 2 ** 30, 1),
                                               "ram_total_gb": round(vm.total / 2 ** 30, 1)}, "rows": rows,
                    "note": "read-only: process list + window titles (FPS when the window title shows it)"}


PROCS = Procs()


def procs():
    return PROCS.sample()


# ------------------------------------------------------------------------------------------------------------- Hermes
def hermes_dir(hc):
    return hc.get("hermes_dir") or HERMES_DIR_DEFAULT


def _yaml_value(text, key, parent):
    """tiny read of `parent:` block -> `  key: value` (no yaml dependency; keys/secrets are never read)."""
    m = re.search(r"^%s:\s*\n((?:[ \t]+.*\n|\s*\n)+)" % re.escape(parent), text, re.M)
    if not m:
        return ""
    k = re.search(r"^[ \t]+%s:\s*\"?([^\"#\n]*)\"?" % re.escape(key), m.group(1), re.M)
    return k.group(1).strip() if k else ""


def hermes_status(hc, sample=None):
    d = hermes_dir(hc); home = os.path.join(d, "home"); cfgp = os.path.join(home, "config.yaml")
    out = {"installed": os.path.isdir(d), "dir": d, "home": home, "processes": [], "running": False, "gateway": False}
    try:
        with open(cfgp, encoding="utf-8", errors="replace") as f:
            t = f.read()
        out["model"] = _yaml_value(t, "default", "model"); out["provider"] = _yaml_value(t, "provider", "model")
        out["base_url"] = _yaml_value(t, "base_url", "model")
    except OSError as e:
        out["config_error"] = str(e)
    port = None
    m = re.search(r":(\d+)", out.get("base_url") or "")
    if m:
        port = int(m.group(1))
    s = sample or procs()
    rows = [r for r in s.get("rows", []) if r["group"] == "Hermes"]
    out["processes"] = rows; out["running"] = bool(rows)
    out["gateway"] = any(r.get("role") == "gateway" for r in rows)
    out["ram_mb"] = sum(r["ram_mb"] for r in rows); out["cpu"] = round(sum(r["cpu"] for r in rows), 1)
    out["up_s"] = max([r["up_s"] for r in rows] or [0]); out["idle"] = bool(rows) and out["cpu"] < 1.0
    backend = ""
    if port and psutil is not None:
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port and c.pid:
                    p = psutil.Process(c.pid); cmd = " ".join(p.cmdline()).lower()
                    backend = "Basalt" if ("basalt" in cmd or "serve.server" in cmd) else ("Ollama" if "ollama" in p.name().lower() else p.name())
                    break
        except Exception:
            backend = ""
    out["backend"] = backend or ("nothing listens on port %s" % port if port else "")
    out["state"] = "running" if out["running"] else "not running"
    out["note"] = "read-only: processes + config.yaml model lines; no Hermes file is changed, no key is read."
    return out


class HermesAsk:
    def __init__(self):
        self.lock = threading.Lock(); self.last = None

    def ask(self, hc, question, context="", timeout=240, runner=subprocess.run):
        st = hermes_status(hc)
        if not st["running"]:
            raise RuntimeError("Hermes (Local AI) is not running. SAUD Sword never starts Hermes itself; start it the usual way first.")
        exe = os.path.join(hermes_dir(hc), "src", ".venv", "Scripts", "hermes.exe")
        if not os.path.isfile(exe) and not hc.get("hermes_cmd"):
            raise RuntimeError("hermes.exe not found at " + exe)
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("a question to Hermes is already running")
        try:
            qdir = os.path.join(guard_cache(hc), "hermes_q"); os.makedirs(qdir, exist_ok=True)
            qf = os.path.join(qdir, "q_%s.txt" % time.strftime("%Y%m%d_%H%M%S"))
            body = MSA_INSTRUCTION + "\n\n" + ((_HP["context"] + context[:6000] + "\n\n") if context else "") + _HP["question"] + question
            with open(qf, "w", encoding="utf-8") as f:
                f.write(body)
            cmd = list(hc.get("hermes_cmd") or [exe]) + ["--profile", "default", "chat", "--query-file", qf, "-Q", "--source", "tool",
                                                        "-t", "todo", "--max-turns", "3", "--run-budget", str(int(timeout) - 20)]
            env = dict(os.environ); env["HERMES_HOME"] = os.path.join(hermes_dir(hc), "home")
            t0 = time.time()
            p = runner(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env,
                       creationflags=CREATE_NO_WINDOW)
            secs = round(time.time() - t0, 1)
            out = (p.stdout or "").strip()
            if p.returncode != 0 and not out:
                raise RuntimeError("hermes exited %s: %s" % (p.returncode, (p.stderr or "")[-300:]))
            self.last = {"ts": now(), "seconds": secs, "reply": out, "question": question, "query_file": qf}
            return self.last
        finally:
            self.lock.release()


HERMES = HermesAsk()


# ------------------------------------------------------------------------------------------------- play / pre-launch
def lock_path(hc):
    return os.path.join(hc.get("autoconverter_dir") or "", "GAME_LOCK.txt")


def lock_state(hc):
    p = lock_path(hc)
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            t = f.read().strip()
    except OSError:
        return {"path": p, "exists": False, "free": False, "text": "GAME_LOCK.txt not found"}
    first = t.splitlines()[0] if t else ""
    return {"path": p, "exists": True, "free": first.lower().startswith("free"), "text": first[:200]}


def game_lock_path(hc, g):
    """[lock] this game's own lock file: hub_cache\\<registry game key>\\GAME_LOCK.txt (inside this tool's folder)."""
    return os.path.join(hc["cache"], g["key"], "GAME_LOCK.txt")


def game_lock_state(hc, g):
    p = game_lock_path(hc, g)
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            t = f.read().strip()
    except OSError:
        return {"path": p, "exists": False, "free": True, "text": "no per-game lock file (free)"}
    first = t.splitlines()[0] if t else ""
    return {"path": p, "exists": True, "free": (not t) or first.lower().startswith("free"), "text": first[:200]}


RX_EXE = re.compile(r'"([^"]+\.exe)"', re.I)


def play_bats(g):
    root = g.get("root") or ""
    seen, out = set(), []
    for base, depth in ((root, 0), (os.path.dirname(root), 2)):
        if not base or not os.path.isdir(base):
            continue
        pats = [os.path.join(base, "PLAY_*.bat")] + ([os.path.join(base, "*", "PLAY_*.bat"), os.path.join(base, "*", "*", "PLAY_*.bat")] if depth else [])
        for pat in pats:
            for b in glob.glob(pat):
                k = os.path.normcase(b)
                if k not in seen:
                    seen.add(k); out.append(b)
    tid = (g.get("title_id") or "").upper()
    out = [b for b in out if not tid or tid in open(b, encoding="utf-8", errors="replace").read().upper() or tid in b.upper()]
    rows = []
    for b in out:
        try:
            txt = open(b, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        exes = [e.replace("%~dp0", os.path.dirname(b) + os.sep) for e in RX_EXE.findall(txt)]
        exe = next((e for e in exes if e.lower().endswith(".exe")), "")
        rows.append({"bat": b, "mtime": os.path.getmtime(b), "exe": exe, "exe_exists": bool(exe and os.path.isfile(exe)),
                     "exe_mtime": os.path.getmtime(exe) if exe and os.path.isfile(exe) else 0})
    rows.sort(key=lambda r: (r["exe_exists"], max(r["mtime"], r["exe_mtime"])), reverse=True)
    return rows


def running_game_exes():
    if psutil is None:
        return []
    out = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            if classify(p.info["name"], "") == "Game":
                out.append({"pid": p.info["pid"], "name": p.info["name"], "exe": p.info.get("exe") or ""})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return out


def _fresh_funcmap(g, hc):
    p = os.path.join(hc["cache"], g["key"], "funcmap_result.json")
    if not os.path.isfile(p):
        return "red", "no funcmap result in this tool's cache yet", False
    src = g.get("sources") or ""
    newest = max([os.path.getmtime(f) for f in glob.glob(os.path.join(src, "*.c*"))] or [0])
    mt = os.path.getmtime(p)
    if newest > mt:
        return "yellow", "funcmap result (%s) is older than the lifted sources (%s)" % (_ts(mt), _ts(newest)), False
    return "green", "funcmap result %s (newer than the lifted sources)" % _ts(mt), True


def _ts(t):
    return datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "-"


def prelaunch(g, hc, zword_last=None):
    """Stage 1 checks: list of {id, level green|yellow|red, text}. Red = stop."""
    use_game_exes(g)
    ck = []
    bats = play_bats(g); best = bats[0] if bats else None
    if best and best["exe_exists"]:
        ck.append({"id": "exe", "level": "green", "text": "newest build: %s (%s) via %s" % (best["exe"], _ts(best["exe_mtime"]), os.path.basename(best["bat"]))})
    elif best:
        ck.append({"id": "exe", "level": "red", "text": "the newest PLAY bat names an exe that does not exist: " + (best["exe"] or "(none)")})
    else:
        ck.append({"id": "exe", "level": "red", "text": "no PLAY_*.bat found for this game"})
    has_out = bool(g.get("sources") and os.path.isdir(g["sources"]) and glob.glob(os.path.join(g["sources"], "*.c*")))
    ck.append({"id": "converter", "level": "green" if has_out else "red",
               "text": ("converter output present: %s" % g.get("sources")) if has_out else "no converter output (project\\recompiled) yet"})
    lvl, txt, _ = _fresh_funcmap(g, hc)
    ck.append({"id": "funcmap", "level": "yellow" if lvl == "red" else lvl, "text": txt + ("" if lvl == "green" else " (Run All refreshes it)")})
    if zword_last:
        ck.append({"id": "zword", "level": "green", "text": "Zword result from %s" % zword_last.get("ts")})
    else:
        ck.append({"id": "zword", "level": "yellow", "text": "no Zword result yet (evidence only; Run All runs it)"})
    lk = lock_state(hc)
    ck.append({"id": "game_lock", "level": "green" if lk["free"] else "red", "text": ("GAME_LOCK is free" if lk["free"] else "GAME_LOCK is held: " + lk["text"])})
    gl = game_lock_state(hc, g)                      # [lock] this game's own lock (the shared one above is only read)
    ck.append({"id": "game_lock_own", "level": "green" if gl["free"] else "red",
               "text": ("per-game lock is free (%s)" % g["key"]) if gl["free"] else "per-game lock is held: " + gl["text"]})
    run = running_game_exes()
    mine = [r for r in run if best and best["exe"] and os.path.normcase(r["exe"]) == os.path.normcase(best["exe"])]
    tid = (g.get("title_id") or "").upper()
    same = [r for r in run if tid and tid in r["name"].upper()] + mine
    if same:
        ck.append({"id": "running", "level": "red", "text": "game already running: " + ", ".join("%s PID %s" % (r["name"], r["pid"]) for r in same)})
    elif run:
        ck.append({"id": "running", "level": "red", "text": "another game exe is running: " + ", ".join("%s PID %s" % (r["name"], r["pid"]) for r in run)})
    else:
        ck.append({"id": "running", "level": "green", "text": "no game exe running"})
    return {"game": g["key"], "checks": ck, "ok": not any(c["level"] == "red" for c in ck), "bat": best}


def play(g, hc, popen=subprocess.Popen, dry=False):
    """Launch the game's newest PLAY bat (same env/sandbox as the bat itself). Refuses unless GAME_LOCK is free and no game runs."""
    pre = prelaunch(g, hc)
    bad = [c for c in pre["checks"] if c["level"] == "red" and c["id"] in ("exe", "game_lock", "game_lock_own", "running", "converter")]
    if bad:
        raise RuntimeError("Play refused: " + " | ".join(c["text"] for c in bad))
    if dry:
        return {"ok": True, "dry": True, "bat": pre["bat"]}
    cur = lock_state(hc)                              # [lock] the shared GAME_LOCK.txt is only READ here, never written
    if not cur["free"]:
        raise RuntimeError("Play refused: GAME_LOCK changed: " + cur["text"])
    guard_cache(hc)
    lp = game_lock_path(hc, g)
    own = game_lock_state(hc, g)
    if not own["free"]:
        raise RuntimeError("Play refused: per-game lock changed: " + own["text"])
    stamp = time.strftime("%Y%m%d_%H%M%S")
    os.makedirs(os.path.dirname(lp), exist_ok=True)
    bk = ""
    if os.path.exists(lp):
        bk = lp + ".bak_" + stamp + "_pre_sword_play"; shutil.copy2(lp, bk)
    with open(lp, "w", encoding="utf-8") as f:
        f.write("SAUD Sword: Saud play %s %s (%s)\n" % (g.get("title_id"), os.path.basename(pre["bat"]["bat"]), now()))
    b = pre["bat"]["bat"]
    popen(["cmd.exe", "/c", b], cwd=os.path.dirname(b), creationflags=CREATE_NO_WINDOW)
    return {"ok": True, "bat": pre["bat"], "lock": "per-game lock taken: %s%s; the shared GAME_LOCK.txt was only read" % (
        lp, (" (backup %s)" % os.path.basename(bk)) if bk else "")}


def release_lock(hc, g=None):
    """Write the lock back to free ONLY when it is SAUD Sword's own lock and no game exe is running.
    [lock] with a game: its per-game lock is released first; the shared GAME_LOCK.txt is touched only when it carries
    SAUD Sword's own text (left over from an older version), never when someone else (a conversion worker) holds it."""
    if g:
        gl = game_lock_state(hc, g)
        if gl["exists"] and not gl["free"]:
            if not gl["text"].startswith("SAUD Sword:"):
                raise RuntimeError("not SAUD Sword's per-game lock, left as is: " + gl["text"])
            if running_game_exes():
                raise RuntimeError("a game exe is still running; lock kept")
            guard_cache(hc)
            shutil.copy2(gl["path"], gl["path"] + ".bak_" + time.strftime("%Y%m%d_%H%M%S") + "_pre_sword_free")
            with open(gl["path"], "w", encoding="utf-8") as f:
                f.write("free (SAUD Sword released %s)\n" % now())
            sh = lock_state(hc)
            if not sh["free"] and sh["text"].startswith("SAUD Sword:") and not running_game_exes():
                lp = lock_path(hc); shutil.copy2(lp, lp + ".bak_" + time.strftime("%Y%m%d_%H%M%S") + "_pre_sword_free")
                with open(lp, "w", encoding="utf-8") as f:
                    f.write("free (SAUD Sword released %s)\n" % now())
            return {"ok": True, "note": "per-game lock released; the shared GAME_LOCK.txt was not changed" if sh["free"] or not sh["text"].startswith("SAUD Sword:") else "per-game lock and an old SAUD Sword shared lock released"}
        sh = lock_state(hc)
        if not sh["free"] and not sh["text"].startswith("SAUD Sword:"):
            return {"ok": True, "note": "per-game lock already free; the shared GAME_LOCK is held by someone else and was left as it is"}
    lk = lock_state(hc)
    if lk["free"]:
        return {"ok": True, "note": "already free"}
    if not lk["text"].startswith("SAUD Sword:"):
        raise RuntimeError("not SAUD Sword's lock, left as is: " + lk["text"])
    if running_game_exes():
        raise RuntimeError("a game exe is still running; lock kept")
    lp = lock_path(hc); shutil.copy2(lp, lp + ".bak_" + time.strftime("%Y%m%d_%H%M%S") + "_pre_sword_free")
    with open(lp, "w", encoding="utf-8") as f:
        f.write("free (SAUD Sword released %s)\n" % now())
    return {"ok": True}


# ------------------------------------------------------------------------------------------------------- live log tail
RX_FUNC = re.compile(r"func_([0-9A-Fa-f]{8})")
RX_MISSING = re.compile(r"(unlinked|missing|unresolved|not found|unimplemented|no body|undecoded)", re.I)
RX_ERR = re.compile(r"\b(error|exception|fatal|abort|crash|assert)\b", re.I)
RX_LOGFPS = re.compile(r"=\s*(\d+(?:\.\d+)?)\s*game fps|(\d+(?:\.\d+)?)\s*fps\b", re.I)
RX_ADDR = re.compile(r"0x([0-9A-Fa-f]{8})")


class LogTail:
    """Read-only incremental tail of one play log."""
    def __init__(self, path, start_at_end=False, max_lines_per_poll=200000):
        self.path = path; self.off = os.path.getsize(path) if (start_at_end and os.path.isfile(path)) else 0
        self.maxl = max_lines_per_poll; self.lines = 0; self.fps = None; self.fps_hist = []
        self.errors = []; self.missing = {}; self.hits = {}; self.lock = threading.Lock(); self.t0 = time.time()

    def poll(self):
        with self.lock:
            if not os.path.isfile(self.path):
                return self.state()
            with open(self.path, "rb") as f:
                f.seek(self.off)
                data = f.read(64 << 20)
            cut = data.rfind(b"\n")
            if cut < 0:
                return self.state()
            data = data[:cut + 1]; self.off += len(data)
            for raw in data.decode("utf-8", "replace").splitlines():
                self.lines += 1
                m = RX_LOGFPS.search(raw)
                if m and ("fps" in raw.lower()):
                    v = float(m.group(1) or m.group(2)); self.fps = v; self.fps_hist = (self.fps_hist + [v])[-120:]
                fs = RX_FUNC.findall(raw)
                miss = RX_MISSING.search(raw)
                for a in fs:
                    k = int(a, 16); self.hits[k] = self.hits.get(k, 0) + 1
                    if miss:
                        self.missing.setdefault(k, raw.strip()[:200])
                if miss and not fs:
                    for a in RX_ADDR.findall(raw)[:1]:
                        if "lifted region" not in raw:
                            self.missing.setdefault(int(a, 16), raw.strip()[:200])
                if RX_ERR.search(raw) or (miss and not fs):
                    self.errors = (self.errors + [raw.strip()[:240]])[-50:]
            return self.state()

    def state(self):
        return {"path": self.path, "offset": self.off, "lines": self.lines, "fps": self.fps,
                "fps_min": min(self.fps_hist) if self.fps_hist else None, "fps_avg": round(sum(self.fps_hist) / len(self.fps_hist), 1) if self.fps_hist else None,
                "errors": self.errors[-20:], "n_errors": len(self.errors), "hits": [[a, n] for a, n in sorted(self.hits.items())][:5000],
                "missing": [[a, why] for a, why in sorted(self.missing.items())][:2000]}

    def queue_missing(self, qfile):
        q = {}
        if os.path.isfile(qfile):
            try:
                q = json.load(open(qfile, encoding="utf-8"))
            except ValueError:
                q = {}
        items = q.get("items", {})
        for a, why in self.missing.items():
            items.setdefault("0x%08X" % a, {"first_seen": now(), "why": why, "log": self.path})
        q = {"note": "functions the running game reported missing/unlinked; they can only be added in the NEXT build "
                     "(a statically recompiled exe cannot change while it runs)", "updated": now(), "items": items}
        tmp = qfile + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(q, f, indent=1)
        os.replace(tmp, qfile)
        return {"queued": len(items), "file": qfile}


def newest_play_log(g, since=0.0):
    root = g.get("root") or ""; base = os.path.dirname(root)
    cands = []
    for pat in ("*.log", os.path.join("*", "*.log"), os.path.join("*", "play_sandbox", "*.log"), os.path.join("play_sandbox", "*.log"), os.path.join("logs", "*.log")):
        for b in (root, base):
            cands += glob.glob(os.path.join(b, pat))
    cands = [c for c in set(cands) if os.path.getmtime(c) >= since]
    return max(cands, key=os.path.getmtime) if cands else ""


# --------------------------------------------------------------------------------------------------------------- Run All
STEP_DEFS = [("autoconverter", "Start AutoConverter (only if this game has no converter output)", True),
             ("funcmap", "Function Identity Map v2.2: rebuild the colours (this tool's cache only)", True),
             ("zword", "Run Zword on the ELF copy and import functions + calls", True),
             ("refresh", "Refresh map counts, coverage/recount and pink rings", True),
             ("live", "Open the Live panel", True),
             ("hermes", "Ask Hermes to review this run's results (Hermes must already be running)", False),
             ("play", "Play the newest build (GAME_LOCK + same env as PLAY_*.bat)", False)]


class RunAll:
    def __init__(self):
        self.lock = threading.Lock(); self.state = "idle"; self.steps = []; self.stop = threading.Event(); self.t0 = 0; self.game = ""
        self.summary = {}; self.thread = None

    def status(self):
        with self.lock:
            return {"state": self.state, "game": self.game, "steps": [dict(s) for s in self.steps], "summary": dict(self.summary),
                    "elapsed": round(time.time() - self.t0, 1) if self.t0 else None, "defs": [{"id": i, "label": l, "default": d} for i, l, d in STEP_DEFS]}

    def start(self, app, opts):
        with self.lock:
            if self.state == "running":
                raise RuntimeError("Run All is already running")
            g = app.game
            if not g:
                raise RuntimeError("no game selected")
            guard_cache(app.hc)
            on = {i: bool(opts.get(i, d)) for i, _, d in STEP_DEFS}
            self.steps = [{"id": i, "label": l, "on": on[i], "state": "waiting" if on[i] else "off", "secs": None, "result": ""} for i, l, _ in STEP_DEFS]
            self.state = "running"; self.stop.clear(); self.t0 = time.time(); self.game = g["key"]; self.summary = {"game": g["key"], "started": now()}
        self.thread = threading.Thread(target=self._run, args=(app, g), daemon=True); self.thread.start()
        return self.status()

    def _set(self, sid, **kw):
        with self.lock:
            for s in self.steps:
                if s["id"] == sid:
                    s.update(kw)

    def _run(self, app, g):
        try:
            for s in list(self.steps):
                if not s["on"]:
                    continue
                if self.stop.is_set():
                    self._set(s["id"], state="skipped", result="stopped by you before this step"); continue
                self._set(s["id"], state="running"); t0 = time.time()
                try:
                    res = getattr(self, "_s_" + s["id"])(app, g)
                    self._set(s["id"], state="done", secs=round(time.time() - t0, 1), result=res)
                except Exception as e:
                    self._set(s["id"], state="error", secs=round(time.time() - t0, 1), result="%s: %s" % (e.__class__.__name__, e))
                    if s["id"] in ("funcmap",):
                        self.stop.set()
            with self.lock:
                self.state = "stopped" if self.stop.is_set() else "done"; self.summary["finished"] = now()
        except Exception as e:
            with self.lock:
                self.state = "error"; self.summary["error"] = str(e)

    # steps -----------------------------------------------------------------------------------------------------------
    def _s_autoconverter(self, app, g):
        has_out = bool(g.get("sources") and os.path.isdir(g["sources"]) and glob.glob(os.path.join(g["sources"], "*.c*")))
        if has_out:
            return "skipped: converter output already present (%d lifted files)" % len(glob.glob(os.path.join(g["sources"], "*.c*")))
        import hub_core as HC
        import hub_usersettings as US  # [settings_clean] backup pre-step + game folder + recent
        r = US.before_convert(g, app.hc, HC.launch_autoconverter)
        return "AutoConverter window opened (separate program; converting is started there): %s" % (r.get("tip") or "")

    def _s_funcmap(self, app, g):
        cache = guard_cache(app.hc)
        out = os.path.join(cache, g["key"], "funcmap_runall_stdout.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        env = dict(os.environ); env["PYTHONDONTWRITEBYTECODE"] = "1"
        cfg = os.environ.get("SAUD_HUB_CONFIG") or os.path.join(HERE, "hub_config.json")
        env["SAUD_HUB_CONFIG"] = cfg
        cmd = [sys.executable.replace("pythonw.exe", "python.exe"), os.path.join(HERE, "hub_funcmap.py"), "run", "--game", g["key"], "--json"]
        with open(out, "w", encoding="utf-8") as fo:
            p = subprocess.Popen(cmd, cwd=HERE, stdout=fo, stderr=subprocess.PIPE, env=env, creationflags=CREATE_NO_WINDOW | BELOW_NORMAL)
            while p.poll() is None:          # Stop is honoured BETWEEN steps; a running funcmap finishes (about 1 minute)
                time.sleep(0.5)
            err = p.stderr.read().decode("utf-8", "replace") if p.stderr else ""
        res = os.path.join(cache, g["key"], "funcmap_result.json")
        if p.returncode != 0 or not os.path.isfile(res):
            raise RuntimeError("funcmap failed (exit %s): %s" % (p.returncode, err[-300:]))
        hist = os.path.join(cache, g["key"], "funcmap_history.jsonl")
        last = {}
        with open(hist, encoding="utf-8") as f:
            for ln in f:
                if ln.strip():
                    last = json.loads(ln)
        self.summary["funcmap"] = {k: last.get(k) for k in ("total", "green", "yellow", "red", "not_code", "green_pct", "version", "ts")}
        return "green %(green)s · yellow %(yellow)s · red %(red)s · not code %(not_code)s (of %(total)s, %(green_pct)s%% green, v%(version)s)" % self.summary["funcmap"]

    def _s_zword(self, app, g):
        import hub_zword as HZ
        st = app.zw_run({})
        j = HZ.job_for(g["key"])
        while j.thread and j.thread.is_alive():
            if self.stop.is_set():
                HZ.stop(g)
            time.sleep(0.5)
        if j.state != "done":
            raise RuntimeError(j.error or "Zword did not finish")
        m = j.result or {}
        self.summary["zword"] = {k: m.get(k) for k in ("zword_functions", "start_address_matches", "hub_functions", "edges", "seconds", "graph_status")}
        return "Zword functions %s (match Hub %s of %s) · call links %s · %s s" % (m.get("zword_functions"), m.get("start_address_matches"),
                                                                                  m.get("hub_functions"), m.get("edges"), m.get("seconds"))

    def _s_refresh(self, app, g):
        r = app.recount(g["key"])
        self.summary["refresh"] = r
        c = r.get("coverage") or {}
        return "recount done: map %s · coverage %s%% (%s original functions) · UI refreshes colours, rings and the Games panel" % (
            r.get("counts"), c.get("coverage_pct"), (c.get("original") or {}).get("count"))

    def _s_live(self, app, g):
        return "Live panel opens in the UI (polls /api/live/procs every 3 s)"

    def _s_hermes(self, app, g):
        ctx = json.dumps({k: v for k, v in self.summary.items()}, ensure_ascii=False)[:5000]
        r = HERMES.ask(app.hc, HERMES_REVIEW_QUESTION, ctx)
        self.summary["hermes"] = {"seconds": r["seconds"], "reply": r["reply"][:3000]}
        return "Hermes replied in %s s" % r["seconds"]

    def _s_play(self, app, g):
        r = play(g, app.hc)
        return "launched %s" % os.path.basename(r["bat"]["bat"])


RUNALL = RunAll()


# ---------------------------------------------------------------------------------------------- AutoConverter report
def ac_report(g):
    for base in (g.get("root") or "",):
        p = os.path.join(base, "reports", "LATEST_report.md")
        if os.path.isfile(p):
            head = ""
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        if ln.strip().startswith("#"):
                            head = ln.strip("# \n")[:140]; break
            except OSError:
                pass
            if not head.isascii():
                head = "LATEST_report.md"   # English UI: the report title itself may be Arabic
            return {"exists": True, "path": p, "mtime": _ts(os.path.getmtime(p)), "title": head}
    return {"exists": False, "note": "no AutoConverter report (reports\\LATEST_report.md) for this game"}


# -------------------------------------------------------------------------------------------------- Live Game (sword)
class LiveGame:
    def __init__(self):
        self.lock = threading.Lock(); self.stage = "idle"; self.pre = None; self.launch = None; self.tail = None; self.msg = ""
        self.game = ""; self.started = 0; self.thread = None; self.stop = threading.Event(); self.queue = ""

    def status(self):
        with self.lock:
            return {"stage": self.stage, "game": self.game, "prelaunch": self.pre, "launch": self.launch, "message": self.msg,
                    "tail": self.tail.state() if self.tail else None, "queue_file": self.queue,
                    "note": "changes from live work take effect in the NEXT build, never in the running exe"}

    def run(self, app, g, launch=True, log_path=None):
        """Stage 1 pre-launch -> Stage 2 Play -> Stage 3 tail. log_path: tail this existing log (read-only) without launching."""
        with self.lock:
            if self.stage in ("checking", "launching", "live") and self.thread and self.thread.is_alive():
                raise RuntimeError("Live Game is already running")
            self.stage = "checking"; self.game = g["key"]; self.msg = ""; self.launch = None; self.tail = None; self.stop.clear()
            self.queue = os.path.join(guard_cache(app.hc), g["key"], "live_missing_queue.json")
        zl = None
        try:
            import hub_zword as HZ
            gdb = os.path.join(guard_cache(app.hc), g["key"], "index.db")   # this game's own side index.db, not the open game's
            zl = HZ.last_run(gdb) if os.path.isfile(gdb) else None
        except Exception:
            zl = None
        pre = prelaunch(g, app.hc, zl)
        with self.lock:
            self.pre = pre
        if log_path:
            with self.lock:
                self.tail = LogTail(log_path); self.stage = "live"; self.msg = "tailing an existing log (read-only); no game was launched"
            self._start_tail()
            return self.status()
        if not pre["ok"]:
            with self.lock:
                self.stage = "stopped"; self.msg = "Stage 1 has a red check: nothing launched"
            return self.status()
        if not launch:
            with self.lock:
                self.stage = "checked"; self.msg = "Stage 1 passed (launch not requested)"
            return self.status()
        with self.lock:
            self.stage = "launching"
        t0 = time.time()
        r = play(g, app.hc)
        with self.lock:
            self.launch = r; self.started = t0
        time.sleep(3)
        lp = newest_play_log(g, since=t0 - 5)
        with self.lock:
            self.tail = LogTail(lp) if lp else None; self.stage = "live"
            self.msg = "game launched; " + ("tailing " + lp if lp else "no new play log found yet (the bat may not write one)")
        self._start_tail()
        return self.status()

    def _start_tail(self):
        def loop():
            while not self.stop.is_set() and self.tail:
                try:
                    self.tail.poll()
                    if self.tail.missing:
                        self.tail.queue_missing(self.queue)
                except Exception as e:
                    with self.lock:
                        self.msg = "tail error: %s" % e
                self.stop.wait(1.0)
        self.thread = threading.Thread(target=loop, daemon=True); self.thread.start()

    def stop_tail(self):
        self.stop.set()
        with self.lock:
            if self.stage == "live":
                self.stage = "stopped"; self.msg = "tail stopped (the game, if any, keeps running)"
        return self.status()


LIVEGAME = LiveGame()
