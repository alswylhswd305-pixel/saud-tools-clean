# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_gamewatch.py -- SAUD Hub PLAY & WATCH: start a converted PS3 game like a normal game and watch it live,
while the existing standalone tools work beside it (they are called unchanged; nothing here replaces them).

  python hub_gamewatch.py plan  --game BCES00301 [--json]          pre-launch board only (starts nothing)
  python hub_gamewatch.py run   --game BCES00301 [--secs 90] [--shots 15,40,75] [--json]
                                                                    start the LATEST build normally, watch it, close it cleanly
  python hub_gamewatch.py levels [--json]                           the permission levels and the approval switch
  (lives in saud_hub\\salem_side while another agent edits the hub; hook it into saud_hub.py later, with Saud's OK)

What "normal play" means here (Permission Level 2, read-only observation):
  * the newest existing exe SAUD_PS3_<TITLE>_*.exe in the profile's build folder, started as it is (no copy, no patch);
  * the switches of the game's existing play launcher (profile "base_bat", only read) and NOTHING else, except the
    window title text; no kill switch, no skip, no counter, no experiment switch;
  * the hub only READS: the game's own log, the window title (FPS), the process (CPU / memory), pictures of the window.
Anything more is refused by the permission gate (hub_levels.py):
  * run --env K=V (extra switches)      = Level 3 Isolated Experiment -> needs Saud's approval switch (default OFF)
  * verify (A/B compare of two builds)  = Level 4 Verification       -> needs Saud's approval switch (default OFF)
  * applying any fix                    = Level 5 Self-Repair        -> locked

Existing tools it uses (each one checked against its own manifest level before it runs; none is edited):
  inspectors\\physics\\physics_inspector.py known   (pre-launch: what is already known about the game's physics)
  hub_cache\\fix_memory.json via hub_preflight      (known fixes for every switch name the log / launcher mentions)
  sfauto\\shot.ps1                                   (pictures of the game window, PrintWindow, never steals focus)
  <game>\\cl1\\tools\\sample_when_running.py         (sampler profile, only when the exe has a .map)
  <game>\\cl1\\tools\\contact_sheet.py               (one picture with all screenshots of the session)
GAME_LOCK: needs it free; writes its own line while the game runs and puts the old text back afterwards.
Own code (Salem, 2026-12-09). No third-party code.
"""
import argparse, csv, ctypes, glob, hashlib, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))              # saud_hub\salem_side (new files only; hub sources not edited)
HUB = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(1, HUB)
import salem_levels as HL    # noqa: E402  hub_levels.py, capped at Level 2 until Saud's approval switch is set
import hub_preflight as PF   # noqa: E402  (GAME_LOCK, fix memory, physics inspector: reused, not copied)

VER = "gamewatch-1"
PROFILES = os.path.join(HERE, "gamewatch_profiles")
SESSIONS = os.path.join(HERE, "gamewatch_sessions")
DIRECTIVE = os.path.join(HERE, "SAUD_HUB_DIRECTIVE.md")
SHOT_PS1 = os.path.normpath(os.path.join(HUB, "..", "..", "shot.ps1"))
MANIFEST = {"name": "hub_gamewatch", "perm_level": 2, "perm_level_by": "author", "starts_game": "normal_play",
            "perm_reason": "starts the unchanged latest build with its own play launcher switches and only reads what it writes"}

RX_FPS = re.compile(r"FPS:\s*([0-9.]+)")
RX_DRAWS = re.compile(r"draws:\s*(\d+)")
RX_ERR = re.compile(r"(?i)(\bfatal\b|\bunresolved\b|access violation|\bexception\b|assert(ion)? failed|\[sf-crash\]|"
                    r"halted=1|\bpanic\b|\berror\b|\bfailed\b)")
RX_GPU = re.compile(r"\[sf-gputime\][^\n]*?batches=(\d+) gpu_busy=([0-9.]+) ms/s")
RX_FLIPS = re.compile(r"\[sf-frame\] flips=(\d+) rendered=(\d+)")
WM_CLOSE = 0x0010


def _rj(p):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return None


def _wj(p, obj):
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
    os.replace(p + ".tmp", p)


def directive_text(p=DIRECTIVE):
    try:
        with open(p, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


# --------------------------------------------------------------------------------------------- profile / launcher
def load_profile(tid, prof_dir=PROFILES):
    p = os.path.join(prof_dir, f"{str(tid).upper()}.json")
    g = _rj(p)
    if not g:
        raise FileNotFoundError(f"no Play & Watch profile for {tid} (add gamewatch_profiles\\{tid}.json)")
    g["_file"] = p
    return g


def parse_play_bat(path):
    """`set K=V` / `set "K=V"` lines (earlier %VARS% and %~dp0 resolved), `cd /d DIR`, and the line that runs "X.exe" "ARG"."""
    d = os.path.dirname(os.path.abspath(path)) + os.sep
    env, cwd, exe, arg = {}, "", "", ""
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    def res(s):
        s = s.replace("%~dp0", d)
        if os.sep == "/":                       # .bat paths use backslashes; read them as paths on Linux/macOS too
            s = s.replace("\\", "/")
        return re.sub(r"%([A-Za-z0-9_]+)%", lambda m: env.get(m.group(1), m.group(0)), s)
    for ln in lines:
        s = ln.strip()
        m = re.match(r'^set\s+"([^=]+)=(.*)"\s*$', s, re.I) or re.match(r'^set\s+([A-Za-z0-9_]+)=(.*)$', s, re.I)
        if m:
            env[m.group(1)] = res(m.group(2)).strip()
            continue
        m = re.match(r'^cd\s+/d\s+"?([^"]+)"?\s*$', s, re.I)
        if m:
            cwd = res(m.group(1))
            continue
        m = re.search(r'"([^"]+\.exe)"\s+"([^"]+)"', res(s), re.I)
        if m and not exe:
            exe, arg = m.group(1), m.group(2)
            m2 = re.search(r'/D\s+"([^"]+)"', res(s), re.I)
            if m2:
                cwd = m2.group(1)
    return {"env": env, "cwd": os.path.normpath(cwd) if cwd else "", "exe": os.path.normpath(exe) if exe else "",
            "arg": os.path.normpath(arg) if arg else ""}


def latest_exe(g):
    pats = glob.glob(os.path.join(g["build_dir"], g.get("exe_glob", f"SAUD_PS3_{g['title_id']}_*.exe")))
    pats = [p for p in pats if os.path.isfile(p)]
    if not pats:
        raise FileNotFoundError(f"no {g.get('exe_glob')} in {g['build_dir']}")
    return max(pats, key=os.path.getmtime)


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


def launch_spec(g, extra_env=None):
    pb = parse_play_bat(g["base_bat"])
    exe = latest_exe(g)
    env = dict(pb["env"])
    env["PS3_TITLE"] = g.get("window_title", f"SAUD Hub Play - {g['title_id']}")       # window title text only
    extra = dict(extra_env or {})
    return {"exe": exe, "arg": pb["arg"], "cwd": pb["cwd"] or os.path.dirname(exe), "env": env, "extra_env": extra,
            "base_bat": g["base_bat"], "base_bat_exe": pb["exe"], "level": 3 if extra else 2}


def gate(spec, verify=False):
    """The permission gate for one session. Normal play = Level 2; extra switches = Level 3; verify = Level 4."""
    if verify:
        return HL.require({"name": "hub_gamewatch_verify", "perm_level": 4, "perm_reason": "A/B verification run"})
    if spec["extra_env"]:
        return HL.require({"name": "hub_gamewatch_experiment", "perm_level": 3,
                           "perm_reason": "extra switches " + ",".join(sorted(spec["extra_env"]))})
    return HL.require(MANIFEST)


def tool_manifest(path, name, default_level=2):
    man = _rj(os.path.splitext(path)[0] + ".saud_tool.json") or {}
    man.setdefault("name", name)
    if "perm_level" not in man:
        man["perm_level"] = default_level
    return man


# --------------------------------------------------------------------------------------------- windows / process
def _u32():
    import ctypes.wintypes as W
    u = ctypes.windll.user32
    u.GetWindowThreadProcessId.argtypes = [W.HWND, ctypes.POINTER(W.DWORD)]
    u.IsWindowVisible.argtypes = [W.HWND]
    u.GetWindowTextLengthW.argtypes = [W.HWND]
    u.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
    u.IsHungAppWindow.argtypes = [W.HWND]
    u.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
    return u, W


def windows_of(pid):
    """visible top-level windows of pid -> [(hwnd, title, hung)]"""
    if os.name != "nt":
        return []
    u, W = _u32()
    out = []
    PROC = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)

    def cb(h, _l):
        p = W.DWORD()
        u.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid and u.IsWindowVisible(h):
            n = u.GetWindowTextLengthW(h)
            b = ctypes.create_unicode_buffer(n + 1)
            u.GetWindowTextW(h, b, n + 1)
            out.append((h, b.value, bool(u.IsHungAppWindow(h))))
        return True
    u.EnumWindows(PROC(cb), 0)
    return out


def main_window(pid, finder=windows_of):
    ws = finder(pid)
    if not ws:
        return None
    ws.sort(key=lambda w: (("FPS" in w[1]), len(w[1])), reverse=True)
    return ws[0]


def saud_processes():
    r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, creationflags=0x08000000)
    return [ln.split(",")[0].strip('"') + " pid " + ln.split(",")[1].strip('"') for ln in r.stdout.splitlines()
            if ln.upper().startswith('"SAUD_PS3_')]


def close_cleanly(p, pid, wait_s=20):
    """WM_CLOSE to the game window -> wait; then taskkill (no /F) -> wait; /F /T only as the last step. -> method used."""
    w = main_window(pid)
    if w:
        u, _W = _u32()
        u.PostMessageW(w[0], WM_CLOSE, 0, 0)
        for _ in range(wait_s):
            if p.poll() is not None:
                return "WM_CLOSE (window close message)"
            time.sleep(1)
    subprocess.run(["taskkill", "/PID", str(pid), "/T"], capture_output=True, creationflags=0x08000000)
    for _ in range(10):
        if p.poll() is not None:
            return "taskkill (polite, no /F)"
        time.sleep(1)
    subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, creationflags=0x08000000)
    try:
        p.wait(timeout=20)
    except Exception:
        pass
    return "taskkill /F (forced: the game did not close on request)"


# --------------------------------------------------------------------------------------------- log watch
class LogWatch:
    def __init__(self, path):
        self.path, self.pos, self.lines, self.rest = path, 0, 0, b""
        self.errors, self.err_first = {}, []
        self.gpu, self.flips, self.markers = [], None, {}

    def poll(self, t):
        try:
            with open(self.path, "rb") as f:
                f.seek(self.pos)
                data = f.read()
                self.pos += len(data)
        except OSError:
            return []
        data = self.rest + data
        parts = data.split(b"\n")
        self.rest = parts.pop()
        new = []
        for raw in parts:
            ln = raw.decode("utf-8", "replace").rstrip("\r")
            self.lines += 1
            m = RX_GPU.search(ln)
            if m:
                self.gpu.append((t, int(m.group(1)), float(m.group(2))))
            m = RX_FLIPS.search(ln)
            if m:
                self.flips = (int(m.group(1)), int(m.group(2)))
            tag = re.match(r"^\[([A-Za-z0-9_\-]+)\]", ln)
            if tag:
                self.markers[tag.group(1)] = self.markers.get(tag.group(1), 0) + 1
            if RX_ERR.search(ln):
                key = re.sub(r"0x[0-9A-Fa-f]+|\d+", "#", ln)[:160]
                if key not in self.errors:
                    self.err_first.append({"t": round(t, 1), "line": ln[:300]})
                    new.append(ln[:300])
                self.errors[key] = self.errors.get(key, 0) + 1
        return new


# --------------------------------------------------------------------------------------------- tools beside the game
def physics_known(g):
    man = tool_manifest(PF.PHYS, "physics_inspector")
    try:
        HL.require(man)
    except HL.LevelRefused as e:
        return {"status": "refused", "reason": str(e)}
    try:
        d = PF.physics_known(g.get("physics_title", g["title_id"]))
        return {"status": "ok", "summary": {k: (v if not isinstance(v, (list, dict)) else len(v)) for k, v in d.items()}}
    except Exception as e:
        return {"status": "failed", "reason": str(e)[-300:]}


def fixmem_hits(text):
    try:
        return PF._fm_hits(text)
    except Exception as e:
        return [{"error": str(e)[-200:]}]


def take_shot(pid, out):
    if not os.path.isfile(SHOT_PS1):
        return ""
    HL.require(tool_manifest(SHOT_PS1, "shot"))
    subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SHOT_PS1, "-ProcId", str(pid), "-Out", out],
                   capture_output=True, text=True, timeout=60, creationflags=0x08000000)
    client = out[:-4] + "_client.png"
    return client if os.path.isfile(client) else (out if os.path.isfile(out) else "")


def contact_sheet(g, shots, out):
    tool = os.path.join(g.get("tools_dir", ""), "contact_sheet.py")
    if not shots or not os.path.isfile(tool):
        return {"status": "skipped", "reason": "no shots" if not shots else "contact_sheet.py not found"}
    try:
        HL.require(tool_manifest(tool, "contact_sheet"))
    except HL.LevelRefused as e:
        return {"status": "refused", "reason": str(e)}
    r = subprocess.run([sys.executable, tool, out, "--cols", str(min(4, len(shots)))] + [f"{lab}={p}" for lab, p in shots],
                       capture_output=True, text=True, timeout=120, creationflags=0x08000000)
    return {"status": "ok" if r.returncode == 0 and os.path.isfile(out) else "failed", "file": out if os.path.isfile(out) else "",
            "tail": (r.stdout + r.stderr)[-300:]}


def sampler(g, exe, run_dir, after, secs):
    tool = os.path.join(g.get("tools_dir", ""), "sample_when_running.py")
    mp = os.path.splitext(exe)[0] + ".map"
    if not os.path.isfile(tool):
        return None, {"status": "skipped", "reason": "sample_when_running.py not found"}
    if not os.path.isfile(mp):
        return None, {"status": "skipped", "reason": f"no link map {os.path.basename(mp)} for this exe (the sampler needs it)"}
    try:
        HL.require(tool_manifest(tool, "sample_when_running"))
    except HL.LevelRefused as e:
        return None, {"status": "refused", "reason": str(e)}
    out = os.path.join(run_dir, "sampler_profile.txt")
    th = subprocess.Popen([sys.executable, tool, "--image", os.path.basename(exe), "--after", str(after), "--secs", str(secs),
                           "--map", mp, "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=0x08000000)
    return th, {"status": "started", "file": out}


# --------------------------------------------------------------------------------------------- boards
def plan(g, extra_env=None, lock_path=None):
    lock_path = lock_path or PF.GAME_LOCK
    checks = []

    def C(cid, ok, title, why):
        checks.append({"id": cid, "status": ok, "title": title, "reason": why})
    spec = None
    try:
        spec = launch_spec(g, extra_env)
        st = os.stat(spec["exe"])
        C("B1", "green", "Latest build", f"{os.path.basename(spec['exe'])} {st.st_size} bytes, "
          f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_mtime))}")
        C("B2", "green" if os.path.isfile(spec["arg"]) else "red", "Game ELF", spec["arg"])
        C("B3", "green" if os.path.isdir(spec["env"].get("PS3_VFS_ROOT", "")) else "red", "Game files (VFS root)",
          spec["env"].get("PS3_VFS_ROOT", "(not set)"))
        C("B4", "green", "Play launcher (only read)", f"{spec['base_bat']} ({len(spec['env'])} switches: "
          + ", ".join(f"{k}={v}" for k, v in sorted(spec["env"].items()) if not k.endswith("_ROOT") and k != "PS3_SAVEDATA_DIR") + ")")
    except Exception as e:
        C("B1", "red", "Latest build / launcher", str(e))
    running = saud_processes()
    C("K1", "red" if running else "green", "No other converted game running", ", ".join(running) or "none")
    lt = PF.read_lock(lock_path)
    ls = PF.lock_state(lt)
    C("K2", "green" if ls == "free" else "red", "GAME_LOCK", f"{ls}: {lt.strip()[:160]}")
    try:
        r = gate(spec or {"extra_env": dict(extra_env or {})})
        C("L1", "green", "Permission level", r["reason"] + (" (normal play: read-only watch)" if not (extra_env) else ""))
    except HL.LevelRefused as e:
        C("L1", "red", "Permission level", str(e))
    C("D1", "green" if os.path.isfile(DIRECTIVE) else "yellow", "Saud's hub directive", DIRECTIVE)
    hits = fixmem_hits(" ".join(f"{k}" for k in (spec or {}).get("env", {})))
    reds = [c["id"] for c in checks if c["status"] == "red"]
    return {"ver": VER, "game": g["title_id"], "checks": checks, "red": reds, "can_run": not reds, "spec": spec,
            "fix_memory_hits_for_launcher_switches": hits, "levels": HL.levels_table()}


def run(g, secs=90, shots=(15, 40, 75), extra_env=None, lock_path=None, sample=(45, 10), log=print):
    lock_path = lock_path or PF.GAME_LOCK
    b = plan(g, extra_env, lock_path)
    if not b["can_run"]:
        return {"ver": VER, "ran": False, "refused": "pre-launch board has RED: " + ", ".join(b["red"]), "board": b}
    spec = b["spec"]
    gate(spec)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(SESSIONS, f"{stamp}_{g['title_id']}")
    os.makedirs(os.path.join(run_dir, "shots"), exist_ok=True)
    _wj(os.path.join(run_dir, "preflight_board.json"), b)
    phys = physics_known(g)
    exe_sha = sha256(spec["exe"])
    env = dict(os.environ)
    env.update(spec["env"])
    for k in ("PS3_SAVEDATA_DIR", "PS3_HDD0_ROOT", "PS3_HDD1_ROOT", "PS3_GAMEDATA_ROOT"):
        if env.get(k):
            os.makedirs(env[k], exist_ok=True)
    os.makedirs(spec["cwd"], exist_ok=True)
    line = (f"{g.get('lock_name', g['title_id'])} {g['title_id']} normal play via SAUD Hub Play&Watch (Salem, "
            f"{time.strftime('%Y-%m-%d %H:%M')}; released when the game closes; old text in {run_dir}\\GAME_LOCK.before.txt)")
    old = PF.take_lock(lock_path, line, run_dir)
    game_log = os.path.join(run_dir, "game.log")
    tl = open(os.path.join(run_dir, "timeline.jsonl"), "w", encoding="utf-8")
    wcsv = open(os.path.join(run_dir, "window.csv"), "w", newline="", encoding="utf-8")
    ww = csv.writer(wcsv)
    ww.writerow(["t", "alive", "fps", "draws", "hung", "cpu_pct", "rss_mb", "title"])
    events, fps, shot_files, hung_s, zero_s = [], [], [], 0, 0

    def ev(t, kind, text):
        e = {"t": round(t, 1), "kind": kind, "text": text}
        events.append(e)
        tl.write(json.dumps(e, ensure_ascii=False) + "\n"); tl.flush()
        log(f"[{e['t']:6.1f}s] {kind}: {text}")
    lf = open(game_log, "wb")
    t0 = time.time()
    p = subprocess.Popen([spec["exe"], spec["arg"]], cwd=spec["cwd"], env=env, stdout=lf, stderr=subprocess.STDOUT,
                         creationflags=0x08000000)
    pid = p.pid
    ev(0, "start", f"pid {pid} {os.path.basename(spec['exe'])} sha256 {exe_sha[:16]}...")
    sp, sp_info = sampler(g, spec["exe"], run_dir, *sample) if sample else (None, {"status": "skipped", "reason": "off"})
    ev(0, "tool", "sampler: " + sp_info["status"] + (" (" + sp_info.get("reason", "") + ")" if sp_info.get("reason") else ""))
    lw = LogWatch(game_log)
    try:
        import psutil
        pp = psutil.Process(pid)
        pp.cpu_percent(None)
    except Exception:
        pp = None
    shot_q, shot_threads, first_win, first_fps, exit_code = sorted(shots), [], None, None, None
    try:
        while True:
            time.sleep(1)
            t = time.time() - t0
            alive = p.poll() is None
            for ln in lw.poll(t):
                ev(t, "error-line", ln)
            if not alive:
                exit_code = p.returncode
                ev(t, "exit", f"the game ended by itself, exit code {exit_code} (0x{exit_code & 0xFFFFFFFF:08X})")
                break
            w = main_window(pid)
            title, hung = (w[1], w[2]) if w else ("", False)
            if w and first_win is None:
                first_win = t; ev(t, "window", f"first window: {title[:120]}")
            m = RX_FPS.search(title)
            f = float(m.group(1)) if m else None
            dm = RX_DRAWS.search(title)
            if f is not None:
                fps.append((t, f))
                if f > 0 and first_fps is None:
                    first_fps = t; ev(t, "fps", f"first frames: {f} FPS")
            hung_s = hung_s + 1 if hung else 0
            zero_s = zero_s + 1 if (f == 0.0) else 0
            if hung_s == 5:
                ev(t, "hang", "Windows marks the window Not Responding for 5 s")
            if zero_s == 5:
                ev(t, "freeze", "window title shows FPS 0 for 5 s")
            cpu = rss = ""
            if pp:
                try:
                    cpu = round(pp.cpu_percent(None) / (os.cpu_count() or 1), 1); rss = round(pp.memory_info().rss / 2**20)
                except Exception:
                    pass
            ww.writerow([round(t, 1), 1, f if f is not None else "", dm.group(1) if dm else "", int(hung), cpu, rss, title[:200]]); wcsv.flush()
            while shot_q and t >= shot_q[0]:
                s = shot_q.pop(0)
                out = os.path.join(run_dir, "shots", f"shot_{s:03d}s.png")
                th = threading.Thread(target=lambda o=out, s=s: shot_files.append((f"{s}s", take_shot(pid, o))), daemon=True)
                th.start(); shot_threads.append(th)
            if t >= secs:
                out = os.path.join(run_dir, "shots", "shot_end.png")
                shot_files.append(("end", take_shot(pid, out)))
                ev(t, "close", "session time over: closing the game cleanly")
                ev(time.time() - t0, "closed", close_cleanly(p, pid) + f", exit code {p.returncode}")
                exit_code = p.returncode
                break
    finally:
        if p.poll() is None:
            close_cleanly(p, pid)
        lf.close()
        for th in shot_threads:
            th.join(timeout=60)
        lw.poll(time.time() - t0)
        restored = PF.restore_lock(lock_path, old, line)
        tl.close(); wcsv.close()
    sp_out = ""
    if sp:
        try:
            sp_out = sp.communicate(timeout=120)[0].decode("utf-8", "replace")[-400:]
        except Exception:
            sp.kill()
        sp_info.update({"status": "ok" if os.path.isfile(sp_info["file"]) else "no output", "tail": sp_out})
    shots_ok = [(lab, pth) for lab, pth in shot_files if pth]
    sheet = contact_sheet(g, shots_ok, os.path.join(run_dir, "contact_sheet.png"))
    vals = [f for t, f in fps if first_fps is not None and t >= first_fps + 3 and f > 0]
    sv = sorted(vals)
    stats = {"samples": len(vals)}
    if vals:
        avg = sum(vals) / len(vals)
        stats.update({"avg_fps": round(avg, 2), "min_fps": min(vals), "max_fps": max(vals),
                      "p5_fps": sv[max(0, int(len(sv) * 0.05) - 1)], "avg_frame_ms": round(1000.0 / avg, 2)})
    gpu = [x[2] for x in lw.gpu]
    with open(game_log, encoding="utf-8", errors="replace") as f:
        logtxt = f.read()
    res = {"ver": VER, "ran": True, "game": g["title_id"], "run_dir": run_dir, "exe": spec["exe"], "exe_sha256": exe_sha,
           "base_bat": spec["base_bat"], "level": "2 (normal play, read-only watch)", "secs": secs,
           "wall_s": round(time.time() - t0, 1), "first_window_s": first_win, "first_frames_s": first_fps,
           "exit_code": exit_code, "crashed": bool(exit_code not in (None, 0) and not any(e["kind"] == "closed" for e in events)),
           "fps": stats, "gpu_busy_ms_per_s": {"samples": len(gpu), "avg": round(sum(gpu) / len(gpu), 1) if gpu else None},
           "flips_rendered_last": lw.flips, "log_lines": lw.lines, "log_markers_top": sorted(lw.markers.items(), key=lambda x: -x[1])[:15],
           "error_kinds": len(lw.errors), "error_first": lw.err_first[:30],
           "hang_or_freeze": [e for e in events if e["kind"] in ("hang", "freeze")],
           "shots": shots_ok, "contact_sheet": sheet, "sampler": sp_info, "physics_inspector": phys,
           "fix_memory_hits": fixmem_hits(logtxt), "lock_restored": restored, "events": events,
           "note": "FPS is read from the game's own window title. FPS alone says nothing about what is on screen: look at the shots."}
    _wj(os.path.join(run_dir, "summary.json"), res)
    with open(os.path.join(run_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary_md(res))
    return res


def summary_md(r):
    L = [f"# Play & Watch: {r['game']} ({r['run_dir']})", "",
         f"- Build: `{r['exe']}` sha256 `{r['exe_sha256']}`", f"- Permission: Level {r['level']}",
         f"- Ran {r['wall_s']} s; first window at {r['first_window_s']} s; first frames at {r['first_frames_s']} s; exit code {r['exit_code']}",
         f"- FPS (window title): {json.dumps(r['fps'])}", f"- GPU busy ms/s: {json.dumps(r['gpu_busy_ms_per_s'])}",
         f"- Log: {r['log_lines']} lines, {r['error_kinds']} error-like line kinds", f"- Hang/freeze events: {len(r['hang_or_freeze'])}",
         f"- Shots: " + ", ".join(p for _, p in r["shots"]), f"- Contact sheet: {r['contact_sheet']}",
         f"- Sampler: {r['sampler'].get('status')} {r['sampler'].get('reason', '')}", f"- GAME_LOCK restored: {r['lock_restored']}", "",
         "## Timeline", ""] + [f"- {e['t']} s {e['kind']}: {e['text']}" for e in r["events"]] + ["", r["note"], ""]
    return "\n".join(L)


# --------------------------------------------------------------------------------------------- cli
def _print(obj, as_json):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    print(json.dumps(obj, indent=1, ensure_ascii=False) if as_json else
          (summary_md(obj) if obj.get("ran") else json.dumps(obj, indent=1, ensure_ascii=False)))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "run", "verify", "levels", "directive"])
    ap.add_argument("--game", default="BCES00301")
    ap.add_argument("--secs", type=int, default=90)
    ap.add_argument("--shots", default="15,40,75")
    ap.add_argument("--no-sampler", action="store_true")
    ap.add_argument("--env", action="append", default=[], help="K=V extra switch = Level 3 experiment (refused unless approved)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "directive":
            print(directive_text() or f"(missing: {DIRECTIVE})"); return 0
        if a.cmd == "levels":
            _print({"levels": HL.levels_table(), "allowed_max": HL.allowed_max(), "approval_switch": HL.approval_state()}, True); return 0
        extra = dict(x.split("=", 1) for x in a.env)
        g = load_profile(a.game)
        if a.cmd == "verify":
            gate({"extra_env": extra}, verify=True)
            raise RuntimeError("verify is not built to run yet")
        if a.cmd == "plan":
            _print(plan(g, extra), True); return 0
        d = directive_text()
        if d:
            print(f"[directive] {DIRECTIVE} ({len(d)} chars) -- read it first", file=sys.stderr)
        r = run(g, a.secs, [int(x) for x in a.shots.split(",") if x.strip()], extra,
                sample=None if a.no_sampler else (45, 10), log=lambda s: print(s, file=sys.stderr, flush=True))
        _print(r, a.json)
        return 0 if r.get("ran") else 1
    except HL.LevelRefused as e:
        _print({"error": "LevelRefused", "reason": str(e)}, True); return 3
    except Exception as e:
        _print({"error": f"{e.__class__.__name__}: {e}"}, True); return 2


if __name__ == "__main__":
    sys.exit(main())
