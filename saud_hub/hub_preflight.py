# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_preflight.py -- SAUD Hub Pre-flight board: check a converted PS3 game BEFORE playing it, in 3 stages.

  Stage 1  Offline checks (no game process): link/build, math, physics, graphics, lock. Each check is GREEN / WARN / RED
           with its reason. Fixed rules only (no AI). RED blocks stage 2 and Play; WARN is shown but does not block.
  Stage 2  Silent boot (optional): starts the exe minimized with no input and the sound muted for a fixed time (default 75 s),
           then closes it and reads its log (crash lines, frames presented, fps, stalls, interpreted SPU code, shader
           compiles). Needs GAME_LOCK.txt to be FREE; it writes its own lock line and puts the old text back afterwards.
  Stage 3  Play: writes a NEW launcher bat from the chosen launch profile and starts it (only when stage 1 has no RED).

Switch panel: every switch name compiled into the game exe (kill switches *_OFF, settings, debug), with what the fix memory /
learned files say about it. A launch profile (preflight_profiles\\launch\\<TITLE>__<name>.json) stores on/off and values;
'make-bat' writes PLAY_<TITLE>_PREFLIGHT_<name>.bat next to the original launchers. Existing bats and exes are never edited.

  python hub_preflight.py                                   open the window (same as START_PREFLIGHT.bat)
  python hub_preflight.py games --json
  python hub_preflight.py switches --game BLJM60313 [--all] --json
  python hub_preflight.py profile-save --game BLJM60313 --name walls_off --set SAUD_JOB_BSS_OFF=1 [--base PLAY_X.bat]
  python hub_preflight.py make-bat --game BLJM60313 [--profile default]
  python hub_preflight.py check  --game BLJM60313 [--profile default] [--json]      exit 0 = no red, 1 = red
  python hub_preflight.py silent --game BLJM60313 [--profile default] [--secs 75] [--json]   starts the game (minimized)
  python hub_preflight.py play   --game BLJM60313 [--profile default] [--hold]               starts the game for Saud
  python hub_preflight.py negcheck --game BLJM60313 [--with-spu]      negative controls: every check fed a fault must catch it
  python hub_preflight.py fixwarn  --game BLJM60313                   every YELLOW check: run its recipe step, re-check, before/after
  python hub_preflight.py spu      --game BLJM60313                   S1/S2 SPU checks alone (hub_spureplay.py)

A marker string in an exe proves the fix code is compiled in, not that it ran. A green board is NOT proof the whole game
works: it means every rule below passed. Silent boot sees only the boot / title part of the game.
Own code (Salem, 2026-12-08). Uses unchanged: hidden_objects.loader_layout, inspectors\\physics\\physics_inspector.py,
..\\test_imgdiff.py, learned\\stale_builds.json (hub_learned.py), hub_cache\\fix_memory.json.
"""
import argparse, ctypes, json, os, re, secrets, shutil, subprocess, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
try:
    from hub_core import _saud_workspace
except Exception:  # pragma: no cover
    sys.path.insert(0, HERE); from hub_core import _saud_workspace
R = _saud_workspace(TOOLS)                                      # $SAUD_WORKSPACE, PC layout, or repo root
sys.path.insert(0, HERE)
PROFILES = os.path.join(HERE, "preflight_profiles")
LAUNCH = os.path.join(PROFILES, "launch")
RUNS = os.path.join(HERE, "preflight_runs")
GAME_LOCK = os.path.join(R, "SAUD_Universal_Recomp", "GAME_LOCK.txt")
FIXMEM = os.path.join(HERE, "hub_cache", "fix_memory.json")
STALE = os.path.join(HERE, "learned", "stale_builds.json")
PHYS = os.path.join(HERE, "inspectors", "physics", "physics_inspector.py")
VER = "preflight-1"
GEN_TAG = "rem SAUD-PREFLIGHT-GENERATED"

RX_NAME = re.compile(rb"(?<![A-Za-z0-9_])((?:SAUD|SF|PS3|FPS|D3D12|FRAMELOG|SPU|RSX)_[A-Z0-9_]{2,40})\x00")
RX_TXT = re.compile(r"\b(?:SAUD|SF|PS3|FPS|D3D12|FRAMELOG|SPU|RSX)_[A-Z0-9_]{2,40}\b")
RX_SAFE_VAL = re.compile(r"^[A-Za-z0-9_.:\\/ ,+\-]*$")
RX_SAFE_NAME = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")

# Settings a player changes (value switches). Kill switches are every *_OFF name (value 1 = that fix OFF).
SETTINGS = {
    "SF_RENDER_SCALE": ("int", "Render scale: guest resolution x N (3 = 1280x720 drawn at 3840x2160)", (1, 4)),
    "SF_HIDPI": ("bool", "DPI-aware borderless window at monitor size (Windows display mode is not changed)", None),
    "FPS_CAP": ("int", "Frame cap in fps (game logic is built for 60)", (1, 240)),
    "D3D12_VSYNC": ("bool", "Present with vsync", None),
    "FRAMELOG": ("bool", "Write a per-present frame-time csv (FRAMELOG_FILE)", None),
    "FRAMELOG_THREADS": ("bool", "Per-thread CPU sampling in the frame log (adds hitches)", None),
    "PS3_MUTE": ("bool", "Mute game sound", None),
    "PS3_NO_AUDIO": ("bool", "No audio device at all", None),
    "SF_AUDIO_TARGET_MS": ("int", "Audio buffer target in ms", (1, 1000)),
    "PS3_AUDIO_BUF_MS": ("int", "Audio buffer in ms", (1, 1000)),
    "SF_PAD_DEADZONE": ("int", "Pad stick dead zone", (0, 32767)),
    "PS3_LANG": ("int", "System language id", (0, 30)),
}
KNOWN_DESC = {   # short names for fixes Saud asks about; the long story comes from the fix memory
    "SAUD_JOB_BSS_OFF": "Walls fix [saud-jobbss]: SPURS job .bss no longer wipes the job input (SW3Z walls)",
    "SAUD_MODLAYOUT_OFF": "Audio fix [saud-modlayout] (SW3Z battle audio)",
    "SF_SHADERCACHE_OFF": "Shader cache on disk (shadercache\\*.sfsc)",
    "SF_PSOCACHE_OFF": "PSO library cache (shadercache\\sf_psolib_v1.bin)",
    "SF_SHADERWARM_OFF": "Shader warm-up thread before play",
}


# ------------------------------------------------------------------------------------------------ small helpers
def _rj(p, default=None):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _wj(p, d):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p + ".tmp", "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, indent=1, ensure_ascii=False)
    os.replace(p + ".tmp", p)


def _stamp():
    return time.strftime("%Y%m%d_%H%M%S")


def backup(p):
    """copy p to p.bak_<stamp>_preflight before it is changed (never deletes)."""
    if os.path.exists(p):
        b = f"{p}.bak_{_stamp()}_preflight"
        n = 1
        while os.path.exists(b):
            n += 1; b = f"{p}.bak_{_stamp()}_preflight{n}"
        shutil.copy2(p, b)
        return b
    return ""


def C(cid, group, status, title, reason, evidence=None):
    return {"id": cid, "group": group, "status": status, "title": title, "reason": reason, "evidence": evidence or []}


def truthy(v):
    return str(v or "").strip() not in ("", "0", "false", "off", "no")


# ------------------------------------------------------------------------------------------------ games / profiles
def games(prof_dir=PROFILES):
    out = []
    if os.path.isdir(prof_dir):
        for f in sorted(os.listdir(prof_dir)):
            if f.endswith(".json"):
                g = _rj(os.path.join(prof_dir, f))
                if g and g.get("title_id"):
                    g["_file"] = os.path.join(prof_dir, f)
                    out.append(g)
    return out


def get_game(tid, prof_dir=PROFILES):
    for g in games(prof_dir):
        if g["title_id"].upper() == str(tid).upper():
            return g
    raise KeyError(f"no pre-flight profile for {tid} (add preflight_profiles\\{tid}.json)")


def base_bat(g, name=""):
    for b in ([name] if name else []) + list(g.get("base_bats", [])):
        p = b if os.path.isabs(b) else os.path.join(g["work_dir"], b)
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(f"no base launcher bat found for {g['title_id']} ({name or g.get('base_bats')})")


def launch_path(tid, name, launch_dir=LAUNCH):
    return os.path.join(launch_dir, f"{tid}__{name}.json")


def load_launch(g, name="default", launch_dir=LAUNCH):
    if not RX_SAFE_NAME.match(name or ""):
        raise ValueError("profile name: letters, digits, _ or - (max 32)")
    p = launch_path(g["title_id"], name, launch_dir)
    d = _rj(p)
    if d is None:
        if name != "default":
            raise FileNotFoundError(f"no launch profile {name} for {g['title_id']}")
        d = {"game": g["title_id"], "name": "default", "base_bat": os.path.basename(base_bat(g)), "env": {}}
    d.setdefault("env", {})
    return d


def validate_env(env):
    for k, v in env.items():
        if not re.match(r"^[A-Z][A-Z0-9_]{1,48}$", k):
            raise ValueError(f"bad switch name {k!r}")
        if not RX_SAFE_VAL.match(str(v)):
            raise ValueError(f"bad value for {k}: {v!r} (no quotes, %, &, |, <, >, ^)")


def save_launch(g, name, env, base="", launch_dir=LAUNCH):
    if not RX_SAFE_NAME.match(name or ""):
        raise ValueError("profile name: letters, digits, _ or - (max 32)")
    env = {k: str(v) for k, v in sorted((env or {}).items())}
    validate_env(env)
    d = {"game": g["title_id"], "name": name, "base_bat": os.path.basename(base_bat(g, base)), "env": env}
    p = launch_path(g["title_id"], name, launch_dir)
    backup(p)
    _wj(p, d)
    return {"file": p, "profile": d}


# ------------------------------------------------------------------------------------------------ bat parse / write
def parse_bat(path):
    """env from `set "K=V"` lines (%~dp0 and earlier vars resolved), the start line, exe + first argument, start dir."""
    d = os.path.dirname(os.path.abspath(path)) + os.sep
    env, lines, start = {}, [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    def res(s):
        s = s.replace("%~dp0", d)
        if os.sep == "/":                       # .bat paths use backslashes; read them as paths on Linux/macOS too
            s = s.replace("\\", "/")
        return re.sub(r"%([A-Za-z0-9_]+)%", lambda m: env.get(m.group(1), m.group(0)), s)
    exe = arg = cwd = ""
    direct = None
    for i, ln in enumerate(lines):
        m = re.match(r'^\s*set\s+"([^=]+)=(.*)"\s*$', ln, re.I) or re.match(r'^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$', ln, re.I)
        if m:
            env[m.group(1)] = res(m.group(2).strip())
        elif re.match(r'^\s*cd\s+/d\s+"([^"]+)"', ln, re.I):
            cwd = res(re.match(r'^\s*cd\s+/d\s+"([^"]+)"', ln, re.I).group(1))
        elif re.match(r"^\s*start\s", ln, re.I) and start is None:
            start = i
        elif direct is None and re.search(r'"[^"]+\.exe"\s+"[^"]+"', ln, re.I) and not ln.lstrip().lower().startswith("rem "):
            direct = i
    idx = start if start is not None else direct
    if idx is not None:
        s = res(lines[idx])
        m = re.search(r'"([^"]+\.exe)"\s+"([^"]+)"', s, re.I)
        if m:
            exe, arg = m.group(1), m.group(2)
        m = re.search(r'/D\s+"([^"]+)"', s, re.I)
        if m:
            cwd = m.group(1)
    return {"env": env, "lines": lines, "start_index": idx, "exe": os.path.normpath(exe) if exe else "",
            "arg": os.path.normpath(arg) if arg else "", "cwd": os.path.normpath(cwd) if cwd else os.path.dirname(path)}


def bat_out_path(g, name):
    return os.path.join(g["work_dir"], f"PLAY_{g['title_id']}_PREFLIGHT_{name}.bat")


def make_bat(g, lp):
    """write PLAY_<TITLE>_PREFLIGHT_<name>.bat: base bat lines + the profile's set lines just before its start line."""
    validate_env(lp["env"])
    src = base_bat(g, lp.get("base_bat", ""))
    pb = parse_bat(src)
    if pb["start_index"] is None:
        raise RuntimeError(f"{src}: no start line")
    out = bat_out_path(g, lp["name"])
    if os.path.exists(out):
        with open(out, encoding="utf-8", errors="replace") as f:
            if GEN_TAG not in f.read():
                raise RuntimeError(f"{out} exists and was not written by the pre-flight board: not touched")
        backup(out)
    L = pb["lines"]
    head = L[:1] if L and L[0].lower().startswith("@echo") else []
    body = L[len(head):pb["start_index"]]
    blk = [f"rem ---- SAUD Pre-flight launch profile '{lp['name']}' ({len(lp['env'])} switch(es)) ----"]
    for k, v in sorted(lp["env"].items()):
        blk.append(f'set "{k}={v}"')
    txt = head + [f"{GEN_TAG} profile={lp['name']} base={os.path.basename(src)} (the base bat is not changed)"] + body + blk + \
        L[pb["start_index"]:]
    with open(out + ".tmp", "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(txt) + "\n")
    os.replace(out + ".tmp", out)
    return out


# ------------------------------------------------------------------------------------------------ exe scan
_EXE = {}


def exe_bytes(path):
    st = os.stat(path)
    k = (os.path.normcase(path), st.st_size, int(st.st_mtime))
    if k not in _EXE:
        _EXE.clear()
        with open(path, "rb") as f:
            _EXE[k] = f.read()
    return _EXE[k]


def exe_has(path, name):
    return (name.encode() + b"\x00") in exe_bytes(path)


def exe_names(path):
    d = exe_bytes(path)
    s = {m.decode() for m in RX_NAME.findall(d)}
    s |= {k for k in SETTINGS if (k.encode() + b"\x00") in d}
    return sorted(s)


def pe_info(path):
    with open(path, "rb") as f:
        h = f.read(4096)
    if h[:2] != b"MZ":
        return None
    o = int.from_bytes(h[0x3C:0x40], "little")
    if o + 6 > len(h) or h[o:o + 4] != b"PE\x00\x00":
        return None
    return {"machine": hex(int.from_bytes(h[o + 4:o + 6], "little"))}


_FMIDX = {}


def fixmem_index(path=FIXMEM):
    if path in _FMIDX:
        return _FMIDX[path]
    idx = {}
    fm = _rj(path, {}) or {}
    pri = {"fix": 0, "cause": 1}
    for e in sorted(fm.get("entries", []), key=lambda e: (pri.get(e.get("kind"), 2), str(e.get("file")), str(e.get("line")))):
        t = e.get("text", "")
        for n in set(RX_TXT.findall(t)):
            o = idx.setdefault(n, {"mentions": 0, "first": None})
            o["mentions"] += 1
            if o["first"] is None:
                i = t.find(n)
                o["first"] = {"kind": e.get("kind"), "heading": e.get("heading", ""), "where": f"{e.get('file')}:{e.get('line')}",
                              "text": t[max(0, i - 90):i + 150].replace("\n", " ")}
    _FMIDX[path] = idx
    return idx


def switches(g, exe, include_debug=False, fm_path=FIXMEM, stale_path=STALE):
    idx = fixmem_index(fm_path)
    markers = (_rj(stale_path, {}) or {}).get("markers", {})
    rows = []
    for n in exe_names(exe):
        kind = "fix" if n.endswith("_OFF") else ("setting" if n in SETTINGS else "debug")
        if kind == "debug" and not include_debug:
            continue
        mk = markers.get(n, {})
        fmi = idx.get(n) or {}
        desc = KNOWN_DESC.get(n) or (SETTINGS[n][1] if n in SETTINGS else "")
        if not desc and fmi.get("first"):
            t = fmi["first"]["text"]; i = t.find(n)
            desc = "fix memory: " + re.sub(r"\s+", " ", t[i:i + 110]).strip()
        rows.append({"name": n, "kind": kind, "type": SETTINGS[n][0] if n in SETTINGS else ("bool" if kind == "fix" else "text"),
                     "desc": desc, "fixlib": mk.get("fixlib"), "known_fix": bool(mk.get("known_fix")),
                     "source": (mk.get("sources") or "")[:200] if isinstance(mk.get("sources"), str) else
                     " ".join((mk.get("sources") or [])[:2]),
                     "fix_memory_mentions": fmi.get("mentions", 0), "fix_memory_first": fmi.get("first")})
    order = {"fix": 0, "setting": 1, "debug": 2}
    return sorted(rows, key=lambda r: (order[r["kind"]], r["name"]))


# ------------------------------------------------------------------------------------------------ lock
def read_lock(p=GAME_LOCK):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def lock_state(text):
    t = (text or "").strip().lower()
    if not t or t.startswith("free"):
        return "free"
    if "saud" in t.split("(")[0] or t.startswith("saud") or "saud-play" in t:
        return "saud"
    return "held"


def take_lock(p, line, run_dir):
    old = read_lock(p)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "GAME_LOCK.before.txt"), "w", encoding="utf-8") as f:
        f.write(old)
    backup(p)
    with open(p, "w", encoding="utf-8") as f:
        f.write(line + "\n")
    return old


def restore_lock(p, old, our_line):
    cur = read_lock(p)
    if cur.strip() != our_line.strip():
        return False                          # somebody else changed it meanwhile: leave theirs
    with open(p, "w", encoding="utf-8") as f:
        f.write(old)
    return True


# ------------------------------------------------------------------------------------------------ display
def display_info():
    """(width, height, refresh Hz) of the primary display, physical pixels (Windows GDI)."""
    try:
        u, gd = ctypes.windll.user32, ctypes.windll.gdi32
        try:
            u.SetProcessDPIAware()
        except Exception:
            pass
        dc = u.GetDC(0)
        w, h, hz = gd.GetDeviceCaps(dc, 118), gd.GetDeviceCaps(dc, 117), gd.GetDeviceCaps(dc, 116)
        u.ReleaseDC(0, dc)
        return int(w), int(h), int(hz)
    except Exception:
        return 0, 0, 0


# ------------------------------------------------------------------------------------------------ external self-tests
def physics_known(tid):
    r = subprocess.run([sys.executable, PHYS, "known", "--game", tid, "--json"], capture_output=True, text=True, timeout=120,
                       cwd=os.path.dirname(PHYS), encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-300:])
    return json.loads(r.stdout)


def physics_schema():
    r = subprocess.run([sys.executable, PHYS, "schema"], capture_output=True, text=True, timeout=60, cwd=os.path.dirname(PHYS),
                       encoding="utf-8", errors="replace")
    return json.loads(r.stdout) if r.returncode == 0 else None


def imgdiff_selftest():
    r = subprocess.run([sys.executable, "-m", "unittest", "test_imgdiff"], capture_output=True, text=True, timeout=300, cwd=TOOLS,
                       encoding="utf-8", errors="replace")
    tail = (r.stderr or "").strip().splitlines()
    ran = re.sub(r" in [\d.]+s$", "", next((l for l in tail if l.startswith("Ran ")), ""))   # no timing: board stays byte-identical
    return r.returncode == 0, f"{ran}; {tail[-1] if tail else ''}".strip("; ")


# ------------------------------------------------------------------------------------------------ stage 1
def offline_board(g, lp, display=display_info, phys=physics_known, schema=physics_schema, imgtest=imgdiff_selftest,
                  lock_path=GAME_LOCK, stale_path=STALE, spu=None):
    tid = g["title_id"]
    checks = []
    src = base_bat(g, lp.get("base_bat", ""))
    pb = parse_bat(src)
    env = dict(pb["env"]); env.update(lp["env"])
    eff = {k: v for k, v in env.items() if v != ""}
    exe = pb["exe"]
    # ---- link / build
    ok_exe = bool(exe) and os.path.isfile(exe)
    pe = pe_info(exe) if ok_exe else None
    if not ok_exe:
        checks.append(C("L1", "Link", "red", "Game exe exists", f"exe not found: {exe or '(no start line in ' + src + ')'}"))
    elif not pe:
        checks.append(C("L1", "Link", "red", "Game exe exists", f"{exe} is not a Windows PE exe"))
    else:
        checks.append(C("L1", "Link", "green", "Game exe exists",
                        f"{os.path.basename(exe)} {os.path.getsize(exe) / 1048576:.1f} MB, PE machine {pe['machine']}, "
                        f"built {time.strftime('%Y-%m-%d %H:%M', time.localtime(os.path.getmtime(exe)))}", [exe]))
    if ok_exe and pe:
        miss = [m for m in g.get("required_markers", []) if not exe_has(exe, m["switch"])]
        off = [m for m in g.get("required_markers", []) if m not in miss and truthy(env.get(m["switch"]))]
        if miss:
            checks.append(C("L2", "Link", "red", "Required fixes compiled in",
                            "missing in this exe: " + "; ".join(f"{m['switch']} ({m['fix']})" for m in miss)))
        elif off:
            checks.append(C("L2", "Link", "red", "Required fixes compiled in",
                            "compiled in but switched OFF by the profile: " + "; ".join(f"{m['switch']}=1 ({m['fix']})" for m in off)))
        else:
            checks.append(C("L2", "Link", "green", "Required fixes compiled in",
                            "; ".join(f"{m['switch']} found ({m['fix']})" for m in g.get("required_markers", [])) or "none required"))
        st = _rj(stale_path)
        if not st:
            checks.append(C("L3", "Link", "warn", "Stale build (fixes other builds of this game have)",
                            "learned\\stale_builds.json missing: run  python hub_learned.py stale"))
        else:
            mine = os.path.normcase(os.path.abspath(exe))
            known = {k for k, v in st.get("markers", {}).items() if v.get("known_fix")}
            have = {}
            for r in st.get("rows", []):
                if r.get("game") == tid and r.get("role") == "live" and os.path.normcase(os.path.abspath(r["exe"])) != mine:
                    for m in r.get("has", []):
                        have.setdefault(m, []).append(r["exe"])
            missing = sorted(m for m in have if m in known and not exe_has(exe, m))
            if missing:
                checks.append(C("L3", "Link", "warn", "Stale build (fixes other builds of this game have)",
                                f"{len(missing)} known fix(es) are in other {tid} builds but NOT in this exe: " + ", ".join(missing),
                                sorted({have[m][0] for m in missing})[:6]))
            else:
                checks.append(C("L3", "Link", "green", "Stale build (fixes other builds of this game have)",
                                f"no known fix of the other {tid} builds is missing here"))
        unknown = sorted(k for k in lp["env"] if not exe_has(exe, k))
        if unknown:
            checks.append(C("L5", "Link", "red", "Profile switches exist in the exe",
                            "the exe never reads these, so they would do nothing: " + ", ".join(unknown)))
        else:
            checks.append(C("L5", "Link", "green", "Profile switches exist in the exe",
                            f"{len(lp['env'])} profile switch(es), all read by this exe"))
    files = [("EBOOT", pb["arg"], "file")] + [(k, pb["env"].get(k, ""), "dir") for k in ("PS3_DEV_FLASH", "PS3_VFS_ROOT")
                                                if k in pb["env"]]
    bad = [f"{n}: {p or '(not set)'}" for n, p, t in files if not (os.path.isfile(p) if t == "file" else (os.path.isdir(p) and os.listdir(p)))]
    checks.append(C("L4", "Link", "red" if bad else "green", "Game files from the launcher exist",
                    ("missing: " + "; ".join(bad)) if bad else "; ".join(f"{n} ok" for n, _, _ in files),
                    [p for _, p, _ in files]))
    # ---- math
    try:
        import hidden_objects as HO
        hp = HO.load_profile(g.get("hidden_objects_title", tid))
    except Exception:
        hp = None
    if hp and hp.get("cull_job") and ok_exe and pe:
        sw = hp["cull_job"].get("fix_switch", "SAUD_JOB_BSS_OFF")
        active = exe_has(exe, sw) and not truthy(env.get(sw))
        io, clo, chi, blo, bhi = HO.loader_layout(hp, active)
        if bhi > blo:
            checks.append(C("M1", "Math", "red", "SPURS job buffer layout (no overlap)",
                            f"job input at LS {hex(io)} overlaps the .bss clear [{hex(clo)},{hex(chi)}) by {bhi - blo} bytes "
                            f"({'fix not in exe' if not exe_has(exe, sw) else sw + '=1'}): the cull input is wiped, objects vanish"))
        else:
            checks.append(C("M1", "Math", "green", "SPURS job buffer layout (no overlap)",
                            f"input at LS {hex(io)}, .bss clear [{hex(clo)},{hex(chi)}) ends before it ({hp['cull_job']['job_name']})"))
    else:
        checks.append(C("M1", "Math", "warn", "SPURS job buffer layout (no overlap)", "no SPURS job model for this game (hidden_objects profile)"))
    w, h, hz = display()
    cap = int(eff.get("FPS_CAP", g.get("default_fps_cap", 60)) or 0) if str(eff.get("FPS_CAP", g.get("default_fps_cap", 60))).isdigit() else 0
    if not hz or not cap:
        checks.append(C("M2", "Math", "warn", "Frame pacing (fps cap vs screen Hz)", f"unknown (screen {hz} Hz, cap {cap})"))
    elif hz % cap == 0:
        checks.append(C("M2", "Math", "green", "Frame pacing (fps cap vs screen Hz)",
                        f"{hz} Hz / {cap} fps = {hz // cap}: every frame stays {hz // cap} refreshes ({1000 * (hz // cap) / hz:.2f} ms), even"))
    else:
        lo_, hi_ = hz // cap, hz // cap + 1
        divs = [x for x in range(cap, 0, -1) if hz % x == 0][:1]
        checks.append(C("M2", "Math", "warn", "Frame pacing (fps cap vs screen Hz)",
                        f"{hz} Hz / {cap} fps = {hz / cap:.2f}: frames stay {lo_} or {hi_} refreshes ({1000 * lo_ / hz:.2f} or "
                        f"{1000 * hi_ / hz:.2f} ms) -> uneven (judder without VRR/G-Sync). Even at {hz} Hz: cap {divs[0] if divs else '?'}; "
                        f"cap {cap} is even on a {cap * 2} Hz screen."))
    gw, gh = g.get("guest_res", [1280, 720])
    sc = str(eff.get("SF_RENDER_SCALE", "1"))
    if not sc.isdigit() or not 1 <= int(sc) <= 4:
        checks.append(C("M3", "Math", "red", "Render scale x guest = screen", f"SF_RENDER_SCALE={sc!r} is not 1..4"))
    elif not w:
        checks.append(C("M3", "Math", "warn", "Render scale x guest = screen", "screen size unknown"))
    else:
        ow, oh = gw * int(sc), gh * int(sc)
        st_ = "green" if (ow, oh) == (w, h) else "warn"
        checks.append(C("M3", "Math", st_, "Render scale x guest = screen",
                        f"{gw}x{gh} x {sc} = {ow}x{oh}, screen {w}x{h}" + ("" if st_ == "green" else
                        (" -> picture is scaled up by the window" if ow < w else " -> more pixels than the screen (GPU work wasted)"))))
    bad = []
    for k, v in eff.items():
        if k in SETTINGS:
            t, _, rng = SETTINGS[k]
            if t == "bool" and v not in ("0", "1"):
                bad.append(f"{k}={v} (0 or 1)")
            if t == "int" and (not v.isdigit() or (rng and not rng[0] <= int(v) <= rng[1])):
                bad.append(f"{k}={v} (whole number {rng[0]}..{rng[1]})")
        elif k.endswith("_OFF") and v not in ("0", "1"):
            bad.append(f"{k}={v} (kill switch: 1 = fix off)")
    checks.append(C("M4", "Math", "red" if bad else "green", "Settings values are valid",
                    ("bad: " + "; ".join(bad)) if bad else f"{sum(1 for k in eff if k in SETTINGS or k.endswith('_OFF'))} setting(s) checked"))
    # ---- physics
    try:
        known = phys(g.get("physics_title", tid))
        n_fixed = n_open = 0
        reds, opens = [], []
        for ki in known:
            s = str(ki.get("status", ""))
            if s.upper().startswith("FIXED"):
                n_fixed += 1
                sws = set(RX_TXT.findall(s + " " + str(ki.get("what_is_known", ""))))
                sws = {x for x in sws if x.endswith("_OFF")}
                for x in sorted(sws):
                    if not (ok_exe and pe and exe_has(exe, x)):
                        reds.append(f"{ki['id']} fixed by {x}, but {x} is not in this exe")
                    elif truthy(env.get(x)):
                        reds.append(f"{ki['id']} fixed by {x}, but the profile turns it off ({x}=1)")
            elif s != "rule":
                n_open += 1; opens.append(f"{ki['id']}: {ki.get('title', '')}")
        if reds:
            checks.append(C("P1", "Physics", "red", "Known physics/collision issues stay fixed", "; ".join(reds)))
        else:
            checks.append(C("P1", "Physics", "green", "Known physics/collision issues stay fixed",
                            f"{n_fixed} fixed issue(s), each fix switch compiled in and on" if n_fixed else "no fixed issue recorded"))
        checks.append(C("P2", "Physics", "warn" if opens else "green", "Open physics questions",
                        ("still open: " + "; ".join(opens)) if opens else "none open"))
    except Exception as e:
        checks.append(C("P1", "Physics", "red", "Physics Inspector ran", f"physics_inspector known failed: {e}"))
    sch = schema()
    checks.append(C("P3", "Physics", "green" if sch and len(sch.get("fields", [])) == 10 else "red", "Physics Inspector schema",
                    f"{len(sch.get('fields', []))} shared finding fields, version {sch.get('version')}" if sch else "schema command failed"))
    # ---- graphics
    cdir = eff.get("SF_SHADERCACHE_DIR") or os.path.join(pb["cwd"], "shadercache")
    if not os.path.isabs(cdir):
        cdir = os.path.join(pb["cwd"], cdir)
    if truthy(eff.get("SF_SHADERCACHE_OFF")):
        checks.append(C("G1", "Graphics", "warn", "Shader / PSO cache", "SF_SHADERCACHE_OFF=1: every shader compiles while playing (hitches)"))
    elif not os.path.isdir(cdir):
        checks.append(C("G1", "Graphics", "warn", "Shader / PSO cache", f"no cache yet ({cdir}): first play compiles shaders (hitches)"))
    else:
        fs = [f for f in os.listdir(cdir) if f.endswith(".sfsc")]
        tot = sum(os.path.getsize(os.path.join(cdir, f)) for f in fs)
        pso = os.path.join(cdir, "sf_psolib_v1.bin")
        psz = os.path.getsize(pso) if os.path.isfile(pso) else 0
        pso_off = truthy(eff.get("SF_PSOCACHE_OFF")); warm_off = truthy(eff.get("SF_SHADERWARM_OFF"))
        stt = "green" if fs and psz and not pso_off and not warm_off else "warn"
        checks.append(C("G1", "Graphics", stt, "Shader / PSO cache",
                        f"{len(fs)} shaders ({tot / 1024:.0f} KB), PSO library {psz / 1024:.0f} KB"
                        + (", PSO cache OFF" if pso_off else "") + (", warm-up OFF" if warm_off else "")
                        + ("" if psz else ", no PSO library yet"), [cdir]))
    ok, det = imgtest()
    checks.append(C("G2", "Graphics", "green" if ok else "red", "Picture compare tool self-test (imgdiff)", det))
    # ---- SPU [spureplay] (hub_spureplay.py): lifted SPU code = run-time captures (S1), interpreter vs lifted replay (S2).
    # spu=None: only for a game with a project\spu folder or a "spu_replay" entry; False: skip; a function: injected (tests).
    if spu is not False and ok_exe and pe:
        try:
            import hub_spureplay as SR
            if callable(spu):
                checks += spu(g, exe)
            elif g.get("spu_replay") or os.path.isdir(SR.game_cfg(g)["project_spu"]):
                checks += SR.board_checks(g, exe, C=C)[0]
        except Exception as e:
            checks.append(C("S1", "SPU", "warn", "Lifted SPU code = code captured at run time", f"hub_spureplay failed: {e}"))
    # ---- lock
    lt = read_lock(lock_path)
    ls = lock_state(lt)
    checks.append(C("K1", "Lock", "red" if ls == "held" else "green", "GAME_LOCK",
                    {"free": "free", "saud": "held by Saud (play)", "held": "held by an agent run"}[ls] + f": {lt.strip()[:160]}",
                    [lock_path]))
    return summarize({"ver": VER, "stage": "offline", "game": tid, "title": g.get("game", ""), "profile": lp["name"],
                      "base_bat": src, "exe": exe, "env": lp["env"], "checks": checks})


def summarize(b):
    cs = b["checks"]
    b["summary"] = {s: sum(1 for c in cs if c["status"] == s) for s in ("green", "warn", "red")}
    red = [c["id"] for c in cs if c["status"] == "red"]
    b["play_allowed"] = not red
    b["verdict"] = "ALL CLEAR (green + warnings)" if not red and b["summary"]["warn"] else ("ALL GREEN" if not red else "BLOCKED by " + ", ".join(red))
    return b


# ------------------------------------------------------------------------------------------------ fixwarn [fixwarn]
RECIPES = os.path.join(PROFILES, "fix_recipes.json")


def _fm_hits(text, fm_path=FIXMEM):
    idx = fixmem_index(fm_path)
    out = []
    for n in sorted(set(RX_TXT.findall(text or ""))):
        f = idx.get(n)
        if f and f.get("first"):
            out.append({"switch": n, "mentions": f["mentions"], "first": f["first"]["where"], "heading": f["first"]["heading"]})
    return out[:12]


def _r_stale(g, lp, chk, ctx):
    exe = ctx["exe"]
    st = _rj(ctx.get("stale_path") or STALE) or {}
    known = {k for k, v in st.get("markers", {}).items() if v.get("known_fix")}
    have = {}
    for r in st.get("rows", []):
        if r.get("game") == g["title_id"] and r.get("role") == "live" and os.path.normcase(os.path.abspath(r["exe"])) != os.path.normcase(os.path.abspath(exe)):
            for m in r.get("has", []):
                have.setdefault(m, set()).add(r["exe"])
    missing = sorted(m for m in have if m in known and not exe_has(exe, m))
    req = [m["switch"] for m in g.get("required_markers", [])]
    rows = {r["exe"]: set(r.get("has", [])) for r in st.get("rows", []) if r.get("game") == g["title_id"] and r.get("role") == "live"}
    cand = sorted(e for e, h in rows.items() if os.path.isfile(e) and all(m in h for m in missing)
                  and all(exe_has(e, x) for x in req))
    src = {m: (st["markers"][m].get("sources") or [""])[0] for m in missing}
    return {"did": [f"re-read learned\\stale_builds.json: {len(missing)} known fix(es) missing in {os.path.basename(exe)}",
                    f"searched {len(rows)} live builds of {g['title_id']}: {len(cand)} have all of them AND the required fixes"],
            "evidence": {"missing": missing, "sources": src, "candidate_builds": cand},
            "blocked_by": ["the exe the launcher starts must CONTAIN these fixes: rebuild it with the current runtime layer / hle_pack "
                           "(side build; runtime_layer .obj files must be rebuilt first), or point a launch profile at a candidate "
                           "build after the owner accepts it as the play build. The board is never pointed at another exe automatically."]}


def _r_pacing(g, lp, chk, ctx):
    w, h, hz = ctx["display"]()
    env = ctx["env"]
    cap = int(env.get("FPS_CAP") or g.get("default_fps_cap", 60)) if str(env.get("FPS_CAP") or g.get("default_fps_cap", 60)).isdigit() else 0
    even = [x for x in range(cap, 0, -1) if hz and hz % x == 0][:3]
    note = (ctx["recipes"].get("games", {}).get(g["title_id"], {}) or {}).get("owner_display", "")
    return {"did": [f"measured screen {w}x{h} @ {hz} Hz, cap {cap}: {hz}/{cap} = {hz / cap if cap else 0:.2f} refreshes per frame"],
            "evidence": {"hz": hz, "cap": cap, "even_caps_at_this_hz": even, "even_hz_for_this_cap": [cap * k for k in (1, 2, 3)]},
            "blocked_by": [f"real options: screen at {cap * 2} Hz (even 2 refreshes), or VRR/G-Sync on, or FPS_CAP={even[0] if even else '?'} "
                           f"(game logic is built for {g.get('default_fps_cap', 60)}: speed at another cap is not proven, see P2)"
                           + (f". Owner: {note}" if note else "")]}


def _r_scale(g, lp, chk, ctx):
    w, h, hz = ctx["display"]()
    gw, gh = g.get("guest_res", [1280, 720])
    k = [x for x in range(1, 5) if gw * x == w and gh * x == h]
    return {"did": [f"screen {w}x{h}, guest {gw}x{gh}"], "evidence": {"exact_scale": k},
            "blocked_by": [] if not k else [f"set SF_RENDER_SCALE={k[0]} in the launch profile (owner choice; the board does not edit profiles)"]}


def _r_physics(g, lp, chk, ctx):
    known = ctx["phys"](g.get("physics_title", g["title_id"]))
    opens = [k for k in known if not str(k.get("status", "")).upper().startswith("FIXED") and k.get("status") != "rule"]
    lt = read_lock(ctx["lock_path"])
    return {"did": [f"physics_inspector known: {len(opens)} open item(s)"],
            "evidence": {"open": [{"id": k["id"], "title": k.get("title", ""), "needs": k.get("what_is_known", "")} for k in opens],
                         "game_lock": lock_state(lt) + ": " + lt.strip()[:120]},
            "blocked_by": [f"{k['id']}: needs a measured game run (GAME_LOCK free; now {lock_state(lt)}) + the RPCS3 reference: "
                           f"{k.get('what_is_known', '')}" for k in opens]}


def _r_shader(g, lp, chk, ctx):
    return {"did": ["read the shader / PSO cache folder"], "evidence": {"reason": chk["reason"]},
            "blocked_by": ["the cache fills only while the game runs (first play compiles shaders); or remove SF_SHADERCACHE_OFF / "
                           "SF_PSOCACHE_OFF / SF_SHADERWARM_OFF from the profile (owner choice)"]}


def _r_spu_cov(g, lp, chk, ctx):
    import hub_spureplay as SR
    extra = (ctx["recipes"].get("games", {}).get(g["title_id"], {}) or {}).get("spu_extra_lift_dirs", [])
    steps = SR.coverage_steps(g, ctx["exe"], extra)
    blk = []
    last = steps[-1] if steps else None
    if steps and steps[0]["covered"] < steps[0]["total"]:
        blk.append(f"S1 reads only the modules compiled into the exe ({steps[0]['pct']}%): a side build of the exe that contains the "
                   f"extra lifts is needed for the board to see {last['pct']}%")
    for u in (last or {}).get("uncovered", []):
        blk.append(f"{u['capture']}: {u['why']}")
    side = (ctx["recipes"].get("games", {}).get(g["title_id"], {}) or {}).get("register_capture_side_copy")
    if side and any("GET history" in b for b in blk):
        blk.append(f"capture change prepared in a side copy ({side}: GET history 64 -> 1024 entries + registers); needs a side "
                   "build and one game run with GAME_LOCK free")
    return {"did": [f"coverage {s['step']}: {s['covered']}/{s['total']} = {s['pct']}%" for s in steps],
            "evidence": {"steps": steps}, "blocked_by": blk}


def _r_spu_replay(g, lp, chk, ctx):
    import hub_spureplay as SR
    cache = _rj(SR.CACHE, {}) or {}
    stale = [k for k in cache if not k.startswith(SR.VER + "|")]
    cs, rows, reps = SR.board_checks(g, ctx["exe"], C=C)
    n = {}
    for x in reps:
        n[x["verdict"]] = n.get(x["verdict"], 0) + 1
    blk = []
    if any(x["verdict"] == "invalid input" for x in reps):
        side = (ctx["recipes"].get("games", {}).get(g["title_id"], {}) or {}).get("register_capture_side_copy", "")
        blk.append("captures carry no registers, so some replays start from stand-ins and overwrite their own code: needs register "
                   f"capture (side copy {side}) + one game run with GAME_LOCK free")
    for x in reps:
        if x["verdict"] in ("incomplete", "error", "differ"):
            blk.append(f"{x['capture']}: {x['verdict']} {x.get('why', '')}".strip())
    extra = []
    for run in (ctx["recipes"].get("games", {}).get(g["title_id"], {}) or {}).get("spu_register_runs", []):
        # evidence only (never changes the board colour): captures taken WITH registers by a side build, replayed against the
        # modules lifted from those very captures
        try:
            g2 = dict(g); g2["spu_replay"] = dict(SR.game_cfg(g), project_spu=run["lift"], captures=run["captures"])
            mods = SR.load_modules(run["lift"])
            _c, _r, _p = SR.board_checks(g2, ctx["exe"], C=C, mods=mods)
            v = {}
            for x in _p:
                v[x["verdict"]] = v.get(x["verdict"], 0) + 1
            extra.append(f"register-capture run {os.path.basename(run['captures'])} (side lift): S1 {_c[0]['status']}, S2 {_c[1]['status'] if len(_c) > 1 else '-'}: "
                         + ", ".join(f"{k} {n_}" for k, n_ in sorted(v.items())))
        except Exception as e:
            extra.append(f"register-capture run {run.get('captures')}: {e.__class__.__name__}: {e}")
    if extra:
        blk.append("a side build (regcap_20261208) captured real registers and its modules replay as above, but the board reads the "
                   "game's own spu_unlifted folder and the modules compiled into the play exe: the play exe must be rebuilt with "
                   "those lifts and the stable runtime must write register captures before the board itself can turn green")
    return {"did": [f"re-ran the replay of {len(reps)} covered capture(s) with harness {SR.VER} ({len(stale)} older cache entr(ies) ignored)",
                    "verdicts: " + ", ".join(f"{v} {k}" for k, v in sorted(n.items()))] + extra,
            "evidence": {"verdicts": n, "replays": [{k: x.get(k) for k in ("capture", "module", "verdict", "pct_all", "pct_touched", "why")}
                                                    for x in reps]},
            "blocked_by": blk}


RUNNERS = {"stale_sources": _r_stale, "pacing_options": _r_pacing, "render_scale": _r_scale, "physics_open": _r_physics,
           "shader_cache": _r_shader, "spu_coverage": _r_spu_cov, "spu_replay_rerun": _r_spu_replay}


def fix_warnings(g, lp, board=None, runners=None, recipes=None, display=display_info, phys=physics_known, lock_path=GAME_LOCK,
                 stale_path=STALE):
    """For every YELLOW check of the stage-1 board: run its recipe step (fix_recipes.json), then re-check the WHOLE board.
    The colour after = what the fresh board says, nothing else: a step that claims success while the check is still
    yellow is reported as 'claim ignored'. Each check says exactly what still blocks it."""
    board = board or (lambda: offline_board(g, lp, display=display, phys=phys, lock_path=lock_path, stale_path=stale_path))
    runners = runners or RUNNERS
    recipes = recipes if recipes is not None else (_rj(RECIPES, {}) or {})
    before = board()
    src = base_bat(g, lp.get("base_bat", "")) if lp is not None else ""
    pb = parse_bat(src) if src else {"env": {}, "exe": ""}
    env = dict(pb["env"]); env.update((lp or {}).get("env", {}))
    ctx = {"exe": pb["exe"], "env": {k: v for k, v in env.items() if v != ""}, "display": display, "phys": phys,
           "lock_path": lock_path, "stale_path": stale_path, "recipes": recipes}
    out = []
    for c in [c for c in before["checks"] if c["status"] == "warn"]:
        rc = recipes.get("checks", {}).get(c["id"])
        r = {"id": c["id"], "title": c["title"], "before": c["status"], "before_reason": c["reason"], "fix_memory": _fm_hits(c["reason"])}
        if not rc or rc.get("runner") not in runners:
            r.update(did=[], blocked_by=[f"no fix recipe for {c['id']} in preflight_profiles\\fix_recipes.json"], evidence={})
        else:
            try:
                res = runners[rc["runner"]](g, lp, c, ctx) or {}
            except Exception as e:
                res = {"did": [], "blocked_by": [f"recipe step failed: {e.__class__.__name__}: {e}"], "evidence": {}}
            r.update(goal=rc.get("goal", ""), did=res.get("did", []), evidence=res.get("evidence", {}), blocked_by=res.get("blocked_by", []),
                     claimed=res.get("claimed"))
        out.append(r)
    after = board()
    ast = {c["id"]: c for c in after["checks"]}
    for r in out:
        a = ast.get(r["id"])
        r["after"] = a["status"] if a else "missing"
        r["after_reason"] = a["reason"] if a else ""
        r["claim_ignored"] = bool(r.get("claimed")) and r["after"] != r.get("claimed")
        if r["after"] == "green":
            r["blocked_by"] = []
    pct = lambda b: round(100.0 * sum(1 for c in b["checks"] if c["status"] == "green") / len(b["checks"]), 1) if b["checks"] else 0.0
    return {"ver": VER, "game": g["title_id"], "before": before["summary"], "after": after["summary"],
            "pct_green_before": pct(before), "pct_green_after": pct(after), "warn_checks": out,
            "red_after": [c["id"] for c in after["checks"] if c["status"] == "red"], "verdict_after": after["verdict"]}


# ------------------------------------------------------------------------------------------------ negative controls [spureplay]
def negative_controls(g, lp, tmp=None, spu=False):
    """Each stage-1 check gets a CLEAN input (it must be good) and one DELIBERATE fault (it must turn bad). Only the input
    each check reads is changed (in memory, or a temp bat / lock / stale file in a temp folder); the real exe, bats, lock
    and profiles are only read. caught = clean was good AND the fault was flagged. spu=True adds hub_spureplay.negatives."""
    import tempfile
    tmp = tmp or tempfile.mkdtemp(prefix="pf_neg_")
    src = base_bat(g, lp.get("base_bat", ""))
    pb = parse_bat(src)
    exe = pb["exe"]
    free = os.path.join(tmp, "lock_free.txt"); held = os.path.join(tmp, "lock_held.txt")
    open(free, "w").write("free (negative-control test)\n"); open(held, "w").write("held by negative-control test agent\n")
    st_clean = os.path.join(tmp, "stale_clean.json"); st_bad = os.path.join(tmp, "stale_bad.json")
    _wj(st_clean, {"markers": {}, "rows": []})
    _wj(st_bad, {"markers": {"SAUD_NEG_FAKEFIX_OFF": {"known_fix": True}},
                 "rows": [{"exe": os.path.join(tmp, "other.exe"), "game": g["title_id"], "role": "live", "has": ["SAUD_NEG_FAKEFIX_OFF"]}]})
    sw = (g.get("required_markers") or [{"switch": "SAUD_JOB_BSS_OFF"}])[0]["switch"]

    def bat_with(exe_path=None, arg=None):
        L = list(pb["lines"]); i = pb["start_index"]
        L[i] = f'start "" /D "{pb["cwd"]}" "{exe_path or exe}" "{arg or pb["arg"]}"'
        f = os.path.join(tmp, f"PLAY_NEG_{len(os.listdir(tmp))}.bat")
        with open(f, "w", encoding="utf-8") as h:
            h.write("\n".join(L[:i] + [L[i]]) + "\n")
        return f
    phys_clean = lambda t: [{"id": "NEG-C1", "status": f"FIXED by {sw}", "title": "neg"}]
    base = dict(display=lambda: (3840, 2160, 120), phys=phys_clean, schema=lambda: {"fields": list("abcdefghij"), "version": "neg"},
                imgtest=lambda: (True, "neg"), lock_path=free, stale_path=st_clean, spu=False)
    # (check, fault, board kwargs, profile env, base bat, bad statuses)
    cases = [
        ("L1", "exe path points to a file that does not exist", {}, {}, bat_with(exe_path=os.path.join(tmp, "NO_SUCH.exe")), ("red",)),
        ("L2", f"required fix switched off ({sw}=1)", {}, {sw: "1"}, None, ("red",)),
        ("L3", "another live build of this game has a known fix this exe lacks", {"stale_path": st_bad}, {}, None, ("warn", "red")),
        ("L4", "EBOOT path does not exist", {}, {}, bat_with(arg=os.path.join(tmp, "NO_EBOOT.elf")), ("red",)),
        ("L5", "profile switch the exe never reads", {}, {"SAUD_NEG_NOT_IN_EXE_OFF": "1"}, None, ("red",)),
        ("M1", f"walls-fix layout off ({sw}=1): job input overlaps .bss clear", {}, {sw: "1"}, None, ("red",)),
        ("M2", "60 fps cap on a 144 Hz screen", {"display": lambda: (3840, 2160, 144)}, {}, None, ("warn", "red")),
        ("M3", "render scale 2 on a 4K screen", {}, {"SF_RENDER_SCALE": "2"}, None, ("warn", "red")),
        ("M4", "FPS_CAP=abc", {}, {"FPS_CAP": "abc"}, None, ("red",)),
        ("P1", "fixed physics issue whose switch is not in the exe", {"phys": lambda t: [{"id": "NEG-C2", "status": "FIXED by SAUD_NEG_NOTCOMPILED_OFF", "title": "neg"}]}, {}, None, ("red",)),
        ("P2", "an open physics question", {"phys": lambda t: phys_clean(t) + [{"id": "NEG-T1", "status": "open", "title": "neg"}]}, {}, None, ("warn", "red")),
        ("P3", "Physics Inspector schema command failed", {"schema": lambda: None}, {}, None, ("red",)),
        ("G1", "shader cache switched off", {}, {"SF_SHADERCACHE_OFF": "1"}, None, ("warn", "red")),
        ("G2", "picture compare self-test failed", {"imgtest": lambda: (False, "neg: 1 failure")}, {}, None, ("red",)),
        ("K1", "GAME_LOCK held by another agent", {"lock_path": held}, {}, None, ("red",)),
    ]
    lp0 = {"name": lp.get("name", "neg"), "base_bat": src, "env": dict(lp.get("env", {}))}
    clean = offline_board(g, lp0, **base)
    cst = {c["id"]: c for c in clean["checks"]}
    rows = []
    for cid, fault, kw, env, bat, bad in cases:
        lp1 = {"name": lp0["name"], "base_bat": bat or src, "env": dict(lp0["env"], **env)}
        b = offline_board(g, lp1, **dict(base, **kw))
        got = next((c for c in b["checks"] if c["id"] == cid), None)
        c0 = cst.get(cid)
        ok0 = bool(c0) and c0["status"] == "green"
        hit = bool(got) and got["status"] in bad
        rows.append({"id": cid, "fault": fault, "clean": c0["status"] if c0 else "missing", "faulty": got["status"] if got else "missing",
                     "expect": "/".join(bad), "caught": ok0 and hit,
                     "note": "" if ok0 else "clean input is not green, so this control proves nothing here",
                     "reason": (got or {}).get("reason", "")[:200]})
    # the gate itself: any red must block Play
    b = offline_board(g, {"name": lp0["name"], "base_bat": src, "env": dict(lp0["env"], **{sw: "1"})}, **base)
    rows.append({"id": "PLAY", "fault": "a red check on the board", "clean": "allowed" if clean["play_allowed"] else "blocked",
                 "faulty": "allowed" if b["play_allowed"] else "blocked", "expect": "blocked",
                 "caught": clean["play_allowed"] and not b["play_allowed"], "note": "", "reason": b["verdict"]})
    if spu:
        try:
            import hub_spureplay as SR
            for r in SR.negatives(g):
                rows.append({"id": r["id"], "fault": r["fault"], "clean": "-", "faulty": r["got"], "expect": r["expect"],
                             "caught": r["caught"], "note": "", "reason": ""})
        except Exception as e:
            rows.append({"id": "S*", "fault": "hub_spureplay.negatives", "clean": "-", "faulty": f"failed: {e}", "expect": "-",
                         "caught": False, "note": "", "reason": ""})
    return {"ver": VER, "game": g["title_id"], "n": len(rows), "caught": sum(1 for r in rows if r["caught"]),
            "missed": [r["id"] for r in rows if not r["caught"]], "rows": rows}


# ------------------------------------------------------------------------------------------------ stage 2: silent boot
RX_PACE = re.compile(r"\[sf-pace1801\] presents=(\d+) in ([\d.]+)s = ([\d.]+) game fps.*?100-250:(\d+) >=250:(\d+).*?max=([\d.]+)")
RX_CRASH = re.compile(r"\[sf-crash\](?! filter installed)|EXCEPTION_[A-Z_]+|access violation|\bFATAL\b|Unhandled exception|abort\(\)", re.I)
RX_INTERP = re.compile(r"\[spu-smc\] NEW site|interpreting unlifted")
RX_SHADER = re.compile(r"\[sf-ft\].*?\((?:pixel shader/PSO compile|vertex shader compile)\) ([\d.]+) ms")


def parse_boot_log(text, cap=60, alive_to_end=True, exit_code=None, secs=0, minimized=None):
    lines = text.splitlines()
    pace = [m.groups() for m in map(RX_PACE.search, lines) if m]
    crash = [l.strip()[:200] for l in lines if RX_CRASH.search(l)]
    interp = sum(1 for l in lines if RX_INTERP.search(l))
    sh = [float(m.group(1)) for m in map(RX_SHADER.search, lines) if m]
    checks = []
    checks.append(C("S1", "Boot", "green" if alive_to_end else "red", "Game kept running",
                    f"ran the full {secs} s, closed by the board" if alive_to_end else f"process ended early (exit code {exit_code})"))
    checks.append(C("S2", "Boot", "red" if crash else "green", "No crash lines in the log",
                    (f"{len(crash)} crash line(s), first: {crash[0]}") if crash else f"{len(lines)} log lines, no crash pattern"))
    pres = sum(int(p[0]) for p in pace)
    checks.append(C("S3", "Boot", "green" if pres else "red", "Frames reached the screen",
                    f"{pres} presents in {len(pace)} pace report(s)" if pres else "no [sf-pace1801] presents line: nothing was drawn"))
    if len(pace) > 2:
        steady = pace[2:]
        fps = [float(p[2]) for p in steady]
        avg = sum(fps) / len(fps)
        checks.append(C("S4", "Boot", "green" if avg >= cap * 0.95 else "warn", "Frame rate after loading",
                        f"average {avg:.1f} fps (min {min(fps):.1f}) over {len(steady)} reports, cap {cap}"
                        + ("" if minimized is not True else " (window was minimized)")))
    else:
        checks.append(C("S4", "Boot", "warn", "Frame rate after loading", f"only {len(pace)} pace report(s): not enough to judge"))
    long_ = sum(int(p[3]) + int(p[4]) for p in pace)
    mx = max((float(p[5]) for p in pace), default=0.0)
    checks.append(C("S5", "Boot", "warn" if long_ else "green", "Stalls (frames over 100 ms)",
                    f"{long_} frame(s) over 100 ms, worst {mx:.1f} ms" if long_ else f"none (worst {mx:.1f} ms)"))
    checks.append(C("S6", "Boot", "warn" if interp else "green", "SPU code run by the slow interpreter",
                    f"{interp} interpreter line(s) (slow path; known cause of load hitches)" if interp else "none"))
    checks.append(C("S7", "Boot", "warn" if any(x > 100 for x in sh) else "green", "Shader compiles while running",
                    f"{len(sh)} compile(s), {sum(sh):.1f} ms total, worst {max(sh, default=0):.1f} ms"))
    if minimized is not None:
        checks.append(C("S8", "Boot", "green" if minimized else "warn", "Ran without disturbing the screen",
                        "game window was minimized" if minimized else "could not keep the game window minimized"))
    return checks


def _pids(image):
    try:
        r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20)
        needle = image.split("*")[0].lower()
        return {int(row.split('","')[1]) for row in r.stdout.splitlines() if row.startswith('"') and needle in row.lower()}
    except Exception:
        return set()


def _minimize_windows(pid):
    """minimize every visible top-level window of pid; returns True when at least one is minimized."""
    try:
        u = ctypes.windll.user32
        found = []
        PROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def cb(hwnd, _):
            p = ctypes.c_ulong()
            u.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
            if p.value == pid and u.IsWindowVisible(hwnd):
                if not u.IsIconic(hwnd):
                    u.ShowWindow(hwnd, 7)            # SW_SHOWMINNOACTIVE
                found.append(bool(u.IsIconic(hwnd)))
            return True
        u.EnumWindows(PROC(cb), 0)
        return bool(found) and all(found)
    except Exception:
        return None


def _spawn(exe, arg, cwd, env, log_path):
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 7                                  # SW_SHOWMINNOACTIVE: first window minimized, no focus
    lf = open(log_path, "wb")
    p = subprocess.Popen([exe, arg], cwd=cwd, env=env, stdout=lf, stderr=subprocess.STDOUT, startupinfo=si,
                         creationflags=0x08000000)       # CREATE_NO_WINDOW (no console window)
    p._saud_log = lf
    return p


def silent_boot(g, lp, secs=None, lock_path=GAME_LOCK, runs_dir=RUNS, spawn=_spawn, minimize=_minimize_windows, board=None,
                sleep=time.sleep):
    secs = int(secs or g.get("silent_boot_secs", 75))
    b1 = board if board is not None else offline_board(g, lp, lock_path=lock_path)
    reds = [c["id"] for c in b1["checks"] if c["status"] == "red"]
    if reds:
        return {"stage": "silent", "game": g["title_id"], "profile": lp["name"], "ran": False, "refused": f"stage 1 has RED: {', '.join(reds)} (fix them first)", "checks": []}
    lt = read_lock(lock_path)
    if lock_state(lt) != "free":
        return {"stage": "silent", "game": g["title_id"], "profile": lp["name"], "ran": False, "refused": f"GAME_LOCK is not free: {lt.strip()[:160]}", "checks": []}
    pb = parse_bat(base_bat(g, lp.get("base_bat", "")))
    env = dict(os.environ)
    env.update({k: v for k, v in pb["env"].items()})
    for k, v in lp["env"].items():
        if v == "":
            env.pop(k, None)
        else:
            env[k] = v
    run_dir = os.path.join(runs_dir, f"{_stamp()}_{g['title_id']}_{lp['name']}_silent")
    os.makedirs(run_dir, exist_ok=True)
    env.pop("SF_HIDPI", None)                                 # borderless monitor-size window would cover the screen
    env.update({"PS3_MUTE": "1", "FRAMELOG": "1", "FRAMELOG_THREADS": "0", "FRAMELOG_FILE": os.path.join(run_dir, "frametime.csv")})
    for k in ("PS3_SAVEDATA_DIR", "PS3_HDD0_ROOT", "PS3_HDD1_ROOT", "PS3_GAMEDATA_ROOT"):
        if env.get(k):
            os.makedirs(env[k], exist_ok=True)
    os.makedirs(pb["cwd"], exist_ok=True)
    line = (f"held SAUD-Preflight silent-boot {g['title_id']} profile={lp['name']} {time.strftime('%Y-%m-%d %H:%M')} "
            f"(auto-release after {secs} s; old text in {run_dir}\\GAME_LOCK.before.txt)")
    old = take_lock(lock_path, line, run_dir)
    log_path = os.path.join(run_dir, "silent_boot.log")
    alive, code, minimized, restored, ran_s = True, None, None, False, 0.0
    try:
        p = spawn(pb["exe"], pb["arg"], pb["cwd"], env, log_path)
        t0 = time.time()
        for i in range(secs):
            sleep(1)
            if p.poll() is not None:
                alive, code = False, p.returncode
                break
            if i in (3, 8, 15, 30):
                m = minimize(p.pid)
                minimized = m if minimized is None or m is False else minimized
        if alive:
            if spawn is _spawn:
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
            else:
                p.kill()
            try:
                p.wait(timeout=20)
            except Exception:
                pass
        if getattr(p, "_saud_log", None):
            p._saud_log.close()
        ran_s = round(time.time() - t0, 1)
    finally:
        restored = restore_lock(lock_path, old, line)
    with open(log_path, encoding="utf-8", errors="replace") as f:
        txt = f.read()
    cap = int(env.get("FPS_CAP", g.get("default_fps_cap", 60)) or 60)
    checks = parse_boot_log(txt, cap, alive, code, secs, minimized)
    res = summarize({"ver": VER, "stage": "silent", "ran": True, "game": g["title_id"], "profile": lp["name"], "secs": secs,
                     "wall_s": ran_s, "run_dir": run_dir, "log": log_path, "lock_restored": restored, "checks": checks})
    _wj(os.path.join(run_dir, "silent_board.json"), res)
    return res


# ------------------------------------------------------------------------------------------------ stage 3: play
def play(g, lp, lock_path=GAME_LOCK, board=None, hold=False, wait_s=40):
    b1 = board if board is not None else offline_board(g, lp, lock_path=lock_path)
    if not b1["play_allowed"]:
        return {"stage": "play", "started": False, "refused": b1["verdict"]}
    lt = read_lock(lock_path)
    ls = lock_state(lt)
    if ls == "held":
        return {"stage": "play", "started": False, "refused": f"GAME_LOCK held by an agent run: {lt.strip()[:160]}"}
    bat = make_bat(g, lp)
    image = g.get("process_image") or os.path.basename(parse_bat(bat)["exe"])
    before = _pids(image)
    subprocess.Popen(["cmd", "/c", bat], cwd=g["work_dir"], creationflags=0x08000000)
    pid = None
    for _ in range(wait_s):
        time.sleep(1)
        new = _pids(image) - before
        if new:
            pid = min(new); break
    res = {"stage": "play", "started": bool(pid), "pid": pid, "bat": bat, "lock": "unchanged (" + ls + ")"}
    if pid and ls == "free":
        run_dir = os.path.join(RUNS, f"{_stamp()}_{g['title_id']}_{lp['name']}_play")
        line = f"held by Saud-play (SAUD Pre-flight Play) {g['title_id']} {time.strftime('%Y-%m-%d %H:%M')} pid {pid}"
        old = take_lock(lock_path, line, run_dir)
        res["lock"] = "taken for Saud-play; released when the game closes"

        def watch():
            while pid in _pids(image):
                time.sleep(5)
            restore_lock(lock_path, old, line)
        th = threading.Thread(target=watch, daemon=not hold)
        th.start()
        if hold:
            th.join()
    return res


# ------------------------------------------------------------------------------------------------ window (local web page)
UI = os.path.join(HERE, "preflight_ui.html")


class App:
    def __init__(self, game=""):
        self.token = secrets.token_hex(8)
        self.game = game
        self.busy = threading.Lock()
        self.live = None                                   # [live] hub_live.Service, created on the first Live-page call

    def handle(self, method, path, q, body):
        g = lambda: get_game(q.get("game") or body.get("game") or self.game or games()[0]["title_id"])
        if path.startswith("/api/live/"):                  # [live] LIVE board (hub_live.py): reads the running game's files only
            import hub_live as HL
            if self.live is None:
                self.live = HL.Service()
            return self.live.handle(path[len("/api/live/"):], q, body, g)
        if path == "/api/games":
            return {"games": [{"title_id": x["title_id"], "game": x.get("game", "")} for x in games()], "default": self.game}
        if path == "/api/state":
            gg = g(); exe = parse_bat(base_bat(gg))["exe"]
            profs = sorted(f.split("__", 1)[1][:-5] for f in os.listdir(LAUNCH) if f.startswith(gg["title_id"] + "__")) \
                if os.path.isdir(LAUNCH) else []
            name = q.get("profile") or "default"
            return {"game": gg["title_id"], "exe": exe, "profiles": sorted(set(["default"] + profs)), "profile": load_launch(gg, name),
                    "switches": switches(gg, exe, include_debug=True) if os.path.isfile(exe) else [],
                    "bats": sorted(f for f in os.listdir(gg["work_dir"]) if f.lower().startswith("play_") and f.lower().endswith(".bat"))}
        if method == "POST" and path == "/api/save":
            r = save_launch(g(), body["name"], body.get("env", {}), body.get("base_bat", ""))
            r["bat"] = make_bat(g(), r["profile"]); return r
        if method == "POST" and path == "/api/fixwarn":
            if not self.busy.acquire(blocking=False):
                return {"error": "another stage is running"}
            try:
                gg = g(); return fix_warnings(gg, load_launch(gg, body.get("profile") or "default"))
            finally:
                self.busy.release()
        if method == "POST" and path in ("/api/check", "/api/silent", "/api/play"):
            if not self.busy.acquire(blocking=False):
                return {"error": "another stage is running"}
            try:
                gg = g(); lp = load_launch(gg, body.get("profile") or "default")
                if path == "/api/check":
                    return offline_board(gg, lp)
                if path == "/api/silent":
                    return silent_boot(gg, lp, secs=body.get("secs"))
                return play(gg, lp)
            finally:
                self.busy.release()
        return {"error": f"unknown {method} {path}"}


def serve(game="", port=0, window=True, page=""):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    app = App(game)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, data, ctype="application/json; charset=utf-8"):
            b = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b)

        def _go(self, method):
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if q.get("t") != app.token:
                return self._send(403, {"error": "bad token"})
            if u.path == "/":
                with open(UI, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if u.path == "/live":                           # [live] the Live board page
                with open(os.path.join(HERE, "live_ui.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            body = {}
            if method == "POST":
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
            try:
                self._send(200, app.handle(method, u.path, q, body))
            except Exception as e:
                self._send(200, {"error": f"{e.__class__.__name__}: {e}"})

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    url = "http://127.0.0.1:%d/%s?t=%s" % (srv.server_address[1], page, app.token) + (f"&game={game}" if game else "")
    print(url, flush=True)
    if window:
        import hub_tools_app as TA
        threading.Timer(0.5, TA.open_window, (url, os.path.join(HERE, "hub_cache"))).start()
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    return 0


# ------------------------------------------------------------------------------------------------ CLI
def _print(obj, as_json):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if as_json:
        print(json.dumps(obj, indent=1, ensure_ascii=False)); return
    if isinstance(obj, dict) and "checks" in obj:
        print(f"== {obj.get('stage')} board  {obj.get('game')}  profile={obj.get('profile')}  -> {obj.get('verdict', obj.get('refused', ''))}")
        for c in obj["checks"]:
            print(f"  [{c['status'].upper():5}] {c['id']:3} {c['group']:8} {c['title']}: {c['reason']}")
        if obj.get("refused"):
            print("  refused:", obj["refused"])
    else:
        print(json.dumps(obj, indent=1, ensure_ascii=False))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="window", choices=["window", "games", "switches", "profile-save", "make-bat", "check",
                                                                  "silent", "play", "negcheck", "spu", "fixwarn"])
    ap.add_argument("--with-spu", action="store_true", help="negcheck: also the SPU replay controls (builds/runs the harness)")
    ap.add_argument("--game", default=""); ap.add_argument("--profile", default="default"); ap.add_argument("--name", default="")
    ap.add_argument("--set", action="append", default=[]); ap.add_argument("--base", default="")
    ap.add_argument("--all", action="store_true"); ap.add_argument("--secs", type=int); ap.add_argument("--hold", action="store_true")
    ap.add_argument("--json", action="store_true"); ap.add_argument("--port", type=int, default=0); ap.add_argument("--no-window", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "window":
            return serve(a.game, a.port, not a.no_window)
        if a.cmd == "games":
            return _print({"games": [{k: v for k, v in x.items() if not k.startswith("_")} for x in games()]}, a.json) or 0
        g = get_game(a.game or games()[0]["title_id"])
        if a.cmd == "switches":
            exe = parse_bat(base_bat(g))["exe"]
            rows = switches(g, exe, a.all)
            return _print({"game": g["title_id"], "exe": exe, "count": len(rows), "switches": rows}, True) or 0
        if a.cmd == "profile-save":
            env = dict(s.split("=", 1) for s in a.set)
            r = save_launch(g, a.name or a.profile, env, a.base); r["bat"] = make_bat(g, r["profile"])
            return _print(r, True) or 0
        lp = load_launch(g, a.profile)
        if a.cmd == "make-bat":
            return _print({"bat": make_bat(g, lp)}, True) or 0
        if a.cmd == "check":
            b = offline_board(g, lp); _print(b, a.json); return 0 if b["play_allowed"] else 1
        if a.cmd == "fixwarn":
            r = fix_warnings(g, lp); _print(r, True); return 0 if not any(x["after"] == "warn" for x in r["warn_checks"]) else 1
        if a.cmd == "negcheck":
            r = negative_controls(g, lp, spu=a.with_spu); _print(r, True); return 0 if not r["missed"] else 1
        if a.cmd == "spu":
            import hub_spureplay as SR
            cs, rows, reps = SR.board_checks(g, parse_bat(base_bat(g, lp.get("base_bat", "")))["exe"], C=C)
            _print({"checks": cs, "codecheck": rows, "replays": reps}, True); return 1 if any(c["status"] == "red" for c in cs) else 0
        if a.cmd == "silent":
            b = silent_boot(g, lp, a.secs); _print(b, a.json); return 0 if b.get("ran") and b.get("play_allowed") else 1
        if a.cmd == "play":
            return _print(play(g, lp, hold=a.hold), True) or 0
    except Exception as e:
        _print({"error": f"{e.__class__.__name__}: {e}"}, True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
