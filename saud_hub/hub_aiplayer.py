# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""SAUD Hub AI PLAYER + BUG HUNTER (v1, Salem 2026-12-08) -- a local AI plays a converted PS3 game and flags bugs while it plays.

  python hub_aiplayer.py run [--seconds 280] [--mode realtime|lockstep] [--eyes qwen3.5:4b] [--brain qwen3:14b] [--max-steps 400]
  python hub_aiplayer.py commands            print the fixed command set and the pad translation
  python hub_aiplayer.py selftest            translator + parser checks (no game, no AI)
  START_AIPLAYER.bat [same options]          (window-less console run)

Main job = BUG DETECTION (Saud 2026-12-08), playing is the way to reach the screens.
  Hands : the runtime's PAD_FILE channel (same file format as saud.play_session / saud.fast_bot; BTN imported from fast_bot).
          Test instance: PAD_NO_XINPUT=1 + PAD_NO_KEYBOARD=1, so a person touching the pad cannot steer the run.
  Eyes  : screen copy of the game window -> 512 px JPEG -> a local vision model in Ollama (default qwen3.5:4b, Apache-2.0).
  Brain : a local Ollama model (default qwen3:14b, Apache-2.0) picks ONE command from COMMANDS as JSON. Hermes uses the same
          local endpoint (http://localhost:11434/v1); calling Ollama directly avoids a whole agent turn per step.
  Translator (deterministic): command -> PAD_FILE lines.  Bad / unknown AI output -> wait(300) and a counted parse failure.
  Lockstep (Saud's idea): the game process is SUSPENDED while the AI looks and thinks (NtSuspendProcess, no engine change),
          resumed for exactly the command's hold time, then suspended again. Frame-time checks are not judged in lockstep
          (every pause is a fake hitch); freeze / crash / black / stuck still are.
  Bug detectors (deterministic, no AI decides a bug): process exit, crash lines (hub_live.parse_line), no new present
          (freeze), black frames, magenta/green fill (missing texture), stuck screen, AI loop failures; after the run the
          frames CSV + log go through hub_live.replay_session (FPS P95 HIT JIT PSO AUD LATE ADEV SPU SMC ERR).
  Not done in v1: missing-geometry compare against RPCS3 (no reference shots of the same scene and camera exist yet).
Safety: own sandbox inside aiplayer_sessions\\<stamp> (saves are a COPY), never deletes, never edits an exe / bat / ini,
  respects GAME_LOCK.txt (takes it only when free, writes it back free after; backup .bak_<stamp> first), hard time limit.
Data: aiplayer_sessions\\<stamp>\\steps.jsonl + thumbs\\ = Saud's own play data for a future fine-tune. Only local open-licence
  model outputs are stored; no Claude / ChatGPT / Grok / Gemini output is ever written there.
"""
import argparse, base64, ctypes, hashlib, io, json, os, re, shutil, subprocess, sys, threading, time
from ctypes import wintypes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
VER = "aiplayer/1"
sys.path.insert(0, HERE)
from hub_core import _saud_workspace  # noqa: E402
CODEX = _saud_workspace(os.path.dirname(HERE))                           # ...\ps3recomp-v020-test, $SAUD_WORKSPACE or repo root
UNI = os.path.join(CODEX, "SAUD_Universal_Recomp")
LOCK = os.path.join(UNI, "GAME_LOCK.txt")
SESS_DIR = os.path.join(HERE, "aiplayer_sessions")
OLLAMA = os.environ.get("OLLAMA_HOST_URL", "http://localhost:11434")

# ---- PAD_FILE button bits: reuse saud.fast_bot (one source of truth); local copy only if the import fails
try:
    sys.path.insert(0, UNI)
    from saud.fast_bot import BTN, stick_of  # noqa: E402
except Exception:  # pragma: no cover
    BTN = {"SELECT": 0x0001, "L3": 0x0002, "R3": 0x0004, "START": 0x0008, "UP": 0x0010, "RIGHT": 0x0020, "DOWN": 0x0040,
           "LEFT": 0x0080, "L2": 0x0100, "R2": 0x0200, "L1": 0x0400, "R1": 0x0800, "TRIANGLE": 0x1000, "CIRCLE": 0x2000,
           "CROSS": 0x4000, "SQUARE": 0x8000, "STICK": 0x10000}
    _S = [(128, 0), (218, 38), (255, 128), (218, 218), (128, 255), (38, 218), (0, 128), (38, 38)]
    def stick_of(d):
        return (128, 128) if d < 0 else _S[d % 8]

GAMES = {"BLJM60313": {
    "work": os.path.join(os.path.dirname(CODEX), "SAUD_PS3_AutoConverter_work", "BLJM60313"),
    "exe_rel": os.path.join("build_system_ui_v2_2", "SAUD_PS3_BLJM60313.exe"),
    "dev_flash": os.environ.get("SAUD_RPCS3_DEV_FLASH") or os.path.join(os.path.expanduser("~"), "Downloads", "rpcs3-v0.0.40-19155-ec989781_win64_msvc", "dev_flash"),
    "confirm": "CIRCLE", "back": "CROSS",        # Japanese release: O confirms, X goes back
    "pad": {"attack": "SQUARE", "strong": "TRIANGLE", "musou": "CIRCLE", "jump": "CROSS", "guard": "R1", "dodge": "R2"},
}}
FPS = 60.0
DIRS = {"up": 0, "up_right": 1, "right": 2, "down_right": 3, "down": 4, "down_left": 5, "left": 6, "up_left": 7}
DPAD = {"up": "UP", "down": "DOWN", "left": "LEFT", "right": "RIGHT"}
COMMANDS = {   # name: (args, meaning)
    "menu_confirm": ("", "press the confirm button (O on this Japanese release) - title screen, menus, dialogs, skip text"),
    "menu_back": ("", "press the back button (X) - leave a menu"),
    "menu_start": ("", "press START - 'PRESS START' title screen, pause menu"),
    "menu_move": ("dir", "d-pad one step in a menu: up/down/left/right"),
    "go": ("dir, ms", "walk with the left stick: dir = up/down/left/right/up_left/up_right/down_left/down_right, ms 100-2000"),
    "attack": ("", "normal attack combo (Square x3)"),
    "musou": ("", "musou special (O held)"),
    "dodge": ("dir", "evade / jump away (jump + stick)"),
    "wait": ("ms", "press nothing for ms (100-3000): loading screens, movies"),
    "report": ("text", "write a note that something looks wrong (no input)"),
}
MS_MIN, MS_MAX, WAIT_MAX = 100, 2000, 3000


# ---------------------------------------------------------------------------------------------- parser + translator (pure)
def _clamp(v, lo, hi, default):
    try:
        v = int(float(v))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _norm_dir(d, allowed):
    if not isinstance(d, str):
        return None
    d = d.strip().lower().replace("-", "_").replace(" ", "_")
    d = {"upright": "up_right", "upleft": "up_left", "downright": "down_right", "downleft": "down_left",
         "forward": "up", "back": "down", "backward": "down", "north": "up", "south": "down", "east": "right", "west": "left"}.get(d, d)
    return d if d in allowed else None


def parse_command(text):
    """AI output -> {'cmd': name, ...validated args} or None. Accepts a JSON object anywhere in the text, or name(args)."""
    if not isinstance(text, str) or not text.strip():
        return None
    t = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    obj = None
    for m in re.finditer(r"\{[^{}]*\}", t, flags=re.S):
        try:
            obj = json.loads(m.group(0)); break
        except ValueError:
            continue
    if obj is None:
        m = re.search(r"\b(" + "|".join(COMMANDS) + r")\s*(?:\(([^)]*)\))?", t)
        if not m:
            return None
        parts = [p.strip().strip("'\"") for p in (m.group(2) or "").split(",") if p.strip()]
        obj = {"cmd": m.group(1)}
        if obj["cmd"] in ("go",):
            obj.update(dir=parts[0] if parts else None, ms=parts[1] if len(parts) > 1 else 500)
        elif obj["cmd"] in ("menu_move", "dodge"):
            obj["dir"] = parts[0] if parts else None
        elif obj["cmd"] == "wait":
            obj["ms"] = parts[0] if parts else 300
        elif obj["cmd"] == "report":
            obj["text"] = ",".join(parts)
    if not isinstance(obj, dict):
        return None
    name = str(obj.get("cmd") or obj.get("command") or obj.get("action") or "").strip().lower()
    if name not in COMMANDS:
        return None
    out = {"cmd": name}
    if name == "go":
        d = _norm_dir(obj.get("dir"), DIRS)
        if d is None:
            return None
        out.update(dir=d, ms=_clamp(obj.get("ms", 500), MS_MIN, MS_MAX, 500))
    elif name == "menu_move":
        d = _norm_dir(obj.get("dir"), DPAD)
        if d is None:
            return None
        out["dir"] = d
    elif name == "dodge":
        out["dir"] = _norm_dir(obj.get("dir"), DIRS) or "down"
    elif name == "wait":
        out["ms"] = _clamp(obj.get("ms", 300), MS_MIN, WAIT_MAX, 300)
    elif name == "report":
        out["text"] = str(obj.get("text") or obj.get("note") or "")[:200]
    return out


def ms_to_reports(ms):
    return max(1, int(round(ms * FPS / 1000.0)))


def pad_line(mask, n, lx=None, ly=None):
    return f"0x{mask:X} {int(n)}" + (f" {int(lx)} {int(ly)}" if lx is not None else "") + "\n"


def translate(cmd, game="BLJM60313"):
    """validated command -> (list of PAD_FILE lines, game time in ms the input lasts). Deterministic, no AI."""
    g = GAMES[game]; P = g["pad"]
    c = cmd["cmd"]
    if c == "menu_confirm":
        return [pad_line(BTN[g["confirm"]], 6)], 100
    if c == "menu_back":
        return [pad_line(BTN[g["back"]], 6)], 100
    if c == "menu_start":
        return [pad_line(BTN["START"], 6)], 100
    if c == "menu_move":
        return [pad_line(BTN[DPAD[cmd["dir"]]], 6)], 100
    if c == "go":
        n = ms_to_reports(cmd["ms"]); lx, ly = stick_of(DIRS[cmd["dir"]])
        return [pad_line(BTN["STICK"], n, lx, ly)], cmd["ms"]
    if c == "attack":
        return [pad_line(BTN[P["attack"]], 6)] * 3, 300
    if c == "musou":
        return [pad_line(BTN[P["musou"]], 45)], 750
    if c == "dodge":
        lx, ly = stick_of(DIRS[cmd["dir"]])
        return [pad_line(BTN[P["jump"]], 8, lx, ly), pad_line(BTN["STICK"], 12, lx, ly)], 333
    if c == "wait":
        return [], cmd["ms"]
    if c == "report":
        return [], 0
    raise ValueError(f"unknown command {c}")


def cmd_str(cmd):
    if not cmd:
        return "-"
    a = [str(cmd[k]) for k in ("dir", "ms") if k in cmd]
    return cmd["cmd"] + ("(" + ",".join(a) + ")" if a else "")


# ---------------------------------------------------------------------------------------------- image helpers (deterministic)
def _pixels(im):
    f = getattr(im, "get_flattened_data", None)
    return f() if f else im.getdata()


def frame_stats(img):
    """PIL image -> dict(luma, std, magenta_pct, ahash) on a 64x36 grey copy."""
    from PIL import ImageStat
    sm = img.convert("RGB").resize((64, 36))
    g = sm.convert("L")
    st = ImageStat.Stat(g)
    px = list(_pixels(g)); avg = sum(px) / len(px)
    tiny = list(_pixels(g.resize((16, 9)))); tavg = sum(tiny) / len(tiny)
    ah = "".join("1" if p > tavg else "0" for p in tiny)
    rgb = list(_pixels(sm))
    mag = sum(1 for r, gg, b in rgb if r > 200 and b > 200 and gg < 60) / len(rgb)
    grn = sum(1 for r, gg, b in rgb if gg > 200 and r < 50 and b < 50) / len(rgb)
    return {"luma": round(avg, 1), "std": round(st.stddev[0], 1), "fill_pct": round(100 * max(mag, grn), 1), "ahash": ah}


def hamming(a, b):
    return sum(1 for x, y in zip(a or "", b or "") if x != y) + abs(len(a or "") - len(b or ""))


class BugBook:
    """deterministic bug rules over the per-step observations. add() never decides from AI text."""
    SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    def __init__(self, lockstep=False, freeze_s=8.0, black_steps=4, stuck_steps=10):
        self.lockstep, self.freeze_s, self.black_steps, self.stuck_steps = lockstep, freeze_s, black_steps, stuck_steps
        self.items = []; self.black_run = 0; self.stuck_run = 0; self.last_hash = None
        self.last_present_t = None; self.last_presents = -1; self.open = set(); self.zero_steps = 0

    def add(self, kind, sev, t, detail, **ev):
        self.items.append(dict(kind=kind, severity=sev, t_s=round(t, 1), detail=detail, **ev))

    def observe(self, t, st, presents, presents_in_step, cmd, ev, run_ms=0):
        """t = session seconds; st = frame_stats; presents = total presented frames; presents_in_step = new during the step"""
        # freeze: no new present for freeze_s of RUNNING game time (lockstep: 3 resumed steps in a row with 0 presents)
        if self.lockstep:
            # the frames CSV is written in blocks of 64 rows, so one short resumed slice often shows 0 new presents
            # (run 20261208_195151: 5 false freezes). Judge only after freeze_s of RESUMED game time without a new row.
            if presents_in_step:
                self.zero_steps = 0; self.open.discard("freeze")
            else:
                self.zero_steps += run_ms / 1000.0
            if self.zero_steps >= self.freeze_s and "freeze" not in self.open:
                self.open.add("freeze")
                self.add("freeze", "high", t, f"no new frame in {self.zero_steps:.1f} s of resumed lockstep time", **ev)
        else:
            if presents != self.last_presents:
                self.last_presents, self.last_present_t = presents, t
                self.open.discard("freeze")
            elif self.last_present_t is not None and t - self.last_present_t >= self.freeze_s and "freeze" not in self.open:
                self.open.add("freeze")
                self.add("freeze", "high", t, f"no new frame for {t - self.last_present_t:.0f} s (game alive)", **ev)
        # black screen for several steps (a short black is a normal fade / loading)
        self.black_run = self.black_run + 1 if (st["luma"] < 6 and st["std"] < 3) else 0
        if self.black_run == self.black_steps:
            self.add("black_screen", "medium", t, f"black frame for {self.black_steps} steps in a row", **ev)
        if st["fill_pct"] >= 20 and "fill" not in self.open:
            self.open.add("fill"); self.add("missing_texture_fill", "high", t, f"{st['fill_pct']}% of the frame is pure magenta/green", **ev)
        elif st["fill_pct"] < 5:
            self.open.discard("fill")
        # stuck: the same picture for many steps while the AI keeps pressing buttons
        same = self.last_hash is not None and hamming(st["ahash"], self.last_hash) <= 2
        pressing = cmd and cmd.get("cmd") not in ("wait", "report")
        self.stuck_run = self.stuck_run + 1 if (same and pressing) else 0
        if self.stuck_run == self.stuck_steps:
            self.add("stuck_state", "medium", t, f"screen unchanged for {self.stuck_steps} steps while inputs were sent", **ev)
        self.last_hash = st["ahash"]

    def ranked(self):
        return sorted(self.items, key=lambda b: (self.SEV.get(b["severity"], 9), b["t_s"]))


def bug_report_md(stamp, meta, bugs, board_events, notes):
    L = [f"# AI player bug report {stamp}", "", f"Game {meta.get('game')} | exe {meta.get('exe')} | mode {meta.get('mode')} | "
         f"run {meta.get('wall_s')} s wall, {meta.get('game_s')} s game | steps {meta.get('steps')}", "",
         "Rules are deterministic (hub_aiplayer.BugBook + hub_live checks). The AI only plays; it never decides a bug.", ""]
    if not bugs and not board_events:
        L.append("No findings.")
    for i, b in enumerate(bugs, 1):
        L += [f"## {i}. [{b['severity'].upper()}] {b['kind']} at {b['t_s']} s", f"- {b['detail']}",
              f"- screenshot: {b.get('shot', '-')}", f"- last commands: {', '.join(b.get('last_cmds', [])) or '-'}"]
        if b.get("log"):
            L.append("- log lines:"); L += ["      " + x for x in b["log"][-8:]]
        L.append("")
    if board_events:
        L += ["## LIVE board checks that went red (hub_live replay of this run)", ""]
        L += [f"- {e['t']:.0f} s {e['check']} -> {e['to']}: {e['detail']}" for e in board_events]
        L.append("")
    if notes:
        L += ["## Notes", ""] + [f"- {n}" for n in notes]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------------------------- Windows helpers
class WinProc:
    PROCESS_SUSPEND_RESUME = 0x0800

    def __init__(self, pid):
        self.pid = pid; self.suspended = False
        self.h = ctypes.windll.kernel32.OpenProcess(self.PROCESS_SUSPEND_RESUME | 0x1000, False, pid)

    def suspend(self):
        if self.h and not self.suspended:
            ctypes.windll.ntdll.NtSuspendProcess(self.h); self.suspended = True

    def resume(self):
        if self.h and self.suspended:
            ctypes.windll.ntdll.NtResumeProcess(self.h); self.suspended = False


def find_window(pid, cls="ps3recomp_d3d12"):
    import win32gui, win32process
    found = []

    def cb(h, _):
        try:
            if win32gui.GetClassName(h) == cls and win32process.GetWindowThreadProcessId(h)[1] == pid and win32gui.IsWindowVisible(h):
                found.append(h)
        except Exception:
            pass
        return True
    win32gui.EnumWindows(cb, None)
    return found[0] if found else None


def dpi_aware():
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))   # per-monitor v2: real pixel rects at 4K
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def grab(hwnd):
    """the game window's own pixels via PrintWindow(PW_RENDERFULLCONTENT) -- Windows toasts / other windows on top are NOT in
    it (run 20261208_193317: a screen copy showed a 'mobile device setup' toast over the game for the whole run). Call it while
    the game runs (lockstep grabs BEFORE suspending: a suspended window cannot answer PrintWindow). Screen copy only if the
    PrintWindow picture is all black."""
    import win32gui, win32ui
    from PIL import Image, ImageGrab
    # use the WINDOW's own DPI mode on this thread (run 20261208_193936: a DPI-unaware game window at 4K came back as a 1280x720
    # picture in the corner of a 3840x2160 black bitmap, so the eyes saw a ~115 px wide image and made text up)
    u = ctypes.windll.user32; old = None
    try:
        u.GetWindowDpiAwarenessContext.restype = ctypes.c_void_p; u.SetThreadDpiAwarenessContext.restype = ctypes.c_void_p
        u.SetThreadDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        old = u.SetThreadDpiAwarenessContext(u.GetWindowDpiAwarenessContext(hwnd))
    except Exception:
        old = None
    try:
        return _grab(hwnd, win32gui, win32ui, Image, ImageGrab)
    finally:
        if old:
            u.SetThreadDpiAwarenessContext(old)


def _grab(hwnd, win32gui, win32ui, Image, ImageGrab):
    l, t, r, b = win32gui.GetClientRect(hwnd)
    w, h = r - l, b - t
    if w < 8 or h < 8:
        return None
    hdc = win32gui.GetWindowDC(hwnd); mdc = win32ui.CreateDCFromHandle(hdc); sdc = mdc.CreateCompatibleDC()
    bm = win32ui.CreateBitmap(); bm.CreateCompatibleBitmap(mdc, w, h); sdc.SelectObject(bm)
    try:
        ok = ctypes.windll.user32.PrintWindow(hwnd, sdc.GetSafeHdc(), 3)        # PW_CLIENTONLY | PW_RENDERFULLCONTENT
        info = bm.GetInfo(); raw = bm.GetBitmapBits(True)
        img = Image.frombuffer("RGB", (info["bmWidth"], info["bmHeight"]), raw, "raw", "BGRX", 0, 1)
    finally:
        win32gui.DeleteObject(bm.GetHandle()); sdc.DeleteDC(); mdc.DeleteDC(); win32gui.ReleaseDC(hwnd, hdc)
    if ok and img.getbbox() is not None:
        img.info["how"] = "PrintWindow"; return img
    x0, y0 = win32gui.ClientToScreen(hwnd, (l, t))
    img = ImageGrab.grab(bbox=(x0, y0, x0 + w, y0 + h), all_screens=True); img.info["how"] = "screen copy"
    return img


def count_presents(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return 0
    rows = [ln for ln in data.split(b"\n") if ln.strip() and not ln.startswith(b"#")]
    return max(0, len(rows) - 1)


# ---------------------------------------------------------------------------------------------- AI calls (local Ollama only)
EYES_PROMPT = ("You see one screen of the PS3 game Samurai Warriors 3 Z (Japanese text). In at most 45 English words say: "
               "SCREEN = title / main menu / menu / dialog / movie / loading / battle / black / other; what option or text is "
               "highlighted; in battle: is the player character visible, are enemies near, which side, any combo or KO counter number. "
               "Also say if anything looks broken (missing parts, garbage, frozen).")
BRAIN_SYS = ("You control a Samurai Warriors 3 Z player with a PS3 pad. Goal: get from the title screen into a battle and fight, "
             "so testers can find bugs. Answer with ONE JSON object and nothing else. Allowed commands:\n" +
             "\n".join(f'- {k}({a}): {m}' for k, (a, m) in COMMANDS.items()) +
             '\nExamples: {"cmd":"menu_confirm"}  {"cmd":"menu_move","dir":"down"}  {"cmd":"go","dir":"up","ms":800}  '
             '{"cmd":"attack"}  {"cmd":"wait","ms":1000}\n'
             "Use report at most once per screen, then keep playing. Tips: title screen -> menu_start or menu_confirm (never menu_back on the title). Dialogs, tutorial pages and Japanese text boxes -> menu_confirm. Loading or movie -> wait or menu_confirm. "
             "In battle with enemies near -> attack; none visible -> go up for 800-1500 ms. Do not repeat a command that did not "
             "change the screen 4 times; try another.")


def ollama_chat(model, messages, timeout, num_predict=80, fmt=None):
    import requests
    body = {"model": model, "messages": messages, "stream": False, "think": False, "keep_alive": "15m",
            "options": {"temperature": 0, "num_predict": num_predict, "num_ctx": 4096}}
    if fmt:
        body["format"] = fmt
    t0 = time.time()
    r = requests.post(OLLAMA + "/api/chat", json=body, timeout=timeout)
    r.raise_for_status()
    return r.json().get("message", {}).get("content", ""), time.time() - t0


def see(model, img, timeout):
    small = img.convert("RGB"); w = 512; small = small.resize((w, max(8, int(small.height * w / small.width))))
    buf = io.BytesIO(); small.save(buf, "JPEG", quality=70)
    txt, dt = ollama_chat(model, [{"role": "user", "content": EYES_PROMPT, "images": [base64.b64encode(buf.getvalue()).decode()]}],
                          timeout, num_predict=90)
    return txt.strip(), dt, buf.getvalue()


def decide(model, desc, history, timeout):
    h = "; ".join(f"{x['cmd']} -> {x['changed']}" for x in history[-6:]) or "none yet"
    msgs = [{"role": "system", "content": BRAIN_SYS},
            {"role": "user", "content": f"Screen now: {desc}\nLast commands (did the screen change?): {h}\nYour JSON:"}]
    txt, dt = ollama_chat(model, msgs, timeout, num_predict=60, fmt="json")
    return txt.strip(), dt


# ---------------------------------------------------------------------------------------------- lock
def lock_state():
    try:
        return open(LOCK, encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return "free (no lock file)"


def take_lock(text):
    cur = lock_state()
    if not cur.lower().startswith("free"):
        return False, cur
    st = time.strftime("%Y%m%d_%H%M%S")
    if os.path.isfile(LOCK):
        shutil.copy2(LOCK, LOCK + f".bak_{st}_pre_aiplayer")
    open(LOCK, "w", encoding="utf-8").write(text + "\n")
    return True, cur


def release_lock(text):
    st = time.strftime("%Y%m%d_%H%M%S")
    if os.path.isfile(LOCK):
        shutil.copy2(LOCK, LOCK + f".bak_{st}_pre_aiplayer_release")
    open(LOCK, "w", encoding="utf-8").write(text + "\n")


# ---------------------------------------------------------------------------------------------- the run
def tail_lines(path, n=12, pat=None):
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - 65536)); data = f.read().decode("utf-8", errors="replace")
    except OSError:
        return []
    ls = [x.strip()[:220] for x in data.splitlines() if x.strip() and "fps presented" not in x]
    if pat:
        ls = [x for x in ls if re.search(pat, x)]
    return ls[-n:]


def run(a):
    import hub_live as HL
    g = GAMES[a.game]; W = g["work"]; exe = a.exe or os.path.join(W, g["exe_rel"])
    stamp = time.strftime("%Y%m%d_%H%M%S")
    S = os.path.join(SESS_DIR, f"{stamp}_{a.game}_{a.mode}")
    sb = os.path.join(S, "sandbox"); th = os.path.join(S, "thumbs"); bugdir = os.path.join(S, "bug_shots")
    for d in (S, th, bugdir, os.path.join(sb, "cwd"), os.path.join(sb, "hdd0"), os.path.join(sb, "hdd1"), os.path.join(sb, "gamedata")):
        os.makedirs(d, exist_ok=True)
    say = lambda m: print(f"[aiplayer {time.strftime('%H:%M:%S')}] {m}", flush=True)
    if not os.path.isfile(exe):
        raise SystemExit(f"exe not found: {exe}")
    src_saves = os.path.join(W, "game", "saves")
    if os.path.isdir(src_saves) and not a.fresh_saves:
        shutil.copytree(src_saves, os.path.join(sb, "saves"))              # a COPY; the originals are only read
    else:
        os.makedirs(os.path.join(sb, "saves"), exist_ok=True)
    ok, prev = take_lock(f"Salem {time.strftime('%Y-%m-%d %H:%M')} - {a.game} AI player test run ({a.mode}, <= {a.seconds} s, "
                         f"side exe {exe}, sandbox {sb})") if not a.no_lock else (True, "lock skipped")
    if not ok:
        raise SystemExit(f"GAME_LOCK busy: {prev}")
    pad = os.path.join(sb, "pad_ai.txt"); open(pad, "w").close()
    log = os.path.join(S, "game_stdout.log"); frames = os.path.join(S, "frames.csv")
    env = dict(os.environ)
    env.update({"PS3_VFS_ROOT": os.path.join(W, "game"), "PS3_SAVEDATA_DIR": os.path.join(sb, "saves"),
                "PS3_HDD0_ROOT": os.path.join(sb, "hdd0"), "PS3_HDD1_ROOT": os.path.join(sb, "hdd1"),
                "PS3_GAMEDATA_ROOT": os.path.join(sb, "gamedata"), "PS3_TITLE": f"SAUD AI PLAYER - {a.game}",
                "PS3_DEV_FLASH": g["dev_flash"], "SPU_INTERP_UNLIFTED": "1", "FPS_CAP": "60", "D3D12_VSYNC": "1",
                "FRAMELOG": "1", "FRAMELOG_THREADS": "0", "FRAMELOG_FILE": frames, "AUDIO_RATE": "1",
                "PAD_FILE": pad, "PAD_NO_XINPUT": "1", "PAD_NO_KEYBOARD": "1", "SAUD_SETTINGS_OFF": "1"})
    for k in ("SF_HIDPI", "SF_RENDER_SCALE"):
        env.pop(k, None)
    meta = {"ver": VER, "game": a.game, "exe": exe, "mode": a.mode, "eyes": a.eyes, "brain": a.brain, "stamp": stamp,
            "limit_s": a.seconds, "max_steps": a.max_steps, "env_switches": {k: env[k] for k in ("PAD_NO_XINPUT", "PAD_NO_KEYBOARD",
            "SAUD_SETTINGS_OFF", "AUDIO_RATE", "FPS_CAP", "D3D12_VSYNC")}, "data_note": "local open-licence model outputs only"}
    json.dump(meta, open(os.path.join(S, "session_meta.json"), "w"), indent=1)
    bugs = BugBook(lockstep=(a.mode == "lockstep"))
    steps_f = open(os.path.join(S, "steps.jsonl"), "w", encoding="utf-8")
    history, cmds = [], []
    stats = {"steps": 0, "parse_fail": 0, "ai_error": 0, "eyes_s": [], "brain_s": [], "cmd_count": {}, "game_s_lock": 0.0}
    lf = open(log, "w", encoding="utf-8", errors="replace")
    p = subprocess.Popen([exe, os.path.join(W, "game", "PS3_GAME", "USRDIR", "EBOOT.elf")], cwd=os.path.join(sb, "cwd"), env=env,
                         stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    say(f"started pid {p.pid}; session {S}")
    proc = WinProc(p.pid); t0 = time.time(); hwnd = None; end_reason = "time limit"
    T = lambda: time.time() - t0
    last_img = None; last_run_ms = 0; pres_first = None
    try:
        while hwnd is None and T() < 60 and p.poll() is None:
            time.sleep(1); hwnd = find_window(p.pid)
        if hwnd is None:
            end_reason = "no game window in 60 s"; bugs.add("no_window", "critical", T(), end_reason, log=tail_lines(log))
            raise StopIteration
        try:
            import win32gui; win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass
        say(f"window {hwnd}; boot wait {a.boot_s} s (AI starts after it); warming the models")
        def _warm():
            for m in (a.eyes, a.brain):
                try:
                    ollama_chat(m, [{"role": "user", "content": "ok"}], 120, num_predict=1)
                except Exception:
                    pass
        threading.Thread(target=_warm, daemon=True).start()
        while T() < a.boot_s and p.poll() is None:
            time.sleep(1)
        pres_prev = count_presents(frames)
        while T() < a.seconds and stats["steps"] < a.max_steps:
            if p.poll() is not None:
                end_reason = f"game process exited (code {p.returncode})"
                bugs.add("crash_or_exit", "critical", T(), end_reason, last_cmds=cmds[-6:], log=tail_lines(log, 20))
                break
            k = stats["steps"] + 1
            img = grab(hwnd)
            if a.mode == "lockstep":
                proc.suspend()
            if img is None:
                time.sleep(0.5); continue
            last_img = img
            pres = count_presents(frames); new_pres = pres - pres_prev; pres_prev = pres
            if pres_first is None:
                pres_first = pres
            st = frame_stats(img)
            desc, raw, cmd, e_s, b_s, err = "", "", None, 0.0, 0.0, ""
            try:
                desc, e_s, jpg = see(a.eyes, img, a.ai_timeout)
                open(os.path.join(th, f"step_{k:04d}.jpg"), "wb").write(jpg)
                raw, b_s = decide(a.brain, desc, history, a.ai_timeout)
                cmd = parse_command(raw)
                if cmd is None:
                    stats["parse_fail"] += 1
            except Exception as ex:   # timeout / Ollama down -> safe default, counted
                stats["ai_error"] += 1; err = f"{type(ex).__name__}: {str(ex)[:160]}"
            if cmd is None:
                cmd = {"cmd": "wait", "ms": 300, "fallback": True}
            if cmd["cmd"] == "report" and T() - stats.get("last_report_t", -99) < 30:
                cmd = {"cmd": "menu_confirm", "report_rate_limited": cmd.get("text", "")}   # one AI note per 30 s, then keep playing
            elif cmd["cmd"] == "report":
                stats["last_report_t"] = T()
            lines, hold_ms = translate(cmd, a.game)
            changed = "?" if not history else ("yes" if hamming(st["ahash"], history[-1]["hash"]) > 2 else "no")
            if history:
                history[-1]["changed"] = changed
            ev = {"shot": None, "last_cmds": cmds[-6:], "log": tail_lines(log, 10)}
            nb = len(bugs.items)
            bugs.observe(T(), st, pres, new_pres if k > 1 else 1, cmd, ev, run_ms=last_run_ms)
            for b in bugs.items[nb:]:
                sp = os.path.join(bugdir, f"bug_{len(bugs.items):02d}_{b['kind']}_{k:04d}.png"); img.save(sp); b["shot"] = sp
            for ln in tail_lines(log, 40):
                r = HL.parse_line(ln)
                if r and r[0] == "crash" and ln not in {x.get("line") for x in bugs.items}:
                    sp = os.path.join(bugdir, f"bug_{len(bugs.items) + 1:02d}_crashline_{k:04d}.png"); img.save(sp)
                    bugs.add("crash_line", "high", T(), "crash pattern in the game log", line=ln, shot=sp, last_cmds=cmds[-6:],
                             log=tail_lines(log, 12))
            if cmd["cmd"] == "report":
                bugs.add("ai_report", "low", T(), "the AI flagged: " + cmd.get("text", ""), last_cmds=cmds[-6:])
            # ---- act
            g_before = count_presents(frames)
            if a.mode == "lockstep":
                for ln in lines[:1]:
                    open(pad, "w").write(ln)
                proc.resume()
                for ln in lines[1:]:
                    _wait_taken(pad, p); open(pad, "w").write(ln)
                time.sleep((hold_ms + a.settle_ms) / 1000.0)
                last_run_ms = hold_ms + a.settle_ms
            else:
                for ln in lines:
                    _wait_taken(pad, p); open(pad, "w").write(ln)
                time.sleep(min(hold_ms, 400) / 1000.0)
            stats["steps"] = k; stats["eyes_s"].append(e_s); stats["brain_s"].append(b_s)
            stats["cmd_count"][cmd["cmd"]] = stats["cmd_count"].get(cmd["cmd"], 0) + 1
            cs = cmd_str(cmd); cmds.append(cs); history.append({"cmd": cs, "hash": st["ahash"], "changed": "?"})
            rec = {"step": k, "t_s": round(T(), 2), "presents": pres, "frame": st, "thumb": f"thumbs/step_{k:04d}.jpg", "capture": img.info.get("how"),
                   "vision_model": a.eyes, "vision": desc, "brain_model": a.brain, "brain_raw": raw, "cmd": cmd, "pad": lines,
                   "hold_ms": hold_ms, "eyes_s": round(e_s, 2), "brain_s": round(b_s, 2), "error": err}
            steps_f.write(json.dumps(rec, ensure_ascii=False) + "\n"); steps_f.flush()
            say(f"step {k} t={T():.0f}s eyes {e_s:.1f}s brain {b_s:.1f}s -> {cs} | {desc[:90]}")
    except StopIteration:
        pass
    finally:
        proc.resume()
        wall = T()
        if last_img is not None:
            last_img.save(os.path.join(S, "final_frame.png"))
        if p.poll() is None:
            p.terminate()                              # only the process this tool started
            try:
                p.wait(20)
            except Exception:
                p.kill()
        lf.close(); steps_f.close()
        if not a.no_lock:
            release_lock(f"free (Salem released {time.strftime('%Y-%m-%d %H:%M')}, AI player run {stamp} done, no game window left open)")
    # ---- LIVE board replay over this run (frames CSV + log); perf checks only mean something in realtime mode
    board_red, notes = [], []
    try:
        bdir, doc, _ = HL.replay_session(a.game, {"frames": frames if os.path.isfile(frames) else None, "log": log},
                                         out_base=S, meta={"from": "hub_aiplayer", "mode": a.mode}, stamp=stamp)
        perf = {"FPS", "P95", "HIT", "JIT", "PSO"}
        for e in doc["events"]:
            if e["to"] == "red" and not (a.mode == "lockstep" and e["check"] in perf):
                board_red.append(e)
        notes.append(f"LIVE board replay: {bdir} (overall {doc.get('overall')})")
        if a.mode == "lockstep":
            notes.append("lockstep: FPS/P95/HIT/JIT/PSO are not judged (each AI pause is a fake hitch)")
    except Exception as ex:
        notes.append(f"LIVE board replay failed: {type(ex).__name__}: {ex}")
    notes.append("missing-geometry compare vs RPCS3: not in v1 (no RPCS3 reference shot of the same scene/camera)")
    avg = lambda v: round(sum(v) / len(v), 2) if v else None
    game_s = round(count_presents(frames) / FPS, 1)
    stats["game_s_lock"] = max(0.0, (count_presents(frames) - (pres_first or 0)) / FPS)   # game time while the AI played
    summ = {"stamp": stamp, "session": S, "mode": a.mode, "end": end_reason, "wall_s": round(wall, 1), "steps": stats["steps"],
            "game_s_total": game_s, "game_s_while_ai_played": round(stats["game_s_lock"], 1),
            "avg_eyes_s": avg(stats["eyes_s"]), "avg_brain_s": avg(stats["brain_s"]),
            "avg_decision_s": avg([x + y for x, y in zip(stats["eyes_s"], stats["brain_s"])]),
            "parse_fail": stats["parse_fail"], "ai_error": stats["ai_error"], "commands": stats["cmd_count"],
            "bugs": len(bugs.items), "board_red": len(board_red)}
    ai_s = wall - a.boot_s
    summ["decisions_per_game_s"] = round(stats["steps"] / max(0.1, stats["game_s_lock"]), 3)
    json.dump(summ, open(os.path.join(S, "summary.json"), "w"), indent=1)
    rk = bugs.ranked()
    meta.update(wall_s=summ["wall_s"], game_s=game_s, steps=stats["steps"])
    md = bug_report_md(stamp, meta, rk, board_red, notes)
    open(os.path.join(S, f"bugs_{stamp}.md"), "w", encoding="utf-8").write(md)
    json.dump({"meta": meta, "summary": summ, "findings": rk, "board_red": board_red, "notes": notes},
              open(os.path.join(S, f"bugs_{stamp}.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    open(os.path.join(S, "DATA_NOTE.txt"), "w", encoding="utf-8").write(
        "Saud's own play data (fine-tune source): steps.jsonl (frame stats, vision text, chosen command, pad lines, latency) + thumbs\\.\n"
        f"Models: eyes {a.eyes}, brain {a.brain} (local, open licence). No Claude / ChatGPT / Grok / Gemini output is stored here.\n")
    say("SUMMARY " + json.dumps(summ))
    return summ


def _wait_taken(pad, p, timeout=3.0):
    t0 = time.time()
    while os.path.isfile(pad) and os.path.getsize(pad) > 0 and time.time() - t0 < timeout and p.poll() is None:
        time.sleep(0.01)


# ---------------------------------------------------------------------------------------------- CLI
def selftest():
    import test_hub_aiplayer as T, unittest
    r = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromModule(T))
    return 0 if r.wasSuccessful() else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hub_aiplayer", description="SAUD Hub AI player + bug hunter (local models only)")
    sp = ap.add_subparsers(dest="sub")
    r = sp.add_parser("run")
    r.add_argument("--game", default="BLJM60313", choices=sorted(GAMES))
    r.add_argument("--exe", default=None, help="side exe (default build_system_ui_v2_2)")
    r.add_argument("--mode", default="realtime", choices=["realtime", "lockstep"])
    r.add_argument("--seconds", type=int, default=280, help="hard wall-clock limit incl. boot (max 300)")
    r.add_argument("--boot-s", type=int, default=25)
    r.add_argument("--max-steps", type=int, default=400)
    r.add_argument("--eyes", default="qwen3.5:4b")
    r.add_argument("--brain", default="qwen3:14b")
    r.add_argument("--ai-timeout", type=float, default=30.0)
    r.add_argument("--settle-ms", type=int, default=150)
    r.add_argument("--fresh-saves", action="store_true", help="empty save folder instead of a copy of game\\saves")
    r.add_argument("--no-lock", action="store_true", help=argparse.SUPPRESS)
    sp.add_parser("commands"); sp.add_parser("selftest")
    a = ap.parse_args(argv)
    if a.sub == "run":
        a.seconds = min(a.seconds, 300)
        run(a); return 0
    if a.sub == "commands":
        for k, (args, m) in COMMANDS.items():
            ex = {"cmd": k, "dir": "up", "ms": 500, "text": ""}
            c = parse_command(json.dumps(ex)) or {"cmd": k}
            print(f"{k:13s} {args:8s} {m}\n{'':13s} -> {[x.strip() for x in translate(c)[0]]}")
        return 0
    if a.sub == "selftest":
        return selftest()
    ap.print_help(); return 0


if __name__ == "__main__":
    sys.exit(main())
