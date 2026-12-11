# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""SAUD Hub LIVE board - "live surgery" switches + auto A/B (part of hub_live.py; not a separate tool).

The game build build_system_ui_v2_3_live polls one small text file (saud_live.ctl, key=integer) and applies the keys while it runs:
no restart, no code patching - a switch is a variable the running code already reads (see src\\saud_live_ctl.h).  This module
  * knows which switches are LIVE and which need a RESTART (REGISTRY / RESTART_ONLY below; honest, with the reason),
  * writes the control file atomically (one writer: the hub) and reads the game's ack files (what the game really applied),
  * logs every flip as a timeline event of the live board (check "SW:<key>", kind "toggle"),
  * measures a flip: the same 11 checks over the window before and after it (window_eval),
  * AUTO A/B: for every live switch flip OFF/ON/ON/OFF for a fixed window each, compare the checks with the board's fixed
    thresholds, mark the winner, write a recommended profile (json + ctl + a NEW launch bat). Never touches saud_settings.ini
    or the stable launch bats.
No AI: deterministic rules only.  A difference smaller than the noise (or than the spread between the two repeats) is reported as
"no measurable difference" - never as a win.
  python hub_surgery.py list   --game BLJM60313
  python hub_surgery.py set    --game BLJM60313 --ctl PATH aniso=16 fxaa=1      (value "default" removes the key)
  python hub_surgery.py reset  --game BLJM60313 --ctl PATH
  python hub_surgery.py ab     --game BLJM60313 --ctl PATH [--keys a,b] [--window 25] [--settle 6] [--attach]   (needs a running live build)
"""
import argparse, bisect, csv, json, math, os, re, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_preflight as PF  # noqa: E402

VER = "surgery-1"
CTL_NAME = "saud_live.ctl"
AB_DIR = os.path.join(HERE, "live_ab")
PROFILE_DIR = os.path.join(HERE, "live_profiles")
RX_KEY = re.compile(r"^[a-z][a-z0-9_]{1,23}$")

# ---------------------------------------------------------------------------------------------- the switches
# values: (value, label). launch = what a normal launch of the build has. cls (auto A/B): perf = the numbers decide; quality = a visual feature
# (the numbers can only show its cost: tie -> keep it ON); fix = a correctness fix (never switched off by numbers; deltas are reported);
# none = not part of auto A/B (reason in why).
def _o(*a):
    return [{"v": v, "label": l} for v, l in a]


REGISTRY = [
    {"key": "aniso", "title": "Anisotropic filtering", "group": "Video", "values": _o((0, "Off (guest state)"), (2, "2x"), (4, "4x"), (8, "8x"), (16, "16x")),
     "launch": 0, "env": "SF_ANISO", "needs": "", "effect": "Sharper textures at a slant. Same code path as the F10 menu row; new samplers are created, none rewritten.",
     "ab": {"off": 0, "on": 16, "cls": "quality", "why": "visual quality is not measured by the board; only its cost is"}},
    {"key": "fxaa", "title": "FXAA edge smoothing", "group": "Video", "values": _o((0, "Off"), (1, "On")), "launch": 0, "env": "SF_AA",
     "needs": "SF_HIDPI=1 at start (the present pass)", "effect": "Edge smoothing in the final present pass.",
     "ab": {"off": 0, "on": 1, "cls": "quality", "why": "visual quality is not measured by the board; only its cost is"}},
    {"key": "vsync", "title": "VSync", "group": "Video", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "D3D12_VSYNC", "needs": "",
     "effect": "Present on the vblank or at once. Off can tear; the FPS cap still paces the game.",
     "ab": {"off": 0, "on": 1, "cls": "perf", "why": "pacing and frame times are measured"}},
    {"key": "fps_cap", "title": "FPS cap", "group": "Video", "values": _o((0, "Unlimited"), (30, "30"), (60, "60"), (120, "120"), (144, "144")), "launch": 60,
     "env": "FPS_CAP", "needs": "", "effect": "The pacer reads the cap every present. The game logic is built for 60.",
     "ab": {"cls": "none", "why": "a setting, not a fix: the FPS check is defined against the cap"}},
    {"key": "fps_hud", "title": "FPS counter on screen", "group": "Video", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "SAUD_FPS_HUD", "needs": "",
     "effect": "Top-left counter.", "ab": {"off": 0, "on": 1, "cls": "perf", "why": "its cost is measured"}},
    {"key": "frame_gen", "title": "Frame generation target", "group": "Video", "values": _o((0, "Off"), (60, "60"), (120, "120"), (144, "144")), "launch": 0,
     "env": "SAUD_FG_TARGET", "needs": "SF_HIDPI=1 at start", "effect": "Generated frames between real ones; the game keeps its own speed.",
     "ab": {"cls": "none", "why": "changes what the FPS check counts (presented frames)"}},
    {"key": "hdr10", "title": "HDR10 output", "group": "Video", "values": _o((0, "Off"), (1, "On")), "launch": 0, "env": "SAUD_HDR10",
     "needs": "SF_HIDPI=1 at start and Windows HDR on for the screen", "effect": "PQ-encoded output.",
     "ab": {"cls": "none", "why": "a display mode: the checks cannot judge it"}},
    {"key": "poly_offset", "title": "Polygon offset (decal depth bias)", "group": "Fixes", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "POLY_OFFSET_OFF (inverted)",
     "needs": "", "effect": "Read per draw. Off shows z-fighting on decals if the game uses polygon offset.",
     "ab": {"off": 0, "on": 1, "cls": "fix", "why": "correctness is visual: the board reports only the performance difference"}},
    {"key": "tex_gamma", "title": "Texture gamma control bits", "group": "Fixes", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "TEX_GAMMA_OFF (inverted)",
     "needs": "", "effect": "Read per draw. Off changes brightness of gamma-tagged textures.",
     "ab": {"off": 0, "on": 1, "cls": "fix", "why": "correctness is visual: the board reports only the performance difference"}},
    {"key": "disp_tex", "title": "Display-buffer copy [saud-disptex]", "group": "Fixes", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "SAUD_DISP_TEX_OFF (inverted)",
     "needs": "", "effect": "A display buffer sampled in the same frame reads a copy of the backbuffer. Off can show the wrong image in effects that sample it.",
     "ab": {"off": 0, "on": 1, "cls": "fix", "why": "correctness is visual: the board reports only the performance difference"}},
    {"key": "fp_memo", "title": "Fragment-program hash memo", "group": "Performance", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "SF_MEMO_OFF (inverted)",
     "needs": "", "effect": "Skips re-hashing the same fragment program on consecutive draws. A pure cache: the result is the same.",
     "ab": {"off": 0, "on": 1, "cls": "perf", "why": "render-thread time is measured"}},
    {"key": "audio_drift", "title": "Audio drift correction [saud-drift]", "group": "Audio", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "SAUD_AUDIO_DRIFT_OFF (inverted)",
     "needs": "", "effect": "Keeps the device queue at its start level (1/32 block per block). Off = catch-up only when the queue is nearly empty.",
     "ab": {"off": 0, "on": 1, "cls": "perf", "why": "audio holes, late writes and device slips are measured"}},
    {"key": "audio_follow", "title": "Follow the default audio device", "group": "Audio", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "SF_AUDIO_FOLLOW_OFF (inverted)",
     "needs": "", "effect": "Only matters when the Windows default output changes or fails.",
     "ab": {"cls": "none", "why": "no effect to measure unless the device changes"}},
    {"key": "audio_rate_log", "title": "Audio measurement log lines", "group": "Diagnostics", "values": _o((0, "Off"), (1, "On")), "launch": 1, "env": "AUDIO_RATE",
     "needs": "", "effect": "Turns on the [audio-rate] / [saud-audio] lines that the AUD, LATE and ADEV checks read. Changes nothing else.",
     "ab": {"cls": "none", "why": "a diagnostic"}},
]
KEYS = [r["key"] for r in REGISTRY]
BYKEY = {r["key"]: r for r in REGISTRY}

RESTART_ONLY = [
    {"title": "Render resolution (SF_RENDER_SCALE)", "why": "the game colour targets and depth buffer are created at start; the live-scale code exists only in Strikeforce (patch_live_rscale, [sf-lrs]) and is not in this SW3Z build. Use the F10 menu: it saves for the next start."},
    {"title": "SF_HIDPI (present pass / borderless window)", "why": "swap chain and present pass are created at start."},
    {"title": "SPU modules (Claude's B set, [saud-modlayout])", "why": "compiled into the exe: a different set is a different exe."},
    {"title": "Walls fix [saud-jobbss] (SAUD_JOB_BSS_OFF)", "why": "read once when SPURS jobs start; flipping it later would mix two behaviours."},
    {"title": "Audio mix pacing (SF_MIXPACE_OFF) and buffer target (SF_AUDIO_TARGET_MS, SF_AUDIOLAT1814_OFF)", "why": "choose the mixer loop / stream size when the device opens."},
    {"title": "Vertex packing (SAUD_VTXPACK_OFF), fragment buffer (SF_FPBUF_OFF)", "why": "change shader text / vertex layout that cached shaders already assume."},
    {"title": "Shader / PSO / texture caches (SF_SHADERCACHE_OFF, SAUD_TEXCACHE_OFF, PS3_ASYNC_SHADERS)", "why": "set up at start; cached objects would go out of step."},
    {"title": "SPU_INTERP_UNLIFTED and the other SPU_* options", "why": "read once by the SPU runtime."},
]

NOISE = {"FPS": 1.0, "P95": 1.0, "HIT": 1.0, "JIT": 0.5, "PSO": 2.0, "AUD": 0.5, "LATE": 2.0, "ADEV": 1.0, "SPU": 10.0}
AB_CHECKS = ["FPS", "P95", "HIT", "JIT", "PSO", "AUD", "LATE", "ADEV", "SPU", "ERR"]
RANK = {"grey": 0, "green": 1, "yellow": 2, "red": 3}


# ---------------------------------------------------------------------------------------------- control file + acks
def ctl_text(values, seq, note=""):
    lines = ["# SAUD Hub live surgery (written by hub_surgery.py). key=integer. A key that is missing = the launch value.", f"seq={int(seq)}"]
    if note:
        lines.append("# " + re.sub(r"[\r\n]+", " ", note)[:160])
    lines += [f"{k}={int(v)}" for k, v in sorted(values.items())]
    return "\n".join(lines) + "\n"


def write_atomic(path, text, tries=40):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".new"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    err = None
    for _ in range(tries):                       # the game may hold the file open for a moment while it reads it
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:
            err = e; time.sleep(0.05)
    raise err


def read_ctl(path):
    vals, seq = {}, 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = re.match(r"^\s*([a-z_]+)\s*=\s*(\d+)\s*$", ln)
                if m:
                    if m.group(1) == "seq":
                        seq = int(m.group(2))
                    elif m.group(1) in BYKEY:
                        vals[m.group(1)] = int(m.group(2))
    except OSError:
        pass
    return vals, seq


def ack_path(ctl, tag):
    base, _ = os.path.splitext(ctl)
    return f"{base}.ack_{tag}.txt"


def read_ack(ctl):
    """-> {tag: {seq, pid, keys[], applied{}}} for the units that wrote an ack file (gfx, audio)."""
    out = {}
    for tag in ("gfx", "audio"):
        try:
            with open(ack_path(ctl, tag), encoding="utf-8", errors="replace") as f:
                d = {"seq": 0, "pid": 0, "keys": [], "applied": {}, "mtime": os.path.getmtime(ack_path(ctl, tag))}
                for ln in f:
                    k, _, v = ln.strip().partition("=")
                    if k == "seq":
                        d["seq"] = int(v or 0)
                    elif k == "pid":
                        d["pid"] = int(v or 0)
                    elif k == "keys":
                        d["keys"] = [x for x in v.split(",") if x]
                    elif k.startswith("applied."):
                        d["applied"][k[8:]] = int(v)
                out[tag] = d
        except (OSError, ValueError):
            pass
    return out


def exe_dir_of(image):
    """folder of the running <image> (None when it is not running or there are several: then the caller must give --ctl)."""
    pids = sorted(PF._pids(image))
    if len(pids) != 1:
        return None
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pids[0])        # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        buf = ctypes.create_unicode_buffer(1024); n = ctypes.c_ulong(1024)
        ok = k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)); k.CloseHandle(h)
        return os.path.dirname(buf.value) if ok else None
    except Exception:
        return None


# ---------------------------------------------------------------------------------------------- measuring a window of the board
def _slice(ts, a, b):
    return bisect.bisect_left(ts, a), bisect.bisect_right(ts, b)


def window_eval(L, board, t0, t1):
    """The 11 checks of hub_live.Board over exactly [t0, t1] of the recorded data (same rules and thresholds as the live board; every
    window of the rule = the span).  -> {check: (status, value, detail)}.  Read only: the live board is not touched."""
    span = max(1.0, float(t1) - float(t0))
    th = {"window_s": span, "aud_window_s": span, "late_window_s": span, "adev_window_s": span, "smc_window_s": span, "spu_window_s": 1e9,
          "warmup_s": 0.0, "stall_red_s": 1e9, "stall_end_s": 1e9}
    sb = L.Board(board.game, board.cap, board.refresh, th=th)
    i, j = _slice(board.f_t, t0, t1)
    for k in range(i, j):
        sb.add_frame(board.f_t[k] - t0, board.f_dt[k], board.f_comp[k])
    sb.seen = dict(board.seen)
    for name in ("pace", "ar", "lead", "shader"):
        src = getattr(board, name); ts = [x[0] for x in src]; i, j = _slice(ts, t0, t1)
        getattr(sb, name).extend([(x[0] - t0, x[1]) for x in src[i:j]])
    for name in ("slips",):                                      # cumulative counters: need the sample before the window as the baseline
        src = getattr(board, name); ts = [x[0] for x in src]; i, j = _slice(ts, t0, t1)
        if src[i:j]:
            if i > 0:
                getattr(sb, name).append((-1.0, src[i - 1][1]))
            else:
                getattr(sb, name).append((-1.0, src[i][1]))
            getattr(sb, name).extend([(x[0] - t0, x[1]) for x in src[i:j]])
    sb.smc.extend([t - t0 for t in board.smc if t0 <= t <= t1])
    sb.err.extend([(t - t0, ln) for t, ln in board.err if t <= t1])      # a crash line earlier in the session still counts
    s0 = int(math.floor(t0))
    for sec, b in board.mix.items():
        if s0 < sec <= int(math.floor(t1)):
            sb.mix[sec - s0] = list(b)
    ts = [x[0] for x in board.spu]; i, j = _slice(ts, t0, t1)
    pre = [board.spu[i - 1]] if i > 0 else []
    for x in pre + board.spu[i:j]:
        sb.spu.append((x[0] - t0, x[1], x[2], x[3], x[4]))
    return sb.evaluate(span)


def status_rank(s):
    return RANK.get(s, 0)


def check_metric(cid, val, cap):
    """lower is better. FPS is best when it equals the cap."""
    if val is None:
        return None
    return abs(val - cap) if cid == "FPS" else float(val)


def compare_variants(offs, ons, cap):
    """offs / ons: lists (one per repeat) of window_eval dicts. Deterministic rule:
      per check and variant: status = worst over the repeats, value = mean over the repeats, spread = max - min over the repeats.
      A check with no data (grey) in either variant is not compared.  Better status wins (counts 2).  Same status: the value wins (counts 1)
      only if it differs by more than the check's noise AND than the spread of both variants' repeats.
      ERR (crash line): the variant that crashed loses outright.
      net = ON points - OFF points: > 0 ON wins, < 0 OFF wins, 0 = no measurable difference."""
    rows = {}; net = 0; on_pts = off_pts = 0; crash = None
    for cid in AB_CHECKS:
        def agg(runs):
            sts = [r[cid][0] for r in runs if cid in r]; vals = [check_metric(cid, r[cid][1], cap) for r in runs if cid in r and r[cid][1] is not None]
            raw = [r[cid][1] for r in runs if cid in r and r[cid][1] is not None]
            if not sts:
                return None
            st = max(sts, key=status_rank) if "grey" not in sts else "grey"
            return {"status": st, "value": (sum(raw) / len(raw)) if raw else None, "metric": (sum(vals) / len(vals)) if vals else None,
                    "spread": (max(vals) - min(vals)) if len(vals) > 1 else 0.0, "n": len(raw), "statuses": sts, "values": raw}
        a, b = agg(offs), agg(ons)
        row = {"off": a, "on": b, "winner": "nodata", "note": ""}
        if a and b and a["status"] != "grey" and b["status"] != "grey":
            if cid == "ERR":
                if a["status"] != b["status"]:
                    row["winner"] = "on" if status_rank(a["status"]) > status_rank(b["status"]) else "off"; crash = row["winner"]
                else:
                    row["winner"] = "tie"
            elif status_rank(a["status"]) != status_rank(b["status"]):
                row["winner"] = "on" if status_rank(b["status"]) < status_rank(a["status"]) else "off"; row["note"] = "status"
            else:
                d = (a["metric"] - b["metric"]) if (a["metric"] is not None and b["metric"] is not None) else 0.0   # > 0: ON is lower = better
                lim = max(NOISE.get(cid, 0.0), a["spread"], b["spread"])
                if abs(d) > lim:
                    row["winner"] = "on" if d > 0 else "off"; row["note"] = "value"
                else:
                    row["winner"] = "tie"; row["note"] = f"difference {abs(d):.2f} <= noise {lim:.2f}"
            pts = 2 if row["note"] == "status" else 1
            if row["winner"] == "on":
                on_pts += pts
            elif row["winner"] == "off":
                off_pts += pts
        rows[cid] = row
    net = on_pts - off_pts
    if crash:
        verdict = crash
    else:
        verdict = "on" if net > 0 else ("off" if net < 0 else "none")
    compared = sum(1 for r in rows.values() if r["winner"] != "nodata")
    return {"rows": rows, "on_points": on_pts, "off_points": off_pts, "net": net, "verdict": verdict, "compared": compared,
            "turned_green": [c for c, r in rows.items() if r["winner"] in ("on", "off") and r[r["winner"]]["status"] == "green" and
                             r["off" if r["winner"] == "on" else "on"]["status"] != "green"]}


def recommend(key, cmp, cls, launch, off_v, on_v):
    """-> (recommended value or None = keep the launch value, plain reason)."""
    v = cmp["verdict"]
    if cmp["compared"] == 0:
        return None, "no check had data in both variants: nothing measured (keep the launch value)"
    if cls == "fix":
        if v == "off":
            return on_v, "OFF measured better on the numbers, but this is a correctness fix: kept ON. Review by eye."
        return on_v, "correctness fix: kept ON" + (" (ON measured better)" if v == "on" else " (no measurable performance cost)" if v == "none" else "")
    if cls == "quality":
        if v == "off":
            return off_v, "ON costs measurable performance (OFF won on the checks)"
        return on_v, "no measurable cost: kept ON for the quality" if v == "none" else "ON measured at least as good: kept ON for the quality"
    if v == "none":
        return None, "no measurable difference: keep the launch value"
    val = on_v if v == "on" else off_v
    return (None if val == launch else val), f"{v.upper()} won on the checks (points ON {cmp['on_points']} / OFF {cmp['off_points']})"


# ---------------------------------------------------------------------------------------------- the surgeon
class Surgery:
    def __init__(self, game, ctl_path=None, board=None, now=None):
        self.g = game if isinstance(game, dict) else PF.get_game(game)
        self._ctl = ctl_path; self.board = board; self.now = now or (lambda: 0.0)
        self.values = {}; self.seq = 0; self.toggles = []; self.lock = threading.RLock()

    # ---- where the file is
    def ctl(self):
        if self._ctl:
            return self._ctl
        c = getattr(self, "_cc", None)
        if c and time.time() - c[0] < 5.0:
            return c[1]
        d = exe_dir_of(self.g.get("process_image", ""))
        path = os.path.join(d, CTL_NAME) if d else None
        self._cc = (time.time(), path)
        return path

    def supported(self):
        """keys the running build says it applies (from its ack files); {} = no ack = this build has no live switches (or is not running)."""
        c = self.ctl()
        acks = read_ack(c) if c else {}
        ks = set()
        for a in acks.values():
            ks |= set(a["keys"])
        return ks, acks

    def _write(self, note):
        c = self.ctl()
        if not c:
            raise RuntimeError("cannot find the running game build (start it with PLAY_BLJM60313_Live.bat) or give --ctl")
        self.seq += 1
        write_atomic(c, ctl_text(self.values, self.seq, note))
        return c

    def set(self, key, value, source="manual"):
        """value None = remove the key (launch value). Writes the file, logs the timeline event, returns the session time of the write."""
        if key not in BYKEY:
            raise KeyError(f"unknown switch {key}")
        if value is not None:
            ok = {x["v"] for x in BYKEY[key]["values"]}
            value = int(value)
            if value not in ok:
                raise ValueError(f"{key}: allowed values {sorted(ok)}")
        with self.lock:
            old = self.values.get(key)
            if value is None:
                self.values.pop(key, None)
            else:
                self.values[key] = value
            self._write(f"{key} {old} -> {value} ({source})")
            t = self.now()
            ev = {"t": round(t, 2), "key": key, "from": old, "to": value, "source": source}
            self.toggles.append(ev)
            self._timeline(ev)
        return t

    def reset(self, source="manual"):
        with self.lock:
            for k in list(self.values):
                self.set(k, None, source)

    def _timeline(self, ev):
        b = self.board
        if b is None:
            return
        r = BYKEY[ev["key"]]
        lab = lambda v: "launch value" if v is None else next((x["label"] for x in r["values"] if x["v"] == v), str(v))
        import hub_live as L
        b.events.append({"t": ev["t"], "clock": L.clock(ev["t"]), "check": "SW:" + ev["key"], "title": r["title"], "from": lab(ev["from"]),
                         "to": lab(ev["to"]), "value": ev["to"], "kind": "toggle",
                         "detail": f"{r['title']}: {lab(ev['from'])} -> {lab(ev['to'])} ({ev['source']}, live, no restart)"})

    # ---- what the user sees
    def status(self):
        sup, acks = self.supported()
        c = self.ctl()
        rows = []
        for r in REGISTRY:
            req = self.values.get(r["key"])
            applied = None
            for a in acks.values():
                if r["key"] in a["applied"]:
                    applied = a["applied"][r["key"]]
            state = "unsupported" if r["key"] not in sup else ("launch" if req is None else ("applied" if applied == req else "sent"))
            rows.append(dict(r, mode="live", requested=req, applied=applied, state=state, supported=r["key"] in sup))
        return {"ver": VER, "ctl": c, "have_build": bool(c), "supported_keys": sorted(sup), "acks": {k: {x: v for x, v in a.items() if x != "mtime"} for k, a in acks.items()},
                "seq": self.seq, "switches": rows, "restart_only": RESTART_ONLY,
                "hint": "" if sup else "This game build has no live switches (no ack file). Start the game with PLAY_BLJM60313_Live.bat (build_system_ui_v2_3_live)."}

    def impact(self, pre_s=15.0, settle_s=6.0, post_max=60.0):
        """before / after numbers of every flip: the checks over [t-pre, t] and [t+settle, min(now, next flip, t+settle+post_max)]."""
        import hub_live as L
        out = []; b = self.board
        if b is None:
            return out
        T = self.now()
        for i, ev in enumerate(self.toggles):
            nxt = self.toggles[i + 1]["t"] if i + 1 < len(self.toggles) else None
            a0 = ev["t"] + settle_s; a1 = min(T, nxt if nxt else T, a0 + post_max)
            row = {"t": ev["t"], "clock": L.clock(ev["t"]), "key": ev["key"], "from": ev["from"], "to": ev["to"], "source": ev["source"]}
            before = window_eval(L, b, max(0.0, ev["t"] - pre_s), ev["t"]) if ev["t"] - 0 >= 8 else None
            after = window_eval(L, b, a0, a1) if a1 - a0 >= 8 else None
            row["before"] = {c: [v[0], v[1]] for c, v in before.items()} if before else None
            row["after"] = {c: [v[0], v[1]] for c, v in after.items()} if after else None
            row["after_s"] = round(max(0.0, a1 - a0), 1)
            row["measuring"] = after is None
            out.append(row)
        return out


# ---------------------------------------------------------------------------------------------- auto A/B
class ABRunner:
    """OFF, ON, ON, OFF (balanced against drift) for every selected live switch, `window_s` seconds each, settle_s excluded at the start of each.
    Everything is read from the live board (the game must be running and writing its files)."""

    def __init__(self, sg, board, now, keys, window_s=25, settle_s=6, out_base=AB_DIR, stop=None, log=print, sleep=time.sleep, alive=None, order="ABBA"):
        self.sg, self.b, self.now, self.keys = sg, board, now, list(keys)
        self.W, self.S = float(window_s), float(settle_s)
        self.stop = stop or threading.Event(); self.log = log; self.sleep = sleep; self.alive = alive or (lambda: True)
        self.out_base = out_base; self.stamp = time.strftime("%Y%m%d_%H%M%S"); self.order = order
        self.state = {"phase": "idle", "key": "", "variant": "", "left_s": 0, "done": 0, "total": 0, "error": "", "dir": ""}
        self.windows = {}; self.results = []; self.skipped = []

    def plan(self):
        out = []
        for k in self.keys:
            spec = BYKEY.get(k)
            if not spec or spec["ab"].get("cls") in (None, "none") or "off" not in spec["ab"]:
                self.skipped.append({"key": k, "why": (spec["ab"].get("why") if spec else "unknown switch")}); continue
            out.append(k)
        return out

    def _healthy(self):
        if not self.alive():
            return "the game process ended"
        fr = self.b.f_t
        if not fr or self.now() - fr[-1] > 5.0:
            return "no frames from the game for 5 s (not running, minimized, or FRAMELOG is off)"
        return ""

    def run(self):
        keys = self.plan()
        sup, _ = self.sg.supported()
        todo = [k for k in keys if k in sup]
        for k in keys:
            if k not in sup:
                self.skipped.append({"key": k, "why": "this game build does not report the switch (no ack): not live in this build"})
        self.state.update(phase="running", total=len(todo) * 4)
        self.dir = os.path.join(self.out_base, f"ab_{self.stamp}_{self.sg.g['title_id']}"); os.makedirs(self.dir, exist_ok=True); self.state["dir"] = os.path.basename(self.dir)
        try:
            for key in todo:
                if self.stop.is_set():
                    break
                spec = BYKEY[key]; offv, onv = spec["ab"]["off"], spec["ab"]["on"]
                seq = [("OFF", 1), ("ON", 1), ("ON", 2), ("OFF", 2)] if self.order == "ABBA" else [("OFF", 1), ("ON", 1), ("OFF", 2), ("ON", 2)]
                wins = []
                for variant, rep in seq:
                    bad = self._healthy()
                    if bad:
                        raise RuntimeError(bad)
                    t_a = self.sg.set(key, onv if variant == "ON" else offv, source=f"auto A/B {variant} #{rep}")
                    self.state.update(key=key, variant=variant)
                    while True:
                        left = t_a + self.W - self.now()
                        self.state["left_s"] = max(0, round(left, 1))
                        if left <= 1e-3 or self.stop.is_set():
                            break
                        self.sleep(min(0.5, left))
                    if self.stop.is_set():
                        break
                    t_b = self.now()
                    wins.append({"variant": variant, "rep": rep, "t0": t_a, "t1": t_b, "fps_at_end": None})
                    self.state["done"] += 1
                    self.log(f"[ab] {key} {variant} #{rep}: window {t_a:.0f}-{t_b:.0f} s done")
                self.sg.set(key, None, source="auto A/B restore launch value")
                if len(wins) == 4:
                    self.sleep(1.2)                                        # let the last log lines arrive
                    self.windows[key] = wins
                    self.results.append(self.analyze(key, wins))
        except Exception as e:  # noqa: BLE001
            self.state["error"] = f"{e.__class__.__name__}: {e}"
        finally:
            try:
                self.sg.reset("auto A/B end")
            except Exception:
                pass
            self.state["phase"] = "stopped" if self.stop.is_set() else ("failed" if self.state["error"] else "done")
        self.finish()
        return self.results

    def analyze(self, key, wins):
        import hub_live as L
        spec = BYKEY[key]; ab = spec["ab"]
        by = {"OFF": [], "ON": []}; raw = []
        for w in wins:
            ev = window_eval(L, self.b, w["t0"] + self.S, w["t1"])
            by[w["variant"]].append(ev)
            raw.append({"variant": w["variant"], "rep": w["rep"], "from_s": round(w["t0"] + self.S, 1), "to_s": round(w["t1"], 1),
                        "checks": {c: [ev[c][0], ev[c][1]] for c in AB_CHECKS}})
        cmpd = compare_variants(by["OFF"], by["ON"], self.b.cap)
        rec, why = recommend(key, cmpd, ab["cls"], spec["launch"], ab["off"], ab["on"])
        return {"key": key, "title": spec["title"], "cls": ab["cls"], "cls_why": ab["why"], "off_value": ab["off"], "on_value": ab["on"], "launch": spec["launch"],
                "compare": cmpd, "recommended": rec, "reason": why, "windows": raw}

    # ---- the report + recommended profile
    def table_rows(self):
        rows = []
        for r in self.results:
            c = r["compare"]["rows"]
            def fmt(variant):
                parts = []
                for cid in AB_CHECKS:
                    x = c[cid][variant]
                    if x and x["status"] != "grey" and x["value"] is not None:
                        parts.append(f"{cid} {x['value']:.1f} {x['status']}")
                return "; ".join(parts) if parts else "no data"
            v = r["compare"]["verdict"]
            win = {"on": "ON", "off": "OFF", "none": "no measurable difference"}[v]
            rows.append({"switch": r["key"], "title": r["title"], "off": fmt("off"), "on": fmt("on"), "winner": win, "recommended": ("keep launch value" if r["recommended"] is None else str(r["recommended"])),
                         "turned_green": ", ".join(r["compare"]["turned_green"]) or "-", "reason": r["reason"], "class": r["cls"]})
        return rows

    def markdown(self):
        L = [f"# Auto A/B {self.stamp} {self.sg.g['title_id']}", "",
             f"Window {self.W:.0f} s per variant (first {self.S:.0f} s of each ignored), order OFF, ON, ON, OFF; checks over the whole window with the board's fixed thresholds.", "",
             "| Switch | OFF numbers | ON numbers | Winner | Recommended | Checks turned green | Reason |", "|---|---|---|---|---|---|---|"]
        for r in self.table_rows():
            L.append(f"| {r['switch']} | {r['off']} | {r['on']} | {r['winner']} | {r['recommended']} | {r['turned_green']} | {r['reason']} |")
        if self.skipped:
            L += ["", "Not in this pass:"] + [f"- {s['key']}: {s['why']}" for s in self.skipped]
        if self.state.get("error"):
            L += ["", f"STOPPED EARLY: {self.state['error']}"]
        return "\n".join(L) + "\n"

    def finish(self):
        rows = self.table_rows()
        doc = {"ver": VER, "game": self.sg.g["title_id"], "stamp": self.stamp, "window_s": self.W, "settle_s": self.S, "cap": self.b.cap, "state": self.state,
               "skipped": self.skipped, "results": self.results, "table": rows}
        PF._wj(os.path.join(self.dir, "ab_result.json"), doc)
        with open(os.path.join(self.dir, "ab_table.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f); w.writerow(["switch", "class", "OFF numbers", "ON numbers", "winner", "recommended", "checks turned green", "reason"])
            for r in rows:
                w.writerow([r["switch"], r["class"], r["off"], r["on"], r["winner"], r["recommended"], r["turned_green"], r["reason"]])
        with open(os.path.join(self.dir, "ab_table.md"), "w", encoding="utf-8", newline="\n") as f:
            f.write(self.markdown())
        with open(os.path.join(self.dir, "windows.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f); w.writerow(["switch", "variant", "repeat", "from_s", "to_s"] + [f"{c}_status" for c in AB_CHECKS] + [f"{c}_value" for c in AB_CHECKS])
            for r in self.results:
                for x in r["windows"]:
                    w.writerow([r["key"], x["variant"], x["rep"], x["from_s"], x["to_s"]] + [x["checks"][c][0] for c in AB_CHECKS] + ["" if x["checks"][c][1] is None else x["checks"][c][1] for c in AB_CHECKS])
        if self.results:
            self.profile = write_profile(self.sg.g, self.results, self.stamp, os.path.basename(self.dir), self.W, self.S)
        else:
            self.profile = None
        return doc


def write_profile(g, results, stamp, ab_name, window_s, settle_s, profile_dir=PROFILE_DIR):
    """recommended profile: json + ctl (only the switches whose recommendation differs from the launch value) + a NEW launch bat.
    Never writes saud_settings.ini and never touches an existing bat."""
    tid = g["title_id"]; os.makedirs(profile_dir, exist_ok=True)
    sw = {}; vals = {}
    for r in results:
        sw[r["key"]] = {"recommended": r["recommended"], "launch": r["launch"], "class": r["cls"], "reason": r["reason"], "verdict": r["compare"]["verdict"],
                        "points": {"on": r["compare"]["on_points"], "off": r["compare"]["off_points"]}}
        if r["recommended"] is not None and r["recommended"] != r["launch"]:
            vals[r["key"]] = r["recommended"]
    base = os.path.join(profile_dir, f"recommended_{tid}_{stamp}")
    doc = {"ver": VER, "game": tid, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "from_ab": ab_name, "window_s": window_s, "settle_s": settle_s, "switches": sw,
           "ctl_lines": vals, "note": "Written by the auto A/B pass. Only switches whose recommendation differs from the launch value are in the ctl file. "
                                      "saud_settings.ini and the stable launch bats are not touched."}
    PF._wj(base + ".json", doc)
    write_atomic(base + ".ctl", ctl_text(vals, 1, f"recommended profile {stamp}"))
    bat = make_profile_bat(g, base + ".ctl", stamp)
    doc["ctl"] = base + ".ctl"; doc["bat"] = bat
    PF._wj(base + ".json", doc)
    return doc


def make_profile_bat(g, ctl_file, stamp):
    """copy PLAY_<TITLE>_Live.bat with its profile line pointing at ctl_file -> PLAY_<TITLE>_Recommended_<stamp>.bat (new file, never overwrites)."""
    src = os.path.join(g["work_dir"], f"PLAY_{g['title_id']}_Live.bat")
    if not os.path.isfile(src):
        return ""
    with open(src, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    out = []; hit = 0
    for ln in lines:
        if ln.lower().startswith('set "saud_live_profile_ctl='):
            ln = f'set "SAUD_LIVE_PROFILE_CTL={ctl_file}"'; hit += 1
        out.append(ln)
    if hit != 1:
        return ""
    out.insert(1, f"rem ===== PLAY_{g['title_id']}_Recommended_{stamp}.bat: PLAY_{g['title_id']}_Live.bat + the recommended live-switch profile of the auto A/B pass {stamp} =====")
    dst = os.path.join(g["work_dir"], f"PLAY_{g['title_id']}_Recommended_{stamp}.bat")
    if os.path.exists(dst):
        return ""
    with open(dst, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(out) + "\n")
    return dst


# ---------------------------------------------------------------------------------------------- CLI
def _vals(items):
    out = {}
    for it in items:
        k, _, v = it.partition("=")
        out[k] = None if v in ("default", "none", "") else int(v)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["list", "set", "reset", "ab"]); ap.add_argument("items", nargs="*")
    ap.add_argument("--game", default="BLJM60313"); ap.add_argument("--ctl"); ap.add_argument("--keys", default="")
    ap.add_argument("--window", type=float, default=25); ap.add_argument("--settle", type=float, default=6)
    ap.add_argument("--attach", action="store_true"); ap.add_argument("--json", action="store_true")
    ap.add_argument("--max-wait", type=int, default=120, help="seconds to wait for the game's first frames")
    ap.add_argument("--frames"); ap.add_argument("--log"); ap.add_argument("--spuprof"); ap.add_argument("--flip-only", action="store_true", help="live proof: flip --keys once (OFF 12 s, ON 12 s) and print the impact table, no A/B")
    a = ap.parse_args(argv)
    sg = Surgery(a.game, a.ctl)
    if a.cmd == "list":
        PF._print(sg.status(), True); return 0
    if a.cmd == "set":
        for k, v in _vals(a.items).items():
            sg.set(k, v, "cli")
        print("written", sg.ctl()); return 0
    if a.cmd == "reset":
        sg.values = {}; sg._write("reset"); print("reset", sg.ctl()); return 0
    import hub_live as L
    g = PF.get_game(a.game)
    try:
        cap = float(PF.parse_bat(PF.base_bat(g))["env"].get("FPS_CAP") or g.get("default_fps_cap") or 60)
    except Exception:
        cap = float(g.get("default_fps_cap") or 60)
    b = L.Board(g["title_id"], cap, PF.display_info()[2])
    rec = L.Recorder(L.LIVE_DIR, g["title_id"], "live", b, {"cap": cap, "auto_ab": True})
    ns = argparse.Namespace(attach=a.attach, max_secs=0, wait_start=a.max_wait, keep=False, verbose=False, frames=a.frames, log=a.log, spuprof=a.spuprof, mix=None, wall_secs=0)
    runner = L.LiveRunner(g, ns, b, rec, threading.Event(), log=lambda *x: None)
    sg.board = b; sg.now = runner.now
    th = threading.Thread(target=runner.run, daemon=True); th.start()
    t_end = time.time() + a.max_wait
    while not b.seen["frames"] and time.time() < t_end:
        time.sleep(0.5)
    if not b.seen["frames"]:
        runner.stop.set(); print("no frames from the game"); return 2
    time.sleep(8)
    keys = [k for k in (a.keys.split(",") if a.keys else KEYS) if k]
    if a.flip_only:                                   # live proof: each key OFF then ON for 12 s, impact table from the live board
        for k in keys:
            sp = BYKEY[k]["ab"] if BYKEY[k]["ab"].get("cls") not in (None, "none") else None
            ov, nv = (sp["off"], sp["on"]) if sp else (BYKEY[k]["values"][0]["v"], BYKEY[k]["values"][-1]["v"])
            for v in (ov, nv):
                t = sg.set(k, v, "live proof"); time.sleep(12)
                print(f"flip {k}={v} at {t:.1f}s; game alive={runner.alive()}; status={[x['state'] for x in sg.status()['switches'] if x['key']==k]}")
        sg.reset("live proof end"); time.sleep(3)
        print(json.dumps({"impact": sg.impact(), "supported": sg.supported()[0]}, indent=1, default=str)[:6000])
        print("game alive at end:", runner.alive())
        runner.stop.set(); th.join(timeout=10); return 0
    ab = ABRunner(sg, b, runner.now, keys, a.window, a.settle, log=print, alive=lambda: runner.alive() is not False)
    ab.run()
    runner.stop.set(); th.join(timeout=10)
    print(ab.markdown())
    print("files:", ab.dir)
    if getattr(ab, "profile", None):
        print("profile:", ab.profile["ctl"], "| bat:", ab.profile.get("bat") or "(none)")
    return 0 if ab.state["phase"] == "done" else 1


if __name__ == "__main__":
    sys.exit(main())
