# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_live.py -- SAUD Hub LIVE board: the pre-flight board's checks, but while a converted PS3 game is playing.

Every check is GREEN / YELLOW / RED / GREY (grey = no data source, never faked) once per second, and every colour change is
written to a timeline ("02:14 AUDIO yellow -> red, 02:31 AUDIO red -> green") so you can see afterwards what happened and when.
Fixed thresholds only (below); no AI. It only READS the files the game already writes; it starts nothing and, run from the
command line, lowers its own priority so it cannot slow the game.

  python saud_hub.py --live --game BLJM60313                 tail the running game's files (start it before or after the game)
  python saud_hub.py --live --game BLJM60313 --attach        join a session that is already running (read its files from the start)
  python saud_hub.py --live --replay --run-dir DIR           replay a recorded run (an audio_tool run folder) through the SAME code
  python saud_hub.py --live --replay --frames F --log F [--spuprof F] [--mix F] [--mix-clock F]
  python saud_hub.py --live --describe --json                checks, data sources and thresholds
  python saud_hub.py --live --env-hint --game BLJM60313      the env switches that make the game write each data source
  python hub_live.py window --game BLJM60313                 the hub window opened on the Live page

Data sources (files the game writes; each check says which one it needs):
  frames CSV   FRAMELOG=1 (FRAMELOG_FILE=...)            one row per present: dt_ms, vs/fp/pso compile ms     -> FPS P95 HIT JIT PSO
  game log     game stdout                               [sf-pace1801] [sf-mixpace1805] [spu-smc] [sf-crash]  -> ERR SMC ADEV (+ FPS/HIT/PSO fallback)
  audio lines  AUDIO_RATE=1 (in the game log)            [audio-rate] holes+silent, [saud-audio] lead1_pct    -> AUD LATE
  mix dump     AUDIO_WAV=mix.f32 (audio_tool)            exact holes per 100 sound blocks from the mix        -> AUD (preferred)
  SPU profile  SAUD_PROFILE=1 SAUD_PROFILE_FILE=...      spu_profile.csv / spu_profile_ts.jsonl               -> SPU

Own code (Salem, 2026-12-08). Reuses hub_preflight (game profiles, log regexes, display, process list). Reads the same
file formats audio_tool.py writes (frames.csv, game.log, mix.f32, mix_clock.jsonl, spu_profile_ts.jsonl) but copies none of it.
"""
import argparse, bisect, csv, json, math, os, re, sys, threading, time
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_preflight as PF  # noqa: E402

VER = "live-1"
LIVE_DIR = os.path.join(HERE, "live_sessions")
UI = os.path.join(HERE, "live_ui.html")
BLOCK_BYTES = 256 * 2 * 4                 # one cellAudio block: 256 frames, 2 channels, f32le (audio_tool mix.f32)
BLOCK_RATE = 48000.0 / 256.0              # 187.5 blocks per second
RANK = {"grey": 0, "green": 1, "yellow": 2, "red": 3}

# ---------------------------------------------------------------------------------------------- thresholds (documented)
TH = {
    "tick_s": 1.0,            # the board is evaluated once per second of session time
    "window_s": 5.0,          # video checks look at the last 5 s
    "warmup_s": 5.0,          # before 5 s of session time every check is grey ('warming up'): not enough data
    "debounce": 2,            # a change to a WORSE colour counts after 2 consecutive ticks; the event is stamped with the FIRST tick
    "debounce_better": 3,     # a change to a BETTER colour needs 3 consecutive ticks (less flapping around a limit)
    "stall_red_s": 3.0,       # no present for 3 s while the game is alive -> FPS and HIT red
    "stall_end_s": 30.0,      # no present for 30 s -> grey 'stopped'
    # FPS = presents per second over the window, against the cap (default 60)
    "fps_green_frac": 0.95, "fps_yellow_frac": 0.80, "fps_above_cap": 1.03,
    # P95 frame time: green <= 1.2 x (1000/cap) ms (20.0 ms at 60), yellow <= 2.0 x (33.3 ms), red above
    "p95_green_x": 1.2, "p95_yellow_x": 2.0,
    # HIT: frames with dt > 50 ms in the window. red = 3 or more, or one >= 250 ms; yellow = 1 or 2; green = none
    "hit_ms": 50.0, "hit_red_count": 3, "hit_red_single_ms": 250.0,
    # JIT: pacing jitter = p95 of |dt - median dt| in the window. green <= 3 ms, yellow <= 6 ms, red above
    "jit_green_ms": 3.0, "jit_yellow_ms": 6.0,
    # PSO: worst per-frame shader compile time (vs_ms + fp_ms + pso_ms) in the window. green < 8 ms, yellow < 33.4 ms, red above
    "pso_green_ms": 8.0, "pso_yellow_ms": 33.4,
    # AUD: audio holes per 100 sound blocks over the last 10 s. green < 1, yellow < 5, red >= 5 (5 = audio_tool's 'worst window' line)
    "aud_window_s": 10.0, "aud_green": 1.0, "aud_yellow": 5.0, "aud_min_sound_blocks": 100,
    # LATE: [saud-audio] lead1_pct (blocks where the game wrote only the current block) max over 12 s. green < 5, yellow < 10, red >= 10
    "late_window_s": 12.0, "late_green": 5.0, "late_yellow": 10.0,
    # ADEV: audio device slips in the last 30 s = new device-empty + late ([sf-mixpace1805]) + underruns ([audio-rate]). 0 green, 1-2 yellow, 3+ red
    "adev_window_s": 30.0, "adev_yellow": 1, "adev_red": 3,
    # SPU: SPU code run by the slow interpreter, ms per second over the last 10 s (all images). green <= 50, yellow <= 250, red above
    "spu_window_s": 10.0, "spu_green_ms_s": 50.0, "spu_yellow_ms_s": 250.0, "spu_stale_s": 15.0,
    # SMC: new SPU code sites handed to the interpreter ([spu-smc] NEW site) in the last 30 s. none green, any yellow (never red)
    "smc_window_s": 30.0,
}

CHECKS = [   # id, group, title, source, rule
    ("FPS", "Video", "Frame rate", "frames CSV (fallback: [sf-pace1801])",
     "presents/s over 5 s vs the cap: green 95-103%, yellow 80-95% or above 103%, red below 80%"),
    ("P95", "Video", "Frame time p95", "frames CSV",
     "p95 of dt_ms over 5 s: green <= 1.2 x frame time of the cap (20.0 ms at 60), yellow <= 2.0 x (33.3 ms), red above"),
    ("HIT", "Video", "Hitches (frames over 50 ms)", "frames CSV (fallback: [sf-pace1801] buckets)",
     "frames with dt > 50 ms over 5 s: none green, 1-2 yellow, 3 or more or one >= 250 ms red"),
    ("JIT", "Video", "Pacing jitter (judder)", "frames CSV",
     "p95 of |dt - median dt| over 5 s: green <= 3 ms, yellow <= 6 ms, red above. Present intervals only: display-refresh judder "
     "(144 Hz vs 60 fps) is not visible here"),
    ("PSO", "Video", "Shader / PSO compile stalls", "frames CSV vs/fp/pso ms (fallback: [sf-ft] compile lines)",
     "worst compile time inside one frame over 5 s: < 8 ms green, < 33.4 ms yellow, above red"),
    ("AUD", "Audio", "Audio holes per 100 sound blocks", "mix dump (preferred) or [audio-rate] (AUDIO_RATE=1)",
     "last 10 s: < 1 green, < 5 yellow, >= 5 red; grey while under 100 sound blocks or under a quarter of the blocks have sound"),
    ("LATE", "Audio", "Port writer late (lead1)", "[saud-audio] lines (AUDIO_RATE=1)",
     "max lead1_pct over 12 s: < 5 green, < 10 yellow, >= 10 red"),
    ("ADEV", "Audio", "Audio device slips", "[sf-mixpace1805] + [audio-rate] underruns",
     "new device-empty + late + underruns in 30 s: 0 green, 1-2 yellow, 3 or more red"),
    ("SPU", "SPU", "SPU interpreter time", "spu_profile.csv / spu_profile_ts.jsonl (SAUD_PROFILE=1)",
     "interpreted SPU ms per second over 10 s, all images: <= 50 green, <= 250 yellow, above red"),
    ("SMC", "SPU", "New SPU sites sent to the interpreter", "[spu-smc] NEW site lines",
     "new sites in 30 s: none green, any yellow (never red)"),
    ("ERR", "Health", "Crash / error lines in the log", "game log (same patterns as the pre-flight silent boot)",
     "any crash pattern ([sf-crash] fault, EXCEPTION_*, access violation, FATAL, abort()) turns red and stays red"),
]
CHECK_IDS = [c[0] for c in CHECKS]
TITLE = {c[0]: c[2] for c in CHECKS}
GROUP = {c[0]: c[1] for c in CHECKS}

RX_AR = re.compile(r"\[audio-rate\] ([\d.]+) blocks/s .*?silent ([\d.]+)%.*?underruns (\d+).*?holes (\d+)\+(\d+)")
RX_LEAD = re.compile(r"\[saud-audio\] queue_ms .*?low_queue (\d+) ring_lead_avg ([\d.]+) lead1_pct ([\d.]+)")
RX_SLIP = re.compile(r"\[sf-mixpace1805\] blocks (\d+) slips: device-full (\d+) device-empty (\d+) late (\d+)")
RX_FTW = re.compile(r"\[sf-ft\] (\d\d):(\d\d):(\d\d(?:\.\d+)?) ")
RX_CRASH_WORDS = ("sf-crash", "EXCEPTION_", "access violation", "FATAL", "Unhandled exception", "abort()")


def rate(v, g, y):
    return "green" if v <= g else ("yellow" if v <= y else "red")


def clock(t):
    t = max(0, int(t))
    return f"{t // 60:02d}:{t % 60:02d}"


def parse_line(line):
    """one game-log line -> (kind, payload) or None. Cheap tag test first so a 100 KB/s log costs little."""
    if line.startswith("["):
        if line.startswith("[sf-pace1801] presents"):
            m = PF.RX_PACE.search(line)
            if m:
                g = m.groups()
                return "pace", {"presents": int(g[0]), "secs": float(g[1]), "fps": float(g[2]), "n100": int(g[3]), "n250": int(g[4]),
                                "max_ms": float(g[5])}
        elif line.startswith("[audio-rate]"):
            m = RX_AR.search(line)
            if m:
                bps, sil, und, h0, h1 = m.groups()
                return "arate", {"bps": float(bps), "silent": float(sil), "underruns": int(und), "holes": int(h0) + int(h1)}
        elif line.startswith("[saud-audio] queue_ms"):
            m = RX_LEAD.search(line)
            if m:
                return "lead", {"low_queue": int(m.group(1)), "lead_avg": float(m.group(2)), "lead1": float(m.group(3))}
        elif line.startswith("[sf-mixpace1805] blocks"):
            m = RX_SLIP.search(line)
            if m:
                return "slip", {"blocks": int(m.group(1)), "full": int(m.group(2)), "empty": int(m.group(3)), "late": int(m.group(4))}
        elif line.startswith("[spu-smc] NEW site"):
            return "smc", {"line": line[:160]}
        elif line.startswith("[sf-ft]"):
            m = PF.RX_SHADER.search(line)
            w = RX_FTW.match(line)
            if m or w:
                p = {}
                if w:
                    p["tod"] = int(w.group(1)) * 3600 + int(w.group(2)) * 60 + float(w.group(3))
                if m:
                    p["shader_ms"] = float(m.group(1))
                return "ft", p
    if any(w in line for w in RX_CRASH_WORDS) and PF.RX_CRASH.search(line):
        return "crash", {"line": line.strip()[:200]}
    return None


class HoleCounter:
    """audio_tool's hole rule, streaming: a run of 1..3 exact-zero blocks between two blocks with sound (peak >= 1e-4)."""

    def __init__(self):
        self.prev_snd = False; self.run = 0; self.run_prev_snd = False

    def feed(self, peak):
        """-> (hole, sound)"""
        if peak == 0.0:
            if self.run == 0:
                self.run_prev_snd = self.prev_snd
            self.run += 1
            self.prev_snd = False
            return 0, 0
        snd = peak >= 1e-4
        hole = 1 if (self.run and 1 <= self.run <= 3 and self.run_prev_snd and snd) else 0
        self.run = 0
        self.prev_snd = snd
        return hole, 1 if snd else 0


def block_peak(buf):
    a = array("f"); a.frombytes(buf)
    if sys.byteorder != "little":
        a.byteswap()
    return max(max(a), -min(a))


# ---------------------------------------------------------------------------------------------- the board
class Board:
    def __init__(self, game="", cap=60, refresh=0, th=None, alive=None):
        self.th = dict(TH); self.th.update(th or {})
        self.game, self.cap, self.refresh, self.alive = game, float(cap or 60), int(refresh or 0), alive
        self.f_t, self.f_dt, self.f_comp = [], [], []
        self.pace = []; self.shader = []; self.ar = []; self.lead = []; self.slips = []; self.smc = []; self.err = []
        self.mix = {}; self.spu = []
        self.frames_end = None        # replay only: time of the last recorded frame (after it there is no data, not a stall)
        self.seen = {k: False for k in ("frames", "log", "arate", "lead", "slip", "mix", "spu")}
        self.cur, self.since, self.pend = {}, {}, {}
        self.events, self.ticks, self.results = [], [], {}
        self.t = 0.0

    # ---- feeding (times are seconds of session time)
    def add_frame(self, t, dt, comp):
        if self.f_t and t < self.f_t[-1]:
            t = self.f_t[-1]
        self.f_t.append(t); self.f_dt.append(dt); self.f_comp.append(comp); self.seen["frames"] = True

    def add_log(self, kind, p, t):
        self.seen["log"] = True
        if kind == "pace":
            self.pace.append((t, p)); 
        elif kind == "arate":
            self.seen["arate"] = True; self.ar.append((t, p))
        elif kind == "lead":
            self.seen["lead"] = True; self.lead.append((t, p["lead1"]))
        elif kind == "slip":
            self.seen["slip"] = True; self.slips.append((t, p))
        elif kind == "smc":
            self.smc.append(t)
        elif kind == "crash":
            self.err.append((t, p["line"]))
        elif kind == "ft" and "shader_ms" in p:
            self.shader.append((t, p["shader_ms"]))

    def add_mix(self, t, hole, snd):
        sec = int(math.floor(t))
        b = self.mix.setdefault(sec, [0, 0, 0]); b[0] += hole; b[1] += snd; b[2] += 1; self.seen["mix"] = True

    def add_spu(self, t, elapsed_ms, rows):
        interp = ex = 0; per = {}
        for kind, img, _entry, _calls, exec_ns, _wait in rows:
            e = per.setdefault(img, [0, 0])
            e[1] += exec_ns; ex += exec_ns
            if kind in ("interp", "unlifted"):
                e[0] += exec_ns; interp += exec_ns
        if self.spu and (t <= self.spu[-1][0] or elapsed_ms <= self.spu[-1][1]):
            return
        self.spu.append((t, elapsed_ms, interp, ex, per)); self.seen["spu"] = True

    # ---- evaluation
    def _win(self, ts, T, W):
        return bisect.bisect_right(ts, T - W), bisect.bisect_right(ts, T)

    def _video(self, T, out):
        th, W = self.th, self.th["window_s"]
        if not self.f_t:
            out["P95"] = out["JIT"] = ("grey", None, "no frames CSV (FRAMELOG=1)")
            self._video_fallback(T, out)
            return
        if T < th["warmup_s"]:
            for k in ("FPS", "P95", "HIT", "JIT", "PSO"):
                out[k] = ("grey", None, "warming up")
            return
        if self.frames_end is not None and T > self.frames_end + 1e-9:
            for k in ("FPS", "P95", "HIT", "JIT", "PSO"):
                out[k] = ("grey", None, "end of the frames recording")
            return
        last = self.f_t[-1]
        gap = T - last
        if gap > th["stall_red_s"] and self.alive is not False:
            if gap > th["stall_end_s"]:
                for k in ("FPS", "P95", "HIT", "JIT", "PSO"):
                    out[k] = ("grey", None, f"no frame for {gap:.0f} s (stopped)")
            else:
                out["FPS"] = ("red", 0.0, f"no frame presented for {gap:.1f} s")
                out["HIT"] = ("red", gap * 1000.0, f"no frame presented for {gap:.1f} s")
                for k in ("P95", "JIT", "PSO"):
                    out[k] = ("grey", None, "no frames")
            return
        lo, hi = self._win(self.f_t, T, W)
        n = hi - lo
        if n == 0:
            for k in ("FPS", "P95", "HIT", "JIT", "PSO"):
                out[k] = ("grey", None, "no frames in the window")
            return
        dts = self.f_dt[lo:hi]
        span = min(W, T - self.f_t[0]) or W
        fps = n / span
        cap = self.cap
        if fps < cap * th["fps_yellow_frac"]:
            s = "red"
        elif fps < cap * th["fps_green_frac"]:
            s = "yellow"
        elif fps > cap * th["fps_above_cap"]:
            s = "yellow"
        else:
            s = "green"
        note = " (above the cap: pacing not holding)" if fps > cap * th["fps_above_cap"] else ""
        out["FPS"] = (s, round(fps, 2), f"{fps:.1f} fps over {n} frames, cap {cap:.0f}{note}")
        srt = sorted(dts)
        p95 = srt[max(0, math.ceil(0.95 * n) - 1)]
        ft = 1000.0 / cap
        out["P95"] = (rate(p95, th["p95_green_x"] * ft, th["p95_yellow_x"] * ft), round(p95, 2),
                      f"p95 {p95:.1f} ms, median {srt[n // 2]:.1f} ms, max {srt[-1]:.1f} ms")
        nh = sum(1 for d in dts if d > th["hit_ms"])
        mx = srt[-1]
        s = "red" if (nh >= th["hit_red_count"] or mx >= th["hit_red_single_ms"]) else ("yellow" if nh else "green")
        out["HIT"] = (s, nh, f"{nh} frame(s) over {th['hit_ms']:.0f} ms, worst {mx:.1f} ms")
        if n >= 5:
            med = srt[n // 2]
            dev = sorted(abs(d - med) for d in dts)
            j = dev[max(0, math.ceil(0.95 * n) - 1)]
            hz = f"; display {self.refresh} Hz = {self.refresh / cap:.2f} refreshes per frame" if self.refresh else ""
            out["JIT"] = (rate(j, th["jit_green_ms"], th["jit_yellow_ms"]), round(j, 2),
                          f"p95 |dt - median| = {j:.1f} ms (median dt {med:.1f} ms){hz}")
        else:
            out["JIT"] = ("grey", None, "fewer than 5 frames")
        comps = self.f_comp[lo:hi]
        mc = max(comps)
        out["PSO"] = (rate(mc, th["pso_green_ms"] - 1e-9, th["pso_yellow_ms"] - 1e-9), round(mc, 2),
                      f"worst compile inside one frame {mc:.1f} ms ({sum(1 for c in comps if c >= th['pso_green_ms'])} frame(s) >= "
                      f"{th['pso_green_ms']:.0f} ms)")

    def _video_fallback(self, T, out):
        th = self.th
        if not self.pace and not self.shader:
            for k in ("FPS", "HIT", "PSO"):
                out[k] = ("grey", None, "no frames CSV and no [sf-pace1801] lines")
            return
        if self.pace:
            ts = [p[0] for p in self.pace]
            lo, hi = self._win(ts, T, 10.0)
            if hi <= 0 or T < th["warmup_s"]:
                out["FPS"] = out["HIT"] = ("grey", None, "waiting for a pace line")
            else:
                ps = [p[1] for p in self.pace[max(lo, hi - 2):hi]] or [self.pace[hi - 1][1]]
                pres = sum(p["presents"] for p in ps); sec = sum(p["secs"] for p in ps)
                fps = pres / sec if sec else 0.0
                s = "red" if fps < self.cap * th["fps_yellow_frac"] else ("yellow" if fps < self.cap * th["fps_green_frac"] or
                                                                           fps > self.cap * th["fps_above_cap"] else "green")
                out["FPS"] = (s, round(fps, 2), f"{fps:.1f} fps from [sf-pace1801] (5 s lines), cap {self.cap:.0f}")
                n100 = sum(p["n100"] for p in ps); n250 = sum(p["n250"] for p in ps)
                st = "red" if (n100 + n250 >= th["hit_red_count"] or n250) else ("yellow" if n100 + n250 else "green")
                out["HIT"] = (st, n100 + n250, f"{n100 + n250} frame(s) >= 100 ms ({n250} >= 250 ms) in the last pace line(s)")
        else:
            out["FPS"] = out["HIT"] = ("grey", None, "no frames CSV and no [sf-pace1801] lines")
        if self.shader:
            ts = [s[0] for s in self.shader]
            lo, hi = self._win(ts, T, th["window_s"])
            mc = max((s[1] for s in self.shader[lo:hi]), default=0.0)
            out["PSO"] = (rate(mc, th["pso_green_ms"] - 1e-9, th["pso_yellow_ms"] - 1e-9), round(mc, 2),
                          f"worst compile line {mc:.1f} ms ([sf-ft] lines; no frames CSV)")
        else:
            out["PSO"] = ("grey", None, "no frames CSV")

    def _audio(self, T, out):
        th = self.th
        W = th["aud_window_s"]
        if self.mix:
            lo, hi = int(math.floor(T - W)) + 1, int(math.floor(T))
            h = s = nb = 0
            for sec in range(lo, hi + 1):
                b = self.mix.get(sec)
                if b:
                    h += b[0]; s += b[1]; nb += b[2]
            if nb == 0:
                out["AUD"] = ("grey", None, "no mix blocks in the window (mix dump)")
            elif s < max(th["aud_min_sound_blocks"], nb // 4):
                out["AUD"] = ("grey", None, f"mostly silent: {s} sound blocks of {nb} (mix dump)")
            else:
                v = 100.0 * h / s
                out["AUD"] = (rate(v, th["aud_green"] - 1e-9, th["aud_yellow"] - 1e-9), round(v, 2),
                              f"{h} holes in {s} sound blocks = {v:.2f} per 100 (mix dump, last {W:.0f} s)")
        elif self.ar:
            ts = [a[0] for a in self.ar]
            lo, hi = self._win(ts, T, W + 2.0)
            xs = [a[1] for a in self.ar[lo:hi]]
            if not xs:
                out["AUD"] = ("grey", None, "no [audio-rate] line in the last 12 s")
            else:
                snd = sum(x["bps"] * 5.0 * (1.0 - x["silent"] / 100.0) for x in xs); h = sum(x["holes"] for x in xs)
                if snd < th["aud_min_sound_blocks"]:
                    out["AUD"] = ("grey", None, f"almost silent: {snd:.0f} sound blocks ([audio-rate])")
                else:
                    v = 100.0 * h / snd
                    out["AUD"] = (rate(v, th["aud_green"] - 1e-9, th["aud_yellow"] - 1e-9), round(v, 2),
                                  f"{h} port holes in about {snd:.0f} sound blocks = {v:.2f} per 100 ([audio-rate], "
                                  f"{len(xs)} sample(s) of 5 s)")
        else:
            out["AUD"] = ("grey", None, "no audio source (AUDIO_RATE=1 log lines or a mix dump)")
        if self.lead:
            ts = [a[0] for a in self.lead]
            lo, hi = self._win(ts, T, th["late_window_s"])
            xs = [a[1] for a in self.lead[lo:hi]]
            if xs:
                m = max(xs)
                out["LATE"] = (rate(m, th["late_green"] - 1e-9, th["late_yellow"] - 1e-9), round(m, 1),
                               f"lead1 {m:.1f}% of sound blocks had only the current block written")
            else:
                out["LATE"] = ("grey", None, "no [saud-audio] line in the last 12 s")
        else:
            out["LATE"] = ("grey", None, "no [saud-audio] lines (AUDIO_RATE=1)")
        if self.slips or self.ar:
            W2 = th["adev_window_s"]
            n = 0; parts = []
            if self.slips:
                ts = [a[0] for a in self.slips]
                hi = bisect.bisect_right(ts, T)
                lo = bisect.bisect_left(ts, T - W2)
                if hi > 0:
                    b = self.slips[hi - 1][1]
                    a = self.slips[lo - 1][1] if lo > 0 else {"empty": 0, "late": 0}
                    d = (b["empty"] - a["empty"]) + (b["late"] - a["late"])
                    n += max(0, d); parts.append(f"{max(0, d)} device-empty/late")
            if self.ar:
                ts = [a[0] for a in self.ar]
                lo, hi = self._win(ts, T, W2)
                u = sum(a[1]["underruns"] for a in self.ar[lo:hi])
                n += u; parts.append(f"{u} underrun(s)")
            out["ADEV"] = ("red" if n >= th["adev_red"] else ("yellow" if n >= th["adev_yellow"] else "green"), n,
                           f"{n} slip(s) in {W2:.0f} s (" + ", ".join(parts) + ")")
        else:
            out["ADEV"] = ("grey", None, "no [sf-mixpace1805] / [audio-rate] lines")

    def _spu(self, T, out):
        th = self.th
        if not self.spu:
            out["SPU"] = ("grey", None, "no SPU profile (SAUD_PROFILE=1 SAUD_PROFILE_FILE=...)")
        else:
            ts = [s[0] for s in self.spu]
            hi = bisect.bisect_right(ts, T) - 1
            if hi < 1:
                out["SPU"] = ("grey", None, "waiting for 2 SPU profile snapshots")
            elif T - ts[hi] > th["spu_stale_s"]:
                out["SPU"] = ("grey", None, f"no new SPU snapshot for {T - ts[hi]:.0f} s")
            else:
                lo = max(0, min(bisect.bisect_left(ts, T - th["spu_window_s"]), hi - 1))
                a, b = self.spu[lo], self.spu[hi]
                el = (b[1] - a[1]) / 1000.0
                if el <= 0:
                    out["SPU"] = ("grey", None, "snapshots without elapsed time")
                else:
                    msps = (b[2] - a[2]) / 1e6 / el
                    best = None
                    for img, (ip, ex) in b[4].items():
                        pi, pe = a[4].get(img, (0, 0))
                        di, de = ip - pi, ex - pe
                        if di > 0 and (best is None or di > best[1]):
                            best = (img, di, 100.0 * di / de if de > 0 else 0.0)
                    top = f"; top image {best[0]} = {best[1] / 1e6 / el:.0f} ms/s ({best[2]:.0f}% of its SPU time)" if best else ""
                    out["SPU"] = (rate(msps, th["spu_green_ms_s"], th["spu_yellow_ms_s"]), round(msps, 1),
                                  f"{msps:.1f} ms/s interpreted over {el:.1f} s{top}")
        if not self.seen["log"]:
            out["SMC"] = out["ERR"] = ("grey", None, "no game log")
            return
        ts = self.smc
        lo, hi = self._win(ts, T, th["smc_window_s"])
        n = hi - lo
        out["SMC"] = ("yellow" if n else "green", n, f"{n} new interpreted SPU site(s) in the last {th['smc_window_s']:.0f} s "
                                                      f"({len(self.smc)} this session)")
        errs = [e for e in self.err if e[0] <= T]
        out["ERR"] = ("red", len(errs), f"{len(errs)} crash line(s), first at {clock(errs[0][0])}: {errs[0][1]}") if errs else \
            ("green", 0, "no crash pattern in the log")

    def evaluate(self, T):
        out = {}
        self._video(T, out); self._audio(T, out); self._spu(T, out)
        for cid in CHECK_IDS:
            out.setdefault(cid, ("grey", None, "no data"))
        return out

    def tick(self, T):
        """evaluate at session time T, apply the 2-tick debounce, record events; returns the confirmed state."""
        self.t = T
        res = self.evaluate(T)
        for cid in CHECK_IDS:
            st, val, det = res[cid]
            cur = self.cur.get(cid)
            if cur is None:
                self.cur[cid] = st; self.since[cid] = T
            elif st == cur:
                self.pend.pop(cid, None)
            else:
                p = self.pend.get(cid)
                if p and p[0] == st:
                    p[2] += 1
                else:
                    p = [st, T, 1, val, det]; self.pend[cid] = p
                need = self.th["debounce"] if RANK[st] > RANK[cur] else self.th["debounce_better"]
                if p[2] >= need:
                    # 'data' = a source appeared (grey -> green) or went away (-> grey); every move to/from yellow or red is 'status'
                    kind = "data" if (st == "grey" or (cur == "grey" and st == "green")) else "status"
                    self.events.append({"t": round(p[1], 2), "clock": clock(p[1]), "check": cid, "title": TITLE[cid], "from": cur,
                                        "to": st, "value": p[3], "detail": p[4], "kind": kind})
                    self.cur[cid] = st; self.since[cid] = p[1]; self.pend.pop(cid, None)
            self.results[cid] = res[cid]
        self.ticks.append((T, {c: (self.cur[c], self.results[c][1]) for c in CHECK_IDS}))
        return self.cur

    def overall(self):
        w = max((RANK[s] for s in self.cur.values()), default=0)
        names = {v: k for k, v in RANK.items()}
        bad = [c for c in CHECK_IDS if self.cur.get(c) == "red"]
        return {"status": names[w], "red": bad,
                "text": ("RED: " + ", ".join(bad)) if bad else ("YELLOW" if w == 2 else ("GREEN" if w == 1 else "no data"))}

    def summary(self):
        secs = {c: {"green": 0, "yellow": 0, "red": 0, "grey": 0} for c in CHECK_IDS}
        for _t, st in self.ticks:
            for c, (s, _v) in st.items():
                secs[c][s] += 1
        tick = self.th["tick_s"]
        out = {}
        for c in CHECK_IDS:
            s = secs[c]
            out[c] = {k: round(v * tick, 1) for k, v in s.items()}
            out[c]["worst"] = max((k for k in s if s[k]), key=lambda k: RANK[k], default="grey")
            out[c]["changes"] = sum(1 for e in self.events if e["check"] == c and e["kind"] == "status")
        return out

    def state(self, mode="live", running=True, extra=None):
        n = len(self.ticks)
        k = max(1, -(-n // 1800))                      # at most 1800 cells: worst colour of each bucket of k ticks
        ch = {"green": "g", "yellow": "y", "red": "r", "grey": "-"}
        hist = {c: "".join(ch[max((self.ticks[j][1][c][0] for j in range(i, min(i + k, n))), key=lambda x: RANK[x])]
                           for i in range(0, n, k)) for c in CHECK_IDS}
        d = {"ver": VER, "game": self.game, "mode": mode, "running": running, "t": round(self.t, 1), "clock": clock(self.t),
             "alive": self.alive, "cap": self.cap, "refresh": self.refresh, "overall": self.overall(),
             "checks": [{"id": c, "group": GROUP[c], "title": TITLE[c], "status": self.cur.get(c, "grey"),
                         "value": self.results.get(c, (None, None, ""))[1], "detail": self.results.get(c, (0, 0, ""))[2],
                         "since": clock(self.since.get(c, 0))} for c in CHECK_IDS],
             "events": sorted(self.events, key=lambda e: e["t"])[-400:], "history": hist, "history_tick_s": k * self.th["tick_s"], "sources": dict(self.seen), "tick_s": self.th["tick_s"]}
        if extra:
            d.update(extra)
        return d


# ---------------------------------------------------------------------------------------------- session files
class Recorder:
    def __init__(self, base, game, mode, board, meta=None, stamp=None):
        self.board, self.meta = board, dict(meta or {})
        name = f"{stamp or time.strftime('%Y%m%d_%H%M%S')}_{game or 'game'}_{mode}"
        self.dir = os.path.join(base, name)
        n = 1
        while os.path.exists(self.dir):
            n += 1; self.dir = os.path.join(base, name + f"_{n}")
        os.makedirs(self.dir)
        self.tl = open(os.path.join(self.dir, "timeline.csv"), "w", encoding="utf-8", newline="")
        self.tlw = csv.writer(self.tl)
        self.tlw.writerow(["t_s", "clock", "check", "title", "from", "to", "kind", "value", "detail"]); self.tl.flush()
        self.tk = open(os.path.join(self.dir, "ticks.csv"), "w", encoding="utf-8", newline="")
        self.tkw = csv.writer(self.tk)
        self.tkw.writerow(["t_s"] + [f"{c}_status" for c in CHECK_IDS] + [f"{c}_value" for c in CHECK_IDS]); self.tk.flush()
        self.n_ev = self.n_tk = 0

    def update(self, mode, running=True, extra=None, state=True):
        b = self.board
        while self.n_ev < len(b.events):
            e = b.events[self.n_ev]; self.n_ev += 1
            self.tlw.writerow([e["t"], e["clock"], e["check"], e["title"], e["from"], e["to"], e["kind"],
                               "" if e["value"] is None else e["value"], e["detail"]])
        self.tl.flush()
        while self.n_tk < len(b.ticks):
            t, st = b.ticks[self.n_tk]; self.n_tk += 1
            self.tkw.writerow([round(t, 1)] + [st[c][0] for c in CHECK_IDS] + ["" if st[c][1] is None else st[c][1] for c in CHECK_IDS])
        self.tk.flush()
        if state:
            PF._wj(os.path.join(self.dir, "state.json"), b.state(mode, running, extra))

    def finish(self, mode, extra=None):
        self.update(mode, running=False, extra=extra)
        b = self.board
        doc = {"ver": VER, "mode": mode, "game": b.game, "cap": b.cap, "refresh": b.refresh, "duration_s": round(b.t, 1),
               "saved": time.strftime("%Y-%m-%d %H:%M:%S"), "meta": self.meta, "overall": b.overall(), "summary": b.summary(),
               "events": sorted(b.events, key=lambda e: e["t"]), "thresholds": b.th, "checks": [{"id": c[0], "group": c[1], "title": c[2], "source": c[3],
                                                                     "rule": c[4]} for c in CHECKS],
               "sources_seen": b.seen}
        PF._wj(os.path.join(self.dir, "session.json"), doc)
        self.tl.close(); self.tk.close()
        return doc


# ---------------------------------------------------------------------------------------------- replay (offline, recorded files)
def _tod(epoch):
    lt = time.localtime(epoch)
    return lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec + (epoch - int(epoch))


def _frame_rows(path):
    """FRAMELOG csv -> [(t_s, dt_ms, comp_ms, wall_s)]; header '#' lines skipped."""
    rows, hdr = [], None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("#"):
                continue
            q = ln.rstrip("\n").split(",")
            if hdr is None:
                hdr = {k: i for i, k in enumerate(q)}
                continue
            try:
                rows.append((float(q[hdr["t_ms"]]) / 1000.0, float(q[hdr["dt_ms"]]),
                             float(q[hdr["vs_ms"]]) + float(q[hdr["fp_ms"]]) + float(q[hdr["pso_ms"]]),
                             float(q[hdr["wall_ms"]]) / 1000.0))
            except (ValueError, IndexError, KeyError):
                pass
    return rows


def _read_spu_ts(path):
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            try:
                x = json.loads(ln)
                if x.get("rows"):
                    out.append(x)
            except ValueError:
                pass
    return out


def replay(board, frames=None, log=None, spuprof=None, mix=None, mix_clock=None, th_end=None):
    """feed recorded files through the board and tick once per second. Times: frames use their own t_ms; the log has no clock,
    so each line gets the time of the latest anchor before it (the [sf-ft] wall time of a SLOW frame, or the running sum of the
    [sf-pace1801] 'in X s' values), accurate to about 5 s; SPU snapshots and mix blocks use their wall clock against the
    first present. Returns {'zero_tod': .., 'tmax': ..}."""
    zero = None
    tmax = 0.0
    if frames:
        rows = _frame_rows(frames)
        if rows:
            zero = rows[0][3] - rows[0][0]
            for t, dt, comp, _w in rows:
                board.add_frame(t, dt, comp)
            tmax = max(tmax, rows[-1][0]); board.frames_end = rows[-1][0]
    spu = _read_spu_ts(spuprof) if spuprof and os.path.isfile(spuprof) else []
    if zero is None and spu:
        zero = _tod(spu[0]["wall"]) - float(spu[0].get("t", 0) or 0)

    def rel(tod):
        d = tod - (zero or 0.0)
        return d + 86400.0 if d < -43200 else d
    if log:
        cur, cum = 0.0, 0.0
        with open(log, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                r = parse_line(ln.rstrip("\n"))
                if not r:
                    continue
                kind, p = r
                if kind == "pace":
                    cum += p["secs"]; cur = max(cur, cum)
                elif kind == "ft" and "tod" in p and zero is not None:
                    a = rel(p["tod"])
                    if 0.0 <= a <= (board.frames_end if board.frames_end is not None else 1e9) + 30.0:   # ignore an anchor of another clock
                        cur = max(cur, a)
                board.add_log(kind, p, cur)
                tmax = max(tmax, cur)
    for x in spu:
        t = rel(_tod(x["wall"]))
        board.add_spu(t, float(x["elapsed_ms"]), x["rows"]); tmax = max(tmax, t)
    if mix and os.path.isfile(mix):
        clk = []
        if mix_clock and os.path.isfile(mix_clock):
            with open(mix_clock, encoding="utf-8") as fh:
                for ln in fh:
                    try:
                        x = json.loads(ln)
                        if x["blocks"] > 0:
                            clk.append((x["blocks"], rel(_tod(x["wall"]))))
                    except (ValueError, KeyError):
                        pass
            clk.sort()
        bl = [c[0] for c in clk]

        def mixt(b):
            if len(clk) < 2:
                return b / BLOCK_RATE
            i = max(1, min(bisect.bisect_left(bl, b), len(clk) - 1))
            (b0, t0), (b1, t1) = clk[i - 1], clk[i]
            return t0 + (b - b0) * (t1 - t0) / (b1 - b0) if b1 != b0 else t0
        hc = HoleCounter(); b = 0
        with open(mix, "rb") as fh:
            while True:
                chunk = fh.read(BLOCK_BYTES * 4096)
                if len(chunk) < BLOCK_BYTES:
                    break
                for o in range(0, len(chunk) - BLOCK_BYTES + 1, BLOCK_BYTES):
                    h, s = hc.feed(block_peak(chunk[o:o + BLOCK_BYTES]))
                    board.add_mix(mixt(b), h, s); b += 1
        tmax = max(tmax, mixt(b))
    end = th_end if th_end is not None else tmax
    T = board.th["tick_s"]
    k = 1
    while k * T <= end + 1e-9:
        board.tick(k * T); k += 1
    return {"zero_tod": zero, "tmax": tmax}


def run_files(run_dir):
    """audio_tool run folder -> the files the board can use"""
    j = lambda n: os.path.join(run_dir, n) if os.path.isfile(os.path.join(run_dir, n)) else None
    return {"frames": j("frames.csv"), "log": j("game.log"), "spuprof": j("spu_profile_ts.jsonl"), "mix": j("mix.f32"),
            "mix_clock": j("mix_clock.jsonl")}


def replay_session(game, files, out_base=LIVE_DIR, cap=60, refresh=0, th=None, meta=None, stamp=None):
    b = Board(game, cap, refresh, th, alive=None)
    rec = Recorder(out_base, game, "replay", b, dict(meta or {}, files=files), stamp)
    info = replay(b, **{k: v for k, v in files.items() if k in ("frames", "log", "spuprof", "mix", "mix_clock")})
    doc = rec.finish("replay", {"replay_of": files})
    return rec.dir, doc, info


# ---------------------------------------------------------------------------------------------- live tailing
class Tail:
    """read the new bytes of a growing file; restarts from 0 when the file is replaced or truncated."""

    def __init__(self, path, from_start, unit=1, maxread=16 << 20):
        self.path, self.unit, self.maxread = path, unit, maxread
        self.pos = 0 if from_start else None
        self.head = b""; self.buf = b""

    def read(self):
        try:
            st = os.stat(self.path)
            with open(self.path, "rb") as f:
                head = f.read(200)
                if self.pos is None:
                    self.pos = st.st_size - st.st_size % self.unit if self.unit > 1 else st.st_size; self.head = head
                    return b"", False
                reset = False
                if st.st_size < self.pos or (self.head and head[:len(self.head)] != self.head[:len(head)] and len(head) >= 50):
                    self.pos = 0; self.buf = b""; reset = True
                self.head = head if (reset or not self.head) else self.head
                f.seek(self.pos)
                data = f.read(min(self.maxread, st.st_size - self.pos))
                self.pos += len(data)
                return data, reset
        except OSError:
            return b"", False

    def lines(self):
        data, reset = self.read()
        if not data:
            return [], reset
        self.buf += data
        parts = self.buf.split(b"\n")
        self.buf = parts.pop()
        return [p.decode("utf-8", errors="replace").rstrip("\r") for p in parts], reset

    def blocks(self):
        data, reset = self.read()
        self.buf += data
        n = len(self.buf) // self.unit
        out = [self.buf[i * self.unit:(i + 1) * self.unit] for i in range(n)]
        self.buf = self.buf[n * self.unit:]
        return out, reset


def candidates(g):
    """files a normal Play of this game writes (read from the launcher bat and play_cwd); explicit paths override."""
    wd = g["work_dir"]; env = {}
    try:
        pb = PF.parse_bat(PF.base_bat(g)); env = pb["env"]; cwd = pb["cwd"]
    except Exception:
        cwd = os.path.join(wd, "play_cwd")
    out = {"frames": [], "log": [], "spuprof": [], "mix": []}
    if env.get("FRAMELOG_FILE"):
        out["frames"].append(env["FRAMELOG_FILE"])
    scan_dirs = {cwd, os.path.join(wd, "play_cwd")}
    if cwd and os.path.dirname(cwd):
        scan_dirs.add(os.path.dirname(cwd))
    for d in scan_dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                lf = f.lower(); p = os.path.join(d, f)
                if lf.startswith("frametime") and lf.endswith(".csv") or lf == "frames.csv":
                    out["frames"].append(p)
                elif (lf.startswith("game_stdout") or lf.startswith("boot_") or lf == "play_last.log") and lf.endswith(".log"):
                    out["log"].append(p)
                elif lf in ("spu_profile.csv", "spu_profile_ts.jsonl"):
                    out["spuprof"].append(p)
                elif lf.endswith("mix.f32") or lf == "mix.f32":
                    out["mix"].append(p)
    return out


def env_hint(g=None):
    return {"FRAMELOG": "1", "FRAMELOG_THREADS": "0", "FRAMELOG_FILE": "<play_cwd>\\frametime_live.csv   (frames CSV: FPS P95 HIT JIT PSO)",
            "stdout": "game stdout redirected to <play_cwd>\\game_stdout_live.log   (log: ERR SMC ADEV and fallbacks)",
            "AUDIO_RATE": "1   ([audio-rate] + [saud-audio] lines: AUD LATE; changes nothing else)",
            "SAUD_PROFILE": "1 with SAUD_PROFILE_FILE=<play_cwd>\\spu_profile.csv   (SPU)",
            "AUDIO_WAV": "<play_cwd>\\mix.f32   (exact audio holes; writes 1.3 MB/s: use for test plays, not every session)",
            "note": "The standard PLAY_*_4K.bat already sets FRAMELOG=1 FRAMELOG_THREADS=0 and writes game_stdout_4k.log; the audio and SPU "
                    "switches are not in it, so AUD LATE SPU stay grey until a launch profile adds them."}


class LiveRunner:
    def __init__(self, g, args, board, rec, stop=None, log=print):
        self.g, self.a, self.b, self.rec, self.log = g, args, board, rec, log
        self.stop = stop or threading.Event()
        self.t0 = time.time(); self.tails = {}; self.base = {}; self.mixref = None; self.hc = HoleCounter()
        self.f_hdr = None; self.f_off = None; self.spu_mtime = None; self.spu_file = None; self.ts_tail = None
        self.attach = bool(getattr(args, "attach", False))
        self.explicit = {k: getattr(args, k, None) for k in ("frames", "log", "spuprof", "mix")}
        self.image = g.get("process_image"); self.seen_alive = False; self.dead_since = None
        self.next_scan = 0; self.cands = {}
        for kind, paths in candidates(g).items():
            for p in paths:
                self.base[p] = self._sig(p)

    @staticmethod
    def _sig(p):
        try:
            st = os.stat(p)
            with open(p, "rb") as f:
                return (st.st_size, st.st_mtime, f.read(200))
        except OSError:
            return None

    def now(self):
        return time.time() - self.t0

    def _pick(self, kind):
        if kind in self.tails:
            return
        e = self.explicit.get(kind)
        paths = [e] if e else candidates(self.g).get(kind, [])
        best = None
        for p in paths:
            sig = self._sig(p)
            if sig is None:
                continue
            b0 = self.base.get(p)
            active = self.attach or e or b0 is None or sig[0] != b0[0] or sig[1] != b0[1]
            if active and (best is None or sig[1] > best[1]):
                best = (p, sig[1], sig, b0)
        if not best:
            return
        p, _m, sig, b0 = best
        unit = BLOCK_BYTES if kind == "mix" else 1
        if kind == "spuprof":
            self.spu_file = p; self.tails[kind] = True
            if p.lower().endswith(".jsonl"):
                self.ts_tail = Tail(p, True)
            return
        from_start = self.attach or b0 is None or (b0 is not None and sig[2][:80] != b0[2][:80]) or sig[0] < b0[0]
        t = Tail(p, from_start, unit); self.tails[kind] = t
        if not from_start:
            t.read()
        self.log(f"[live] source {kind}: {p}" + (" (from start)" if from_start else " (new data only)"))

    def poll(self):
        T = self.now()
        for k in ("frames", "log", "mix", "spuprof"):
            self._pick(k)
        t = self.tails.get("frames")
        if isinstance(t, Tail):
            lines, reset = t.lines()
            if reset:
                self.f_hdr = None
            rows = []
            for ln in lines:
                if ln.startswith("#"):
                    continue
                q = ln.split(",")
                if self.f_hdr is None:
                    self.f_hdr = {k: i for i, k in enumerate(q)}; continue
                try:
                    rows.append((float(q[self.f_hdr["t_ms"]]) / 1000.0, float(q[self.f_hdr["dt_ms"]]),
                                 float(q[self.f_hdr["vs_ms"]]) + float(q[self.f_hdr["fp_ms"]]) + float(q[self.f_hdr["pso_ms"]])))
                except (ValueError, IndexError, KeyError):
                    pass
            if rows:
                if self.f_off is None or reset:
                    if self.attach and self.f_off is None:
                        self.t0 = time.time() - rows[-1][0]; T = self.now()      # session clock = time since the first present
                        self.f_off = 0.0
                    else:
                        self.f_off = T - rows[-1][0]
                for tt, dt, comp in rows:
                    self.b.add_frame(tt + self.f_off, dt, comp)
        t = self.tails.get("log")
        if isinstance(t, Tail):
            lines, _ = t.lines()
            for ln in lines:
                r = parse_line(ln)
                if r:
                    self.b.add_log(r[0], r[1], T)
            if lines:
                self.b.seen["log"] = True
        t = self.tails.get("mix")
        if isinstance(t, Tail):
            blks, reset = t.blocks()
            if blks:
                total = (t.pos // BLOCK_BYTES)
                n0 = total - len(blks)
                if self.mixref is None or reset:
                    self.mixref = (T, total); self.hc = HoleCounter()
                for i, bb in enumerate(blks):
                    h, s = self.hc.feed(block_peak(bb))
                    self.b.add_mix(self.mixref[0] + (n0 + i - self.mixref[1]) / BLOCK_RATE, h, s)
        if self.spu_file:
            try:
                if self.ts_tail is not None:
                    for ln in self.ts_tail.lines()[0]:
                        try:
                            x = json.loads(ln)
                            if x.get("rows"):
                                self.b.add_spu(T, float(x["elapsed_ms"]), x["rows"])
                        except ValueError:
                            pass
                else:
                    st = os.stat(self.spu_file)
                    if st.st_mtime != self.spu_mtime:
                        self.spu_mtime = st.st_mtime
                        rows, el = [], None
                        with open(self.spu_file, encoding="utf-8", errors="replace") as fh:
                            for ln in fh:
                                m = re.search(r"elapsed_ms=([\d.]+)", ln) if ln.startswith("#") else None
                                if m:
                                    el = float(m.group(1)); continue
                                q = ln.strip().split(",")
                                if len(q) == 6 and q[0] in ("run", "interp", "unlifted"):
                                    try:
                                        rows.append([q[0], int(q[1]), q[2], int(q[3]), int(q[4]), int(q[5])])
                                    except ValueError:
                                        pass
                        if rows and el is not None:
                            self.b.add_spu(T, el, rows)
            except OSError:
                pass

    def alive(self):
        if not self.image:
            return None
        a = bool(PF._pids(self.image))
        if a:
            self.seen_alive = True; self.dead_since = None
        elif self.seen_alive and self.dead_since is None:
            self.dead_since = time.time()
        return a if (a or self.seen_alive) else None

    def run(self):
        tick = self.b.th["tick_s"]; k = 1; last_alive = 0.0
        self.log(f"[live] {self.g['title_id']}: board running (cap {self.b.cap:.0f}); sessions in {self.rec.dir}")
        max_secs = getattr(self.a, "max_secs", 0) or 0
        wall_secs = getattr(self.a, "wall_secs", 0) or 0; wall0 = time.time()
        wait_start = getattr(self.a, "wait_start", 900)
        n_ev = 0
        while not self.stop.is_set():
            self.poll()
            T = self.now()
            if time.time() - last_alive >= 5:
                last_alive = time.time(); self.b.alive = self.alive()
            while k * tick <= T:
                self.b.tick(k * tick); k += 1
            self.rec.update("live", True, {"waiting_for_game": not self.b.seen["frames"] and not self.b.seen["log"]})
            for e in self.b.events[n_ev:]:
                if e["kind"] == "status" or getattr(self.a, "verbose", False):
                    self.log(f"[{e['clock']}] {e['check']:4} {e['from']} -> {e['to']}: {e['detail']}")
            n_ev = len(self.b.events)
            if (max_secs and T >= max_secs) or (wall_secs and time.time() - wall0 >= wall_secs):
                break
            if self.dead_since and time.time() - self.dead_since > 6 and not getattr(self.a, "keep", False):
                self.log("[live] the game process ended: finishing the session"); break
            if not self.seen_alive and not (self.b.seen["frames"] or self.b.seen["log"]) and T > wait_start:
                self.log(f"[live] no game data for {wait_start} s: stopping"); break
            self.stop.wait(0.5)
        self.poll()
        end = self.now()
        while k * tick <= end:
            self.b.tick(k * tick); k += 1
        return self.rec.finish("live")


# ---------------------------------------------------------------------------------------------- hub window service (Live page)
RX_NAME = re.compile(r"^[A-Za-z0-9_\-]{1,80}$")


def recorded_runs(g):
    """recorded sessions this game can be replayed from: audio_tool run folders and the latest play_cwd logs (read only)."""
    out = []
    rd = os.path.join(g["work_dir"], "audio_tool", "runs")
    if os.path.isdir(rd):
        for n in sorted(os.listdir(rd)):
            p = os.path.join(rd, n)
            f = run_files(p) if os.path.isdir(p) else {}
            if f.get("frames") or f.get("log"):
                out.append({"name": n, "path": p, "files": sorted(k for k, v in f.items() if v), "mtime": os.path.getmtime(p)})
    out.sort(key=lambda x: -x["mtime"])
    c = candidates(g)
    if c["frames"] or c["log"]:
        fr = max(c["frames"], key=lambda p: os.path.getmtime(p), default=None)
        lg = max(c["log"], key=lambda p: os.path.getmtime(p), default=None)
        out.append({"name": "play_cwd: latest frametime + game_stdout", "path": "", "frames": fr, "log": lg,
                    "files": [k for k, v in (("frames", fr), ("log", lg)) if v],
                    "mtime": max(os.path.getmtime(x) for x in (fr, lg) if x)})
    return out


class Service:
    """the Live page's backend: one board at a time, run in a thread inside the hub window; state is read from state.json."""

    def __init__(self, base=LIVE_DIR):
        self.base = base; self.thread = None; self.stop = None; self.dir = ""; self.err = ""
        self.sg = None; self.board = None; self.runner = None; self.ab = None; self.ab_thread = None; self.rec = None   # [surgery]

    def running(self):
        return bool(self.thread and self.thread.is_alive())

    def _safe(self, name):
        name = os.path.basename(name or "")
        if not RX_NAME.match(name) or not os.path.isdir(os.path.join(self.base, name)):
            raise KeyError("no such session")
        return os.path.join(self.base, name)

    def sessions(self):
        out = []
        if os.path.isdir(self.base):
            for n in sorted(os.listdir(self.base), reverse=True):
                d = os.path.join(self.base, n)
                sj = PF._rj(os.path.join(d, "session.json")) if os.path.isdir(d) else None
                if sj:
                    out.append({"name": n, "mode": sj.get("mode"), "game": sj.get("game"), "duration_s": sj.get("duration_s"),
                                "saved": sj.get("saved"), "overall": sj.get("overall", {}).get("text")})
                elif os.path.isdir(d) and os.path.isfile(os.path.join(d, "state.json")):
                    out.append({"name": n, "mode": "?", "game": "", "duration_s": None, "saved": "", "overall": "running or unfinished"})
        return out

    def handle(self, sub, q, body, game_fn):
        if sub == "checks":
            return describe()
        if sub == "recorded":
            return {"runs": recorded_runs(game_fn())}
        if sub == "sessions":
            return {"sessions": self.sessions(), "running": self.running(), "current": os.path.basename(self.dir)}
        if sub == "state":
            name = q.get("dir") or os.path.basename(self.dir)
            if not name:
                return {"idle": True, "running": False}
            st = PF._rj(os.path.join(self._safe(name), "state.json")) or {"running": self.running(), "starting": True}
            st["current"] = os.path.basename(self.dir) == name and self.running()
            st["dir_name"] = name
            if self.err and os.path.basename(self.dir) == name:
                st["error"] = self.err
            return st
        if sub == "session":
            d = self._safe(q.get("dir"))
            return PF._rj(os.path.join(d, "session.json")) or {"error": "session not finished yet (see state)"}
        if sub == "stop":
            if self.stop:
                self.stop.set()
            return {"stopping": self.running()}
        if sub == "start":
            if self.running():
                return {"error": "a live board is already running (stop it first)"}
            g = game_fn()
            mode = body.get("mode", "live"); self.err = ""
            try:
                cap = float(PF.parse_bat(PF.base_bat(g))["env"].get("FPS_CAP") or g.get("default_fps_cap") or 60)
            except Exception:
                cap = float(g.get("default_fps_cap") or 60)
            hz = PF.display_info()[2]
            os.makedirs(self.base, exist_ok=True)
            if mode == "replay":
                rr = next((r for r in recorded_runs(g) if r["name"] == body.get("run")), None)
                if not rr:
                    return {"error": "choose a recorded run"}
                files = run_files(rr["path"]) if rr["path"] else {"frames": rr.get("frames"), "log": rr.get("log")}
                files = {k: v for k, v in files.items() if v}
                b = Board(g["title_id"], cap, hz)
                rec = Recorder(self.base, g["title_id"], "replay", b, {"files": files, "run": rr["name"]})
                self.dir = rec.dir; self.stop = threading.Event()

                def job():
                    try:
                        replay(b, **{k: v for k, v in files.items() if k in ("frames", "log", "spuprof", "mix", "mix_clock")})
                        rec.finish("replay", {"replay_of": files})
                    except Exception as e:  # noqa: BLE001
                        self.err = f"{e.__class__.__name__}: {e}"
                        rec.finish("replay")
                self.thread = threading.Thread(target=job, daemon=True)
                self.thread.start()
                return {"started": True, "dir": os.path.basename(rec.dir), "mode": "replay"}
            ns = argparse.Namespace(attach=bool(body.get("attach")), max_secs=0, wait_start=1800, keep=False, verbose=False,
                                    frames=None, log=None, spuprof=None, mix=None)
            b = Board(g["title_id"], cap, hz)
            rec = Recorder(self.base, g["title_id"], "live", b, {"cap": cap, "refresh": hz, "attach": ns.attach})
            self.dir = rec.dir; self.stop = threading.Event()
            runner = LiveRunner(g, ns, b, rec, self.stop, log=lambda *x: None)
            self.board, self.runner = b, runner   # [surgery] the switches log their flips into this board

            def job2():
                try:
                    runner.run()
                except Exception as e:  # noqa: BLE001
                    self.err = f"{e.__class__.__name__}: {e}"
                    rec.finish("live")
            self.thread = threading.Thread(target=job2, daemon=True)
            self.thread.start()
            return {"started": True, "dir": os.path.basename(rec.dir), "mode": "live"}
        if sub.startswith("surgery/"):
            return self._surgery(sub[len("surgery/"):], q, body, game_fn)
        if sub.startswith("record/"):
            return self._record(sub[len("record/"):], game_fn)
        return {"error": f"unknown live call {sub}"}

    # ---- [record] Record ON/OFF (hub_record.py): timeline slice + optional game-window video + replay.html
    def _record(self, sub, game_fn):
        import hub_record as HR
        try:
            if sub == "list":
                return {"recordings": HR.list_recordings()}
            if sub == "state":
                return self.rec.state() if self.rec else {"on": False, "ffmpeg": HR.find_ffmpeg(), "ffmpeg_found": bool(HR.find_ffmpeg()), "note": HR.LICENCE_NOTE, "session_running": bool(self.running() and self.board)}
            if sub == "start":
                if not (self.running() and self.board is not None and self.runner is not None):
                    return {"error": "start a live session first (the Record button saves what the live board sees)"}
                if self.rec is None or self.rec.b is not self.board:
                    self.rec = HR.RecSession(self.board, self.runner.now, game=game_fn()["title_id"])
                return self.rec.start()
            if sub == "stop":
                return self.rec.stop() if self.rec else {"on": False}
        except (KeyError, ValueError, RuntimeError, OSError) as e:
            return {"error": str(e)}
        return {"error": f"unknown record call {sub}"}

    # ---- [surgery] live switches + auto A/B (hub_surgery.py)
    def _sg(self, game_fn):
        import hub_surgery as HS
        g = game_fn()
        if self.sg is None or self.sg.board is not self.board or self.sg.g["title_id"] != g["title_id"]:
            self.sg = HS.Surgery(g, os.environ.get("SAUD_LIVE_CTL") or None, self.board, self.runner.now if self.runner else (lambda: 0.0))
        return self.sg

    def _surgery(self, sub, q, body, game_fn):
        import hub_surgery as HS
        sg = self._sg(game_fn)
        try:
            if sub == "list":
                d = sg.status(); d["session_running"] = self.running() and self.runner is not None
                return d
            if sub == "set":
                v = body.get("value")
                t = sg.set(body.get("key", ""), None if v in (None, "default") else int(v), "manual")
                return {"ok": True, "t": round(t, 1)}
            if sub == "reset":
                sg.reset("manual"); return {"ok": True}
            if sub == "toggles":
                return {"toggles": sg.impact()}
            if sub == "ab/start":
                if not (self.running() and self.runner is not None and self.board is not None):
                    return {"error": "start the Live board first (Live mode, game running): auto A/B reads the board"}
                if self.ab_thread and self.ab_thread.is_alive():
                    return {"error": "an auto A/B pass is already running"}
                keys = [k for k in body.get("keys", HS.KEYS) if k in HS.BYKEY]
                runner = self.runner
                self.ab = HS.ABRunner(sg, self.board, runner.now, keys, float(body.get("window_s", 25)), float(body.get("settle_s", 6)),
                                      stop=threading.Event(), log=lambda *x: None, alive=lambda: runner.alive() is not False)
                self.ab_thread = threading.Thread(target=self.ab.run, daemon=True); self.ab_thread.start()
                return {"started": True, "keys": keys}
            if sub == "ab/stop":
                if self.ab:
                    self.ab.stop.set()
                return {"stopping": bool(self.ab_thread and self.ab_thread.is_alive())}
            if sub == "ab/state":
                if not self.ab:
                    return {"phase": "idle", "keys": HS.KEYS, "eligible": [k for k in HS.KEYS if HS.BYKEY[k]["ab"].get("cls") not in (None, "none")]}
                d = dict(self.ab.state); d["table"] = self.ab.table_rows(); d["skipped"] = self.ab.skipped
                d["profile"] = {k: v for k, v in (getattr(self.ab, "profile", None) or {}).items() if k in ("ctl", "bat", "json")}
                d["running"] = bool(self.ab_thread and self.ab_thread.is_alive())
                d["keys"] = HS.KEYS; d["eligible"] = [k for k in HS.KEYS if HS.BYKEY[k]["ab"].get("cls") not in (None, "none")]
                return d
        except (KeyError, ValueError, RuntimeError, OSError) as e:
            return {"error": str(e)}
        return {"error": f"unknown surgery call {sub}"}


# ---------------------------------------------------------------------------------------------- CLI
def describe():
    return {"ver": VER, "checks": [{"id": c[0], "group": c[1], "title": c[2], "source": c[3], "rule": c[4]} for c in CHECKS],
            "thresholds": TH, "statuses": {"green": "inside the green limit", "yellow": "between the limits",
                                           "red": "outside the yellow limit", "grey": "no data source or not enough data (never faked)"}}


def _lower_priority():
    try:
        import ctypes
        ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x00004000)   # BELOW_NORMAL
    except Exception:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="run", choices=["run", "window"])
    ap.add_argument("--game", default=""); ap.add_argument("--json", action="store_true")
    ap.add_argument("--replay", action="store_true"); ap.add_argument("--run-dir")
    ap.add_argument("--frames"); ap.add_argument("--log"); ap.add_argument("--spuprof"); ap.add_argument("--mix"); ap.add_argument("--mix-clock")
    ap.add_argument("--attach", action="store_true"); ap.add_argument("--cap", type=float); ap.add_argument("--refresh", type=int)
    ap.add_argument("--out", default=LIVE_DIR); ap.add_argument("--max-secs", type=int, default=0)
    ap.add_argument("--wall-secs", type=int, default=0, help="stop after this many real seconds")
    ap.add_argument("--wait-start", type=int, default=900); ap.add_argument("--keep", action="store_true")
    ap.add_argument("--verbose", action="store_true"); ap.add_argument("--describe", action="store_true")
    ap.add_argument("--env-hint", action="store_true"); ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--no-window", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.describe:
            PF._print(describe(), True); return 0
        if a.env_hint:
            PF._print(env_hint(), True); return 0
        if a.cmd == "window":
            return PF.serve(a.game, a.port, not a.no_window, page="live")
        g = PF.get_game(a.game or PF.games()[0]["title_id"])
        cap = a.cap
        if cap is None:
            try:
                cap = float(PF.parse_bat(PF.base_bat(g))["env"].get("FPS_CAP") or g.get("default_fps_cap") or 60)
            except Exception:
                cap = float(g.get("default_fps_cap") or 60)
        hz = a.refresh if a.refresh is not None else PF.display_info()[2]
        if a.replay:
            files = run_files(a.run_dir) if a.run_dir else {}
            for k, v in (("frames", a.frames), ("log", a.log), ("spuprof", a.spuprof), ("mix", a.mix), ("mix_clock", a.mix_clock)):
                if v:
                    files[k] = v
            files = {k: v for k, v in files.items() if v}
            if not files:
                raise ValueError("replay needs --run-dir or --frames/--log/--spuprof/--mix")
            d, doc, info = replay_session(g["title_id"], files, a.out, cap, hz)
            if a.json:
                PF._print({"dir": d, "overall": doc["overall"], "duration_s": doc["duration_s"], "summary": doc["summary"],
                           "events": [e for e in doc["events"] if e["kind"] == "status"], "sources_seen": doc["sources_seen"]}, True)
            else:
                print(f"replay of {', '.join(sorted(files))}: {doc['duration_s']} s -> {d}")
                for e in doc["events"]:
                    if e["kind"] == "status":
                        print(f"  [{e['clock']}] {e['check']:4} {e['from']:6} -> {e['to']:6} {e['detail']}")
                print("  overall:", doc["overall"]["text"], "| sources:", {k: v for k, v in doc["sources_seen"].items() if v})
            return 0
        _lower_priority()
        b = Board(g["title_id"], cap, hz)
        rec = Recorder(a.out, g["title_id"], "live", b, {"cap": cap, "refresh": hz, "attach": a.attach})
        r = LiveRunner(g, a, b, rec, log=lambda *x: print(*x, flush=True))
        try:
            doc = r.run()
        except KeyboardInterrupt:
            doc = rec.finish("live")
        print(f"[live] saved {rec.dir} ({doc['duration_s']} s); overall {doc['overall']['text']}")
        return 0
    except Exception as e:
        PF._print({"error": f"{e.__class__.__name__}: {e}"}, True)
        return 2


if __name__ == "__main__":
    sys.exit(main())