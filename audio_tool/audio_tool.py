"""saud.audio_tool -- SAUD Audio Tool: measure, diagnose and fix audio delay, stutter and silent movie sound in a
converted PS3 game, with real numbers before and after.

  python -m saud.audio_tool analyze LOG [--mix MIX] [--json OUT]           metrics + causes of one test run
  python -m saud.audio_tool run [--exe EXE] [--secs 420] [--label L] [--env K=V ...]
                                                                            one sandboxed unattended run, then analyze
  python -m saud.audio_tool build-exp [--legacy]                            experimental exe in its own folder
  python -m saud.audio_tool compare BEFORE.json AFTER.json                  before/after table + verdict per check
  python -m saud.audio_tool fix [--log LOG --mix MIX]                       classify -> FixMemory -> apply -> verify -> record
  python -m saud.audio_tool seed                                            (re)load the audio rules into FixMemory
  common: --work DIR (default the AutoConverter work folder) --title GAME_ID (default BLJM60313)

What it measures (all from the runtime layer's own log lines and the AUDIO_WAV dump of the final mix):
  latency   [saud-audio] device queue depth min/avg/max, cap, WASAPI buffer, stream latency, estimated output latency
            ([sf-1814] line = the queue cap is active; without it the legacy 60 ms buffer is in use)
  stutter   holes = 1..3 exact-zero blocks (5.3 ms each) between blocks with sound, per 100 audible blocks, from the mix;
            ring lead (blocks the game wrote ahead of the read cursor); [audio-rate] blocks/s, underruns, dropped frames
  movies    per movie: PCM peak the movie player handed to the game (REPORT) vs output peak in the movie's own window of
            the mix ([saud-movietap] first PCM / ended block numbers), and whether the host movie tap had to play it
  logging   [WAIT] lines: guest-thread logging through one FILE lock changes timing (PS3_VERBOSE unset + stderr captured)
  notify    audio events pushed to the guest per mixed block (notify_per_block, 1.00 is right), which keys were
            registered by CreateNotifyEventQueue / SetNotifyEventQueue, and the movie player's GetFrame accept/refuse count
Causes it names (each is a FixMemory rule, AUDIO_RULES): double_notify, latency_high, stutter_logging, stutter_guest_late,
device_underrun, movie_silent, movie_left_only, movie_pcm_silent (info).

Rules kept: one game instance at a time (refuses when one runs; stops only the process it started), the game source and
the stable build are never touched (experimental exes go to <work>/<title>/audio_tool/exp_<ts>/), nothing is deleted,
PS3_HLE_UNRESOLVED=fail stays (from Engine._boot_env), no result is ever faked: a check with no data is NOT_MEASURED.
"""
import argparse, glob, json, os, re, shutil, subprocess, sys, time

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WS)
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _need_saud(what):
    """Clean message when a command needs the separate SAUD Universal Recomp 'saud' package."""
    try:
        __import__("saud." + what)
    except ImportError as e:
        raise SystemExit("audio_tool: this command needs the SAUD Universal Recomp package 'saud' (module saud.%s), which is "
                         "not part of this repository. Put the folder that holds saud/ on PYTHONPATH or set SAUD_WORKSPACE. "
                         "(analyze and compare work without it.) [%s]" % (what, e))

TOOL_VERSION = 1
BLOCK = 256                     # frames per cellAudio block (48 kHz)
BLOCK_S = BLOCK / 48000.0
SILENT, AUDIBLE = 1e-3, 0.01   # -60 dBFS: "nothing"; -40 dBFS: "audible" (the play test's audio criterion)
LLVM = os.environ.get("SAUD_LLVM_BIN") or os.path.join(os.path.expanduser("~"), "Documents", "Codex", "2026-10-28", "task", "llvm_portable", "unpacked", "clang+llvm-23.1.4-x86_64-pc-windows-msvc", "bin")
VCVARS = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"

RX = {
    "sf1814": re.compile(r"\[sf-1814\] audio device buffer (\d+) frames, period ([\d.]+) ms, queue cap (\d+) frames \(([\d.]+) ms\)"
                         r"(?:, stream latency ([\d.]+) ms)?(.*)"),
    "saud": re.compile(r"\[saud-audio\] queue_ms min ([\d.]+) avg ([\d.]+) max ([\d.]+) cap_ms ([\d.]+) buffer_ms ([\d.]+) "
                       r"period_ms ([\d.]+) stream_latency_ms ([\d.]+) est_output_latency_ms ([\d.]+) low_queue (\d+) "
                       r"ring_lead_avg ([\d.]+) lead1_pct ([\d.]+)(?: notify_per_block ([\d.]+))? tap (\w+)"),
    "notify_dedup": re.compile(r"\[saud-audio\] notify queue key (0x\w+) already registered"),
    "notify_set": re.compile(r"\[cellAudio\] SetNotifyEventQueue\(key=(0x\w+)\)"),
    "notify_create": re.compile(r"\[cellAudio\] CreateNotifyEventQueue -> id=\d+ key=(0x\w+)"),
    "polls": re.compile(r"\[saud-audio\] movie session (\d+) GetFrame polls \([\w ]+\): calls (\d+) served (\d+) refused (\d+) "
                        r"over ([\d.]+) s"),
    "snd_calls": re.compile(r"sound GetFrame calls (\d+) ok (\d+) empty: state (\d+) pace (\d+) nodata (\d+) \(clock ([\d.]+) s\)"),
    "rate": re.compile(r"\[audio-rate\] ([\d.]+) blocks/s \(real time 187\.5\), silent ([\d.]+)%, dropped ([\d.]+) frames/s, "
                       r"underruns (\d+), device buf (\d+), holes (\d+)\+(\d+)"),
    "pace": re.compile(r"\[sf-mixpace1805\] blocks (\d+) slips: device-full (\d+) device-empty (\d+) late (\d+)"),
    "peak": re.compile(r"\[audio-peak\] block#(\d+) peak=([\d.]+)"),
    "desc": re.compile(r"\[sf-movie\] CreateDescriptor "),
    "hdr": re.compile(r"\[sf-movie\]\s+stream (\d+): coding 0x(\w+) id 0x\w+ priv 0x\w+ ch (\d+)"),
    "open": re.compile(r"\[sf-movie\] OpenStream (.+?\.pam) \d+x\d+ [\d.]+ fps video stream -?\d+ audio stream (-?\d+) \((\d+) ch\)"),
    "report": re.compile(r"\[sf-movie\] REPORT (.+?\.pam) \((close|stop|end of stream)\): .*?sound (\d+) ch samples handed (\d+) "
                         r"\(([\d.]+) s\), rms\[([^\]]*)\] peak ([\d.]+)"),
    "tap_first": re.compile(r"\[saud-movietap\] movie session (\d+): first PCM at block#(\d+)"),
    "tap_on": re.compile(r"\[saud-movietap\] movie session (\d+): game output silent"),
    "tap_veto": re.compile(r"\[saud-movietap\] movie session (\d+): (?:the game's own output is audible|the game plays this movie itself)"),
    "tap_sum": re.compile(r"\[saud-movietap\] movie session (\d+) (ended|replaced) at block#(\d+): (\d+) blocks, game output audible in "
                          r"(\d+), tap mixed (\d+) blocks \(([\d.]+) s\), tap short (\d+), (.*)"),
    "tap_mode": re.compile(r"\[saud-movietap\] (auto|observe only)"),
    "sa_movie": re.compile(r"\[saud-audio\] movie session (\d+): (\d+) ch handed \(stream header (-?\d+) ch\)"),
    "ksl": re.compile(r"\[saud-audio-diag\] (.*)"),
    "ao": re.compile(r"\[(?:sf-ao|saud-ao)\] (.*)"),
    "port": re.compile(r"\[cellAudio\] PortOpen\(nChannel=(\d+), nBlock=(\d+)\)"),
    "engine_play": re.compile(r"\[engine\] play: (.*)"),
    "draws": re.compile(r"\[sf-frame\] flips=(\d+) .*?last_draws=(\d+)"),
}


# ------------------------------------------------------------------------------------------------------------ log
def parse_log(path):
    """stream the log once -> raw facts (no judgement here)"""
    f = {"log": path, "wait_lines": 0, "lines": 0, "sf1814": None, "saud": [], "rate": [], "pace": None, "peaks": [],
         "movies": [], "tap_mode": None, "taps": {}, "tap_events": [], "sa_movies": [], "ksl": [], "ao": [], "port": None,
         "engine_play": [], "draws_max": 0, "battle_frames": 0, "notify_dedup": [], "notify_set": [], "notify_create": [],
         "snd_calls": [], "polls": {}}
    cur_block, hdr, pending_end = 0, {}, []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            f["lines"] += 1
            if ln.startswith("[WAIT]") or ln.startswith("[LWM-BLOCK]"):
                f["wait_lines"] += 1
                continue
            if "[" not in ln:
                continue
            m = RX["peak"].search(ln)
            if m:
                cur_block = int(m.group(1)); f["peaks"].append((cur_block, float(m.group(2))))
                for mv in pending_end:
                    mv["end_block_approx"] = cur_block
                pending_end = []
                continue
            m = RX["saud"].search(ln)
            if m:
                g = m.groups()
                f["saud"].append({"qmin": float(g[0]), "qavg": float(g[1]), "qmax": float(g[2]), "cap": float(g[3]),
                                  "buffer": float(g[4]), "period": float(g[5]), "stream_lat": float(g[6]),
                                  "est_lat": float(g[7]), "low_queue": int(g[8]), "lead_avg": float(g[9]),
                                  "lead1_pct": float(g[10]), "notify_per_block": float(g[11]) if g[11] else None,
                                  "tap": g[12], "block": cur_block})
                continue
            if "Notify" in ln or "notify queue" in ln:
                for k in ("notify_dedup", "notify_set", "notify_create"):
                    m = RX[k].search(ln)
                    if m:
                        f[k].append(m.group(1)); break
            m = RX["polls"].search(ln) if "GetFrame polls" in ln else None
            if m:
                g = m.groups()
                f["polls"][int(g[0])] = {"calls": int(g[1]), "ok": int(g[2]), "refused": int(g[3]), "seconds": float(g[4])}
                continue
            m = RX["snd_calls"].search(ln) if "GetFrame calls" in ln else None
            if m:
                g = list(map(float, m.groups()))
                f["snd_calls"].append({"calls": int(g[0]), "ok": int(g[1]), "state": int(g[2]), "pace": int(g[3]),
                                       "nodata": int(g[4]), "clock_s": g[5], "block": cur_block})
                continue
            m = RX["rate"].search(ln)
            if m:
                g = m.groups()
                f["rate"].append({"bps": float(g[0]), "silent_pct": float(g[1]), "dropped": float(g[2]), "underruns": int(g[3]),
                                  "device_buf": int(g[4]), "holes0": int(g[5]), "holes1": int(g[6])})
                continue
            m = RX["pace"].search(ln)
            if m:
                f["pace"] = dict(zip(("blocks", "full", "empty", "late"), map(int, m.groups()))); continue
            m = RX["draws"].search(ln)
            if m:
                d = int(m.group(2)); f["draws_max"] = max(f["draws_max"], d); f["battle_frames"] += d >= 300; continue
            if "[sf-movie]" in ln:
                if RX["desc"].search(ln):
                    hdr = {}; continue
                m = RX["hdr"].search(ln)
                if m:
                    hdr[int(m.group(1))] = {"coding": m.group(2).upper(), "ch": int(m.group(3))}; continue
                m = RX["open"].search(ln)
                if m:
                    ai = int(m.group(2))
                    f["movies"].append({"movie": os.path.basename(m.group(1).replace("\\", "/")), "ch": int(m.group(3)),
                                        "header_ch": hdr.get(ai, {}).get("ch"), "start_block_approx": cur_block + 1,
                                        "end_block_approx": None, "pcm_peak": None, "rms": None, "seconds": None, "ended": None})
                    continue
                m = RX["report"].search(ln)
                if m and f["movies"]:
                    mv = next((x for x in reversed(f["movies"]) if x["movie"] == os.path.basename(m.group(1).replace("\\", "/"))), None)
                    if mv and mv["pcm_peak"] is None:
                        mv.update(pcm_peak=float(m.group(7)), seconds=float(m.group(5)), ended=m.group(2),
                                  rms=[float(x) for x in m.group(6).split(",") if x.strip()])
                        pending_end.append(mv)
                    continue
                continue
            if "[saud-movietap]" in ln:
                m = RX["tap_mode"].search(ln)
                if m and not f["tap_mode"]:
                    f["tap_mode"] = m.group(1)
                m = RX["tap_first"].search(ln)
                if m:
                    f["tap_events"].append({"session": int(m.group(1)), "first_block": int(m.group(2)), "end_block": None,
                                            "tap_on": False, "veto": False, "summary": None})
                    continue
                ev = f["tap_events"][-1] if f["tap_events"] else None
                if ev and RX["tap_on"].search(ln):
                    ev["tap_on"] = True
                elif ev and RX["tap_veto"].search(ln):
                    ev["veto"] = True
                m = RX["tap_sum"].search(ln)
                if m and ev:
                    g = m.groups()
                    # 'ended' is printed 250 ms (47 blocks) after the last PCM was pushed
                    ev["end_block"] = int(g[2]) - (47 if g[1] == "ended" else 0)
                    ev["summary"] = {"blocks": int(g[3]), "game_loud_blocks": int(g[4]), "tap_mixed": int(g[5]),
                                     "tap_seconds": float(g[6]), "tap_short": int(g[7]), "verdict": g[8].strip()}
                continue
            m = RX["sa_movie"].search(ln)
            if m:
                f["sa_movies"].append({"session": int(m.group(1)), "ch": int(m.group(2)), "header_ch": int(m.group(3))})
                if f["movies"] and f["movies"][-1].get("session") is None:     # printed on the first PCM after OpenStream
                    f["movies"][-1]["session"] = int(m.group(1))
                continue
            m = RX["sf1814"].search(ln)
            if m:
                g = m.groups()
                f["sf1814"] = {"buffer_frames": int(g[0]), "period_ms": float(g[1]), "cap_frames": int(g[2]), "cap_ms": float(g[3]),
                               "stream_lat_ms": float(g[4]) if g[4] else None, "off": "SF_AUDIOLAT1814_OFF" in (g[5] or "")}
                continue
            m = RX["ksl"].search(ln)
            if m and len(f["ksl"]) < 400:
                f["ksl"].append(m.group(1).strip()); continue
            m = RX["ao"].search(ln)
            if m and len(f["ao"]) < 20:
                f["ao"].append(m.group(1).strip()); continue
            m = RX["port"].search(ln)
            if m and not f["port"]:
                f["port"] = {"nch": int(m.group(1)), "nblock": int(m.group(2))}; continue
            m = RX["engine_play"].search(ln)
            if m and len(f["engine_play"]) < 50 and "pressed" not in m.group(1):
                f["engine_play"].append(m.group(1).strip())
    # movie <-> tap window: by session number ([saud-audio] movie session N right after that movie's OpenStream). A movie
    # without its own session (an exe whose HLE missed the change) keeps the approximate window. Exes without those lines:
    # the n-th movie that handed PCM is the n-th tap session window (same order).
    by_sess = {ev["session"]: ev for ev in f["tap_events"]}
    if any(mv.get("session") is not None for mv in f["movies"]):
        for mv in f["movies"]:
            ev = by_sess.get(mv.get("session"))
            if ev:
                mv["window"] = [ev["first_block"], ev["end_block"]]
                mv["tap"] = ev
    else:
        voiced_order = [mv for mv in f["movies"] if mv.get("seconds")]
        for mv, ev in zip(voiced_order, f["tap_events"]):
            mv["window"] = [ev["first_block"], ev["end_block"]]
            mv["tap"] = ev
    return f


# ------------------------------------------------------------------------------------------------------------ mix
def block_peaks(mix_path):
    """per-block peak of the final stereo mix (raw f32le, 256 frames per block) -> numpy array"""
    import numpy as np
    n = os.path.getsize(mix_path) // (BLOCK * 2 * 4)
    mm = np.memmap(mix_path, dtype=np.float32, mode="r", shape=(n, BLOCK * 2))
    out = np.empty(n, dtype=np.float32)
    step = 8192
    for i in range(0, n, step):
        out[i:i + step] = np.abs(mm[i:i + step]).max(axis=1)
    return out


def holes_in(pk, lo=0, hi=None):
    """short holes: runs of 1..3 exact-zero blocks with sound (>= 1e-4) right before and right after"""
    import numpy as np
    seg = pk[lo:hi]
    if len(seg) < 3:
        return 0, 0
    snd = seg >= 1e-4
    zero = seg == 0
    holes = 0
    i, n = 0, len(seg)
    while i < n:
        if zero[i]:
            j = i
            while j < n and zero[j]:
                j += 1
            if 1 <= j - i <= 3 and i > 0 and j < n and snd[i - 1] and snd[j]:
                holes += 1
            i = j
        else:
            i += 1
    return holes, int(np.count_nonzero(snd))


def analyze_mix(mix_path, facts):
    import numpy as np
    pk = block_peaks(mix_path)
    n = len(pk)
    res = {"mix": mix_path, "blocks": n, "seconds": round(n * BLOCK_S, 1), "_pk": pk}
    mask = np.ones(n, dtype=bool)
    res["_mask"] = mask
    for mv in facts["movies"]:
        lo, hi = (mv.get("window") or [None, None])
        approx = False
        if lo is None:
            lo, hi, approx = mv.get("start_block_approx"), mv.get("end_block_approx"), True
        if not lo or not hi or hi <= lo:
            continue
        lo, hi = max(0, lo - 1), min(n, hi)          # block#N = index N-1
        seg = pk[lo:hi]
        h, snd = holes_in(pk, lo, hi)
        mv["out"] = {"peak": round(float(seg.max()) if len(seg) else 0.0, 4), "blocks": int(hi - lo),
                     "audible_pct": round(100.0 * float((seg >= AUDIBLE).mean()) if len(seg) else 0.0, 1),
                     "holes": h, "window_approx": approx}
        mask[lo:hi] = False
    game = pk[mask]
    h, snd = holes_in(np.where(mask, pk, 0.0))
    res["gameplay"] = {"peak": round(float(game.max()) if len(game) else 0.0, 4),
                       "audible_pct": round(100.0 * float((game >= AUDIBLE).mean()) if len(game) else 0.0, 1),
                       "sound_blocks": snd, "holes": h,
                       "holes_per_100": round(100.0 * h / snd, 2) if snd else None,
                       "zero_pct_while_sound": None}
    # stutter over time: 10 s windows with sound, holes per 100 sound blocks (worst and median)
    win = int(10 / BLOCK_S)
    rates = []
    for i in range(0, n - win, win):
        if not mask[i:i + win].all():
            continue
        hh, ss = holes_in(pk, i, i + win)
        if ss >= win // 4:
            rates.append(100.0 * hh / ss)
    if rates:
        rates.sort()
        res["gameplay"]["holes_per_100_median_10s"] = round(rates[len(rates) // 2], 2)
        res["gameplay"]["holes_per_100_worst_10s"] = round(rates[-1], 2)
    return res


# ------------------------------------------------------------------------------------------------------------ SPU vs holes
def _frames_draws(frames_csv):
    """FRAMELOG frames.csv -> [(local time of day in s, draws)] (wall_ms = ms since local midnight)"""
    out = []
    try:
        with open(frames_csv, encoding="utf-8", errors="replace") as fh:
            hdr = None
            for ln in fh:
                if ln.startswith("#"):
                    continue
                q = ln.rstrip("\n").split(",")
                if hdr is None:
                    hdr = {k: i for i, k in enumerate(q)}
                    continue
                try:
                    out.append((int(q[hdr["wall_ms"]]) / 1000.0, int(q[hdr["draws"]])))
                except (ValueError, IndexError, KeyError):
                    pass
    except OSError:
        pass
    return out


def _tod(epoch):
    lt = time.localtime(epoch)
    return lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec + (epoch - int(epoch))


def _corr(xs, ys):
    """Pearson r and Spearman rho (ties averaged); None with < 5 pairs or no spread"""
    n = len(xs)
    if n < 5:
        return None, None

    def pear(a, b):
        ma, mb = sum(a) / n, sum(b) / n
        va, vb = sum((x - ma) ** 2 for x in a), sum((y - mb) ** 2 for y in b)
        return None if va <= 0 or vb <= 0 else sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (va * vb) ** 0.5

    def rank(a):
        o = sorted(range(n), key=lambda i: a[i]); r = [0.0] * n; i = 0
        while i < n:
            j = i
            while j + 1 < n and a[o[j + 1]] == a[o[i]]:
                j += 1
            for k in range(i, j + 1):
                r[o[k]] = (i + j) / 2.0
            i = j + 1
        return r
    p, s = pear(xs, ys), pear(rank(xs), rank(ys))
    return (round(p, 3) if p is not None else None), (round(s, 3) if s is not None else None)


DRAW_BINS = [(0, 300), (300, 1000), (1000, 1400), (1400, 10 ** 6)]


def load_bins(run_dir, pk, mask, win_s=10.0):
    """holes per 100 sound blocks by battle load (2026-12-08): 10 s gameplay windows of the mix, each with the max draws of
    the frames presented in it, pooled per draw bin. Needs the wall -> blocks clock of the run (mix_clock.jsonl, or the
    spu_profile_ts.jsonl snapshots) and FRAMELOG frames.csv; None without them."""
    import numpy as np
    clk = []
    for name in ("mix_clock.jsonl", "spu_profile_ts.jsonl"):
        p = os.path.join(run_dir, name)
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                for ln in fh:
                    try:
                        x = json.loads(ln)
                        clk.append((x["wall"], x["blocks"]))
                    except (ValueError, KeyError):
                        pass
            if clk:
                break
    frames = _frames_draws(os.path.join(run_dir, "frames.csv"))
    clk = [c for c in sorted(clk) if c[1] > 0]
    if len(clk) < 10 or not frames:
        return None
    n = len(pk)
    pk_g = np.where(mask, pk, 0.0)
    win = int(win_s / BLOCK_S)
    bl = [c[1] for c in clk]
    import bisect
    out = {f"{lo}-{hi if hi < 10 ** 6 else ''}": {"windows": 0, "holes": 0, "sound_blocks": 0} for lo, hi in DRAW_BINS}
    rows = []
    for b0 in range(0, n - win, win):
        b1 = b0 + win
        if not mask[b0:b1].all():
            continue
        i0, i1 = bisect.bisect_left(bl, b0), bisect.bisect_left(bl, b1)
        if i0 == 0 or i1 >= len(clk):
            continue
        def wall_at(b, i):          # linear between the two clock points around block b
            (w0, c0), (w1, c1) = clk[i - 1], clk[i]
            return w0 + (w1 - w0) * (b - c0) / max(1, c1 - c0)
        t0, t1 = _tod(wall_at(b0, i0)), _tod(wall_at(b1, i1))
        dr = [q for t, q in frames if t0 <= t < t1]
        h, snd = holes_in(pk_g, b0, b1)
        if not dr or snd < win // 4:
            continue
        dm = max(dr)
        for lo, hi in DRAW_BINS:
            if lo <= dm < hi:
                o = out[f"{lo}-{hi if hi < 10 ** 6 else ''}"]
                o["windows"] += 1; o["holes"] += h; o["sound_blocks"] += snd
        rows.append((dm, round(100.0 * h / snd, 2)))
    for o in out.values():
        o["holes_per_100"] = round(100.0 * o["holes"] / o["sound_blocks"], 2) if o["sound_blocks"] else None
        o["worst_10s"] = None
    for lo, hi in DRAW_BINS:
        r = [hp for dm, hp in rows if lo <= dm < hi]
        out[f"{lo}-{hi if hi < 10 ** 6 else ''}"]["worst_10s"] = max(r) if r else None
    return out


def spu_windows(run_dir, facts=None, pk=None, mask=None, image=None, win_s=10.0):
    """[saud-profile] x mix (2026-12-08, SW3Z battle stutter): per window of ~win_s seconds of the run, the holes in the
    final mix, the draws of the frames presented in it, and each SPU image's exec time split into lifted runs ('run'),
    interpreter hand-offs ('unlifted' / 'interp') and its wait time, from the spu_profile_ts.jsonl snapshots that
    run --profile keeps (each snapshot carries the mix block count at that moment = the alignment key).
    The suspect image = the one with interpreter time whose per-window interpreter ms/s follows the holes best
    (or --image). Writes spu_audio_windows.csv; returns the summary (None without snapshots)."""
    import numpy as np
    tsp = os.path.join(run_dir, "spu_profile_ts.jsonl")
    if not os.path.isfile(tsp):
        return None
    ts = []
    with open(tsp, encoding="utf-8") as fh:
        for ln in fh:
            try:
                x = json.loads(ln)
            except ValueError:
                continue
            if x.get("rows"):
                ts.append(x)
    ts.sort(key=lambda x: x["elapsed_ms"])
    if len(ts) < 3:
        return None
    if pk is None:
        facts = facts or parse_log(os.path.join(run_dir, "game.log"))
        mr = analyze_mix(os.path.join(run_dir, "mix.f32"), facts)
        pk, mask = mr["_pk"], mr["_mask"]
    n = len(pk)
    pk_g = np.where(mask, pk, 0.0)
    frames = _frames_draws(os.path.join(run_dir, "frames.csv"))

    def cum(x):
        d = {}
        for kind, img, entry, calls, ex, wt in x["rows"]:
            for key in ((kind, img, None), (kind, img, entry)):
                a = d.setdefault(key, [0, 0, 0]); a[0] += calls; a[1] += ex; a[2] += wt
        return d
    cums = [cum(x) for x in ts]
    wins, i = [], 0
    while i < len(ts) - 1:
        j = i + 1
        while j < len(ts) - 1 and ts[j]["elapsed_ms"] - ts[i]["elapsed_ms"] < win_s * 1000.0:
            j += 1
        el = (ts[j]["elapsed_ms"] - ts[i]["elapsed_ms"]) / 1000.0
        if el <= 0:
            i = j
            continue
        d = {}
        for key, v in cums[j].items():
            u = cums[i].get(key, [0, 0, 0])
            d[key] = [v[0] - u[0], v[1] - u[1], v[2] - u[2]]
        b0, b1 = min(ts[i]["blocks"], n), min(ts[j]["blocks"], n)
        h, snd = holes_in(pk_g, b0, b1) if b1 - b0 >= 3 else (0, 0)
        t0w, t1w = _tod(ts[i]["wall"]), _tod(ts[j]["wall"])
        dr = [q for t, q in frames if t0w <= t < t1w]
        wins.append({"t0": ts[i]["t"], "t1": ts[j]["t"], "seconds": round(el, 2), "block0": b0, "block1": b1,
                     "gameplay": bool(b1 > b0 and mask[b0:b1].all()), "holes": h, "sound_blocks": snd,
                     "holes_per_100": round(100.0 * h / snd, 2) if snd >= max(1, (b1 - b0) // 4) else None,
                     "draws_max": max(dr) if dr else None, "draws_avg": round(sum(dr) / len(dr), 1) if dr else None, "d": d})
        i = j
    imgs = sorted({k[1] for k in cums[-1] if k[2] is None})
    use = [w for w in wins if w["gameplay"] and w["holes_per_100"] is not None]

    def img_ms(w, img, kinds):
        return sum(v[1] for (k, im, e), v in w["d"].items() if e is None and im == img and k in kinds) / 1e6

    per_img = {}
    for img in imgs:
        tot = {k: sum(v[1] for (kk, im, e), v in cums[-1].items() if e is None and im == img and kk == k) / 1e6
               for k in ("run", "interp", "unlifted")}
        ex = sum(tot.values())
        if ex <= 0:
            continue
        xs = [img_ms(w, img, ("interp", "unlifted")) / w["seconds"] for w in use]
        r, rho = _corr(xs, [w["holes_per_100"] for w in use])
        sec = sum(w["seconds"] for w in use)
        per_img[img] = {"exec_ms": round(ex, 1), "interpreted_ms": round(tot["interp"] + tot["unlifted"], 1),
                        "interpreted_share_pct": round(100.0 * (tot["interp"] + tot["unlifted"]) / ex, 1),
                        "r_interp_holes": r, "rho_interp_holes": rho,
                        "interp_ms_per_s_avg": round(sum(img_ms(w, img, ("interp", "unlifted")) for w in use) / sec, 1)
                        if sec else None,
                        "exec_ms_per_s_avg": round(sum(img_ms(w, img, ("run", "interp", "unlifted")) for w in use) / sec, 1)
                        if sec else None}
    cand = [im for im, v in per_img.items() if v["interpreted_ms"] > 0]
    if image is None and cand:
        # [saud-spusat] (2026-12-08, SW3Z run dspA): the audio SPU thread runs flat out (exec 1000 ms/s in every window).
        # In battle its lifted work grows and squeezes the interpreted reverb, so the reverb's interpreter ms/s moves
        # AGAINST the holes (Spearman -0.65) although it takes 2/3 of the thread. Pick the image with the most interpreter
        # time per second of gameplay first; the correlation only breaks ties.
        image = max(cand, key=lambda im: (per_img[im]["interp_ms_per_s_avg"] or 0, per_img[im]["rho_interp_holes"] or -1,
                                          per_img[im]["interpreted_ms"]))
    rows = []
    for w in wins:
        row = {k: w[k] for k in ("t0", "t1", "seconds", "block0", "block1", "gameplay", "holes", "sound_blocks", "holes_per_100",
                                 "draws_max", "draws_avg")}
        if image is not None:
            row["img_exec_ms_per_s"] = round(img_ms(w, image, ("run", "interp", "unlifted")) / w["seconds"], 1)
            row["img_interp_ms_per_s"] = round(img_ms(w, image, ("interp", "unlifted")) / w["seconds"], 1)
            row["img_wait_ms_per_s"] = round(sum(v[2] for (k, im, e), v in w["d"].items() if e is None and im == image)
                                             / 1e6 / w["seconds"], 1)
            top = sorted(((v[1], e) for (k, im, e), v in w["d"].items() if im == image and e and k in ("interp", "unlifted")),
                         reverse=True)[:3]
            row["img_interp_top"] = " ".join(f"{e}:{ns / 1e6 / w['seconds']:.0f}" for ns, e in top if ns > 0)
        row["all_interp_ms_per_s"] = round(sum(v[1] for (k, im, e), v in w["d"].items() if e is None and k in ("interp", "unlifted"))
                                           / 1e6 / w["seconds"], 1)
        rows.append(row)
    with open(os.path.join(run_dir, "spu_audio_windows.csv"), "w", encoding="utf-8") as f:
        keys = list(rows[0].keys()) if rows else []
        f.write(",".join(keys) + "\n")
        for r_ in rows:
            f.write(",".join("" if r_.get(k) is None else str(r_.get(k)) for k in keys) + "\n")
    out = {"windows": len(wins), "gameplay_windows": len(use), "window_s": win_s, "images": per_img, "image": image}
    if image is not None and use:
        u = [r_ for r_ in rows if r_["gameplay"] and r_["holes_per_100"] is not None]
        xs = [r_["img_interp_ms_per_s"] for r_ in u]
        hs = [r_["holes_per_100"] for r_ in u]
        out["r_interp_holes"], out["rho_interp_holes"] = _corr(xs, hs)
        dd = [(r_["draws_max"], r_["holes_per_100"], r_["img_interp_ms_per_s"]) for r_ in u if r_["draws_max"] is not None]
        if dd:
            out["r_draws_holes"], out["rho_draws_holes"] = _corr([a for a, _, _ in dd], [b for _, b, _ in dd])
            out["r_draws_interp"], out["rho_draws_interp"] = _corr([a for a, _, _ in dd], [c for _, _, c in dd])
        med = sorted(xs)[len(xs) // 2]
        hi = [r_ for r_ in u if r_["img_interp_ms_per_s"] > med]
        lo = [r_ for r_ in u if r_["img_interp_ms_per_s"] <= med]

        def pooled(rs):
            s_ = sum(r_["sound_blocks"] for r_ in rs)
            return round(100.0 * sum(r_["holes"] for r_ in rs) / s_, 2) if s_ else None
        out["interp_ms_per_s_median"] = med
        out["holes_per_100_interp_above_median"] = pooled(hi)
        out["holes_per_100_interp_at_or_below_median"] = pooled(lo)
        out["img_exec_ms_per_s_max"] = max(r_["img_exec_ms_per_s"] for r_ in u)
        out["img_interp_ms_per_s_max"] = max(xs)
        out["worst_windows"] = sorted(({k: r_[k] for k in ("t0", "t1", "holes_per_100", "draws_max", "img_exec_ms_per_s",
                                                         "img_interp_ms_per_s", "img_interp_top")} for r_ in u),
                                      key=lambda q: -q["holes_per_100"])[:5]
    with open(os.path.join(run_dir, "spu_audio.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    return out


# ------------------------------------------------------------------------------------------------------------ verdict
def summarize(facts, mixres=None, spu=None):
    s = {"tool_version": TOOL_VERSION, "log": facts["log"], "verbose_logging": facts["wait_lines"] > 1000,
         "wait_lines": facts["wait_lines"], "port": facts["port"], "battle_frames": facts["battle_frames"],
         "draws_max": facts["draws_max"]}
    sa = facts["saud"][1:] or facts["saud"]          # the first 5 s window includes start-up
    if sa:
        s["latency"] = {"source": "measured ([saud-audio])", "queue_avg_ms": round(sum(x["qavg"] for x in sa) / len(sa), 2),
                        "queue_max_ms": max(x["qmax"] for x in sa), "queue_min_ms": min(x["qmin"] for x in sa),
                        "cap_ms": sa[-1]["cap"], "buffer_ms": sa[-1]["buffer"], "period_ms": sa[-1]["period"],
                        "stream_latency_ms": sa[-1]["stream_lat"],
                        "est_output_latency_ms": round(sum(x["est_lat"] for x in sa) / len(sa), 2),
                        "est_output_latency_max_ms": max(x["est_lat"] for x in sa),
                        "low_queue_blocks": sum(x["low_queue"] for x in sa),
                        "ring_lead_avg": round(sum(x["lead_avg"] for x in sa) / len(sa), 2),
                        "lead1_pct": round(sum(x["lead1_pct"] for x in sa) / len(sa), 1)}
    else:
        buf = facts["rate"][-1]["device_buf"] if facts["rate"] else None
        s["latency"] = {"source": "not measured (no [saud-audio] lines: legacy cellAudio object)",
                        "buffer_ms": round(buf / 48.0, 1) if buf else None}
    s["queue_cap"] = facts["sf1814"]
    if facts["rate"]:
        r = facts["rate"][1:] or facts["rate"]
        s["rate"] = {"blocks_per_s": round(sum(x["bps"] for x in r) / len(r), 2),
                     "underruns": sum(x["underruns"] for x in r), "dropped_frames_per_s": round(max(x["dropped"] for x in r), 1),
                     "port_holes_per_5s": round(sum(x["holes0"] for x in r) / len(r), 1)}
    s["mixpace"] = facts["pace"]
    npb = [x["notify_per_block"] for x in sa if x.get("notify_per_block") is not None]
    s["notify"] = {"created": facts["notify_create"], "set": facts["notify_set"], "dedup": facts["notify_dedup"],
                   "per_block": round(sum(npb) / len(npb), 2) if npb else None,
                   "per_block_max": max(npb) if npb else None}
    sc = facts["snd_calls"]
    pl = [p for p in facts["polls"].values() if p["seconds"] > 0.5]
    if pl:      # saud_audio.inc per-movie counters (preferred: the player's own line comes only every 2048 calls)
        calls, ok, sec = sum(p["calls"] for p in pl), sum(p["ok"] for p in pl), sum(p["seconds"] for p in pl)
        s["movie_getframe"] = {"calls": calls, "ok": ok, "pace_refused": calls - ok,
                               "refused_pct": round(100.0 * (calls - ok) / calls, 1) if calls else None,
                               "calls_per_s": round(calls / sec, 1) if sec else None, "blocks_per_s": 187.5,
                               "source": "saud_audio.inc per movie"}
    elif sc:
        calls, ok, pace = sum(x["calls"] for x in sc), sum(x["ok"] for x in sc), sum(x["pace"] for x in sc)
        clock = sum(x["clock_s"] for x in sc)
        s["movie_getframe"] = {"calls": calls, "ok": ok, "pace_refused": pace, "refused_pct": round(100.0 * pace / calls, 1) if calls else None,
                               "calls_per_s": round(calls / clock, 1) if clock else None, "blocks_per_s": 187.5}
    s["tap_mode"] = facts["tap_mode"]
    s["movies"] = []
    for mv in facts["movies"]:
        e = {k: mv.get(k) for k in ("movie", "ch", "header_ch", "pcm_peak", "seconds", "ended", "rms")}
        e["out"] = mv.get("out")
        if mv.get("tap") and mv["tap"].get("summary"):
            e["tap"] = mv["tap"]["summary"] | {"tap_on": mv["tap"]["tap_on"], "veto": mv["tap"]["veto"]}
        s["movies"].append(e)
    s["gameplay"] = (mixres or {}).get("gameplay")
    s["mix_seconds"] = (mixres or {}).get("seconds")
    s["peak_lines_max"] = max([p for _, p in facts["peaks"]] or [0.0])
    s["ksl_diag"] = facts["ksl"][:12]
    s["audioout"] = facts["ao"][:6]
    if spu:
        s["spu_audio"] = spu
    s["checks"] = checks(s)
    s["causes"] = classify(s, facts)
    return s


def _route(m):
    """which path made the movie audible: the game's own route, or the host movie tap"""
    t = m.get("tap") or {}
    if t.get("tap_mixed") and not t.get("veto"):
        return " (host tap)"
    if t.get("veto"):
        return f" (game route; tap {t.get('tap_seconds', 0)} s at the start, then stopped)" if t.get("tap_mixed") else " (game route)"
    return " (game route)" if t else ""


def checks(s):
    """the four acceptance checks of the SAUD Audio Tool; NOT_MEASURED when the data is not there"""
    c = {}
    gp = s.get("gameplay")
    pk = gp["peak"] if gp else s.get("peak_lines_max")
    c["gameplay_audible"] = ("PASS" if pk and pk > AUDIBLE else "FAIL", f"gameplay output peak {pk:.4f} (> {AUDIBLE})" if pk is not None else "")
    voiced = [m for m in s["movies"] if (m.get("pcm_peak") or 0) > 0.05 and (m.get("seconds") or 0) >= 1.0]
    meas = [m for m in voiced if m.get("out")]
    if not voiced:
        c["movies_audible"] = ("NOT_MEASURED", "no voiced movie played to a measurable length")
    elif len(meas) < len(voiced):
        c["movies_audible"] = ("NOT_MEASURED", "movie windows not measurable (no AUDIO_WAV mix)")
    else:
        bad = [m for m in meas if m["out"]["peak"] <= AUDIBLE]
        c["movies_audible"] = ("FAIL" if bad else "PASS", "; ".join(
            f"{m['movie']} PCM {m['pcm_peak']:.3f} -> output {m['out']['peak']:.4f}"
            + _route(m) for m in meas))
    lat = s.get("latency", {})
    c["latency_ms"] = (("MEASURED", f"est. output latency {lat['est_output_latency_ms']} ms (device queue avg {lat['queue_avg_ms']} ms, "
                        f"max {lat['queue_max_ms']} ms, cap {lat['cap_ms']} ms, buffer {lat['buffer_ms']} ms, stream latency "
                        f"{lat['stream_latency_ms']} ms)") if "est_output_latency_ms" in lat else ("NOT_MEASURED", lat.get("source", "")))
    c["battle_reached"] = ("PASS" if s.get("battle_frames", 0) >= 3 else "NOT_REACHED",
                           f"{s.get('battle_frames', 0)} frame reports with >= 300 draws (max {s.get('draws_max', 0)})")
    if gp and gp.get("holes_per_100") is not None:
        c["stutter"] = ("MEASURED", f"{gp['holes']} short holes in {gp['sound_blocks']} sound blocks = {gp['holes_per_100']} per 100"
                        + (f" (10 s windows: median {gp.get('holes_per_100_median_10s')}, worst {gp.get('holes_per_100_worst_10s')})"
                           if gp.get("holes_per_100_median_10s") is not None else ""))
    return c


def classify(s, facts):
    out = []
    nt = s.get("notify") or {}
    both = [k for k in nt.get("created", []) if k in nt.get("set", [])]
    mg = s.get("movie_getframe") or {}
    if (nt.get("per_block") or 0) > 1.5 or (nt.get("per_block") is None and both and not nt.get("dedup")):
        ev = (f"{nt['per_block']} audio events per mixed block (max {nt['per_block_max']})" if nt.get("per_block") is not None else
              f"key {both[0]} registered by CreateNotifyEventQueue and again by SetNotifyEventQueue (no dedup line)")
        if mg.get("calls_per_s"):
            ev += (f"; movie GetFrame polled {mg['calls_per_s']}/s for {mg['blocks_per_s']} blocks/s, "
                   f"{mg['refused_pct']}% refused by the pace gate")
        out.append({"id": "double_notify", "evidence": ev + ": the guest audio thread runs twice per block (two port writes "
                    "into one slot drain its producer; movie polls alternate served/refused)"})
    lat = s.get("latency", {})
    cap = s.get("queue_cap")
    if "est_output_latency_ms" in lat and lat["est_output_latency_ms"] > 30:
        out.append({"id": "latency_high", "evidence": f"est. output latency {lat['est_output_latency_ms']} ms, device queue avg "
                    f"{lat['queue_avg_ms']} ms (max {lat['queue_max_ms']}), cap {lat['cap_ms']} ms, buffer {lat['buffer_ms']} ms"
                    + (" (SF_AUDIOLAT1814_OFF)" if cap and cap.get("off") else "")})
    elif not cap and (s.get("rate") or {}).get("blocks_per_s"):
        rb = facts["rate"][-1]["device_buf"] if facts["rate"] else 0
        if rb and rb / 48.0 > 40:
            out.append({"id": "latency_high", "evidence": f"legacy cellAudio object: {rb / 48.0:.0f} ms WASAPI buffer, no queue cap "
                        "([sf-1814] line absent); the queue can drift up to the whole buffer"})
    gp = s.get("gameplay") or {}
    hp = gp.get("holes_per_100")
    if hp is not None and hp > 2.0:
        if s["verbose_logging"]:
            out.append({"id": "stutter_logging", "evidence": f"{hp} holes per 100 sound blocks with {s['wait_lines']} [WAIT]/[LWM-BLOCK] "
                        "log lines: guest-thread logging (one FILE lock) delays the game's audio threads; measure again with "
                        "PS3_VERBOSE=0 before calling it a game/runtime defect"})
        else:
            out.append({"id": "stutter_guest_late", "evidence": f"{hp} holes per 100 sound blocks without verbose logging; ring lead "
                        f"avg {lat.get('ring_lead_avg', '?')} blocks, {lat.get('lead1_pct', '?')}% of sound blocks had only the "
                        "current block written: the game's audio producer misses blocks"})
    # [saud-profile] x mix (2026-12-08): the audio SPU program runs part of its code in the SPU interpreter, and the holes
    # follow that interpreter time. Bars set before the SW3Z A/B was measured: the image spends >= 10% of its SPU time in
    # the interpreter, the worst 10 s window has > 5 holes per 100 sound blocks, and the interpreter ms/s of that image
    # follows the holes per window with Spearman rho >= 0.3.
    # [saud-spusat] second path, added after SW3Z run dspA (2026-12-08) showed the correlation test fails on a thread that
    # runs flat out: the image spends >= 200 ms of interpreter time per second of gameplay on average (a fifth of a host
    # core; SW3Z MultiStream measured 640 before the fix, 0.1 after). Same share and worst-window bars.
    sa = s.get("spu_audio") or {}
    im = sa.get("image")
    iv = (sa.get("images") or {}).get(im) or (sa.get("images") or {}).get(str(im)) or {}
    follows = (sa.get("rho_interp_holes") or 0) >= 0.3
    heavy = (iv.get("interp_ms_per_s_avg") or 0) >= 200
    if im is not None and (iv.get("interpreted_share_pct") or 0) >= 10 and (gp.get("holes_per_100_worst_10s") or 0) > 5 \
            and (follows or heavy):
        how = (f"per {sa['window_s']:.0f} s window its interpreter ms/s follows the holes (Spearman "
               f"{sa.get('rho_interp_holes')}, Pearson {sa.get('r_interp_holes')}, {sa['gameplay_windows']} windows); holes per "
               f"100 sound blocks {sa.get('holes_per_100_interp_above_median')} above vs "
               f"{sa.get('holes_per_100_interp_at_or_below_median')} at/below the median interpreter load") if follows else (
               f"{iv['interp_ms_per_s_avg']} ms of interpreter time per second of gameplay on average, the image's exec "
               f"{iv.get('exec_ms_per_s_avg')} ms/s (a thread that runs flat out: under load its lifted work grows and squeezes "
               f"the interpreted code, so the interpreter ms/s does not follow the holes, Spearman {sa.get('rho_interp_holes')})")
        out.append({"id": "stutter_spu_interpreted", "evidence": f"SPU image {im} spends {iv['interpreted_share_pct']}% of its "
                    f"SPU time in the interpreter ({iv['interpreted_ms']} of {iv['exec_ms']} ms); {how}; hottest interpreted "
                    f"entries {(sa.get('worst_windows') or [{}])[0].get('img_interp_top', '?')} (ms/s): run-time loaded SPU code "
                    "of the audio program is not lifted, so the game's audio producer misses blocks under load"})
    # an underrun is the device finding the queue empty (heard as a click); a block landing on a low queue without one is
    # only a margin note (2026-12-02 SW3Z: 366 such blocks in 7 min, all in one battle stretch where the device clock drifted
    # against the QPC block clock, 0 underruns, the mixpace slip guard never needed)
    # with [sf-mixpace1805] ON the runtime's underrun counter is not run (pace path), so the margin is the measure there:
    # blocks that went in on a queue under 64 frames (1.3 ms). Above 1% of the mixed blocks = too little slack for the
    # mix thread's wake-up jitter (2026-12-02 SW3Z, 16 ms cap: 5.2%, queue floor 0.67 ms = cap - device period - block).
    pace_on = bool(s.get("mixpace"))
    nblk = (s.get("mixpace") or {}).get("blocks") or 0
    lq = lat.get("low_queue_blocks", 0)
    if (not pace_on and (s.get("rate") or {}).get("underruns", 0) > 20) or (pace_on and nblk and lq > 0.01 * nblk):
        out.append({"id": "device_underrun", "evidence": (f"{lq} of {nblk} blocks ({100.0 * lq / nblk:.1f}%) went in on a device "
                    f"queue under 1.3 ms (queue min {lat.get('queue_min_ms')} ms, cap {lat.get('cap_ms')} ms, device period "
                    f"{lat.get('period_ms')} ms)") if pace_on else
                    f"{(s.get('rate') or {}).get('underruns', 0)} underruns, {lq} blocks on an almost empty device queue"})
    for m in s["movies"]:
        # same bar as the movies_audible check: a movie the player skipped before 1 s is not measurable
        if (m.get("pcm_peak") or 0) > 0.05 and (m.get("seconds") or 0) >= 1.0 and m.get("out") and m["out"]["peak"] <= AUDIBLE:
            out.append({"id": "movie_silent", "evidence": f"{m['movie']}: PCM peak {m['pcm_peak']:.3f} handed to the game, output peak "
                        f"{m['out']['peak']:.4f} in its window" + ("" if s.get("tap_mode") else " (no host movie tap in this exe)")})
        if m.get("header_ch") == 1 and m.get("ch") == 2:
            hit = [x for x in facts["sa_movies"] if x["header_ch"] == 1]
            out.append({"id": "movie_left_only" if not hit else "movie_mono_fixed",
                        "evidence": f"{m['movie']}: 1-channel stream handed as 2 ch" + (" with R = L (saud_audio.inc)" if hit else
                                                                                       " with the right channel at zero")})
        if m.get("pcm_peak") == 0.0 and (m.get("seconds") or 0) > 0:
            out.append({"id": "movie_pcm_silent", "evidence": f"{m['movie']}: the decoded stream itself is silent (rms 0, peak 0 over "
                        f"{m['seconds']} s): nothing to fix in the output path"})
    return out


# ------------------------------------------------------------------------------------------------------------ FixMemory
AUDIO_RULES = [
    dict(id="audio-double-notify", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause double_notify\b",
         title="Audio stutter and silent movies: the guest gets two audio events per mixed block",
         cause="SW3Z 2026-12-02: the runtime's cellAudioCreateNotifyEventQueue registers its key, and the game's "
               "cellAudioSetNotifyEventQueue(same key) added a second slot, so every block pushed two events. The KTGL port "
               "thread wrote two port blocks per block into one slot (75 holes per 100 sound blocks) and polled the movie "
               "player twice per block: every other poll was refused by the pace gate, the callback returned 0 and the "
               "MultiStream movie voice was torn down each block (movie099/097/000 silent).",
         solution="SAUD runtime layer object saud_cellAudio.obj: SetNotifyEventQueue does not add a key that is already "
                  "registered ([saud-audio] notify queue key ... already registered); [saud-audio] notify_per_block measures "
                  "it. SAUD_NOTIFY_DEDUP_OFF=1 restores the old behaviour.",
         action={"type": "runtime_layer"}, auto=True, severity="high", source="SAUD Audio Tool 2026-12-02 (notify trace)",
         origin_game="BLJM60313"),
    dict(id="audio-latency-queue-cap", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause latency_high\b",
         title="Audio delay: the host device queue is not capped (legacy 60 ms WASAPI buffer)",
         cause="SW3Z 2026-12-02: the linked cellAudio object (AudioFollow) opened WASAPI with a 60 ms buffer and filled it to the "
               "top; the PS3 has no queue behind the 8-block port ring. sf-1814 (20 ms buffer, 16 ms queue cap) was never integrated.",
         solution="SAUD runtime layer object saud_cellAudio.obj (AudioFollow + sf-1814 queue cap + [saud-audio] measurement); "
                  "SF_AUDIOLAT1814_OFF=1 restores the old buffer, SF_AUDIO_TARGET_MS=8..60 moves the cap",
         action={"type": "runtime_layer"}, auto=True, severity="medium", source="SAUD Audio Tool 2026-12-02 (sf-1814 diff)",
         origin_game="BLJM60313"),
    dict(id="audio-underrun-raise-cap", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause device_underrun\b",
         title="Audio crackle risk: blocks go in on an almost empty device queue",
         cause="the device queue cap leaves too little over one device period plus one block (floor = cap - period - "
               "5.33 ms), or the mix thread is preempted. SW3Z 2026-12-02: 16 ms cap -> 0.67 ms floor, 5.2% of blocks low; "
               "the SAUD default is now 20 ms.",
         solution="raise the queue target to 24 ms (SF_AUDIO_TARGET_MS=24; saud_cellAudio.obj sizes the buffer to target + "
                  "10 ms); measured again by the audio tool",
         action={"type": "set_env", "env": {"SF_AUDIO_TARGET_MS": "24"}}, auto=True, severity="medium",
         source="SAUD Audio Tool 2026-12-02"),
    dict(id="audio-stutter-logging", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause stutter_logging\b",
         title="Audio stutter measured while every guest thread logs through one FILE lock",
         cause="stderr captured and PS3_VERBOSE unset = verbose ON ([WAIT]/[LWM-BLOCK] per guest wait); the runtime notes that "
               "this changes timing. The holes may be a test artifact.",
         solution="measure with PS3_VERBOSE=0 (saud.audio_tool run does); the player's launcher runs without it",
         action={"type": "manual", "steps": "python -m saud.audio_tool run --label verbose0 (PS3_VERBOSE=0) and compare holes"},
         auto=False, severity="low", source="SAUD Audio Tool 2026-12-02"),
    dict(id="audio-stutter-guest-late", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause stutter_guest_late\b",
         title="Audio stutter: the game's audio producer misses port blocks (exact-zero blocks between sound)",
         cause="the guest writes block read+1 after each mix event; a late wake-up or a slow producer (KTGL Ksl: MultiStream "
               "mix of 512 frames) leaves the block cleared, heard as 5.3 ms gaps",
         solution="open: compare ring lead and holes with SF_MIXPACE_OFF=1 and SF_TIMERRES_OFF=1; check the producer thread",
         action={"type": "manual", "steps": "audio_tool run --env SF_MIXPACE_OFF=1 / SF_TIMERRES_OFF=1, compare holes_per_100"},
         auto=False, severity="medium", source="SAUD Audio Tool 2026-12-02"),
    dict(id="audio-spu-module-interpreted", stage="play_test", kind="log_regex",
         pattern=r"\[audio-tool\] cause stutter_spu_interpreted\b",
         title="Audio stutter under load: run-time loaded code of the audio SPU program runs in the SPU interpreter",
         cause="SW3Z 2026-12-08: MultiStream (SPU image 444417200) loads its DSP plugins into one 0x3000-byte LS slot at "
               "0x30080: mstream_dsp_meter.pic alone, or mstream_dsp_filter.pic + mstream_dsp_i3dl2.pic (I3DL2 reverb) in "
               "battle. The converter's run-time module grouping (saud.spu_overlay.runtime_modules_from_captures) attached the "
               "filter/reverb entries, captured without their DMA, to the meter module by LS range: they were lifted from the "
               "meter dump (zeros there) and the filter+reverb load had no signature registered, so the reverb ran in the "
               "SPU interpreter for the whole battle and the KTGL port producer missed blocks. Measured (run dspA, 418 s): "
               "the MultiStream thread runs flat out (1000 ms/s); 66% of it interpreted, entry 0x31220 alone 252.8 s "
               "(173,388 calls, 1.46 ms each).",
         solution="saud.spu_overlay [saud-modlayout]: a capture without its covering GET gets its own module from its own "
                  "LS dump when the 16-byte signature at the slot base differs (the key the runtime matches), and an entry "
                  "joins a module only when the code at the entry is the same; the SPU stage re-lifts (spu_tools_hash). "
                  "SAUD_MODLAYOUT_OFF=1 = old grouping; SAUD_MOD_OFF=1 at run time = no module lifted (interpreter). "
                  "Measure with python -m saud.audio_tool run --profile (interpreter ms/s of the image per window vs holes). "
                  "A/B 2026-12-08 (side build, same exe except the two DSP-slot modules): interpreted share 66-70% -> 0.0%; "
                  "heavy battle (>= 1400 draws) holes 15.23 (run dspA) -> 4.34 (run dspB2) per 100 sound blocks, port writer "
                  "late (lead1 >= 10%) in 14 of 16 -> 3 of 23 five-second stretches; what is left is a burst at battle start "
                  "next to the SPU load burst of image 701064400 (not this rule).",
         action={"type": "spu_lift_runtime_modules"}, auto=True, severity="high",
         source="SAUD Audio Tool 2026-12-08 ([saud-profile] windows x mix holes, A/B side build)", origin_game="BLJM60313"),
    dict(id="audio-movie-host-tap", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause movie_silent\b",
         title="Movie sound silent although the movie player hands real PCM to the game",
         cause="SW3Z 2026-12-02: the KTGL movie callback copies the Sail PCM into the Ksl ring and a MultiStream stream voice "
               "should play it; nothing of it reaches the port (output peak 0 while movie099/097/000 hand 0.87/0.58/0.98)",
         solution="SAUD audio layer: hle_pack saud_audio.inc feeds every served Sail block to the runtime's [saud-movietap], "
                  "which mixes it only while the game's own output is silent during the movie and stops when the game's "
                  "output turns audible (never twice). SAUD_MOVIE_TAP=0 = observe only.",
         action={"type": "runtime_layer"}, auto=True, severity="medium", source="SAUD Audio Tool 2026-12-02", origin_game="BLJM60313"),
    dict(id="audio-movie-mono-left", stage="play_test", kind="log_regex", pattern=r"\[audio-tool\] cause movie_left_only\b",
         title="Mono movie sound plays on the left channel only",
         cause="the HLE movie player hands a 1-channel stream as 2 ch and leaves the right channel at zero",
         solution="saud_audio.inc copies L into R in the served block (hle_pack)",
         action={"type": "hle_pack"}, auto=True, severity="low", source="SAUD Audio Tool 2026-12-02", origin_game="BLJM60313"),
]


def seed_rules(mem=None):
    _need_saud("fixmemory")
    from saud.fixmemory import FixMemory
    own = mem is None
    mem = mem or FixMemory()
    for e in AUDIO_RULES:
        mem.put(dict(e))
    if own:
        mem.close()
    return [e["id"] for e in AUDIO_RULES]


def cause_lines(s):
    return [f"[audio-tool] cause {c['id']}: {c['evidence']}" for c in s["causes"]]


# ------------------------------------------------------------------------------------------------------------ report
def report_text(s, title="SAUD Audio Tool"):
    L = [f"# {title}", f"log: {s['log']}", ""]
    for k, (v, ev) in s["checks"].items():
        L.append(f"- {k}: {v} -- {ev}")
    L.append("")
    lat = s.get("latency", {})
    L.append("latency: " + json.dumps(lat))
    if s.get("queue_cap"):
        L.append("queue cap: " + json.dumps(s["queue_cap"]))
    if s.get("rate"):
        L.append("audio-rate: " + json.dumps(s["rate"]))
    if s.get("mixpace"):
        L.append("mixpace slips: " + json.dumps(s["mixpace"]))
    if s.get("notify"):
        L.append("notify: " + json.dumps(s["notify"]))
    if s.get("movie_getframe"):
        L.append("movie GetFrame: " + json.dumps(s["movie_getframe"]))
    L.append(f"verbose logging: {s['verbose_logging']} ({s['wait_lines']} [WAIT]/[LWM-BLOCK] lines)")
    if lat.get("low_queue_blocks"):
        L.append(f"note: {lat['low_queue_blocks']} blocks went in on a device queue under 1.3 ms"
                 + (" (the runtime's underrun counter does not run while mixpace is ON: this margin is the measure)"
                    if s.get("mixpace") else f" ({(s.get('rate') or {}).get('underruns', 0)} underruns)"))
    if s.get("gameplay"):
        L.append("gameplay (mix outside movies): " + json.dumps(s["gameplay"]))
    if s.get("holes_by_draws"):
        L.append("holes by battle load (10 s gameplay windows, max draws): " + json.dumps(s["holes_by_draws"]))
    if s.get("spu_audio"):
        sa = {k: v for k, v in s["spu_audio"].items() if k != "worst_windows"}
        L.append("spu x holes ([saud-profile] windows): " + json.dumps(sa))
        for w in s["spu_audio"].get("worst_windows") or []:
            L.append("  worst window: " + json.dumps(w))
    L.append("")
    for m in s["movies"]:
        L.append(f"movie {m['movie']}: {m['ch']} ch (stream header {m['header_ch']}), PCM peak {m['pcm_peak']}, {m['seconds']} s, "
                 f"ended {m['ended']}; output {json.dumps(m.get('out'))}" + (f"; tap {json.dumps(m['tap'])}" if m.get("tap") else ""))
    if s["causes"]:
        L.append("")
        L += cause_lines(s)
    if s.get("ksl_diag"):
        L.append("")
        L += ["ksl diag: " + x for x in s["ksl_diag"]]
    return "\n".join(L) + "\n"


def analyze(log, mix=None, out_json=None, spu_image=None):
    facts = parse_log(log)
    mixres = analyze_mix(mix, facts) if mix and os.path.isfile(mix) and os.path.getsize(mix) > BLOCK * 8 else None
    spu = None
    rd = os.path.dirname(os.path.abspath(log))
    if mixres and os.path.isfile(os.path.join(rd, "spu_profile_ts.jsonl")):
        spu = spu_windows(rd, facts, mixres["_pk"], mixres["_mask"], image=spu_image)
    s = summarize(facts, mixres, spu)
    if mixres:
        lb = load_bins(rd, mixres["_pk"], mixres["_mask"])
        if lb:
            s["holes_by_draws"] = lb
    if out_json:
        json.dump(s, open(out_json, "w", encoding="utf-8"), indent=1)
        open(os.path.splitext(out_json)[0] + ".txt", "w", encoding="utf-8").write(report_text(s))
    return s


def compare(a, b):
    """before/after: number pairs and a verdict per acceptance check"""
    def g(s, *path):
        for p in path:
            s = (s or {}).get(p) if isinstance(s, dict) else None
        return s
    rows = []
    for name, path, better in [("est. output latency ms", ("latency", "est_output_latency_ms"), "lower"),
                               ("device queue avg ms", ("latency", "queue_avg_ms"), "lower"),
                               ("device queue max ms", ("latency", "queue_max_ms"), "lower"),
                               ("WASAPI buffer ms", ("latency", "buffer_ms"), "lower"),
                               ("gameplay peak", ("gameplay", "peak"), "higher"),
                               ("gameplay holes per 100 sound blocks", ("gameplay", "holes_per_100"), "lower"),
                               ("blocks submitted on near-empty queue", ("latency", "low_queue_blocks"), "lower"),
                               ("audio events per mixed block", ("notify", "per_block"), "1.00"),
                               ("ring lead avg blocks", ("latency", "ring_lead_avg"), "higher"),
                               ("% blocks with only current block written", ("latency", "lead1_pct"), "lower"),
                               ("movie GetFrame polls per s", ("movie_getframe", "calls_per_s"), "187.5"),
                               ("movie GetFrame refused %", ("movie_getframe", "refused_pct"), "lower"),
                               ("battle frames (>= 300 draws)", ("battle_frames",), "higher"),
                               ("max draws in a frame", ("draws_max",), "load"),
                               ("gameplay worst 10 s holes per 100", ("gameplay", "holes_per_100_worst_10s"), "lower")]:
        rows.append((name, g(a, *path), g(b, *path), better))
    for k in sorted(set((a.get("holes_by_draws") or {})) | set((b.get("holes_by_draws") or {})),
                    key=lambda q: int(q.split("-")[0])):
        ha, hb = (a.get("holes_by_draws") or {}).get(k) or {}, (b.get("holes_by_draws") or {}).get(k) or {}
        rows.append((f"holes/100, draws {k} ({ha.get('windows', 0)}/{hb.get('windows', 0)} win)", ha.get("holes_per_100"),
                     hb.get("holes_per_100"), "lower"))
        rows.append((f"  worst 10 s, draws {k}", ha.get("worst_10s"), hb.get("worst_10s"), "lower"))
    sa, sb = a.get("spu_audio") or {}, b.get("spu_audio") or {}
    im = sa.get("image") if sa.get("image") is not None else sb.get("image")
    if im is not None:
        ia = (sa.get("images") or {}).get(str(im)) or (sa.get("images") or {}).get(im) or {}
        ib = (sb.get("images") or {}).get(str(im)) or (sb.get("images") or {}).get(im) or {}
        rows.append((f"SPU image {im} interpreted share %", ia.get("interpreted_share_pct"), ib.get("interpreted_share_pct"), "lower"))
        rows.append((f"SPU image {im} interpreted ms (run)", ia.get("interpreted_ms"), ib.get("interpreted_ms"), "lower"))
        rows.append((f"SPU image {im} interpreter ms/s (gameplay avg)", ia.get("interp_ms_per_s_avg"), ib.get("interp_ms_per_s_avg"),
                     "lower"))
        if sa.get("image") == sb.get("image"):      # the window maxima belong to each run's own picked image
            rows.append((f"SPU image {im} exec ms/s max (10 s)", sa.get("img_exec_ms_per_s_max"), sb.get("img_exec_ms_per_s_max"),
                         "lower"))
    mv = {}
    for side, s in (("before", a), ("after", b)):
        for m in s.get("movies", []):
            if (m.get("pcm_peak") or 0) > 0.05 and m.get("out"):
                mv.setdefault(m["movie"], {})[side] = m["out"]["peak"]
    for k, v in mv.items():
        rows.append((f"{k} output peak", v.get("before"), v.get("after"), "higher"))
    return rows


# ------------------------------------------------------------------------------------------------------------ build
def _ninja_vars(lines, i):
    v = {}
    for ln in lines[i + 1:i + 20]:
        if not ln.startswith("  "):
            break
        k, _, val = ln.strip().partition(" = ")
        v[k] = val
    return v


def _ninja_inputs(stmt):
    body = stmt.split(":", 1)[1].strip()
    body = body.split(" || ")[0].split(" | ")[0]
    toks, cur, i = [], "", 0
    toks_raw = body.split(" ", 1)[1] if " " in body else ""      # drop the rule name
    s = toks_raw
    while i < len(s):
        c = s[i]
        if c == "$" and i + 1 < len(s):
            cur += s[i + 1]; i += 2; continue
        if c == " ":
            if cur:
                toks.append(cur)
            cur = ""; i += 1; continue
        cur += c; i += 1
    if cur:
        toks.append(cur)
    return toks


def _vc_env():
    out = subprocess.run(f'cmd /c ""{VCVARS}" >nul && set"', capture_output=True, text=True, shell=True).stdout
    env = dict(os.environ)
    for ln in out.splitlines():
        k, eq, v = ln.partition("=")
        if eq:
            env[k] = v
    return env


def build_exp(work, title, legacy=False):
    """experimental exe = the current build's objects + stubs.cpp with saud_audio.inc + saud_cellAudio.obj, linked into a NEW
    folder <work>/<title>/audio_tool/exp_<ts>/. The engine's build/ folder is only read."""
    _need_saud("autoconv")
    from saud.autoconv import RUNTIME_LAYER, HLE_PACK
    W = os.path.join(work, title); B = os.path.join(W, "build"); P = os.path.join(W, "project")
    nin = open(os.path.join(B, "build.ninja"), encoding="utf-8").read().splitlines()
    exe_name = f"SAUD_PS3_{title}"
    i_c = next(i for i, ln in enumerate(nin) if ln.startswith("build ") and ln.split(":")[0].endswith("stubs.cpp.obj"))
    i_l = next(i for i, ln in enumerate(nin) if ln.startswith(f"build {exe_name}.exe:"))
    cv, lv = _ninja_vars(nin, i_c), _ninja_vars(nin, i_l)
    ts = time.strftime("%Y%m%d-%H%M%S")
    X = os.path.join(W, "audio_tool", f"exp_{ts}" + ("_legacy" if legacy else "")); os.makedirs(X)
    for f in glob.glob(os.path.join(P, "*.inc")) + [os.path.join(P, "stubs.cpp")]:
        shutil.copy2(f, X)
    man = json.load(open(os.path.join(HLE_PACK, "MANIFEST.json"), encoding="utf-8"))
    hdir = os.path.join(HLE_PACK, man.get("dir", ""))
    shutil.copy2(os.path.join(hdir, "saud_audio.inc"), X)
    st = open(os.path.join(X, "stubs.cpp"), encoding="utf-8").read()
    changed = []
    if '#include "saud_audio.inc"' not in st:
        last = max(st.rfind(f'#include "{f}"\n') + len(f'#include "{f}"\n') for f in man["include_order"] if f'#include "{f}"\n' in st)
        st = st[:last] + '#include "saud_audio.inc"\n' + st[last:]
        changed.append("include saud_audio.inc")
    fn = "ps3_load_prx_modules(void)\n{\n"
    if "saud_register_audio_overrides();" not in st:
        if fn not in st:
            raise SystemExit("stubs.cpp: anchor ps3_load_prx_modules not found")
        st = st.replace(fn, fn + "    saud_register_audio_overrides();\n", 1)
        changed.append("register saud_register_audio_overrides first")
    open(os.path.join(X, "stubs.cpp"), "w", encoding="utf-8").write(st)
    env = _vc_env()
    obj = os.path.join(X, "stubs.cpp.obj")
    cmd = [os.path.join(LLVM, "clang-cl.exe"), "/nologo", "-TP"] + cv.get("DEFINES", "").split() + cv["INCLUDES"].split() + \
        cv["FLAGS"].split() + [f"/Fo{obj}", "-c", "--", os.path.join(X, "stubs.cpp")]
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=X)
    open(os.path.join(X, "compile.log"), "w", encoding="utf-8").write(r.stdout + r.stderr)
    if r.returncode:
        raise SystemExit(f"stubs.cpp compile failed (see {X}\\compile.log):\n" + "\n".join(
            ln for ln in (r.stdout + r.stderr).splitlines() if "error" in ln)[:3000])
    tc = round(time.time() - t, 1)
    ins = []
    for p in _ninja_inputs(nin[i_l]):
        ap = p if os.path.isabs(p) else os.path.join(B, p)
        if os.path.normcase(ap).endswith(os.path.normcase(os.path.join("CMakeFiles", f"{exe_name}.dir", "stubs.cpp.obj"))):
            ap = obj
        if not legacy and os.path.normcase(ap) == os.path.normcase(os.path.join(RUNTIME_LAYER, "cellAudio.obj")):
            ap = os.path.join(RUNTIME_LAYER, "saud_cellAudio.obj")
        ins.append(ap)
    libs = [(x if os.path.isabs(x) or not os.path.exists(os.path.join(B, x)) else os.path.join(B, x)) for x in lv.get("LINK_LIBRARIES", "").split()]
    rsp = os.path.join(X, "link.rsp")
    open(rsp, "w", encoding="utf-8").write("\n".join(f'"{x}"' for x in ins + libs) + "\n")
    out_exe = os.path.join(X, f"{exe_name}_audiotool.exe")
    lcmd = [os.path.join(LLVM, "lld-link.exe"), "/nologo", f"@{rsp}", f"/out:{out_exe}", "/machine:x64", "/INCREMENTAL:NO",
            "/subsystem:console", f"/MAP:{os.path.splitext(out_exe)[0]}.map"]
    t = time.time()
    r = subprocess.run(lcmd, capture_output=True, text=True, env=env, cwd=X)
    open(os.path.join(X, "link.log"), "w", encoding="utf-8").write(r.stdout + r.stderr)
    if r.returncode:
        raise SystemExit(f"link failed (see {X}\\link.log):\n" + (r.stdout + r.stderr)[:3000])
    info = {"exe": out_exe, "legacy_cellAudio": legacy, "stubs_changes": changed, "compile_s": tc, "link_s": round(time.time() - t, 1),
            "objects": len(ins), "cellAudio": "cellAudio.obj (legacy)" if legacy else "saud_cellAudio.obj", "built": ts}
    json.dump(info, open(os.path.join(X, "exp.json"), "w"), indent=1)
    return info


# ------------------------------------------------------------------------------------------------------------ run
def _prof_snapshot(R, mix, t0, last):
    """[saud-profile] time series (2026-12-08): the runtime rewrites spu_profile.csv (cumulative per kind/image/entry) every
    2 s. Keep each new version once, with the wall time and the number of blocks the mix holds at that moment: the key that
    lines the SPU time up with the holes in the mix. -> the CSV's elapsed_ms (unchanged = nothing new kept)"""
    p = os.path.join(R, "spu_profile.csv")
    try:
        txt = open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        return last
    m = re.match(r"# saud-profile v1 elapsed_ms=([\d.]+)", txt)
    if not m or float(m.group(1)) == last:
        return last
    rows = []
    for ln in txt.splitlines()[2:]:
        q = ln.split(",")
        if len(q) == 6:
            try:
                rows.append([q[0], int(q[1]), q[2], int(q[3]), int(q[4]), int(q[5])])
            except ValueError:
                pass
    blocks = os.path.getsize(mix) // (BLOCK * 2 * 4) if os.path.isfile(mix) else 0
    now = time.time()
    with open(os.path.join(R, "spu_profile_ts.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": round(now - t0, 2), "wall": round(now, 3), "blocks": blocks,
                            "elapsed_ms": float(m.group(1)), "rows": rows}) + "\n")
    return float(m.group(1))


def run_game(work, title, exe=None, secs=420, env_extra=None, label="run", profile=False):
    _need_saud("autoconv")
    from saud.autoconv import Engine, running_games, PAD, JP_PREFIXES, NO_WINDOW
    games = running_games()
    if games:
        raise SystemExit("another game instance is running: " + ", ".join(games))
    W = os.path.join(work, title)
    st = json.load(open(os.path.join(W, "state.json"), encoding="utf-8"))
    e = Engine(st["source"]["path"], work)
    e.wdir, e.state, e.game_id = W, st, title
    exe = exe or st["stages"]["build"]["exe"]
    ts = time.strftime("%Y%m%d-%H%M%S")
    R = os.path.join(W, "audio_tool", "runs", f"{label}_{ts}"); os.makedirs(os.path.join(R, "shots"))
    log, mix, frames, pad = (os.path.join(R, x) for x in ("game.log", "mix.f32", "frames.csv", "pad.txt"))
    open(pad, "w").close()
    env = dict(os.environ); env.update(e._boot_env())
    env.update({"PAD_FILE": pad, "AUDIO_PEAK": "1", "AUDIO_RATE": "1", "AUDIO_WAV": mix, "PS3_VERBOSE": "0", "PS3_FSLOG": "1",
                "FRAMELOG": "1", "FRAMELOG_FILE": frames, "FRAMELOG_THREADS": "0"})
    if profile:     # [saud-profile] SPU exec/wait per (kind, image, entry); needs saud_spu_channels.obj (2026-12-03 or newer)
        env.update({"SAUD_PROFILE": "1", "SAUD_PROFILE_FILE": os.path.join(R, "spu_profile.csv")})
    env.update(env_extra or {})
    env["PS3_HLE_UNRESOLVED"] = "fail"
    elf = os.path.join(W, "game", "PS3_GAME", "USRDIR", "EBOOT.elf")
    confirm = "CIRCLE" if title.startswith(JP_PREFIXES) else "CROSS"
    seq = [confirm, confirm, "START"]
    meta = {"label": label, "exe": exe, "secs": secs, "env_extra": env_extra or {}, "started": ts, "route": "play_test driver",
            "presses": [], "profile": bool(profile)}
    lf = open(log, "w", encoding="utf-8", errors="replace")
    p = subprocess.Popen([exe, elf], cwd=os.path.join(W, "sandbox", "cwd"), env=env, stdout=lf, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, creationflags=0x00000200 | NO_WINDOW)
    meta["pid"] = p.pid
    json.dump(meta, open(os.path.join(R, "run.json"), "w"), indent=1)
    print(f"started pid {p.pid}: {exe}\n  log {log}", flush=True)
    t0, nxt, last_h, same, k = time.time(), 4.0, None, 0, 0
    prof_last, clk_next = None, 0.0

    def small_hash(path):
        from PIL import Image
        im = Image.open(path).convert("L").resize((32, 18))
        px = list(im.getdata()); avg = sum(px) / len(px)
        return "".join("1" if q > avg else "0" for q in px)
    try:
        while p.poll() is None and time.time() - t0 < secs:
            time.sleep(0.5)
            t = time.time() - t0
            if profile:
                prof_last = _prof_snapshot(R, mix, t0, prof_last)
            if t >= clk_next:       # mix clock: wall time -> blocks in the mix (lines the frames' draws up with the holes)
                clk_next = t + 1.0
                with open(os.path.join(R, "mix_clock.jsonl"), "a", encoding="utf-8") as f:
                    f.write(json.dumps({"wall": round(time.time(), 3),
                                        "blocks": os.path.getsize(mix) // (BLOCK * 2 * 4) if os.path.isfile(mix) else 0}) + "\n")
            if t < nxt:
                continue
            nxt = t + 4.0
            s = e._shoot(p.pid, os.path.join(R, "shots", f"t{int(t):03d}.png"))
            if not s.get("path"):
                continue
            h = small_hash(s["path"])
            same = same + 1 if h == last_h else 0
            last_h = h
            last_t = meta["presses"][-1]["t"] if meta["presses"] else 0.0
            if t > 20 and (same >= 1 or t - last_t >= 12):
                b = seq[k % len(seq)]; k += 1
                open(pad, "w").write(f"0x{PAD[b]:04X}\n")
                meta["presses"].append({"t": round(t, 1), "button": b})
    finally:
        alive = p.poll() is None
        if alive:
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)   # only the process started here
        lf.close()
        meta.update(alive_at_end=alive, exit_code=p.poll(), seconds=round(time.time() - t0, 1))
        json.dump(meta, open(os.path.join(R, "run.json"), "w"), indent=1)
    if profile:
        _prof_snapshot(R, mix, t0, prof_last)
    s = analyze(log, mix, os.path.join(R, "analysis.json"))
    s["run"] = meta
    json.dump(s, open(os.path.join(R, "analysis.json"), "w", encoding="utf-8"), indent=1)
    return R, s


# ------------------------------------------------------------------------------------------------------------ engine hook
def engine_hook(log, mix, out_dir, game, run_id):
    """saud.autoconv calls this when the play test's audio or audio (movies) criterion failed: full analysis into the
    report's analysis folder, and the cause lines appended to the stage log so FixMemory can match them."""
    os.makedirs(out_dir, exist_ok=True)
    s = analyze(log, mix, os.path.join(out_dir, "play_test_audio_tool.json"))
    lines = cause_lines(s)
    if lines:
        with open(log, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    summary = [f"{k}: {v} -- {ev}" for k, (v, ev) in s["checks"].items()] + lines
    return {"tool": "saud_audio_tool", "rc": 0, "output": os.path.join(out_dir, "play_test_audio_tool.txt"), "summary": summary[:14]}


# ------------------------------------------------------------------------------------------------------------ fix
def fix(work, title, log=None, mix=None, secs=420, exe=None):
    """classify the latest (or given) test, take each cause's FixMemory rule, apply it (env switches for a test run; layer
    fixes need an exe built with the SAUD audio layer: build-exp), verify with an unattended run, record the outcome"""
    _need_saud("fixmemory")
    from saud.fixmemory import FixMemory
    W = os.path.join(work, title)
    if not log:
        cands = sorted(glob.glob(os.path.join(W, "logs", "play_test_a*_*.log")), key=os.path.getmtime)
        cands = [c for c in cands if not c.endswith("_engine.log")]
        if not cands:
            raise SystemExit("no play_test log to start from (give --log)")
        log = cands[-1]
        mx = log[:-4] + "_mix.f32"
        mix = mix or (mx if os.path.isfile(mx) else None)
    before = analyze(log, mix)
    mem = FixMemory(); seed_rules(mem)
    plan, env = [], {}
    text = "\n".join(cause_lines(before))
    for e, ex, rank in mem.match_text(text, "play_test", game=title):
        if not e["id"].startswith("audio-"):
            continue
        a = e["action"]
        if a.get("type") == "set_env":
            env.update(a["env"]); plan.append((e, "env " + " ".join(f"{k}={v}" for k, v in a["env"].items())))
        elif a.get("type") in ("runtime_layer", "hle_pack"):
            plan.append((e, "SAUD audio layer (saud_cellAudio.obj + saud_audio.inc)"))
        else:
            plan.append((e, "manual: " + a.get("steps", "")))
    print("causes:", [c["id"] for c in before["causes"]])
    for e, how in plan:
        print(f"  rule {e['id']} ({e['status']}): {how}")
    need_layer = any(e["action"].get("type") in ("runtime_layer", "hle_pack") for e, _ in plan)
    if need_layer and not exe:
        info = build_exp(work, title); exe = info["exe"]; print("built", exe)
    if not any(e["action"].get("type") != "manual" for e, _ in plan):
        mem.close(); return {"before": before, "plan": [(e["id"], h) for e, h in plan], "after": None}
    R, after = run_game(work, title, exe, secs, env, label="fix")
    after_ids = {c["id"] for c in after["causes"]}
    for e, how in plan:
        if e["action"].get("type") == "manual":
            continue
        cid = re.search(r"cause (\w+)", e["pattern"]).group(1)
        ok_checks = all(v != "FAIL" for v, _ in after["checks"].values())
        res = "proven" if cid not in after_ids and ok_checks else ("failed" if cid in after_ids else "inconclusive")
        mem.record_outcome(e["id"], title, "audio_tool_" + os.path.basename(R), "play_test", res,
                           evidence=os.path.join(R, "game.log"),
                           note=f"saud.audio_tool fix: {how}; verified by an unattended run ({os.path.basename(R)})")
        print(f"  {e['id']}: {res}")
    mem.close()
    return {"before": before, "after": after, "run": R}


# ------------------------------------------------------------------------------------------------------------ cli
def main(argv=None):
    try:
        from saud.autoconv import DEFAULT_WORK
    except ImportError:                      # the SAUD Universal Recomp 'saud' package is optional (not in this repo)
        DEFAULT_WORK = os.path.join(os.environ.get("SAUD_WORKSPACE") or WS, "work")
    ap = argparse.ArgumentParser(prog="saud.audio_tool", description=__doc__.split("\n")[0])
    ap.add_argument("--work", default=DEFAULT_WORK); ap.add_argument("--title", default="BLJM60313")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("analyze"); p.add_argument("log"); p.add_argument("--mix"); p.add_argument("--json")
    p.add_argument("--image", type=int, help="SPU image id for the [saud-profile] x holes windows (default: picked)")
    p = sp.add_parser("run"); p.add_argument("--exe"); p.add_argument("--secs", type=int, default=420)
    p.add_argument("--label", default="run"); p.add_argument("--env", action="append", default=[])
    p.add_argument("--profile", action="store_true", help="SAUD_PROFILE=1 + per-2 s snapshots: SPU time per image vs holes")
    p = sp.add_parser("build-exp"); p.add_argument("--legacy", action="store_true")
    p = sp.add_parser("compare"); p.add_argument("before"); p.add_argument("after")
    p = sp.add_parser("fix"); p.add_argument("--log"); p.add_argument("--mix"); p.add_argument("--exe"); p.add_argument("--secs", type=int, default=420)
    sp.add_parser("seed")
    a = ap.parse_args(argv)
    if a.cmd == "analyze":
        s = analyze(a.log, a.mix, a.json, spu_image=a.image)
        print(report_text(s))
    elif a.cmd == "run":
        env = dict(x.split("=", 1) for x in a.env)
        R, s = run_game(a.work, a.title, a.exe, a.secs, env, a.label, profile=a.profile)
        print(report_text(s, f"SAUD Audio Tool run {os.path.basename(R)}"))
        print("run folder:", R)
    elif a.cmd == "build-exp":
        print(json.dumps(build_exp(a.work, a.title, a.legacy), indent=1))
    elif a.cmd == "compare":
        A, B = json.load(open(a.before, encoding="utf-8")), json.load(open(a.after, encoding="utf-8"))
        print(f"{'measure':44} {'before':>12} {'after':>12}")
        for name, x, y, better in compare(A, B):
            fx = lambda v: "-" if v is None else (f"{v:.4f}" if isinstance(v, float) and v < 1 else str(v))
            print(f"{name:44} {fx(x):>12} {fx(y):>12}   (" + (f"{better} is better" if better in ("lower", "higher") else
                                                                   "battle load, not a verdict" if better == "load" else f"right: {better}") + ")")
        for k in B.get("checks", {}):
            print(f"check {k}: before {A.get('checks', {}).get(k, ['-'])[0]} -> after {B['checks'][k][0]}")
    elif a.cmd == "fix":
        r = fix(a.work, a.title, a.log, a.mix, a.secs, a.exe)
        print(json.dumps({"before_causes": [c["id"] for c in r["before"]["causes"]],
                          "after_checks": (r.get("after") or {}).get("checks")}, indent=1))
    elif a.cmd == "seed":
        print("seeded:", ", ".join(seed_rules()))


if __name__ == "__main__":
    main()
