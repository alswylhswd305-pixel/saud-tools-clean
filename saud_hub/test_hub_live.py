# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_live.py (the LIVE board).  Invented data in a temp folder, plus NEGATIVE CONTROLS: a recorded log / CSV with a
known fault is replayed and the matching check must turn red at the right timestamp.  The recorded runs of Claude's A/B audio test
(BLJM60313\\audio_tool\\runs\\dsp*) are only READ; tests that need them are skipped when they are missing.  Nothing starts a game."""
import contextlib, io, json, math, os, shutil, struct, sys, tempfile, threading, time, unittest
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_live as L  # noqa: E402
import hub_preflight as PF  # noqa: E402

FH = ("n,wall_ms,t_ms,dt_ms,batches,flush,draws,vp_verts,rf_ms,fence_ms,present_ms,vs_ms,vs_miss,fp_ms,fp_miss,tex_ms,vtx_ms,pre_ms,"
      "srv_ms,pso_ms,rec_ms,pso_calls,pso_miss,ntex,nverts,other_ms,draw_ms,gpu_ms,gpu_lag_ms,gpu_n")
ZERO_TOD = 36000.0                                           # 10:00:00 local = session time 0 of the invented recordings
BASE_EPOCH = time.mktime(time.strptime(time.strftime("%Y-%m-%d") + " 10:00:00", "%Y-%m-%d %H:%M:%S"))
PACE = ("[sf-pace1801] presents=300 in 5.00s = 60.00 game fps | interval ms <12:0 12-20:300 20-28:0 28-36:0 36-50:0 50-100:0 "
        "100-250:0 >=250:0 | over33=0 avg=16.67 max=18.5 | batches=300 flush=0 nopresent=0 | fence_wait=0.0ms/frame present_call=0.2ms/frame")
ARATE = "[audio-rate] 187.5 blocks/s (real time 187.5), silent 0.0%, dropped 0 frames/s, underruns 0, device buf 1440, holes {h}+0"
LEAD = ("[saud-audio] queue_ms min 4.7 avg 10.0 max 14.7 cap_ms 20.0 buffer_ms 30.0 period_ms 10.00 stream_latency_ms 0.00 "
        "est_output_latency_ms 10.0 low_queue 0 ring_lead_avg 1.50 lead1_pct {p} notify_per_block 1.00 tap off")
SLIP = "[sf-mixpace1805] blocks {b} slips: device-full 3 device-empty {e} late {l}"
RUNS = os.environ.get("SAUD_AUDIO_RUNS") or os.path.join(os.path.expanduser("~"), "Documents", "Codex", "SAUD_PS3_AutoConverter_work", "BLJM60313", "audio_tool", "runs")
RUN_A, RUN_B2 = os.path.join(RUNS, "dspA_20261208-172309"), os.path.join(RUNS, "dspB2_20261208-174001")
have_runs = os.path.isfile(os.path.join(RUN_A, "frames.csv")) and os.path.isfile(os.path.join(RUN_B2, "frames.csv"))


def slurp(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def wtxt(p, s, mode="w"):
    with open(p, mode, encoding="utf-8", newline="\n") as f:
        f.write(s)


def steady(t0, t1, dt=1000.0 / 60.0):
    rows, t = [], t0
    while t < t1:
        t += dt / 1000.0
        rows.append([t, dt, 0.0])
    return rows


def write_frames(path, rows):
    cols = FH.split(",")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# sf-ft1810 start wall=10:00:00.000 file=test (t_ms = since first present, dt_ms = present-to-present)\n" + FH + "\n")
        for i, (t, dt, vs) in enumerate(rows):
            d = dict.fromkeys(cols, "0"); d.update(n=str(i + 1), wall_ms=str(int((ZERO_TOD + t) * 1000)), t_ms=f"{t * 1000:.3f}",
                                                   dt_ms=f"{dt:.3f}", vs_ms=f"{vs:.3f}")
            f.write(",".join(d[c] for c in cols) + "\n")


def board_run(rows, t_end, cap=60, alive=True, th=None):
    b = L.Board("T", cap, 144, th, alive=alive)
    for t, dt, vs in rows:
        b.add_frame(t, dt, vs)
    for k in range(1, int(t_end) + 1):
        b.tick(float(k))
    return b


def status(b, cid, T):
    return b.evaluate(float(T))[cid][0]


def ev(b, cid, to, kind="status"):
    return [e for e in b.events if e["check"] == cid and e["to"] == to and e["kind"] == kind]


class Basics(unittest.TestCase):
    def test_hole_counter_rule(self):
        def holes(seq):
            hc = L.HoleCounter(); return sum(hc.feed(p)[0] for p in seq)
        self.assertEqual(holes([.3, 0, .3]), 1)
        self.assertEqual(holes([.3, 0, 0, 0, .3]), 1)
        self.assertEqual(holes([.3, 0, 0, 0, 0, .3]), 0, "4 zero blocks = silence, not a hole")
        self.assertEqual(holes([0, .3, .3]), 0)
        self.assertEqual(holes([.3, .3, 0]), 0, "a run that never ends in sound is not counted")
        self.assertEqual(holes([.3, 5e-5, 0, .3]), 0, "a quiet block before the run is not 'sound'")
        self.assertEqual(holes([.3, 0, 5e-5, .3]), 0, "a quiet block after the run is not 'sound'")
        self.assertEqual(holes([.3, 0, .3, 0, .3]), 2)

    def test_parse_line(self):
        self.assertEqual(L.parse_line(PACE)[0], "pace")
        k, p = L.parse_line(ARATE.format(h=7)); self.assertEqual((k, p["holes"]), ("arate", 7))
        k, p = L.parse_line(LEAD.format(p="13.0")); self.assertEqual((k, p["lead1"]), ("lead", 13.0))
        k, p = L.parse_line(SLIP.format(b=1874, e=2, l=3)); self.assertEqual((p["empty"], p["late"]), (2, 3))
        self.assertEqual(L.parse_line("[spu-smc] NEW site #3 img=444417200 entry=0x0B514 stop pc=0x0B518")[0], "smc")
        self.assertEqual(L.parse_line("[sf-crash] EXCEPTION_ACCESS_VIOLATION at 0x1234")[0], "crash")
        self.assertIsNone(L.parse_line("[sf-crash] filter installed"), "the install line is not a crash")
        self.assertIsNone(L.parse_line("[cellSpurs] _SendSignal(taskset=0x007FA700 id=0)"))
        k, p = L.parse_line("[sf-ft] 17:23:15.177 vp_get_vs (vertex shader compile) 23.8 ms")
        self.assertEqual((k, p["shader_ms"]), ("ft", 23.8)); self.assertAlmostEqual(p["tod"], 17 * 3600 + 23 * 60 + 15.177, 3)

    def test_no_game_is_started_by_this_module(self):
        src = slurp(os.path.join(HERE, "hub_live.py"))
        for bad in ("Popen(", "subprocess.run(", "os.startfile", "os.system(", "os.remove", "os.unlink", "shutil.rmtree"):
            self.assertNotIn(bad, src, bad)

    def test_describe_lists_every_check_with_source_and_rule(self):
        d = L.describe()
        self.assertEqual([c["id"] for c in d["checks"]], ["FPS", "P95", "HIT", "JIT", "PSO", "AUD", "LATE", "ADEV", "SPU", "SMC", "ERR"])
        for c in d["checks"]:
            self.assertTrue(c["source"] and c["rule"])
        out = io.StringIO()
        import saud_hub
        with contextlib.redirect_stdout(out):
            rc = saud_hub.main(["--live", "--describe", "--json"])
        self.assertEqual(rc, 0); self.assertEqual(len(json.loads(out.getvalue())["checks"]), 11)


class Thresholds(unittest.TestCase):
    def test_clean_60fps_is_green_and_warmup_is_grey(self):
        b = board_run(steady(0, 20), 20)
        for cid in ("FPS", "P95", "HIT", "JIT", "PSO"):
            self.assertEqual(status(b, cid, 12), "green", cid)
        self.assertEqual(status(b, "FPS", 3), "grey"); self.assertIn("warming up", b.evaluate(3.0)["FPS"][2])

    def test_fps_levels(self):
        for dt, want in ((1000 / 60, "green"), (20.0, "yellow"), (25.0, "red"), (1000 / 63.0, "yellow")):
            self.assertEqual(status(board_run(steady(0, 20, dt), 0), "FPS", 12), want, dt)
        self.assertIn("above the cap", board_run(steady(0, 20, 1000 / 63.0), 0).evaluate(12.0)["FPS"][2])

    def test_p95_levels(self):
        def rows(slow):
            r = steady(0, 20)
            for i in range(0, len(r), 10):
                r[i][1] = slow
            return r
        self.assertEqual(status(board_run(rows(25.0), 0, th={}), "P95", 12), "yellow")
        self.assertEqual(status(board_run(rows(40.0), 0), "P95", 12), "red")

    def test_hit_levels(self):
        def with_hits(*ms):
            r = steady(0, 20)
            for i, m in enumerate(ms):
                r[10 * 60 + 5 * i][1] = m
            return r
        self.assertEqual(status(board_run(with_hits(60), 0), "HIT", 12), "yellow")
        self.assertEqual(status(board_run(with_hits(60, 60, 60), 0), "HIT", 12), "red")
        self.assertEqual(status(board_run(with_hits(260), 0), "HIT", 12), "red")

    def test_jitter_levels(self):
        def alt(a, b):
            r = steady(0, 20)
            for i in range(len(r)):
                r[i][1] = a if i % 2 else b
            return r
        self.assertEqual(status(board_run(alt(16.2, 17.1), 0), "JIT", 12), "green")
        self.assertEqual(status(board_run(alt(14.67, 18.67), 0), "JIT", 12), "yellow")
        self.assertEqual(status(board_run(alt(10.0, 23.33), 0), "JIT", 12), "red")

    def test_pso_levels(self):
        for vs, want in ((5.0, "green"), (8.0, "yellow"), (20.0, "yellow"), (50.0, "red")):
            r = steady(0, 20); r[11 * 60][2] = vs
            self.assertEqual(status(board_run(r, 0), "PSO", 12), want, vs)

    def test_grey_means_no_data_never_a_colour(self):
        b = board_run([], 10)
        self.assertTrue(all(b.cur[c] == "grey" for c in L.CHECK_IDS))
        b = board_run(steady(0, 12), 10)                     # frames only: audio / SPU / log checks must stay grey
        for cid in ("AUD", "LATE", "ADEV", "SPU", "SMC", "ERR"):
            self.assertEqual(b.cur[cid], "grey", cid)
        self.assertIn("no audio source", b.results["AUD"][2]); self.assertIn("no SPU profile", b.results["SPU"][2])
        self.assertIn("no game log", b.results["ERR"][2])

    def test_stall_turns_fps_red_only_while_the_game_is_alive(self):
        b = board_run(steady(0, 20), 26, alive=True)
        self.assertEqual(status(b, "FPS", 25), "red"); self.assertIn("no frame presented", b.evaluate(25.0)["FPS"][2])
        b2 = board_run(steady(0, 20), 26, alive=False)
        self.assertEqual(status(b2, "FPS", 27), "grey", "game process gone: no stall alarm")
        self.assertEqual(status(board_run(steady(0, 20), 60, alive=True), "FPS", 55), "grey", "after 30 s: stopped, not red")


class Events(unittest.TestCase):
    def test_debounce_and_first_tick_stamp(self):
        b = L.Board("T", 60, 144)
        seq = {"X": ["green", "red", "green", "green", "green", "red", "red", "red", "green", "green", "green", "green"]}
        i = [0]

        def fake_eval(T):
            s = seq["X"][i[0]]; i[0] += 1
            return {c: (s if c == "FPS" else "grey", None, "stub") for c in L.CHECK_IDS}
        b.evaluate = fake_eval
        for k in range(1, 13):
            b.tick(float(k))
        fps = [e for e in b.events if e["check"] == "FPS"]
        self.assertEqual([(e["to"], e["t"]) for e in fps], [("red", 6.0), ("green", 9.0)],
                         "1-tick red ignored; red after 2 ticks stamped with its first tick (6); green after 3 ticks stamped 9")

    def test_fault_gives_red_at_the_right_time_then_recovers(self):
        r = steady(0, 40)
        i0 = next(i for i, x in enumerate(r) if x[0] >= 12.0)
        for j in range(4):
            r[i0 + j][1] = 120.0
        b = board_run(r, 40)
        red = ev(b, "HIT", "red")
        self.assertEqual(len(red), 1)
        self.assertTrue(12.0 <= red[0]["t"] <= 14.0, red[0]["t"])
        back = ev(b, "HIT", "green")
        self.assertTrue(17.0 <= back[0]["t"] <= 19.5, back[0]["t"])
        self.assertEqual(red[0]["clock"], f"{int(red[0]['t']) // 60:02d}:{int(red[0]['t']) % 60:02d}")


def mk_log(path, n_pace, inject=None):
    """invented log: a pace line every 5 s (the replay clock); inject = {pace index: [lines]} goes right AFTER that pace line"""
    inject = inject or {}
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("[sf-crash] filter installed\n")
        for k in range(1, n_pace + 1):
            f.write(PACE + "\n")
            for ln in inject.get(k, []):
                f.write(ln + "\n")


def mk_spu(path, secs=70, burst=(40, 50)):
    cum_i = cum_r = 0
    with open(path, "w", encoding="utf-8") as f:
        t = 0.0
        while t < secs:
            t += 2.5
            cum_i += int((800e6 if burst[0] < t <= burst[1] else 10e6) * 2.5); cum_r += int(1000e6 * 2.5)
            f.write(json.dumps({"t": t, "wall": BASE_EPOCH + t, "blocks": int(t * 187.5), "elapsed_ms": t * 1000.0,
                                "rows": [["run", 777, "0x00000", 1, cum_r, 0], ["unlifted", 777, "0x30090", 100, cum_i, 0]]}) + "\n")


def mk_mix(path, clock_path, secs=70, bad=(20, 30)):
    snd = array("f", [0.3] * 512).tobytes(); zero = bytes(2048)
    nb = int(secs * L.BLOCK_RATE)
    with open(path, "wb") as f, open(clock_path, "w") as c:
        for b in range(nb):
            t = b / L.BLOCK_RATE
            f.write(zero if (bad[0] <= t < bad[1] and b % 10 in (3, 4)) else snd)
            if b % 188 == 0:
                c.write(json.dumps({"wall": BASE_EPOCH + t, "blocks": b}) + "\n")


class NegativeControls(unittest.TestCase):
    """a recording with a known fault: the matching check must turn red at the right timestamp (and nothing red before it)"""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="live_test_")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def replay(self, **files):
        b = L.Board("T", 60, 144)
        L.replay(b, **files)
        return b

    def red_at(self, b, cid, lo, hi):
        e = ev(b, cid, "red")
        self.assertTrue(e, f"{cid} never turned red")
        self.assertTrue(lo <= e[0]["t"] <= hi, f"{cid} red at {e[0]['t']}, wanted {lo}..{hi}")
        return e[0]

    def test_frames_faults_video_checks(self):
        r = steady(0, 80)
        for j in range(4):                                                           # HIT: 4 frames of 120 ms at t = 40
            r[next(i for i, x in enumerate(r) if x[0] >= 40.0) + j][1] = 120.0
        r[next(i for i, x in enumerate(r) if x[0] >= 50.0)][2] = 80.0               # PSO: 80 ms shader compile in one frame at 50
        r = [x for x in r if not (60.0 <= x[0] < 68.0)] + []                        # FPS: 8 s with no frames except every 2nd...
        extra = [[60.0 + 0.04 * k, 40.0, 0.0] for k in range(1, 200) if 60.0 + 0.04 * k < 68.0]       # 25 fps for 8 s
        r = sorted(r + extra, key=lambda x: x[0])
        f = os.path.join(self.d, "frames.csv"); write_frames(f, r)
        b = self.replay(frames=f)
        for cid in L.CHECK_IDS:
            for e in b.events:
                if e["check"] in ("FPS", "P95", "HIT", "JIT", "PSO") and e["t"] < 39:
                    self.assertNotEqual(e["to"], "red", f"clean part must not go red: {e}")
        self.red_at(b, "HIT", 40, 42); self.red_at(b, "PSO", 50, 52); self.red_at(b, "FPS", 60, 66); self.red_at(b, "P95", 60, 66)
        self.assertEqual(b.cur["AUD"], "grey")

    def test_log_faults_audio_error_and_spu_site_checks(self):
        f = os.path.join(self.d, "game.log")
        mk_log(f, 14, {2: [ARATE.format(h=0), LEAD.format(p="0.0"), SLIP.format(b=100, e=0, l=0)],
                       6: ["[sf-crash] EXCEPTION_ACCESS_VIOLATION at 0x00DEAD00", ARATE.format(h=200), LEAD.format(p="40.0"),
                           SLIP.format(b=900, e=5, l=1), "[spu-smc] NEW site #9 img=1 entry=0x30090 stop pc=0x30094 word 0x1"]})
        b = self.replay(log=f)
        self.red_at(b, "ERR", 30, 31); self.red_at(b, "AUD", 30, 31); self.red_at(b, "LATE", 30, 31); self.red_at(b, "ADEV", 30, 31)
        smc = ev(b, "SMC", "yellow"); self.assertTrue(smc and 30 <= smc[0]["t"] <= 31)
        self.assertEqual([e["to"] for e in b.events if e["check"] == "ERR" and e["kind"] == "status"], ["red"], "a crash stays red")
        pre = [e for e in b.events if e["t"] < 29 and e["kind"] == "status"]
        self.assertEqual(pre, [], f"before the fault nothing is yellow/red: {pre}")
        self.assertEqual(b.cur["SPU"], "grey")

    def test_spu_profile_fault(self):
        f = os.path.join(self.d, "spu_profile_ts.jsonl"); mk_spu(f)
        b = self.replay(spuprof=f)
        e = self.red_at(b, "SPU", 40, 46)
        self.assertIn("ms/s interpreted", e["detail"]); self.assertIn("777", e["detail"])
        self.assertEqual([x for x in b.events if x["check"] == "SPU" and x["t"] < 39 and x["kind"] == "status"], [])
        self.assertTrue(ev(b, "SPU", "green"), "and it recovers after the burst")

    def test_mix_dump_audio_holes(self):
        m, c, fr = (os.path.join(self.d, n) for n in ("mix.f32", "mix_clock.jsonl", "frames.csv"))
        mk_mix(m, c); write_frames(fr, steady(0, 70))
        b = self.replay(frames=fr, mix=m, mix_clock=c)
        e = self.red_at(b, "AUD", 20, 32)
        self.assertIn("mix dump", e["detail"])
        self.assertEqual([x for x in b.events if x["check"] == "AUD" and x["t"] < 19 and x["kind"] == "status"], [])
        back = ev(b, "AUD", "green"); self.assertTrue(back and back[-1]["t"] >= 30, "green again after the bad stretch")

    @unittest.skipUnless(have_runs, "recorded A/B runs not found")
    def test_recorded_excerpt_clean_control_then_faults(self):
        """REAL frames + game log of Claude's run B2 (first 55 s, read only): no red; then the same excerpt with a known fault."""
        fr = [r for r in L._frame_rows(os.path.join(RUN_B2, "frames.csv")) if r[0] <= 55.0]
        lines, k = [], 0
        with open(os.path.join(RUN_B2, "game.log"), encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                lines.append(ln.rstrip("\n"))
                if ln.startswith("[sf-pace1801] presents"):
                    k += 1
                    if k >= 11:
                        break
        write_frames(os.path.join(self.d, "c_frames.csv"), [[t, dt, comp] for t, dt, comp, _ in fr])
        wtxt(os.path.join(self.d, "c.log"), "\n".join(lines) + "\n")
        b = self.replay(frames=os.path.join(self.d, "c_frames.csv"), log=os.path.join(self.d, "c.log"))
        self.assertEqual([e for e in b.events if e["to"] == "red"], [], "clean excerpt: nothing red")
        # fault copy: 4 frames of 150 ms at t = 30 and a crash line after the 8th pace line (t = 40)
        rows = [[t, dt, comp] for t, dt, comp, _ in fr]
        i0 = next(i for i, x in enumerate(rows) if x[0] >= 30.0)
        for j in range(4):
            rows[i0 + j][1] = 150.0
        write_frames(os.path.join(self.d, "f_frames.csv"), rows)
        out, n = [], 0
        for ln in lines:
            out.append(ln)
            if ln.startswith("[sf-pace1801] presents"):
                n += 1
                if n == 8:
                    out.append("[sf-crash] EXCEPTION_ACCESS_VIOLATION at 0x00DEAD00 (injected)")
        wtxt(os.path.join(self.d, "f.log"), "\n".join(out) + "\n")
        b = self.replay(frames=os.path.join(self.d, "f_frames.csv"), log=os.path.join(self.d, "f.log"))
        self.red_at(b, "HIT", 30, 32)
        e = self.red_at(b, "ERR", 38, 48)
        self.assertIn("injected", e["detail"])


@unittest.skipUnless(have_runs, "recorded A/B runs not found")
class RecordedRuns(unittest.TestCase):
    """validation against Claude's own numbers (spu_audio_windows.csv written by audio_tool --profile), read only"""

    @classmethod
    def setUpClass(cls):
        cls.res = {}
        for n, rd in (("A", RUN_A), ("B2", RUN_B2)):
            b = L.Board("BLJM60313", 60, 144)
            L.replay(b, **L.run_files(rd))
            cls.res[n] = b

    @staticmethod
    def corr(x, y):
        n = len(x); mx, my = sum(x) / n, sum(y) / n
        sx = math.sqrt(sum((a - mx) ** 2 for a in x)); sy = math.sqrt(sum((b - my) ** 2 for b in y))
        return sum((a - mx) * (b - my) for a, b in zip(x, y)) / (sx * sy)

    def windows(self, rd):
        import csv
        with open(os.path.join(rd, "spu_audio_windows.csv"), encoding="utf-8") as f:
            return [w for w in csv.DictReader(f) if w["gameplay"] == "True" and w["holes_per_100"]]

    def test_every_source_was_used(self):
        for b in self.res.values():
            self.assertTrue(all(b.seen[k] for k in ("frames", "log", "arate", "lead", "slip", "mix", "spu")))

    def test_audio_holes_match_audio_tool_windows(self):
        for n, rd in (("A", RUN_A), ("B2", RUN_B2)):
            b, xs, ys = self.res[n], [], []
            for w in self.windows(rd):
                T = int(round(float(w["t1"]) - 0.5))                    # audio_tool's t counts from the run start, the board from the first present
                v = b.ticks[T - 1][1]["AUD"][1] if 1 <= T <= len(b.ticks) else None
                if v is not None:
                    xs.append(float(w["holes_per_100"])); ys.append(v)
            self.assertGreaterEqual(len(xs), 15, n)
            self.assertGreater(self.corr(xs, ys), 0.97, f"{n}: holes per 100 vs audio_tool windows")
            self.assertAlmostEqual(max(xs), max(ys), delta=0.1 * max(xs), msg=f"{n}: worst window")

    def test_spu_interpreter_ms_match_audio_tool_windows(self):
        for n, rd in (("A", RUN_A), ("B2", RUN_B2)):
            b, xs, ys = self.res[n], [], []
            for w in self.windows(rd):
                T = int(round(float(w["t1"]) - 0.5))
                v = b.ticks[T - 1][1]["SPU"][1] if 1 <= T <= len(b.ticks) else None
                xs.append(float(w["all_interp_ms_per_s"])); ys.append(v if v is not None else 0.0)
            self.assertGreater(self.corr(xs, ys), 0.95, n)

    def test_known_findings(self):
        a, b2 = self.res["A"], self.res["B2"]
        red_a = sum(1 for _t, s in a.ticks if s["SPU"][0] == "red") / len(a.ticks)
        red_b = sum(1 for _t, s in b2.ticks if s["SPU"][0] == "red") / len(b2.ticks)
        self.assertGreater(red_a, 0.9, "run A (old modules): the reverb ran in the interpreter all the time")
        self.assertLess(red_b, 0.05, "run B2 (fixed modules): interpreter time is gone")
        self.assertTrue(ev(a, "AUD", "red") and ev(b2, "AUD", "red"), "both runs have battle stretches with audio holes")
        self.assertFalse([e for e in a.events if e["check"] == "FPS" and "above the cap" in e["detail"]])
        self.assertTrue([e for e in b2.events if e["check"] == "FPS" and "above the cap" in e["detail"]], "B2: 62.5 fps")
        self.assertTrue(ev(b2, "JIT", "red") and not ev(a, "JIT", "red"), "B2 has the uneven frame pacing, A does not")


class LiveTail(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="live_test_")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_tail_partial_lines_and_truncation(self):
        p = os.path.join(self.d, "a.log"); wtxt(p, "one\ntwo")
        t = L.Tail(p, True)
        self.assertEqual(t.lines()[0], ["one"])
        wtxt(p, "\nthree\n", "a")
        self.assertEqual(t.lines()[0], ["two", "three"])
        wtxt(p, "new\n")                                    # the game restarted and truncated the file
        lines, reset = t.lines()
        self.assertEqual((lines, reset), (["new"], True))

    def test_tail_blocks(self):
        p = os.path.join(self.d, "m.f32")
        with open(p, "wb") as f:
            f.write(bytes(L.BLOCK_BYTES * 2 + 100))
        t = L.Tail(p, True, unit=L.BLOCK_BYTES)
        self.assertEqual(len(t.blocks()[0]), 2)
        with open(p, "ab") as f:
            f.write(bytes(L.BLOCK_BYTES))
        self.assertEqual(len(t.blocks()[0]), 1)

    def test_live_runner_end_to_end_with_a_fake_game(self):
        """a writer thread plays the game (frames CSV + log appear AFTER the board started, an old CSV already lies there):
        the board must pick the new files, ignore the old one, and turn HIT and ERR red at about the moment the fault is written."""
        wd = os.path.join(self.d, "work"); cwd = os.path.join(wd, "play_cwd"); os.makedirs(cwd)
        old = os.path.join(cwd, "frametime_old.csv"); write_frames(old, steady(0, 5))
        os.utime(old, (time.time() - 3600, time.time() - 3600))
        g = {"title_id": "TEST00001", "game": "Test", "work_dir": wd, "base_bats": ["PLAY_NONE.bat"], "default_fps_cap": 60}
        b = L.Board("TEST00001", 60, 144)
        rec = L.Recorder(os.path.join(self.d, "sess"), "TEST00001", "live", b)
        import argparse
        a = argparse.Namespace(attach=False, max_secs=15, wait_start=30, keep=False, verbose=False, frames=None, log=None, spuprof=None, mix=None)
        r = L.LiveRunner(g, a, b, rec, log=lambda *x: None)
        marks = {}

        def game():
            time.sleep(1.0)
            fp = os.path.join(cwd, "frametime_new.csv"); lp = os.path.join(cwd, "game_stdout_new.log")
            cols = FH.split(","); t = 0.0; n = 0; t_start = time.time()
            with open(fp, "w", newline="\n") as f, open(lp, "w", newline="\n") as lg:
                f.write(f"# sf-ft1810 start wall=10:00:00.000 file={fp}\n{FH}\n"); lg.write("[sf-crash] filter installed\n")
                while time.time() - t_start < 13.5:
                    dt = 1000.0 / 60.0
                    if t >= 7.0 and "hit" not in marks:
                        marks["hit"] = time.time()
                    burst = 7.0 <= t < 7.5
                    dt = 120.0 if burst else dt
                    t += dt / 1000.0; n += 1
                    d = dict.fromkeys(cols, "0"); d.update(n=str(n), wall_ms=str(int((ZERO_TOD + t) * 1000)), t_ms=f"{t * 1000:.3f}", dt_ms=f"{dt:.3f}")
                    f.write(",".join(d[c] for c in cols) + "\n"); f.flush()
                    if t >= 10.0 and "crash" not in marks:
                        lg.write("[sf-crash] EXCEPTION_ACCESS_VIOLATION at 0x00DEAD00\n"); lg.flush(); marks["crash"] = time.time()
                    time.sleep(dt / 1000.0 if not burst else 0.0)
        th = threading.Thread(target=game); th.start()
        doc = r.run(); th.join()
        self.assertTrue(r.tails["frames"].path.endswith("frametime_new.csv"), r.tails["frames"].path)
        hit = ev(b, "HIT", "red"); err = ev(b, "ERR", "red")
        self.assertTrue(hit and err, (b.events[-5:], b.seen))
        hit_exp = marks["hit"] - r.t0; err_exp = marks["crash"] - r.t0
        self.assertTrue(hit_exp - 1.5 <= hit[0]["t"] <= hit_exp + 3.5, (hit[0]["t"], hit_exp))
        self.assertTrue(err_exp - 1.0 <= err[0]["t"] <= err_exp + 3.0, (err[0]["t"], err_exp))
        self.assertTrue(os.path.isfile(os.path.join(rec.dir, "timeline.csv")) and os.path.isfile(os.path.join(rec.dir, "session.json")))
        rows = slurp(os.path.join(rec.dir, "timeline.csv"))
        self.assertIn("HIT", rows); self.assertIn("ERR", rows)
        self.assertEqual(doc["mode"], "live")


class Service(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="live_test_")
        self.w = os.path.join(self.d, "work"); rd = os.path.join(self.w, "audio_tool", "runs", "run1"); os.makedirs(rd)
        write_frames(os.path.join(rd, "frames.csv"), steady(0, 30)); mk_log(os.path.join(rd, "game.log"), 6, {3: ["[sf-crash] FATAL boom"]})
        self.g = {"title_id": "TEST00001", "game": "Test", "work_dir": self.w, "base_bats": ["X.bat"], "default_fps_cap": 60}

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_replay_through_the_hub_service_and_safe_names(self):
        s = L.Service(os.path.join(self.d, "live_sessions"))
        gf = lambda: self.g
        runs = s.handle("recorded", {}, {}, gf)["runs"]; self.assertEqual(runs[0]["name"], "run1")
        r = s.handle("start", {}, {"mode": "replay", "run": "run1"}, gf); self.assertTrue(r["started"])
        s.thread.join(20)
        st = s.handle("state", {"dir": r["dir"]}, {}, gf)
        self.assertFalse(st["running"]); self.assertEqual(st["overall"]["red"], ["ERR"])
        self.assertEqual(len(st["checks"]), 11)
        ses = s.handle("session", {"dir": r["dir"]}, {}, gf)
        self.assertTrue([e for e in ses["events"] if e["check"] == "ERR" and e["to"] == "red"])
        self.assertEqual(s.handle("sessions", {}, {}, gf)["sessions"][0]["name"], r["dir"])
        for bad in ("..\\..", "../x", "nope", ""):
            if bad == "":
                continue
            with self.assertRaises(KeyError):
                s.handle("session", {"dir": bad}, {}, gf)
        self.assertEqual(s.handle("start", {}, {"mode": "replay", "run": "zzz"}, gf)["error"], "choose a recorded run")

    def test_app_routes_and_page(self):
        app = PF.App("")
        self.assertEqual(len(app.handle("GET", "/api/live/checks", {}, {})["checks"]), 11)
        html = slurp(os.path.join(HERE, "live_ui.html"))
        for need in ("/api/live/state", "/api/live/start", "Timeline", "never faked", "history"):
            self.assertIn(need, html)

    def test_english_digits_only_in_outputs(self):
        s = L.Service(os.path.join(self.d, "live_sessions")); gf = lambda: self.g
        r = s.handle("start", {}, {"mode": "replay", "run": "run1"}, gf); s.thread.join(20)
        txt = slurp(os.path.join(self.d, "live_sessions", r["dir"], "session.json"))
        txt += slurp(os.path.join(self.d, "live_sessions", r["dir"], "timeline.csv")) + slurp(os.path.join(HERE, "live_ui.html"))
        self.assertFalse(any(c in txt for c in "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u06f0\u06f1\u06f2"))


if __name__ == "__main__":
    unittest.main(verbosity=2)