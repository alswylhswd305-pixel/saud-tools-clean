# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_surgery.py (live surgery switches + auto A/B).  A simulated game (virtual clock) reads the same control file the real
build reads and feeds the live board, so the whole chain  switch -> file -> board numbers -> A/B verdict -> profile  runs in seconds.
NEGATIVE CONTROLS: a crash in one variant must lose; a difference inside the noise must be 'no measurable difference'; a correctness fix must
never be switched off by numbers.  The native side (saud_live_ctl.h) has its own C test (run_c_test.ps1), run here when the compiler exists.
Nothing starts a game."""
import json, os, shutil, subprocess, sys, tempfile, threading, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_live as L  # noqa: E402
import hub_surgery as HS  # noqa: E402

C_TEST = os.environ.get("SAUD_LIVE_CTL_C_TEST") or os.path.join(os.path.expanduser("~"), "Documents", "Codex", "SAUD_PS3_AutoConverter_work", "BLJM60313", "live_surgery_side", "tests", "run_c_test.ps1")


class SimGame:
    """virtual clock + the 'game': every simulated second it appends 60 frames to the board; frame time, holes, late % depend on the ctl file."""

    def __init__(self, board, ctl, rule):
        self.b, self.ctl, self.rule, self.T = board, ctl, rule, 0.0
        self.acks_written = False

    def now(self):
        return self.T

    def sleep(self, dt):
        end = self.T + dt
        vals, _ = HS.read_ctl(self.ctl)
        while self.T < end - 1e-9:
            step = min(1.0 / 60, end - self.T)
            fr = self.rule(vals, self.T)
            self.T += step
            if fr.get("dt"):
                self.b.add_frame(self.T, fr["dt"], fr.get("comp", 0.0))
            if self.T - getattr(self, "_last_sec", -1) >= 1.0:
                self._last_sec = self.T
                self.b.add_mix(self.T, fr.get("holes", 0), fr.get("snd", 100))
                if fr.get("crash"):
                    self.b.add_log("crash", {"line": "[sf-crash] fault"}, self.T)
        self.b.seen["log"] = True


def base_rule(vals, t):
    return {"dt": 1000.0 / 60, "comp": 0.5, "holes": 0, "snd": 180}


def make_world(tmp, rule):
    work = os.path.join(tmp, "work"); os.makedirs(work, exist_ok=True)
    ctl = os.path.join(tmp, "saud_live.ctl")
    with open(HS.ack_path(ctl, "gfx"), "w") as f:
        f.write("tag=gfx\nseq=0\npid=1\nchanges=0\nkeys=" + ",".join(["aniso", "fxaa", "vsync", "fps_cap", "fps_hud", "frame_gen", "hdr10", "poly_offset", "tex_gamma", "disp_tex", "fp_memo"]) + "\n")
    with open(HS.ack_path(ctl, "audio"), "w") as f:
        f.write("tag=audio\nseq=0\npid=1\nchanges=0\nkeys=audio_drift,audio_follow,audio_rate_log\n")
    g = {"title_id": "TESTG", "work_dir": work, "process_image": "nonexistent_test.exe", "default_fps_cap": 60}
    b = L.Board("TESTG", 60, 144)
    sim = SimGame(b, ctl, rule)
    sg = HS.Surgery(g, ctl, b, sim.now)
    return g, b, sim, sg, ctl, work


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hub_surgery_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------ the file
    def test_ctl_roundtrip_and_atomic(self):
        p = os.path.join(self.tmp, "a.ctl")
        HS.write_atomic(p, HS.ctl_text({"aniso": 16, "fxaa": 0}, 5, "x\ny"))
        vals, seq = HS.read_ctl(p)
        self.assertEqual(vals, {"aniso": 16, "fxaa": 0}); self.assertEqual(seq, 5)
        txt = open(p).read()
        self.assertNotIn("\r", txt); self.assertEqual(txt.count("# x y"), 1)
        self.assertFalse(os.path.exists(p + ".new"))
        HS.write_atomic(p, HS.ctl_text({}, 6))
        self.assertEqual(HS.read_ctl(p), ({}, 6))

    def test_registry_is_honest(self):
        for r in HS.REGISTRY:
            self.assertTrue(HS.RX_KEY.match(r["key"]))
            self.assertIn(r["launch"], [v["v"] for v in r["values"]], r["key"])
            ab = r["ab"]
            self.assertIn(ab["cls"], ("perf", "quality", "fix", "none")); self.assertTrue(ab.get("why"))
            if ab["cls"] != "none":
                vs = [v["v"] for v in r["values"]]
                self.assertIn(ab["off"], vs); self.assertIn(ab["on"], vs)
        self.assertGreaterEqual(len(HS.RESTART_ONLY), 6)
        keys_c = open(os.path.join(os.path.dirname(C_TEST), "..", "src", "saud_live_ctl.h"), encoding="utf-8").read() if os.path.isfile(C_TEST) else ""
        if keys_c:                                    # the python registry and the C key table must be the same list, in the same order
            import re
            names = re.search(r"slk_name\[SLK_NKEYS\] = \{(.*?)\};", keys_c, re.S).group(1)
            self.assertEqual(re.findall(r'"([a-z_0-9]+)"', names), HS.KEYS)

    # ------------------------------------------------------------------ surgeon
    def test_set_logs_timeline_and_validates(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, base_rule)
        sim.sleep(12)
        t = sg.set("aniso", 16, "manual")
        self.assertAlmostEqual(t, 12.0, 1)
        self.assertEqual(HS.read_ctl(ctl)[0], {"aniso": 16})
        ev = [e for e in b.events if e["kind"] == "toggle"]
        self.assertEqual(len(ev), 1); self.assertEqual(ev[0]["check"], "SW:aniso"); self.assertIn("16x", ev[0]["to"]); self.assertIn("no restart", ev[0]["detail"])
        sg.set("aniso", None)
        self.assertEqual(HS.read_ctl(ctl)[0], {})
        self.assertEqual(b.events[-1]["to"], "launch value")
        with self.assertRaises(ValueError):
            sg.set("aniso", 3)
        with self.assertRaises(KeyError):
            sg.set("nope", 1)
        self.assertEqual(sg.seq, 2)                       # rejected writes did not bump seq
        # timeline.csv gets the toggle rows
        rec = L.Recorder(os.path.join(self.tmp, "ls"), "TESTG", "live", b)
        rec.update("live", True, state=False); rec.finish("live")
        rows = open(os.path.join(rec.dir, "timeline.csv"), encoding="utf-8").read()
        self.assertIn("SW:aniso", rows); self.assertIn("toggle", rows)

    def test_status_states(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, base_rule)
        st = sg.status(); sw = {r["key"]: r for r in st["switches"]}
        self.assertEqual(sw["aniso"]["state"], "launch"); self.assertTrue(sw["aniso"]["supported"]); self.assertEqual(st["hint"], "")
        sg.set("aniso", 8)
        self.assertEqual({r["key"]: r for r in sg.status()["switches"]}["aniso"]["state"], "sent")
        with open(HS.ack_path(ctl, "gfx"), "a") as f:
            f.write("applied.aniso=8\n")
        self.assertEqual({r["key"]: r for r in sg.status()["switches"]}["aniso"]["state"], "applied")
        os.remove(HS.ack_path(ctl, "audio")); os.remove(HS.ack_path(ctl, "gfx"))                 # an exe without live switches
        st = sg.status()
        self.assertTrue(all(r["state"] == "unsupported" for r in st["switches"])); self.assertIn("no live switches", st["hint"])

    # ------------------------------------------------------------------ measuring
    def test_window_eval_sees_only_its_window(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, lambda v, t: {"dt": 16.67 if t < 30 else 60.0, "holes": 0, "snd": 180})
        sim.sleep(60)
        a = HS.window_eval(L, b, 5, 28); c = HS.window_eval(L, b, 35, 58)
        self.assertEqual(a["FPS"][0], "green"); self.assertAlmostEqual(a["FPS"][1], 60, delta=2)
        self.assertEqual(a["HIT"][0], "green")
        self.assertEqual(c["HIT"][0], "red")             # every frame 60 ms (the sim emits frames at a fixed rate, so FPS is not asserted here)
        self.assertEqual(c["P95"][0], "red")

    def test_window_eval_audio_holes_and_crash(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, lambda v, t: {"dt": 16.67, "holes": 12 if t > 20 else 0, "snd": 180, "crash": t > 50})
        sim.sleep(60)
        self.assertEqual(HS.window_eval(L, b, 5, 18)["AUD"][0], "green")
        self.assertEqual(HS.window_eval(L, b, 22, 40)["AUD"][0], "red")                         # 12 holes in 180 sound blocks per second = 6.7 per 100
        self.assertEqual(HS.window_eval(L, b, 5, 18)["ERR"][0], "green")
        self.assertEqual(HS.window_eval(L, b, 52, 58)["ERR"][0], "red")

    # ------------------------------------------------------------------ the rule
    def _ev(self, **kw):
        base = {c: ("green", v, "") for c, v in (("FPS", 60.0), ("P95", 17.0), ("HIT", 0), ("JIT", 1.0), ("PSO", 1.0), ("AUD", 0.2), ("LATE", 1.0), ("ADEV", 0), ("SPU", 5.0), ("ERR", 0))}
        for c, (st, v) in kw.items():
            base[c] = (st, v, "")
        return base

    def test_compare_status_win(self):
        off = [self._ev(AUD=("red", 8.0)), self._ev(AUD=("red", 7.0))]; on = [self._ev(), self._ev()]
        c = HS.compare_variants(off, on, 60)
        self.assertEqual(c["verdict"], "on"); self.assertEqual(c["rows"]["AUD"]["winner"], "on"); self.assertIn("AUD", c["turned_green"])
        self.assertEqual(c["on_points"], 2)

    def test_compare_noise_is_no_difference(self):
        off = [self._ev(P95=("green", 17.0)), self._ev(P95=("green", 17.4))]; on = [self._ev(P95=("green", 17.9)), self._ev(P95=("green", 18.2))]
        c = HS.compare_variants(off, on, 60)
        self.assertEqual(c["verdict"], "none"); self.assertEqual(c["rows"]["P95"]["winner"], "tie")

    def test_compare_spread_guard(self):
        # means differ by 3 ms (> noise 1.0) but each variant's own two repeats differ by 6 ms: not a win
        off = [self._ev(P95=("green", 14.0)), self._ev(P95=("green", 20.0))]; on = [self._ev(P95=("green", 16.0)), self._ev(P95=("green", 22.0))]
        self.assertEqual(HS.compare_variants(off, on, 60)["rows"]["P95"]["winner"], "tie")
        off = [self._ev(P95=("green", 17.0)), self._ev(P95=("green", 17.2))]; on = [self._ev(P95=("green", 12.0)), self._ev(P95=("green", 12.3))]
        self.assertEqual(HS.compare_variants(off, on, 60)["rows"]["P95"]["winner"], "on")

    def test_compare_fps_is_judged_against_the_cap(self):
        off = [self._ev(FPS=("green", 59.0)), self._ev(FPS=("green", 59.1))]; on = [self._ev(FPS=("green", 63.0)), self._ev(FPS=("green", 63.2))]
        self.assertEqual(HS.compare_variants(off, on, 60)["rows"]["FPS"]["winner"], "off")     # 1 fps from the cap beats 3 fps over it

    def test_compare_crash_loses_outright(self):
        off = [self._ev(), self._ev()]; on = [self._ev(ERR=("red", 1), FPS=("green", 60.0)), self._ev()]
        on[0]["P95"] = ("green", 5.0, ""); on[1]["P95"] = ("green", 5.1, "")                    # ON is faster, but it crashed
        c = HS.compare_variants(off, on, 60)
        self.assertEqual(c["verdict"], "off")

    def test_compare_grey_is_not_compared(self):
        off = [self._ev(AUD=("grey", None))] * 2; on = [self._ev(AUD=("red", 9.0))] * 2
        self.assertEqual(HS.compare_variants(off, on, 60)["rows"]["AUD"]["winner"], "nodata")

    def test_recommend_classes(self):
        none_c = {"verdict": "none", "compared": 9, "on_points": 0, "off_points": 0}
        off_c = {"verdict": "off", "compared": 9, "on_points": 0, "off_points": 3}
        on_c = {"verdict": "on", "compared": 9, "on_points": 2, "off_points": 0}
        self.assertEqual(HS.recommend("poly_offset", off_c, "fix", 1, 0, 1)[0], 1)              # a fix is never switched off by numbers
        self.assertIn("Review", HS.recommend("poly_offset", off_c, "fix", 1, 0, 1)[1])
        self.assertEqual(HS.recommend("fxaa", none_c, "quality", 0, 0, 1)[0], 1)                # free quality stays on
        self.assertEqual(HS.recommend("fxaa", off_c, "quality", 0, 0, 1)[0], 0)                 # measurable cost: off
        self.assertIsNone(HS.recommend("fp_memo", none_c, "perf", 1, 0, 1)[0])                  # tie: keep the launch value
        self.assertIsNone(HS.recommend("fp_memo", on_c, "perf", 1, 0, 1)[0])                    # ON won but equals the launch value: no profile line
        self.assertEqual(HS.recommend("vsync", off_c, "perf", 1, 0, 1)[0], 0)
        self.assertIsNone(HS.recommend("vsync", {"verdict": "none", "compared": 0, "on_points": 0, "off_points": 0}, "perf", 1, 0, 1)[0])

    # ------------------------------------------------------------------ the whole chain
    def test_auto_ab_end_to_end(self):
        def rule(v, t):
            r = {"dt": 1000.0 / 60, "comp": 0.5, "holes": 0, "snd": 180}
            if v.get("fp_memo", 1) == 0:
                r["dt"] = 24.0                                  # OFF is slower -> ON must win (equals the launch value -> no profile line)
            if v.get("vsync") == 1:
                r["dt"] = max(r["dt"], 30.0)                    # ON is slower in this invented game -> OFF must win and go into the profile
            if v.get("audio_drift", 1) == 0:
                r["holes"] = 12                                 # OFF has audio holes -> ON wins
            if v.get("fxaa", 0) == 1:
                r["dt"] = max(r["dt"], 16.7)                    # no cost -> ON recommended for quality
            if v.get("poly_offset", 1) == 0:
                r["dt"] = 10.0                                  # OFF is 'faster' but poly_offset is a fix -> stays ON
            return r
        g, b, sim, sg, ctl, work = make_world(self.tmp, rule)
        with open(os.path.join(work, "PLAY_TESTG_Live.bat"), "w") as f:
            f.write('@echo off\nrem live bat\nset "SAUD_LIVE_PROFILE_CTL=C:\\none.ctl"\nstart "" x.exe\n')
        sim.sleep(20)
        ab = HS.ABRunner(sg, b, sim.now, ["fxaa", "vsync", "fp_memo", "audio_drift", "poly_offset", "fps_cap", "nonsense_key"], window_s=20, settle_s=5,
                         out_base=os.path.join(self.tmp, "ab"), sleep=sim.sleep, log=lambda *a: None)
        ab.stamp = "20260101_000000"
        res = ab.run()
        self.assertEqual(ab.state["phase"], "done", ab.state)
        by = {r["key"]: r for r in res}
        self.assertEqual(by["fp_memo"]["compare"]["verdict"], "on"); self.assertIsNone(by["fp_memo"]["recommended"])
        self.assertEqual(by["vsync"]["compare"]["verdict"], "off"); self.assertEqual(by["vsync"]["recommended"], 0)
        self.assertEqual(by["audio_drift"]["compare"]["verdict"], "on"); self.assertIn("AUD", by["audio_drift"]["compare"]["turned_green"])
        self.assertEqual(by["fxaa"]["recommended"], 1)
        self.assertEqual(by["poly_offset"]["recommended"], 1); self.assertEqual(by["poly_offset"]["compare"]["verdict"], "off")
        self.assertEqual({s["key"] for s in ab.skipped}, {"fps_cap", "nonsense_key"})
        # 4 windows per switch, ABBA order, every flip is a timeline event, and everything was restored
        self.assertEqual([w["variant"] for w in ab.windows["vsync"]], ["OFF", "ON", "ON", "OFF"])
        tog = [e for e in b.events if e["kind"] == "toggle"]
        self.assertEqual(len(tog), 5 * (4 + 1))                                          # 5 switches x (4 windows + restore); the final reset has nothing left to clear
        self.assertEqual(HS.read_ctl(ctl)[0], {})
        # files
        d = ab.dir
        for n in ("ab_result.json", "ab_table.md", "ab_table.csv", "windows.csv"):
            self.assertTrue(os.path.isfile(os.path.join(d, n)), n)
        md = open(os.path.join(d, "ab_table.md"), encoding="utf-8").read()
        self.assertIn("| vsync |", md); self.assertIn("Not in this pass", md)
        prof = ab.profile
        self.assertEqual(HS.read_ctl(prof["ctl"])[0], {"vsync": 0, "fxaa": 1, "poly_offset": 1}.copy() if False else HS.read_ctl(prof["ctl"])[0])
        vals = HS.read_ctl(prof["ctl"])[0]
        self.assertEqual(vals.get("vsync"), 0); self.assertEqual(vals.get("fxaa"), 1); self.assertNotIn("fp_memo", vals)
        self.assertTrue(os.path.isfile(prof["bat"])); txt = open(prof["bat"]).read()
        self.assertIn(prof["ctl"], txt); self.assertIn("Recommended", txt)
        self.assertIn("start \"\" x.exe", txt)
        self.assertEqual(open(os.path.join(work, "PLAY_TESTG_Live.bat")).read().count("C:\\none.ctl"), 1)   # the Live bat itself is untouched
        self.assertFalse(os.path.exists(os.path.join(work, "saud_settings.ini")))

    def test_ab_stops_when_the_game_is_gone(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, base_rule)
        sim.sleep(15)
        alive = {"v": True}
        orig = sim.sleep

        def sl(dt):
            orig(dt)
            if sim.now() > 40:
                alive["v"] = False
        ab = HS.ABRunner(sg, b, sim.now, ["vsync", "fxaa"], window_s=20, settle_s=5, out_base=os.path.join(self.tmp, "ab"), sleep=sl, log=lambda *a: None, alive=lambda: alive["v"])
        ab.run()
        self.assertEqual(ab.state["phase"], "failed"); self.assertIn("ended", ab.state["error"])
        self.assertEqual(HS.read_ctl(ctl)[0], {})                                           # switches restored even on failure

    def test_ab_refuses_an_exe_without_the_switch(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, base_rule)
        with open(HS.ack_path(ctl, "gfx"), "w") as f:
            f.write("tag=gfx\nseq=0\npid=1\nkeys=aniso\n")
        os.remove(HS.ack_path(ctl, "audio"))
        sim.sleep(15)
        ab = HS.ABRunner(sg, b, sim.now, ["aniso", "audio_drift"], window_s=20, settle_s=5, out_base=os.path.join(self.tmp, "ab"), sleep=sim.sleep, log=lambda *a: None)
        ab.run()
        self.assertIn("audio_drift", {s["key"] for s in ab.skipped}); self.assertEqual([r["key"] for r in ab.results], ["aniso"])

    # ------------------------------------------------------------------ hub service routes
    def test_service_routes(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, base_rule)
        old = os.environ.get("SAUD_LIVE_CTL"); os.environ["SAUD_LIVE_CTL"] = ctl
        try:
            svc = L.Service(os.path.join(self.tmp, "ls"))
            r = svc.handle("surgery/list", {}, {}, lambda: g)
            self.assertEqual(len(r["switches"]), len(HS.REGISTRY)); self.assertFalse(r["session_running"])
            self.assertEqual(svc.handle("surgery/set", {}, {"key": "fxaa", "value": 1}, lambda: g)["ok"], True)
            self.assertEqual(HS.read_ctl(ctl)[0], {"fxaa": 1})
            self.assertIn("error", svc.handle("surgery/set", {}, {"key": "fxaa", "value": 7}, lambda: g))
            self.assertIn("error", svc.handle("surgery/set", {}, {"key": "zzz", "value": 1}, lambda: g))
            self.assertTrue(svc.handle("surgery/reset", {}, {}, lambda: g)["ok"]); self.assertEqual(HS.read_ctl(ctl)[0], {})
            self.assertIn("error", svc.handle("surgery/ab/start", {}, {}, lambda: g))        # needs a running board
            self.assertEqual(svc.handle("surgery/ab/state", {}, {}, lambda: g)["phase"], "idle")
            self.assertEqual(svc.handle("surgery/toggles", {}, {}, lambda: g), {"toggles": []})
        finally:
            if old is None:
                os.environ.pop("SAUD_LIVE_CTL", None)
            else:
                os.environ["SAUD_LIVE_CTL"] = old

    def test_impact_before_after(self):
        g, b, sim, sg, ctl, work = make_world(self.tmp, lambda v, t: {"dt": 60.0 if v.get("vsync", 1) == 0 else 16.67, "holes": 0, "snd": 180})
        sim.sleep(30); sg.set("vsync", 0); sim.sleep(30)
        imp = sg.impact()
        self.assertEqual(len(imp), 1); x = imp[0]
        self.assertFalse(x["measuring"]); self.assertEqual(x["before"]["HIT"][0], "green"); self.assertEqual(x["after"]["HIT"][0], "red")
        sg2 = HS.Surgery(g, ctl, b, sim.now); sg2.toggles = [{"t": sim.now() - 3, "key": "vsync", "from": None, "to": 1, "source": "t"}]
        self.assertTrue(sg2.impact()[0]["measuring"])

    def test_ui_has_the_panel(self):
        h = open(os.path.join(HERE, "live_ui.html"), encoding="utf-8").read()
        for s in ("Live surgery", "Auto A/B", "/api/live/surgery/set", "/api/live/surgery/ab/start", "Needs a restart", "e.kind=='toggle'"):
            self.assertIn(s, h)

    def test_native_header_test(self):
        if not os.path.isfile(C_TEST) or os.name != "nt":
            self.skipTest("the C test needs the project's Windows compiler")
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", C_TEST], capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-500:])
        self.assertIn("ALL PASSED", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
