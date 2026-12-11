# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_record.py (Record ON/OFF + replay).  No game and no real ffmpeg: a fake ffmpeg process stands in, on the same virtual-clock game as
test_hub_surgery."""
import json, os, re, shutil, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_record as HR  # noqa: E402
import hub_live as L  # noqa: E402
from test_hub_surgery import make_world, base_rule  # noqa: E402


class FakeStdin:
    def __init__(self): self.data = b""
    def write(self, b): self.data += b
    def flush(self): pass


class FakeFF:
    """what hub_record starts: writes a small 'video' file like ffmpeg would, exits when it is sent q."""
    made = []

    def __init__(self, cmd, stdin=None, stdout=None, stderr=None):
        self.cmd = cmd; self.stdin = FakeStdin(); self.returncode = None; FakeFF.made.append(self)
        with open(cmd[cmd.index("-movflags") + 2], "wb") as f:
            f.write(b"\x00\x00\x00\x18ftypmp42" + b"x" * 500)
        self.terminated = False

    def poll(self): return self.returncode
    def wait(self, timeout=None):
        if self.stdin.data == b"q": self.returncode = 0
        return self.returncode
    def terminate(self): self.terminated = True; self.returncode = 1
    def kill(self): self.returncode = -9


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hub_record_test_"); FakeFF.made = []
        self.g, self.b, self.sim, self.sg, self.ctl, self.work = make_world(self.tmp, base_rule)
        self.base = os.path.join(self.tmp, "ls")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def adv(self, secs):
        for _ in range(int(secs)):
            self.sim.sleep(1); self.b.tick(self.sim.now())

    def rec(self, **kw):
        kw.setdefault("window_fn", lambda: ("SAUD PC", (100, 50, 1920, 1081))); kw.setdefault("popen", FakeFF)
        return HR.RecSession(self.b, self.sim.now, base=self.base, game="TESTG", **kw)

    def test_no_ffmpeg_still_records_timeline_and_says_so(self):
        r = self.rec(ffmpeg=""); self.sim.sleep(10)
        st = r.start(); self.assertTrue(st["on"]); self.assertIn("ffmpeg was not found", st["video_status"]); self.assertFalse(st["ffmpeg_found"])
        self.sim.sleep(10); self.sg.set("vsync", 0); self.sim.sleep(10)
        st = r.stop()
        self.assertFalse(st["on"]); self.assertEqual(FakeFF.made, [])
        for n in ("timeline.csv", "ticks.csv", "recording.json", "replay.html"):
            self.assertIn(n, st["files"], n); self.assertGreater(st["files"][n], 0)
        self.assertNotIn("video.mp4", st["files"])
        tl = open(os.path.join(r.dir, "timeline.csv"), encoding="utf-8").read()
        self.assertIn("toggle", tl); self.assertIn("SW:vsync", tl)

    def test_only_the_recorded_span_is_saved(self):
        self.sg.set("fxaa", 1); self.sim.sleep(8)                        # before the recording: must not appear
        r = self.rec(ffmpeg=""); r.start(); self.sim.sleep(5); self.sg.set("aniso", 8); self.sim.sleep(5); r.stop()
        d = json.load(open(os.path.join(r.dir, "recording.json"), encoding="utf-8"))
        keys = [e["check"] for e in d["events"] if e["kind"] == "toggle"]
        self.assertEqual(keys, ["SW:aniso"]); self.assertAlmostEqual(d["meta"]["duration_s"], 10.0, delta=0.1)
        self.assertAlmostEqual(d["events"][0]["t"], 5.0, delta=0.1)          # time inside the recording, not session time
        self.assertEqual(d["meta"]["toggle_events"], 1)

    def test_video_is_captured_with_the_fake_ffmpeg(self):
        r = self.rec(ffmpeg=r"C:\ff\ffmpeg.exe"); self.sim.sleep(3)
        st = r.start(); self.assertTrue(st["on"]); self.assertTrue(st["video"]); self.assertIn("recording the game window", st["video_status"])
        cmd = FakeFF.made[0].cmd
        self.assertIn("gdigrab", cmd); self.assertEqual(cmd[cmd.index("-offset_x") + 1], "100"); self.assertEqual(cmd[cmd.index("-video_size") + 1], "1920x1080")   # even size
        self.sim.sleep(4); st = r.stop()
        self.assertEqual(FakeFF.made[0].stdin.data, b"q"); self.assertFalse(FakeFF.made[0].terminated)
        self.assertIn("video.mp4", st["files"]); meta = json.load(open(os.path.join(r.dir, "recording.json"), encoding="utf-8"))["meta"]
        self.assertEqual(meta["video"], "video.mp4"); self.assertIn("GPL", meta["licence_note"])
        html = open(os.path.join(r.dir, "replay.html"), encoding="utf-8").read(); self.assertIn("video.mp4", html)

    def test_game_window_missing_means_timeline_only(self):
        r = self.rec(ffmpeg=r"C:\ff\ffmpeg.exe", window_fn=lambda: None); st = r.start()
        self.assertIn("game window was not found", st["video_status"]); self.assertEqual(FakeFF.made, []); r.stop()

    def test_replay_html_is_self_contained_and_valid(self):
        self.adv(8); r = self.rec(ffmpeg=""); r.start(); self.adv(6); self.sg.set("fxaa", 1); self.adv(6); r.stop()
        html = open(os.path.join(r.dir, "replay.html"), encoding="utf-8").read()
        self.assertNotIn("/*DATA*/null", html)
        m = re.search(r"const D=(\{.*?\});\s*const v=", html, re.S); self.assertTrue(m)
        d = json.loads(m.group(1)); self.assertEqual(d["ids"], L.CHECK_IDS); self.assertGreaterEqual(len(d["ticks"]), 5)
        for s in ("<video", "Timeline marks", "showAt", "ontimeupdate"):
            self.assertIn(s, html)
        self.assertNotRegex(html, r"https?://")                               # no external resources

    def test_ffmpeg_cmd_and_finder(self):
        c = HR.ffmpeg_cmd("ff", (0, 0, 3840, 2161), "o.mp4", encoder="h264_nvenc")
        self.assertIn("h264_nvenc", c); self.assertEqual(c[c.index("-video_size") + 1], "3840x2160"); self.assertIn("scale=1280:-2", c)
        p = os.path.join(self.tmp, "ffmpeg_fake.exe"); open(p, "w").close()
        old = os.environ.get("SAUD_FFMPEG"); os.environ["SAUD_FFMPEG"] = p
        try:
            self.assertEqual(HR.find_ffmpeg(), p)
        finally:
            os.environ.pop("SAUD_FFMPEG", None) if old is None else os.environ.__setitem__("SAUD_FFMPEG", old)

    def test_stop_without_start_and_double_start(self):
        r = self.rec(ffmpeg=""); self.assertFalse(r.stop()["on"])
        a = r.start(); b = r.start(); self.assertEqual(a["dir"], b["dir"]); r.stop()
        self.assertEqual(len(HR.list_recordings(self.base)), 1)

    def test_ffmpeg_that_ignores_q_is_terminated_only_if_ours(self):
        class Stubborn(FakeFF):
            def wait(self, timeout=None):
                if self.terminated: return self.returncode
                raise subprocess.TimeoutExpired("ff", timeout)
        r = self.rec(ffmpeg=r"C:\ff\ffmpeg.exe", popen=Stubborn); r.start(); r.stop()
        self.assertTrue(FakeFF.made[0].terminated)

    def test_service_routes_and_ui(self):
        svc = L.Service(); g = self.g
        self.assertIn("error", svc.handle("record/start", {}, {}, lambda: g))              # no running session
        st = svc.handle("record/state", {}, {}, lambda: g); self.assertFalse(st["on"])
        self.assertEqual(svc.handle("record/list", {}, {}, lambda: g).keys(), {"recordings"})
        h = open(os.path.join(HERE, "live_ui.html"), encoding="utf-8").read()
        for s in ("Record: OFF", "/api/live/record/", "recToggle"):
            self.assertIn(s, h)


if __name__ == "__main__":
    unittest.main(verbosity=2)
