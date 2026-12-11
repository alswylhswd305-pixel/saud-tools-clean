# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_aiplayer.py: parser, translator, bug rules. No game, no AI model is started."""
import json, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_aiplayer as A  # noqa: E402


class Parser(unittest.TestCase):
    def test_json(self):
        self.assertEqual(A.parse_command('{"cmd":"go","dir":"up","ms":800}'), {"cmd": "go", "dir": "up", "ms": 800})
    def test_json_in_text_and_think(self):
        self.assertEqual(A.parse_command('<think>hm {"cmd":"wait"}</think> sure: {"cmd": "attack"} ok'), {"cmd": "attack"})
    def test_call_form(self):
        self.assertEqual(A.parse_command("I choose go(left, 400)"), {"cmd": "go", "dir": "left", "ms": 400})
        self.assertEqual(A.parse_command("menu_move(down)"), {"cmd": "menu_move", "dir": "down"})
    def test_clamp(self):
        self.assertEqual(A.parse_command('{"cmd":"go","dir":"up","ms":99999}')["ms"], A.MS_MAX)
        self.assertEqual(A.parse_command('{"cmd":"wait","ms":-5}')["ms"], A.MS_MIN)
        self.assertEqual(A.parse_command('{"cmd":"wait","ms":"abc"}')["ms"], 300)
    def test_aliases(self):
        self.assertEqual(A.parse_command('{"command":"go","dir":"Up-Right","ms":200}')["dir"], "up_right")
        self.assertEqual(A.parse_command('{"action":"menu_confirm"}'), {"cmd": "menu_confirm"})
    def test_rejects(self):
        for bad in ["", None, "jump!", '{"cmd":"fly"}', '{"cmd":"go","dir":"sideways"}', '{"cmd":"menu_move","dir":"up_left"}', "[1,2]"]:
            self.assertIsNone(A.parse_command(bad), bad)
    def test_dodge_default_dir(self):
        self.assertEqual(A.parse_command('{"cmd":"dodge"}'), {"cmd": "dodge", "dir": "down"})


class Translator(unittest.TestCase):
    def test_btn_same_as_play_session(self):
        p = os.path.join(A.UNI, "saud", "play_session.py")
        if not os.path.isfile(p):
            self.skipTest("play_session.py missing")
        with open(p, encoding="utf-8") as fh:
            src = fh.read()
        for k, v in A.BTN.items():
            self.assertIn(f'"{k}": 0x{v:04X}' if v < 0x10000 else f'"{k}": 0x{v:X}', src)
    def test_confirm_is_circle_on_jp(self):
        self.assertEqual(A.translate({"cmd": "menu_confirm"})[0], ["0x2000 6\n"])
        self.assertEqual(A.translate({"cmd": "menu_back"})[0], ["0x4000 6\n"])
    def test_menu_start(self):
        self.assertEqual(A.translate({"cmd": "menu_start"})[0], ["0x8 6\n"])
    def test_menu_move(self):
        self.assertEqual(A.translate({"cmd": "menu_move", "dir": "down"})[0], ["0x40 6\n"])
    def test_go_stick(self):
        lines, ms = A.translate({"cmd": "go", "dir": "up", "ms": 500})
        self.assertEqual(lines, ["0x10000 30 128 0\n"]); self.assertEqual(ms, 500)
        self.assertEqual(A.translate({"cmd": "go", "dir": "right", "ms": 1000})[0], ["0x10000 60 255 128\n"])
    def test_attack_musou_dodge(self):
        self.assertEqual(A.translate({"cmd": "attack"})[0], ["0x8000 6\n"] * 3)
        self.assertEqual(A.translate({"cmd": "musou"})[0], ["0x2000 45\n"])
        l, _ = A.translate({"cmd": "dodge", "dir": "left"})
        self.assertEqual(l, ["0x4000 8 0 128\n", "0x10000 12 0 128\n"])
    def test_wait_report_no_input(self):
        self.assertEqual(A.translate({"cmd": "wait", "ms": 700}), ([], 700))
        self.assertEqual(A.translate({"cmd": "report", "text": "x"}), ([], 0))
    def test_every_command_translates(self):
        for k in A.COMMANDS:
            c = A.parse_command(json.dumps({"cmd": k, "dir": "up", "ms": 300, "text": "t"}))
            self.assertIsNotNone(c, k); A.translate(c)
    def test_pad_line_format_runtime(self):
        # the runtime reads strtoul(mask, 0), strtol(n, 0), then "%d %d"
        import re
        for k in A.COMMANDS:
            c = A.parse_command(json.dumps({"cmd": k, "dir": "up", "ms": 300}))
            for ln in A.translate(c)[0]:
                self.assertRegex(ln, r"^0x[0-9A-F]+ \d+( \d{1,3} \d{1,3})?\n$")


class Bugs(unittest.TestCase):
    ST = {"luma": 80.0, "std": 30.0, "fill_pct": 0.0, "ahash": "01" * 72}
    def test_freeze_realtime(self):
        b = A.BugBook()
        for i, t in enumerate(range(0, 20)):
            b.observe(float(t), self.ST, 100 if t >= 5 else t * 10, 1, {"cmd": "wait"}, {})
        self.assertEqual([x["kind"] for x in b.items], ["freeze"]); self.assertEqual(b.items[0]["t_s"], 13.0)
    def test_no_freeze_when_frames_move(self):
        b = A.BugBook()
        for t in range(30):
            b.observe(float(t), self.ST, t * 60, 60, {"cmd": "wait"}, {})
        self.assertEqual(b.items, [])
    def test_freeze_lockstep(self):
        b = A.BugBook(lockstep=True)
        for t, n in enumerate([30] + [0] * 20):
            b.observe(float(t), self.ST, 0, n, {"cmd": "wait"}, {}, run_ms=500)
        self.assertEqual(len(b.items), 1); self.assertEqual(b.items[0]["t_s"], 16.0)
    def test_lockstep_csv_blocks_no_false_freeze(self):
        # run 20261208_195151 pattern: 64-row CSV blocks -> 0,0,0,64,0,0,64 ... must NOT be a freeze
        b = A.BugBook(lockstep=True)
        for t, n in enumerate([64, 0, 0, 0, 64, 0, 0, 64, 0, 0, 0, 64] * 3):
            b.observe(float(t), self.ST, 0, n, {"cmd": "menu_confirm"}, {}, run_ms=450)
        self.assertEqual([x for x in b.items if x["kind"] == "freeze"], [])
    def test_black_needs_run(self):
        b = A.BugBook(); blk = dict(self.ST, luma=1.0, std=0.5)
        for t in range(3):
            b.observe(float(t), blk, t, 1, {"cmd": "wait"}, {})
        self.assertEqual(b.items, [])
        b.observe(3.0, blk, 3, 1, {"cmd": "wait"}, {})
        self.assertEqual(b.items[0]["kind"], "black_screen")
    def test_stuck_only_while_pressing(self):
        b = A.BugBook()
        for t in range(15):
            b.observe(float(t), self.ST, t, 1, {"cmd": "wait"}, {})
        self.assertEqual(b.items, [])
        for t in range(15, 30):
            b.observe(float(t), self.ST, t, 1, {"cmd": "menu_confirm"}, {})
        self.assertEqual([x["kind"] for x in b.items], ["stuck_state"])
    def test_fill(self):
        b = A.BugBook(); b.observe(0.0, dict(self.ST, fill_pct=40.0), 0, 1, {"cmd": "wait"}, {})
        self.assertEqual(b.items[0]["kind"], "missing_texture_fill")
    def test_rank(self):
        b = A.BugBook(); b.add("x", "low", 1, ""); b.add("y", "critical", 9, ""); b.add("z", "high", 2, "")
        self.assertEqual([x["kind"] for x in b.ranked()], ["y", "z", "x"])
    def test_frame_stats_black_and_magenta(self):
        from PIL import Image
        s = A.frame_stats(Image.new("RGB", (320, 180), (0, 0, 0))); self.assertLess(s["luma"], 6); self.assertLess(s["std"], 3)
        s = A.frame_stats(Image.new("RGB", (320, 180), (255, 0, 255))); self.assertEqual(s["fill_pct"], 100.0)
    def test_report_md(self):
        md = A.bug_report_md("s", {"game": "G"}, [dict(kind="freeze", severity="high", t_s=3, detail="d", last_cmds=["wait(300)"])], [], [])
        self.assertIn("[HIGH] freeze at 3 s", md)


if __name__ == "__main__":
    unittest.main()
