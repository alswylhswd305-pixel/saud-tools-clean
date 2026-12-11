# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for salem_side\\hub_gamewatch.py and salem_levels.py. Temp folders only; starts no game, writes no hub file."""
import os, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import salem_levels as SL   # noqa: E402
import hub_gamewatch as GW  # noqa: E402


class Levels(unittest.TestCase):
    def test_default_cap_is_2(self):
        self.assertEqual(SL.allowed_max(), 2)
        self.assertEqual([x["state"] for x in SL.levels_table()], ["allowed", "allowed", "approval", "approval", "locked"])
        self.assertTrue(SL.check({"name": "a", "perm_level": 2})["ok"])
        for lv in (3, 4, 5):
            self.assertFalse(SL.check({"name": "a", "perm_level": lv})["ok"])

    def test_env_cannot_open(self):
        os.environ["SAUD_HUB_ALLOW_LEVEL"] = "5"
        try:
            self.assertFalse(SL.check({"name": "a", "perm_level": 3})["ok"])
        finally:
            del os.environ["SAUD_HUB_ALLOW_LEVEL"]

    def test_switch_opens_3_only(self):
        SL.SAUD_APPROVAL[3] = "test"
        try:
            self.assertTrue(SL.check({"name": "a", "perm_level": 3})["ok"])
            self.assertFalse(SL.check({"name": "a", "perm_level": 4})["ok"])
            self.assertFalse(SL.check({"name": "a", "perm_level": 5})["ok"])
        finally:
            SL.SAUD_APPROVAL[3] = ""

    def test_normal_play_is_2_other_starters_3(self):
        self.assertTrue(SL.check(GW.MANIFEST)["ok"])
        self.assertEqual(SL.check(GW.MANIFEST)["level"], 2)
        r = SL.check({"name": "x", "perm_level": 2, "starts_game": True})
        self.assertEqual(r["level"], 3); self.assertFalse(r["ok"])
        self.assertEqual(SL.check({"name": "apply_fix", "perm_level": 2, "starts_game": "normal_play"})["level"], 5)

    def test_gate(self):
        GW.gate({"extra_env": {}})
        with self.assertRaises(SL.LevelRefused):
            GW.gate({"extra_env": {"SAUD_SKIP_FP": "0x1"}})
        with self.assertRaises(SL.LevelRefused):
            GW.gate({"extra_env": {}}, verify=True)


class Parse(unittest.TestCase):
    def test_bat_and_latest(self):
        td = tempfile.mkdtemp()
        b = os.path.join(td, "build"); os.makedirs(b)
        for i, n in enumerate(("SAUD_PS3_T_a.exe", "SAUD_PS3_T_c.exe", "SAUD_PS3_T_b.exe")):
            p = os.path.join(b, n); open(p, "w").write("x"); os.utime(p, (time.time() + i, time.time() + i))
        bat = os.path.join(td, "PLAY.bat")
        open(bat, "w").write('@echo off\nset W=%s\nset SB=%s\\sb\nset "PS3_VFS_ROOT=%%W%%\\game"\nset MSGDIALOG_ANSWER=yes\n'
                             'cd /d "%%SB%%\\cwd"\n"%%W%%\\build\\SAUD_PS3_T_a.exe" "%%W%%\\game\\EBOOT.elf" > "%%SB%%\\l.log" 2>&1\n' % (td, td))
        pb = GW.parse_play_bat(bat)
        self.assertEqual(pb["env"]["PS3_VFS_ROOT"], os.path.join(td, "game"))
        self.assertEqual(pb["env"]["MSGDIALOG_ANSWER"], "yes")
        self.assertTrue(pb["exe"].endswith("SAUD_PS3_T_a.exe")); self.assertTrue(pb["arg"].endswith("EBOOT.elf"))
        self.assertEqual(pb["cwd"], os.path.normpath(os.path.join(td, "sb", "cwd")))
        g = {"title_id": "T", "build_dir": b, "exe_glob": "SAUD_PS3_T_*.exe", "base_bat": bat}
        self.assertTrue(GW.latest_exe(g).endswith("SAUD_PS3_T_b.exe"))       # newest by time, not by name
        s = GW.launch_spec(g)
        self.assertEqual(s["level"], 2); self.assertEqual(s["extra_env"], {})
        self.assertEqual(GW.launch_spec(g, {"X_OFF": "1"})["level"], 3)


class Log(unittest.TestCase):
    def test_logwatch(self):
        td = tempfile.mkdtemp(); p = os.path.join(td, "g.log")
        open(p, "w").write("[sf-gputime] 1.00s: batches=60 gpu_busy=6.5 ms/s (1%)\n[sf-frame] flips=1500 rendered=1069 x\n"
                           "[spu] error at 0x1234\n[spu] error at 0x9999\nok\npartial")
        w = GW.LogWatch(p)
        new = w.poll(1.0)
        self.assertEqual(len(new), 1); self.assertEqual(w.errors and sum(w.errors.values()), 2)
        self.assertEqual(w.gpu[0][2], 6.5); self.assertEqual(w.flips, (1500, 1069)); self.assertEqual(w.lines, 5)
        open(p, "a").write(" line fatal\n")
        self.assertEqual(w.poll(2.0), ["partial line fatal"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
