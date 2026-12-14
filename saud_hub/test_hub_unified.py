# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_unified.py (SAUD Sword): Play refusal paths, pre-launch checks, log tail, process classes, Hermes guard,
Run All defaults, cache guard. Every test works in a temp folder; no game, no Hermes, no real GAME_LOCK is touched."""
import json, os, shutil, sys, tempfile, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import hub_unified as HU  # noqa: E402


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sword_t_")
        self.uni = os.path.join(self.d, "uni"); os.makedirs(self.uni)
        self.root = os.path.join(self.d, "GAME1", "GAME1"); src = os.path.join(self.root, "project", "recompiled"); os.makedirs(src)
        self._w(os.path.join(src, "ppu_recomp_000.c"), "void func_00010000(ppu_context* ctx) {}\n")
        os.makedirs(os.path.join(self.root, "build"))
        self.exe = os.path.join(self.root, "build", "SAUD_PS3_GAME1.exe"); self._w(self.exe, "MZ")
        self._w(os.path.join(self.root, "PLAY_GAME1.bat"), '@echo off\nset "G=%~dp0game"\nstart "" /D "%~dp0play_cwd" "' + self.exe + '" "%G%\\EBOOT.elf"\n')
        self.lock = os.path.join(self.uni, "GAME_LOCK.txt")
        self.cache = os.path.join(self.d, "hub_cache"); self._here = HU.HERE; HU.HERE = self.d   # the tool's folder = temp folder
        self.hc = {"autoconverter_dir": self.uni, "cache": self.cache}
        self.g = {"key": "GAME1_t", "title_id": "GAME1", "root": self.root, "sources": src, "elf": ""}

    def tearDown(self):
        HU.HERE = self._here
        shutil.rmtree(self.d, ignore_errors=True)            # only the temp folder this test made

    @staticmethod
    def _w(p, t):
        with open(p, "w", encoding="utf-8") as f:
            f.write(t)

    def test_play_refused_when_lock_held(self):
        self._w(self.lock, "salem: Saud play cl1m BCES00301\n")
        with self.assertRaises(RuntimeError) as cm:
            HU.play(self.g, self.hc, popen=lambda *a, **k: self.fail("must not launch"))
        self.assertIn("GAME_LOCK is held", str(cm.exception))
        with open(self.lock, encoding="utf-8") as f:
            self.assertTrue(f.read().startswith("salem:"))            # lock untouched

    def test_play_refused_when_lock_missing(self):
        with self.assertRaises(RuntimeError):
            HU.play(self.g, self.hc, popen=lambda *a, **k: self.fail("must not launch"))

    def test_play_refused_when_game_running(self):
        self._w(self.lock, "free\n")
        orig = HU.running_game_exes
        HU.running_game_exes = lambda: [{"pid": 4242, "name": "SAUD_PS3_GAME1.exe", "exe": self.exe}]
        try:
            with self.assertRaises(RuntimeError) as cm:
                HU.play(self.g, self.hc, popen=lambda *a, **k: self.fail("must not launch"))
            self.assertIn("already running", str(cm.exception))
        finally:
            HU.running_game_exes = orig
        with open(self.lock, encoding="utf-8") as f:
            self.assertEqual(f.read(), "free\n")

    def test_play_dry_run_when_free(self):
        self._w(self.lock, "free\n")
        orig = HU.running_game_exes; HU.running_game_exes = lambda: []
        try:
            r = HU.play(self.g, self.hc, dry=True)
        finally:
            HU.running_game_exes = orig
        self.assertTrue(r["dry"]); self.assertEqual(os.path.normcase(r["bat"]["exe"]), os.path.normcase(self.exe))

    def test_prelaunch_levels(self):
        self._w(self.lock, "someone else\n")
        orig = HU.running_game_exes; HU.running_game_exes = lambda: []
        try:
            r = HU.prelaunch(self.g, self.hc)
        finally:
            HU.running_game_exes = orig
        lv = {c["id"]: c["level"] for c in r["checks"]}
        self.assertEqual(lv["exe"], "green"); self.assertEqual(lv["converter"], "green"); self.assertEqual(lv["game_lock"], "red")
        self.assertEqual(lv["funcmap"], "yellow"); self.assertEqual(lv["zword"], "yellow"); self.assertFalse(r["ok"])

    def test_newest_bat_first(self):
        b2 = os.path.join(self.root, "PLAY_GAME1_new.bat"); self._w(b2, '"' + self.exe + '"\n')
        t = time.time(); os.utime(os.path.join(self.root, "PLAY_GAME1.bat"), (t - 100, t - 100)); os.utime(b2, (t, t))
        self.assertEqual(os.path.basename(HU.play_bats(self.g)[0]["bat"]), "PLAY_GAME1_new.bat")

    def test_release_lock_only_own(self):
        self._w(self.lock, "salem: busy\n")
        with self.assertRaises(RuntimeError):
            HU.release_lock(self.hc)

    def test_logtail(self):
        lp = os.path.join(self.d, "play.log")
        self._w(lp, "[saud-spurecomp] lifted region ea=0x00990A00\n[sf-pace] presents=300 in 5.00s = 60.00 game fps\n"
                    "[ppu] unlinked call to func_0001ABCD\nERROR something bad\nhit func_00010000\npartial line")
        t = HU.LogTail(lp); s = t.poll()
        self.assertEqual(s["fps"], 60.0); self.assertEqual(s["lines"], 5)
        self.assertIn(0x0001ABCD, [m[0] for m in s["missing"]]); self.assertNotIn(0x00990A00, [m[0] for m in s["missing"]])
        self.assertEqual(sorted(a for a, _ in s["hits"]), [0x00010000, 0x0001ABCD]); self.assertTrue(s["n_errors"] >= 1)
        with open(lp, "a", encoding="utf-8") as f:
            f.write("\nfps 30 fps\n")
        self.assertEqual(t.poll()["fps"], 30.0)
        os.makedirs(self.cache, exist_ok=True)
        q = t.queue_missing(os.path.join(self.cache, "q.json")); self.assertEqual(q["queued"], 1)

    def test_classify(self):
        c = HU.classify
        self.assertEqual(c("SAUD_PS3_BCES00301_cl1m.exe", ""), "Game"); self.assertEqual(c("MyGameRecomp.exe", ""), "Game")
        self.assertEqual(c("pythonw.exe", r"pythonw C:\x\hub_unified_20261210\saud_hub_unified\fcg_app.pyw"), "SAUD Sword")
        self.assertEqual(c("pythonw.exe", r"pythonw D:\Profiles\x\Codex\ps3recomp-v020-test\sfauto\tools\saud_hub\fcg_app.pyw"), "SAUD Hub original")
        self.assertEqual(c("zword.exe", ""), "Zword"); self.assertEqual(c("python.exe", "python -m serve.server --engine-bin basalt.exe"), "Basalt")
        self.assertEqual(c("python.exe", r"D:\Profiles\x\MudeerAgent\h\python.exe -m hermes_cli.main gateway run"), "Hermes")
        self.assertEqual(c("python.exe", "python ppu_lifter.py x"), "AutoConverter"); self.assertIsNone(c("notepad.exe", ""))

    def test_hermes_not_running_refuses(self):
        orig = HU.procs; HU.procs = lambda: {"rows": []}
        try:
            st = HU.hermes_status({"hermes_dir": self.d})
            self.assertEqual(st["state"], "not running")
            with self.assertRaises(RuntimeError) as cm:
                HU.HermesAsk().ask({"hermes_dir": self.d, "cache": self.cache}, "hello", runner=lambda *a, **k: self.fail("must not run"))
            self.assertIn("not running", str(cm.exception))
        finally:
            HU.procs = orig

    def test_hermes_ask_cli_args(self):
        seen = {}
        class P:
            returncode = 0; stdout = "Hello"; stderr = ""
        def runner(cmd, **k):
            seen["cmd"] = cmd; seen["env"] = k["env"]; return P()
        orig = HU.procs; HU.procs = lambda: {"rows": [{"group": "Hermes", "name": "python.exe", "role": "gateway", "ram_mb": 1, "cpu": 0, "up_s": 5}]}
        try:
            r = HU.HermesAsk().ask({"hermes_dir": self.d, "cache": self.cache, "hermes_cmd": ["hermes"]}, "hi", context="ctx", runner=runner)
        finally:
            HU.procs = orig
        self.assertEqual(r["reply"], "Hello"); c = seen["cmd"]
        for x in ("chat", "--query-file", "-Q", "--source", "tool"):
            self.assertIn(x, c)
        self.assertEqual(seen["env"]["HERMES_HOME"], os.path.join(self.d, "home"))
        with open(c[c.index("--query-file") + 1], encoding="utf-8") as f:
            self.assertIn("simple English", f.read())   # default Hermes prompt is English now

    def test_runall_defaults(self):
        d = {i: on for i, _, on in HU.STEP_DEFS}
        self.assertFalse(d["play"]); self.assertFalse(d["hermes"]); self.assertTrue(d["funcmap"]); self.assertTrue(d["zword"])
        self.assertEqual([i for i, _, _ in HU.STEP_DEFS][-1], "play")

    def test_guard_cache(self):
        with self.assertRaises(RuntimeError):
            HU.guard_cache({"cache": r"D:\Profiles\x\Codex\ps3recomp-v020-test\sfauto\tools\saud_hub\hub_cache"})
        self.assertTrue(HU.guard_cache({"cache": self.cache}))

    def test_ac_report(self):
        os.makedirs(os.path.join(self.root, "reports")); self._w(os.path.join(self.root, "reports", "LATEST_report.md"), "# Run 1 COMPLETE\n")
        r = HU.ac_report(self.g); self.assertTrue(r["exists"]); self.assertEqual(r["title"], "Run 1 COMPLETE")
        self.assertFalse(HU.ac_report({"root": self.d})["exists"])


if __name__ == "__main__":
    unittest.main()
