# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the per-game launch lock and per-game exe_names (hub_unified / hub_core). Temp folders only; nothing is launched
(popen is a stub), the real GAME_LOCK.txt is never touched."""
import hashlib, json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_core as HC  # noqa: E402
import hub_unified as HU  # noqa: E402


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sword_lock_t_")
        self.uni = os.path.join(self.d, "uni"); os.makedirs(self.uni)
        self.lock = os.path.join(self.uni, "GAME_LOCK.txt"); self._w(self.lock, "free\n")
        self.cache = os.path.join(self.d, "hub_cache")
        self._here = HU.HERE; HU.HERE = self.d
        self._run = HU.running_game_exes; HU.running_game_exes = lambda: []
        self.hc = {"autoconverter_dir": self.uni, "cache": self.cache}
        self.a = self.mk("GAMEA0001"); self.b = self.mk("GAMEB0001")
        HU.set_extra_exe_names([])

    def tearDown(self):
        HU.HERE = self._here; HU.running_game_exes = self._run; HU.set_extra_exe_names([])
        shutil.rmtree(self.d, ignore_errors=True)

    def _w(self, p, t):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(t)

    def mk(self, tid, exe_name=None):
        root = os.path.join(self.d, tid, tid); src = os.path.join(root, "project", "recompiled")
        self._w(os.path.join(src, "ppu_recomp_000.c"), "void func_00010000(ppu_context* ctx) {}\n")
        exe = os.path.join(root, "build", exe_name or ("SAUD_PS3_%s.exe" % tid)); self._w(exe, "MZ")
        self._w(os.path.join(root, "PLAY_%s.bat" % tid), '@echo off\nstart "" "' + exe + '"\n')
        return {"key": tid + "_k", "title_id": tid, "root": root, "sources": src, "elf": "", "exe": exe}

    def play(self, g, calls):
        return HU.play(g, self.hc, popen=lambda *a, **k: calls.append(a))

    def test_default_exe_names_unchanged(self):
        c = HU.classify
        self.assertEqual(c("SAUD_PS3_X.exe", ""), "Game"); self.assertEqual(c("MyGameRecomp.exe", ""), "Game")
        self.assertIsNone(c("notepad.exe", "")); self.assertIsNone(c("coolgame.exe", ""))

    def test_extra_exe_names(self):
        HU.set_extra_exe_names([{"exe_names": ["CoolGame*.exe", "Other.EXE"]}])
        self.assertEqual(HU.classify("CoolGame_v2.exe", ""), "Game"); self.assertEqual(HU.classify("other.exe", ""), "Game")
        self.assertIsNone(HU.classify("notepad.exe", ""))
        self.assertEqual(HU.classify("SAUD_PS3_X.exe", ""), "Game")            # defaults stay
        HU.set_extra_exe_names([{"exe_names": ["*", "*.exe", "a/b.exe", "C:\\x.exe", "noext", "?.exe", ""]}])
        self.assertIsNone(HU.classify("notepad.exe", ""))                       # unsafe globs are ignored
        HU.use_game_exes({"exe_names": ["Mine*.exe"]})
        self.assertEqual(HU.classify("Mine1.exe", ""), "Game")

    def test_registry_exe_names(self):
        o = {"BCES00301": {"exe_names": ["Ratchet*.exe", 5, ""]}}
        g = {"title_id": "BCES00301", "root": self.d, "notes": []}
        HC._apply_title_overrides(g, {"title_overrides": o}, {"codex": self.d})
        self.assertEqual(g["exe_names"], ["Ratchet*.exe", "5"])
        self.assertEqual(HC._names(None), [])
        self.assertEqual(HC._names(["a.exe", " "]), ["a.exe"])

    def test_play_takes_per_game_lock_and_never_writes_shared(self):
        before = sha(self.lock); calls = []
        r = self.play(self.a, calls)
        self.assertEqual(len(calls), 1); self.assertEqual(sha(self.lock), before)          # shared file byte-identical
        self.assertEqual([f for f in os.listdir(self.uni)], ["GAME_LOCK.txt"])              # no backup/new file there
        own = HC.rj  # noqa
        p = HU.game_lock_path(self.hc, self.a)
        self.assertTrue(p.startswith(self.cache) and os.path.isfile(p))
        with open(p, encoding="utf-8") as f:
            self.assertTrue(f.read().startswith("SAUD Sword: Saud play GAMEA0001"))
        self.assertIn("per-game lock taken", r["lock"])
        with self.assertRaises(RuntimeError) as cm:                                         # second Play of the same game
            self.play(self.a, calls)
        self.assertIn("per-game lock is held", str(cm.exception)); self.assertEqual(len(calls), 1)

    def test_other_games_lock_does_not_block(self):
        calls = []; self.play(self.a, calls)
        self.play(self.b, calls)                                                            # different key -> its own lock
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(HU.game_lock_path(self.hc, self.a), HU.game_lock_path(self.hc, self.b))

    def test_shared_lock_still_honoured(self):
        self._w(self.lock, "converter worker: busy\n"); before = sha(self.lock); calls = []
        with self.assertRaises(RuntimeError) as cm:
            self.play(self.a, calls)
        self.assertIn("GAME_LOCK is held", str(cm.exception)); self.assertEqual(calls, [])
        self.assertEqual(sha(self.lock), before)
        self.assertFalse(os.path.exists(HU.game_lock_path(self.hc, self.a)))               # nothing taken
        lv = {c["id"]: c["level"] for c in HU.prelaunch(self.a, self.hc)["checks"]}
        self.assertEqual(lv["game_lock"], "red"); self.assertEqual(lv["game_lock_own"], "green")

    def test_per_game_lock_held_by_other_refuses(self):
        p = HU.game_lock_path(self.hc, self.a); self._w(p, "salem: Saud play x\n"); calls = []
        with self.assertRaises(RuntimeError) as cm:
            self.play(self.a, calls)
        self.assertIn("per-game lock is held", str(cm.exception)); self.assertEqual(calls, [])
        with open(p, encoding="utf-8") as f:
            self.assertEqual(f.read(), "salem: Saud play x\n")

    def test_release_per_game(self):
        calls = []; self.play(self.a, calls); before = sha(self.lock)
        HU.running_game_exes = lambda: [{"pid": 1, "name": "SAUD_PS3_GAMEA0001.exe", "exe": self.a["exe"]}]
        with self.assertRaises(RuntimeError):
            HU.release_lock(self.hc, self.a)
        HU.running_game_exes = lambda: []
        r = HU.release_lock(self.hc, self.a)
        self.assertTrue(r["ok"]); self.assertTrue(HU.game_lock_state(self.hc, self.a)["free"])
        self.assertEqual(sha(self.lock), before)
        self.assertTrue([f for f in os.listdir(os.path.dirname(HU.game_lock_path(self.hc, self.a))) if "pre_sword_free" in f])
        self.play(self.a, calls); self.assertEqual(len(calls), 2)                           # takeable again

    def test_release_other_per_game_refused_and_shared_untouched(self):
        self._w(HU.game_lock_path(self.hc, self.a), "someone: x\n")
        with self.assertRaises(RuntimeError):
            HU.release_lock(self.hc, self.a)
        self._w(HU.game_lock_path(self.hc, self.a), "free\n"); self._w(self.lock, "converter worker: busy\n"); before = sha(self.lock)
        r = HU.release_lock(self.hc, self.a)
        self.assertTrue(r["ok"]); self.assertEqual(sha(self.lock), before)                  # not ours -> left as it is
        with self.assertRaises(RuntimeError):
            HU.release_lock(self.hc)                                                        # legacy call: still refuses

    def test_legacy_own_shared_lock_still_released(self):
        self._w(self.lock, "SAUD Sword: Saud play OLD (x)\n")
        r = HU.release_lock(self.hc)
        self.assertTrue(r["ok"]); self.assertTrue(HU.lock_state(self.hc)["free"])

    def test_custom_exe_name_detects_running(self):
        g = self.mk("GAMEC0001", "Custom Name.exe"); g["exe_names"] = ["Custom Name.exe"]
        HU.running_game_exes = self._run
        calls = []
        try:
            import psutil  # noqa: F401
        except Exception:
            self.skipTest("psutil missing")
        HU.use_game_exes(g)
        self.assertEqual(HU.classify("Custom Name.exe", ""), "Game")


if __name__ == "__main__":
    unittest.main()
