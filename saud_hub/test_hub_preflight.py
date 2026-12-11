# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_preflight.py: invented game folder / exe / bats / lock in a temp folder (nothing real is started or changed)."""
import hashlib, json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_preflight as P  # noqa: E402

HO_PROF = {"cull_job": {"job_name": "StageObjVFCull", "size_bin": "0x2540", "crt_mem": "0x2FD0", "fix_switch": "SAUD_JOB_BSS_OFF"}}


def fake_exe(path, names):
    pe = bytearray(512); pe[:2] = b"MZ"; pe[0x3C:0x40] = (0x80).to_bytes(4, "little"); pe[0x80:0x84] = b"PE\x00\x00"
    pe[0x84:0x86] = (0x8664).to_bytes(2, "little")
    with open(path, "wb") as f:
        f.write(bytes(pe) + b"\x00".join(n.encode() for n in names) + b"\x00junk\x00")


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pf_test_")
        self.w = os.path.join(self.d, "work"); os.makedirs(os.path.join(self.w, "build"))
        os.makedirs(os.path.join(self.w, "game", "PS3_GAME", "USRDIR")); os.makedirs(os.path.join(self.w, "flash", "sys"))
        os.makedirs(os.path.join(self.w, "play_cwd", "shadercache"))
        open(os.path.join(self.w, "game", "PS3_GAME", "USRDIR", "EBOOT.elf"), "wb").write(b"\x7fELF")
        for i in range(3):
            open(os.path.join(self.w, "play_cwd", "shadercache", f"{i}.sfsc"), "wb").write(b"x" * 100)
        open(os.path.join(self.w, "play_cwd", "shadercache", "sf_psolib_v1.bin"), "wb").write(b"p" * 2048)
        self.exe = os.path.join(self.w, "build", "GAME.exe")
        fake_exe(self.exe, ["SAUD_JOB_BSS_OFF", "SF_RENDER_SCALE", "FPS_CAP", "SF_HIDPI", "SF_SHADERCACHE_OFF", "SPU_TRACE_X"])
        self.bat = os.path.join(self.w, "PLAY_TEST.bat")
        with open(self.bat, "w") as f:
            f.write('@echo off\nsetlocal\nset "G=%~dp0game"\nset "PS3_VFS_ROOT=%G%"\nset "PS3_DEV_FLASH=%~dp0flash"\n'
                    f'set "SF_RENDER_SCALE=3"\nstart "" /D "%~dp0play_cwd" "{self.exe}" "%G%\\PS3_GAME\\USRDIR\\EBOOT.elf"\n')
        self.bat_hash = hashlib.sha1(open(self.bat, "rb").read()).hexdigest()
        self.g = {"title_id": "TEST00001", "game": "Test", "work_dir": self.w, "base_bats": ["PLAY_TEST.bat"], "guest_res": [1280, 720],
                  "default_fps_cap": 60, "required_markers": [{"switch": "SAUD_JOB_BSS_OFF", "fix": "walls fix"}],
                  "hidden_objects_title": "NONE", "process_image": "GAME.exe"}
        self.lock = os.path.join(self.d, "GAME_LOCK.txt"); open(self.lock, "w").write("free 2026-12-08 (test)\n")
        self.stale = os.path.join(self.d, "stale.json")
        json.dump({"markers": {"SAUD_JOB_BSS_OFF": {"known_fix": True}, "SAUD_AUDIO_DRIFT_OFF": {"known_fix": True}},
                   "rows": [{"exe": os.path.join(self.d, "other.exe"), "game": "TEST00001", "role": "live", "has": ["SAUD_AUDIO_DRIFT_OFF"]}]},
                  open(self.stale, "w"))
        self.launch = os.path.join(self.d, "launch")

    def tearDown(self):
        self.assertEqual(hashlib.sha1(open(self.bat, "rb").read()).hexdigest(), self.bat_hash, "base bat must never change")
        shutil.rmtree(self.d, ignore_errors=True)

    def board(self, env=None, hz=144, res=(3840, 2160), lock=None, phys=None):
        lp = {"name": "t", "base_bat": "PLAY_TEST.bat", "env": env or {}}
        return P.offline_board(self.g, lp, display=lambda: (res[0], res[1], hz),
                               phys=phys or (lambda t: [{"id": "X-C1", "status": "FIXED by SAUD_JOB_BSS_OFF", "title": "walls"},
                                                        {"id": "X-T1", "status": "open", "title": "pacing"}]),
                               schema=lambda: {"fields": list("abcdefghij"), "version": "t"}, imgtest=lambda: (True, "Ran 14 tests; OK"),
                               lock_path=lock or self.lock, stale_path=self.stale)

    def st(self, b, cid):
        return next(c for c in b["checks"] if c["id"] == cid)

    def test_exe_names_and_switch_kinds(self):
        n = P.exe_names(self.exe)
        self.assertIn("SAUD_JOB_BSS_OFF", n); self.assertIn("FPS_CAP", n); self.assertNotIn("junk", n)
        rows = P.switches(self.g, self.exe, include_debug=True, fm_path=os.path.join(self.d, "none.json"), stale_path=self.stale)
        kinds = {r["name"]: r["kind"] for r in rows}
        self.assertEqual(kinds["SAUD_JOB_BSS_OFF"], "fix"); self.assertEqual(kinds["SF_RENDER_SCALE"], "setting")
        self.assertEqual(kinds["SPU_TRACE_X"], "debug")
        self.assertNotIn("SPU_TRACE_X", {r["name"] for r in P.switches(self.g, self.exe, False, os.path.join(self.d, "n.json"), self.stale)})

    def test_parse_bat_resolves_paths(self):
        pb = P.parse_bat(self.bat)
        self.assertEqual(pb["exe"], os.path.normpath(self.exe))
        self.assertTrue(pb["arg"].endswith(os.path.normpath("game/PS3_GAME/USRDIR/EBOOT.elf")))
        self.assertEqual(pb["env"]["PS3_VFS_ROOT"], os.path.join(self.w, "game"))

    def test_profile_and_bat_new_file_only(self):
        r = P.save_launch(self.g, "walls_off", {"SAUD_JOB_BSS_OFF": "1"}, launch_dir=self.launch)
        out = P.make_bat(self.g, r["profile"])
        txt = open(out).read()
        self.assertIn(P.GEN_TAG, txt); self.assertIn('set "SAUD_JOB_BSS_OFF=1"', txt)
        self.assertLess(txt.index('SAUD_JOB_BSS_OFF=1'), txt.index('start ""'))
        P.make_bat(self.g, r["profile"])                                   # regenerate -> backup kept
        self.assertTrue(any(f.startswith(os.path.basename(out) + ".bak_") for f in os.listdir(self.w)))
        foreign = P.bat_out_path(self.g, "mine"); open(foreign, "w").write("@echo off\nrem Saud's own bat\n")
        with self.assertRaises(RuntimeError):
            P.make_bat(self.g, {"name": "mine", "base_bat": "PLAY_TEST.bat", "env": {}})
        self.assertEqual(open(foreign).read(), "@echo off\nrem Saud's own bat\n")
        with self.assertRaises(ValueError):
            P.save_launch(self.g, "x", {"FPS_CAP": "60 & del x"}, launch_dir=self.launch)

    def test_board_green_path_and_determinism(self):
        b = self.board()
        for cid in ("L1", "L2", "L4", "L5", "M3", "M4", "P1", "P3", "G1", "G2", "K1"):
            self.assertEqual(self.st(b, cid)["status"], "green", (cid, self.st(b, cid)["reason"]))
        self.assertEqual(self.st(b, "L3")["status"], "warn"); self.assertIn("SAUD_AUDIO_DRIFT_OFF", self.st(b, "L3")["reason"])
        self.assertEqual(self.st(b, "M2")["status"], "warn")              # 60 on 144 Hz
        self.assertTrue(b["play_allowed"])
        self.assertEqual(json.dumps(b, sort_keys=True), json.dumps(self.board(), sort_keys=True))

    def test_required_fix_off_or_missing_is_red(self):
        b = self.board({"SAUD_JOB_BSS_OFF": "1"})
        self.assertEqual(self.st(b, "L2")["status"], "red"); self.assertEqual(self.st(b, "P1")["status"], "red")
        self.assertFalse(b["play_allowed"])
        fake_exe(self.exe, ["SF_RENDER_SCALE"])
        P._EXE.clear()
        b = self.board()
        self.assertEqual(self.st(b, "L2")["status"], "red"); self.assertIn("missing", self.st(b, "L2")["reason"])

    def test_unknown_switch_and_bad_values_red(self):
        b = self.board({"SAUD_NOT_IN_EXE_OFF": "1", "SF_RENDER_SCALE": "9"})
        self.assertEqual(self.st(b, "L5")["status"], "red"); self.assertIn("SAUD_NOT_IN_EXE_OFF", self.st(b, "L5")["reason"])
        self.assertEqual(self.st(b, "M3")["status"], "red"); self.assertEqual(self.st(b, "M4")["status"], "red")

    def test_math_rules(self):
        self.assertEqual(self.st(self.board(hz=120), "M2")["status"], "green")
        r = self.st(self.board(hz=144), "M2")["reason"]
        self.assertIn("2 or 3 refreshes", r); self.assertIn("cap 48", r)
        self.assertEqual(self.st(self.board({"SF_RENDER_SCALE": "2"}), "M3")["status"], "warn")
        import hidden_objects as HO
        io, clo, chi, blo, bhi = HO.loader_layout(HO.load_profile("BLJM60313"), False)
        self.assertGreater(bhi, blo)                                        # fix off -> overlap (the walls bug)
        io, clo, chi, blo, bhi = HO.loader_layout(HO.load_profile("BLJM60313"), True)
        self.assertEqual((blo, bhi), (0, 0))

    def test_layout_check_uses_real_model(self):
        self.g["hidden_objects_title"] = "BLJM60313"
        self.assertEqual(self.st(self.board(), "M1")["status"], "green")
        self.assertEqual(self.st(self.board({"SAUD_JOB_BSS_OFF": "1"}), "M1")["status"], "red")

    def test_lock_states_and_restore(self):
        self.assertEqual(P.lock_state("free 2026-12-08"), "free")
        self.assertEqual(P.lock_state("held by Saud-play (120 Hz test)"), "saud")
        self.assertEqual(P.lock_state("held by Claude water run"), "held")
        open(self.lock, "w").write("held by Claude water run\n")
        self.assertEqual(self.st(self.board(), "K1")["status"], "red")
        open(self.lock, "w").write("free x\n")
        old = P.take_lock(self.lock, "held TEST", os.path.join(self.d, "run"))
        self.assertEqual(P.read_lock(self.lock).strip(), "held TEST")
        self.assertTrue(P.restore_lock(self.lock, old, "held TEST")); self.assertEqual(P.read_lock(self.lock), "free x\n")
        P.take_lock(self.lock, "held TEST", os.path.join(self.d, "run")); open(self.lock, "w").write("held by someone else\n")
        self.assertFalse(P.restore_lock(self.lock, old, "held TEST"))      # never overwrite another holder

    def test_log_parser(self):
        good = "\n".join(["[sf-pace1801] presents=300 in 5.00s = 60.00 game fps | interval ms <12:0 12-20:300 20-28:0 28-36:0 36-50:0 "
                          "50-100:0 100-250:0 >=250:0 | over33=0 avg=16.67 max=17.7 | x"] * 5 +
                         ["[sf-ft] 1 vp_get_fp_pso (pixel shader/PSO compile) 19.1 ms fp=1", "[sf-crash] filter installed"])
        cs = {c["id"]: c for c in P.parse_boot_log(good, 60, True, None, 75, True)}
        for k in ("S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8"):
            self.assertEqual(cs[k]["status"], "green", (k, cs[k]["reason"]))
        bad = good.replace(">=250:0", ">=250:1") + "\n[spu] img=1 interpreting unlifted LS 0x30618\n[sf-crash] EXCEPTION_ACCESS_VIOLATION at 0x1"
        cs = {c["id"]: c for c in P.parse_boot_log(bad, 60, False, 3, 75, False)}
        self.assertEqual(cs["S1"]["status"], "red"); self.assertEqual(cs["S2"]["status"], "red")
        self.assertEqual(cs["S5"]["status"], "warn"); self.assertEqual(cs["S6"]["status"], "warn"); self.assertEqual(cs["S8"]["status"], "warn")
        self.assertEqual({c["id"]: c["status"] for c in P.parse_boot_log("", 60)}["S3"], "red")

    def test_silent_boot_refusals_and_lock_roundtrip(self):
        lp = {"name": "t", "base_bat": "PLAY_TEST.bat", "env": {}}
        red = {"checks": [{"id": "L2", "status": "red"}]}
        r = P.silent_boot(self.g, lp, 3, self.lock, os.path.join(self.d, "runs"), spawn=None, board=red)
        self.assertFalse(r["ran"]); self.assertIn("L2", r["refused"])
        open(self.lock, "w").write("held by Saud-play\n")
        r = P.silent_boot(self.g, lp, 3, self.lock, os.path.join(self.d, "runs"), spawn=None, board={"checks": []})
        self.assertFalse(r["ran"]); self.assertIn("not free", r["refused"])
        open(self.lock, "w").write("free before\n")
        seen = {}

        class FakeProc:
            pid, returncode = 4242, None
            def poll(self): return None
            def kill(self): seen["killed"] = True
            def wait(self, timeout=None): return 0

        def spawn(exe, arg, cwd, env, log):
            seen["lock_during"] = P.read_lock(self.lock); seen["env"] = env
            open(log, "w").write("[sf-pace1801] presents=300 in 5.00s = 60.00 game fps | interval ms <12:0 12-20:300 20-28:0 28-36:0 "
                                 "36-50:0 50-100:0 100-250:0 >=250:0 | over33=0 avg=16.67 max=17.7\n" * 4)
            return FakeProc()
        r = P.silent_boot(self.g, lp, 3, self.lock, os.path.join(self.d, "runs"), spawn=spawn, minimize=lambda pid: True,
                          board={"checks": []}, sleep=lambda s: None)
        self.assertTrue(r["ran"]); self.assertTrue(seen["killed"]); self.assertTrue(r["lock_restored"])
        self.assertIn("silent-boot", seen["lock_during"]); self.assertEqual(P.read_lock(self.lock), "free before\n")
        self.assertEqual(seen["env"]["PS3_MUTE"], "1"); self.assertNotIn("SF_HIDPI", seen["env"])
        self.assertTrue(r["play_allowed"]); self.assertTrue(os.path.isfile(os.path.join(r["run_dir"], "silent_board.json")))

    def test_play_refuses_on_red(self):
        r = P.play(self.g, {"name": "t", "base_bat": "PLAY_TEST.bat", "env": {}}, self.lock, board={"play_allowed": False, "verdict": "BLOCKED by L2"})
        self.assertFalse(r["started"]); self.assertIn("L2", r["refused"])


if __name__ == "__main__":
    unittest.main()
