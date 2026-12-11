# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for saud_function_intelligence.py (SAUD Function Intelligence & Pre-Launch Advisor). Run: python test_saud_function_intelligence.py"""
import io, json, os, re, shutil, sqlite3, struct, sys, tempfile, unittest, zlib
from contextlib import redirect_stdout
_SF_ROOT = os.environ.get("SAUD_SF_ROOT") or os.path.join(os.path.expanduser("~"), "Documents", "Codex", "ps3recomp-v020-test")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TMP = tempfile.mkdtemp(prefix="sfi_test_")
os.environ["SAUD_FI_DIR"] = TMP
import saud_function_intelligence as FI  # noqa: E402

EPI = """void func_000E6748(ppu_context* ctx) {
    PPU_MM_SNAP
        uint64_t _cs_29 = vm_read64(ctx->gpr[1] + 0x88);
        uint64_t _cs_30 = vm_read64(ctx->gpr[1] + 0x90);
        ctx->gpr[3] = ctx->gpr[29] | ctx->gpr[29];
        ctx->gpr[0] = vm_read64(ctx->gpr[1] + 0xB0);
        ctx->gpr[29] = _cs_29;
        ctx->gpr[30] = _cs_30;
        ctx->lr = ctx->gpr[0];
        ctx->gpr[1] = ctx->gpr[1] + (int64_t)(0xA0);
        return;
}
"""
GETTER = """void func_00100000(ppu_context* ctx) {
    PPU_MM_SNAP
        ctx->gpr[3] = vm_read32(ctx->gpr[3] + 0x10);
        return;
}
"""
SETTER = """void func_00100010(ppu_context* ctx) {
    PPU_MM_SNAP
        vm_write32(ctx->gpr[3] + 0x8C, ctx->gpr[9]);
        return;
}
"""
JUMP = """void func_00081D3C(ppu_context* ctx) {
    PPU_MM_SNAP
        { g_trampoline_fn = (void(*)(void*))func_00081198; return; }
        ctx->gpr[0] = (int64_t)(int32_t)(0xA);
}
"""
THUNK = """void func_005CAE40(ppu_context* ctx) {
    PPU_MM_SNAP
        vm_write64(ctx->gpr[1] + 0x28, ctx->gpr[2]);
        ctx->gpr[2] = ctx->gpr[2] + (int64_t)(int32_t)((uint32_t)0x1 << 16);
        ctx->gpr[2] = ctx->gpr[2] + (int64_t)(-124);
        { g_trampoline_fn = (void(*)(void*))func_000640C0; return; }
        vm_write64(ctx->gpr[1] + 0x28, ctx->gpr[2]);
}
"""
GGET = """void func_001EF760(ppu_context* ctx) {
    PPU_MM_SNAP
        ctx->gpr[3] = vm_read32(ctx->gpr[2] + -0x3534);
        return;
        ctx->gpr[3] = vm_read8(ctx->gpr[3] + 0xA);
        return;
}
"""
YIELD = """void func_005AF870(ppu_context* ctx) {
    PPU_MM_SNAP
        uint64_t _cs_31 = ctx->gpr[31];
loc_005AF874:
        ctx->gpr[11] = (int64_t)(int32_t)(0x2B);
        lv2_syscall(ctx);
        ctx->gpr[0] = vm_read32(ctx->gpr[3] + 0x0);
        goto loc_005AF874;
}
"""


class T(unittest.TestCase):
    def test_hash_ignores_addresses_keeps_offsets(self):
        a = GETTER
        b = GETTER.replace("00100000", "00222220")
        c = GETTER.replace("0x10)", "0x14)")
        self.assertEqual(FI.norm_hash(a), FI.norm_hash(b))
        self.assertNotEqual(FI.norm_hash(a), FI.norm_hash(c))
        toc1 = "void func_00000001(ppu_context* ctx) {\n ctx->gpr[9] = vm_read32(ctx->gpr[2] + -0x7E40);\n}\n"
        self.assertEqual(FI.norm_hash(toc1), FI.norm_hash(toc1.replace("-0x7E40", "0x1234")))

    def test_analyze_inputs_outputs(self):
        f = FI.analyze(GETTER)
        self.assertEqual(f["args"], ["r3"]); self.assertEqual(f["returns"], ["r3"]); self.assertEqual(f["getter"], (32, 0x10))
        e = FI.analyze(EPI)
        self.assertTrue(e["fragment"]); self.assertEqual(e["pops"], [0xA0]); self.assertEqual(e["cs_stack"], {29: 0x88, 30: 0x90})
        self.assertEqual(e["lr_slot"], 0xB0); self.assertIn("r29", e["live_in"])
        s = FI.analyze(SETTER)
        self.assertEqual(s["setter"], (32, 0x8C, 9))
        self.assertEqual(FI.analyze(JUMP)["entry_jump"], 0x81198)
        y = FI.analyze(YIELD)
        self.assertEqual(y["syscalls"], [43]); self.assertTrue(y["loops"])

    def test_roles(self):
        self.assertEqual(FI.role_of(FI.analyze(EPI))[0:2], ("shared-epilogue", "specific"))
        self.assertEqual(FI.role_of(FI.analyze(GETTER))[0], "getter")
        self.assertEqual(FI.role_of(FI.analyze(SETTER))[0], "setter")
        self.assertEqual(FI.role_of(FI.analyze(JUMP), addr=0x81D3C)[0], "jump-stub")
        self.assertEqual(FI.role_of(FI.analyze(YIELD))[0], "thread-yield-wait")
        self.assertEqual(FI.analyze(THUNK)["toc_thunk"], (0x640C0, 0xFF84))
        self.assertEqual(FI.role_of(FI.analyze(THUNK))[0], "toc-thunk")
        self.assertEqual(FI.role_of(FI.analyze(GGET))[0], "global-getter")
        self.assertEqual(FI.role_of(FI.analyze(GETTER.replace("return;", "ctx->gpr[4] = 1;\n return;")), shape="sub")[1], "unknown")

    def test_green_rule_never_without_evidence(self):
        st = lambda **k: [dict(kind=k.get("kind", "test"), name="x", passed=k.get("p", 1), detail="")]
        self.assertEqual(FI.decide("yellow", "specific", [])[0], "yellow")
        self.assertEqual(FI.decide("yellow", "specific", st(kind="static"))[0], "yellow")          # static only
        self.assertEqual(FI.decide("yellow", "coarse", st())[0], "yellow")                        # coarse role
        self.assertEqual(FI.decide("yellow", "unknown", st(kind="dynamic"))[0], "yellow")
        self.assertEqual(FI.decide("yellow", "specific", st(p=-1))[0], "yellow")                  # inconclusive
        self.assertEqual(FI.decide("yellow", "specific", st() + st(p=0))[0], "yellow")            # a failed test
        self.assertEqual(FI.decide("red", "specific", st())[0], "red")                            # engine red wins
        self.assertEqual(FI.decide("yellow", "specific", st())[0], "green")
        self.assertEqual(FI.decide("yellow", "specific", st(kind="dynamic"))[0], "yellow")        # dynamic only = supporting

    def test_dynamic_only_stays_yellow(self):
        dyn = [dict(kind="dynamic", name="sampled-while-playing", passed=1, detail="0.3%")]
        stt, why = FI.decide("yellow", "specific", dyn)
        self.assertEqual(stt, "yellow"); self.assertIn("supporting", why)
        ok = [dict(kind="test", name="calling-contract", passed=1, detail="")]
        self.assertEqual(FI.decide("yellow", "specific", ok + dyn)[0], "green")                  # a passing test + dynamic
        oracle = [dict(kind="test", name="setter-oracle", passed=1, detail="")]
        self.assertEqual(FI.decide("yellow", "specific", oracle)[0], "green")                    # exact-value role oracle

    def test_db_verified_green_and_cross_game(self):
        c = FI.db()
        h = FI.norm_hash(GETTER)
        c.execute("insert or replace into func_hash values('GAMEA',1048576,?,4,'a.cpp',1)", (h,))
        c.execute("insert or replace into func_hash values('GAMEB',2228224,?,4,'b.cpp',1)", (h,))
        c.execute("insert or replace into knowledge values(?,?,?,?,?,?,?,?,?,?,?)", (h, "getter", "specific", "", "{}", "{}", "green", "", "GAMEA", 1048576, ""))
        self.assertEqual(FI.verified_green(c, "GAMEA"), {})                                      # green flag alone is not enough
        c.execute("insert into evidence(hash,game,addr,kind,name,passed,detail,source,ts) values(?,?,?,?,?,?,?,?,?)",
                  (h, "GAMEA", 1048576, "test", "getter-oracle", 1, "", "", ""))
        c.commit()
        self.assertIn(1048576, FI.verified_green(c, "GAMEA"))
        b = FI.verified_green(c, "GAMEB")
        self.assertIn(2228224, b); self.assertIn("same code as GAMEA", b[2228224])
        s = FI.summary_db(c, "GAMEB", 10)
        self.assertEqual(s["verified_green"], 1); self.assertEqual(s["verified_green_inherited"], 1)
        d = FI.func_evidence("GAMEB", "0x00220000")
        self.assertEqual(d["status"], "green"); self.assertTrue(d["evidence"])
        c.close()

    def test_engine_hook_shape(self):
        class FM: cfg = {"hub_game": "GAMEA", "index_db": ""}
        v = FI.engine_verdicts(FM())
        self.assertTrue(all(x["status"] == "green" and x["why"] for x in v.values()))

    @unittest.skipUnless(os.name == "nt" and os.path.isdir(os.path.join(_SF_ROOT, "port", "recompiled")), "needs the Strikeforce sources and clang-cl")
    def test_sandbox_real_compile(self):
        root = _SF_ROOT
        src = os.path.join(root, "port", "recompiled")
        cc, vv = FI.find_toolchain(root)
        if not (cc and vv):
            self.skipTest("no toolchain")
        pre = FI.preamble_of(os.path.join(src, "ppu_recomp_000.cpp"))
        env = FI.msvc_env(vv)
        exe, err = FI.build_sandbox(0x00100000, GETTER, pre, src, os.path.join(TMP, "sbx"), cc, env)
        self.assertTrue(exe, err)
        ev, obs = FI.sandbox_evidence(0x00100000, FI.analyze(GETTER), exe, err)
        names = {n: p for n, p, _ in ev}
        self.assertEqual(names.get("calling-contract"), 1); self.assertEqual(names.get("getter-oracle"), 1); self.assertEqual(names.get("determinism"), 1)
        bad = GETTER.replace("return;", "ctx->gpr[31] = 0;\n        return;")             # breaks the contract on purpose
        exe2, err2 = FI.build_sandbox(0x00100000, bad, pre, src, os.path.join(TMP, "sbx2"), cc, env)
        ev2, _ = FI.sandbox_evidence(0x00100000, FI.analyze(bad), exe2, err2)
        self.assertEqual({n: p for n, p, _ in ev2}.get("calling-contract"), 0)
        exe3, err3 = FI.build_sandbox(0x000E6748, EPI, pre, src, os.path.join(TMP, "sbx3"), cc, env)
        ev3, _ = FI.sandbox_evidence(0x000E6748, FI.analyze(EPI), exe3, err3)
        self.assertEqual({n: p for n, p, _ in ev3}.get("calling-contract"), 1, ev3)
        for nm, body, addr, oracle in (("t", THUNK, 0x5CAE40, "toc-thunk-oracle"), ("g", GGET, 0x1EF760, "global-getter-oracle")):
            ex, er = FI.build_sandbox(addr, body, pre, src, os.path.join(TMP, "sbx_" + nm), cc, env)
            evx, _ = FI.sandbox_evidence(addr, FI.analyze(body), ex, er)
            self.assertEqual({n: p for n, p, _ in evx}.get(oracle), 1, evx)


def _make_png(path, w, h, rgb):
    """Write a minimal valid 8-bit RGB PNG using Python stdlib only."""
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    row = b"\x00" + bytes(rgb) * w
    raw = row * h
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)


class TestPreLaunchAdvisor(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="sfi_adv_")
        self.root = self.td.name
        self._old_kdir = FI.KDIR
        FI.KDIR = os.path.join(self.root, "kdir")
        self.hub = os.path.join(self.root, "hub")
        self.sdir = os.path.join(self.hub, "salem_side", "gamewatch_sessions", "20261209_010000_TEST00001")
        os.makedirs(os.path.join(self.sdir, "shots"), exist_ok=True)
        os.makedirs(os.path.join(self.hub, "salem_side"), exist_ok=True)
        with open(os.path.join(self.hub, "salem_side", "salem_levels.py"), "w", encoding="utf-8") as f:
            f.write('SAUD_APPROVAL = {3: "", 4: ""}\n')
        self.lock_path = os.path.join(self.root, "GAME_LOCK.txt")
        with open(self.lock_path, "w", encoding="utf-8") as f:
            f.write("free\n")
        self.exe_dir = os.path.join(self.root, "build")
        os.makedirs(self.exe_dir, exist_ok=True)
        self.exe_path = os.path.join(self.exe_dir, "SAUD_PS3_TEST00001_t1.exe")
        with open(self.exe_path, "wb") as f:
            f.write(b"MZ_FAKE_TEST_EXE")
        self.bat_path = os.path.join(self.root, "PLAY_T1.bat")
        with open(self.bat_path, "w", encoding="utf-8") as f:
            f.write("@echo off\nset SAUD_SETTINGS_OFF=1\nset SAUD_WINDOWED=1\n")

    def tearDown(self):
        FI.KDIR = self._old_kdir
        self.td.cleanup()

    def _write_session(self, summary_over=None, window_rows=None, log_lines=None, lock_text="free\n"):
        with open(self.lock_path, "w", encoding="utf-8") as f:
            f.write(lock_text)
        with open(os.path.join(self.sdir, "GAME_LOCK.before.txt"), "w", encoding="utf-8") as f:
            f.write("free\n")
        summ = {
            "ver": "gamewatch-1", "ran": True, "game": "TEST00001", "run_dir": self.sdir,
            "exe": self.exe_path, "exe_sha256": "a" * 64, "base_bat": self.bat_path,
            "exit_code": 0, "crashed": False, "hang_or_freeze": [], "lock_restored": True,
            "sampler": {"status": "ok"}, "physics_inspector": {"status": "ok"}, "error_first": [],
        }
        if summary_over:
            summ.update(summary_over)
        with open(os.path.join(self.sdir, "summary.json"), "w", encoding="utf-8") as f:
            json.dump(summ, f)
        with open(os.path.join(self.sdir, "timeline.jsonl"), "w", encoding="utf-8") as f:
            f.write('{"t": 0, "kind": "start", "text": "ok"}\n')
        wrows = window_rows or [
            "1.0,1,60.0,4,0,4.5,500,TEST | FPS: 60.00 | draws: 4",
            "2.0,1,60.0,6,0,4.6,500,TEST | FPS: 60.00 | draws: 6",
            "3.0,1,60.0,800,0,10.0,700,TEST | FPS: 60.00 | draws: 800",
        ]
        with open(os.path.join(self.sdir, "window.csv"), "w", encoding="utf-8") as f:
            f.write("t,alive,fps,draws,hung,cpu_pct,rss_mb,title\n" + "\n".join(wrows) + "\n")
        ll = log_lines if log_lines is not None else [
            "[cellAvconfExt] AudioOutConfigure(audioOut=0) -> ok",
            "[cellAudio] Init()",
            "[cellAudio] GetPortConfig(port=0) status=READY",
            "[cellAudio] Mixing thread started",
            "[cellAudio] PortOpen(nChannel=8, nBlock=8)",
            "[cellAudio] PortStart(port=0)",
            "[sf-mixpace1805] blocks 1000 slips: device-full 0 device-empty 0 late 0",
            "[sf-gputime] 1.00s: batches=60 gpu_busy=50.0 ms/s (5%)",
        ]
        with open(os.path.join(self.sdir, "game.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(ll) + "\n")

    def _run_adv(self, **kw):
        return FI.advise(
            "TEST00001", session_dir=self.sdir, hub_dir=self.hub, lock_path=self.lock_path,
            fix_memory_path=kw.pop("fix_memory_path", os.path.join(self.root, "no_fm.json")),
            known_patterns_path=kw.pop("known_patterns_path", os.path.join(self.root, "no_kp.json")),
            physics_profile_path=kw.pop("physics_profile_path", os.path.join(self.root, "no_pp.json")),
            runs_dir=kw.pop("runs_dir", os.path.join(self.root, "no_runs")),
            **kw,
        )

    def test_advisor_permission_level_2_and_manifest(self):
        import hub_levels as HL
        chk_code = HL.check(FI.ADVISOR_MANIFEST)
        self.assertTrue(chk_code["ok"])
        self.assertEqual(chk_code["level"], 2)
        with open(os.path.join(HERE, "saud_function_intelligence.saud_tool.json"), encoding="utf-8") as f:
            man = json.load(f)
        chk_file = HL.check(man)
        self.assertTrue(chk_file["ok"], chk_file)
        self.assertEqual(chk_file["level"], 2)
        self.assertFalse(man["starts_game"])

    def test_advisor_audio_states_distinct(self):
        # 1. Audio init failed
        self._write_session(log_lines=["[cellAudio] Init() failed: device unavailable"])
        r1 = self._run_adv(write=False)
        self.assertEqual(r1["metrics"]["audio"]["state"], "init_failed")
        self.assertIn("ADV-AUDIO-INIT-FAIL", [i["id"] for i in r1["items"]])
        self.assertNotIn("ADV-AUDIO-SILENT", [i["id"] for i in r1["items"]])

        # 2. Audio initialised but silent (via [audio-rate] 100% silent)
        self._write_session(log_lines=[
            "[cellAvconfExt] AudioOutConfigure(audioOut=0) -> ok",
            "[cellAudio] Init()", "[cellAudio] GetPortConfig(port=0) status=READY",
            "[cellAudio] Mixing thread started", "[cellAudio] PortOpen(nChannel=8, nBlock=8)",
            "[cellAudio] PortStart(port=0)",
            "[sf-mixpace1805] blocks 500 slips: device-full 0 device-empty 0 late 0",
            "[audio-rate] silent=100.0% rms=0.0000",
        ])
        r2 = self._run_adv(write=False)
        self.assertEqual(r2["metrics"]["audio"]["state"], "initialised_silent")
        self.assertIn("ADV-AUDIO-SILENT", [i["id"] for i in r2["items"]])
        self.assertNotIn("ADV-AUDIO-INIT-FAIL", [i["id"] for i in r2["items"]])

        # 3. Audio initialised but silent (via all-zero mix.f32)
        self._write_session()
        mf = os.path.join(self.sdir, "mix.f32")
        with open(mf, "wb") as f:
            f.write(struct.pack("<64f", *([0.0] * 64)))
        r3 = self._run_adv(write=False)
        self.assertEqual(r3["metrics"]["audio"]["state"], "initialised_silent")

        # 4. Audio initialised AND verified non-silent (non-zero mix.f32)
        with open(mf, "wb") as f:
            f.write(struct.pack("<64f", *([0.25, -0.25] * 32)))
        r4 = self._run_adv(write=False)
        self.assertEqual(r4["metrics"]["audio"]["state"], "ok_non_silent")
        self.assertFalse(any(i["id"].startswith("ADV-AUDIO-") for i in r4["items"]))
        os.remove(mf)

        # 5. Audio initialised, non-silent unverified (no AUDIO_RATE / mix.f32)
        self._write_session()
        r5 = self._run_adv(write=False)
        self.assertEqual(r5["metrics"]["audio"]["state"], "initialised_unverified")
        self.assertIn("ADV-AUDIO-UNVERIFIED", [i["id"] for i in r5["items"]])
        self.assertEqual(r5["sources"]["audio_telemetry"]["status"], "not available")

    def test_advisor_fps_scene_split_cpu_vs_gpu_bound(self):
        wrows = [
            "1.0,1,60.0,4,0,4.0,500,T", "2.0,1,60.0,10,0,4.5,500,T",
            "3.0,1,30.0,1800,0,14.0,900,G", "4.0,1,24.0,2400,0,15.0,900,G",
            "5.0,1,52.0,700,0,15.5,900,G",
        ]
        # CPU/emulation-bound (low GPU busy = 65 ms/s)
        self._write_session(window_rows=wrows, log_lines=[
            "[sf-gputime] 1.00s: batches=30 gpu_busy=65.0 ms/s (6%)",
            "[sf-gputime] 1.00s: batches=25 gpu_busy=120.0 ms/s (12%)",
        ])
        rcpu = self._run_adv(write=False)
        fps = rcpu["metrics"]["fps"]
        self.assertEqual(fps["title"]["avg_fps"], 60.0)
        self.assertAlmostEqual(fps["gameplay"]["avg_fps"], 35.33, places=1)
        self.assertEqual(fps["bottleneck"], "CPU/emulation-bound")
        self.assertTrue(fps["is_inference"])
        it_fps = next(i for i in rcpu["items"] if i["id"] == "ADV-FPS-DROPS")
        self.assertIn("INFERENCE", it_fps["likely_cause"])

        # GPU-bound (high GPU busy = 910 ms/s)
        self._write_session(window_rows=wrows, log_lines=[
            "[sf-gputime] 1.00s: batches=30 gpu_busy=910.0 ms/s (91%)",
            "[sf-gputime] 1.00s: batches=25 gpu_busy=940.0 ms/s (94%)",
        ])
        rgpu = self._run_adv(write=False)
        self.assertEqual(rgpu["metrics"]["fps"]["bottleneck"], "GPU-bound")
        self.assertFalse(rgpu["metrics"]["fps"]["is_inference"])

    def test_advisor_missing_map_and_existing_map_discovery(self):
        bld = os.path.join(self.root, "cl1", "bld_t1")
        os.makedirs(bld, exist_ok=True)
        existing_map = os.path.join(bld, "SAUD_PS3_TEST00001_t1.map")
        with open(existing_map, "w", encoding="utf-8") as f:
            f.write("0001:00000000 _main\n")
        runs_d = os.path.join(self.root, "cl1", "runs")
        os.makedirs(runs_d, exist_ok=True)
        self._write_session(summary_over={"sampler": {"status": "skipped", "reason": "no link map SAUD_PS3_TEST00001_t1.map"}})
        r = self._run_adv(write=False, runs_dir=runs_d)
        self.assertEqual(r["sources"]["exe_map"]["status"], "not available")
        self.assertEqual(r["sources"]["exe_map"]["existing_elsewhere"], existing_map)
        it = next(i for i in r["items"] if i["id"] == "ADV-MAP-MISSING")
        self.assertIn(existing_map, it["evidence"])

    def test_advisor_gamelock_leak_detection(self):
        self._write_session(lock_text="free\n", summary_over={"lock_restored": True})
        r_ok = self._run_adv(write=False)
        self.assertNotIn("ADV-GAMELOCK-LEAK", [i["id"] for i in r_ok["items"]])

        # Leaked lock text + lock_restored False
        self._write_session(lock_text="Ratchet held by crashed run\n", summary_over={"lock_restored": False})
        r_bad = self._run_adv(write=False)
        self.assertIn("ADV-GAMELOCK-LEAK", [i["id"] for i in r_bad["items"]])
        # Advisor MUST NOT modify GAME_LOCK.txt
        with open(self.lock_path, encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "Ratchet held by crashed run")

    def test_advisor_file_open_fallback_suppression(self):
        self._write_session(log_lines=[
            "fios open archive '/game.psarc' failed at open: err = -129",
            "[fs] open FAIL '/dev_hdd0/game/TEST00001/USRDIR/game.psarc' -> 'C:/x/game.psarc'",
            "[fs] open '/dev_hdd0/game/TEST00001/USRDIR/packed/game/game.psarc' -> fd 3",
        ])
        r1 = self._run_adv(write=False)
        self.assertNotIn("ADV-FS-OPEN-FAIL", [i["id"] for i in r1["items"]])
        self.assertEqual(len(r1["metrics"]["resolved_file_fallbacks"]), 1)

        # Unresolved open FAIL with NO later fallback MUST be flagged
        self._write_session(log_lines=[
            "[fs] open FAIL '/dev_hdd0/game/TEST00001/USRDIR/missing_level.bin' -> 'C:/x/missing_level.bin'",
        ])
        r2 = self._run_adv(write=False)
        self.assertIn("ADV-FS-OPEN-FAIL", [i["id"] for i in r2["items"]])
        self.assertEqual(len(r2["metrics"]["unresolved_file_errors"]), 1)

    def test_advisor_renderdoc_empty_black_rt_and_missing_sources(self):
        # Missing RenderDoc & profiler -> explicitly marked "not available"
        self._write_session()
        r0 = self._run_adv(write=False)
        self.assertEqual(r0["sources"]["renderdoc_session"]["status"], "not available")
        self.assertEqual(r0["sources"]["profiler_session"]["status"], "not available")

        # Add RenderDoc export with 1 bright target + 1 empty/black target
        exp = os.path.join(self.sdir, "export")
        os.makedirs(exp, exist_ok=True)
        p_ok = os.path.join(exp, "color_100.png")
        p_blk = os.path.join(exp, "color_200.png")
        _make_png(p_ok, 4, 4, (80, 140, 220))
        _make_png(p_blk, 4, 4, (0, 0, 0))
        with open(os.path.join(exp, "export_log.txt"), "w", encoding="utf-8") as f:
            f.write(f"draws: 412\ncolour target ResourceId::100 4x4 draws 400 -> {p_ok}\n"
                    f"colour target ResourceId::200 4x4 draws 12 -> {p_blk}\nDONE\n")
        r1 = self._run_adv(write=False)
        self.assertEqual(r1["sources"]["renderdoc_session"]["status"], "available")
        self.assertEqual(r1["sources"]["renderdoc_session"]["draw_count"], 412)
        self.assertEqual(r1["sources"]["renderdoc_session"]["empty_black_targets"], 1)
        self.assertIn("ADV-RDOC-EMPTY-RT", [i["id"] for i in r1["items"]])

    def test_advisor_fix_memory_matching(self):
        with open(self.bat_path, "w", encoding="utf-8") as f:
            f.write("@echo off\nset SAUD_SETTINGS_OFF=1\nset SAUD_JOB_BSS_OFF=1\n")
        fmp = os.path.join(self.root, "fix_memory.json")
        with open(fmp, "w", encoding="utf-8") as f:
            json.dump({"entries": [
                {"file": "SALEM_CLAUDE_CHAT.md", "line": 790, "heading": "SW3Z walls fix SAUD_JOB_BSS_OFF", "text": "TEST00001 SAUD_JOB_BSS_OFF disables bss overlap fix"},
                {"file": "SALEM_CLAUDE_CHAT.md", "line": 1031, "heading": "SAUD_SETTINGS_OFF note", "text": "SAUD_SETTINGS_OFF disables F10"},
            ]}, f)
        self._write_session()
        r = self._run_adv(write=False, fix_memory_path=fmp)
        ids = [i["id"] for i in r["items"]]
        self.assertIn("ADV-FIXMEM-SAUD_JOB_BSS_OFF", ids)
        it = next(i for i in r["items"] if i["id"] == "ADV-FIXMEM-SAUD_JOB_BSS_OFF")
        self.assertIn("SALEM_CLAUDE_CHAT.md:790", it["evidence"])

    def test_attempt_ledger_three_failure_block_and_two_study_rule(self):
        c = FI.db()
        try:
            for k in range(1, 4):
                out = FI.log_attempt(
                    c, "TEST00001", "MISSING_LINK_MAP", "PROVIDE_EXE_MAP_IN_SIDE_RUN",
                    f"sha_{k}", {"sampler": "skipped"}, {"sampler": "skipped"}, "fail", f"try {k}"
                )
            self.assertTrue(out["blocked"])
            self.assertEqual(out["status"], "blocked (3 failures)")
            self.assertTrue(FI.is_fix_blocked(c, "TEST00001", "MISSING_LINK_MAP", "PROVIDE_EXE_MAP_IN_SIDE_RUN"))

            # Log 2 studies on [saud-pieces] (different fix IDs) -> must_build_on_prior == True
            FI.log_attempt(c, "TEST00001", "[saud-pieces]", "TRY_A", "sha_a", {"table_full": 500}, {"table_full": 400}, "inconclusive", "prior finding A")
            FI.log_attempt(c, "TEST00001", "[saud-pieces]", "TRY_B", "sha_b", {"table_full": 400}, {"table_full": 300}, "inconclusive", "prior finding B")
            ph = FI.problem_history(c, "TEST00001", "[saud-pieces]")
            self.assertTrue(ph["must_build_on_prior"])
            self.assertEqual(ph["studied_count"], 2)

            # Run advisor: blocked fix MUST NOT appear in active items and MUST appear in blocked_fixes
            self._write_session(
                summary_over={"sampler": {"status": "skipped", "reason": "no link map SAUD_PS3_TEST00001_t1.map"}},
                log_lines=[
                    "[saud-pieces] claims=1000 resolved=100 dropped_by_get=900 bytes_differ=0 rejected=0 table_full=500",
                ],
            )
            r = self._run_adv(write=False, conn=c)
            self.assertNotIn("ADV-MAP-MISSING", [i["id"] for i in r["items"]])
            blk = [b for b in r["blocked_fixes"] if b["problem_id"] == "MISSING_LINK_MAP" and b["fix_id"] == "PROVIDE_EXE_MAP_IN_SIDE_RUN"]
            self.assertEqual(len(blk), 1)
            self.assertEqual(blk[0]["status"], "blocked (3 failures)")
            it_pc = next(i for i in r["items"] if i["id"] == "ADV-SPU-PIECES-FULL")
            self.assertTrue(it_pc["past_attempts"]["must_build_on_prior"])
            self.assertIn("build on earlier findings", it_pc["likely_cause"])
        finally:
            c.close()

    def test_advisor_approval_gate_schema_max10_and_english_digits(self):
        self._write_session(
            summary_over={
                "sampler": {"status": "skipped", "reason": "no link map SAUD_PS3_TEST00001_t1.map"},
                "physics_inspector": {"status": "failed", "reason": "'list' object has no attribute 'items'"},
                "error_first": [{"t": 10.0, "line": "[sf-async] jobs submitted 1, failed 0"}],
            },
            window_rows=[
                "1.0,1,60.0,4,0,4.0,500,T",
                "2.0,1,28.0,2200,0,15.0,900,G",
            ],
            log_lines=[
                "[cellAvconfExt] AudioOutConfigure(audioOut=0) -> ok",
                "[cellAudio] Init()", "[cellAudio] GetPortConfig(port=0) status=READY",
                "[cellAudio] Mixing thread started", "[cellAudio] PortOpen(nChannel=8, nBlock=8)",
                "[cellAudio] PortStart(port=0)",
                "[sf-mixpace1805] blocks 2000 slips: device-full 1 device-empty 0 late 1",
                "[sf-gputime] 1.00s: batches=28 gpu_busy=55.0 ms/s (5%)",
                "[saud-pieces] claims=200000 resolved=1000 dropped_by_get=190000 bytes_differ=0 rejected=0 table_full=900",
                "[spu-smc] total hand-offs 500000 (distinct sites so far: 12)",
            ],
        )
        r = self._run_adv(write=True, approval_ids=["ADV-MAP-MISSING"])
        ag = r["approval_gate"]
        self.assertTrue(ag["stopped"])
        self.assertFalse(ag["auto_applied"])
        self.assertFalse(ag["game_launched"])
        self.assertFalse(ag["game_lock_touched"])
        self.assertEqual(ag["allowed_max"], 2)
        self.assertEqual(ag["level_5"], "LOCKED")
        self.assertLessEqual(len(r["items"]), 10)
        # Strict descending rank order
        scores = [i["score"] for i in r["items"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # Every item has all 10 required fields
        for it in r["items"]:
            for fld in FI.REQUIRED_ADVICE_FIELDS:
                self.assertIn(fld, it)
            self.assertIn(it["level_needed"], (2, 3, 4))
        # Even with ID passed, Level-3 item waits on Level-3 gate while ALLOWED_MAX=2
        it_map = next(i for i in r["items"] if i["id"] == "ADV-MAP-MISSING")
        self.assertEqual(it_map["status"], "id_approved_waiting_level3_gate")
        # Written advice.json + advice.md exist, valid, English digits only
        aj = r["written"]["advice_json"]
        am = r["written"]["advice_md"]
        self.assertTrue(os.path.isfile(aj))
        self.assertTrue(os.path.isfile(am))
        with open(am, encoding="utf-8") as f:
            md_txt = f.read()
        self.assertFalse(re.search(r"[\u0660-\u0669\u06F0-\u06F9]", md_txt))
        self.assertIn("Approval Gate", md_txt)
        self.assertIn("not available", md_txt)

    def test_advisor_cli_advise_log_attempt_and_ledger(self):
        self._write_session()
        buf = io.StringIO()
        with redirect_stdout(buf):
            FI.main(["log-attempt", "--game", "TEST00002", "--problem", "P9", "--fix", "F9",
                     "--sha", "deadbeef", "--before", '{"fps":30}', "--after", '{"fps":45}', "--result", "pass", "--notes", "cli ok"])
        res_log = json.loads(buf.getvalue())
        self.assertTrue(res_log["logged"])
        self.assertFalse(res_log["blocked"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            FI.main(["ledger", "--game", "TEST00002", "--json"])
        res_led = json.loads(buf2.getvalue())
        self.assertEqual(res_led["count"], 1)
        self.assertEqual(res_led["entries"][0]["after"]["fps"], 45)

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            FI.main(["advise", "--game", "TEST00001", "--session", self.sdir, "--out", self.sdir, "--json"])
        res_adv = json.loads(buf3.getvalue())
        self.assertEqual(res_adv["game"], "TEST00001")
        self.assertTrue(os.path.isfile(os.path.join(self.sdir, "advice.md")))
        self.assertTrue(os.path.isfile(os.path.join(self.sdir, "advice.json")))


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
