# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_spureplay.py and hub_preflight.negative_controls: invented SPU module / capture in a temp folder; the real
replay harness only when its build is already on disk and real captures exist (nothing is started or changed)."""
import os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_spureplay as S  # noqa: E402
import hub_preflight as P  # noqa: E402
import test_hub_preflight as TP  # noqa: E402

CODE = bytes(range(64)) * 4   # 256 bytes of "code"


def make_module(spu_dir, name, load, code, funcs, sig=None):
    os.makedirs(os.path.join(spu_dir, name)); os.makedirs(os.path.join(spu_dir, name + "_register"))
    sig = sig if sig is not None else code[:16]
    with open(os.path.join(spu_dir, name + "_register", "spu_recomp.c"), "w") as f:
        f.write(f"static const uint8_t {name}_seg0[{len(code)}] = {{{','.join(str(b) for b in code)}}};\n"
                f"static const spu_overlay_code_segment {name}_segs[1] = {{{{0x{load + 16:05X}u, {len(code)}u, {name}_seg0}}}};\n"
                f"static const uint8_t {name}_sig[16] = {{{','.join(str(b) for b in sig)}}};\n"
                f"    spu_overlay_register_sig_verified_region({name}_sig, 0x{load:05X}u, 0x1000u, 1, {name}_segs, 1u);\n")
    with open(os.path.join(spu_dir, name, "spu_recomp.c"), "w") as f:
        for a in funcs:
            f.write(f"void {name}_spu_func_{a:08X}(spu_context* ctx) {{\n}}\n")


def make_capture(cap_dir, image, pc, load, code, sig):
    ls = bytearray(0x40000); ls[load:load + 16] = sig; ls[load + 16:load + 16 + len(code)] = code
    os.makedirs(cap_dir, exist_ok=True)
    p = os.path.join(cap_dir, f"ls_img{image}_pc{pc:05X}.bin")
    open(p, "wb").write(bytes(ls))
    open(p[:-4] + ".txt", "w").write(f"img {image} pc 0x{pc:05X} lr 0x03DE0\nget ea 0x10000000 lsa 0x2FB80 size 0x10\n")
    return p


class Codecheck(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sr_test_")
        self.spu = os.path.join(self.d, "spu"); self.cap = os.path.join(self.d, "caps")
        self.load = 0x30080
        make_module(self.spu, "mod_7_30080_aaaaaaaa", self.load, CODE, [0x30090, 0x300A0])
        make_capture(self.cap, 7, 0x30090, self.load, CODE, CODE[:16])            # same bytes, function there -> covered
        make_capture(self.cap, 7, 0x300B0, self.load, CODE, CODE[:16])            # same bytes, no function -> not covered
        bad = bytearray(CODE); bad[100] ^= 1
        make_capture(self.cap, 7, 0x300A0, self.load, bytes(bad), CODE[:16])      # 1 byte differs -> not covered
        make_capture(self.cap, 9, 0x30090, self.load, CODE, CODE[:16])            # other image -> no module

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_parse_and_cover_rules(self):
        mods = S.load_modules(self.spu)
        self.assertEqual(len(mods), 1); self.assertEqual(mods[0]["image"], 7); self.assertEqual(mods[0]["load"], self.load)
        self.assertEqual(len(mods[0]["segs"][0][1]), len(CODE)); self.assertEqual(sorted(mods[0]["funcs"]), [0x30090, 0x300A0])
        rows = {r["capture"]: r for r in S.codecheck(mods, S.load_captures(self.cap))}
        self.assertEqual(rows["ls_img7_pc30090.bin"]["covered_by"], "mod_7_30080_aaaaaaaa")
        self.assertIsNone(rows["ls_img7_pc300B0.bin"]["covered_by"])
        r = rows["ls_img7_pc300A0.bin"]; self.assertIsNone(r["covered_by"])
        self.assertEqual(r["modules"][0]["words_equal"], len(CODE) // 4 - 1); self.assertEqual(r["modules"][0]["first_diff"], hex(self.load + 16 + 100))
        self.assertIsNone(rows["ls_img9_pc30090.bin"]["covered_by"]); self.assertEqual(rows["ls_img9_pc30090.bin"]["modules"], [])
        st, why = S.s1_status(list(rows.values()))
        self.assertEqual(st, "warn"); self.assertIn("1/4", why)
        self.assertEqual(S.s1_status([rows["ls_img7_pc30090.bin"]])[0], "green")
        self.assertEqual(S.s1_status([])[0], "warn")

    def test_capture_registers_spec_v2(self):
        p = os.path.join(self.cap, "ls_img7_pc30090.txt")
        with open(p, "a") as f:
            for r in range(128):
                f.write(f"reg {r} {r:08X} 00000000 00000000 00000000\n")
        c = next(c for c in S.load_captures(self.cap) if c["pc"] == 0x30090 and c["image"] == 7)
        self.assertEqual(len(c["regs"]), 2048); self.assertEqual(c["regs"][16 * 5:16 * 5 + 4], bytes.fromhex("00000005"))
        self.assertIsNone(next(c for c in S.load_captures(self.cap) if c["pc"] == 0x300B0)["regs"])

    def test_negatives_static_part(self):
        g = {"title_id": "T", "work_dir": self.d, "spu_replay": {"project_spu": self.spu, "captures": self.cap}}
        rows = S.negatives(g, tc=None)
        got = {r["id"]: r for r in rows}
        for k in ("SN1", "SN2", "SN3", "SN4"):
            self.assertTrue(got[k]["caught"], got[k])
        self.assertFalse(got["RN*"]["caught"])                     # no toolchain: reported, never counted as caught

    def test_compare_states(self):
        ls = bytes(0x40000); regs = bytes(2048)
        a = {"regs": regs, "ls": ls, "chash": 5, "end": 1, "pc": 0x3DE0}
        self.assertTrue(S.compare_states(a, dict(a), ls)["match"])
        b = dict(a); x = bytearray(ls); x[8] = 1; b["ls"] = bytes(x)
        c = S.compare_states(a, b, ls)
        self.assertFalse(c["match"]); self.assertEqual(c["ls_words_equal"], 65535); self.assertEqual(c["touched_words"], 1)
        self.assertEqual(c["pct_touched"], 0.0)
        self.assertFalse(S.compare_states(a, dict(a, chash=6), ls)["match"])
        self.assertFalse(S.compare_states(a, dict(a, end=3), ls)["match"])


class RealReplay(unittest.TestCase):
    """the real harness on real captures, only when both are on disk (built by `hub_spureplay.py check`)."""
    def test_real_match_and_fault(self):
        g = P.get_game("BLJM60313")
        cfg = S.game_cfg(g); tc = S.toolchain(g["work_dir"])
        frozen = sorted(d for d in os.listdir(os.path.join(HERE, "spureplay")) if d.startswith("captures_")) if os.path.isdir(os.path.join(HERE, "spureplay")) else []
        cap_dir = os.path.join(HERE, "spureplay", frozen[-1]) if frozen else cfg["captures"]
        caps = [c for c in S.load_captures(cap_dir) if c["image"] == 444417200 and c["pc"] == 0x33190]
        mods = [m for m in S.load_modules(cfg["project_spu"]) if m["name"] == "mod_444417200_33180_5d2d9c88"]
        if not (tc and caps and mods):
            self.skipTest("real module / capture / toolchain not on this PC")
        exe_dir = [d for d in os.listdir(S.BLD) if d.startswith(mods[0]["name"] + "_")] if os.path.isdir(S.BLD) else []
        if not any(os.path.isfile(os.path.join(S.BLD, d, "spu_replay.exe")) for d in exe_dir):
            self.skipTest("harness not built yet (run hub_spureplay.py check once)")
        r = S.replay(mods[0], caps[0], tc)
        self.assertEqual(r["verdict"], "match", r)
        regs = S.start_regs(caps[0]); regs[3] = regs.get(3, 0) + 0x10
        self.assertIn(S.replay(mods[0], caps[0], tc, regs_b=regs)["verdict"], ("differ", "invalid input"))


class PreflightNegatives(unittest.TestCase):
    setUp = TP.T.setUp
    tearDown = TP.T.tearDown

    def test_every_check_catches_its_fault(self):
        self.g["hidden_objects_title"] = "BLJM60313"
        lp = {"name": "t", "base_bat": "PLAY_TEST.bat", "env": {}}
        r = P.negative_controls(self.g, lp, tmp=tempfile.mkdtemp(prefix="pfneg_", dir=self.d))
        self.assertEqual(r["missed"], [], [x for x in r["rows"] if not x["caught"]])
        self.assertEqual(r["n"], 16)


def _b(st):
    b = {"checks": [{"id": k, "status": v, "title": k, "reason": f"{k} reason SAUD_JOB_BSS_OFF"} for k, v in st.items()]}
    return P.summarize(b)


class NoEndPoint(unittest.TestCase):
    def test_rule_only_fires_on_zero_step_self_lr(self):          # negative control: a real call (lr != pc) is never excused
        self.assertIn("0 instructions", S.no_end_point({"pc": 0x23190, "lr": 0x23190}, {"steps": 0}))
        self.assertEqual(S.no_end_point({"pc": 0x23190, "lr": 0x23400}, {"steps": 0}), "")
        self.assertEqual(S.no_end_point({"pc": 0x23190, "lr": 0x23190}, {"steps": 7}), "")


class HaltPc(unittest.TestCase):
    A = {"end": 3, "pc": 0x32378}

    def test_accepts_only_the_named_instruction(self):                # negative control inside: wrong pc / no message / not a halt
        ok = dict(self.A, pc=0x32354, log="x\n[spu] HALT-ASSERT heqi pc=0x32378 img=1\n")
        self.assertTrue(S.halt_pc_agrees(self.A, ok))
        self.assertFalse(S.halt_pc_agrees(self.A, dict(ok, log="[spu] HALT-ASSERT heqi pc=0x32390 img=1")))
        self.assertFalse(S.halt_pc_agrees(self.A, dict(ok, log="")))
        self.assertFalse(S.halt_pc_agrees(self.A, dict(ok, end=2)))
        self.assertFalse(S.halt_pc_agrees(dict(self.A, end=1), dict(ok, end=1)))


class FixWarn(unittest.TestCase):
    """the fixwarn tool itself: the colour after a step comes ONLY from the re-checked board."""
    rec = {"checks": {"X": {"runner": "liar", "goal": "x"}, "Y": {"runner": "honest"}}}

    def run_fw(self, before, after, runners):
        seq = [_b(before), _b(after)]
        return P.fix_warnings({"title_id": "T"}, None, board=lambda: seq.pop(0), runners=runners, recipes=self.rec)

    def test_claim_is_ignored_when_board_stays_yellow(self):          # negative control for the tool
        r = self.run_fw({"X": "warn", "G": "green"}, {"X": "warn", "G": "green"},
                        {"liar": lambda g, lp, c, ctx: {"did": ["pretend"], "claimed": "green", "blocked_by": []}})
        x = r["warn_checks"][0]
        self.assertEqual((x["before"], x["after"]), ("warn", "warn")); self.assertTrue(x["claim_ignored"])
        self.assertEqual(r["pct_green_before"], 50.0); self.assertEqual(r["pct_green_after"], 50.0)

    def test_green_only_when_recheck_is_green(self):
        r = self.run_fw({"Y": "warn", "G": "green"}, {"Y": "green", "G": "green"},
                        {"honest": lambda g, lp, c, ctx: {"did": ["fixed"], "blocked_by": ["was blocked"]}})
        y = r["warn_checks"][0]
        self.assertEqual(y["after"], "green"); self.assertEqual(y["blocked_by"], []); self.assertFalse(y["claim_ignored"])
        self.assertEqual(r["pct_green_after"], 100.0)

    def test_missing_recipe_and_failing_step_are_reported(self):
        r = self.run_fw({"Z": "warn", "Y": "warn"}, {"Z": "warn", "Y": "warn"},
                        {"honest": lambda g, lp, c, ctx: 1 / 0})
        got = {x["id"]: x for x in r["warn_checks"]}
        self.assertIn("no fix recipe", got["Z"]["blocked_by"][0]); self.assertIn("ZeroDivisionError", got["Y"]["blocked_by"][0])
        self.assertEqual(got["Y"]["after"], "warn")


class FixWarnFixture(unittest.TestCase):
    setUp = TP.T.setUp
    tearDown = TP.T.tearDown

    def test_real_runners_on_invented_game(self):
        lp = {"name": "t", "base_bat": "PLAY_TEST.bat", "env": {}}
        disp = lambda: (3840, 2160, 144)
        phys = lambda t: [{"id": "X-C1", "status": "FIXED by SAUD_JOB_BSS_OFF", "title": "walls"},
                          {"id": "X-T1", "status": "open", "title": "pacing", "what_is_known": "needs a clock cell"}]
        board = lambda: P.offline_board(self.g, lp, display=disp, phys=phys, schema=lambda: {"fields": list("abcdefghij"), "version": "t"},
                                        imgtest=lambda: (True, "ok"), lock_path=self.lock, stale_path=self.stale, spu=False)
        r = P.fix_warnings(self.g, lp, board=board, display=disp, phys=phys, lock_path=self.lock, stale_path=self.stale,
                           recipes=P._rj(P.RECIPES))
        got = {x["id"]: x for x in r["warn_checks"]}
        self.assertEqual(sorted(got), ["L3", "M1", "M2", "P2"])
        self.assertEqual(got["L3"]["evidence"]["missing"], ["SAUD_AUDIO_DRIFT_OFF"]); self.assertEqual(got["L3"]["after"], "warn")
        self.assertIn("FPS_CAP=48", got["M2"]["blocked_by"][0]); self.assertEqual(got["M2"]["evidence"]["even_hz_for_this_cap"][1], 120)
        self.assertIn("X-T1", got["P2"]["blocked_by"][0]); self.assertIn("no fix recipe", got["M1"]["blocked_by"][0])
        self.assertTrue(all(x["after"] == "warn" for x in got.values()))     # nothing turns green without the board


if __name__ == "__main__":
    unittest.main()
