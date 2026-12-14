# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative / mutation controls for cfg_p12 (P12_TRAP, P12_TS3, P12_VALLOCA, section reader). In-memory only;
# reads the side ELF copy read-only; writes nothing.
#   python -B test_cfg_p12.py
import os, sys, unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "og"))
sys.path.insert(0, HERE)
import overnight_cfg5 as C5   # noqa: E402
import cfg_p4 as P4           # noqa: E402
import cfg_p5 as P5           # noqa: E402
import cfg_p6 as P6           # noqa: E402
import cfg_p7 as P7           # noqa: E402
import cfg_p8 as P8           # noqa: E402
import cfg_p9 as P9           # noqa: E402
import cfg_p10 as P10         # noqa: E402
import cfg_p12 as P12         # noqa: E402

TOC = 0x28000
BASE = 0x10000
CALLEE = 0x20000
NOP, BLR, TRAP = 0x60000000, 0x4E800020, 0x7FE00008
ELF = os.environ.get("SAUD_ELF", "")   # your own decrypted EBOOT.elf; the real-ELF checks are skipped without it


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def setglobals(gbr=()):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update([BASE]); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update([BASE])
    for t in gbr:
        P4.GBR[t] = {0x90000}
    C5.NORET.clear()
    P9.install([(BASE, BASE + 0x1000, TOC, "yellow")], set())


def run_(ws):
    m = {BASE + 4 * i: w for i, w in enumerate(ws)}
    return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)


def flags(trap=False, ts3=False, va=False, alloca=True):
    C5._P12_TRAP_ON[0] = trap
    C5._P12_TS3_ON[0] = ts3
    C5._P12_VALLOCA_ON[0] = va
    C5._P12_PTRCHK_ON[0] = va
    C5._P7_ALLOCA_ON[0] = alloca


def assert_body():                          # assert call then trap (the 0x006C3D40 shape)
    return [0x7C0802A6,                     # 00 mflr r0
            0xF8010010,                     # 04 std r0,16(r1)
            0xF821FFC1,                     # 08 stdu r1,-64(r1)
            b(BASE + 0x0C, CALLEE, True),   # 0c bl CALLEE (returns)
            NOP,                            # 10 nop
            TRAP]                           # 14 trap


def ts3_body(between=None):
    mid = between if between is not None else [0x7C0903A6, 0xE8850000, 0xE8A50008, 0xE8C50010, 0xE8E50018]
    return ([0x7C0802A6, 0xF8010010, 0xF821FF91,    # mflr r0 ; std r0,16(r1) ; stdu r1,-112(r1)
             0x80030000,                            # lwz r0,0(r3)
             0xF8410028] + mid +                    # std r2,40(r1) ; <between>
            [0x80430004,                            # lwz r2,4(r3)
             0x4E800421,                            # bctrl
             0xE8410028,                            # ld r2,40(r1)
             0xE8010080, 0x7C0803A6, 0x38210070, BLR])   # ld r0,128(r1) ; mtlr r0 ; addi r1,r1,112 ; blr


def va_body(neg=0x7C0000D0, sldi=0x7800F824, rld=0x78000EE6, stdux=0x7D61016A, extra=None):
    ws = [0x7C0802A6,                       # 00 mflr r0
          0xF821FF31,                       # 04 stdu r1,-208(r1)
          0xE9610000,                       # 08 ld r11,0(r1)      (exact back chain)
          0xF80100E0,                       # 0c std r0,224(r1)    (LR to entry+16)
          0x3805001E,                       # 10 addi r0,r5,30
          sldi,                             # 14 sldi r0,r0,31
          rld,                              # 18 rldicr r0,r0,33,59
          neg,                              # 1c neg r0,r0
          stdux,                            # 20 stdux r11,r1,r0
          b(BASE + 0x24, CALLEE, True),     # 24 bl CALLEE
          NOP,                              # 28 nop
          0xE9610000,                       # 2c ld r11,0(r1)      (back chain again)
          0xE80B0010,                       # 30 ld r0,16(r11)
          0x7C0803A6,                       # 34 mtlr r0
          0x7D615B78,                       # 38 mr r1,r11
          BLR]                              # 3c blr
    if extra:
        for k, v in extra.items():
            ws[k // 4] = v
    return ws


class Trap(unittest.TestCase):
    def setUp(self):
        setglobals(); flags(trap=True)

    def tearDown(self):
        flags()

    def test_trap_ends_path(self):
        r = run_(assert_body())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p12_traps"], ["0x%08X" % (BASE + 0x14)])
        self.assertEqual(r["end"], BASE + 0x18)

    def test_flow_helper_agrees(self):                    # P8 _cfg (used by P8 / P9 flows) walks the same words
        ws = assert_body()
        m = {BASE + 4 * i: w for i, w in enumerate(ws)}
        r = run_(ws)
        succ = P8._cfg(BASE, m.get, BASE + 4 * len(ws), r)
        self.assertIsInstance(succ, dict, succ)
        self.assertEqual(succ[BASE + 0x14], [])
        self.assertEqual(len(succ), r["words"])

    def test_off_leaves_body(self):
        flags(trap=False)
        r = run_(assert_body())
        self.assertIn("path leaves the map body", r.get("error", ""))

    def test_other_trap_word_not_accepted(self):
        ws = assert_body(); ws[-1] = 0x7FE00010          # tw 31,r0,r0 with another RB: not the exact word
        r = run_(ws)
        self.assertIn("error", r)

    def test_trap_tail_left_to_runner(self):
        ws = assert_body() + [0x38600001, BLR]            # li r3,1 ; blr after the trap: outside the reachable end
        r = run_(ws)
        self.assertNotIn("error", r, r)
        self.assertEqual(r["end"], BASE + 0x18)           # the runner's padding-only tail check refuses the 2 words

    def test_trap_mid_body_unreached_word_refused(self):
        ws = [0x7C0802A6, 0xF8010010, 0xF821FFC1,         # 00 mflr ; 04 std r0,16(r1) ; 08 stdu r1,-64(r1)
              0x2F830000,                                 # 0c cmpwi cr7,r3,0
              0x419E0014,                                 # 10 beq cr7,+0x14 -> 0x24
              b(BASE + 0x14, CALLEE, True), NOP, TRAP,    # 14 bl ; 18 nop ; 1c trap
              0x38600001,                                 # 20 li r3,1   (never reached)
              0xE8010050, 0x7C0803A6, 0x38210040, BLR]    # 24 ld r0,80(r1) ; mtlr ; addi r1,r1,64 ; blr
        r = run_(ws)
        self.assertIn("unreached non-padding word", r.get("error", ""))
        ws[8] = NOP
        r = run_(ws)
        self.assertNotIn("error", r, r)

    def test_trap_then_padding_ok(self):
        r = run_(assert_body() + [NOP])
        self.assertNotIn("error", r, r)
        self.assertEqual(r["end"], BASE + 0x18)


class TS3(unittest.TestCase):
    def setUp(self):
        setglobals(); flags(ts3=True)

    def tearDown(self):
        flags()

    def ws_at(self, ws):
        m = {BASE + 4 * i: w for i, w in enumerate(ws)}
        return m.get

    def test_helper_finds_std(self):
        ws = ts3_body()
        self.assertEqual(P12.ts3(self.ws_at(ws), BASE + 4 * 10), BASE + 0x10)

    def test_analysis_records_switch(self):
        r = run_(ts3_body())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p12_ts3"], ["0x%08X:0x%08X" % (BASE + 0x10, BASE + 0x28)])

    def test_r2_write_between_refused(self):
        ws = ts3_body([0x7C0903A6, 0x7C621B78, 0xE8A50008])     # mr r2,r3 between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 8))

    def test_r1_write_between_refused(self):
        ws = ts3_body([0x7C0903A6, 0x38210010, 0xE8A50008])     # addi r1,r1,16 between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 8))

    def test_slot_store_between_refused(self):
        ws = ts3_body([0x7C0903A6, 0xF8610028, 0xE8A50008])     # std r3,40(r1) between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 8))
        ws = ts3_body([0x7C0903A6, 0x9061002C, 0xE8A50008])     # stw r3,44(r1) between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 8))

    def test_indexed_r1_store_refused(self):
        ws = ts3_body([0x7C0903A6, 0x7C61212A, 0xE8A50008])     # stdx r3,r1,r4 between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 8))

    def test_window_limit(self):
        ws = ts3_body([0x7C0903A6] + [0xE8A50008] * 16)          # 17 words between
        self.assertIsNone(P12.ts3(self.ws_at(ws), BASE + 4 * 22))

    def test_branch_target_in_window_refused(self):
        setglobals(gbr=[BASE + 0x18])
        r = run_(ts3_body())
        self.assertIn("P12_TS3: branch target", r.get("error", ""))


class VAlloca(unittest.TestCase):
    def setUp(self):
        setglobals(); flags(va=True)

    def tearDown(self):
        flags()

    def test_idiom_ok(self):
        r = run_(va_body())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p12_valloca"], ["0x%08X" % (BASE + 0x20)])

    def test_off_unsupported(self):
        flags(va=False)
        r = run_(va_body())
        self.assertIn("unsupported write to r1", r.get("error", ""))

    def test_needs_p7_alloca(self):
        flags(va=True, alloca=False)
        r = run_(va_body())
        self.assertIn("error", r)

    def test_not_neg(self):
        r = run_(va_body(neg=0x3800FFF0))                       # li r0,-16 (not the idiom)
        self.assertIn("not set by neg", r.get("error", ""))

    def test_wrong_shift_pair(self):
        r = run_(va_body(sldi=0x7800F064))                      # sldi r0,r0,30 with rldicr 33
        self.assertIn("not the bounded idiom", r.get("error", ""))

    def test_low_bits_not_cleared(self):
        r = run_(va_body(rld=0x78000EEA))                       # rldicr r0,r0,33,61? (me > 59)
        self.assertIn("error", r)

    def test_branch_target_between(self):
        setglobals(gbr=[BASE + 0x1C])
        r = run_(va_body())
        self.assertIn("branch target", r.get("error", ""))

    def test_rs_not_back_chain(self):
        r = run_(va_body(stdux=0x7D81016A))                     # stdux r12,r1,r0 (r12 unknown)
        self.assertIn("not the exact back chain", r.get("error", ""))

    def test_r1_store_after_refused(self):
        r = run_(va_body(extra={0x28: 0xF8610070}))             # std r3,112(r1) after the alloca
        self.assertIn("outside the alloca block", r.get("error", ""))

    def test_exit_must_restore(self):
        r = run_(va_body(extra={0x38: NOP}))                    # no mr r1,r11: return with r1 inside the block
        self.assertIn("error", r)


def run_with(ws, extra):
    m = {BASE + 4 * i: w for i, w in enumerate(ws)}
    m.update(extra)
    return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)


def two_stdux_body(copy=0x7D695B78):       # the 0x006A15E8 shape: second stdux stores a COPY of the back chain
    return [0x7C0802A6, 0xF821FF31, 0xE9610000, 0xF80100E0,   # mflr r0; stdu r1,-208(r1); ld r11,0(r1); std r0,224(r1)
            copy,                                              # 10 mr r9,r11
            0x3805001E, 0x7800F824, 0x78000EE6, 0x7C0000D0,   # 14 addi r0,r5,30; sldi; rldicr 33,59; neg r0,r0
            0x7D61016A,                                        # 24 stdux r11,r1,r0
            0x7D21016A,                                        # 28 stdux r9,r1,r0
            0xE9610000, 0xE80B0010, 0x7C0803A6, 0x7D615B78, BLR]   # ld r11,0(r1); ld r0,16(r11); mtlr; mr r1,r11; blr


def leaf_body():                            # the 0x006A9448 shape: r29 reused across bl memset
    return [0x7C0802A6, 0xF821FF31, 0xF80100E0,               # 00 mflr r0; stdu r1,-208(r1); std r0,224(r1)
            0xE8010000,                                        # 0c ld r0,0(r1)
            0x3BA5001E, 0x7BBDF824, 0x7BBD0EE6, 0x7FBD00D0,   # 10 addi r29,r5,30; sldi; rldicr; neg r29,r29
            0x7C01E96A,                                        # 20 stdux r0,r1,r29
            b(BASE + 0x24, CALLEE, True), NOP,                 # 24 bl CALLEE ; 28 nop
            0xE8010000,                                        # 2c ld r0,0(r1)
            0x7C01E96A,                                        # 30 stdux r0,r1,r29
            0xE9610000, 0xE80B0010, 0x7C0803A6, 0x7D615B78, BLR]   # ld r11,0(r1); ld r0,16(r11); mtlr; mr r1,r11; blr


def leaf_at(ws):
    return {CALLEE + 4 * i: w for i, w in enumerate(ws)}


class Run3(unittest.TestCase):
    def setUp(self):
        setglobals(); flags(va=True)
        C5._P12_MRCOPY_ON[0] = True
        C5._P12_LEAFKEEP_ON[0] = True
        C5._P12_GREEN_LIM.clear()
        C5._P12_GREEN_LIM[CALLEE] = CALLEE + 8

    def tearDown(self):
        flags()
        C5._P12_MRCOPY_ON[0] = False
        C5._P12_LEAFKEEP_ON[0] = False
        C5._P12_GREEN_LIM.clear()

    def test_mrcopy_second_stdux_ok(self):
        r = run_(two_stdux_body())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p12_valloca"], ["0x%08X" % (BASE + 0x24), "0x%08X" % (BASE + 0x28)])
        self.assertEqual(r["p12_mrcopy"], ["0x%08X" % (BASE + 0x10)])

    def test_mrcopy_off_refused(self):
        C5._P12_MRCOPY_ON[0] = False
        r = run_(two_stdux_body())
        self.assertIn("not the exact back chain at 0x%08X" % (BASE + 0x28), r.get("error", ""))

    def test_mrcopy_of_unknown_register_refused(self):
        r = run_(two_stdux_body(copy=0x7D896378))              # mr r9,r12 (r12 unknown)
        self.assertIn("not the exact back chain", r.get("error", ""))

    def test_leafkeep_ok(self):
        r = run_with(leaf_body(), leaf_at([0x38600000, BLR]))  # li r3,0 ; blr
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p12_leafkeep"], ["0x%08X" % (BASE + 0x24)])
        self.assertEqual(len(r["p12_valloca"]), 2)

    def test_leafkeep_off_refused(self):
        C5._P12_LEAFKEEP_ON[0] = False
        r = run_with(leaf_body(), leaf_at([0x38600000, BLR]))
        self.assertIn("branch before the writer of r29", r.get("error", ""))

    def test_leaf_writes_reg_refused(self):
        r = run_with(leaf_body(), leaf_at([0x3BA00000, BLR]))  # li r29,0
        self.assertIn("writes r29", r.get("error", ""))

    def test_leaf_not_green_refused(self):
        C5._P12_GREEN_LIM.clear()
        r = run_with(leaf_body(), leaf_at([0x38600000, BLR]))
        self.assertIn("is not a green row", r.get("error", ""))

    def test_leaf_makes_call_refused(self):
        C5._P12_GREEN_LIM[CALLEE] = CALLEE + 12
        r = run_with(leaf_body(), leaf_at([b(CALLEE, BASE, True), NOP, BLR]))
        self.assertIn("makes a call", r.get("error", ""))

    def test_leaf_writes_lr_refused(self):
        r = run_with(leaf_body(), leaf_at([0x7C0803A6, BLR]))  # mtlr r0
        self.assertIn("writes LR", r.get("error", ""))

    def test_leaf_branches_out_refused(self):
        r = run_with(leaf_body(), leaf_at([b(CALLEE, BASE + 0x2C), BLR]))
        self.assertIn("branches out", r.get("error", ""))

    def test_leaf_must_end_in_blr(self):
        r = run_with(leaf_body(), leaf_at([BLR, 0x38600000]))
        self.assertIn("does not end in blr", r.get("error", ""))

    def test_leaf_lmw_over_reg_refused(self):
        r = run_with(leaf_body(), leaf_at([0xBB810000, BLR]))  # lmw r28,0(r1): writes r28..r31
        self.assertIn("writes r29", r.get("error", ""))

    def test_std_through_r1_pointer_after_alloca_refused(self):
        r = run_(va_body(extra={0x24: 0x39210070, 0x28: 0xF8690000}))   # addi r9,r1,112 ; std r3,0(r9)
        self.assertIn("store through an r1 pointer made after an alloca", r.get("error", ""))

    def test_stw_through_r1_pointer_after_alloca_refused(self):
        r = run_(va_body(extra={0x24: 0x39210070, 0x28: 0x90690000}))   # addi r9,r1,112 ; stw r3,0(r9)
        self.assertIn("store through an r1 pointer made after an alloca", r.get("error", ""))

    def test_ptrchk_off_leaves_store_to_saud_rule(self):        # audit switch: run-2 behaviour
        C5._P12_PTRCHK_ON[0] = False
        r = run_(va_body(extra={0x24: 0x39210070, 0x28: 0xF8690000}))
        self.assertNotIn("store through an r1 pointer", r.get("error", ""))

    def test_store_through_frame_pointer_before_alloca_ok(self):
        ws = va_body()
        ws[2:2] = [0x7C3F0B78]                                 # mr r31,r1 (frame pointer, entry frame)
        ws[10:10] = [0xF87F0070]                               # std r3,112(r31) after the alloca: own frame, allowed
        r = run_with(ws, {})
        self.assertNotIn("error", r, r)


class Sections(unittest.TestCase):
    @unittest.skipUnless(ELF and os.path.exists(ELF), "needs your own decrypted EBOOT.elf (env SAUD_ELF); skipped")
    def test_real_elf(self):
        with open(ELF, "rb") as f:
            secs = P12.sections(f.read())
        self.assertTrue(any(s == 0x0077AF2C and e == 0x0077CD38 and not fl & 4 for s, e, fl, t, i in secs))
        self.assertTrue(P12.exec_section_of(secs, 0x00010280))
        self.assertFalse(P12.exec_section_of(secs, 0x0077B000))
        self.assertFalse(P12.exec_section_of(secs, 0x007C9C3C))
        self.assertIsNone(P12.exec_section_of(secs, 0x00000004))


class PatchText(unittest.TestCase):
    def test_each_anchor_once(self):
        for k, v in P12.PATCH_TEXT.items():
            self.assertEqual(P12._src.count(v["new"]), 1, k)


if __name__ == "__main__":
    unittest.main(verbosity=1)
