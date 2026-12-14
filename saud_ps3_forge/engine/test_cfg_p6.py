# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative controls for cfg_p6 (P6_SCFLOW, P6_JTSYM). In-memory only; nothing is written anywhere.
#   python -B test_cfg_p6.py
import os, sys, unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "og"))
sys.path.insert(0, HERE)
import overnight_cfg5 as C5   # noqa: E402
import cfg_p4 as P4           # noqa: E402
import cfg_p5 as P5           # noqa: E402
import cfg_p6 as P6           # noqa: E402

TOC = 0x28000
BASE = 0x10000
ABORT = 0x20000
OUT = BASE + 0x400


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def bc(bo, bi, pc, t):
    return 0x40000000 | (bo << 21) | (bi << 16) | ((t - pc) & 0xFFFC)


def setglobals(starts=(BASE,)):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(starts); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(starts)
    C5.NORET.clear()


def mem_of(words, extra=None):
    m = {BASE + 4 * i: w for i, w in enumerate(words)}
    m.update(extra or {})
    return m


LI_R11 = lambda n: 0x39600000 | n           # li r11,n
SC, BLR, NOP = 0x44000002, 0x4E800020, 0x60000000
PRO = [0x7C0802A6, 0xF8010010]              # mflr r0 ; std r0,16(r1)
EPI = [0xE8010010, 0x7C0803A6, BLR]         # ld r0,16(r1) ; mtlr r0 ; blr


class TestScflow(unittest.TestCase):
    def setUp(self):
        setglobals()

    def run_(self, ws):
        m = mem_of(ws)
        return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)

    def test_saud_local_still_ok(self):
        r = self.run_(PRO + [LI_R11(0x8D), SC] + EPI)
        self.assertNotIn("error", r, r)
        self.assertNotIn("p6_scflow", r)

    def across(self):
        # 08 li r11,0x8d ; 0c cmpwi cr1,r9,0 ; 10 bne cr1,EPI ; 14 bne cr6,EPI ; 18 sc ; 1c EPI
        return PRO + [LI_R11(0x8D), 0x2C890000, bc(4, 6, BASE + 0x10, BASE + 0x1C), bc(4, 26, BASE + 0x14, BASE + 0x1C), SC] + EPI

    def test_flow_across_branches(self):
        r = self.run_(self.across())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p6_scflow"], {"0x00010018": 0x8D})

    def paths(self, second):
        # 08 cmpwi r3,0 ; 0c beq 18 ; 10 li r11,0x66 ; 14 b 1c ; 18 li r11,second ; 1c..28 nop x4 ; 2c sc ; 30 EPI
        return PRO + [0x2C030000, bc(12, 2, BASE + 0x0C, BASE + 0x18), LI_R11(0x66), b(BASE + 0x14, BASE + 0x1C),
                      LI_R11(second), NOP, NOP, NOP, NOP, SC] + EPI

    def test_two_paths_same_constant(self):
        r = self.run_(self.paths(0x66))
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p6_scflow"], {"0x0001002C": 0x66})

    def test_two_paths_different_constant_rejected(self):
        r = self.run_(self.paths(0x68))
        self.assertIn("P6_SCFLOW", r.get("error", ""))

    def test_call_clobbers_r11(self):
        # 08 li r11,0x66 ; 0c bl X ; 10..18 nop x3 ; 1c sc ; EPI
        r = self.run_(PRO + [LI_R11(0x66), b(BASE + 0x0C, 0x20000, link=True), NOP, NOP, NOP, SC] + EPI)
        self.assertIn("P6_SCFLOW", r.get("error", ""))

    def test_other_write_kills(self):
        # 08 li r11,0x66 ; 0c cmpwi ; 10 beq 18 ; 14 addi r11,r3,1 ; 18..20 nop x3 ; 24 sc ; EPI
        r = self.run_(PRO + [LI_R11(0x66), 0x2C030000, bc(12, 2, BASE + 0x10, BASE + 0x18), 0x39630001, NOP, NOP, NOP, SC] + EPI)
        self.assertIn("P6_SCFLOW", r.get("error", ""))

    def ext(self):
        # 08 li r11,0x66 ; 0c cmpwi ; 10 beq 18 ; 14 nop ; 18 nop ; 1c sc ; EPI
        return PRO + [LI_R11(0x66), 0x2C030000, bc(12, 2, BASE + 0x10, BASE + 0x18), NOP, NOP, SC] + EPI

    def test_external_entry_kills(self):
        r = self.run_(self.ext())
        self.assertNotIn("error", r, r)                 # control: passes without the outside branch
        P4.GBR[BASE + 0x1C] = {0x30000}                 # someone outside jumps straight to the sc
        r = self.run_(self.ext())
        self.assertIn("P6_SCFLOW", r.get("error", ""))

    def test_switch_off(self):
        C5._P6_SCFLOW_ON[0] = False
        try:
            r = self.run_(self.across())
            self.assertEqual(r.get("error"), "sc without li r11,N right before")
        finally:
            C5._P6_SCFLOW_ON[0] = True


# ---- jump tables: TOC slot (TOC + TBL_OFF) holds the table address
TBL_OFF = -0x5B38


def jt_mem(code, ncases, tbl_at=None, slot_val=None, extra=None):
    m = mem_of(code)
    end = BASE + 4 * len(code)
    tbl = tbl_at if tbl_at is not None else end
    m[(TOC + TBL_OFF) & 0xFFFFFFFF] = slot_val if slot_val is not None else tbl
    for k in range(ncases):
        m[tbl + 4 * k] = ((BASE + 4 * (k % 2)) - tbl) & 0xFFFFFFFF
    m.update(extra or {})
    return m, end


LWZ_R11_TOC = 0x81620000 | (TBL_OFF & 0xFFFF)        # lwz r11,TBL_OFF(r2)
TAIL = [0x7C09582E, 0x7C0007B4, 0x7C005A14, 0x7C0903A6, 0x4E800420]   # lwzx r0,r9,r11 ; extsw ; add r0,r0,r11 ; mtctr ; bctr


class TestJtsym(unittest.TestCase):
    def setUp(self):
        setglobals()

    def jt(self, code, ncases=13, **kw):
        m, end = jt_mem(code, ncases, **kw)
        pc = BASE + 4 * (len(code) - 1)
        ws_at = lambda p: m.get(p) if BASE <= p < end else None
        return P6.jt_sym(ws_at, pc, m.get, TOC)

    # guard over a no-return call (0x00712000 family):
    #  00 clrlwi r0,r30,28 ; 04 cmplwi cr7,r0,12 ; 08 ble cr7,L ; 0c bl ABORT ; 10 nop ; L=14 lwz r11 ; 18 rlwinm r9,r0,2,26,29 ; TAIL
    def noret_code(self):
        return [0x57C0073E, 0x2B80000C, bc(4, 29, BASE + 8, BASE + 0x14), b(BASE + 12, ABORT, link=True), NOP,
                LWZ_R11_TOC, 0x540916BA] + TAIL

    def test_noret_landing(self):
        C5.NORET.add(ABORT)
        j = self.jt(self.noret_code())
        self.assertIsInstance(j, dict, j)
        self.assertEqual(j["n"], 13)
        self.assertEqual(j["p6_segs"], [(BASE, BASE + 8), (BASE + 0x14, BASE + 0x2C)])

    def test_noret_landing_needs_proven_noreturn(self):
        self.assertIsInstance(self.jt(self.noret_code()), str)   # ABORT not proven no-return: L reachable by fall-through

    def test_second_branch_source_rejected(self):
        C5.NORET.add(ABORT)
        P4.GBR[BASE + 0x14] = {BASE + 8, 0x30000}
        self.assertIsInstance(self.jt(self.noret_code()), str)

    def test_index_rewritten_rejected(self):
        C5.NORET.add(ABORT)
        c = self.noret_code(); c[5:5] = [0x38000063]       # li r0,99 at L (ble still lands at BASE+0x14)
        self.assertIsInstance(self.jt(c), str)

    def test_bound_tightened_only_by_mask_rejected(self):
        C5.NORET.add(ABORT)
        c = self.noret_code(); c[1] = 0x2B80000F            # cmplwi 15 == mask 15: the compare adds nothing
        self.assertEqual(self.jt(c), "jts: no compare bounds the index")

    # prologue between compare and bound (0x00317974 family):
    #  00 cmplwi cr7,r3,5 ; 04 mflr r0 ; 08 stdu r1,-0xc0(r1) ; 0c std r0,0xd0(r1) ; 10 bgt cr7,OUT ; 14 rldic r6,r3,2,30 ;
    #  18 lwz r9,d(r2) ; 1c lwzx r5,r6,r9 ; 20 extsw r4,r5 ; 24 add r3,r4,r9 ; 28 mtctr r3 ; 2c bctr
    def pro_code(self):
        return [0x2B830005, 0x7C0802A6, 0xF821FF41, 0xF80100D0, bc(12, 29, BASE + 0x10, OUT), 0x78661788,
                0x81220000 | (TBL_OFF & 0xFFFF), 0x7CA6482E, 0x7CA407B4, 0x7C644A14, 0x7C6903A6, 0x4E800420]

    def test_prologue(self):
        j = self.jt(self.pro_code(), ncases=6)
        self.assertIsInstance(j, dict, j)
        self.assertEqual(j["n"], 6)

    def test_prologue_wrong_cr_rejected(self):
        c = self.pro_code(); c[4] = bc(12, 25, BASE + 0x10, OUT)     # bgt cr6: not the compared field
        self.assertIsInstance(self.jt(c, ncases=6), str)

    def test_record_form_between_rejected(self):
        c = self.pro_code()
        c[0] = 0x28030005                                            # cmplwi cr0,r3,5
        c[3] = 0x7C001B79                                            # or. r0,r0,r3 (rewrites CR0)
        c[4] = bc(12, 1, BASE + 0x10, OUT)                           # bgt cr0
        self.assertIsInstance(self.jt(c, ncases=6), str)
        c[3] = 0x7C001B78                                            # control: or r0,r0,r3 (no record) is fine
        self.assertIsInstance(self.jt(c, ncases=6), dict)

    def test_signed_compare_unknown_sign_rejected(self):
        c = self.pro_code(); c[0] = 0x2F830005                       # cmpwi cr7,r3,5 : r3 may be negative
        self.assertIsInstance(self.jt(c, ncases=6), str)

    def test_sldi_of_64bit_value_rejected(self):
        c = self.pro_code(); c[5] = 0x78661764                       # sldi r6,r3,2 : upper 32 bits of r3 unknown
        self.assertIsInstance(self.jt(c, ncases=6), str)

    def test_branch_target_inside_stops_region(self):
        c = self.pro_code()
        P4.GBR[BASE + 0x14] = {0x30000}                              # entry into the middle (after the bound)
        self.assertIsInstance(self.jt(c, ncases=6), str)

    # 8-bit compare on clrlwi, index via clrldi + sldi (0x00409CF0 family)
    def test_clrlwi_clrldi_same_value(self):
        c = [0x5554063E, 0x2B140006, 0x7D191B78, bc(12, 25, BASE + 12, OUT), 0x794F0620,
             LWZ_R11_TOC, 0x79E01764, 0x7D0B002E, 0x7D0907B4, 0x7D495A14, 0x7D4903A6, 0x4E800420]
        j = self.jt(c, ncases=7)
        self.assertIsInstance(j, dict, j)
        self.assertEqual(j["n"], 7)
        c2 = list(c); c2[4] = 0x794F0020                             # clrldi r15,r10,32: wider than the compared byte
        self.assertIsInstance(self.jt(c2, ncases=7), str)

    # two-level TOC (gcc -mminimal-toc)
    def test_toc2(self):
        mt = 0x40000
        c = [0x83C20000 | (TBL_OFF & 0xFFFF), 0x80040000, 0x2B800007, bc(12, 29, BASE + 12, OUT), 0x813E8000,
             0x78001788, 0x7C09002E, 0x7C0007B4, 0x7C004A14, 0x7C0903A6, 0x4E800420]
        end = BASE + 4 * len(c)
        j = self.jt(c, ncases=8, slot_val=mt, extra={mt - 0x8000: end}, tbl_at=end)
        self.assertIsInstance(j, dict, j)
        self.assertTrue(j["p6_toc2"])
        self.assertEqual(j["n"], 8)
        c2 = list(c); c2[4] = 0x813E0000 | 0x7FFC                    # lwz r9,0x7ffc(r30): other slot -> other value
        j2 = self.jt(c2, ncases=8, slot_val=mt, extra={mt - 0x8000: end}, tbl_at=end)
        self.assertIsInstance(j2, str)                                # slot unreadable -> no constant base


class TestFullAnalyse(unittest.TestCase):
    """the whole analyser with a P6 table: guard over no-return, table, two targets."""
    def setUp(self):
        setglobals()
        C5.NORET.add(ABORT)

    def code(self, entries):
        c = [0x5460073E, 0x2B800002, bc(4, 29, BASE + 8, BASE + 0x14), b(BASE + 12, ABORT, link=True), NOP,
             LWZ_R11_TOC, 0x540916BA] + TAIL                      # 00..2c (bctr at 0x2c)
        tbl = BASE + 0x30
        m = mem_of(c)
        m[(TOC + TBL_OFF) & 0xFFFFFFFF] = tbl
        for k, t in enumerate(entries):
            m[tbl + 4 * k] = (t - tbl) & 0xFFFFFFFF
        m[BASE + 0x3C] = 0x38600001                                # li r3,1
        m[BASE + 0x40] = BLR
        return m

    def test_positive(self):
        m = self.code([BASE + 0x3C, BASE + 0x40, BASE + 0x40])
        r = P4.analyse(BASE, m.get, BASE + 0x44, TOC)
        self.assertNotIn("error", r, r)
        self.assertEqual([j.get("p6") for j in r["jts"]], ["jtsym"])
        self.assertEqual(r["cases"], 3)

    def test_table_target_on_landing_rejected(self):
        m = self.code([BASE + 0x3C, BASE + 0x40, BASE + 0x14])     # a case jumps back onto L
        r = P4.analyse(BASE, m.get, BASE + 0x44, TOC)
        self.assertIn("segment start", r.get("error", ""))

    def test_table_target_inside_first_segment_rejected(self):
        m = self.code([BASE + 0x3C, BASE + 0x40, BASE + 0x04])     # a case jumps onto the compare
        r = P4.analyse(BASE, m.get, BASE + 0x44, TOC)
        self.assertIn("inside the region", r.get("error", ""))

    def test_rule_switch_off(self):
        P6.ALLOW_JTSYM = False
        try:
            m = self.code([BASE + 0x3C, BASE + 0x40, BASE + 0x40])
            r = P4.analyse(BASE, m.get, BASE + 0x44, TOC)
            self.assertIn("error", r)
        finally:
            P6.ALLOW_JTSYM = True


if __name__ == "__main__":
    unittest.main(verbosity=2)
