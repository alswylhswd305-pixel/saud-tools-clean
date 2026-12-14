# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative controls for cfg_p9 (P9_IDX, P9_ARGZX). In-memory only; nothing is written anywhere.
#   python -B test_cfg_p9.py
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

TOC = 0x28000
BASE = 0x10000
CALLEE = 0x20000
CALLER = 0x30000
CALLER2 = 0x31000
TBL_OFF = -0x5B38
NOP, BLR = 0x60000000, 0x4E800020
TAIL = [0x7C09002E, 0x7C0007B4, 0x7C004A14, 0x7C0903A6, 0x4E800420]   # lwzx r0,r9,r0 ; extsw ; add r0,r0,r9 ; mtctr ; bctr
EPI = [0x38210040, 0xE8010010, 0x7C0803A6, BLR]                       # addi r1,r1,64 ; ld r0,16(r1) ; mtlr r0 ; blr
PRO = [0x7C0802A6, 0xF8010010, 0xF821FFC1]                            # mflr r0 ; std r0,16(r1) ; stdu r1,-64(r1)


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def bc(bo, bi, pc, t):
    return 0x40000000 | (bo << 21) | (bi << 16) | ((t - pc) & 0xFFFC)


def lwz(rt, ra, d):
    return 0x80000000 | (rt << 21) | (ra << 16) | (d & 0xFFFF)


def lbz(rt, ra, d):
    return 0x88000000 | (rt << 21) | (ra << 16) | (d & 0xFFFF)


def ld(rt, ra, d):
    return 0xE8000000 | (rt << 21) | (ra << 16) | (d & 0xFFFC)


def addi(rt, ra, v):
    return 0x38000000 | (rt << 21) | (ra << 16) | (v & 0xFFFF)


def mr(ra, rs):
    return 0x7C000378 | (rs << 21) | (ra << 16) | (rs << 11)


def rlwinm(ra, rs, sh, mb, me):
    return 0x54000000 | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def rld(ra, rs, sh, m, xo):
    return 0x78000000 | (rs << 21) | (ra << 16) | ((sh & 31) << 11) | ((m & 31) << 6) | ((m >> 5) << 5) | (xo << 2) | ((sh >> 5) << 1)


def cmplwi(crf, ra, v):
    return 0x28000000 | (crf << 23) | (ra << 16) | v


def setglobals(opd=(BASE,)):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update([BASE, CALLEE, CALLER, CALLER2])
    P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(opd)
    C5.NORET.clear()
    P9.install([], set())


def image(words, extra, at=BASE):
    m = {at + 4 * i: w for i, w in enumerate(words) if w is not None}
    m.update(extra)
    return m


def table(extra, tbl, n, to):
    extra[(TOC + TBL_OFF) & 0xFFFFFFFF] = tbl
    for k in range(n):
        extra[tbl + 4 * k] = (to - tbl) & 0xFFFFFFFF


class Flags(unittest.TestCase):
    def setUp(self):
        setglobals()
        self.sv = (P8.ALLOW_JTNV, P8.ALLOW_JTMULTI, P9.ALLOW_IDX, P9.ALLOW_ARGZX)
        P8.ALLOW_JTNV = P8.ALLOW_JTMULTI = P9.ALLOW_IDX = P9.ALLOW_ARGZX = True

    def tearDown(self):
        P8.ALLOW_JTNV, P8.ALLOW_JTMULTI, P9.ALLOW_IDX, P9.ALLOW_ARGZX = self.sv


# ---- P9_IDX: 0x00409CF0 shape. Two masks of the same 64-bit source: r20 = clrlwi r10,24 (compared) and
#      r15 = clrldi r10,56 (index), then a call (r15 / r20 survive), then the bound compare on r20 and the index r15.
def idx_body(mut=None):
    ws = PRO + [ld(10, 3, 0),                      # 0c ld r10,0(r3)       (64-bit source)
                rlwinm(20, 10, 0, 24, 31),         # 10 clrlwi r20,r10,24
                rld(15, 10, 0, 56, 0),             # 14 clrldi r15,r10,56
                NOP,                               # 18 (slot)
                b(BASE + 0x1C, CALLEE, True),      # 1c bl CALLEE
                0xE8410028,                        # 20 ld r2,40(r1)       <- read path start
                cmplwi(7, 20, 2),                  # 24 cmplwi cr7,r20,2
                bc(12, 29, BASE + 0x28, BASE + 0x54),   # 28 bgt cr7,EXIT
                lwz(9, 2, TBL_OFF),                # 2c lwz r9,TBL_OFF(r2)
                rld(0, 15, 2, 61, 1)] + TAIL + \
        [None, None, None] + EPI                   # 30 sldi r0,r15,2 ; 34..44 tail ; 48 table ; 54 EXIT
    for k, v in (mut or {}).items():
        ws[k // 4] = v
    extra = {CALLEE: BLR}
    table(extra, BASE + 0x48, 3, BASE + 0x54)
    return ws, extra


def run(ws, extra, at=BASE):
    m = image(ws, extra, at)
    return P4.analyse(at, m.get, at + 4 * len(ws), TOC)


class TestIdx(Flags):
    def test_positive(self):
        r = run(*idx_body())
        self.assertNotIn("error", r, r.get("error"))
        j = r["jts"][0]
        self.assertEqual((j["p9"], j["n"], j["p8"]), ("idx", 3, "jtsym8"))
        self.assertEqual(j["p9_facts"], {"0x00010020": {"zx": "r20", "eq": "r15"}})
        self.assertNotIn("p9_argzx", r)

    def test_off_rejects(self):
        P9.ALLOW_IDX = False
        r = run(*idx_body())
        self.assertIn("jt8: no compare bounds the index (path from 0x00010020)", r["error"])

    def test_other_source(self):
        r = run(*idx_body({0x14: rld(15, 11, 0, 56, 0)}))           # r15 = clrldi r11,56
        self.assertEqual(r["error"], "jt9: r15 is not r20 on every path to 0x00010020")

    def test_source_rewritten_between(self):
        ws, ex = idx_body()
        ws[0x14 // 4], ws[0x18 // 4] = addi(10, 10, 1), rld(15, 10, 0, 56, 0)   # r10 changes between the masks
        r = run(ws, ex)
        self.assertEqual(r["error"], "jt9: r15 is not r20 on every path to 0x00010020")

    def test_mr_copy(self):
        r = run(*idx_body({0x14: mr(15, 20)}))                      # r15 = mr r20: same value
        self.assertNotIn("error", r, r.get("error"))
        self.assertEqual(r["jts"][0]["p9_facts"], {"0x00010020": {"zx": "r20", "eq": "r15"}})

    def test_not_zero_extended(self):
        r = run(*idx_body({0x10: ld(20, 3, 8), 0x14: mr(15, 20)}))  # r20 = ld (64-bit), r15 = r20
        self.assertEqual(r["error"], "jt9: r20 is not zero-extended on every path to 0x00010020")

    def test_volatile_across_call(self):
        ws, ex = idx_body({0x10: rlwinm(11, 10, 0, 24, 31), 0x14: rld(12, 10, 0, 56, 0)})
        ws[0x24 // 4], ws[0x30 // 4] = cmplwi(7, 11, 2), rld(0, 12, 2, 61, 1)
        r = run(ws, ex)
        self.assertEqual(r["error"], "jt9: r12 is not r11 on every path to 0x00010020")

    def test_join_with_other_value(self):
        # 14: beq -> 1c skips the clrldi at 18, so on one path r15 is whatever it was before
        r = run(*idx_body({0x14: bc(12, 2, BASE + 0x14, BASE + 0x1C), 0x18: rld(15, 10, 0, 56, 0)}))
        self.assertEqual(r["error"], "jt9: r15 is not r20 on every path to 0x00010020")

    def test_join_keeps_equal_facts(self):
        # control for the test above: a branch whose two paths both keep r15 == r20 (the join keeps the fact)
        r = run(*idx_body({0x18: bc(12, 2, BASE + 0x18, BASE + 0x1C)}))
        self.assertNotIn("error", r, r.get("error"))


# ---- 0x004C1B18 shape: lbz r7 ; clrlwi r10,r7,24 (a copy: the mask keeps all 8 bits) ; ... cmplwi r10 ; index from
#      rlwinm r9,r7,2,22,29 (the low 8 bits of r7, times 4).
def copy_body(mut=None):
    ws = PRO + [lbz(7, 3, 0),                       # 0c lbz r7,0(r3)
                rlwinm(10, 7, 0, 24, 31),           # 10 clrlwi r10,r7,24
                b(BASE + 0x14, CALLEE, True),       # 14 bl CALLEE (r7 / r10 are volatile: replaced below by r27/r28)
                0xE8410028,                         # 18 ld r2,40(r1)
                cmplwi(1, 10, 2),                   # 1c cmplwi cr1,r10,2
                bc(12, 5, BASE + 0x20, BASE + 0x4C),     # 20 bgt cr1,EXIT
                lwz(9, 2, TBL_OFF),                 # 24 lwz r9,TBL_OFF(r2)
                rlwinm(0, 7, 2, 22, 29)] + TAIL + \
        [None, None, None] + EPI                    # 28 rlwinm r0,r7,2,22,29 ; 2c..3c tail ; 40 table ; 4c EXIT
    for k, v in (mut or {}).items():
        ws[k // 4] = v
    extra = {CALLEE: BLR}
    table(extra, BASE + 0x40, 3, BASE + 0x4C)
    return ws, extra


class TestCopy(Flags):
    def test_positive_nonvolatile(self):
        r = run(*copy_body({0x0C: lbz(27, 3, 0), 0x10: rlwinm(28, 27, 0, 24, 31), 0x1C: cmplwi(1, 28, 2),
                            0x28: rlwinm(0, 27, 2, 22, 29)}))
        self.assertNotIn("error", r, r.get("error"))
        self.assertEqual((r["jts"][0]["n"], r["jts"][0]["p9_facts"]), (3, {"0x00010018": {"zx": "r28", "eq": "r27"}}))

    def test_volatile_rejected(self):
        r = run(*copy_body())
        self.assertEqual(r["error"], "jt9: r7 is not r10 on every path to 0x00010018")

    def test_mask_drops_bits(self):
        # lhz-like 16-bit value: clrlwi 24 drops bits, so r28 is NOT a copy of r27 (no equal mask either)
        r = run(*copy_body({0x0C: 0xA3630000, 0x10: rlwinm(28, 27, 0, 24, 31), 0x1C: cmplwi(1, 28, 2),
                            0x28: rlwinm(0, 27, 2, 22, 29)}))                      # 0c lhz r27,0(r3)
        self.assertEqual(r["error"], "jt9: r27 is not r28 on every path to 0x00010018")


# ---- P9_ARGZX: 0x0066BBC0 shape. The bound compare and the index use the argument r5 at the function entry;
#      every direct caller must give r5 zero-extended.
def zx_callee():
    ws = [cmplwi(7, 5, 2),                          # 00 cmplwi cr7,r5,2
          ] + PRO + [                               # 04 mflr ; 08 std ; 0c stdu
        bc(12, 29, BASE + 0x10, BASE + 0x3C),       # 10 bgt cr7,EXIT
        lwz(9, 2, TBL_OFF),                         # 14 lwz r9,TBL_OFF(r2)
        rld(0, 5, 2, 61, 1)] + TAIL + [None, None, None] + EPI   # 18 sldi r0,r5,2 ; 1c..2c tail ; 30 table ; 3c EXIT
    return ws


def zx_caller(set_r5, at=CALLER):
    return PRO + [set_r5, b(at + 0x10, BASE, True), NOP] + EPI          # 0c set r5 ; 10 bl BASE ; 14 nop ; 18 epilogue


class TestArgzx(Flags):
    def build(self, callers, before=BLR, opd=(CALLER, CALLER2), dataref=(), **oi):
        setglobals(opd)
        ws = zx_callee()
        extra = {CALLEE: BLR, BASE - 4: before}
        table(extra, BASE + 0x30, 3, BASE + 0x3C)
        rows = [(BASE, BASE + 4 * len(ws), TOC, "yellow")]
        for at, r5 in callers:
            cw = zx_caller(r5, at)
            extra.update(image(cw, {}, at))
            P4.GBR.setdefault(BASE, set()).add(at + 0x10)
            rows.append((at, at + 4 * len(cw), TOC, "yellow"))
        P9.install(rows, set(dataref), **oi)
        m = image(ws, extra)
        return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)

    def test_positive(self):
        r = self.build([(CALLER, lwz(5, 3, 0)), (CALLER2, rlwinm(5, 4, 0, 16, 31))])
        self.assertNotIn("error", r, r.get("error"))
        self.assertEqual((r["jts"][0]["n"], r["jts"][0]["p9"], r["p9_argzx"]), (3, "zx", ["r5"]))
        self.assertEqual(r["jts"][0]["p9_facts"], {"0x00010000": {"zx": "r5", "eq": None}})

    def test_one_caller_64bit(self):
        r = self.build([(CALLER, lwz(5, 3, 0)), (CALLER2, ld(5, 3, 0))])
        self.assertEqual(r["error"], "jt9: r5 is not zero-extended at the branch 0x00031010 in 0x00031000")

    def test_off(self):
        P9.ALLOW_ARGZX = False
        r = self.build([(CALLER, lwz(5, 3, 0))])
        self.assertEqual(r["error"], "jt9: r5 is not zero-extended on every path to 0x00010000")

    def test_opd_named(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER))
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by data (OPD / pointer), its r5 callers are unknown")

    def test_data_pointer(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], dataref=(BASE,))
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by data (OPD / pointer), its r5 callers are unknown")

    def test_opd_descriptor_unreached(self):
        D = 0x50000
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [D]}, tocs={TOC})
        self.assertNotIn("error", r, r.get("error"))
        self.assertEqual((r["p9_argzx"], r["p9_opd_unreached"]), (["r5"], ["0x00050000"]))

    def test_opd_off(self):
        P9.ALLOW_OPDREF = False
        try:
            r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [0x50000]}, tocs={TOC})
        finally:
            P9.ALLOW_OPDREF = True
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by data (OPD / pointer), its r5 callers are unknown")

    def test_opd_descriptor_named(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [0x50000]},
                       dnamed={0x50000}, tocs={TOC})
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by OPD descriptor 0x00050000, which is named by data, its r5 callers are unknown")

    def test_opd_descriptor_near_toc(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [0x50000]}, tocs={0x57000})
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by OPD descriptor 0x00050000 in 16-bit reach of TOC 0x00057000, its r5 callers are unknown")

    def test_opd_descriptor_addis_r2(self):
        T, D = 0x80000, 0x50000                                        # D - T = -0x30000: addis rX,r2,-3 ; addi rX,rX,0
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [D]}, tocs={T},
                       addis2={0xFFFD}, lo={0}, lo_nb2={0})
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by OPD descriptor 0x00050000 that may be built from TOC 0x00080000 (addis r2 + low half), its r5 callers are unknown")

    def test_opd_descriptor_addis_r2_low_half_only_off_r2(self):
        # control: the low half exists only in r2-based words (TOC slot loads), so no addis rX,r2 pair can build D
        T, D = 0x80000, 0x50000
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [D]}, tocs={T},
                       addis2={0xFFFD}, lo={0}, lo_nb2=set())
        self.assertNotIn("error", r, r.get("error"))

    def test_opd_descriptor_addis_r2_r2(self):
        T, D = 0x80000, 0x50000                                        # addis r2,r2,-3 makes any low half count
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [D]}, tocs={T},
                       addis22={0xFFFD}, lo={0}, lo_nb2=set())
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by OPD descriptor 0x00050000 that may be built from TOC 0x00080000 (addis r2 + low half), its r5 callers are unknown")

    def test_opd_descriptor_lis(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(BASE, CALLER), dataref=(BASE,), heads={BASE: [0x50008]}, tocs={TOC},
                       lis={0x0005}, lo={0x0008}, lo_nb2={0x0008})
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by OPD descriptor 0x00050008 that may be built by lis + low half, its r5 callers are unknown")

    def test_own_address_built_by_lis(self):
        # a far-call stub could build the function's own address: lis 0x0001 + low half 0x0000
        r = self.build([(CALLER, lwz(5, 3, 0))], tocs={TOC}, lis={0x0001}, lo={0x0000}, lo_nb2={0x0000})
        self.assertEqual(r["error"], "jt9: the address 0x00010000 may be built by lis + low half, its r5 callers are unknown")

    def test_own_address_low_half_only_in_toc_loads(self):
        # control: the low half exists only as an r2-based TOC load, so no lis pair can build the address
        r = self.build([(CALLER, lwz(5, 3, 0))], tocs={TOC}, lis={0x0001}, lo={0x0000}, lo_nb2=set())
        self.assertNotIn("error", r, r.get("error"))

    def test_own_address_lis_r2(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], tocs={TOC}, lis_r2={0x0001}, lo={0x0000}, lo_nb2=set())
        self.assertEqual(r["error"], "jt9: the address 0x00010000 may be built by lis + low half, its r5 callers are unknown")

    def test_named_by_non_opd_word(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], opd=(CALLER,), dataref=(BASE,), heads={BASE: None}, tocs={TOC})
        self.assertEqual(r["error"], "jt9: 0x00010000 is named by data (OPD / pointer), its r5 callers are unknown")

    def test_fall_in(self):
        r = self.build([(CALLER, lwz(5, 3, 0))], before=addi(3, 3, 1))
        self.assertEqual(r["error"], "jt9: the code before 0x00010000 can fall into it")

    def test_no_caller(self):
        r = self.build([])
        self.assertEqual(r["error"], "jt9: no direct branch to 0x00010000")

    def test_caller_not_a_row(self):
        r = self.build([(CALLER, lwz(5, 3, 0))])
        self.assertNotIn("error", r)
        P9.install([(BASE, BASE + 0x4C, TOC, "yellow")], set())        # the caller's row is unknown now
        m = image(zx_callee(), {CALLEE: BLR, BASE - 4: BLR, **image(zx_caller(lwz(5, 3, 0)), {}, CALLER)})
        table(m, BASE + 0x30, 3, BASE + 0x3C)
        r = P4.analyse(BASE, m.get, BASE + 0x4C, TOC)
        self.assertEqual(r["error"], "jt9: branch 0x00030010 to 0x00010000 is not in a green / yellow row")


class TestP8BodiesStillRejected(Flags):
    """Two P8 negative bodies (test_cfg_p8) assert the P8 text; with P9 on they must still be refused (P9 text)."""

    def test_unbounded_second_path(self):
        import test_cfg_p8 as T8
        T8.setglobals()
        ws, ex = T8.multi_body({0x40: NOP, 0x44: NOP})
        self.assertEqual(T8.analyse(ws, ex).get("error"), "jt9: r5 is not r4 on every path to 0x00010000")

    def test_index_from_unbounded_register_on_one_path(self):
        import test_cfg_p8 as T8
        T8.setglobals()
        ws, ex = T8.multi_body({0x48: 0x546915BA})
        self.assertEqual(T8.analyse(ws, ex).get("error"), "jt9: r3 is not r4 on every path to 0x00010000")


if __name__ == "__main__":
    unittest.main(verbosity=1)
