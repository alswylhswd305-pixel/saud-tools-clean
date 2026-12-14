# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative controls for cfg_p8 (P8_JTNV, P8_JTMULTI). In-memory only; nothing is written anywhere.
#   python -B test_cfg_p8.py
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

TOC = 0x28000
BASE = 0x10000
CALLEE = 0x20000
TBL_OFF = -0x5B38
OTHER_OFF = -0x5B30
MT = 0x40000                                   # minimal-TOC area (the word at TOC+TBL_OFF in the JTNV tests)
NOP, BLR = 0x60000000, 0x4E800020
TAIL = [0x7C09582E, 0x7C0007B4, 0x7C005A14, 0x7C0903A6, 0x4E800420]   # lwzx r0,r9,r11 ; extsw ; add r0,r0,r11 ; mtctr ; bctr


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def bc(bo, bi, pc, t):
    return 0x40000000 | (bo << 21) | (bi << 16) | ((t - pc) & 0xFFFC)


def lwz(rt, ra, d):
    return 0x80000000 | (rt << 21) | (ra << 16) | (d & 0xFFFF)


def setglobals():
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update([BASE]); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update([BASE])
    C5.NORET.clear()


def analyse(words, extra):
    m = {BASE + 4 * i: w for i, w in enumerate(words) if w is not None}
    m.update(extra)
    end = BASE + 4 * len(words)
    return P4.analyse(BASE, m.get, end, TOC)


class Flags(unittest.TestCase):
    def setUp(self):
        setglobals()
        self.sv = (P8.ALLOW_JTNV, P8.ALLOW_JTMULTI)
        P8.ALLOW_JTNV = P8.ALLOW_JTMULTI = True

    def tearDown(self):
        P8.ALLOW_JTNV, P8.ALLOW_JTMULTI = self.sv


# ---- P8_JTNV: 0x0063F6D8 shape. r30 = word at TOC slot (minimal-TOC area) in the prologue, a call, then the table base
#      is loaded through r30 (two-level TOC) right before the bctr.
def nv_body(mid=None, reg=30):
    ws = [0x7C0802A6,                              # 00 mflr r0
          0xF8010010,                              # 04 std r0,16(r1)
          0xF821FFC1,                              # 08 stdu r1,-64(r1)
          lwz(reg, 2, TBL_OFF),                    # 0c lwz r30,TBL_OFF(r2)
          NOP,                                     # 10 (slot for a mutation)
          NOP,                                     # 14 (slot for a mutation)
          b(BASE + 0x18, CALLEE, True),            # 18 bl CALLEE
          0xE8410028,                              # 1c ld r2,40(r1)
          0x2B830002,                              # 20 cmplwi cr7,r3,2
          bc(12, 29, BASE + 0x24, BASE + 0x50),    # 24 bgt cr7,EXIT
          lwz(9, reg, -0x8000),                    # 28 lwz r9,-0x8000(r30)
          0x78601788,                              # 2c rldic r0,r3,2,30
          0x7C09002E,                              # 30 lwzx r0,r9,r0
          0x7C0007B4,                              # 34 extsw r0,r0
          0x7C004A14,                              # 38 add r0,r0,r9
          0x7C0903A6,                              # 3c mtctr r0
          0x4E800420,                              # 40 bctr
          None, None, None,                        # 44 table (3 entries)
          0x38210040,                              # 50 EXIT: addi r1,r1,64
          0xE8010010,                              # 54 ld r0,16(r1)
          0x7C0803A6,                              # 58 mtlr r0
          BLR]                                     # 5c blr
    for k, v in (mid or {}).items():
        ws[k // 4] = v
    tbl = BASE + 0x44
    extra = {(TOC + TBL_OFF) & 0xFFFFFFFF: MT, MT - 0x8000: tbl, CALLEE: BLR}
    for k in range(3):
        extra[tbl + 4 * k] = (BASE + 0x50 - tbl) & 0xFFFFFFFF
    return ws, extra


class TestJtnv(Flags):
    def test_positive(self):
        r = analyse(*nv_body())
        self.assertNotIn("error", r, r)
        j = r["jts"][0]
        self.assertEqual(j["p8"], "jtnv")
        self.assertEqual(j["n"], 3)
        self.assertTrue(j["p6_toc2"])
        self.assertEqual(j["p8_seeds"], {"0x0001001C": {"r30": "0x%08X" % ((TOC + TBL_OFF) & 0xFFFFFFFF)}})

    def test_p6_alone_rejects_it(self):
        P8.ALLOW_JTNV = False
        self.assertIn("no TOC-loaded table base", analyse(*nv_body()).get("error", ""))

    def test_other_value_on_one_path_rejected(self):
        # 10 beq cr0,0x18 ; 14 li r30,5 : r30 is not the TOC word on the path through 0x14
        ws, ex = nv_body({0x10: bc(12, 2, BASE + 0x10, BASE + 0x18), 0x14: 0x3BC00005})
        self.assertIn("r30 is not the word at TOC slot", analyse(ws, ex).get("error", ""))

    def test_control_same_paths_without_the_write_ok(self):
        ws, ex = nv_body({0x10: bc(12, 2, BASE + 0x10, BASE + 0x18), 0x14: NOP})
        self.assertNotIn("error", analyse(ws, ex))

    def test_volatile_register_not_carried_over_the_call(self):
        ws, ex = nv_body(reg=11)                     # r11 is volatile: no seed
        self.assertIn("jt8: no TOC-loaded table base in CTR (path from 0x0001001C)", analyse(ws, ex).get("error", ""))

    def test_outside_entry_before_the_call_rejected(self):
        P4.GBR[BASE + 0x14] = {0x30000}             # another function jumps into the body after the load
        self.assertIn("r30 is not the word at TOC slot", analyse(*nv_body()).get("error", ""))

    def test_two_different_toc_loads_no_seed(self):
        ws, ex = nv_body({0x10: lwz(30, 2, OTHER_OFF)})
        self.assertIn("jt8: no TOC-loaded table base in CTR (path from 0x0001001C)", analyse(ws, ex).get("error", ""))

    def test_rewrite_inside_region_wins(self):
        ws, ex = nv_body({0x20: 0x3BC00005})        # li r30,5 replaces the compare: no bound and no TOC base
        self.assertIn("error", analyse(ws, ex))


# ---- P8_JTMULTI: 0x00708E08 shape. Two bound-checked paths load the same table and meet before the lwzx.
def multi_body(mut=None):
    ws = [0x2F040000,                              # 00 cmpwi cr6,r4,0
          bc(12, 26, BASE + 0x04, BASE + 0x40),    # 04 beq cr6,P2
          0x2B830002,                              # 08 cmplwi cr7,r3,2
          bc(12, 29, BASE + 0x0C, BASE + 0x38),    # 0c bgt cr7,EXIT
          0x546915BA,                              # 10 rlwinm r9,r3,2,22,29
          lwz(11, 2, TBL_OFF),                     # 14 lwz r11,TBL_OFF(r2)
          ] + TAIL + [                             # 18 M: lwzx ... 28 bctr
          None, None, None,                        # 2c table (3 entries)
          0x38600000,                              # 38 EXIT: li r3,0
          BLR,                                     # 3c blr
          0x2B850001,                              # 40 P2: cmplwi cr7,r5,1
          bc(12, 29, BASE + 0x44, BASE + 0x38),    # 44 bgt cr7,EXIT
          0x54A915BA,                              # 48 rlwinm r9,r5,2,22,29
          lwz(11, 2, TBL_OFF),                     # 4c lwz r11,TBL_OFF(r2)
          b(BASE + 0x50, BASE + 0x18)]             # 50 b M
    tbl = BASE + 0x2C
    tg = [BASE + 0x38] * 3
    for k, v in (mut or {}).items():
        if k == "tg":
            tg = v
        else:
            ws[k // 4] = v
    extra = {(TOC + TBL_OFF) & 0xFFFFFFFF: tbl, (TOC + OTHER_OFF) & 0xFFFFFFFF: tbl + 4}
    for k, t in enumerate(tg):
        extra[tbl + 4 * k] = (t - tbl) & 0xFFFFFFFF
    return ws, extra


class TestJtmulti(Flags):
    def test_positive(self):
        r = analyse(*multi_body())
        self.assertNotIn("error", r, r)
        j = r["jts"][0]
        self.assertEqual(j["p8"], "jtmulti")
        self.assertEqual(j["n"], 3)
        self.assertEqual(j["p8_bounds"], [1, 2])                  # path via 0x50 (r5 <= 1), fall path (r3 <= 2)
        self.assertEqual(j["guarded_from"], BASE + 0x1C)

    def test_saud_and_p6_alone_reject_it(self):
        P8.ALLOW_JTMULTI = False
        self.assertIn("a branch lands inside the jump-table sequence", analyse(*multi_body()).get("error", ""))

    def test_unbounded_second_path_rejected(self):
        ws, ex = multi_body({0x40: NOP, 0x44: NOP})
        self.assertIn("no compare bounds the index (path from 0x00010000)", analyse(ws, ex).get("error", ""))

    def test_other_table_on_second_path_rejected(self):
        ws, ex = multi_body({0x4C: lwz(11, 2, OTHER_OFF)})
        self.assertIn("entry paths load different table bases", analyse(ws, ex).get("error", ""))

    def test_outside_entry_rejected(self):
        P4.GBR[BASE + 0x18] = {0x30000}
        self.assertIn("is not a direct b / bc in the body", analyse(*multi_body()).get("error", ""))

    def test_table_target_on_the_merge_point_rejected(self):
        ws, ex = multi_body({"tg": [BASE + 0x38, BASE + 0x18, BASE + 0x38]})
        self.assertIn("segment start 0x00010018 is also a table target", analyse(ws, ex).get("error", ""))

    def test_index_from_unbounded_register_on_one_path_rejected(self):
        ws, ex = multi_body({0x48: 0x546915BA})                        # rlwinm r9,r3,...: index r3, bound on r5
        self.assertIn("no compare bounds the index (path from 0x00010000)", analyse(ws, ex).get("error", ""))


if __name__ == "__main__":
    unittest.main(verbosity=1)
