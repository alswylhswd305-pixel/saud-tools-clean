# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative / mutation controls for cfg_p7 (P7_EHDEAD what-if tier, P7_ALLOCA). In-memory only; writes nothing.
#   python -B test_cfg_p7.py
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

TOC = 0x28000
BASE = 0x10000
CALLEE = 0x20000
NOP, BLR = 0x60000000, 0x4E800020


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def bc(bo, bi, pc, t):
    return 0x40000000 | (bo << 21) | (bi << 16) | ((t - pc) & 0xFFFC)


def setglobals():
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update([BASE]); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update([BASE])
    C5.NORET.clear()


def run_(ws):
    m = {BASE + 4 * i: w for i, w in enumerate(ws)}
    return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)


# eh-shaped body: the install path (dead edge 0x10 -> 0x2C) rewrites the saved LR and sets r10 != 0
def eh_body(li_r10=0x39400000, extra_live=None):
    ws = [0x7C0802A6,                      # 00 mflr r0
          0xF8010010,                      # 04 std r0,16(r1)
          0xF821FFC1,                      # 08 stdu r1,-64(r1)
          0x2F830006,                      # 0c cmpwi cr7,r3,6
          bc(12, 30, BASE + 0x10, BASE + 0x2C),   # 10 beq cr7,0x2c   (the dead edge)
          li_r10,                          # 14 li r10,0
          0xE8010050,                      # 18 ld r0,80(r1)
          0x7C0803A6,                      # 1c mtlr r0
          0x38210040,                      # 20 addi r1,r1,64
          0x7C215214,                      # 24 add r1,r1,r10
          BLR,                             # 28 blr
          0x39400020,                      # 2c li r10,32      (install path)
          0xF8610050,                      # 30 std r3,80(r1)  (overwrites the saved LR)
          b(BASE + 0x34, BASE + 0x18)]     # 34 b 0x18
    if extra_live:
        for k, v in extra_live.items():
            ws[k // 4] = v
    return ws


SPEC = dict(name="test", dead=[(BASE + 0x10, BASE + 0x2C)], add=[BASE + 0x24], why="test spec")


class TestEhdead(unittest.TestCase):
    def setUp(self):
        setglobals()
        self.sv = (P7.ALLOW_EHDEAD, dict(P7.EHDEAD), C5._P7_ALLOCA_ON[0])
        P7.ALLOW_EHDEAD = True
        P7.EHDEAD.clear(); P7.EHDEAD[BASE] = dict(SPEC)
        C5._P7_ALLOCA_ON[0] = False

    def tearDown(self):
        P7.ALLOW_EHDEAD = self.sv[0]
        P7.EHDEAD.clear(); P7.EHDEAD.update(self.sv[1])
        C5._P7_ALLOCA_ON[0] = self.sv[2]

    def test_positive(self):
        r = run_(eh_body())
        self.assertNotIn("error", r, r)
        e = r["p7_ehdead"]
        self.assertEqual(e["dead_edges"], ["0x00010010->0x0001002C"])
        self.assertEqual(e["r1_add_zero"], {"0x00010024": "r10=0"})
        self.assertEqual(e["dead_only_words"], 3)
        self.assertEqual(r["words"], 14)                         # pass 1 still reads the install block

    def test_rule_off_rejected(self):
        P7.ALLOW_EHDEAD = False
        self.assertIn("unsupported write to r1", run_(eh_body()).get("error", ""))

    def test_function_not_listed_rejected(self):
        P7.EHDEAD.clear()
        self.assertIn("unsupported write to r1", run_(eh_body()).get("error", ""))

    def test_r10_not_zero_rejected(self):
        self.assertIn("is not 0 on every live path", run_(eh_body(li_r10=0x39400008)).get("error", ""))

    def test_r10_clobbered_by_call_rejected(self):
        ws = [0x7C0802A6, 0xF8010010, 0xF821FFC1, 0x2F830006, bc(12, 30, BASE + 0x10, BASE + 0x34),
              0x39400000,                          # 14 li r10,0
              b(BASE + 0x18, CALLEE, True),        # 18 bl CALLEE  (r10 is volatile)
              0xE8010050, 0x7C0803A6, 0x38210040,  # 1c ld r0,80(r1) ; mtlr r0 ; addi r1,r1,64
              0x7C215214, BLR, NOP,                # 28 add r1,r1,r10 ; blr ; nop
              0x39400020, 0xF8610050, b(BASE + 0x3C, BASE + 0x1C)]   # 34 install path
        P7.EHDEAD[BASE] = dict(SPEC, dead=[(BASE + 0x10, BASE + 0x34)], add=[BASE + 0x28])
        self.assertIn("r10 is not 0 on every live path", run_(ws).get("error", ""))

    def test_add_not_listed_rejected(self):
        P7.EHDEAD[BASE]["add"] = []
        self.assertIn("unsupported write to r1", run_(eh_body()).get("error", ""))

    def test_wrong_dead_edge_rejected(self):
        P7.EHDEAD[BASE]["dead"] = [(BASE + 0x10, BASE + 0x14)]               # the fall-through, not the branch
        # pass 2 then follows the install path, whose saved-LR overwrite fails the LR check
        self.assertIn("without the original LR", run_(eh_body()).get("error", ""))

    def test_second_live_entry_into_install_block_rejected(self):
        ws = eh_body(extra_live={0x0C: bc(12, 2, BASE + 0x0C, BASE + 0x2C)})   # another branch into the install path
        self.assertIn("without the original LR", run_(ws).get("error", ""))

    def test_unconditional_dead_edge_rejected(self):
        P7.EHDEAD[BASE]["dead"] = [(BASE + 0x34, BASE + 0x18)]
        self.assertIn("not a conditional in-body branch", run_(eh_body()).get("error", ""))


# alloca body: 0c ld r0,0(r1) ; 10 stdu r0,-0x940(r1) ; exit via ld r11,0(r1) / ld r0,16(r11) / mtlr / mr r1,r11 / blr
def alloca_body(over=None, loop=False):
    ws = [0x7C0802A6,                      # 00 mflr r0
          0xF8010010,                      # 04 std r0,16(r1)
          0xF821FF81,                      # 08 stdu r1,-128(r1)
          0xE8010000,                      # 0c ld r0,0(r1)
          0xF801F6C1,                      # 10 stdu r0,-0x940(r1)
          0x3BA10070,                      # 14 addi r29,r1,0x70
          0xF8A10008,                      # 18 std r5,8(r1)     (inside the block)
          0x2C030000 if loop else NOP,     # 1c cmpwi r3,0
          bc(4, 2, BASE + 0x20, BASE + 0x0C) if loop else NOP,   # 20 bne 0x0c  (alloca again in a loop)
          0xE9610000,                      # 24 ld r11,0(r1)
          0xE80B0010,                      # 28 ld r0,16(r11)
          0x7C0803A6,                      # 2c mtlr r0
          0x7D615B78,                      # 30 mr r1,r11
          BLR]                             # 34 blr
    for k, v in (over or {}).items():
        ws[k // 4] = v
    return ws


class TestAlloca(unittest.TestCase):
    def setUp(self):
        setglobals()
        self.sv = (P7.ALLOW_EHDEAD, C5._P7_ALLOCA_ON[0])
        P7.ALLOW_EHDEAD = False
        C5._P7_ALLOCA_ON[0] = True

    def tearDown(self):
        P7.ALLOW_EHDEAD, C5._P7_ALLOCA_ON[0] = self.sv

    def test_positive(self):
        r = run_(alloca_body())
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p7_alloca"], ["0x00010010"])

    def test_alloca_in_loop_finite(self):
        r = run_(alloca_body(loop=True))
        self.assertNotIn("error", r, r)

    def test_rule_off_rejected(self):
        C5._P7_ALLOCA_ON[0] = False
        self.assertIn("stdu with r1 base but not r1", run_(alloca_body()).get("error", ""))

    def test_not_back_chain_rejected(self):
        self.assertIn("stdu with r1 base but not r1", run_(alloca_body({0x0C: 0x38000000})).get("error", ""))   # li r0,0

    def test_store_over_back_chain_copy_rejected(self):
        self.assertIn("outside the alloca block", run_(alloca_body({0x18: 0xF8A10000})).get("error", ""))   # std r5,0(r1)

    def test_store_beyond_block_rejected(self):
        self.assertIn("outside the alloca block", run_(alloca_body({0x18: 0xF8A10950})).get("error", ""))   # std r5,0x950(r1)

    def test_store_through_block_pointer_beyond_rejected(self):
        self.assertIn("alloca pointer outside", run_(alloca_body({0x18: 0xF8BD08F0})).get("error", ""))   # std r5,0x8f0(r29)

    def test_frame_push_after_alloca_rejected(self):
        self.assertIn("frame push after alloca", run_(alloca_body({0x18: 0xF821FFC1})).get("error", ""))  # stdu r1,-64(r1)

    def test_return_without_restore_rejected(self):
        self.assertIn("without the original LR / balanced stack", run_(alloca_body({0x30: NOP})).get("error", ""))

    def test_lr_slot_store_through_frame_pointer_rejected(self):
        # 1c ld r11,0(r1) ; 20 std r5,16(r11): overwrites the saved LR through the back-chain pointer before it is reloaded
        r = run_(alloca_body({0x1C: 0xE9610000, 0x20: 0xF8AB0010}))
        self.assertIn("without the original LR", r.get("error", ""))

    def test_lr_slot_control_without_overwrite_ok(self):
        r = run_(alloca_body({0x1C: 0xE9610000, 0x20: NOP}))
        self.assertNotIn("error", r, r)


class TestUnchanged(unittest.TestCase):
    def setUp(self):
        setglobals()
        self.sv = (P7.ALLOW_EHDEAD, C5._P7_ALLOCA_ON[0])

    def tearDown(self):
        P7.ALLOW_EHDEAD, C5._P7_ALLOCA_ON[0] = self.sv

    def test_plain_function_same_with_and_without(self):
        ws = [0x7C0802A6, 0xF8010010, 0xF821FFC1, NOP, 0x38210040, 0xE8010010, 0x7C0803A6, BLR]
        outs = []
        for e, a in ((False, False), (True, True)):
            P7.ALLOW_EHDEAD, C5._P7_ALLOCA_ON[0] = e, a
            r = run_(ws)
            self.assertNotIn("error", r, r)
            outs.append({k: v for k, v in r.items() if not k.startswith("p7")})
        self.assertEqual(outs[0], outs[1])


if __name__ == "__main__":
    unittest.main(verbosity=1)
