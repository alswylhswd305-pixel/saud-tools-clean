# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative / mutation controls for cfg_p13 (P13_ILL0). In-memory only; reads the side ELF copy read-only;
# writes nothing.   python -B test_cfg_p13.py
import os, struct, sys, unittest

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
import cfg_p13 as P13         # noqa: E402

TOC = 0x28000
BASE = 0x10000
CALLEE = 0x20000
NOP, BLR, SYNC, ZERO = 0x60000000, 0x4E800020, 0x7C0004AC, 0x00000000
ELF = os.environ.get("SAUD_ELF", "")   # your own decrypted EBOOT.elf; the real-row checks are skipped without it


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def setglobals(starts=(BASE,), rows=None):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(starts); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(starts)
    C5.NORET.clear()
    P9.install(rows or [(BASE, BASE + 0x1000, TOC, "yellow")], set())


def run_(ws):
    m = {BASE + 4 * i: w for i, w in enumerate(ws)}
    return P4.analyse(BASE, m.get, BASE + 4 * len(ws), TOC)


def ill0(on):
    C5._P13_ILL0_ON[0] = on


def framed(mid, restore=0x38210040):
    return ([0x7C0802A6,                    # 00 mflr r0
             0xF8010010,                    # 04 std r0,16(r1)
             0xF821FFC1] + mid +            # 08 stdu r1,-64(r1) ; <mid>
            [0xE8010050,                    # ld r0,80(r1)
             0x7C0803A6,                    # mtlr r0
             restore,                       # addi r1,r1,64
             BLR])


def strip(r):
    return {k: v for k, v in r.items() if k != "p13_ill0"}


class Ill0(unittest.TestCase):
    def setUp(self):
        setglobals(); ill0(True)

    def tearDown(self):
        ill0(False)

    def test_leaf_shape_ok(self):                                     # the 0x005B0BD8 shape: sync ; .long 0 ; blr
        r = run_([SYNC, ZERO, BLR])
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p13_ill0"], ["0x%08X" % (BASE + 4)])
        self.assertEqual(r["end"], BASE + 12)
        self.assertEqual(list(r["out"]), [])

    def test_off_gives_saud_refusal(self):
        ill0(False)
        r = run_([SYNC, ZERO, BLR])
        self.assertEqual(r.get("error"), "unreadable/zero word at 0x%08X" % (BASE + 4))

    def test_same_as_nop(self):                                       # the rule reads the word exactly as Saud reads a nop
        for ws in ([SYNC, ZERO, BLR], framed([ZERO]), framed([b(BASE + 0x0C, CALLEE, True), NOP, ZERO]),
                   framed([0x2F830000, 0x419E0008, ZERO])):          # cmpwi ; beq +8 over the word
            r0 = run_(ws)
            r1 = run_([NOP if w == ZERO else w for w in ws])
            self.assertNotIn("error", r0, r0)
            self.assertEqual(strip(r0), r1)

    def test_bad_lr_after_word_refused(self):                         # checks after the word still run
        ws = [SYNC, ZERO, 0x7C6803A6, BLR]                            # mtlr r3 ; blr
        r = run_(ws)
        self.assertIn("error", r)
        rn = run_([SYNC, NOP, 0x7C6803A6, BLR])
        self.assertEqual(r["error"], rn["error"])

    def test_bad_frame_after_word_refused(self):
        r = run_(framed([ZERO], restore=0x38210030))                  # addi r1,r1,48: wrong pop
        self.assertIn("error", r)
        self.assertEqual(r["error"], run_(framed([NOP], restore=0x38210030))["error"])

    def test_path_leaving_body_refused(self):                         # the word falls through: the path must stay inside
        r = run_([SYNC, ZERO])
        self.assertIn("path leaves the map body", r.get("error", ""))

    def test_unreached_zero_is_padding_as_before(self):
        ws = [SYNC, BLR, ZERO]
        r = run_(ws)
        self.assertNotIn("error", r, r)
        self.assertNotIn("p13_ill0", r)
        ill0(False)
        self.assertEqual(run_(ws), r)

    def test_flow_helper_agrees(self):                                # P8 _cfg (P8 / P9 flows): one successor, the next word
        ws = [SYNC, ZERO, BLR]
        m = {BASE + 4 * i: w for i, w in enumerate(ws)}
        r = run_(ws)
        succ = P8._cfg(BASE, m.get, BASE + 4 * len(ws), r)
        self.assertIsInstance(succ, dict, succ)
        self.assertEqual(succ[BASE + 4], [BASE + 8])
        self.assertEqual(len(succ), r["words"])

    def test_other_words_unchanged(self):                            # P13 touches only the exact all-zero word
        for w in (0x00000001, 0x00000200, 0x04000000):              # Saud's reader already takes these as plain
            r = run_([SYNC, w, BLR])                                  # (non-branch) words: P13 on or off, same result
            self.assertNotIn("p13_ill0", r, hex(w))
            ill0(False)
            self.assertEqual(run_([SYNC, w, BLR]), r, hex(w))
            ill0(True)


@unittest.skipUnless(ELF and os.path.exists(ELF), "needs your own decrypted EBOOT.elf (env SAUD_ELF); skipped")
class RealRow(unittest.TestCase):
    """0x005B0BD8 from the side ELF copy (read-only): sync ; .long 0 ; blr, row end 0x005B0BE4, TOC from its OPD."""
    @classmethod
    def setUpClass(cls):
        with open(ELF, "rb") as f:
            d = f.read()
        phoff = struct.unpack(">Q", d[0x20:0x28])[0]
        phentsize, phnum = struct.unpack(">HH", d[0x36:0x3A])
        cls.segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            typ, flags, off, va, pa, fsz = struct.unpack(">IIQQQQ", d[o:o + 40])
            if typ == 1:
                cls.segs.append((va, va + fsz, off))
        cls.d = d

    def r32(self, p):
        for va, end, off in self.segs:
            if va <= p < end:
                return struct.unpack(">I", self.d[off + p - va:off + p - va + 4])[0]
        return None

    def setUp(self):
        setglobals(starts=(0x005B0BD8, 0x005B0BE4), rows=[(0x005B0BD8, 0x005B0BE4, None, "yellow")])
        ill0(True)

    def tearDown(self):
        ill0(False)

    def test_words(self):
        self.assertEqual([self.r32(0x005B0BD8 + 4 * k) for k in range(3)], [SYNC, ZERO, BLR])
        self.assertEqual((self.r32(0x0082E9C0), self.r32(0x0082E9C4)), (0x005B0BD8, 0x0084DA0C))   # its OPD

    def test_row(self):
        r = P4.analyse(0x005B0BD8, self.r32, 0x005B0BE4, 0x0084DA0C)
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p13_ill0"], ["0x005B0BDC"])
        self.assertEqual(r["end"], 0x005B0BE4)
        ill0(False)
        self.assertEqual(P4.analyse(0x005B0BD8, self.r32, 0x005B0BE4, 0x0084DA0C).get("error"), "unreadable/zero word at 0x005B0BDC")


class PatchText(unittest.TestCase):
    def test_anchor_once_and_p12_kept(self):
        self.assertEqual(P13._src.count(P13._Z_NEW), 1)
        self.assertEqual(P13._src.count(P13._Z_OLD), 0)
        for k, v in P12.PATCH_TEXT.items():
            self.assertEqual(P13._src.count(v["new"]), 1, k)
        self.assertIs(C5._analyse_p2, P13._core13)


if __name__ == "__main__":
    unittest.main(verbosity=1)
