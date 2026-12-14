# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative controls for cfg_p4 (P4_JTLAND, P4_CJT). In-memory only; nothing is written anywhere.
#   python -B test_cfg_p4.py            (synthetic tests)
#   python -B test_cfg_p4.py --real     (+ mutated copies of the real 0x006FE358 / 0x00494080 / 0x00564E58 bodies)
import os, struct, sys, unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "og"))
sys.path.insert(0, HERE)
import overnight_cfg5 as C5   # noqa: E402
import cfg_p4 as P4           # noqa: E402

TOC = 0x28000


def prog(words, base=0x10000, extra=None):
    mem = {base + 4 * i: w for i, w in enumerate(words)}
    mem.update(extra or {})
    return mem


def run(mem, a, end, jt_only_pc=None):
    r32 = lambda p: mem.get(p)
    wat = lambda p: mem.get(p) if a <= p < end else None
    if jt_only_pc is not None:
        return P4.jump_table(wat, jt_only_pc, r32, TOC)
    return P4.analyse(a, r32, end, TOC)


def setglobals(starts=(0x10000,)):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(starts); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(starts)
    C5.NORET.clear()


# ---- synthetic P4_JTLAND function (leaf), table of 3 entries
LAND = [0x3923FFDB,   # 10000 addi r9,r3,-0x25
        0x5520063E,   # 10004 clrlwi r0,r9,24
        0x2B800002,   # 10008 cmplwi cr7,r0,2
        0x409D0010,   # 1000C ble cr7,0x1001C
        0x38600000,   # 10010 li r3,0
        0x4E800020,   # 10014 blr
        0x60000000,   # 10018 nop (padding)
        0x81628000,   # 1001C lwz r11,-0x8000(r2)   L
        0x552915BA,   # 10020 rlwinm r9,r9,2,22,29
        0x7C09582E,   # 10024 lwzx r0,r9,r11
        0x7C0007B4,   # 10028 extsw r0,r0
        0x7C005A14,   # 1002C add r0,r0,r11
        0x7C0903A6,   # 10030 mtctr r0
        0x4E800420,   # 10034 bctr
        0x0000000C, 0x00000014, 0x0000001C,   # 10038 table (base 0x10038) -> 10044 1004C 10054
        0x38600001, 0x4E800020,   # 10044
        0x38600002, 0x4E800020,   # 1004C
        0x38600003, 0x4E800020]   # 10054
LAND_END = 0x1005C
LAND_TOC = {TOC - 0x8000: 0x10038}


class TestLand(unittest.TestCase):
    def setUp(self):
        setglobals()

    def mem(self, patch=None):
        w = list(LAND)
        for i, v in (patch or {}).items():
            w[i] = v
        return prog(w, extra=LAND_TOC)

    def test_positive(self):
        r = run(self.mem(), 0x10000, LAND_END)
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p4"], ["jtland"])
        self.assertEqual(sorted(set(r["jts"][0]["targets"])), [0x10044, 0x1004C, 0x10054])

    def test_second_branch_to_landing(self):           # another path may reach L without the bound
        w = list(LAND); w[4] = 0x4800000C                # 10010: b 0x1001C (was li r3,0)
        r = run(prog(w, extra=LAND_TOC), 0x10000, LAND_END)
        self.assertIn("error", r)

    def test_global_branch_to_landing(self):            # a branch from ANOTHER function into L
        P4.GBR[0x1001C] = {0x1000C, 0x50000}
        self.assertIn("error", run(self.mem(), 0x10000, LAND_END))

    def test_fall_through_into_landing(self):
        self.assertIn("error", run(self.mem({5: 0x38800000}), 0x10000, LAND_END))   # blr -> li r4,0 : falls into L

    def test_index_written_between(self):               # clrlwi then r9 rewritten before cmplwi -> rejected
        w = list(LAND); w[1] = 0x5520063E
        w2 = w[:2] + [0x39290001] + w[2:]                 # addi r9,r9,1 inserted
        # rebuild offsets: shift everything after by one word
        w2[4] = 0x409D0010                                 # ble still to 0x10020 (= new L)
        tb = 0x1003C
        w2[15:18] = [0x10048 - tb, 0x10050 - tb, 0x10058 - tb]
        r = run(prog(w2, extra={TOC - 0x8000: tb}), 0x10000, LAND_END + 4)
        self.assertIn("error", r)

    def test_wrong_polarity(self):                      # bgt cr7,L : L is entered when index > N
        self.assertIn("error", run(self.mem({3: 0x419D0010}), 0x10000, LAND_END))

    def test_other_cr_field(self):                       # compare on cr6, guard on cr7
        self.assertIn("error", run(self.mem({2: 0x2B000002}), 0x10000, LAND_END))

    def test_mask_mismatch(self):                        # clrlwi 24 compare but 30-bit index shift
        self.assertIn("error", run(self.mem({8: 0x5529103A}), 0x10000, LAND_END))

    def test_narrow_clrlwi(self):                        # clrlwi r0,r9,16 (16-bit compare) with 8-bit shift
        self.assertIn("error", run(self.mem({1: 0x5520043E}), 0x10000, LAND_END))

    def test_landing_is_entry(self):
        setglobals(starts=(0x10000, 0x1001C))
        self.assertIn("error", run(self.mem(), 0x10000, LAND_END))

    def test_target_inside_guard_stretch(self):          # table target = the cmplwi word
        m = self.mem(); m[0x10038] = 0x10008 - 0x10038 & 0xFFFFFFFF
        self.assertIn("error", run(m, 0x10000, LAND_END))

    def test_bound_too_big_for_table(self):              # cmplwi 4 but only 3 real targets -> 5 read, 2 garbage outside
        self.assertIn("error", run(self.mem({2: 0x2B800004}), 0x10000, LAND_END))


# ---- synthetic P4_CJT (Duff-style memset head, same shape as 0x00494080)
CJT = [0x54A7FEFA,   # 20000 rlwinm r7,r5,31,27,29     -> {0,4,..,0x1C}
       0x39000030,   # 20004 li r8,0x30
       0x3D080002,   # 20008 addis r8,r8,2   -> 0x20030
       0x20E7001C,   # 2000C subfic r7,r7,0x1C
       0x7D083A14,   # 20010 add r8,r8,r7
       0x7D0903A6,   # 20014 mtctr r8
       0x38C3FFF8,   # 20018 addi r6,r3,-8
       0x60000000,   # 2001C nop
       0x60000000, 0x60000000, 0x60000000, 0x60000000,   # 20020..2002C
       0x4E800420]   # 20030?  -> placed below
# layout: bctr at 0x2002C, store tail 0x20030..0x2004C, blr 0x20050
CJT = CJT[:11] + [0x4E800420] + [0xF8860009] * 7 + [0x4E800020]
CJT_END = 0x20000 + 4 * len(CJT)


class TestCjt(unittest.TestCase):
    def setUp(self):
        setglobals(starts=(0x20000,))

    def mem(self, patch=None):
        w = list(CJT)
        for i, v in (patch or {}).items():
            w[i] = v
        return prog(w, base=0x20000)

    def test_positive(self):
        r = run(self.mem(), 0x20000, CJT_END)
        self.assertNotIn("error", r, r)
        self.assertEqual(r["p4"], ["cjt"])
        self.assertEqual(r["jts"][0]["targets"], [0x20030 + 4 * i for i in range(8)])

    def test_second_mtctr(self):
        self.assertIn("error", run(self.mem({7: 0x7C0903A6}), 0x20000, CJT_END))

    def test_call_in_body(self):
        self.assertIn("error", run(self.mem({8: 0x48010001}), 0x20000, CJT_END))

    def test_unknown_base(self):                          # li r8 -> lwz r8,0(r3): base not constant
        self.assertIn("error", run(self.mem({1: 0x81030000}), 0x20000, CJT_END))

    def test_wide_mask(self):                             # rlwinm r7,r5,31,20,29: 10 free bits -> refused
        self.assertIn("error", run(self.mem({0: 0x54A7FD3A}), 0x20000, CJT_END))

    def test_target_out_of_body(self):                    # base 0x20040: last targets past the blr
        self.assertIn("error", run(self.mem({1: 0x39000040}), 0x20000, CJT_END))

    def test_ctr_decrement(self):                         # bdnz somewhere in the body
        self.assertIn("error", run(self.mem({8: 0x42000008}), 0x20000, CJT_END))

    def test_landing_between_entry_and_mtctr(self):
        P4.GBR[0x20008] = {0x30000}
        self.assertIn("error", run(self.mem(), 0x20000, CJT_END))


class TestReal(unittest.TestCase):
    """Mutated in-memory copies of the real functions (side EBOOT copy). Every mutation must be refused."""
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))
        from fdis import Img
        try:
            cls.img = Img()
        except OSError as e:     # release: the real-ELF checks need your own decrypted EBOOT.elf (env SAUD_ELF)
            raise unittest.SkipTest("no ELF: set SAUD_ELF to your own decrypted EBOOT.elf (%s)" % e)

    def body(self, a, e):
        return {p: self.img.u32(p) for p in range(a, e, 4)}

    def ana(self, mem, a, e, toc):
        r32 = lambda p: mem.get(p, self.img.u32(p))
        return P4.analyse(a, r32, e, toc)

    def setUp(self):
        setglobals(starts=(0x006FE358, 0x00494080, 0x00564E58))

    def test_6FE358(self):
        a, e = 0x006FE358, 0x006FF4A4
        toc = self.toc(a)
        m = self.body(a, e)
        self.assertNotIn("error", self.ana(m, a, e, toc))
        for pc, w, why in ((0x006FE778, 0x419D02D0, "ble->bgt"), (0x006FE770, 0x5520043E, "clrlwi 24->16"),
                           (0x006FEA40, 0x60000000, "b before landing -> nop"), (0x006FE774, 0x2B800019, "bound 0x18->0x19 reads past table"),
                           (0x006FE770, 0x5520063F, "clrlwi. (record form)")):
            mm = dict(m); mm[pc] = w
            self.assertIn("error", self.ana(mm, a, e, toc), why)

    def test_494080(self):
        a, e = 0x00494080, 0x00494180
        toc = self.toc(a)
        m = self.body(a, e)
        self.assertNotIn("error", self.ana(m, a, e, toc))
        for pc, w, why in ((0x0049408C, 0x54A7FD3A, "wider index mask"), (0x00494084, 0x81020000, "base from memory"),
                           (0x004940C0, 0x7D0903A6, "second mtctr"), (0x00494098, 0x20E7003C, "subfic 0x3C: targets past blr")):
            mm = dict(m); mm[pc] = w
            self.assertIn("error", self.ana(mm, a, e, toc), why)
        self.assertIn("error", self.ana(m, a, 0x004940E8, toc), "row end without the gap")

    def toc(self, a):
        # TOC from the OPD descriptor that names a (scan the data segment once)
        if not hasattr(TestReal, "_opd"):
            TestReal._opd = {}
            for va, end, off, fl in self.img.segs:
                if fl & 1:
                    continue
                for p in range(va, end - 8, 4):
                    w0 = self.img.u32(p)
                    t_ = self.img.u32(p + 4)
                    if w0 in (0x006FE358, 0x00494080, 0x00564E58) and w0 not in TestReal._opd \
                            and t_ is not None and any(v <= t_ < e_ and not f_ & 1 for v, e_, o_, f_ in self.img.segs):
                        TestReal._opd[w0] = t_
        return TestReal._opd[a]


if __name__ == "__main__":
    real = "--real" in sys.argv
    argv = [sys.argv[0]] + [x for x in sys.argv[1:] if x != "--real"]
    if not real:
        del TestReal
    unittest.main(argv=argv, verbosity=2)
