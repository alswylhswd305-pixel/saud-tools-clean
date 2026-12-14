# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests + negative controls for cfg_p5 (P5_VENEER_NORET, P5_UNION, P5_JTSEQ) and the runner's lifted-C++ forms.
# In-memory only; nothing is written anywhere.
#   python -B test_cfg_p5.py            (synthetic tests)
#   python -B test_cfg_p5.py --real     (+ real side-EBOOT checks: every toc_veneer row, 0x00564210 and mutations)
import json, os, re, sys, unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SIDEF = os.path.dirname(HERE)            # saud_ps3_forge/ (holds tools/)
sys.path.insert(0, os.path.join(HERE, "og"))
sys.path.insert(0, HERE)
import overnight_cfg5 as C5   # noqa: E402
import cfg_p4 as P4           # noqa: E402
import cfg_p5 as P5           # noqa: E402  (patches P4._fall_in and C5.jump_table)

TOC = 0x28000


def b(pc, t, link=False):
    return 0x48000000 | ((t - pc) & 0x03FFFFFC) | (1 if link else 0)


def ble(cr, pc, t):
    return 0x40800000 | ((4 * cr + 1) << 16) | ((t - pc) & 0xFFFC)


def setglobals(starts=(0x10000,)):
    P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(starts); P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(starts)
    C5.NORET.clear()


VEN = [0xF8410028, 0x3C420001, 0x3842FFFC, 0x3D60006F, 0x396B28A8, 0x7D6903A6, 0x4E800420]


class TestVeneer(unittest.TestCase):
    def tgt(self, ws, extra=()):
        mem = {0x10000 + 4 * i: w for i, w in enumerate(list(ws) + list(extra))}
        return P5.veneer_target(mem.get, 0x10000, 0x10000 + 4 * (len(ws) + len(extra)))

    def test_positive(self):
        self.assertEqual(self.tgt(VEN), 0x006F28A8)
        self.assertEqual(self.tgt(VEN, extra=[0x60000000, 0]), 0x006F28A8)          # padding after it
        v = list(VEN); v[4] = 0x616B28A8                                              # ori r11,r11,0x28A8
        self.assertEqual(self.tgt(v), 0x006F28A8)
        v = list(VEN); v[3] = 0x3D600070; v[4] = 0x396B8000                           # lis 0x70 ; addi -0x8000
        self.assertEqual(self.tgt(v), 0x006F8000)

    def test_negatives(self):
        for i, w, why in ((0, 0xF8410030, "std r2,48(r1)"), (3, 0x3D80006F, "lis r12"), (4, 0x398B28A8, "addi r12,r11"),
                          (5, 0x7D8903A6, "mtctr r12"), (6, 0x4E800020, "blr"), (6, 0x4E800421, "bctrl"),
                          (1, 0x3C620001, "addis r3,r2"), (2, 0x60000000, "nop instead of addi r2")):
            v = list(VEN); v[i] = w
            self.assertIsNone(self.tgt(v), why)
        self.assertIsNone(self.tgt(VEN, extra=[0x38600000]), "non-padding word after bctr")
        self.assertIsNone(self.tgt(VEN[:6]), "too short")


# ---- union: P opens a frame and falls into C = 'bl X ; nop' with X no-return
UP = [0x7C0802A6, 0xF821FF91, 0xF8010080, 0x38600001]          # 10000 mflr r0 ; stdu ; std r0 ; li r3,1
UC = [b(0x10010, 0x20000, link=True), 0x60000000]               # 10010 bl 0x20000 ; nop


class TestUnion(unittest.TestCase):
    def setUp(self):
        setglobals(starts=(0x10000, 0x10010, 0x20000))
        P4.OPD_STARTS.discard(0x10010)
        C5.NORET.add(0x20000)
        self.mem = {0x10000 + 4 * i: w for i, w in enumerate(UP + UC)}

    def go(self, mem=None, rows=((0x10010, 0x10018),)):
        m = mem or self.mem
        r32 = m.get
        r = P4.analyse(0x10000, r32, 0x10010, TOC)
        self.assertIn("error", r)
        return P5.analyse_union(0x10000, r32, 0x10010, TOC, list(rows), r["error"])

    def test_positive(self):
        r, ch = self.go()
        self.assertIsNotNone(r, ch)
        self.assertEqual(ch, [0x10010])
        self.assertEqual(r["p5_body_end"], 0x10018)
        self.assertEqual(r["noret_calls"], [0x10010])

    def test_outside_branch_into_chunk(self):
        P4.GBR[0x10010] = {0x30000}
        self.assertIsNone(self.go()[0])

    def test_branch_into_middle_of_chunk(self):
        P4.GBR[0x10014] = {0x30000}
        self.assertIsNone(self.go()[0])

    def test_chunk_is_opd(self):
        P4.OPD_STARTS.add(0x10010)
        self.assertIsNone(self.go()[0])

    def test_gap(self):
        self.assertIsNone(self.go(rows=((0x10014, 0x10018),))[0])

    def test_callee_returns(self):
        C5.NORET.discard(0x20000)                                     # X returns: path runs past the union
        self.assertIsNone(self.go()[0])

    def test_chunk_returns_with_open_frame(self):
        m = dict(self.mem); m[0x10010] = 0x60000000; m[0x10014] = 0x4E800020    # nop ; blr  (frame never popped)
        self.assertIsNone(self.go(mem=m)[0])

    def test_not_a_leave_error(self):
        self.assertIsNone(P5.analyse_union(0x10000, self.mem.get, 0x10010, TOC, [(0x10010, 0x10018)], "sc in body")[0])


# ---- P5_JTSEQ: table A (P4_JTLAND form) whose words end exactly at landing L2 of table B
def jtseq_prog(boundA=2):
    w = {}
    def put(pc, x): w[pc] = x
    put(0x10000, 0x3923FFDB)                    # addi r9,r3,-0x25
    put(0x10004, 0x5520063E)                    # clrlwi r0,r9,24
    put(0x10008, 0x2B800000 | boundA)           # cmplwi cr7,r0,boundA
    put(0x1000C, ble(7, 0x1000C, 0x10024))      # ble cr7,L1
    put(0x10010, 0x5520063E)                    # clrlwi r0,r9,24
    put(0x10014, 0x2B000001)                    # cmplwi cr6,r0,1
    put(0x10018, ble(6, 0x10018, 0x1004C))      # ble cr6,L2
    put(0x1001C, 0x38600000); put(0x10020, 0x4E800020)
    L1 = [0x81628000, 0x552915BA, 0x7C09582E, 0x7C0007B4, 0x7C005A14, 0x7C0903A6, 0x4E800420]
    for i, x in enumerate(L1):
        put(0x10024 + 4 * i, x)
    for i, x in enumerate((0x30, 0x38, 0x40)):  # table A, base 0x10040 -> 10070 10078 10080
        put(0x10040 + 4 * i, x)
    L2 = [0x81628004, 0x552915BA, 0x7C09582E, 0x7C0007B4, 0x7C005A14, 0x7C0903A6, 0x4E800420]
    for i, x in enumerate(L2):
        put(0x1004C + 4 * i, x)
    for i, x in enumerate((0x20, 0x28)):        # table B, base 0x10068 -> 10088 10090
        put(0x10068 + 4 * i, x)
    for i, k in enumerate((1, 2, 3, 4, 5)):
        put(0x10070 + 8 * i, 0x38600000 | k); put(0x10074 + 8 * i, 0x4E800020)
    w[TOC - 0x8000] = 0x10040
    w[TOC - 0x7FFC] = 0x10068
    return w


class TestJtseq(unittest.TestCase):
    END = 0x10098

    def setUp(self):
        setglobals()

    def ana(self, mem):
        return P4.analyse(0x10000, mem.get, self.END, TOC)

    def jt(self, mem, pc):
        wat = lambda p: mem.get(p) if 0x10000 <= p < self.END else None
        return C5.jump_table(wat, pc, mem.get, TOC)

    def test_positive(self):
        r = self.ana(jtseq_prog())
        self.assertNotIn("error", r, r.get("error"))
        self.assertEqual(sorted(sorted(j["targets"]) for j in r["jts"]), [[0x10070, 0x10078, 0x10080], [0x10088, 0x10090]])
        self.assertGreaterEqual(P5.STATS["jtseq_ok"], 1)

    def test_p4_alone_refuses(self):
        old = P4._fall_in
        P4._fall_in = P5._fall_in_p4
        try:
            self.assertIn("error", self.ana(jtseq_prog()))
        finally:
            P4._fall_in = old

    def test_branch_into_table_words(self):
        m = jtseq_prog(); m[0x1001C] = b(0x1001C, 0x10044)            # someone branches into table A's data
        self.assertIsInstance(self.jt(m, 0x10064), str)

    def test_table_shorter_than_gap(self):
        m = jtseq_prog(boundA=1)                                       # table A has 2 entries, 3 words before L2
        self.assertIsInstance(self.jt(m, 0x10064), str)

    def test_no_bctr_before_table(self):
        m = jtseq_prog(); m[0x1003C] = 0x4E800421                      # bctrl: flow returns into the 'table'
        self.assertIsInstance(self.jt(m, 0x10064), str)


class TestCppForms(unittest.TestCase):
    def test_sjlj_and_tramp(self):
        import run_p5 as R
        s = "        ctx->lr = 0x00560270; SAUD_GUEST_LONGJMP(ctx, func_00725344(ctx); DRAIN_TRAMPOLINE(ctx););"
        m = list(R.R4.CALLRE.finditer(s))
        self.assertEqual([(x.group(1), x.group(2)) for x in m], [("00560270", "00725344")])
        self.assertTrue(R.tramp_or_call("{ g_trampoline_fn = (void(*)(void*))func_00561CA4; return; }", 0x00561CA4))
        self.assertTrue(R.tramp_or_call("ctx->lr = 0x1; func_00561CA4(ctx);", 0x00561CA4))
        self.assertFalse(R.tramp_or_call("{ g_trampoline_fn = (void(*)(void*))func_00561CA8; return; }", 0x00561CA4))
        self.assertFalse(R.tramp_or_call("SAUD_GUEST_LONGJMP(ctx, func_00725344(ctx);", 0x00561CA4))


@unittest.skipUnless("--real" in sys.argv, "real checks need --real")
class TestReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(SIDEF, "tools"))
        from fdis import Img
        cls.img = Img()
        with open(os.path.join(SIDEF, "cache", "push3_index.json"), encoding="utf-8") as f:
            cls.idx = json.load(f)

    def test_every_named_veneer(self):
        n = dec = 0
        for k, (end, st, nm) in self.idx.items():
            m = re.match(r"toc_veneer_to_([0-9A-F]{8})$", nm or "")
            if not m or st != "green":
                continue
            n += 1
            t = P5.veneer_target(self.img.u32, int(k, 16), end)
            if t is not None:
                dec += 1
                self.assertEqual(t, int(m.group(1), 16), k)
        print("\n   named toc_veneer rows %d, decoded by the exact pattern %d (all targets equal the name)" % (n, dec))
        self.assertGreater(dec, 0)

    def ana(self, mem, a, e, toc):
        return P4.analyse(a, lambda p: mem.get(p, self.img.u32(p)), e, toc)

    def test_564210(self):
        a, e = 0x00564210, int(self.idx["0x00564210"][0])
        setglobals(starts=(a,))
        toc = self.toc(a)
        m = {}
        r = self.ana(m, a, e, toc)
        self.assertNotIn("error", r, r.get("error"))
        lands = {j.get("ng_land") for j in r["jts"]}
        self.assertTrue({0x0056495C, 0x0056498C} <= lands, sorted("0x%08X" % x for x in lands if x))
        print("\n   0x00564210: %d tables, landings via P5_JTSEQ ok" % len(r["jts"]))
        old = P4._fall_in
        P4._fall_in = P5._fall_in_p4
        try:
            self.assertIn("error", self.ana(m, a, e, toc), "P4 alone must refuse")
        finally:
            P4._fall_in = old
        for pc, w, why in ((0x00564924, 0x28850005, "table before L2 bound 4->5: its words run into L2"),
                           (0x00564944, 0x4E800421, "bctr->bctrl before L2"),
                           (0x0056470C, 0x419D0250, "guard ble->bgt")):
            mm = {pc: w}
            self.assertIn("error", self.ana(mm, a, e, toc), why)

    def toc(self, a):
        for va, end, off, fl in self.img.segs:
            if fl & 1:
                continue
            for p in range(va, end - 8, 4):
                if self.img.u32(p) == a:
                    t_ = self.img.u32(p + 4)
                    if t_ is not None and any(v <= t_ < e_ and not f_ & 1 for v, e_, o_, f_ in self.img.segs):
                        return t_
        raise AssertionError("no OPD for 0x%08X" % a)


if __name__ == "__main__":
    argv = [x for x in sys.argv if x != "--real"]
    unittest.main(argv=argv, verbosity=2)
