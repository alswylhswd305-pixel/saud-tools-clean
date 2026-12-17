# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""lift-check: correct and intentionally buggy lifted-C fixtures (invented) for every covered PPU instruction class."""
import json, os, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import lift_check as LC, ppu_ref  # noqa: E402


def D(op, rt, ra, d): return (op << 26) | (rt << 21) | (ra << 16) | (d & 0xFFFF)
def DS(op, rt, ra, d, xo): return (op << 26) | (rt << 21) | (ra << 16) | (d & 0xFFFC) | xo
def X(rt, ra, rb, xo, rc=0): return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc
def XO(rt, ra, rb, xo, oe=0, rc=0): return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (oe << 10) | (xo << 1) | rc
def RLW(rs, ra, sh, mb, me, rc=0): return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1) | rc
def B(off, lk=0): return (18 << 26) | (off & 0x03FFFFFC) | lk
def BC(bo, bi, off, lk=0): return (16 << 26) | (bo << 21) | (bi << 16) | (off & 0xFFFC) | lk
def BCLR(bo, bi, lk=0): return (19 << 26) | (bo << 21) | (bi << 16) | (16 << 1) | lk
def VX(vd, va, vb, xo): return (4 << 26) | (vd << 21) | (va << 16) | (vb << 11) | xo
def VA(vd, va, vb, vc, xo): return (4 << 26) | (vd << 21) | (va << 16) | (vb << 11) | (vc << 6) | xo


def cr0(r):
    return ("{ int64_t __v = (int64_t)ctx->gpr[%d]; uint32_t __c = __v < 0 ? 8 : (__v > 0 ? 4 : 2); "
            "__c |= (ctx->xer >> 31) & 1; ctx->cr = (ctx->cr & 0x0FFFFFFFu) | (__c << 28); }" % r)


def setca(cond):
    return "if (%s) ctx->xer |= 0x20000000u; else ctx->xer &= ~0x20000000u;" % cond


def lanes(fmt, n=4):
    return " ".join(fmt.format(i=i) for i in range(n))


GOOD = [
    ("addi", D(14, 3, 4, -5), "ctx->gpr[3] = ctx->gpr[4] + (int64_t)(int16_t)0xFFFB;"),
    ("li", D(14, 3, 0, 0x7FFF), "ctx->gpr[3] = 0x7FFF;"),
    ("addis", D(15, 3, 4, 0x8001), "ctx->gpr[3] = ctx->gpr[4] + ((uint64_t)(int64_t)(int16_t)0x8001 << 16);"),
    ("add", XO(3, 4, 5, 266), "ctx->gpr[3] = ctx->gpr[4] + ctx->gpr[5];"),
    ("add.", XO(3, 4, 5, 266, rc=1), "ctx->gpr[3] = ctx->gpr[4] + ctx->gpr[5]; " + cr0(3)),
    ("addo", XO(3, 4, 5, 266, oe=1), "{ uint64_t a = ctx->gpr[4], b = ctx->gpr[5]; uint64_t r = a + b; ctx->gpr[3] = r; "
                                     "if (((a ^ r) & (b ^ r)) >> 63) ctx->xer |= 0xC0000000u; else ctx->xer &= ~0x40000000u; }"),
    ("addc", XO(3, 4, 5, 10), "{ uint64_t a = ctx->gpr[4]; ctx->gpr[3] = a + ctx->gpr[5]; " + setca("ctx->gpr[3] < a") + " }"),
    ("subf", XO(3, 4, 5, 40), "ctx->gpr[3] = ctx->gpr[5] - ctx->gpr[4];"),
    ("subf.", XO(3, 4, 5, 40, rc=1), "ctx->gpr[3] = ctx->gpr[5] - ctx->gpr[4]; " + cr0(3)),
    ("mullw", XO(3, 4, 5, 235), "ctx->gpr[3] = (uint64_t)((int64_t)(int32_t)ctx->gpr[4] * (int64_t)(int32_t)ctx->gpr[5]);"),
    ("ori", D(24, 4, 3, 0x1234), "ctx->gpr[3] = ctx->gpr[4] | 0x1234;"),
    ("oris", D(25, 4, 3, 0x8765), "ctx->gpr[3] = ctx->gpr[4] | ((uint64_t)0x8765 << 16);"),
    ("xori", D(26, 4, 3, 0xFFFF), "ctx->gpr[3] = ctx->gpr[4] ^ 0xFFFF;"),
    ("andi.", D(28, 4, 3, 0xF0F0), "ctx->gpr[3] = ctx->gpr[4] & 0xF0F0; " + cr0(3)),
    ("rlwinm", RLW(4, 3, 5, 0, 26), "{ uint32_t v = (uint32_t)ctx->gpr[4]; uint32_t r = (v << 5) | (v >> 27); ctx->gpr[3] = r & 0xFFFFFFE0u; }"),
    ("clrlwi.", RLW(4, 3, 0, 24, 31, 1), "ctx->gpr[3] = ctx->gpr[4] & 0xFF; " + cr0(3)),
    ("slw", X(4, 3, 5, 24), "{ uint64_t n = ctx->gpr[5] & 0x3F; ctx->gpr[3] = n >= 32 ? 0 : (uint32_t)((uint32_t)ctx->gpr[4] << n); }"),
    ("srw", X(4, 3, 5, 536), "{ uint64_t n = ctx->gpr[5] & 0x3F; ctx->gpr[3] = n >= 32 ? 0 : ((uint32_t)ctx->gpr[4] >> n); }"),
    ("srawi", X(4, 3, 4, 824), "{ int32_t v = (int32_t)ctx->gpr[4]; ctx->gpr[3] = (uint64_t)(int64_t)(v >> 4); " + setca("v < 0 && (v & 0xF)") + " }"),
    ("b", B(0x40), "goto loc_00010040;"),
    ("b back", B(-0x10), "goto loc_0000FFF0;"),
    ("bl", B(0x100, 1), "ctx->lr = 0x10004; func_00010100(ctx);"),
    ("beq", BC(12, 2, 0x20), "if (ctx->cr & 0x20000000u) goto loc_00010020;"),
    ("bne cr7", BC(4, 30, 0x20), "if (!(ctx->cr & 0x2u)) goto loc_00010020;"),
    ("bdnz", BC(16, 0, -0x10), "if (--ctx->ctr != 0) goto loc_0000FFF0;"),
    ("blr", BCLR(20, 0), "return;"),
    ("beqlr", BCLR(12, 2), "if (ctx->cr & 0x20000000u) return;"),
    ("lbz", D(34, 3, 4, 8), "ctx->gpr[3] = vm_read8(ctx->gpr[4] + 8);"),
    ("lhz", D(40, 3, 4, -2), "ctx->gpr[3] = vm_read16(ctx->gpr[4] + (int64_t)-2);"),
    ("lwz", D(32, 3, 4, 12), "ctx->gpr[3] = vm_read32(ctx->gpr[4] + 12);"),
    ("lwzu", D(33, 3, 4, -4), "{ uint64_t ea = ctx->gpr[4] + (int64_t)-4; ctx->gpr[3] = vm_read32(ea); ctx->gpr[4] = ea; }"),
    ("ld", DS(58, 3, 4, 16, 0), "ctx->gpr[3] = vm_read64(ctx->gpr[4] + 16);"),
    ("ldu", DS(58, 3, 4, 8, 1), "{ uint64_t ea = ctx->gpr[4] + 8; ctx->gpr[3] = vm_read64(ea); ctx->gpr[4] = ea; }"),
    ("lwzx", X(3, 4, 5, 23), "ctx->gpr[3] = vm_read32(ctx->gpr[4] + ctx->gpr[5]);"),
    ("lbzx", X(3, 4, 5, 87), "ctx->gpr[3] = vm_read8(ctx->gpr[4] + ctx->gpr[5]);"),
    ("ldx", X(3, 4, 5, 21), "ctx->gpr[3] = vm_read64(ctx->gpr[4] + ctx->gpr[5]);"),
    ("stb", D(38, 3, 4, 1), "vm_write8(ctx->gpr[4] + 1, (uint8_t)ctx->gpr[3]);"),
    ("sth", D(44, 3, 4, 2), "vm_write16(ctx->gpr[4] + 2, (uint16_t)ctx->gpr[3]);"),
    ("stw", D(36, 3, 4, -8), "vm_write32(ctx->gpr[4] + (int64_t)-8, (uint32_t)ctx->gpr[3]);"),
    ("stwu", D(37, 3, 4, -16), "{ uint64_t ea = ctx->gpr[4] + (int64_t)-16; vm_write32(ea, (uint32_t)ctx->gpr[3]); ctx->gpr[4] = ea; }"),
    ("std", DS(62, 3, 4, 24, 0), "vm_write64(ctx->gpr[4] + 24, ctx->gpr[3]);"),
    ("stdu", DS(62, 3, 4, -32, 1), "{ uint64_t ea = ctx->gpr[4] + (int64_t)-32; vm_write64(ea, ctx->gpr[3]); ctx->gpr[4] = ea; }"),
    ("stwx", X(3, 4, 5, 151), "vm_write32(ctx->gpr[4] + ctx->gpr[5], (uint32_t)ctx->gpr[3]);"),
    ("sthx", X(3, 4, 5, 407), "vm_write16(ctx->gpr[4] + ctx->gpr[5], (uint16_t)ctx->gpr[3]);"),
    ("stdx", X(3, 4, 5, 149), "vm_write64(ctx->gpr[4] + ctx->gpr[5], ctx->gpr[3]);"),
    ("vaddfp", VX(1, 2, 3, 10), lanes("vr_set_f32(1, {i}, vr_f32(2, {i}) + vr_f32(3, {i}));")),
    ("vsubfp", VX(1, 2, 3, 74), lanes("vr_set_f32(1, {i}, vr_f32(2, {i}) - vr_f32(3, {i}));")),
    ("vmaddfp", VA(1, 2, 3, 4, 46), lanes("vr_set_f32(1, {i}, (float)((double)vr_f32(2, {i}) * vr_f32(4, {i}) + vr_f32(3, {i})));")),
    ("vand", VX(1, 2, 3, 1028), lanes("vr_set_u32(1, {i}, vr_u32(2, {i}) & vr_u32(3, {i}));")),
    ("vor", VX(1, 2, 3, 1156), lanes("vr_set_u32(1, {i}, vr_u32(2, {i}) | vr_u32(3, {i}));")),
    ("vxor", VX(1, 2, 3, 1220), lanes("vr_set_u32(1, {i}, vr_u32(2, {i}) ^ vr_u32(3, {i}));")),
    ("vperm", VA(1, 2, 3, 4, 43), lanes("vr_set_u8(1, {i}, (vr_u8(4, {i}) & 0x10) ? vr_u8(3, vr_u8(4, {i}) & 0xF) : vr_u8(2, vr_u8(4, {i}) & 0xF));", 16)),
    ("lvx", X(1, 4, 5, 103), "vr_load(1, (ctx->gpr[4] + ctx->gpr[5]) & ~0xFULL);"),
    ("stvx", X(1, 4, 5, 231), "vr_store(1, (ctx->gpr[4] + ctx->gpr[5]) & ~0xFULL);"),
]

# (name, word, buggy C, a field that must be reported)
BAD = [
    ("subf operands swapped", XO(3, 4, 5, 40), "ctx->gpr[3] = ctx->gpr[4] - ctx->gpr[5];", "r3"),
    ("addis without shift", D(15, 3, 4, 0x8001), "ctx->gpr[3] = ctx->gpr[4] + (int64_t)(int16_t)0x8001;", "r3"),
    ("lwz little-endian", D(32, 3, 4, 12), "ctx->gpr[3] = bswap32(vm_read32(ctx->gpr[4] + 12));", "r3"),
    ("stw writes 8 bytes", D(36, 3, 4, -8), "vm_write64(ctx->gpr[4] + (int64_t)-8, ctx->gpr[3]);", "mem@"),
    ("lwzu no update", D(33, 3, 4, -4), "ctx->gpr[3] = vm_read32(ctx->gpr[4] + (int64_t)-4);", "r4"),
    ("srawi no carry", X(4, 3, 4, 824), "{ int32_t v = (int32_t)ctx->gpr[4]; ctx->gpr[3] = (uint64_t)(int64_t)(v >> 4); }", "xer"),
    ("srawi logical shift", X(4, 3, 4, 824), "{ uint32_t v = (uint32_t)ctx->gpr[4]; ctx->gpr[3] = v >> 4; " + setca("(int32_t)v < 0 && (v & 0xF)") + " }", "r3"),
    ("andi. no CR0", D(28, 4, 3, 0xF0F0), "ctx->gpr[3] = ctx->gpr[4] & 0xF0F0;", "cr"),
    ("add. SO not copied", XO(3, 4, 5, 266, rc=1), "ctx->gpr[3] = ctx->gpr[4] + ctx->gpr[5]; { int64_t v = (int64_t)ctx->gpr[3]; "
     "uint32_t c = v < 0 ? 8 : (v > 0 ? 4 : 2); ctx->cr = (ctx->cr & 0x0FFFFFFFu) | (c << 28); }", "cr"),
    ("mullw unsigned", XO(3, 4, 5, 235), "ctx->gpr[3] = (uint64_t)(uint32_t)ctx->gpr[4] * (uint32_t)ctx->gpr[5];", "r3"),
    ("rlwinm wrong mask", RLW(4, 3, 5, 0, 26), "{ uint32_t v = (uint32_t)ctx->gpr[4]; uint32_t r = (v << 5) | (v >> 27); ctx->gpr[3] = r & 0x07FFFFFFu; }", "r3"),
    ("slw no 32+ check", X(4, 3, 5, 24), "ctx->gpr[3] = (uint32_t)((uint32_t)ctx->gpr[4] << (ctx->gpr[5] & 0x1F));", "r3"),
    ("bdnz no decrement", BC(16, 0, -0x10), "if (ctx->ctr != 0) goto loc_0000FFF0;", "ctr"),
    ("beq wrong bit", BC(12, 2, 0x20), "if (ctx->cr & 0x40000000u) goto loc_00010020;", "next_pc"),
    ("bl no link", B(0x100, 1), "func_00010100(ctx);", "lr"),
    ("vsubfp reversed", VX(1, 2, 3, 74), lanes("vr_set_f32(1, {i}, vr_f32(3, {i}) - vr_f32(2, {i}));"), "v1"),
    ("vperm wrong select", VA(1, 2, 3, 4, 43), lanes("vr_set_u8(1, {i}, (vr_u8(4, {i}) & 0x10) ? vr_u8(2, vr_u8(4, {i}) & 0xF) : vr_u8(3, vr_u8(4, {i}) & 0xF));", 16), "v1"),
    ("lvx unaligned", X(1, 4, 5, 103), "vr_load(1, ctx->gpr[4] + ctx->gpr[5] + 4);", "v1"),
]


def snips(rows, pc=0x10000):
    return [{"word": w, "pc": pc, "c": c, "name": n} for n, w, c, *_ in rows]


class Base:
    backend = None

    def setUp(self):
        if self.backend == "cc" and not LC.find_cc():
            self.skipTest("no C compiler (gcc / clang / cc) on this machine")

    def test_correct_lifts_pass(self):
        res = LC.check(snips(GOOD), trials=24, backend=self.backend)
        bad = [(GOOD[r["index"]][0], r["status"], r.get("reason"), r["mismatches"][:1]) for r in res if r["status"] != "pass"]
        self.assertEqual(bad, [])
        self.assertTrue(all(r["backend"] == self.backend for r in res))

    def test_buggy_lifts_are_caught_with_exact_field(self):
        res = LC.check(snips(BAD), trials=24, backend=self.backend)
        for (name, w, c, field), r in zip(BAD, res):
            self.assertEqual(r["status"], "mismatch", (name, r.get("reason")))
            fields = {f["field"] for m in r["mismatches"] for f in m["fields"]}
            self.assertTrue(any(f.startswith(field) for f in fields), (name, fields))


class TestEval(Base, unittest.TestCase):
    backend = "eval"


class TestCompiler(Base, unittest.TestCase):
    backend = "cc"


class TestReferenceModel(unittest.TestCase):
    def st(self):
        return ppu_ref.State([0] * 32, [bytes(16)] * 32)

    def test_coverage_of_required_mnemonics(self):
        need = {"add", "addi", "addis", "subf", "mullw", "ori", "oris", "andi.", "xori", "rlwinm", "slw", "srw", "srawi",
                "b", "bl", "bc", "bclr", "lbz", "lhz", "lwz", "ld", "stb", "sth", "stw", "std", "lwzu", "lwzx", "stwu", "stdx",
                "vaddfp", "vsubfp", "vmaddfp", "vand", "vor", "vxor", "vperm", "lvx", "stvx"}
        got = set()
        for n, w, c in GOOD:
            s = self.st(); s.gpr[4] = LC.MEM_BASE + 0x400; s.gpr[5] = 0x10
            mn = ppu_ref.step(s, w)[1]
            got.add(mn if mn == "andi." else mn.rstrip("."))
        self.assertEqual(need - got, set())

    def test_known_values(self):
        s = self.st(); s.gpr[4] = 0x80000000; s.gpr[5] = 0xFFFFFFFF
        r, _ = ppu_ref.step(s, X(4, 3, 4, 824))                 # srawi r3,r4,4
        self.assertEqual(r.gpr[3], 0xFFFFFFFFF8000000); self.assertFalse(r.xer & 0x20000000)
        s.gpr[4] = 0xFFFFFFFF
        r, _ = ppu_ref.step(s, X(4, 3, 4, 824))
        self.assertTrue(r.xer & 0x20000000)
        s.gpr[4], s.gpr[5] = 0x7FFFFFFFFFFFFFFF, 1
        r, _ = ppu_ref.step(s, XO(3, 4, 5, 266, oe=1, rc=1))   # addo.
        self.assertEqual(r.xer & 0xC0000000, 0xC0000000); self.assertEqual(r.cr >> 28, 0x9)

    def test_uncovered_word_reported(self):
        res = LC.check([{"word": 0xFC00002A, "pc": 0x10000, "c": ";", "name": None}], trials=2, backend="eval")
        self.assertEqual(res[0]["status"], "uncovered")


class TestCli(unittest.TestCase):
    def test_marker_file(self):
        txt = "".join("/* @insn 0x%08X */ %s\n" % (w, c) for n, w, c in GOOD[:3]) + \
              "/* @insn 0x%08X @pc 0x00010000 */ %s\n" % (BAD[0][1], BAD[0][2])
        with tempfile.TemporaryDirectory() as td:
            p_in, out = os.path.join(td, "lifted.c"), os.path.join(td, "out")
            with open(p_in, "w") as f:
                f.write(txt)
            p = subprocess.run([sys.executable, "-B", "-m", "forge", "lift-check", p_in, "--backend", "eval", "--trials", "8", "--out", out],
                               cwd=FORGE, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["by_status"], {"pass": 3, "mismatch": 1})
            with open(os.path.join(out, "lift_check.md")) as f:
                self.assertIn("r3 expected", f.read())


if __name__ == "__main__":
    unittest.main()
