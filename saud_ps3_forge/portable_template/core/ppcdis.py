# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Added 2026-12-13 (Claude side pass, staged copy). Own code, standard library only.
"""Compact PowerPC (PPU) text decoder for the forge: the common integer / branch / load-store forms only.
Anything else prints as '.long 0xXXXXXXXX' (never a guessed mnemonic). Used by the forge_disasm MCP tool so an
assistant can read a body without capstone."""
from .ppcbits import fld, s16, OP, RT, RA, RB, XO10

D_FORM = {32: "lwz", 33: "lwzu", 34: "lbz", 35: "lbzu", 36: "stw", 37: "stwu", 38: "stb", 39: "stbu", 40: "lhz",
          41: "lhzu", 42: "lha", 43: "lhau", 44: "sth", 45: "sthu", 48: "lfs", 49: "lfsu", 50: "lfd", 51: "lfdu",
          52: "stfs", 53: "stfsu", 54: "stfd", 55: "stfdu"}
X31 = {23: "lwzx", 87: "lbzx", 151: "stwx", 215: "stbx", 279: "lhzx", 407: "sthx", 21: "ldx", 149: "stdx",
       266: "add", 40: "subf", 10: "addc", 8: "subfc", 138: "adde", 136: "subfe", 235: "mullw", 233: "mulld",
       491: "divw", 459: "divwu", 489: "divd", 457: "divdu", 28: "and", 60: "andc", 444: "or", 124: "nor",
       316: "xor", 284: "eqv", 476: "nand", 412: "orc", 24: "slw", 536: "srw", 792: "sraw", 27: "sld", 539: "srd",
       794: "srad", 26: "cntlzw", 58: "cntlzd", 954: "extsb", 922: "extsh", 986: "extsw", 104: "neg",
       103: "lvx", 231: "stvx", 535: "lfsx", 599: "lfdx", 663: "stfsx", 727: "stfdx"}
SPR = {1: "xer", 8: "lr", 9: "ctr"}
CRB = ["lt", "gt", "eq", "so"]


def _r(n):
    return "r%d" % n


def _bc_name(bo, bi, tail):
    crf, bit = bi // 4, CRB[bi % 4]
    cr = "" if crf == 0 else "cr%d," % crf
    if bo & 0x14 == 0x14:
        return "b" + tail, ""
    if bo & 0x04:                         # no ctr decrement: plain conditional
        t = bo & 0x08
        name = {("lt", 8): "blt", ("lt", 0): "bge", ("gt", 8): "bgt", ("gt", 0): "ble", ("eq", 8): "beq",
                ("eq", 0): "bne", ("so", 8): "bso", ("so", 0): "bns"}[(bit, t)]
        return name + tail, cr
    return ("bdnz" if not bo & 0x02 else "bdz") + tail, cr


def dis(w, pc):
    op = OP(w)
    rt, ra, rb = RT(w), RA(w), RB(w)
    if w == 0x60000000:
        return "nop"
    if op == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000:
            li -= 0x04000000
        t = (li if w & 2 else pc + li) & 0xFFFFFFFF
        return "%s 0x%08X" % ("bl" if w & 1 else "b", t)
    if op == 16:
        bo, bi = fld(w, 6, 10), fld(w, 11, 15)
        t = (s16(w & 0xFFFC) if w & 2 else pc + s16(w & 0xFFFC)) & 0xFFFFFFFF
        n, cr = _bc_name(bo, bi, "l" if w & 1 else "")
        return "%s %s0x%08X" % (n, cr, t)
    if op == 19:
        x = XO10(w)
        if x in (16, 528):
            bo, bi = fld(w, 6, 10), fld(w, 11, 15)
            base = "lr" if x == 16 else "ctr"
            n, cr = _bc_name(bo, bi, base + ("l" if w & 1 else ""))
            if n.startswith("b" + base):
                return n
            return ("%s %s" % (n, cr.rstrip(","))).strip()
        if x == 150:
            return "isync"
    if op == 14:
        return "li %s,%d" % (_r(rt), s16(w & 0xFFFF)) if ra == 0 else "addi %s,%s,%d" % (_r(rt), _r(ra), s16(w & 0xFFFF))
    if op == 15:
        return "lis %s,0x%X" % (_r(rt), w & 0xFFFF) if ra == 0 else "addis %s,%s,0x%X" % (_r(rt), _r(ra), w & 0xFFFF)
    if op in (12, 13):
        return "addic%s %s,%s,%d" % ("." if op == 13 else "", _r(rt), _r(ra), s16(w & 0xFFFF))
    if op == 8:
        return "subfic %s,%s,%d" % (_r(rt), _r(ra), s16(w & 0xFFFF))
    if op == 7:
        return "mulli %s,%s,%d" % (_r(rt), _r(ra), s16(w & 0xFFFF))
    if op in (10, 11):
        crf, L = fld(w, 6, 8), fld(w, 10, 10)
        n = ("cmpl" if op == 10 else "cmp") + ("d" if L else "w") + "i"
        imm = (w & 0xFFFF) if op == 10 else s16(w & 0xFFFF)
        return "%s cr%d,%s,%s" % (n, crf, _r(ra), hex(imm) if op == 10 else imm)
    if op in (24, 25, 26, 27, 28, 29):
        n = {24: "ori", 25: "oris", 26: "xori", 27: "xoris", 28: "andi.", 29: "andis."}[op]
        return "%s %s,%s,0x%X" % (n, _r(ra), _r(rt), w & 0xFFFF)
    if op in (20, 21, 23):
        sh, mb, me = fld(w, 16, 20), fld(w, 21, 25), fld(w, 26, 30)
        n = {20: "rlwimi", 21: "rlwinm", 23: "rlwnm"}[op] + ("." if w & 1 else "")
        return "%s %s,%s,%s,%d,%d" % (n, _r(ra), _r(rt), _r(sh) if op == 23 else sh, mb, me)
    if op == 30:
        xo = (w >> 2) & 7
        sh = fld(w, 16, 20) | (((w >> 1) & 1) << 5)
        m = fld(w, 21, 26)
        m = ((m & 1) << 5) | (m >> 1)
        n = {0: "rldicl", 1: "rldicr", 2: "rldic", 3: "rldimi"}.get(xo)
        if n:
            return "%s%s %s,%s,%d,%d" % (n, "." if w & 1 else "", _r(ra), _r(rt), sh, m)
    if op in D_FORM:
        r = ("f%d" % rt) if op >= 48 else _r(rt)
        return "%s %s,%d(%s)" % (D_FORM[op], r, s16(w & 0xFFFF), _r(ra))
    if op == 58 and (w & 3) in (0, 1, 2):
        return "%s %s,%d(%s)" % (("ld", "ldu", "lwa")[w & 3], _r(rt), s16(w & 0xFFFC), _r(ra))
    if op == 62 and (w & 3) in (0, 1):
        return "%s %s,%d(%s)" % (("std", "stdu")[w & 3], _r(rt), s16(w & 0xFFFC), _r(ra))
    if op == 17 and w == 0x44000002:
        return "sc"
    if op == 31:
        x = XO10(w)
        dot = "." if w & 1 else ""
        if x in (339, 467):
            spr = (fld(w, 16, 20) << 5) | fld(w, 11, 15)
            nm = SPR.get(spr)
            if nm:
                return ("mf%s %s" if x == 339 else "mt%s %s") % (nm, _r(rt))
        if x == 19:
            return "mfcr %s" % _r(rt)
        if x == 144:
            return "mtcrf 0x%X,%s" % (fld(w, 12, 19), _r(rt))
        if x == 444 and rt == rb:
            return "mr%s %s,%s" % (dot, _r(ra), _r(rt))
        if x in (0, 32):
            return "%s cr%d,%s,%s" % (("cmp" if x == 0 else "cmpl") + ("d" if fld(w, 10, 10) else "w"), fld(w, 6, 8), _r(ra), _r(rb))
        if x == 824:
            return "srawi%s %s,%s,%d" % (dot, _r(ra), _r(rt), rb)
        if (x >> 1) == 413:
            return "sradi%s %s,%s,%d" % (dot, _r(ra), _r(rt), rb | ((w >> 1) & 1) << 5)
        xo9 = x & 0x1FF
        nm = X31.get(x) or X31.get(xo9)
        if nm:
            if nm in ("and", "andc", "or", "nor", "xor", "eqv", "nand", "orc", "slw", "srw", "sraw", "sld", "srd", "srad"):
                return "%s%s %s,%s,%s" % (nm, dot, _r(ra), _r(rt), _r(rb))
            if nm in ("cntlzw", "cntlzd", "extsb", "extsh", "extsw"):
                return "%s%s %s,%s" % (nm, dot, _r(ra), _r(rt))
            if nm == "neg":
                return "neg%s %s,%s" % (dot, _r(rt), _r(ra))
            if nm in ("lvx", "stvx"):
                return "%s v%d,%s,%s" % (nm, rt, _r(ra), _r(rb))
            if nm in ("lfsx", "lfdx", "stfsx", "stfdx"):
                return "%s f%d,%s,%s" % (nm, rt, _r(ra), _r(rb))
            return "%s%s %s,%s,%s" % (nm, dot, _r(rt), _r(ra), _r(rb))
    return ".long 0x%08X" % w


def listing(elf, a, e, targets_of=None):
    """-> list of dicts {addr, word, text, target_mark}"""
    out = []
    tg = set()
    for p in range(a, e, 4):
        w = elf.u32(p)
        if w is None:
            break
        from .ppcbits import branch
        b = branch(w, p)
        if b and b[1] is not None and a <= b[1] < e:
            tg.add(b[1])
    for p in range(a, e, 4):
        w = elf.u32(p)
        if w is None:
            break
        out.append({"addr": "0x%08X" % p, "word": "%08X" % w, "text": dis(w, p), "branch_target": p in tg})
    return out
