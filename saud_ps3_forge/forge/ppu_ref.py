# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Clean-room Python reference model of single-instruction PPU (PowerPC 64 + VMX/AltiVec subset) semantics.

NOT an emulator: no OS, no syscalls, no GPU, no threads, no game loop. One call executes ONE decoded 32-bit PPU word on
a plain State (32 x 64-bit GPRs, 32 x 128-bit VRs, CR, XER, LR, CTR, PC and a small big-endian byte buffer) and returns
the next state. Used by python -m forge lift-check to catch per-instruction lifting bugs on seeded random inputs.

Written from the public PowerISA 2.02 / Cell Broadband Engine PPU ISA documentation (original code).
"""
import dataclasses, struct

M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF


def s16(v): return v - 0x10000 if v & 0x8000 else v
def s32(v): v &= M32; return v - 0x100000000 if v & 0x80000000 else v
def s64(v): v &= M64; return v - (1 << 64) if v & (1 << 63) else v
def f32(u): return struct.unpack(">f", struct.pack(">I", u & M32))[0]
def u32f(x):
    try:
        return struct.unpack(">I", struct.pack(">f", x))[0]
    except OverflowError:
        return 0x7F800000 if x > 0 else 0xFF800000


def v_lanes_f32(v): return [f32(struct.unpack(">I", v[4 * i:4 * i + 4])[0]) for i in range(4)]
def v_from_f32(xs): return b"".join(struct.pack(">I", u32f(x)) for x in xs)
def v_from_u32(xs): return b"".join(struct.pack(">I", x & M32) for x in xs)


@dataclasses.dataclass
class State:
    gpr: list
    vr: list            # 32 x 16-byte big-endian vectors
    cr: int = 0
    xer: int = 0
    lr: int = 0
    ctr: int = 0
    pc: int = 0x10000
    mem_base: int = 0x20000
    mem: bytearray = dataclasses.field(default_factory=lambda: bytearray(0x1000))

    def copy(self):
        return State(list(self.gpr), list(self.vr), self.cr, self.xer, self.lr, self.ctr, self.pc, self.mem_base, bytearray(self.mem))

    def _mread(self, ea, n):
        o = (ea - self.mem_base) & M32
        if o + n > len(self.mem):
            raise IndexError("EA 0x%08X outside test memory" % ea)
        return bytes(self.mem[o:o + n])

    def _mwrite(self, ea, bs):
        o = (ea - self.mem_base) & M32
        if o + len(bs) > len(self.mem):
            raise IndexError("EA 0x%08X outside test memory" % ea)
        self.mem[o:o + len(bs)] = bs


def set_cr0(st, val):
    v = s64(val)
    bits = (8 if v < 0 else (4 if v > 0 else 2)) | (1 if (st.xer & 0x80000000) else 0)
    st.cr = (st.cr & 0x0FFFFFFF) | (bits << 28)


def set_xer_ca(st, carry):
    st.xer = (st.xer | 0x20000000) if carry else (st.xer & ~0x20000000)


def set_xer_ov(st, ov):
    if ov:
        st.xer |= 0xC0000000                 # SO | OV
    else:
        st.xer &= ~0x40000000                # clear OV, SO is sticky


def mask32(mb, me):
    m = 0
    i = mb & 31
    while True:
        m |= 1 << (31 - i)
        if i == (me & 31):
            break
        i = (i + 1) & 31
    return m


def mask64(mb, me):
    """PowerISA MASK(mb, me) on 64 bits (bit 0 = MSB); wraps when mb > me."""
    m = 0
    i = mb & 63
    while True:
        m |= 1 << (63 - i)
        if i == (me & 63):
            break
        i = (i + 1) & 63
    return m


def _cond_ok(bo, bi, cr, ctr_after):
    ctr_ok = bool(bo & 4) or ((ctr_after == 0) if (bo & 2) else (ctr_after != 0))
    bit = (cr >> (31 - bi)) & 1
    cond_ok = bool(bo & 16) or (bit == ((bo >> 3) & 1))
    return ctr_ok and cond_ok


def step(st: State, w: int):
    """Execute one 32-bit PPU instruction word on a copy of st -> (new_state, mnemonic). Raises NotImplementedError if uncovered."""
    s = st.copy()
    op = (w >> 26) & 63
    rt, ra, rb = (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
    rc = w & 1
    nxt = (s.pc + 4) & M64

    # ---- integer immediate
    if op == 14:                                                                 # addi
        s.gpr[rt] = ((0 if ra == 0 else s.gpr[ra]) + s16(w & 0xFFFF)) & M64
        s.pc = nxt; return s, "addi"
    if op == 15:                                                                 # addis
        s.gpr[rt] = ((0 if ra == 0 else s.gpr[ra]) + (s16(w & 0xFFFF) << 16)) & M64
        s.pc = nxt; return s, "addis"
    if op == 24:                                                                 # ori ra,rs,ui
        s.gpr[ra] = (s.gpr[rt] | (w & 0xFFFF)) & M64
        s.pc = nxt; return s, "ori"
    if op == 25:                                                                 # oris ra,rs,ui
        s.gpr[ra] = (s.gpr[rt] | ((w & 0xFFFF) << 16)) & M64
        s.pc = nxt; return s, "oris"
    if op == 26:                                                                 # xori ra,rs,ui
        s.gpr[ra] = (s.gpr[rt] ^ (w & 0xFFFF)) & M64
        s.pc = nxt; return s, "xori"
    if op == 28:                                                                 # andi. ra,rs,ui
        s.gpr[ra] = s.gpr[rt] & (w & 0xFFFF)
        set_cr0(s, s.gpr[ra]); s.pc = nxt; return s, "andi."
    if op == 21:                                                                 # rlwinm ra,rs,sh,mb,me
        sh, mb, me = rb, (w >> 6) & 31, (w >> 1) & 31
        v = s.gpr[rt] & M32
        rot = ((v << sh) | (v >> ((32 - sh) & 31))) & M32 if sh else v
        s.gpr[ra] = ((rot << 32) | rot) & mask64(mb + 32, me + 32)     # ROTL32 doubles the word; MASK on 64 bits
        if rc: set_cr0(s, s.gpr[ra])
        s.pc = nxt; return s, "rlwinm." if rc else "rlwinm"

    # ---- branches
    if op == 18:                                                                 # b / bl / ba / bla
        li = w & 0x03FFFFFC
        if li & 0x02000000: li -= 0x04000000
        aa, lk = (w >> 1) & 1, w & 1
        if lk: s.lr = nxt
        s.pc = (li if aa else s.pc + li) & M64
        return s, ("bla" if aa else "bl") if lk else ("ba" if aa else "b")
    if op == 16:                                                                 # bc
        bd = w & 0xFFFC
        if bd & 0x8000: bd -= 0x10000
        aa, lk = (w >> 1) & 1, w & 1
        if not (rt & 4): s.ctr = (s.ctr - 1) & M64
        if lk: s.lr = nxt
        s.pc = ((bd if aa else s.pc + bd) & M64) if _cond_ok(rt, ra, s.cr, s.ctr) else nxt
        return s, "bc"
    if op == 19 and ((w >> 1) & 0x3FF) == 16:                                    # bclr / blr
        lk = w & 1
        if not (rt & 4): s.ctr = (s.ctr - 1) & M64
        tgt = s.lr & ~3
        if lk: s.lr = nxt
        s.pc = tgt if _cond_ok(rt, ra, s.cr, s.ctr) else nxt
        return s, "bclr"

    # ---- big-endian load / store (D-form + update)
    ld_d = {34: (1, False, "lbz"), 35: (1, True, "lbzu"), 40: (2, False, "lhz"), 41: (2, True, "lhzu"),
            32: (4, False, "lwz"), 33: (4, True, "lwzu")}
    if op in ld_d:
        n, upd, mn = ld_d[op]
        ea = ((0 if ra == 0 else s.gpr[ra]) + s16(w & 0xFFFF)) & M64
        s.gpr[rt] = int.from_bytes(s._mread(ea, n), "big")
        if upd: s.gpr[ra] = ea
        s.pc = nxt; return s, mn
    if op == 58 and (w & 3) in (0, 1):                                           # ld / ldu
        upd = bool(w & 1)
        ea = ((0 if ra == 0 else s.gpr[ra]) + s16(w & 0xFFFC)) & M64
        s.gpr[rt] = int.from_bytes(s._mread(ea, 8), "big")
        if upd: s.gpr[ra] = ea
        s.pc = nxt; return s, "ldu" if upd else "ld"
    st_d = {38: (1, False, "stb"), 39: (1, True, "stbu"), 44: (2, False, "sth"), 45: (2, True, "sthu"),
            36: (4, False, "stw"), 37: (4, True, "stwu")}
    if op in st_d:
        n, upd, mn = st_d[op]
        ea = ((0 if ra == 0 else s.gpr[ra]) + s16(w & 0xFFFF)) & M64
        s._mwrite(ea, (s.gpr[rt] & ((1 << (8 * n)) - 1)).to_bytes(n, "big"))
        if upd: s.gpr[ra] = ea
        s.pc = nxt; return s, mn
    if op == 62 and (w & 3) in (0, 1):                                           # std / stdu
        upd = bool(w & 1)
        ea = ((0 if ra == 0 else s.gpr[ra]) + s16(w & 0xFFFC)) & M64
        s._mwrite(ea, (s.gpr[rt] & M64).to_bytes(8, "big"))
        if upd: s.gpr[ra] = ea
        s.pc = nxt; return s, "stdu" if upd else "std"

    # ---- opcode 31: integer arithmetic, shifts, indexed load/store, lvx/stvx
    if op == 31:
        xo9 = (w >> 1) & 0x1FF
        oe = (w >> 10) & 1
        xo10 = (w >> 1) & 0x3FF
        if xo9 in (266, 10, 40, 8, 235):                                         # add, addc, subf, subfc, mullw
            a, b = s.gpr[ra], s.gpr[rb]
            if xo9 in (266, 10):
                res = (a + b) & M64
                if xo9 == 10: set_xer_ca(s, a + b > M64)
                if oe: set_xer_ov(s, ((a ^ res) & (b ^ res) & (1 << 63)) != 0)
                mn = "addc" if xo9 == 10 else "add"
            elif xo9 in (40, 8):                                                 # subf rt,ra,rb -> rb - ra
                tot = ((~a) & M64) + b + 1
                res = tot & M64
                if xo9 == 8: set_xer_ca(s, tot > M64)
                if oe: set_xer_ov(s, (((~a) ^ res) & (b ^ res) & (1 << 63)) != 0)
                mn = "subfc" if xo9 == 8 else "subf"
            else:                                                                # mullw (signed 32x32 -> 64)
                prod = s32(a) * s32(b)
                res = prod & M64
                if oe: set_xer_ov(s, not (-0x80000000 <= prod <= 0x7FFFFFFF))
                mn = "mullw"
            s.gpr[rt] = res
            if rc: set_cr0(s, res)
            s.pc = nxt; return s, mn + ("o" if oe else "") + ("." if rc else "")
        if xo10 == 24:                                                           # slw ra,rs,rb
            sh = s.gpr[rb] & 0x3F
            s.gpr[ra] = 0 if sh >= 32 else ((s.gpr[rt] << sh) & M32)
            if rc: set_cr0(s, s.gpr[ra])
            s.pc = nxt; return s, "slw." if rc else "slw"
        if xo10 == 536:                                                          # srw ra,rs,rb
            sh = s.gpr[rb] & 0x3F
            s.gpr[ra] = 0 if sh >= 32 else ((s.gpr[rt] & M32) >> sh)
            if rc: set_cr0(s, s.gpr[ra])
            s.pc = nxt; return s, "srw." if rc else "srw"
        if xo10 == 824:                                                          # srawi ra,rs,sh (rb = sh)
            sh = rb
            sv = s32(s.gpr[rt])
            s.gpr[ra] = (sv >> sh) & M64
            set_xer_ca(s, sv < 0 and sh > 0 and ((s.gpr[rt] & ((1 << sh) - 1)) != 0))
            if rc: set_cr0(s, s.gpr[ra])
            s.pc = nxt; return s, "srawi." if rc else "srawi"
        ld_x = {87: (1, False, "lbzx"), 119: (1, True, "lbzux"), 279: (2, False, "lhzx"), 311: (2, True, "lhzux"),
                23: (4, False, "lwzx"), 55: (4, True, "lwzux"), 21: (8, False, "ldx"), 53: (8, True, "ldux")}
        if xo10 in ld_x:
            n, upd, mn = ld_x[xo10]
            ea = ((0 if ra == 0 else s.gpr[ra]) + s.gpr[rb]) & M64
            s.gpr[rt] = int.from_bytes(s._mread(ea, n), "big")
            if upd: s.gpr[ra] = ea
            s.pc = nxt; return s, mn
        st_x = {215: (1, False, "stbx"), 247: (1, True, "stbux"), 407: (2, False, "sthx"), 439: (2, True, "sthux"),
                151: (4, False, "stwx"), 183: (4, True, "stwux"), 149: (8, False, "stdx"), 181: (8, True, "stdux")}
        if xo10 in st_x:
            n, upd, mn = st_x[xo10]
            ea = ((0 if ra == 0 else s.gpr[ra]) + s.gpr[rb]) & M64
            s._mwrite(ea, (s.gpr[rt] & ((1 << (8 * n)) - 1)).to_bytes(n, "big"))
            if upd: s.gpr[ra] = ea
            s.pc = nxt; return s, mn
        if xo10 == 103:                                                          # lvx vD,rA,rB
            ea = (((0 if ra == 0 else s.gpr[ra]) + s.gpr[rb]) & ~0xF) & M64
            s.vr[rt] = s._mread(ea, 16)
            s.pc = nxt; return s, "lvx"
        if xo10 == 231:                                                          # stvx vS,rA,rB
            ea = (((0 if ra == 0 else s.gpr[ra]) + s.gpr[rb]) & ~0xF) & M64
            s._mwrite(ea, s.vr[rt])
            s.pc = nxt; return s, "stvx"

    # ---- opcode 4: VMX (AltiVec) subset
    if op == 4:
        vx = w & 0x7FF
        va = (w >> 6) & 31
        vc = w & 0x3F
        if vx == 10:                                                             # vaddfp
            s.vr[rt] = v_from_f32([f32(u32f(x + y)) for x, y in zip(v_lanes_f32(s.vr[ra]), v_lanes_f32(s.vr[rb]))])
            s.pc = nxt; return s, "vaddfp"
        if vx == 74:                                                             # vsubfp
            s.vr[rt] = v_from_f32([f32(u32f(x - y)) for x, y in zip(v_lanes_f32(s.vr[ra]), v_lanes_f32(s.vr[rb]))])
            s.pc = nxt; return s, "vsubfp"
        if vc == 46:                                                             # vmaddfp vD,vA,vC,vB (vA*vC + vB)
            A, C, B = v_lanes_f32(s.vr[ra]), v_lanes_f32(s.vr[va]), v_lanes_f32(s.vr[rb])
            s.vr[rt] = v_from_f32([f32(u32f(a * c + b)) for a, c, b in zip(A, C, B)])
            s.pc = nxt; return s, "vmaddfp"
        if vx == 1028:                                                           # vand
            s.vr[rt] = bytes(a & b for a, b in zip(s.vr[ra], s.vr[rb])); s.pc = nxt; return s, "vand"
        if vx == 1156:                                                           # vor
            s.vr[rt] = bytes(a | b for a, b in zip(s.vr[ra], s.vr[rb])); s.pc = nxt; return s, "vor"
        if vx == 1220:                                                           # vxor
            s.vr[rt] = bytes(a ^ b for a, b in zip(s.vr[ra], s.vr[rb])); s.pc = nxt; return s, "vxor"
        if vc == 43:                                                             # vperm vD,vA,vB,vC
            cat = s.vr[ra] + s.vr[rb]
            s.vr[rt] = bytes(cat[b & 0x1F] for b in s.vr[va])
            s.pc = nxt; return s, "vperm"

    raise NotImplementedError("uncovered PPU word 0x%08X (op=%d)" % (w, op))
