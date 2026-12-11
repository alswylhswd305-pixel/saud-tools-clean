# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_funcmap_sem.py -- semantic rules for the SAUD Function Identity Map (written from the PowerPC ISA, no copied code).

One PPU interpreter, two modes:
  * symbolic (rule "leafsem"): every path through a function WITHOUT loops is executed with symbolic arguments; conditional
    branches fork. Every word must be modelled, every path must restore r1/lr/r2/r14-r31/f14-f31/v20-v31/CR2-CR4. The result
    is an exact per-path summary (conditions -> stores, calls, return values); its hash is part of the name, so any change
    of the bytes that changes behaviour changes the identity.
  * concrete (rule "libsem"): leaf functions with loops are run on a fixed, seeded set of test vectors and compared with
    reference library behaviour (memset, memcpy, memmove, strlen, strcmp, strncmp, memcmp, strcpy, strchr) and integer
    families (min/max/abs/clamp). Equal on every vector -> named. This is test-vector equivalence, not a formal proof.
"""
import hashlib, random, struct

M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF
BLR = 0x4E800020


class Reject(Exception):
    pass


def s16(x):
    return x - 0x10000 if x & 0x8000 else x


def sx(x, b):
    x &= (1 << b) - 1
    return x - (1 << b) if x >> (b - 1) else x


def K(x):
    return isinstance(x, int) and not isinstance(x, bool)


def fmt(x):
    if K(x):
        return f"0x{x & M64:X}" if x & M64 > 9 else str(x & M64)
    return str(x)


def rotl32(x, n):
    x &= M32
    return ((x << n) | (x >> (32 - n))) & M32 if n else x


def rotl64(x, n):
    x &= M64
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def mask64(mb, me):
    a = (1 << (64 - mb)) - 1
    b = M64 ^ ((1 << (63 - me)) - 1)
    return (a & b) if mb <= me else (a | b)


def E(name, *xs, f=None):
    if f is not None and all(K(x) for x in xs):
        return f(*xs) & M64
    return f"{name}({','.join(fmt(x) for x in xs)})"


def cmp_bits(x, y, signed, bits):
    """-> [lt, gt, eq, so] as bools (concrete) or condition strings (symbolic)."""
    if K(x) and K(y):
        if signed:
            a, b = sx(x, bits), sx(y, bits)
        else:
            a, b = x & ((1 << bits) - 1), y & ((1 << bits) - 1)
        return [a < b, a > b, a == b, False]
    t = f"{'s' if signed else 'u'}{bits}"
    return [f"{fmt(x)} <{t} {fmt(y)}", f"{fmt(x)} >{t} {fmt(y)}", f"{fmt(x)} =={t} {fmt(y)}", False]


def NOT(c):
    if isinstance(c, bool):
        return not c
    return c[4:] if c.startswith("not ") else "not " + c


def BAND(a, b):
    if isinstance(a, bool) and isinstance(b, bool):
        return a and b
    if a is False or b is False:
        return False
    if a is True:
        return b
    if b is True:
        return a
    return f"({a} and {b})"


def BOR(a, b):
    if isinstance(a, bool) and isinstance(b, bool):
        return a or b
    if a is True or b is True:
        return True
    if a is False:
        return b
    if b is False:
        return a
    return f"({a} or {b})"


VA_FORMS = {32, 33, 34, 36, 37, 38, 39, 40, 41, 42, 43, 44, 46, 47}
VCMP = {6, 70, 134, 198, 454, 518, 582, 646, 710, 774, 838, 902, 966}
CR_KEEP = range(8, 20)                      # CR2-CR4 are non-volatile


class State:
    __slots__ = ("R", "F", "V", "CR", "CA", "CTR", "LR", "sp", "slots", "eff", "conds", "epoch", "calls", "mem", "steps", "pc")

    def copy(self):
        s = State()
        s.R, s.F, s.V, s.CR = list(self.R), list(self.F), list(self.V), list(self.CR)
        s.CA, s.CTR, s.LR, s.sp, s.slots = self.CA, self.CTR, self.LR, self.sp, dict(self.slots)
        s.eff, s.conds, s.epoch, s.calls, s.mem, s.steps, s.pc = list(self.eff), list(self.conds), self.epoch, self.calls, self.mem, self.steps, self.pc
        return s


class Mem:
    """concrete memory: sparse byte map over a backing read-only ELF image (for tables / constants)."""
    def __init__(self, el=None):
        self.b = {}; self.el = el; self.writes = set()

    def rd(self, a, n):
        out = bytearray()
        for i in range(n):
            x = (a + i) & M64
            if x in self.b:
                out.append(self.b[x])
            else:
                v = self.el.read(x, 1) if (self.el is not None and x < 0x10000000) else None
                if v is None:
                    raise Reject(f"read of unmapped 0x{x:X}")
                out.append(v[0])
        return bytes(out)

    def wr(self, a, data):
        for i, c in enumerate(data):
            x = (a + i) & M64
            if x < 0x10000000:
                raise Reject(f"write into the game image 0x{x:X}")
            self.b[x] = c; self.writes.add(x)


class Machine:
    def __init__(self, a, ws, el=None, toc=None, symbolic=True, max_paths=96, max_steps=4000, allow_calls=True):
        self.a, self.ws, self.el, self.toc = a, ws, el, toc
        self.end = a + 4 * len(ws)
        self.sym, self.max_paths, self.max_steps, self.allow_calls = symbolic, max_paths, max_steps, allow_calls
        self.exits = []
        self.seen = set()

    # ------------------------------------------------------------------ values
    def g(self, s, r):
        v = s.R[r]
        if v is None:
            raise Reject(f"r{r} read before it is set")
        return v

    def ga0(self, s, r):
        return 0 if r == 0 else self.g(s, r)

    def ro_value(self, addr, n):
        """symbolic mode: a load from a read-only, non-executable ELF section is a constant."""
        if self.el is None or not K(addr):
            return None
        sec = self.el.sec_of(addr) if hasattr(self.el, "sec_of") else None
        if not sec or sec[2] & 0x5 or addr + n > sec[1]:
            return None
        raw = self.el.read(addr, n)
        return int.from_bytes(raw, "big") if raw else None

    def load(self, s, addr, n, signed=False, fp=False, rev=False):
        if self.sym:
            v = self.ro_value(addr, n)
            if v is None:
                return f"ld{n}{'s' if signed else ''}{'f' if fp else ''}{'r' if rev else ''}[{fmt(addr)}]@m{s.epoch}"
            if rev:
                v = int.from_bytes(v.to_bytes(n, "big")[::-1], "big")
            if fp:
                return f"fconst({struct.unpack('>f' if n == 4 else '>d', v.to_bytes(n, 'big'))[0]!r})"
            return sx(v, n * 8) & M64 if signed else v
        if fp:
            raise Reject("float in concrete mode")
        raw = s.mem.rd(addr, n)
        if rev:
            raw = raw[::-1]
        v = int.from_bytes(raw, "big")
        return sx(v, n * 8) & M64 if signed else v

    def store(self, s, addr, v, n, fp=False, rev=False):
        if self.sym:
            s.eff.append(f"st{n}{'f' if fp else ''}{'r' if rev else ''}[{fmt(addr)}]={fmt(v)}"); s.epoch += 1
            return
        if fp or not K(v) or not K(addr):
            raise Reject("non-integer store in concrete mode")
        b = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "big")
        s.mem.wr(addr, b[::-1] if rev else b)

    def setcr0(self, s, v):
        s.CR[0:4] = cmp_bits(v, 0, True, 64)

    def ea(self, s, ra, d):
        if ra == 1:
            raise Reject("stack address used as a pointer")
        base = self.ga0(s, ra)
        return (base + d) & M64 if K(base) else f"({fmt(base)}+{fmt(d & M64) if d >= 0 else '-' + fmt(-d)})"

    def eax(self, s, ra, rb):
        if ra == 1 or rb == 1:
            raise Reject("stack address used as a pointer")
        x, y = self.ga0(s, ra), self.g(s, rb)
        return (x + y) & M64 if K(x) and K(y) else f"({fmt(x)}+{fmt(y)})"

    # ------------------------------------------------------------------ run
    def start(self, R=None, mem=None):
        s = State()
        s.R = [None] * 32; s.F = [None] * 32; s.V = [None] * 32; s.CR = [f"cr{i}" for i in range(32)]
        s.R[2] = "TOC" if self.sym else (self.toc or 0)
        for i in range(3, 11):
            s.R[i] = f"a{i}"
        for i in range(14, 32):
            s.R[i] = f"r{i}"
        for i in range(1, 14):
            s.F[i] = f"fa{i}"
        for i in range(14, 32):
            s.F[i] = f"f{i}"
        for i in range(2, 14):
            s.V[i] = f"va{i}"
        for i in range(20, 32):
            s.V[i] = f"v{i}"
        s.CA, s.CTR, s.LR, s.sp, s.slots = "ca0", None, "LR", 0, {}
        s.eff, s.conds, s.epoch, s.calls, s.mem, s.steps, s.pc = [], [], 0, 0, mem, 0, self.a
        if R:
            for k, v in R.items():
                s.R[k] = v
        return s

    def run_symbolic(self):
        todo = [self.start()]
        while todo:
            s = todo.pop()
            while s is not None:
                r = self._step(s)
                if r is None:
                    continue
                kind = r[0]
                if kind == "fork":
                    todo.append(r[1])
                elif kind == "swap":
                    s = r[1]
                else:
                    self.exits.append(r); s = None
                if len(self.exits) + len(todo) > self.max_paths:
                    raise Reject("too many paths")
        return self.exits

    def run_concrete(self, R, mem):
        s = self.start(R, mem)
        s.LR = 0xDEAD0000; s.R[1] = 0x30010000; s.R[2] = self.toc or 0
        for i in range(14, 32):
            s.R[i] = 0x77000000 + i
        s.CA = False; s.CTR = 0
        keep = list(s.R[14:32])
        while True:
            r = self._step(s)
            if r is None:
                continue
            if r[0] == "exit":
                if s.R[14:32] != keep:
                    raise Reject("non-volatile register changed")
                return s
            raise Reject(f"concrete exit {r[0]}")

    def branch_to(self, s, t, pc):
        if self.a <= t < self.end:
            if t <= pc and self.sym:
                raise Reject("loop (backward branch)")
            s.pc = t
            return None
        if self.sym:
            self.check_exit(s)
            return ("tail", s, t)
        raise Reject("branch out of the body")

    def check_exit(self, s):
        if s.sp != 0 or s.LR != "LR" or s.R[2] != "TOC":
            raise Reject("frame / lr / toc not restored")
        if any(s.R[i] != f"r{i}" for i in range(14, 32)) or any(s.F[i] != f"f{i}" for i in range(14, 32)) \
                or any(s.V[i] != f"v{i}" for i in range(20, 32)) or any(s.CR[i] != f"cr{i}" for i in CR_KEEP):
            raise Reject("non-volatile register changed")

    def cond_fork(self, s, c, t, pc, link_exit=False):
        """conditional branch: c is bool or a condition string. Returns step result."""
        if isinstance(c, bool):
            if not c:
                return None
            if link_exit:
                return self.do_exit(s)
            return self.branch_to(s, t, pc)
        if not self.sym:
            raise Reject("symbolic condition in concrete mode")
        if NOT(c) in s.conds:                         # contradicts an earlier decision on this path
            return None
        if c in s.conds:
            return self.do_exit(s) if link_exit else self.branch_to(s, t, pc)
        other = s.copy(); other.conds.append(NOT(c))   # fall-through path continues later
        s.conds.append(c)
        if link_exit:
            r = self.do_exit(s)
        else:
            r = self.branch_to(s, t, pc)
        if r is None:                                   # s continues at the branch target; queue fall-through
            return ("fork", other)
        self.exits.append(r)                            # s exited (return / tail): continue with the fall-through
        return ("swap", other)

    def do_exit(self, s):
        if self.sym:
            self.check_exit(s)
            return ("exit", s)
        if s.LR != 0xDEAD0000 or s.R[1] != 0x30010000:
            raise Reject("bad return")
        return ("exit", s)

    def _step(self, s):
        s.steps += 1
        if s.steps > self.max_steps:
            raise Reject("step limit")
        pc = s.pc
        if not (self.a <= pc < self.end):
            raise Reject("fell off the body")
        self.seen.add(pc)
        w = self.ws[(pc - self.a) // 4]
        s.pc = pc + 4
        op, rt, ra, rb = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        imm, si = w & 0xFFFF, s16(w & 0xFFFF)
        R = s.R
        if op == 14 or op == 15:
            k = si if op == 14 else (si << 16)
            if rt == 1:
                if ra != 1:
                    raise Reject("r1 set from another register")
                if self.sym:
                    s.sp += k
                else:
                    R[1] = (R[1] + k) & M64
                return None
            if ra == 1:
                raise Reject("stack address escapes")
            x = self.ga0(s, ra)
            R[rt] = E("add", x, k & M64, f=lambda p, q: p + q)
            return None
        if op == 7:
            R[rt] = E("mul", self.g(s, ra), si & M64, f=lambda p, q: p * q); return None
        if op == 8:
            x = self.g(s, ra)
            R[rt] = E("sub", si & M64, x, f=lambda p, q: p - q)
            s.CA = (x & M64) <= (si & M64) if K(x) else f"ca@{pc:X}"
            if K(x):
                s.CA = ((~x & M64) + (si & M64) + 1) >> 64 == 1
            return None
        if op in (12, 13):
            x = self.g(s, ra)
            R[rt] = E("add", x, si & M64, f=lambda p, q: p + q)
            s.CA = (((x & M64) + (si & M64)) >> 64 == 1) if K(x) else f"ca@{pc:X}"
            if op == 13:
                self.setcr0(s, R[rt])
            return None
        if op in (10, 11):
            crf, L = rt >> 2, rt & 1
            x = self.g(s, ra)
            y = (si & M64) if op == 11 else imm
            s.CR[4 * crf:4 * crf + 4] = cmp_bits(x, y, op == 11, 64 if L else 32)
            return None
        if op in (24, 25, 26, 27, 28, 29):
            x = self.g(s, rt)
            k = imm if op in (24, 26, 28) else imm << 16
            f = {24: ("or", lambda p, q: p | q), 25: ("or", lambda p, q: p | q), 26: ("xor", lambda p, q: p ^ q),
                 27: ("xor", lambda p, q: p ^ q), 28: ("and", lambda p, q: p & q), 29: ("and", lambda p, q: p & q)}[op]
            if ra == 1:
                raise Reject("r1 written")
            R[ra] = E(f[0], x, k, f=f[1])
            if op in (28, 29):
                self.setcr0(s, R[ra])
            return None
        if op in (20, 21, 23):
            x = self.g(s, rt)
            mb, me = (w >> 6) & 31, (w >> 1) & 31
            n = rb if op != 23 else self.g(s, rb)
            def rl(v, nn, old=None):
                r_ = rotl32(v & M32, nn & 31)
                r_ = (r_ << 32) | r_
                m = mask64(mb + 32, me + 32)
                return (r_ & m) | (old & ~m & M64) if old is not None else r_ & m
            if ra == 1:
                raise Reject("r1 written")
            if op == 20:
                o = self.g(s, ra)
                R[ra] = E(f"rlwimi_{rb}_{mb}_{me}", x, o, f=lambda p, q: rl(p, rb, q))
            elif op == 21:
                R[ra] = E(f"rlwinm_{rb}_{mb}_{me}", x, f=lambda p: rl(p, rb))
            else:
                R[ra] = E(f"rlwnm_{mb}_{me}", x, n, f=lambda p, q: rl(p, q))
            if w & 1:
                self.setcr0(s, R[ra])
            return None
        if op == 30:
            if ra == 1:
                raise Reject("r1 written")
            x = self.g(s, rt)
            x3 = (w >> 2) & 7
            sh = rb | (((w >> 1) & 1) << 5)
            m6 = ((w >> 6) & 31) | (((w >> 5) & 1) << 5)
            if x3 == 0:
                R[ra] = E(f"rldicl_{sh}_{m6}", x, f=lambda p: rotl64(p, sh) & mask64(m6, 63))
            elif x3 == 1:
                R[ra] = E(f"rldicr_{sh}_{m6}", x, f=lambda p: rotl64(p, sh) & mask64(0, m6))
            elif x3 == 2:
                R[ra] = E(f"rldic_{sh}_{m6}", x, f=lambda p: rotl64(p, sh) & mask64(m6, 63 - sh))
            elif x3 == 3:
                o = self.g(s, ra); m = mask64(m6, 63 - sh)
                R[ra] = E(f"rldimi_{sh}_{m6}", x, o, f=lambda p, q: (rotl64(p, sh) & m) | (q & ~m & M64))
            else:
                x4 = (w >> 1) & 15
                if x4 not in (8, 9):
                    raise Reject("rld form")
                n = self.g(s, rb)
                R[ra] = E(f"rldc{'l' if x4 == 8 else 'r'}_{m6}", x, n,
                          f=(lambda p, q: rotl64(p, q & 63) & mask64(m6, 63)) if x4 == 8 else (lambda p, q: rotl64(p, q & 63) & mask64(0, m6)))
            if w & 1:
                self.setcr0(s, R[ra])
            return None
        if op == 16:
            BO, BI = rt, ra
            t = (pc + s16(w & 0xFFFC)) & M32 if not w & 2 else s16(w & 0xFFFC) & M32
            if w & 1:
                raise Reject("conditional call")
            if not BO & 4:
                if self.sym:
                    raise Reject("ctr loop")
                s.CTR = (s.CTR - 1) & M64
                ok_ctr = (s.CTR != 0) if not BO & 2 else (s.CTR == 0)
            else:
                ok_ctr = True
            c = True if BO & 16 else (s.CR[BI] if BO & 8 else NOT(s.CR[BI]))
            c = BAND(ok_ctr, c)
            return self.cond_fork(s, c, t, pc)
        if op == 18:
            t = (pc + sx(w & 0x3FFFFFC, 26)) & M32 if not w & 2 else sx(w & 0x3FFFFFC, 26) & M32
            if w & 1:                                                     # bl
                if not self.sym or not self.allow_calls:
                    raise Reject("call")
                s.calls += 1
                if s.calls > 6:
                    raise Reject("too many calls")
                args = ",".join(fmt(R[i]) for i in range(3, 11) if R[i] is not None and R[i] != f"a{i}")
                s.eff.append(f"call func_{t:08X}({args})"); s.epoch += 1
                for i in (0, 4, 5, 6, 7, 8, 9, 10, 11, 12):
                    R[i] = None
                R[3] = f"ret{s.calls}"
                for i in range(0, 14):
                    s.F[i] = None
                s.F[1] = f"fret{s.calls}"
                for i in range(0, 20):
                    s.V[i] = None
                s.V[2] = f"vret{s.calls}"
                for i in list(range(0, 8)) + list(range(20, 32)):
                    s.CR[i] = None
                s.CA = None; s.CTR = None; s.LR = "clobbered"
                return None
            return self.branch_to(s, t, pc)
        if op == 19:
            xo = (w >> 1) & 0x3FF
            if xo == 16:                                                  # bclr
                if w & 1:
                    raise Reject("bclrl")
                BO, BI = rt, ra
                if not BO & 4:
                    raise Reject("ctr return")
                c = True if BO & 16 else (s.CR[BI] if BO & 8 else NOT(s.CR[BI]))
                if self.sym and s.LR != "LR":
                    raise Reject("return with lr not restored")
                return self.cond_fork(s, c, None, pc, link_exit=True)
            if xo == 150:
                if self.sym:
                    s.eff.append("isync")
                return None
            ops = {257: BAND, 449: BOR, 193: "xor", 129: "andc", 289: "eqv", 225: "nand", 33: "nor", 417: "orc"}
            if xo in ops:
                x, y = s.CR[ra], s.CR[rb]
                if x is None or y is None:
                    raise Reject("cr bit undefined")
                f = ops[xo]
                if f in (BAND, BOR):
                    v = f(x, y)
                elif ra == rb and f in ("xor", "eqv"):
                    v = f == "eqv"
                elif f == "xor":
                    v = (x != y) if isinstance(x, bool) and isinstance(y, bool) else f"({x} xor {y})"
                elif f == "andc":
                    v = BAND(x, NOT(y))
                elif f == "orc":
                    v = BOR(x, NOT(y))
                elif f == "nand":
                    v = NOT(BAND(x, y))
                elif f == "nor":
                    v = NOT(BOR(x, y))
                else:
                    v = (x == y) if isinstance(x, bool) and isinstance(y, bool) else f"({x} eqv {y})"
                if rt in CR_KEEP and self.sym:
                    raise Reject("non-volatile CR written")
                s.CR[rt] = v
                return None
            if xo == 0:                                                   # mcrf
                d, sf = rt >> 2, ra >> 2
                s.CR[4 * d:4 * d + 4] = s.CR[4 * sf:4 * sf + 4]
                return None
            raise Reject(f"op19 xo {xo}")
        if op in (32, 33, 34, 35, 40, 41, 42, 43, 48, 49, 50, 51):
            n, sg, fp = {32: (4, 0, 0), 33: (4, 0, 0), 34: (1, 0, 0), 35: (1, 0, 0), 40: (2, 0, 0), 41: (2, 0, 0), 42: (2, 1, 0),
                         43: (2, 1, 0), 48: (4, 0, 1), 49: (4, 0, 1), 50: (8, 0, 1), 51: (8, 0, 1)}[op]
            upd = op in (33, 35, 41, 43, 49, 51)
            return self.do_load(s, rt, ra, si, n, sg, fp, upd)
        if op == 58:
            x = w & 3
            if x == 3:
                raise Reject("ld form")
            return self.do_load(s, rt, ra, s16(w & 0xFFFC), 8 if x < 2 else 4, x == 2, 0, x == 1)
        if op in (36, 37, 38, 39, 44, 45, 52, 53, 54, 55):
            n, fp = {36: (4, 0), 37: (4, 0), 38: (1, 0), 39: (1, 0), 44: (2, 0), 45: (2, 0), 52: (4, 1), 53: (4, 1), 54: (8, 1), 55: (8, 1)}[op]
            return self.do_store(s, rt, ra, si, n, fp, op in (37, 39, 45, 53, 55))
        if op == 62:
            x = w & 3
            d = s16(w & 0xFFFC)
            if x == 1 and rt == 1 and ra == 1:                            # stdu r1 (frame)
                if self.sym:
                    if d >= 0:
                        raise Reject("odd frame")
                    s.slots[s.sp + d] = ("backchain", 8); s.sp += d
                    return None
                self.store(s, (R[1] + d) & M64, R[1], 8); R[1] = (R[1] + d) & M64
                return None
            if x > 1:
                raise Reject("std form")
            return self.do_store(s, rt, ra, d, 8, 0, x == 1)
        if op == 31:
            return self.op31(s, w, rt, ra, rb, pc)
        if op in (59, 63):
            if not self.sym:
                raise Reject("float in concrete mode")
            xo10 = (w >> 1) & 0x3FF
            if op == 63 and xo10 in (0, 32):                              # fcmpu / fcmpo
                crf = rt >> 2; x, y = s.F[ra], s.F[rb]
                if x is None or y is None:
                    raise Reject("f undefined")
                s.CR[4 * crf:4 * crf + 4] = [f"{x} <f {y}", f"{x} >f {y}", f"{x} ==f {y}", f"unordered({x},{y})"]
                return None
            if op == 63 and xo10 in (583, 711, 70, 38, 134, 64):          # mffs / mtfsf / mtfsb0 / mtfsb1 / mtfsfi / mcrfs
                raise Reject("FPSCR")
            if op == 63 and xo10 == 72:
                if s.F[rb] is None:
                    raise Reject("f undefined")
                s.F[rt] = s.F[rb]
            else:
                ins = [s.F[x] for x in (ra, rb, (w >> 6) & 31)]
                key = (w >> 1) & 0x1F if ((w >> 1) & 0x1F) >= 18 or op == 59 else xo10
                s.F[rt] = f"fp{op}_{key}({','.join(fmt(x) for x in ins)})"
            if w & 1:
                s.CR[4:8] = [f"fx({s.F[rt]})", f"fex({s.F[rt]})", f"vx({s.F[rt]})", f"ox({s.F[rt]})"]
            return None
        if op == 4:
            if not self.sym:
                raise Reject("vector in concrete mode")
            va_x = w & 0x3F
            if va_x in VA_FORMS:
                ins = [s.V[ra], s.V[rb], s.V[(w >> 6) & 31]]
                s.V[rt] = f"v{va_x}({','.join(fmt(x) for x in ins)})"
                return None
            x11 = w & 0x7FF
            if x11 in (1540, 1604):                                        # mfvscr / mtvscr
                raise Reject("VSCR")
            base = w & 0x3FF
            if base in VCMP:
                s.V[rt] = f"vcmp{base}({fmt(s.V[ra])},{fmt(s.V[rb])})"
                if w & 0x400:
                    s.CR[24:28] = [f"all({s.V[rt]})", False, f"none({s.V[rt]})", False]
                return None
            s.V[rt] = f"vx{x11}({fmt(s.V[ra])},{fmt(s.V[rb])},{ra},{rb})"
            return None
        raise Reject(f"op {op}")

    def check_exit_tail(self, s):
        self.check_exit(s)

    def do_load(self, s, rt, ra, d, n, sg, fp, upd):
        R = s.R
        if ra == 1 and self.sym:
            if upd or fp and n not in (4, 8):
                raise Reject("stack form")
            v = s.slots.get(s.sp + d)
            if v is None or v[1] != n:
                if (not fp) and n == 8 and rt == 2 and d == 40:
                    R[2] = "TOC"; return None
                raise Reject("load of an unknown stack slot")
            if fp:
                s.F[rt] = v[0]
            else:
                if rt == 1:
                    raise Reject("r1 loaded")
                R[rt] = v[0]
            return None
        if ra == 2 and self.sym and not upd and not fp:
            if rt == 1:
                raise Reject("r1 loaded")
            R[rt] = self.load_toc(d, n, sg)
            return None
        if ra == 1:                                                         # concrete stack
            addr = (R[1] + d) & M64
        else:
            addr = self.ea(s, ra, d)
        v = self.load(s, addr, n, sg, fp)
        if fp:
            s.F[rt] = v
        else:
            if rt == 1:
                raise Reject("r1 loaded")
            R[rt] = v
        if upd:
            if ra == 0 or ra == rt or ra == 1:
                raise Reject("bad update form")
            R[ra] = addr
        return None

    def load_toc(self, d, n, sg):
        if self.toc is None or self.el is None:
            return f"toc[{d}]"
        slot = (self.toc + d) & M32
        raw = self.el.read(slot, n)
        if raw is None:
            raise Reject("TOC slot unreadable")
        v = int.from_bytes(raw, "big")
        return sx(v, 8 * n) & M64 if sg else v

    def do_store(self, s, rt, ra, d, n, fp, upd):
        R = s.R
        v = s.F[rt] if fp else R[rt]
        if v is None:
            raise Reject("store of an undefined register")
        if ra == 1 and self.sym:
            if upd:
                raise Reject("stack update form")
            s.slots[s.sp + d] = (v, n)
            return None
        if ra == 1:
            addr = (R[1] + d) & M64
        else:
            if ra in (0, 2) and self.sym:
                raise Reject("store via r0/r2")
            addr = self.ea(s, ra, d)
        self.store(s, addr, v, n, fp)
        if upd:
            if ra == 0 or ra == 1:
                raise Reject("bad update form")
            R[ra] = addr
        return None

    def op31(self, s, w, rt, ra, rb, pc):
        R = s.R
        xo = (w >> 1) & 0x3FF
        x9 = (w >> 1) & 0x1FF
        rc = w & 1
        def wr(reg, v):
            if reg == 1:
                raise Reject("r1 written")
            R[reg] = v
            if rc:
                self.setcr0(s, v)
            return None
        if xo in (0, 32):
            crf, L = rt >> 2, rt & 1
            s.CR[4 * crf:4 * crf + 4] = cmp_bits(self.g(s, ra), self.g(s, rb), xo == 0, 64 if L else 32)
            return None
        if (w >> 1) & 0x1F == 15:                                           # isel
            c = s.CR[rb >> 0 & 31] if False else s.CR[(w >> 6) & 31]
            x, y = self.ga0(s, ra), self.g(s, rb)
            if isinstance(c, bool):
                return wr(rt, x if c else y)
            if c is None:
                raise Reject("cr undefined")
            if not self.sym:
                raise Reject("symbolic isel")
            return wr(rt, f"({c} ? {fmt(x)} : {fmt(y)})")
        if w & 0x400 and x9 in (266, 10, 138, 202, 234, 40, 8, 136, 200, 232, 104, 235, 233, 491, 459, 489, 457):
            raise Reject("OE form")
        A = {266: ("add", lambda p, q: p + q), 40: ("sub", lambda p, q: q - p), 235: ("mullw", lambda p, q: sx(p, 32) * sx(q, 32)),
             233: ("mulld", lambda p, q: p * q),
             75: ("mulhw", lambda p, q: (sx(p, 32) * sx(q, 32)) >> 32), 11: ("mulhwu", lambda p, q: ((p & M32) * (q & M32)) >> 32),
             73: ("mulhd", lambda p, q: (sx(p, 64) * sx(q, 64)) >> 64), 9: ("mulhdu", lambda p, q: (p * q) >> 64)}
        if x9 in A:
            n, f = A[x9]
            return wr(rt, E(n, self.g(s, ra), self.g(s, rb), f=f))
        if x9 in (491, 459, 489, 457):
            x, y = self.g(s, ra), self.g(s, rb)
            def dv(p, q, signed, bits):
                if signed:
                    p, q = sx(p, bits), sx(q, bits)
                else:
                    p, q = p & ((1 << bits) - 1), q & ((1 << bits) - 1)
                if q == 0:
                    raise Reject("divide by zero")
                r_ = abs(p) // abs(q)
                return r_ if (p < 0) == (q < 0) else -r_
            prm = {491: (True, 32), 459: (False, 32), 489: (True, 64), 457: (False, 64)}[x9]
            return wr(rt, E(f"div{'s' if prm[0] else 'u'}{prm[1]}", x, y, f=lambda p, q: dv(p, q, *prm)))
        if x9 in (10, 8, 138, 136, 202, 200, 234, 232, 104):
            if x9 in (202, 200, 234, 232, 104) and rb:
                raise Reject("reserved rB field set")              # invalid form: never accepted as a known instruction
            x = self.g(s, ra)
            y = self.g(s, rb) if x9 in (10, 8, 138, 136) else 0
            ca = s.CA
            if x9 == 104:
                return wr(rt, E("neg", x, f=lambda p: -p))
            if x9 in (138, 136, 202, 200, 234, 232) and ca is None:
                raise Reject("carry undefined")
            if x9 == 10:   p_, q_, c_ = x, y, 0
            elif x9 == 8:  p_, q_, c_ = E("not", x, f=lambda p: ~p), y, 1
            elif x9 == 138: p_, q_, c_ = x, y, ca
            elif x9 == 136: p_, q_, c_ = E("not", x, f=lambda p: ~p), y, ca
            elif x9 == 202: p_, q_, c_ = x, 0, ca
            elif x9 == 200: p_, q_, c_ = E("not", x, f=lambda p: ~p), 0, ca
            elif x9 == 234: p_, q_, c_ = x, M64, ca
            else:           p_, q_, c_ = E("not", x, f=lambda p: ~p), M64, ca
            if K(p_) and K(q_) and isinstance(c_, (bool, int)):
                tot = (p_ & M64) + (q_ & M64) + int(c_)
                s.CA = tot >> 64 == 1
                return wr(rt, tot & M64)
            s.CA = f"ca@{pc:X}"
            return wr(rt, f"addc({fmt(p_)},{fmt(q_)},{fmt(c_) if not isinstance(c_, bool) else int(c_)})")
        L = {28: ("and", lambda p, q: p & q), 60: ("andc", lambda p, q: p & ~q), 444: ("or", lambda p, q: p | q),
             124: ("nor", lambda p, q: ~(p | q)), 316: ("xor", lambda p, q: p ^ q), 284: ("eqv", lambda p, q: ~(p ^ q)),
             412: ("orc", lambda p, q: p | ~q), 476: ("nand", lambda p, q: ~(p & q)),
             24: ("slw", lambda p, q: 0 if q & 0x20 else ((p & M32) << (q & 31)) & M32),
             536: ("srw", lambda p, q: 0 if q & 0x20 else (p & M32) >> (q & 31)),
             27: ("sld", lambda p, q: 0 if q & 0x40 else (p << (q & 63)) & M64),
             539: ("srd", lambda p, q: 0 if q & 0x40 else (p & M64) >> (q & 63))}
        if xo in L:
            n, f = L[xo]
            x, y = self.g(s, rt), self.g(s, rb)
            if xo == 444 and rt == rb:                                      # mr
                return wr(ra, x)
            return wr(ra, E(n, x, y, f=f))
        if xo in (792, 824, 794) or (w >> 2) & 0x1FF == 413:
            x = self.g(s, rt)
            if xo == 824:
                n = rb
            elif (w >> 2) & 0x1FF == 413:
                n = rb | (((w >> 1) & 1) << 5)
            else:
                n = self.g(s, rb)
            bits = 32 if xo in (792, 824) else 64
            if K(x) and K(n):
                nn = n & (63 if bits == 32 else 127)
                v = sx(x, bits)
                if nn >= bits:
                    r_ = -1 if v < 0 else 0; lost = v != 0 and v < 0
                else:
                    r_ = v >> nn; lost = v < 0 and (v & ((1 << nn) - 1)) != 0
                s.CA = bool(lost)
                return wr(ra, r_ & M64)
            s.CA = f"ca@{pc:X}"
            return wr(ra, E(f"sra{bits}", x, n))
        if xo in (26, 58, 954, 922, 986):
            if rb:
                raise Reject("reserved rB field set")              # invalid form: never accepted as a known instruction
            x = self.g(s, rt)
            f = {26: ("cntlzw", lambda p: 32 - (p & M32).bit_length()), 58: ("cntlzd", lambda p: 64 - (p & M64).bit_length()),
                 954: ("s8", lambda p: sx(p, 8)), 922: ("s16", lambda p: sx(p, 16)), 986: ("s32", lambda p: sx(p, 32))}[xo]
            return wr(ra, E(f[0], x, f=f[1]))
        if xo in (339, 467):
            spr = ((w >> 16) & 31) | (((w >> 11) & 31) << 5)
            if xo == 339:
                if spr == 8:
                    if rt == 1:
                        raise Reject("r1 written")
                    R[rt] = s.LR; return None
                if spr == 9:
                    if s.CTR is None:
                        raise Reject("ctr undefined")
                    R[rt] = s.CTR; return None
                raise Reject(f"mfspr {spr}")
            if spr == 8:
                v = self.g(s, rt)
                s.LR = v; return None
            if spr == 9:
                s.CTR = self.g(s, rt); return None
            raise Reject(f"mtspr {spr}")
        LX = {23: (4, 0, 0, 0), 55: (4, 0, 0, 1), 87: (1, 0, 0, 0), 119: (1, 0, 0, 1), 279: (2, 0, 0, 0), 311: (2, 0, 0, 1),
              343: (2, 1, 0, 0), 375: (2, 1, 0, 1), 21: (8, 0, 0, 0), 53: (8, 0, 0, 1), 341: (4, 1, 0, 0), 373: (4, 1, 0, 1),
              535: (4, 0, 1, 0), 567: (4, 0, 1, 1), 599: (8, 0, 1, 0), 631: (8, 0, 1, 1)}
        if xo in LX:
            n, sg, fp, upd = LX[xo]
            addr = self.eax(s, ra, rb)
            v = self.load(s, addr, n, sg, fp)
            if fp:
                s.F[rt] = v
            else:
                if rt == 1:
                    raise Reject("r1 loaded")
                R[rt] = v
            if upd:
                if ra in (0, rt):
                    raise Reject("bad update form")
                R[ra] = addr
            return None
        if xo in (534, 790, 532):
            n = {534: 4, 790: 2, 532: 8}[xo]
            addr = self.eax(s, ra, rb)
            if rt == 1:
                raise Reject("r1 loaded")
            R[rt] = self.load(s, addr, n, False, False, rev=True); return None
        SX = {151: (4, 0, 0), 183: (4, 0, 1), 215: (1, 0, 0), 247: (1, 0, 1), 407: (2, 0, 0), 439: (2, 0, 1), 149: (8, 0, 0),
              181: (8, 0, 1), 663: (4, 1, 0), 695: (4, 1, 1), 727: (8, 1, 0), 759: (8, 1, 1)}
        if xo in SX:
            n, fp, upd = SX[xo]
            v = s.F[rt] if fp else R[rt]
            if v is None:
                raise Reject("store of an undefined register")
            addr = self.eax(s, ra, rb)
            self.store(s, addr, v, n, fp)
            if upd:
                if ra == 0:
                    raise Reject("bad update form")
                R[ra] = addr
            return None
        if xo in (662, 918, 983):
            v = R[rt] if xo != 983 else s.F[rt]
            if v is None:
                raise Reject("store of an undefined register")
            self.store(s, self.eax(s, ra, rb), v if xo != 983 else f"fbits({fmt(v)})", {662: 4, 918: 2, 983: 4}[xo], rev=xo != 983)
            return None
        if xo in (598, 854):
            if self.sym:
                s.eff.append("sync" if xo == 598 else "eieio")
            return None
        if xo in (278, 246, 86, 54, 982):                                    # cache hints / flushes: no value effect
            if self.sym and xo in (86, 54, 982):
                s.eff.append(f"cache{xo}[{fmt(self.eax(s, ra, rb))}]")
            return None
        if xo == 1014:                                                       # dcbz
            addr = self.eax(s, ra, rb)
            if self.sym:
                s.eff.append(f"zero128[{fmt(addr)}]"); s.epoch += 1
                return None
            if not K(addr):
                raise Reject("dcbz")
            a0 = addr & ~127 & M64
            s.mem.wr(a0, bytes(128))
            return None
        VL = {103: "lvx", 359: "lvxl", 7: "lvebx", 39: "lvehx", 71: "lvewx", 6: "lvsl", 38: "lvsr", 519: "lvlx", 551: "lvrx",
              775: "lvlxl", 807: "lvrxl"}
        VS = {231: "stvx", 487: "stvxl", 135: "stvebx", 167: "stvehx", 199: "stvewx", 647: "stvlx", 679: "stvrx", 903: "stvlxl", 935: "stvrxl"}
        if xo in VL or xo in VS:
            if not self.sym:
                raise Reject("vector in concrete mode")
            addr = self.eax(s, ra, rb)
            if xo in VL:
                s.V[rt] = f"{VL[xo]}[{fmt(addr)}]" + ("" if xo in (6, 38) else f"@m{s.epoch}")
            else:
                if s.V[rt] is None:
                    raise Reject("v undefined")
                s.eff.append(f"{VS[xo]}[{fmt(addr)}]={fmt(s.V[rt])}"); s.epoch += 1
            return None
        raise Reject(f"op31 xo {xo}")


# ------------------------------------------------------------------ rule: leafsem (symbolic, all paths, no loops)
def summarize(exits):
    lines = []
    for r in exits:
        s = r[1]
        conds = " and ".join(s.conds) if s.conds else "always"
        out = []
        out += s.eff
        if r[0] == "tail":
            args = ",".join(fmt(s.R[i]) for i in range(3, 11) if s.R[i] is not None and s.R[i] != f"a{i}")
            out.append(f"jump func_{r[2]:08X}({args})")
        else:
            if s.R[3] is not None and s.R[3] != "a3":
                out.append(f"r3={fmt(s.R[3])}")
            if s.F[1] is not None and s.F[1] != "fa1":
                out.append(f"f1={fmt(s.F[1])}")
            if s.V[2] is not None and s.V[2] != "va2":
                out.append(f"v2={fmt(s.V[2])}")
        lines.append(f"if {conds}: " + ("; ".join(out) if out else "nothing"))
    return sorted(lines)


_MEMO = {}


def _memo(key, fn):
    if key in _MEMO:
        return _MEMO[key]
    if len(_MEMO) > 200000:
        _MEMO.clear()
    v = _MEMO[key] = fn()
    return v


def r_leafsem(a, ws, el=None, toc=None, max_words=128):
    if not ws:
        return None
    return _memo(("leaf", a, tuple(ws), toc, id(el)), lambda: _r_leafsem(a, ws, el, toc, max_words))


def _r_leafsem(a, ws, el=None, toc=None, max_words=128):
    """-> (name, job, evidence, summary_lines) or None. Requires >= 1 conditional branch OR > 16 words (the smaller
    straight-line ones belong to the 'exact' rule)."""
    if not ws or len(ws) > max_words:
        return None
    has_bc = any((w >> 26) == 16 or ((w >> 26) == 19 and ((w >> 1) & 0x3FF) == 16 and w != BLR) for w in ws)
    if not has_bc and len(ws) <= 16:
        return None
    m = Machine(a, ws, el, toc, symbolic=True)
    try:
        exits = m.run_symbolic()
    except (Reject, RecursionError, OverflowError, ValueError, ZeroDivisionError):
        return None
    if not exits:
        return None
    dead = [j for j, w in enumerate(ws) if a + 4 * j not in m.seen and w not in (0, 0x60000000)]
    if dead:                                                    # every word of the body must be reached from the entry
        return None
    lines = summarize(exits)
    h = hashlib.sha1("\n".join(lines).encode()).hexdigest()[:8]
    nst = max(sum(1 for e in r[1].eff if e.startswith(("st", "zero", "stv"))) for r in exits)
    ncall = max(r[1].calls for r in exits)
    rets = [r[1].R[3] for r in exits if r[0] == "exit"]
    if not ncall and not nst and rets and len(rets) == len(exits) and all(K(x) and x in (0, 1) for x in rets) and len(set(rets)) == 2:
        kind = "pred"
    elif ncall:
        kind = f"sem{len(exits)}p_call{ncall}"
    else:
        kind = f"leaf{len(exits)}p" + (f"_st{nst}" if nst else "")
    job = " | ".join(lines)
    if len(job) > 400:
        job = job[:397] + "..."
    ev = (f"all {len(ws)} words reached and modelled; {len(exits)} path(s) enumerated (no loop); every path restores r1/lr/r2/r14-r31/"
          f"f14-f31/v20-v31/CR2-CR4; summary sha1 {h}")
    return f"{kind}_{a:08X}_{h}", job, ev, lines


# ------------------------------------------------------------------ rule: libsem (concrete test vectors)
BUF = 0x40000000


def _rng(seed):
    return random.Random(seed)


def _buf(rng, n, nonzero=False):
    return bytes((rng.randrange(1, 256) if nonzero else rng.randrange(256)) for _ in range(n))


def _run(a, ws, el, toc, regs, init, steps=20000):
    mem = Mem(el)
    for addr, data in init:
        for i, c in enumerate(data):
            mem.b[addr + i] = c
    m = Machine(a, ws, el, toc, symbolic=False, max_steps=steps, allow_calls=False)
    R = {i: (0x1111 * i) & M64 for i in range(3, 13)}
    R[0] = 0x5A5A; R.update(regs)
    try:
        s = m.run_concrete(R, mem)
    finally:
        if _LIB_SEEN is not None:
            _LIB_SEEN.update(m.seen)
    return s, mem


_LIB_SEEN = None                                                # words reached by the libsem vector runs (dead-word check)


def _sign(x):
    x = sx(x, 32)
    return (x > 0) - (x < 0)


def _vectors(kind, seed=24601):
    rng = _rng(seed)
    out = []
    for i in range(24):
        n = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 127, 128, 129, 200, 255][i]
        da, sa = BUF + 0x1000 + (i * 7) % 16, BUF + 0x9000 + (i * 5) % 16
        out.append((n, da, sa, rng))
    return out


def fam_memset(a, ws, el, toc):
    for n, d, _, rng in _vectors("set"):
        c = rng.randrange(256) | 0x100 * rng.randrange(256)
        pre = _buf(rng, n + 64)
        s, mem = _run(a, ws, el, toc, {3: d, 4: c, 5: n}, [(d - 32, pre)])
        got = mem.rd(d - 32, n + 64)
        want = pre[:32] + bytes([c & 0xFF]) * n + pre[32 + n:]
        if got != want or (s.R[3] & M32) != (d & M32):
            return False
    return True


def fam_memcpy(a, ws, el, toc, overlap=False):
    for n, d, sa, rng in _vectors("cpy"):
        src = _buf(rng, n + 64); pre = _buf(rng, n + 64)
        if overlap:
            sa = d + (n // 3 + 1) * (1 if n % 2 else -1)
            region = _buf(rng, n + 256); base = min(d, sa) - 64
            s, mem = _run(a, ws, el, toc, {3: d, 4: sa, 5: n}, [(base, region)])
            ref = bytearray(region); ss = sa - base; dd = d - base
            ref[dd:dd + n] = region[ss:ss + n]
            if mem.rd(base, len(region)) != bytes(ref) or (s.R[3] & M32) != (d & M32):
                return False
            continue
        s, mem = _run(a, ws, el, toc, {3: d, 4: sa + 32, 5: n}, [(d - 32, pre), (sa, src)])
        want = pre[:32] + src[32:32 + n] + pre[32 + n:]
        if mem.rd(d - 32, n + 64) != want or mem.rd(sa, n + 64) != src or (s.R[3] & M32) != (d & M32):
            return False
    return True


def fam_strlen(a, ws, el, toc):
    for n, _, sa, rng in _vectors("len"):
        st = _buf(rng, n, True) + b"\0" + _buf(rng, 40)
        s, mem = _run(a, ws, el, toc, {3: sa}, [(sa, st)])
        if (s.R[3] & M32) != n or any(not (0x30000000 <= x < 0x30020000) for x in mem.writes):
            return False
    return True


def fam_strcmp(a, ws, el, toc, limit=False, mem_cmp=False):
    for n, d, sa, rng in _vectors("cmp"):
        x = _buf(rng, n, True); y = bytearray(x)
        mode = n % 4
        if mode == 1 and n:
            y[rng.randrange(n)] = rng.randrange(1, 256)
        elif mode == 2:
            y = y + b"q"
        elif mode == 3 and n:
            y = y[:-1]
        y = bytes(y)
        lim = max(0, n - 2) if limit else None
        if mem_cmp:
            ln = min(len(x), len(y)); xx, yy = x[:ln] + b"\0", y[:ln] + b"\0"
            ref = (xx[:ln] > yy[:ln]) - (xx[:ln] < yy[:ln])
            s, mem = _run(a, ws, el, toc, {3: d, 4: sa, 5: ln}, [(d, xx + _buf(rng, 16)), (sa, yy + _buf(rng, 16))])
        else:
            xs, ys = x + b"\0", y + b"\0"
            if limit:
                xa, ya = xs[:lim], ys[:lim]
                xa = xa.split(b"\0")[0] if b"\0" in xa else xa
                ya = ya.split(b"\0")[0] if b"\0" in ya else ya
                k = 0
                while k < lim and k < len(xs) and k < len(ys) and xs[k] == ys[k] and xs[k]:
                    k += 1
                ref = 0 if k >= lim else (xs[k] > ys[k]) - (xs[k] < ys[k]) if k < len(xs) and k < len(ys) else 0
                s, mem = _run(a, ws, el, toc, {3: d, 4: sa, 5: lim}, [(d, xs + _buf(rng, 16)), (sa, ys + _buf(rng, 16))])
            else:
                ref = (x > y) - (x < y)
                s, mem = _run(a, ws, el, toc, {3: d, 4: sa}, [(d, xs + _buf(rng, 16)), (sa, ys + _buf(rng, 16))])
        if _sign(s.R[3]) != ref or any(not (0x30000000 <= x < 0x30020000) for x in mem.writes):
            return False
    return True


def fam_strcpy(a, ws, el, toc):
    for n, d, sa, rng in _vectors("scpy"):
        src = _buf(rng, n, True) + b"\0" + _buf(rng, 20); pre = _buf(rng, n + 64)
        s, mem = _run(a, ws, el, toc, {3: d, 4: sa}, [(d - 32, pre), (sa, src)])
        want = pre[:32] + src[:n + 1] + pre[33 + n:]
        if mem.rd(d - 32, n + 64) != want or (s.R[3] & M32) != (d & M32):
            return False
    return True


def fam_strchr(a, ws, el, toc):
    for n, _, sa, rng in _vectors("chr"):
        st = _buf(rng, n, True) + b"\0"
        c = st[rng.randrange(n)] if n and n % 3 else rng.randrange(1, 256)
        s, mem = _run(a, ws, el, toc, {3: sa, 4: c}, [(sa, st + _buf(rng, 16))])
        k = st.find(bytes([c]))
        want = sa + k if 0 <= k < n else 0
        if (s.R[3] & M32) != (want & M32):
            return False
    return True


def _int_vectors(n_args):
    rng = _rng(777 + n_args)
    vals = [0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 100, 0x12345678, 0x87654321]
    out = []
    for i in range(40):
        out.append(tuple(vals[(i * (k + 3)) % len(vals)] if i < 20 else rng.randrange(1 << 32) for k in range(n_args)))
    return out


def _fam_int(fn, n_args):
    def check(a, ws, el, toc):
        for v in _int_vectors(n_args):
            regs = {3 + k: (sx(x, 32) & M64) for k, x in enumerate(v)}
            if n_args == 3 and sx(v[1], 32) > sx(v[2], 32):
                regs[4], regs[5] = regs[5], regs[4]
            s, mem = _run(a, ws, el, toc, regs, [], steps=2000)
            args = [sx(regs[3 + k], 32) for k in range(n_args)]
            if (s.R[3] & M32) != (fn(*args) & M32) or any(not (0x30000000 <= x < 0x30020000) for x in mem.writes):
                return False
        return True
    return check


FAMILIES = [
    ("memmove", lambda a, w, e, t: fam_memcpy(a, w, e, t, overlap=True) and fam_memcpy(a, w, e, t)),
    ("memcpy", fam_memcpy), ("memset", fam_memset), ("strlen", fam_strlen), ("strcpy", fam_strcpy),
    ("strncmp", lambda a, w, e, t: fam_strcmp(a, w, e, t, limit=True)), ("strcmp", fam_strcmp),
    ("memcmp", lambda a, w, e, t: fam_strcmp(a, w, e, t, mem_cmp=True)), ("strchr", fam_strchr),
    ("min_s32", _fam_int(lambda x, y: min(x, y), 2)), ("max_s32", _fam_int(lambda x, y: max(x, y), 2)),
    ("min_u32", _fam_int(lambda x, y: min(x & M32, y & M32), 2)), ("max_u32", _fam_int(lambda x, y: max(x & M32, y & M32), 2)),
    ("abs_s32", _fam_int(lambda x: abs(x), 1)), ("clamp_s32", _fam_int(lambda x, lo, hi: max(lo, min(x, hi)), 3)),
]


def r_libsem(a, ws, el=None, toc=None, max_words=256):
    if not ws:
        return None
    return _memo(("lib", a, tuple(ws), toc, id(el)), lambda: _r_libsem(a, ws, el, toc, max_words))


def _r_libsem(a, ws, el=None, toc=None, max_words=256):
    """-> (name, job, evidence) or None. Leaf only (no bl); the first family equal on every vector wins."""
    if not ws or len(ws) > max_words or any((w >> 26) == 18 and w & 1 for w in ws):
        return None
    if any((w >> 26) in (4, 59, 63, 48, 49, 50, 51, 52, 53, 54, 55) for w in ws):
        return None
    global _LIB_SEEN
    for name, chk in FAMILIES:
        try:
            _LIB_SEEN = set()
            ok = chk(a, ws, el, toc)
            seen, _LIB_SEEN = _LIB_SEEN, None
            if ok and [j for j, w in enumerate(ws) if a + 4 * j not in seen and w not in (0, 0x60000000)]:
                return None                                     # words never reached: the body is more than this family
            if ok:
                return (f"{name}_{a:08X}", f"behaves exactly like {name} on every SAUD test vector",
                        f"concrete PPU run of all {len(ws)} words on the fixed seeded vector set for {name} (all equal: return value + "
                        f"memory, no write outside the expected bytes); test-vector equivalence, not a formal proof")
        except (Reject, RecursionError, OverflowError, ValueError, ZeroDivisionError, IndexError, KeyError, TypeError):
            _LIB_SEEN = None
            continue
    return None
