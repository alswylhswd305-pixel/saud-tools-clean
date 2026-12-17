# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Deterministic evaluator for the small C subset that per-instruction lifted PPU code uses (no compiler needed).

Statements: blocks, if/else, local declarations, expression statements, goto loc_XXXXXXXX, return, func_XXXXXXXX(ctx).
Expressions: C integer semantics with explicit widths/signedness (integer promotions + usual arithmetic conversions,
wrap-around), casts, ternary, logical / bitwise / shift / compare / arithmetic operators, ++/--, compound assignment,
float/double values, and the helper calls listed in HELPERS. Lvalues: ctx->gpr[N], ctx->cr, ctx->xer, ctx->lr, ctx->ctr
and local variables. Original code.
"""
import re, struct

TYPES = {"uint8_t": (8, False), "uint16_t": (16, False), "uint32_t": (32, False), "uint64_t": (64, False),
         "int8_t": (8, True), "int16_t": (16, True), "int32_t": (32, True), "int64_t": (64, True),
         "u8": (8, False), "u16": (16, False), "u32": (32, False), "u64": (64, False),
         "s8": (8, True), "s16": (16, True), "s32": (32, True), "s64": (64, True),
         "int": (32, True), "unsigned": (32, False), "bool": (8, False), "char": (8, True),
         "float": ("f", 32), "double": ("f", 64)}
TOK = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+[uUlL]*|\d+\.\d*(?:[eE][-+]?\d+)?[fF]?|\d+[uUlL]*)|([A-Za-z_]\w*)|"
                 r"(<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|[-+*/%&|^~!<>=?:;,(){}\[\].]))")


class CError(Exception):
    pass


class Branch(Exception):
    def __init__(self, target):
        self.target = target


class Val:
    __slots__ = ("v", "bits", "signed", "fl")

    def __init__(self, v, bits=32, signed=True, fl=False):
        if fl:
            self.v, self.bits, self.signed, self.fl = (float(v) if bits == 64 else _r32(float(v))), bits, True, True
        else:
            m = (1 << bits) - 1
            v = int(v) & m
            if signed and v >> (bits - 1):
                v -= 1 << bits
            self.v, self.bits, self.signed, self.fl = v, bits, signed, False

    def u(self):
        return self.v & ((1 << self.bits) - 1)


def _r32(x):
    try:
        return struct.unpack(">f", struct.pack(">f", x))[0]
    except OverflowError:
        return float("inf") if x > 0 else float("-inf")


def cast(t, x):
    if t[0] == "f":
        return Val(x.v, t[1], fl=True)
    if x.fl:
        return Val(int(x.v), t[0], t[1])
    return Val(x.v, t[0], t[1])


def promote(x):
    if x.fl:
        return x
    return Val(x.v, 32, True) if x.bits < 32 else x


def common(a, b):
    a, b = promote(a), promote(b)
    if a.fl or b.fl:
        bits = max(a.bits if a.fl else 0, b.bits if b.fl else 0)
        return ("f", bits), Val(a.v, bits, fl=True), Val(b.v, bits, fl=True)
    if a.signed == b.signed:
        t = (max(a.bits, b.bits), a.signed)
    else:
        u, s_ = (a, b) if not a.signed else (b, a)
        t = (u.bits, False) if u.bits >= s_.bits else (s_.bits, True)
    return t, cast(t, a), cast(t, b)


def tokens(src):
    out, i = [], 0
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    while i < len(src):
        m = TOK.match(src, i)
        if not m or m.end() == i:
            if src[i:].strip() == "":
                break
            raise CError("cannot tokenize near %r" % src[i:i + 20])
        out.append(m.group(1) or m.group(2) or m.group(3))
        i = m.end()
    return out


class Machine:
    """Holds the register file / memory callbacks the lifted code works on."""
    def __init__(self, st, helpers):
        self.st, self.h, self.locals = st, helpers, {}


class Parser:
    def __init__(self, toks, m):
        self.t, self.i, self.m = toks, 0, m

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def eat(self, x=None):
        tok = self.peek()
        if x is not None and tok != x:
            raise CError("expected %r got %r" % (x, tok))
        self.i += 1
        return tok

    # ---------------- statements (executed while parsed; skip mode parses without effects)
    def block(self, run=True):
        while self.peek() is not None and self.peek() != "}":
            self.stmt(run)

    def stmt(self, run):
        t = self.peek()
        if t == "{":
            self.eat("{"); self.block(run); self.eat("}"); return
        if t == ";":
            self.eat(); return
        if t == "if":
            self.eat(); self.eat("(")
            c = self.expr(run)
            self.eat(")")
            take = run and self.truth(c)
            self.stmt(take)
            if self.peek() == "else":
                self.eat(); self.stmt(run and not take)
            return
        if t == "goto":
            self.eat(); lab = self.eat(); self.eat(";")
            if run:
                m = re.match(r"loc_([0-9A-Fa-f]+)$", lab)
                if not m:
                    raise CError("goto to unknown label %s" % lab)
                raise Branch(int(m.group(1), 16))
            return
        if t == "return":
            self.eat(); self.eat(";")
            if run:
                raise Branch(self.m.st.lr & ~3)
            return
        if t in TYPES or (t in ("const", "static") and self.peek(1) in TYPES):
            if t in ("const", "static"):
                self.eat()
            ty = TYPES[self.eat()]
            while True:
                name = self.eat()
                v = None
                if self.peek() == "=":
                    self.eat(); v = self.assign(run)
                if run:
                    self.m.locals[name] = (ty, cast(ty, v) if v is not None else cast(ty, Val(0)))
                if self.peek() == ",":
                    self.eat(); continue
                break
            self.eat(";"); return
        self.expr(run); self.eat(";")

    def truth(self, v):
        return v.v != 0

    # ---------------- expressions
    def expr(self, run):
        v = self.assign(run)
        while self.peek() == ",":
            self.eat(); v = self.assign(run)
        return v

    ASG = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}

    def assign(self, run):
        start = self.i
        lv = self.lvalue_try()
        if lv is not None and self.peek() in self.ASG:
            op = self.eat()
            rhs = self.assign(run)
            if run:
                cur = self.load(lv)
                new = rhs if op == "=" else self.binop(op[:-1], cur, rhs)
                self.store(lv, new)
                return self.load(lv)
            return Val(0)
        self.i = start
        return self.ternary(run)

    def lvalue_try(self):
        """Parse an lvalue if one starts here; else None (position unchanged by caller on failure)."""
        t = self.peek()
        if t == "ctx" and self.peek(1) == "->":
            self.eat(); self.eat("->"); f = self.eat()
            if f in ("gpr", "r") and self.peek() == "[":
                self.eat("["); n = self.eat(); self.eat("]")
                return ("gpr", int(n, 0))
            if f in ("cr", "xer", "lr", "ctr"):
                return (f,)
            raise CError("unsupported ctx field %s" % f)
        if t is not None and re.match(r"[A-Za-z_]\w*$", t) and t not in TYPES and self.peek(1) != "(" and t not in self.m.h:
            if t in self.m.locals or self.peek(1) in self.ASG:
                self.eat()
                return ("local", t)
        return None

    def load(self, lv):
        st = self.m.st
        if lv[0] == "gpr":
            return Val(st.gpr[lv[1]], 64, False)
        if lv[0] == "local":
            if lv[1] not in self.m.locals:
                raise CError("unknown variable %s" % lv[1])
            return self.m.locals[lv[1]][1]
        bits = 32 if lv[0] in ("cr", "xer") else 64
        return Val(getattr(st, lv[0]), bits, False)

    def store(self, lv, v):
        st = self.m.st
        if lv[0] == "gpr":
            st.gpr[lv[1]] = cast((64, False), v).u()
        elif lv[0] == "local":
            ty = self.m.locals[lv[1]][0]
            self.m.locals[lv[1]] = (ty, cast(ty, v))
        else:
            bits = 32 if lv[0] in ("cr", "xer") else 64
            setattr(st, lv[0], cast((bits, False), v).u())

    def ternary(self, run):
        c = self.binary(run, 0)
        if self.peek() == "?":
            self.eat()
            yes = run and self.truth(c)
            a = self.assign(yes)
            self.eat(":")
            b = self.assign(run and not yes)
            return a if yes else b
        return c

    PREC = [("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", "<=", ">", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%")]

    def binary(self, run, lvl):
        if lvl == len(self.PREC):
            return self.unary(run)
        a = self.binary(run, lvl + 1)
        while self.peek() in self.PREC[lvl]:
            op = self.eat()
            if op in ("&&", "||"):
                short = (op == "&&" and not self.truth(a)) or (op == "||" and self.truth(a))
                b = self.binary(run and not short, lvl + 1)
                a = Val(1 if (self.truth(a) or (not short and self.truth(b))) else 0) if op == "||" else \
                    Val(1 if (not short and self.truth(b)) else 0)
                continue
            b = self.binary(run, lvl + 1)
            a = self.binop(op, a, b) if run else Val(0)
        return a

    def binop(self, op, a, b):
        if op in ("<<", ">>"):
            a = promote(a)
            n = (b.v if not b.fl else int(b.v)) & (a.bits - 1)
            return Val(a.v << n, a.bits, a.signed) if op == "<<" else Val(a.v >> n if a.signed else a.u() >> n, a.bits, a.signed)
        t, x, y = common(a, b)
        if op in ("==", "!=", "<", "<=", ">", ">="):
            xv, yv = x.v, y.v
            r = {"==": xv == yv, "!=": xv != yv, "<": xv < yv, "<=": xv <= yv, ">": xv > yv, ">=": xv >= yv}[op]
            return Val(1 if r else 0)
        if t[0] == "f":
            r = {"+": x.v + y.v, "-": x.v - y.v, "*": x.v * y.v, "/": (x.v / y.v if y.v else float("inf"))}[op]
            return Val(r, t[1], fl=True)
        xv, yv = x.v, y.v
        if op == "+": r = xv + yv
        elif op == "-": r = xv - yv
        elif op == "*": r = xv * yv
        elif op in ("/", "%"):
            if yv == 0:
                raise CError("division by zero")
            q = abs(xv) // abs(yv) * (1 if (xv >= 0) == (yv >= 0) else -1)
            r = q if op == "/" else xv - q * yv
        elif op == "&": r = x.u() & y.u()
        elif op == "|": r = x.u() | y.u()
        elif op == "^": r = x.u() ^ y.u()
        else:
            raise CError("operator %s" % op)
        return Val(r, t[0], t[1])

    def unary(self, run):
        t = self.peek()
        if t == "(" and self.peek(1) in TYPES and self.peek(2) == ")":
            self.eat(); ty = TYPES[self.eat()]; self.eat(")")
            return cast(ty, self.unary(run))
        if t in ("-", "+", "~", "!"):
            self.eat()
            v = promote(self.unary(run))
            if t == "-": return Val(-v.v, v.bits, fl=True) if v.fl else Val(-v.v, v.bits, v.signed)
            if t == "+": return v
            if t == "~": return Val(~v.u(), v.bits, v.signed)
            return Val(0 if v.v else 1)
        if t in ("++", "--"):
            self.eat()
            lv = self.lvalue_try()
            if lv is None:
                raise CError("++/-- needs an lvalue")
            if not run:
                return Val(0)
            v = self.binop("+" if t == "++" else "-", self.load(lv), Val(1))
            self.store(lv, v)
            return self.load(lv)
        return self.postfix(run)

    def postfix(self, run):
        start = self.i
        lv = self.lvalue_try()
        if lv is not None:
            if self.peek() in ("++", "--"):
                op = self.eat()
                if not run:
                    return Val(0)
                old = self.load(lv)
                self.store(lv, self.binop("+" if op == "++" else "-", old, Val(1)))
                return old
            return self.load(lv) if run else Val(0)
        self.i = start
        return self.primary(run)

    def primary(self, run):
        t = self.eat()
        if t == "(":
            v = self.expr(run); self.eat(")"); return v
        if re.match(r"0[xX]|\d", t):
            ishex = t[:2].lower() == "0x"
            suf = re.search(r"[uUlL]*$" if ishex else r"[uUlLfF]*$", t).group(0).lower()
            body = t[:len(t) - len(suf)] if suf else t
            if not ishex and ("." in body or "e" in body.lower()):
                return Val(float(body), 32 if "f" in suf else 64, fl=True)
            n = int(body, 0)
            uns = "u" in suf
            bits = 64 if ("l" in suf or n > (0xFFFFFFFF if uns or body.lower().startswith("0x") else 0x7FFFFFFF)) else 32
            if not uns and body.lower().startswith("0x") and bits == 32 and n > 0x7FFFFFFF:
                uns = True
            if bits == 64 and not uns and n > 0x7FFFFFFFFFFFFFFF:
                uns = True
            return Val(n, bits, not uns)
        if t == "ctx":
            raise CError("ctx used as a value")
        if self.peek() == "(":
            self.eat("(")
            args = []
            if self.peek() != ")":
                while True:
                    if self.peek() == "ctx" and self.peek(1) in (",", ")"):
                        self.eat(); args.append("ctx")
                    else:
                        args.append(self.assign(run))
                    if self.peek() == ",":
                        self.eat(); continue
                    break
            self.eat(")")
            m = re.match(r"func_([0-9A-Fa-f]{8})$", t)
            if m:
                if run:
                    raise Branch(int(m.group(1), 16))
                return Val(0)
            if t not in self.m.h:
                raise CError("unknown function %s" % t)
            return self.m.h[t](*args) if run else Val(0)
        if t in ("true", "false"):
            return Val(1 if t == "true" else 0)
        raise CError("unexpected token %r" % t)


def run_c(src, st, helpers):
    """Execute lifted C src on state st (mutated). -> next pc or None (fall through)."""
    p = Parser(tokens(src), Machine(st, helpers))
    try:
        p.block(True)
        if p.peek() is not None:
            raise CError("unexpected %r" % p.peek())
    except Branch as b:
        return b.target
    return None
