# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P6 proof rules - Claude side pass 3, 2026-12-13 (Asia/Kuwait). Original code, layered on cfg_p5 / cfg_p4 and
# Saud's overnight_cfg5 (side copies in this folder; their files are NOT changed). NEW rules: need Saud's review before
# any merge.
"""Pass-3 rules for the exact CFG analyser.

P6_SCFLOW  Saud's analyser accepts 'sc' only when 'li r11,N' is in the 4 words right before it (no branch and no other
           r11 write in between).  P6_SCFLOW keeps the same demand - the syscall number is ONE known constant - but
           proves it with a forward must-constant data flow over the function's own pass-1 CFG instead of a 4-word
           window:
             - nodes = every reachable word, re-walked here with the analyser's own successor rules; the count must
               equal the analyser's 'words' (else reject);
             - r11 is unknown at the entry and at every word that a direct branch from OUTSIDE the body targets;
             - li / lis r11 give a constant, addi r11,r11,K and ori r11,r11,K fold it; any other write to r11, every
               call (bl / bctrl - r11 is volatile), every sc and every unknown form make it unknown;
             - every sc that failed Saud's local check must see the SAME constant on every incoming path.
           Implementation: the two-line rejection inside Saud's analyse() is replaced IN MEMORY (string replace,
           asserted to match exactly once) by "remember this sc"; overnight_cfg5.py on disk is not changed.

P6_JTSYM   bounded jump table, proven by symbolic evaluation of the straight-line code that leads to the bctr:
             - walk back from the bctr over words that fall through (a conditional branch out is allowed: the path
               takes its fall-through edge) and stop at a call, sc, unconditional branch, function entry, row start,
               OPD target, or a word that some direct branch targets;
             - when that stop word L is the target of exactly ONE direct branch g in the whole executable (global scan),
               g lies in this body, L is no row start / OPD target, and L cannot be reached by fall-through (the word
               before L, after padding, is an unconditional end or a call to a PROVEN no-return function), the walk
               continues from g along g's taken edge (at most 4 segments, 96 words);
             - the segments are evaluated forward with symbolic values: every register starts unknown except r2 = the
               function's TOC (Saud's assumption, the analyser rejects r2 writes in functions with tables); a lwz from
               a TOC slot (r2 + d) reads the ELF (Saud's assumption: TOC slots are link-time constants); one more level
               (lwz from V + d, V read from a TOC slot = gcc -mminimal-toc table) is allowed and flagged 'toc2';
               every other load / write gives a fresh unknown value (loads carry their pc, so two loads never merge);
               compares record (value, constant) per CR field; every branch edge on the path adds 'value <= bound';
               record forms, FP compares, CR logic, mtcrf etc. forget all CR fields; traps / multi-register ops reject;
             - at the bctr CTR must be  B + extsw(lwz(B + 4*I))  with B a TOC-loaded constant and I an index whose
               upper bound comes from those facts (a compare must tighten it; masks alone are not accepted), <= 4095;
             - the table has bound+1 words, read from the ELF; Saud's analyser then checks every target lies in the
               body, the table does not overlap reachable code, no branch lands in the last segment; a post-check here
               adds: no jump-table target lands inside any segment (start of the first segment excepted) and no later
               segment start is a table target.
"""
import inspect
import os
import overnight_cfg5 as C5
import cfg_p4 as P4
import cfg_p5 as P5
from overnight_cfg5 import OP, RT, RA, RB, XO10, fld, s16, s32, writes, branch

ALLOW_SCFLOW = os.environ.get("P6_SCFLOW", "1") == "1"
ALLOW_JTSYM = os.environ.get("P6_JTSYM", "1") == "1"
M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF
PADW = (0x60000000, 0)
MAXW = 96
MAXSEG = 4
STATS = {"scflow_ok": 0, "scflow_fail": {}, "jtsym_ok": 0, "jtsym_fail": {}}


def _bump(k, why):
    d = STATS[k]
    key = why.split(" at ")[0]
    d[key] = d.get(key, 0) + 1


# ============================================================== P6_SCFLOW
_OLD = '                if not ok_sc:\n                    return {"error": "sc without li r11,N right before"}\n'
_NEW = ('                if not ok_sc:\n'
        '                    if not _P6_SCFLOW_ON[0]:\n'
        '                        return {"error": "sc without li r11,N right before"}\n'
        '                    _P6_SCPEND.append(pc)\n')
_core = C5._analyse_p2                       # Saud's core analyse() (the first definition in overnight_cfg5.py)
_src = inspect.getsource(_core)
assert _src.startswith("def analyse(") and _src.count(_OLD) == 1, "P6_SCFLOW: Saud's sc check text not found exactly once"
C5._P6_SCFLOW_ON = [ALLOW_SCFLOW]
C5._P6_SCPEND = []
_ns = {}
exec(compile(_src.replace(_OLD, _NEW), C5.__file__ + " [P6_SCFLOW in-memory patch]", "exec"), C5.__dict__, _ns)
_core_patched = _ns["analyse"]
PATCH_TEXT = {"old": _OLD, "new": _NEW}
TOP = "T"


def _succ(a, lim, w, p, jts):
    br = branch(w, p)
    if not br:
        return [p + 4]
    k, t, link, cond = br
    if k == "bctr":
        if link and not cond:
            return [p + 4]
        return list(jts[p]["targets"])
    if k == "blr":
        return [p + 4] if cond else []
    inside = a <= t < lim
    if link:
        if inside and t in (p + 4, a):
            return [p + 4]
        if t in C5.NORET and not cond:
            return []
        return [p + 4]
    if not inside:
        return [p + 4] if cond else []
    return [t, p + 4] if cond else [t]


def _r11_after(w, p, v):
    if OP(w) == 17:
        return TOP
    br = branch(w, p)
    if br:
        k, t, link, cond = br
        if link and not (k == "b" and t == p + 4):
            return TOP
        return v
    op = OP(w)
    if op == 14 and RT(w) == 11:
        if RA(w) == 0:
            return s16(w & 0xFFFF) & M64
        return (v + s16(w & 0xFFFF)) & M64 if (RA(w) == 11 and v != TOP) else TOP
    if op == 15 and RT(w) == 11:
        if RA(w) == 0:
            return (s16(w & 0xFFFF) << 16) & M64
        return (v + (s16(w & 0xFFFF) << 16)) & M64 if (RA(w) == 11 and v != TOP) else TOP
    if op == 24 and RA(w) == 11:
        return (v | (w & 0xFFFF)) if (RT(w) == 11 and v != TOP) else TOP
    wr = writes(w)
    if wr is None or 11 in wr:
        return TOP
    return v


def _join(x, y):
    if x is None:
        return y
    return x if x == y else TOP


def scflow(a, read32, lim, r, pend):
    """None when r11 is one constant at every pending sc; else the reason."""
    jts = {j["bctr"]: j for j in r["jts"]}
    fall = set(r.get("fallnoret", []))
    seen, todo, succ = set(), [a], {}
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        w = read32(p)
        if w is None:
            return "sc r11 flow: unreadable word at 0x%08X" % p
        s_ = _succ(a, lim, w, p, jts)
        for q in s_:
            if not (a <= q < lim) and q not in fall:
                return "sc r11 flow: successor 0x%08X outside the body at 0x%08X" % (q, p)
        succ[p] = [q for q in s_ if a <= q < lim]
        todo.extend(succ[p])
    if len(seen) != r["words"]:
        return "sc r11 flow: walked %d words, analyser %d" % (len(seen), r["words"])
    IN = {a: TOP}
    for p in seen:
        if any(not (a <= g < lim) for g in P4.GBR.get(p, ())):
            IN[p] = TOP
    work = list(IN)
    while work:
        p = work.pop()
        o = _r11_after(read32(p), p, IN[p])
        for q in succ[p]:
            nv = _join(IN.get(q), o)
            if nv != IN.get(q):
                IN[q] = nv
                work.append(q)
    out = {}
    for p in pend:
        v = IN.get(p)
        if v is None or v == TOP:
            return "sc without one constant r11 on every path (P6_SCFLOW) at 0x%08X" % p
        out["0x%08X" % p] = v
    return out


# ============================================================== P6_JTSYM: symbolic terms
def _c(v):
    return ("c", v & M64)


def _sv(v):
    return v - (1 << 64) if v >> 63 else v


def _isc(x):
    return x[0] == "c"


def _ub0(t, C):
    k = t[0]
    if k == "c":
        return t[1]
    if k in ("k1", "k2"):
        return t[1]
    if k == "ld":
        return (1 << (8 * t[1])) - 1
    if k == "and":
        return min(t[2], _ub(t[1], C) if t[2] > M32 else _ub32(t[1], C))
    if k == "shl":
        u = _ub(t[1], C) << t[2]
        return u if u <= M64 else M64
    if k == "add":
        u = _ub(t[1], C) + _ub(t[2], C)
        return u if u <= M64 else M64
    if k == "extsw":
        u = _ub32(t[1], C)
        return u if u < (1 << 31) else M64
    return M64


def _ub(t, C):
    u = _ub0(t, C)
    return min(u, C[t]) if t in C else u


def _ub32(t, C):
    u = min(_ub(t, C), M32)
    k = ("lo32", t)
    return min(u, C[k]) if k in C else u


def _add(x, y):
    if _isc(x) and _isc(y):
        return _c(x[1] + y[1])
    if _isc(x):
        x, y = y, x
    if _isc(y):
        if y[1] == 0:
            return x
        if x[0] == "add" and _isc(x[2]):
            return _add(x[1], _c(x[2][1] + y[1]))
        return ("add", x, y)
    a_, b_ = sorted((x, y), key=repr)
    return ("add", a_, b_)


def _and(x, m):
    m &= M64
    if _isc(x):
        return _c(x[1] & m)
    if x[0] == "and":
        return _and(x[1], x[2] & m)
    if m == M64:
        return x
    if (m & (m + 1)) == 0 and _ub(x, {}) <= m:
        return x
    return ("and", x, m)


def _shl(x, k):
    if k == 0:
        return x
    if _isc(x):
        return _c(x[1] << k)
    return ("shl", x, k)


def _extsw(x):
    if _isc(x):
        return _c(s32(x[1] & M32))
    if _ub32(x, {}) < (1 << 31) and _ub(x, {}) <= M32:
        return x
    return ("extsw", x)


def _rlwinm(x, sh, mb, me):
    if mb > me:
        return None
    mask = 0
    for i in range(mb, me + 1):
        mask |= 1 << (31 - i)
    if sh == 0:
        return _and(x, mask)
    if me <= 31 - sh:
        return _shl(_and(x, mask >> sh), sh)
    return None


class _St:
    def __init__(self, toc, read32):
        self.R, self.CR, self.C, self.Cpc = {}, {}, {}, {}
        self.ctr = ("opq", -1, "ctr")
        self.toc, self.read32 = toc, read32
        self.toc2 = False

    def get(self, r):
        if r in self.R:
            return self.R[r]
        return ("toc",) if r == 2 else ("in", r)

    def load(self, n, addr, p):
        if n == 4:
            base, d = (addr[1], _sv(addr[2][1])) if (addr[0] == "add" and _isc(addr[2])) else (addr, 0)
            if -0x8000 <= d < 0x8000:
                if base == ("toc",) and self.toc is not None:
                    A = (self.toc + d) & M32
                    v = self.read32(A)
                    if v is not None:
                        return ("k1", v, A)
                if base[0] == "k1":
                    A = (base[1] + d) & M32
                    v = self.read32(A)
                    if v is not None:
                        return ("k2", v, A)
        return ("ld", n, addr, p)

    def fact(self, rec, bit, val, pc):
        _k, uns, wide, a, b = rec
        if not _isc(b):
            return
        n = b[1] if wide else (b[1] & M32)
        if bit == 1 and val == 0:          # not GT: a <= n
            hi = n
        elif bit == 0 and val == 1:        # LT: a < n
            if n == 0:
                return
            hi = n - 1
        elif bit == 2 and val == 1:        # EQ: a == n
            hi = n
        else:
            return
        if not uns and bit != 2:
            lim = (1 << 63) if wide else (1 << 31)
            if (n if wide else n) >= lim:            # negative constant: no unsigned bound
                return
            if (_ub(a, self.C) if wide else _ub32(a, self.C)) >= lim:
                return
        key = a if (wide or _ub(a, self.C) <= M32) else ("lo32", a)
        if hi < self.C.get(key, M64 + 1):
            self.C[key] = hi
            self.Cpc[key] = pc

    def edge(self, w, p, taken):
        br = branch(w, p)
        if not br or not br[3]:
            return None
        if br[0] == "bctr":
            return "conditional bcctr in the region"
        bo, bi = fld(w, 6, 10), fld(w, 11, 15)
        if (bo & 0x04) == 0:
            self.ctr = ("opq", p, "ctr")
            return None
        if bo & 0x10:
            return None
        want = (bo >> 3) & 1
        val = want if taken else 1 - want
        rec = self.CR.get(bi // 4)
        if rec:
            self.fact(rec, bi % 4, val, p)
        return None

    def step(self, w, p):
        op, rt, ra, rb, rc = OP(w), RT(w), RA(w), RB(w), w & 1
        G = self.get
        if w == 0xE8410028:                                   # ld r2,40(r1): own TOC restore (as Saud's analyser)
            self.R[2] = ("toc",)
            return None
        if op in (2, 3, 17):
            return "trap / sc in the region"
        if op == 14:
            self.R[rt] = _c(s16(w & 0xFFFF)) if ra == 0 else _add(G(ra), _c(s16(w & 0xFFFF)))
            return None
        if op == 15:
            v = s16(w & 0xFFFF) << 16
            self.R[rt] = _c(v) if ra == 0 else _add(G(ra), _c(v))
            return None
        if op == 24:
            x, ui = G(rt), w & 0xFFFF
            self.R[ra] = x if ui == 0 else (_c(x[1] | ui) if _isc(x) else ("opq", p, ra))
            return None
        if op == 28:
            self.R[ra] = _and(G(rt), w & 0xFFFF)
            self.CR.clear()
            return None
        if op in (10, 11):
            imm = (w & 0xFFFF) if op == 10 else (s16(w & 0xFFFF) & M64)
            self.CR[fld(w, 6, 8)] = ("cmp", op == 10, bool(fld(w, 10, 10)), G(ra), _c(imm))
            return None
        if op in (32, 34, 40):
            base = _c(0) if ra == 0 else G(ra)
            self.R[rt] = self.load({32: 4, 34: 1, 40: 2}[op], _add(base, _c(s16(w & 0xFFFF))), p)
            return None
        if op == 58 and (w & 3) == 0:
            base = _c(0) if ra == 0 else G(ra)
            self.R[rt] = self.load(8, _add(base, _c(s16(w & 0xFFFC))), p)
            return None
        if op == 21 and not rc:
            t = _rlwinm(G(rt), fld(w, 16, 20), fld(w, 21, 25), fld(w, 26, 30))
            self.R[ra] = t if t is not None else ("opq", p, ra)
            return None
        if op == 30 and not rc and ((w >> 2) & 7) in (0, 1, 2):
            x = (w >> 2) & 7
            sh = ((w >> 11) & 31) | (((w >> 1) & 1) << 5)
            mb = ((w >> 6) & 31) | (((w >> 5) & 1) << 5)
            t = None
            if x == 0 and sh == 0:
                t = _and(G(rt), (1 << (64 - mb)) - 1)
            elif x == 1 and sh + mb == 63:
                t = _shl(G(rt), sh)
            elif x == 2 and mb <= 63 - sh:
                t = _shl(_and(G(rt), (1 << (64 - sh - mb)) - 1), sh)
            self.R[ra] = t if t is not None else ("opq", p, ra)
            return None
        if op == 31:
            xo = XO10(w)
            if xo in (0, 32):
                self.CR[fld(w, 6, 8)] = ("cmp", xo == 32, bool(fld(w, 10, 10)), G(ra), G(rb))
                return None
            if xo in (4, 68):
                return "trap in the region"
            if (w & 0xFC1FFFFF) == 0x7C0903A6:
                self.ctr = G(rt)
                return None
            if not rc:
                if xo == 266:
                    self.R[rt] = _add(G(ra), G(rb))
                    return None
                if xo == 444 and rt == rb:
                    self.R[ra] = G(rt)
                    return None
                if xo == 986:
                    self.R[ra] = _extsw(G(rt))
                    return None
                if xo in (23, 87, 279, 21):
                    base = _c(0) if ra == 0 else G(ra)
                    self.R[rt] = self.load({23: 4, 87: 1, 279: 2, 21: 8}[xo], _add(base, G(rb)), p)
                    return None
        wr = writes(w)
        if wr is None:
            return "multi-register op in the region"
        if op == 19 or op in (28, 29) or (op in (20, 21, 23, 30, 31, 59, 63) and rc) \
                or (op == 31 and XO10(w) in (144, 150, 214, 512)) or (op == 63 and XO10(w) in (0, 32, 64)):
            self.CR.clear()
        for r in wr:
            self.R[r] = ("opq", p, r)
        return None


# ============================================================== P6_JTSYM: region + rule
def _no_fall_in(ws_at, L, lo, loc):
    if not P5._fall_in_p4(ws_at, L, lo, loc):            # P4's own check (unconditional end before L)
        return True
    p = L - 4
    while p >= lo and ws_at(p) in PADW:
        if P4._is_target(p, loc):
            return False
        p -= 4
    if p < lo:
        return False
    b = branch(ws_at(p), p)
    return bool(b) and b[0] == "b" and b[2] and not b[3] and b[1] != p + 4 and b[1] in C5.NORET


def _stop_at(s, lo, loc):
    return s == lo or P4._is_target(s, loc) or s in P4.OPD_STARTS or s in P4.ROW_STARTS


def region(ws_at, pc, lo, loc):
    segs, end, total = [], pc, 0
    for _ in range(MAXSEG):
        s = end
        while not _stop_at(s, lo, loc):
            q = s - 4
            w = ws_at(q)
            if w is None or OP(w) == 17:
                break
            br = branch(w, q)
            if br and (br[2] or not br[3] or br[0] == "bctr"):
                break                                     # call, unconditional end, any bcctr
            if total + (end - q) // 4 + 1 > MAXW:
                return None, "jts: region longer than %d words" % MAXW
            s = q
        segs.append((s, end))
        total += (end - s) // 4 + 1
        if s == lo or s in P4.OPD_STARTS or s in P4.ROW_STARTS:
            break
        srcs = set(loc.get(s, set())) | set(P4.GBR.get(s, set()))
        if len(srcs) != 1:
            break
        g = next(iter(srcs))
        wg = ws_at(g)
        bg = branch(wg, g) if wg is not None else None
        if not bg or bg[0] != "b" or bg[2] or bg[1] != s or any(s_ <= g <= e_ for s_, e_ in segs):
            break
        if not _no_fall_in(ws_at, s, lo, loc):
            break
        end = g
    segs.reverse()
    return segs, None


def jt_sym(ws_at, pc, read32, toc):
    if ws_at(pc - 4) is None:
        return "jts: words not readable"
    lo, hi = P4._bounds(ws_at, pc)
    loc = P4._local_targets(ws_at, lo, hi)
    segs, why = region(ws_at, pc, lo, loc)
    if segs is None:
        return why
    st = _St(toc, read32)
    for i, (s, e) in enumerate(segs):
        last = i == len(segs) - 1
        for p in range(s, e + 4, 4):
            w = ws_at(p)
            if p == e:
                if last:
                    break
                why = st.edge(w, p, True)
            elif branch(w, p):
                why = st.edge(w, p, False)
            else:
                why = st.step(w, p)
            if why:
                return "jts: " + why + " at 0x%08X" % p
    c = st.ctr
    if c[0] != "add":
        return "jts: CTR is not base + entry"
    B = next((x for x in c[1:] if x[0] in ("k1", "k2")), None)
    if B is None:
        return "jts: no TOC-loaded table base in CTR"
    L = c[2] if c[1] == B else c[1]
    if L[0] != "extsw" or L[1][0] != "ld" or L[1][1] != 4:
        return "jts: CTR entry is not extsw(lwz)"
    ad = L[1][2]
    if ad[0] != "add" or B not in ad[1:]:
        return "jts: table load is not base + index"
    S = ad[2] if ad[1] == B else ad[1]
    if S[0] != "shl" or S[2] != 2:
        return "jts: index is not shifted by 2"
    I = S[1]
    ub, ub_masks = _ub(I, st.C), _ub(I, {})
    if ub >= ub_masks:
        return "jts: no compare bounds the index"
    if ub > 4095:
        return "jts: index bound %d too large" % ub
    base = B[1]
    tg = []
    for k in range(ub + 1):
        e_ = read32((base + 4 * k) & M32)
        if e_ is None:
            return "jts: table not readable"
        tg.append((base + s32(e_)) & M32)
    bpc = max((v for k_, v in st.Cpc.items()), default=None)
    return {"bound_pc": bpc, "guarded_from": segs[-1][0] + 4, "bctr": pc, "base": base, "n": ub + 1, "targets": tg,
            "table_words": [(base + 4 * k) & M32 for k in range(ub + 1)], "gen": True, "mask_mb": 0,
            "ng_land": None, "ng_src": None, "p6": "jtsym", "p6_segs": segs, "p6_toc2": B[0] == "k2",
            "p6_base_slot": B[2]}


_jt_prev = C5.jump_table                 # P5 wrapper -> P4 chain -> Saud's readers


def jump_table(ws_at, pc, read32, toc):
    j = _jt_prev(ws_at, pc, read32, toc)
    if not isinstance(j, str) or not ALLOW_JTSYM:
        return j
    k = jt_sym(ws_at, pc, read32, toc)
    if isinstance(k, str):
        _bump("jtsym_fail", k)
        return j + " | " + k
    STATS["jtsym_ok"] += 1
    return k


def _jtsym_post(r):
    alltg = set()
    for j in r["jts"]:
        alltg |= set(j["targets"])
    for j in r["jts"]:
        if j.get("p6") != "jtsym":
            continue
        for i, (s, e) in enumerate(j["p6_segs"]):
            if i > 0 and s in alltg:
                return "jts: segment start 0x%08X is also a table target" % s
            for q in range(s + 4, e + 4, 4):
                if q in alltg:
                    return "jts: a table target lands inside the region at 0x%08X" % q
    return None


def _core6(a, read32, limit_end, toc, max_steps=400000):
    old = list(C5._P6_SCPEND)
    del C5._P6_SCPEND[:]
    try:
        r = _core_patched(a, read32, limit_end, toc, max_steps)
        pend = list(C5._P6_SCPEND)
    finally:
        C5._P6_SCPEND[:] = old
    if "error" in r:
        return r
    if pend:
        res = scflow(a, read32, limit_end, r, pend)
        if isinstance(res, str):
            _bump("scflow_fail", res)
            return {"error": res}
        STATS["scflow_ok"] += 1
        r["p6_scflow"] = res
    why = _jtsym_post(r)
    if why:
        return {"error": why}
    return r


C5._analyse_p2 = _core6                  # Saud's analyse() wrapper (push3 part) looks _analyse_p2 up at call time
C5.jump_table = jump_table               # Saud's core looks jump_table up in its module at call time
