# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P9 rules (pass 6; Claude, 2026-12-13 Asia/Kuwait). Original code. In-memory only: Saud's overnight_cfg5.py on
# disk is never changed. Loaded after cfg_p8 (pass 6 runs with P7_ALLOCA=1, P7_EHDEAD=0, P8 on). Like P8, P9 only adds
# a new way to READ a jump table that every earlier reader rejected with "no compare bounds the index"; Saud's pass 1 /
# pass 2 checks, the P6 / P8 post checks and the later lifted-switch == ELF-table check all still run on the result.
#
# P9_IDX (env P9_IDX, default 1): the bound compare and the table index use registers whose values are only known to
#   be related at the start of the read path. The read is repeated with one guessed fact pair at the path start:
#     zx(rc)      : rc's high 32 bits are zero (so `cmplwi rc,N` bounds the whole 64-bit value), and
#     eq(ri, rc)  : the index register ri holds the same 64-bit value as rc.
#   Every fact the accepted read used is then PROVEN after pass 1 by a must-flow over the exact CFG of the analysed body
#   (same CFG as P8: the analyser's own word set and table targets). The flow keeps, per register, a bit-width bound
#   (lbz 8, lhz 16, lwz 32, li n, rlwinm mb<=me 32-mb, rldicl 64-mb, andi., and, or), register-equality classes
#   (mr; a mask that keeps every possible bit is a copy; two equal masks of the same unchanged source are equal) and
#   the masks still available. Calls / sc keep r14..r31 (Saud's own pass 2 rule, as P8); any other write = unknown;
#   a word branched to from outside the body, or another OPD entry, = all unknown.
# P9_ARGZX (env P9_ARGZX, default 1): when zx(rc) fails only because rc still holds an argument register r3..r10 as it
#   was at the function entry, the fact is moved to the callers: the function must have no data reference (no OPD
#   descriptor, no word anywhere in the image equal to its address), its address must not be buildable by code (the
#   same lis / addis r2 / TOC scans as P9_OPDREF below: the image has far-call stubs `lis r11,H ; addi r11,r11,L ;
#   mtctr r11 ; bctr`), nothing may fall into it, and at EVERY direct
#   b / bl / bc to it the same flow (run on the caller's own exact CFG, from Saud's analysis of the caller row) must
#   prove that argument register zero-extended. A caller that itself needs P9_ARGZX, or a branch to the own entry,
#   is rejected.
# P9_OPDREF (env P9_OPDREF, default 1; only inside P9_ARGZX): a function whose only data references are its own OPD
#   descriptors (word = the function, next word = a TOC value) is accepted when no descriptor can be reached either:
#   no aligned image word names the descriptor, no TOC value is within 16-bit reach of it, and no code word pair could
#   build its address: `addis rX,r2,H` (rX != r2) with the matching low half in any addi / li / ori / lwz / ld whose base
#   register is not r2; a lone `addis r2,r2,H` (not completed at once by `addi r2,r2,K` into another TOC value, as the
#   TOC-switch stubs do) with the matching low half in any such word; `lis rX` (rX != r2) with the matching low half
#   in a word whose base is not r2; `lis r2` with the matching low half in any such word. These scans are over-approximations (any such words anywhere reject). Like Saud's analyser, this
#   takes r2 to always hold one of the image's TOC values. Rows get p9_opd_review.
import bisect, os
import overnight_cfg5 as C5
import cfg_p4 as P4
import cfg_p6 as P6
import cfg_p8 as P8
from overnight_cfg5 import OP, RT, RA, RB, XO10, s16, s32, fld, writes, branch

ALLOW_IDX = os.environ.get("P9_IDX", "1") == "1"
ALLOW_ARGZX = os.environ.get("P9_ARGZX", "1") == "1"
ALLOW_OPDREF = os.environ.get("P9_OPDREF", "1") == "1"
M32 = 0xFFFFFFFF
ARGS = tuple(range(3, 11))
PSEUDO = 100                                   # register 100+k = the value r<k> had at the function entry
MAXTRY = 6
STATS = {"jt9_ok": 0, "jt9_fail": {}, "post_fail": {}, "idx_ok": 0, "argzx_ok": 0, "opdref_ok": 0, "caller_checks": 0}
_GUARD = [False]                               # True while a caller row is analysed for a P9_ARGZX proof
ROWS = []                                      # sorted [(start, lim, toc, state)] of every map row (set by the runner)
TOC_OF = [None]                                # toc for a row whose toc is None in ROWS (set by the runner)
_STARTS = []
DATAREF = set()                                # row starts named by any aligned word in the image (set by the runner)
OPDI = {"heads": {}, "dnamed": set(), "tocs": set(), "lis": set(), "lis_r2": set(), "addis2": set(), "addis22": set(), "lo": set(),
        "lo_nb2": set()}
_CACHE = {}


def _bump(k, why):
    import re
    key = re.sub(r"0x[0-9A-F]{8}", "ADDR", why)
    STATS[k][key] = STATS[k].get(key, 0) + 1


def install(rows, dataref, heads=None, dnamed=(), tocs=(), lis=(), addis2=(), lo=(), addis22=(), lo_nb2=(), lis_r2=()):
    """heads: {function: [addresses of the aligned words naming it, each an OPD head (next word = a TOC value)]}, or
    {function: None} when some naming word is not an OPD head; dnamed: OPD heads named by an aligned word; tocs: TOC
    values; lis / lis_r2 / addis2 / addis22: 16-bit immediates of every `lis rX` (rX != r2) / `lis r2` / `addis rX,r2`
    (rX != r2) / lone `addis r2,r2` code word; lo: low 16 bits of every addi / ori / lwz / ld code word; lo_nb2: the same for words whose base is not r2."""
    ROWS[:] = sorted(rows)
    _STARTS[:] = [r[0] for r in ROWS]
    DATAREF.clear(); DATAREF.update(dataref)
    OPDI.update(heads=dict(heads or {}), dnamed=set(dnamed), tocs=set(tocs), lis=set(lis), addis2=set(addis2), lo=set(lo),
                addis22=set(addis22), lo_nb2=set(lo_nb2), lis_r2=set(lis_r2))
    _CACHE.clear()


# ------------------------------------------------------------------ the "inz" term: an entry value known < 2^32
_ub0_prev = P6._ub0


def _ub0(t, C):
    if t[0] == "inz":
        return M32
    return _ub0_prev(t, C)


P6._ub0 = _ub0                                 # P6._ub looks _ub0 up in its module at call time


def _ins(t, out):
    if isinstance(t, tuple) and t:
        if len(t) == 2 and t[0] == "in":
            out.add(t[1])
            return out
        for x in t[1:]:
            _ins(x, out)
    return out


def index_of(st):
    c = st.ctr
    if c[0] != "add":
        return None
    B = next((x for x in c[1:] if x[0] in ("k1", "k2")), None)
    if B is None:
        return None
    L = c[2] if c[1] == B else c[1]
    if L[0] != "extsw" or L[1][0] != "ld" or L[1][1] != 4:
        return None
    ad = L[1][2]
    if ad[0] != "add" or B not in ad[1:]:
        return None
    S = ad[2] if ad[1] == B else ad[1]
    if S[0] != "shl" or S[2] != 2:
        return None
    return S[1]


def guesses(st):
    I = index_of(st)
    if I is None:
        return []
    ri_ = sorted(_ins(I, set()))
    rc_ = set()
    for k in st.C:
        _ins(k[1] if (isinstance(k, tuple) and k[0] == "lo32") else k, rc_)
    out = [(ri, rc) for ri in ri_ for rc in sorted(rc_) if 0 < ri < 32 and 0 < rc < 32 and 2 not in (ri, rc)]
    out.sort(key=lambda x: (x[0] != x[1], x))
    return out[:MAXTRY]


def jt9(ws_at, pc, read32, toc):
    if ws_at(pc - 4) is None:
        return "jt9: words not readable"
    lo, hi = P4._bounds(ws_at, pc)
    loc = P4._local_targets(ws_at, lo, hi)
    ps, why = P8.paths(ws_at, pc, lo, loc, P8.ALLOW_JTMULTI)
    if ps is None:
        return "jt9: " + why
    seeds0 = P8.seed_guess(ws_at, lo, hi, toc, read32) if P8.ALLOW_JTNV else {}
    res = []
    for path in ps:
        got, last = None, None
        for bs in (({}, seeds0) if seeds0 else ({},)):     # without the P8 seeds first: a seed is used only if needed
            st = P8.run_path(ws_at, path, toc, read32, bs)
            if isinstance(st, str):
                last = st
                continue
            t = P8.table_of(st)
            if not isinstance(t, str):
                got = (t, st, None)
                break
            last = "%s (path from 0x%08X)" % (t, path[0][0])
            if t != "no compare bounds the index":
                continue
            for ri, rc in guesses(st):
                if ri in bs or rc in bs:
                    continue
                Z = ("inz", rc)
                sd = dict(bs)
                sd[rc] = Z
                sd[ri] = Z
                st2 = P8.run_path(ws_at, path, toc, read32, sd)
                if isinstance(st2, str):
                    continue
                t2 = P8.table_of(st2)
                if not isinstance(t2, str):
                    got = (t2, st2, (ri, rc))
                    break
            if got:
                break
        if got is None:
            return "jt9: " + last
        res.append((got[0][0], got[0][1], got[1], path, got[2]))
    if not any(f for _, _, _, _, f in res):
        return "jt9: no index fact needed (same as P8)"
    if len({(B[0], B[1], B[2]) for B, _, _, _, _ in res}) != 1:
        return "jt9: entry paths load different table bases"
    used = {"0x%08X" % path[0][0]: {"r%d" % r: "0x%08X" % seeds0[r][2] for r in sorted(st.used) if r in seeds0}
            for B, _, st, path, _ in res}
    used = {k: v for k, v in used.items() if v}
    facts = {"0x%08X" % path[0][0]: {"zx": "r%d" % f[1], "eq": ("r%d" % f[0]) if f[0] != f[1] else None}
             for _, _, _, path, f in res if f}
    B = res[0][0]
    ub = max(u for _, u, _, _, _ in res)
    base = B[1]
    tg = []
    for k in range(ub + 1):
        e_ = read32((base + 4 * k) & M32)
        if e_ is None:
            return "jt9: table not readable"
        tg.append((base + s32(e_)) & M32)
    bpc = max(v for _, _, st, _, _ in res for v in st.Cpc.values())
    kind = "+".join(x for x, on in (("jtnv", bool(used)), ("jtmulti", len(ps) > 1)) if on) or "jtsym8"
    return {"bound_pc": bpc, "guarded_from": ps[0][-1][0] + 4, "bctr": pc, "base": base, "n": ub + 1, "targets": tg,
            "table_words": [(base + 4 * k) & M32 for k in range(ub + 1)], "gen": True, "mask_mb": 0,
            "ng_land": None, "ng_src": None, "p8": kind, "p8_paths": [[(s, e, l) for s, e, l in p] for p in ps],
            "p8_bounds": [u for _, u, _, _, _ in res], "p8_seeds": used, "p6_toc2": B[0] == "k2", "p6_base_slot": B[2],
            "p9": "idx" if any(f and f[0] != f[1] for _, _, _, _, f in res) else "zx", "p9_facts": facts}


_jt_prev = C5.jump_table                 # P8 wrapper -> P6 -> P5 -> P4 -> Saud's readers


def jump_table(ws_at, pc, read32, toc):
    j = _jt_prev(ws_at, pc, read32, toc)
    if not isinstance(j, str) or not ALLOW_IDX or "no compare bounds the index" not in j:
        return j
    k = jt9(ws_at, pc, read32, toc)
    if isinstance(k, str):
        _bump("jt9_fail", k)
        return j + " | " + k
    STATS["jt9_ok"] += 1
    return k


# ------------------------------------------------------------------ the width / equality flow
TOPST = ((64,) * 32, frozenset(), frozenset())


def entry_state(pseudo):
    eq = frozenset(frozenset((r, PSEUDO + r)) for r in ARGS) if pseudo else frozenset()
    return ((64,) * 32, eq, frozenset())


def _cls(EQ, r):
    out = {r}
    for p in EQ:
        if r in p:
            out |= p
    return out


def after9(w, p, st):
    W, EQ, AV = list(st[0]), set(st[1]), set(st[2])

    def kill(r):
        W[r] = 64
        for q in [q for q in EQ if r in q]:
            EQ.discard(q)
        for it in [it for it in AV if it[0] == r or it[1][1] == r]:
            AV.discard(it)
    op = OP(w)
    if w == 0xE8410028:                                     # ld r2,40(r1)
        kill(2)
        return (tuple(W), frozenset(EQ), frozenset(AV))
    br = branch(w, p)
    if op == 17 or (br and br[2] and not (br[0] == "b" and br[1] == p + 4)):
        for r in sorted(C5.VOL | {2}):                      # call / sc: r14..r31 survive (Saud's pass 2), r0 r2..r12 not
            kill(r)
        return (tuple(W), frozenset(EQ), frozenset(AV))
    if br:
        return st
    wr = writes(w)
    if wr is None:
        return TOPST
    dst, width, copy, expr = None, 64, None, None
    if op == 14 and RA(w) == 0:                             # li
        v = s16(w & 0xFFFF)
        dst, width = RT(w), (v.bit_length() if v >= 0 else 64)
    elif op in (34, 35):
        dst, width = RT(w), 8
    elif op in (40, 41):
        dst, width = RT(w), 16
    elif op in (32, 33):
        dst, width = RT(w), 32
    elif op == 21:                                          # rlwinm
        sh, mb, me = fld(w, 16, 20), fld(w, 21, 25), fld(w, 26, 30)
        dst = RA(w)
        if mb <= me:
            width = 32 - mb
            if sh == 0 and me == 31:
                expr = ("mask", RT(w), (1 << (32 - mb)) - 1)
    elif op == 28:                                          # andi.
        m = w & 0xFFFF
        dst, width = RA(w), m.bit_length()
        if (m & (m + 1)) == 0:
            expr = ("mask", RT(w), m)
    elif op == 30 and ((w >> 2) & 7) == 0:                  # rldicl
        sh = ((w >> 11) & 31) | (((w >> 1) & 1) << 5)
        mb = ((w >> 6) & 31) | (((w >> 5) & 1) << 5)
        dst, width = RA(w), 64 - mb
        if sh == 0:
            expr = ("mask", RT(w), (1 << (64 - mb)) - 1)
    elif op == 31:
        xo = XO10(w)
        if xo in (87, 119):
            dst, width = RT(w), 8
        elif xo in (279, 311):
            dst, width = RT(w), 16
        elif xo in (23, 55):
            dst, width = RT(w), 32
        elif xo == 444 and RT(w) == RB(w):                  # mr
            dst, copy = RA(w), RT(w)
        elif xo == 444:
            dst, width = RA(w), max(W[RT(w)], W[RB(w)])
        elif xo == 28:                                      # and
            dst, width = RA(w), min(W[RT(w)], W[RB(w)])
        elif xo == 986:                                     # extsw of a value below 2^31 keeps the value
            dst = RA(w)
            if W[RT(w)] <= 31:
                copy = RT(w)
    if expr is not None and W[expr[1]] <= expr[2].bit_length():
        copy = expr[1]                                      # the mask keeps every bit the source can have
    if copy is not None:
        cls, wn = _cls(EQ, copy), W[copy]
    elif expr is not None:
        cls, wn = set(), width
        for x, e in AV:
            if e == expr:
                cls |= _cls(EQ, x)
    else:
        cls, wn = set(), width
    for r in wr:
        kill(r)
    if dst is not None and dst in wr:
        W[dst] = wn
        for x in cls - {dst}:
            EQ.add(frozenset((dst, x)))
        if copy is None and expr is not None and expr[1] not in wr:
            AV.add((dst, expr))
    return (tuple(W), frozenset(EQ), frozenset(AV))


def _join9(x, y):
    if x is None:
        return y
    return (tuple(max(a, b) for a, b in zip(x[0], y[0])), x[1] & y[1], x[2] & y[2])


def flow9(a, read32, lim, succ, pseudo):
    IN = {}
    for p in succ:
        if p == a:
            IN[p] = entry_state(pseudo)
        elif p in P4.OPD_STARTS or any(not (a <= g < lim) for g in P4.GBR.get(p, ())):
            IN[p] = TOPST
    work = list(IN)
    while work:
        p = work.pop()
        o = after9(read32(p), p, IN[p])
        for q in succ[p]:
            nv = _join9(IN.get(q), o)
            if nv != IN.get(q):
                IN[q] = nv
                work.append(q)
    return IN


# ------------------------------------------------------------------ P9_ARGZX: the callers
def row_of(g):
    i = bisect.bisect_right(_STARTS, g) - 1
    if i < 0:
        return None
    s, lim, toc, state = ROWS[i]
    if not (s <= g < lim and state in ("green", "yellow")):
        return None
    return s, lim, (TOC_OF[0](s) if toc is None else toc)


def _caller(s, lim, toc, read32):
    key = (s, lim, id(read32))
    if key in _CACHE and _CACHE[key][0] is read32:
        return _CACHE[key][1]
    _GUARD[0] = True
    try:
        r = P4.analyse(s, read32, lim, toc)
    finally:
        _GUARD[0] = False
    if "error" in r:
        out = r["error"]
    else:
        succ = P8._cfg(s, read32, lim, r)
        out = succ if isinstance(succ, str) else flow9(s, read32, lim, succ, False)
    _CACHE[key] = (read32, out)
    return out


def built_by_code(X):
    """-> why, if some code word pair in the image could build the address X (over-approximation), else None."""
    for T in sorted(OPDI["tocs"]):
        off = X - T
        if -0x8000 <= off < 0x8000:
            return "in 16-bit reach of TOC 0x%08X" % T
        Hh, L = ((off + 0x8000) >> 16) & 0xFFFF, off & 0xFFFF
        if (Hh in OPDI["addis2"] and L in OPDI["lo_nb2"]) or (Hh in OPDI["addis22"] and L in OPDI["lo"]):
            return "may be built from TOC 0x%08X (addis r2 + low half)" % T
    hs = {(X + 0x8000) >> 16, X >> 16}
    if ((X & 0xFFFF) in OPDI["lo_nb2"] and hs & OPDI["lis"]) or ((X & 0xFFFF) in OPDI["lo"] and hs & OPDI["lis_r2"]):
        return "may be built by lis + low half"
    return None


def opd_unreachable(a):
    """-> (why, descriptors): a is named only by OPD descriptors that nothing in the image can reach."""
    heads = OPDI["heads"].get(a)
    if not heads or not ALLOW_OPDREF:
        return "named by data (OPD / pointer)", None
    for D in heads:
        if D in OPDI["dnamed"]:
            return "named by OPD descriptor 0x%08X, which is named by data" % D, None
        why = built_by_code(D)
        if why:
            return "named by OPD descriptor 0x%08X %s" % (D, why if why.startswith("in ") else "that " + why), None
    return None, sorted(heads)


def callers_zx(a, k, read32):
    descs = None
    if a in P4.OPD_STARTS or a in DATAREF:
        why, descs = opd_unreachable(a)
        if why:
            return "jt9: 0x%08X is %s, its r%d callers are unknown" % (a, why, k), None
    why = built_by_code(a)
    if why:
        return "jt9: the address 0x%08X %s, its r%d callers are unknown" % (a, why, k), None
    p = a - 4
    while read32(p) in P6.PADW:
        p -= 4
    w = read32(p)
    if w is None or not P4._uncond_end(w, p):
        return "jt9: the code before 0x%08X can fall into it" % a, None
    srcs = sorted(P4.GBR.get(a, ()))
    if not srcs:
        return "jt9: no direct branch to 0x%08X" % a, None
    for g in srcs:
        STATS["caller_checks"] += 1
        row = row_of(g)
        if row is None:
            return "jt9: branch 0x%08X to 0x%08X is not in a green / yellow row" % (g, a), None
        if row[0] == a:
            return "jt9: 0x%08X branches to its own entry at 0x%08X" % (a, g), None
        IN = _caller(row[0], row[1], row[2], read32)
        if isinstance(IN, str):
            return "jt9: caller 0x%08X not analysed (%s)" % (row[0], IN[:120]), None
        if g not in IN:
            return "jt9: branch 0x%08X is not reached in caller 0x%08X" % (g, row[0]), None
        if IN[g][0][k] > 32:
            return "jt9: r%d is not zero-extended at the branch 0x%08X in 0x%08X" % (k, g, row[0]), None
    return None, descs


# ------------------------------------------------------------------ after pass 1
def post9(a, read32, lim, r):
    items = [(int(S, 16), f) for j in r["jts"] if j.get("p9_facts") for S, f in j["p9_facts"].items()]
    if not items:
        return None, [], None
    succ = P8._cfg(a, read32, lim, r)
    if isinstance(succ, str):
        return succ, [], None
    IN = flow9(a, read32, lim, succ, True)
    obl = set()
    for S, f in items:
        st = IN.get(S)
        if st is None:
            return "jt9: path start 0x%08X is not reached" % S, [], None
        rc = int(f["zx"][1:])
        if f["eq"] and frozenset((int(f["eq"][1:]), rc)) not in st[1]:
            return "jt9: %s is not %s on every path to 0x%08X" % (f["eq"], f["zx"], S), [], None
        if st[0][rc] > 32:
            ks = [k for k in ARGS if frozenset((rc, PSEUDO + k)) in st[1]]
            if not ks or not ALLOW_ARGZX:
                return "jt9: %s is not zero-extended on every path to 0x%08X" % (f["zx"], S), [], None
            if _GUARD[0]:
                return "jt9: %s needs its callers (P9_ARGZX) inside a caller proof" % f["zx"], [], None
            obl.add(ks[0])
    descs = None
    for k in sorted(obl):
        why, descs = callers_zx(a, k, read32)
        if why:
            return why, [], None
    return None, sorted(obl), descs


def _core9(a, read32, limit_end, toc, max_steps=400000):
    r = P8._core8(a, read32, limit_end, toc, max_steps)
    if "error" in r:
        return r
    why, obl, descs = post9(a, read32, limit_end, r)
    if why:
        _bump("post_fail", why)
        return {"error": why}
    if any(j.get("p9") for j in r["jts"]):
        STATS["idx_ok"] += 1
    if obl:
        r["p9_argzx"] = ["r%d" % k for k in obl]
        STATS["argzx_ok"] += 1
    if descs:
        r["p9_opd_unreached"] = ["0x%08X" % D for D in descs]
        STATS["opdref_ok"] += 1
    return r


C5._analyse_p2 = _core9                  # Saud's analyse() wrapper looks _analyse_p2 up at call time
C5.jump_table = jump_table               # Saud's core looks jump_table up in its module at call time
