# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P8 rules (pass 5; Claude, 2026-12-13 Asia/Kuwait). Original code. In-memory only: Saud's overnight_cfg5.py on
# disk is never changed. Loaded after cfg_p7 (pass 5 runs with P7_ALLOCA=1 and P7_EHDEAD=0). Both rules only add a
# new way to READ a jump table (a `bctr` that every earlier reader rejected); Saud's pass 1 / pass 2 checks, the P6
# post checks and the later lifted-switch == ELF-table check all still run on the result.
#
# P8_JTNV (env P8_JTNV, default 1): the table base is loaded through a callee-saved register that was set from the TOC
#   before calls (gcc minimal-TOC idiom: `lwz r30,d(r2)` in the prologue ... calls ... `lwz r9,d2(r30)` near the bctr).
#   Seed guess: a callee-saved register r14..r31 whose only TOC loads in the body are `lwz r,d(r2)` with one d.
#   The symbolic table read (P6's own terms) runs with that seed at the region start; every seed the read actually
#   uses is then PROVEN after pass 1 by a must-flow over the exact CFG of the analysed body (the analyser's own word
#   set and table targets): at the region start the register must hold "the word at TOC slot A" on every path.
#   Flow rules: function entry = own TOC in r2, register unknown; any word branched to from outside the body = all
#   unknown; `lwz r,d(r2)` with own TOC = word at toc+d; any other write = unknown; calls / sc keep r14..r31 (Saud's
#   own pass 2 does the same: hold - VOL, ptrs outside VOL) and make r2 unknown until `ld r2,40(r1)`.
# P8_JTMULTI (env P8_JTMULTI, default 1): the straight-line table sequence before the bctr is entered from several
#   places (gcc merged switch tails: each entry path has its own bound check and loads the same table base). Every
#   entry of the sequence start (fall-through and each direct b / bc source; a call, bctr or outside source rejects)
#   gets its own backward path (P6 region rules: straight line, single-entry links, at most 4 segments / 96 words);
#   each path must give the same TOC table base and a bounded index; n = 1 + the largest bound. After pass 1: no table
#   target may land inside any path or on a non-first segment start (the sequence start included).
#   Saud's readers sometimes accept such a table with a guarded range that holds the merge point; his own check then
#   rejects the function ("a branch lands inside the jump-table sequence"). Only for that error the body is analysed
#   once more with P8 asked first for every table whose earlier reading has a static branch target (local or global
#   branch source) inside its guarded range; P8's reading (guarded from the merge point + 4) then goes through the
#   same checks. Every other function keeps the earlier readers' result.
import os
import overnight_cfg5 as C5
import cfg_p4 as P4
import cfg_p6 as P6
import cfg_p7 as P7
from overnight_cfg5 import OP, RT, RA, s16, s32, writes, branch

ALLOW_JTNV = os.environ.get("P8_JTNV", "1") == "1"
ALLOW_JTMULTI = os.environ.get("P8_JTMULTI", "1") == "1"
MAXENT = 4
NV = frozenset(range(14, 32))
M32 = 0xFFFFFFFF
TOP = P6.TOP
_FORCE = [False]
STATS = {"jt8_force": 0, "jt8_ok": 0, "jtnv_ok": 0, "jtmulti_ok": 0, "jt8_fail": {}, "post_fail": {}}


def _bump(k, why):
    import re
    key = re.sub(r"0x[0-9A-F]{8}", "ADDR", why)
    STATS[k][key] = STATS[k].get(key, 0) + 1


class _St8(P6._St):
    """P6's symbolic state; a register not written in the region reads its seed (if any) instead of 'in'."""

    def __init__(self, toc, read32, seeds):
        P6._St.__init__(self, toc, read32)
        self.seeds, self.used = seeds, set()

    def get(self, r):
        if r in self.R:
            return self.R[r]
        if r in self.seeds:
            self.used.add(r)
            return self.seeds[r]
        return P6._St.get(self, r)


def seed_guess(ws_at, lo, hi, toc, read32):
    if toc is None:
        return {}
    ds = {}
    for p in range(lo, hi, 4):
        w = ws_at(p)
        if w is not None and OP(w) == 32 and RA(w) == 2 and RT(w) in NV:
            ds.setdefault(RT(w), set()).add(s16(w & 0xFFFF))
    out = {}
    for r, d in ds.items():
        if len(d) == 1:
            A = (toc + next(iter(d))) & M32
            v = read32(A)
            if v is not None:
                out[r] = ("k1", v, A)
    return out


def _walk(ws_at, e, lo, loc, budget):
    """P6 region rule for one segment: back from word e while straight-line; None if longer than budget."""
    s = e
    while not P6._stop_at(s, lo, loc):
        q = s - 4
        w = ws_at(q)
        if w is None or OP(w) == 17:
            break
        br = branch(w, q)
        if br and (br[2] or not br[3] or br[0] == "bctr"):
            break
        if (e - q) // 4 + 1 > budget:
            return None
        s = q
    return s


def _words(segs):
    return sum((e - s) // 4 + 1 for s, e, _ in segs)


def _extend(ws_at, segs, lo, loc):
    """prepend segments while the earliest start has exactly one entry, a direct b / bc (P6's single-source rule)."""
    while len(segs) < P6.MAXSEG:
        s = segs[0][0]
        if s == lo or s in P4.OPD_STARTS or s in P4.ROW_STARTS:
            break
        srcs = set(loc.get(s, set())) | set(P4.GBR.get(s, set()))
        if len(srcs) != 1:
            break
        g = next(iter(srcs))
        wg = ws_at(g)
        bg = branch(wg, g) if wg is not None else None
        if not bg or bg[0] != "b" or bg[2] or bg[1] != s or any(s_ <= g <= e_ for s_, e_, _ in segs):
            break
        if not P6._no_fall_in(ws_at, s, lo, loc):
            break
        s2 = _walk(ws_at, g, lo, loc, P6.MAXW - _words(segs))
        if s2 is None:
            return None
        segs.insert(0, (s2, g, "br"))
    return segs


def paths(ws_at, pc, lo, loc, multi):
    """-> (list of paths, None) or (None, why). A path = [(start, end, link)], link in br / fall / end."""
    s0 = _walk(ws_at, pc, lo, loc, P6.MAXW)
    if s0 is None:
        return None, "region longer than %d words" % P6.MAXW
    core = (s0, pc, "end")
    if s0 == lo or s0 in P4.OPD_STARTS or s0 in P4.ROW_STARTS:
        return [[core]], None
    srcs = set(loc.get(s0, set())) | set(P4.GBR.get(s0, set()))
    fallin = not P6._no_fall_in(ws_at, s0, lo, loc)
    if not multi or len(srcs) + fallin < 2:
        segs = _extend(ws_at, [core], lo, loc)
        return ([segs], None) if segs else (None, "region longer than %d words" % P6.MAXW)
    if len(srcs) + fallin > MAXENT:
        return None, "%d entries into the table sequence at 0x%08X" % (len(srcs) + fallin, s0)
    out = []
    for g in sorted(srcs):
        wg = ws_at(g)
        bg = branch(wg, g) if wg is not None else None
        if not bg or bg[0] != "b" or bg[2] or bg[1] != s0 or s0 <= g <= pc:
            return None, "entry 0x%08X into the table sequence at 0x%08X is not a direct b / bc in the body" % (g, s0)
        s1 = _walk(ws_at, g, lo, loc, P6.MAXW - _words([core]))
        if s1 is None:
            return None, "region longer than %d words" % P6.MAXW
        segs = _extend(ws_at, [(s1, g, "br"), core], lo, loc)
        if segs is None:
            return None, "region longer than %d words" % P6.MAXW
        out.append(segs)
    if fallin:
        e = s0 - 4
        w = ws_at(e)
        b = branch(w, e) if w is not None else None
        if w is None or OP(w) == 17 or (b and (b[2] or b[0] == "bctr")):
            return None, "fall-through into the table sequence at 0x%08X comes from a call / sc / bcctr" % s0
        s1 = _walk(ws_at, e, lo, loc, P6.MAXW - _words([core]))
        if s1 is None:
            return None, "region longer than %d words" % P6.MAXW
        segs = _extend(ws_at, [(s1, e, "fall"), core], lo, loc)
        if segs is None:
            return None, "region longer than %d words" % P6.MAXW
        out.append(segs)
    return out, None


def run_path(ws_at, path, toc, read32, seeds):
    st = _St8(toc, read32, seeds)
    for s, e, link in path:
        for p in range(s, e + 4, 4):
            w = ws_at(p)
            if p == e and link == "end":
                break
            if p == e and link == "br":
                why = st.edge(w, p, True)
            elif branch(w, p):
                why = st.edge(w, p, False)
            else:
                why = st.step(w, p)
            if why:
                return why + " at 0x%08X" % p
    return st


def table_of(st):
    """P6's table shape on the final CTR term -> (base term, bound) or why."""
    c = st.ctr
    if c[0] != "add":
        return "CTR is not base + entry"
    B = next((x for x in c[1:] if x[0] in ("k1", "k2")), None)
    if B is None:
        return "no TOC-loaded table base in CTR"
    L = c[2] if c[1] == B else c[1]
    if L[0] != "extsw" or L[1][0] != "ld" or L[1][1] != 4:
        return "CTR entry is not extsw(lwz)"
    ad = L[1][2]
    if ad[0] != "add" or B not in ad[1:]:
        return "table load is not base + index"
    S = ad[2] if ad[1] == B else ad[1]
    if S[0] != "shl" or S[2] != 2:
        return "index is not shifted by 2"
    I = S[1]
    ub, ubm = P6._ub(I, st.C), P6._ub(I, {})
    if ub >= ubm:
        return "no compare bounds the index"
    if ub > 4095:
        return "index bound %d too large" % ub
    return B, ub


def jt8(ws_at, pc, read32, toc, force=False):
    if ws_at(pc - 4) is None:
        return "jt8: words not readable"
    lo, hi = P4._bounds(ws_at, pc)
    loc = P4._local_targets(ws_at, lo, hi)
    ps, why = paths(ws_at, pc, lo, loc, ALLOW_JTMULTI)
    if ps is None:
        return "jt8: " + why
    seeds = seed_guess(ws_at, lo, hi, toc, read32) if ALLOW_JTNV else {}
    res = []
    for path in ps:
        st = run_path(ws_at, path, toc, read32, seeds)
        if isinstance(st, str):
            return "jt8: " + st
        t = table_of(st)
        if isinstance(t, str):
            return "jt8: %s (path from 0x%08X)" % (t, path[0][0])
        res.append((t[0], t[1], st, path))
    if len({(B[0], B[1], B[2]) for B, _, _, _ in res}) != 1:
        return "jt8: entry paths load different table bases"
    used = {"0x%08X" % path[0][0]: {"r%d" % r: "0x%08X" % seeds[r][2] for r in sorted(st.used)} for B, _, st, path in res if st.used}
    if len(ps) < 2 and not used and not force:
        return "jt8: single path without a seed (same as P6)"
    B = res[0][0]
    ub = max(u for _, u, _, _ in res)
    base = B[1]
    tg = []
    for k in range(ub + 1):
        e_ = read32((base + 4 * k) & M32)
        if e_ is None:
            return "jt8: table not readable"
        tg.append((base + s32(e_)) & M32)
    bpc = max(v for _, _, st, _ in res for v in st.Cpc.values())
    kind = "+".join(x for x, on in (("jtnv", bool(used)), ("jtmulti", len(ps) > 1)) if on) or "jtsym8"
    return {"bound_pc": bpc, "guarded_from": ps[0][-1][0] + 4, "bctr": pc, "base": base, "n": ub + 1, "targets": tg,
            "table_words": [(base + 4 * k) & M32 for k in range(ub + 1)], "gen": True, "mask_mb": 0,
            "ng_land": None, "ng_src": None, "p8": kind, "p8_paths": [[(s, e, l) for s, e, l in p] for p in ps],
            "p8_bounds": [u for _, u, _, _ in res], "p8_seeds": used, "p6_toc2": B[0] == "k2", "p6_base_slot": B[2]}


_jt_prev = C5.jump_table                 # P6 wrapper -> P5 -> P4 -> Saud's readers


def _lands_inside(ws_at, pc, j):
    lo, hi = P4._bounds(ws_at, pc)
    loc = P4._local_targets(ws_at, lo, hi)
    for p in range(j["guarded_from"], j["bctr"] + 4, 4):
        if p != j.get("ng_land") and (p in loc or p in P4.GBR):
            return p
    return None


def jump_table(ws_at, pc, read32, toc):
    j = _jt_prev(ws_at, pc, read32, toc)
    if not isinstance(j, str) and _FORCE[0] and ALLOW_JTMULTI:
        p = _lands_inside(ws_at, pc, j)
        if p is not None:
            k = jt8(ws_at, pc, read32, toc, force=True)
            if isinstance(k, str):
                _bump("jt8_fail", k)
                return "an earlier reading of this table is entered at 0x%08X | %s" % (p, k)
            STATS["jt8_ok"] += 1
            return k
    if not isinstance(j, str) or not (ALLOW_JTNV or ALLOW_JTMULTI):
        return j
    k = jt8(ws_at, pc, read32, toc)
    if isinstance(k, str):
        _bump("jt8_fail", k)
        return j + " | " + k
    STATS["jt8_ok"] += 1
    return k


# ------------------------------------------------------------------ after pass 1: exact-CFG checks
def _cfg(a, read32, lim, r):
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
            return "p8 flow: unreadable word at 0x%08X" % p
        s_ = P6._succ(a, lim, w, p, jts)
        for q in s_:
            if not (a <= q < lim) and q not in fall:
                return "p8 flow: successor 0x%08X outside the body at 0x%08X" % (q, p)
        succ[p] = [q for q in s_ if a <= q < lim]
        todo.extend(succ[p])
    if len(seen) != r["words"]:
        return "p8 flow: walked %d words, analyser %d" % (len(seen), r["words"])
    return succ


def nv_after(w, p, st, reg, toc):
    r2, v = st
    if w == 0xE8410028:                                     # ld r2,40(r1): own TOC back (as Saud's analyser and P6)
        return (True, TOP if reg == 2 else v)
    op = OP(w)
    if op == 32 and RT(w) == reg:
        return (r2, ("tocw", (toc + s16(w & 0xFFFF)) & M32) if (RA(w) == 2 and r2 is True) else TOP)
    br = branch(w, p)
    if op == 17 or (br and br[2] and not (br[0] == "b" and br[1] == p + 4)):
        return (TOP, TOP if reg in C5.VOL else v)            # call / sc: r14..r31 survive (Saud's pass 2), r2 not trusted
    wr = writes(w)
    if wr is None:
        return (TOP, TOP)
    return (TOP if 2 in wr else r2, TOP if reg in wr else v)


def _join(x, y):
    if x is None:
        return y
    return tuple(a if a == b else TOP for a, b in zip(x, y))


def nv_check(a, read32, lim, succ, toc, S, reg, A):
    IN = {}
    for p in succ:
        if p == a:
            IN[p] = (True, TOP)
        elif any(not (a <= g < lim) for g in P4.GBR.get(p, ())):
            IN[p] = (TOP, TOP)
    work = list(IN)
    while work:
        p = work.pop()
        o = nv_after(read32(p), p, IN[p], reg, toc)
        for q in succ[p]:
            nv = _join(IN.get(q), o)
            if nv != IN.get(q):
                IN[q] = nv
                work.append(q)
    return IN.get(S, (TOP, TOP))[1] == ("tocw", A)


def post8(a, read32, lim, r, toc):
    p8 = [j for j in r["jts"] if j.get("p8")]
    if not p8:
        return None
    alltg = set()
    for j in r["jts"]:
        alltg |= set(j["targets"])
    for j in p8:
        for path in j["p8_paths"]:
            for i, (s, e, _l) in enumerate(path):
                if i > 0 and s in alltg:
                    return "jt8: segment start 0x%08X is also a table target" % s
                for q in range(s + 4, e + 4, 4):
                    if q in alltg:
                        return "jt8: a table target lands inside the region at 0x%08X" % q
    succ = None
    for j in p8:
        for S, regs in j["p8_seeds"].items():
            if succ is None:
                succ = _cfg(a, read32, lim, r)
                if isinstance(succ, str):
                    return succ
            for rn, A in regs.items():
                if not nv_check(a, read32, lim, succ, toc, int(S, 16), int(rn[1:]), int(A, 16)):
                    return "jt8: %s is not the word at TOC slot %s on every path to 0x%s" % (rn, A, S[2:])
    return None


def _core8(a, read32, limit_end, toc, max_steps=400000):
    r = P7._core7(a, read32, limit_end, toc, max_steps)
    if "error" in r and ALLOW_JTMULTI and r["error"].startswith("a branch lands inside the jump-table sequence"):
        STATS["jt8_force"] += 1
        _FORCE[0] = True
        try:
            r = P7._core7(a, read32, limit_end, toc, max_steps)
        finally:
            _FORCE[0] = False
    if "error" in r:
        return r
    why = post8(a, read32, limit_end, r, toc)
    if why:
        _bump("post_fail", why)
        return {"error": why}
    for j in r["jts"]:
        if j.get("p8"):
            STATS["jtnv_ok"] += "jtnv" in j["p8"]
            STATS["jtmulti_ok"] += "jtmulti" in j["p8"]
    return r


C5._analyse_p2 = _core8                  # Saud's analyse() wrapper looks _analyse_p2 up at call time
C5.jump_table = jump_table               # Saud's core looks jump_table up in its module at call time
