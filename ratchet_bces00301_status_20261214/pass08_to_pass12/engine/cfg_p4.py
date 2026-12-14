# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P4 proof rules - Claude side pass 2026-12-13 (Asia/Kuwait). Original code, layered on Saud's
# overnight_cfg5 (imported unchanged from the side copy in engine/og). NEW rules: need Saud's review before any merge.
"""Two new bctr rules for the exact CFG analyser.

P4_JTLAND  bounded jump table whose table block is entered ONLY by the taken edge of its own bound guard:
             cmplwi crK,rC,N ; ... ; ble crK,L        (rC == rI, or rC = clrlwi(rI,24) with an 8-bit index shift)
           L: lwz rT,d(r2) ; rlwinm/rldic rS,rI,2,.. ; lwzx rE,rS,rT ; extsw ; add ; mtctr ; bctr
           Proof obligations (all checked from ELF bytes, reject on any doubt):
             - L is not a function entry (no funcmap row start, no OPD descriptor);
             - in the WHOLE executable exactly one direct branch targets L: the guard (global b/bc scan);
             - L cannot be reached by fall-through (word before L, after nop padding, is an unconditional b/blr/bctr
               and no padding word is a branch target);
             - guard = bc "branch if CR[crK].GT is false" (BO 4..7), compare = cmplwi on crK, 32-bit;
             - between compare (or the clrlwi) and the guard: only harmless instructions (Saud's _safe_between),
               no write to rC / rI, and no branch target (nobody can enter the stretch without the compare);
             - from L to the shift: no write to rI; base/shift registers not rewritten before lwzx; r2 never written
               (the analyser already enforces this for every function with a table).
           => on every path the index is <= N, the table has N+1 words, every target is read from the ELF.

P4_CJT     computed jump whose CTR value comes from constants only:
             exactly ONE mtctr and ONE bcctr in the body, no bctrl / bl / sc / ctr-decrementing bc anywhere in the
             body; entry..mtctr is straight-line with no branch target inside; a small value-set evaluation over
             li/lis/addi/addis/add/subf/subfic/rlwinm/ori/mr from the entry gives a FINITE target set (<= 64).
           => CTR at the bctr is one of those targets on every path.

Both rules return the usual table dict, so Saud's analyser (pass 1 reach + pass 2 LR/stack) runs unchanged on top.
The runner adds: lifted C++ switch case set == ELF target set, per bctr.
"""
import os
import overnight_cfg5 as C5
from overnight_cfg5 import OP, RT, RA, RB, XO10, fld, s16, s32, writes, branch

ALLOW_LAND = os.environ.get("P4_JTLAND", "1") == "1"
ALLOW_CJT = os.environ.get("P4_CJT", "1") == "1"
PAD = (0x60000000, 0)
M64 = (1 << 64) - 1

# filled by the runner (whole-executable facts, read from the ELF / map once)
GBR = {}            # branch target -> set of source pcs (every direct b / bc in executable segments, link or not)
ROW_STARTS = set()  # every funcmap row start (green, yellow, not_code)
OPD_STARTS = set()  # code addresses named by an OPD descriptor
STATS = {"land_ok": 0, "land_fail": {}, "cjt_ok": 0, "cjt_fail": {}}


def _bump(k, why):
    d = STATS[k]
    key = why.split(" at ")[0]
    d[key] = d.get(key, 0) + 1


def _bounds(ws_at, pc):
    lo = pc
    while ws_at(lo - 4) is not None:
        lo -= 4
    hi = pc
    while ws_at(hi + 4) is not None:
        hi += 4
    return lo, hi + 4


def _local_targets(ws_at, lo, hi):
    t = {}
    for p in range(lo, hi, 4):
        b = branch(ws_at(p), p)
        if b and b[0] == "b":
            t.setdefault(b[1], set()).add(p)
    return t


def _is_target(p, loc):
    return p in loc or p in GBR


def _uncond_end(w, p):
    """word ends straight-line flow for good (no fall-through, no return to p+4)."""
    b = branch(w, p)
    return bool(b) and not b[2] and not b[3]


def _fall_in(ws_at, L, lo, loc):
    """True if L may be reached by falling through from the word(s) before it."""
    p = L - 4
    while p >= lo and ws_at(p) in PAD:
        if _is_target(p, loc):
            return True
        p -= 4
    if p < lo:
        return True                      # only padding up to the entry: the entry itself flows in
    return not _uncond_end(ws_at(p), p)


def _shift_of(x, rs):
    """index*4 shift writing rs -> (ri, mb, kind) or None."""
    if x & 1:
        return None
    if OP(x) == 21 and RA(x) == rs and fld(x, 16, 20) == 2 and fld(x, 26, 30) == 29:
        return RT(x), fld(x, 21, 25), "rlwinm"
    if OP(x) == 30 and RA(x) == rs and ((x >> 2) & 7) == 2 and (((x >> 11) & 31) | (((x >> 1) & 1) << 5)) == 2 \
            and ((((x >> 6) & 31) | (((x >> 5) & 1) << 5))) == 30:
        return RT(x), 0, "rldic"
    return None


def jt_land(ws_at, pc, read32, toc):
    w = [ws_at(pc - 4 * k) for k in range(5)]
    if None in w:
        return "jtl: words not readable"
    if (w[1] & 0xFC1FFFFF) != 0x7C0903A6:
        return "jtl: no mtctr before bctr"
    rx = RT(w[1])
    if not (OP(w[2]) == 31 and XO10(w[2]) & 0x1FF == 266 and RT(w[2]) == rx and not (w[2] & 1)):
        return "jtl: no add"
    if not (OP(w[3]) == 31 and XO10(w[3]) == 986 and not (w[3] & 1)):
        return "jtl: no extsw"
    re2, re_ = RA(w[3]), RT(w[3])
    if re2 == RA(w[2]):
        rt = RB(w[2])
    elif re2 == RB(w[2]):
        rt = RA(w[2])
    else:
        return "jtl: add does not use extsw"
    if not (OP(w[4]) == 31 and XO10(w[4]) == 23 and RT(w[4]) == re_ and rt in (RA(w[4]), RB(w[4]))):
        return "jtl: no lwzx"
    rs = RB(w[4]) if RA(w[4]) == rt else RA(w[4])
    if rs == rt or rt == 2 or re_ == rt:
        return "jtl: register reuse"
    lo, hi = _bounds(ws_at, pc)
    loc = _local_targets(ws_at, lo, hi)
    # --- walk back from lwzx to the start L of the table block
    lw = sh = ri = mb = None
    lwp = shp = None
    p = pc - 20
    L = None
    while True:
        if p < lo:
            return "jtl: walked past the entry"
        x = ws_at(p)
        if branch(x, p):
            L = p + 4
            break
        wr = writes(x)
        if lw is None and OP(x) == 32 and RA(x) == 2 and RT(x) == rt:
            lw, lwp = x, p
        elif sh is None and _shift_of(x, rs):
            sh, shp = x, p
            ri, mb, _k = _shift_of(x, rs)
        else:
            if wr is None or not C5._safe_between(x):
                return "jtl: unsafe instruction in the table block at 0x%08X" % p
            if (lw is None and rt in wr) or (sh is None and rs in wr) or (sh is not None and ri in wr):
                return "jtl: table register rewritten at 0x%08X" % p
        if _is_target(p, loc) or p == lo:
            L = p
            break
        p -= 4
    if lw is None or sh is None:
        return "jtl: base load / index shift not in the landing block"
    if ri == 2 or (ri == rt and not shp < lwp):
        return "jtl: index register reuse"
    if L == lo or L in ROW_STARTS or L in OPD_STARTS:
        return "jtl: landing block is a function entry"
    if _fall_in(ws_at, L, lo, loc):
        return "jtl: landing 0x%08X reachable by fall-through" % L
    srcs = set(loc.get(L, set())) | set(GBR.get(L, set()))
    if len(srcs) != 1:
        return "jtl: landing 0x%08X has %d branch sources" % (L, len(srcs))
    gp = next(iter(srcs))
    g = ws_at(gp)
    if g is None:
        return "jtl: guard outside the body"
    bg = branch(g, gp)
    if not (bg and bg[0] == "b" and not bg[2] and bg[3] and OP(g) == 16 and not (g & 2)
            and fld(g, 6, 10) in (4, 5, 6, 7) and fld(g, 11, 15) % 4 == 1):
        return "jtl: landing source is not 'ble crK' (branch if GT false)"
    crf = fld(g, 11, 15) // 4
    # --- walk back from the guard to the compare (and clrlwi)
    stretch = []
    q = gp - 4
    cmpp = None
    while q >= lo and gp - q <= 160:
        x = ws_at(q)
        if OP(x) == 10 and fld(x, 6, 8) == crf and fld(x, 10, 10) == 0:
            cmpp = q
            break
        if branch(x, q):
            return "jtl: branch between compare and guard"
        wr = writes(x)
        if wr is None or not C5._safe_between(x):
            return "jtl: unsafe instruction between compare and guard at 0x%08X" % q
        stretch.append((q, wr))
        q -= 4
    if cmpp is None:
        return "jtl: no cmplwi on crK before the guard"
    c = ws_at(cmpp)
    rc, n = RA(c), c & 0xFFFF
    defp = None
    if rc != ri:
        q = cmpp - 4
        while q >= lo and cmpp - q <= 160:
            x = ws_at(q)
            if OP(x) == 21 and RA(x) == rc and RT(x) == ri and fld(x, 16, 20) == 0 and fld(x, 21, 25) == 24 \
                    and fld(x, 26, 30) == 31 and not (x & 1):
                defp = q
                break
            if branch(x, q):
                return "jtl: branch between clrlwi and compare"
            wr = writes(x)
            if wr is None or not C5._safe_between(x):
                return "jtl: unsafe instruction between clrlwi and compare at 0x%08X" % q
            stretch.append((q, wr))
            q -= 4
        if defp is None:
            return "jtl: compare register is not clrlwi(index,24)"
        if mb != 22:
            return "jtl: clrlwi(24) compare needs the 8-bit index shift (mb 22)"
    else:
        if mb not in (0, 22) and n + 1 > (1 << (30 - mb)):
            return "jtl: masked shift narrower than the bound"
        if mb == 22 and n > 255:
            return "jtl: 8-bit shift with bound > 255"
    for q_, wr in stretch:
        if ri in wr or rc in wr:
            return "jtl: index/compare register written at 0x%08X" % q_
    first = defp if defp is not None else cmpp
    for q_ in range(first + 4, gp + 4, 4):
        if _is_target(q_, loc):
            return "jtl: branch target inside the guard stretch at 0x%08X" % q_
    if toc is None:
        return "jtl: unknown TOC"
    base = read32((toc + s16(lw & 0xFFFF)) & 0xFFFFFFFF)
    if base is None:
        return "jtl: TOC entry not readable"
    if n + 1 > 4096:
        return "jtl: table too large"
    tg = []
    for k in range(n + 1):
        e = read32(base + 4 * k)
        if e is None:
            return "jtl: table not readable"
        tg.append((base + s32(e)) & 0xFFFFFFFF)
    return {"bound_pc": cmpp, "guarded_from": L, "bctr": pc, "base": base, "n": n + 1, "targets": tg,
            "table_words": [base + 4 * k for k in range(n + 1)], "gen": True, "mask_mb": mb,
            "ng_land": L, "ng_src": gp, "p4": "jtland", "p4_guard_lo": first, "p4_clrlwi": defp}


# ---------------------------------------------------------------- P4_CJT
def _rlw(v, sh, mb, me):
    v &= 0xFFFFFFFF
    r = ((v << sh) | (v >> (32 - sh))) & 0xFFFFFFFF if sh else v
    if mb <= me:
        m = ((0xFFFFFFFF >> mb) & (0xFFFFFFFF << (31 - me))) & 0xFFFFFFFF
    else:
        m = ((0xFFFFFFFF >> mb) | (0xFFFFFFFF << (31 - me))) & 0xFFFFFFFF
    return r & m, m, mb <= me


def _subsets(mask):
    bits = [1 << i for i in range(32) if mask >> i & 1]
    out = [0]
    for b in bits:
        out += [x | b for x in out]
    return out


def jt_cjt(ws_at, pc, read32, toc):
    lo, hi = _bounds(ws_at, pc)
    loc = _local_targets(ws_at, lo, hi)
    mt = []
    for p in range(lo, hi, 4):
        x = ws_at(p)
        if (x & 0xFC1FFFFF) == 0x7C0903A6:
            mt.append(p)
        b = branch(x, p)
        if b:
            if b[0] == "bctr" and p != pc:
                return "cjt: another bcctr in the body"
            if b[2]:
                return "cjt: call in the body (CTR is volatile)"
            if OP(x) == 16 and not (fld(x, 6, 10) & 4):
                return "cjt: ctr-decrementing bc in the body"
        if OP(x) == 17:
            return "cjt: sc in the body"
        if OP(x) == 31 and XO10(x) == 467 and ((x >> 11) & 0x3FF) == 0x120 and (x & 0xFC1FFFFF) != 0x7C0903A6:
            return "cjt: other mtspr CTR form"
    if len(mt) != 1 or not (lo <= mt[0] < pc):
        return "cjt: need exactly one mtctr before the bctr (found %d)" % len(mt)
    mp = mt[0]
    for p in range(lo, mp, 4):
        if branch(ws_at(p), p):
            return "cjt: entry..mtctr not straight-line"
    for p in range(lo + 4, mp + 4, 4):
        if _is_target(p, loc):
            return "cjt: branch target between entry and mtctr"
    S = {}   # reg -> frozenset of values; missing = unknown

    def get(r):
        return S.get(r)
    for p in range(lo, mp, 4):
        x = ws_at(p)
        op = OP(x)
        wr = writes(x)
        if wr is None:
            return "cjt: multi-register op before mtctr"
        new = None
        if op == 14 or op == 15:
            imm = s16(x & 0xFFFF) << (16 if op == 15 else 0)
            if RA(x) == 0:
                new = {imm & M64}
            elif get(RA(x)) is not None:
                new = {(v + imm) & M64 for v in get(RA(x))}
        elif op == 8:
            if get(RA(x)) is not None:
                new = {(s16(x & 0xFFFF) - v) & M64 for v in get(RA(x))}
        elif op == 31 and XO10(x) & 0x1FF in (266, 40) and not (x & 1) and not (x & 0x400):
            A, B = get(RA(x)), get(RB(x))
            if A is not None and B is not None and len(A) * len(B) <= 4096:
                new = {((a + b) if XO10(x) & 0x1FF == 266 else (b - a)) & M64 for a in A for b in B}
        elif op == 31 and XO10(x) == 444 and RT(x) == RB(x) and not (x & 1):
            new = set(get(RT(x))) if get(RT(x)) is not None else None
        elif op == 24:
            if get(RT(x)) is not None:
                new = {v | (x & 0xFFFF) for v in get(RT(x))}
        elif op == 21 and not (x & 1):
            sh, mb, me = fld(x, 16, 20), fld(x, 21, 25), fld(x, 26, 30)
            src = get(RT(x))
            _, m, inside = _rlw(0, sh, mb, me)
            if not inside:
                new = None
            elif src is not None:
                new = {_rlw(v, sh, mb, me)[0] for v in src}
            elif bin(m).count("1") <= 6:
                new = set(_subsets(m))
        for r in wr:
            S.pop(r, None)
        if new is not None:
            if len(new) > 256:
                new = None
            elif len(wr) == 1:
                S[next(iter(wr))] = frozenset(new)
    vs = get(RT(ws_at(mp)))
    if vs is None:
        return "cjt: CTR value not derived from constants"
    if len(vs) > 64:
        return "cjt: too many targets"
    tg = sorted(vs)
    if any(t & 3 or t >> 32 for t in tg):
        return "cjt: target not an aligned 32-bit address"
    return {"bound_pc": mp, "guarded_from": pc, "bctr": pc, "base": None, "n": len(tg), "targets": tg,
            "table_words": [], "gen": True, "p4": "cjt"}


_jt_p3 = C5.jump_table


def jump_table(ws_at, pc, read32, toc):
    j = _jt_p3(ws_at, pc, read32, toc)
    if not isinstance(j, str):
        return j
    if ALLOW_LAND:
        k = jt_land(ws_at, pc, read32, toc)
        if not isinstance(k, str):
            STATS["land_ok"] += 1
            return k
        _bump("land_fail", k)
        j = j + " | " + k
    if ALLOW_CJT:
        k = jt_cjt(ws_at, pc, read32, toc)
        if not isinstance(k, str):
            STATS["cjt_ok"] += 1
            return k
        _bump("cjt_fail", k)
        j = j + " | " + k
    return j


C5.jump_table = jump_table          # Saud's analyse() looks jump_table up in its module at call time
_analyse_p3 = C5.analyse


def analyse(a, read32, limit_end, toc, max_steps=400000):
    r = _analyse_p3(a, read32, limit_end, toc, max_steps)
    if "error" in r:
        return r
    alltg = set()
    for j in r["jts"]:
        alltg |= set(j["targets"])
    for j in r["jts"]:
        if j.get("p4") == "jtland":
            for q in range(j["p4_guard_lo"] + 4, j["ng_src"] + 4, 4):
                if q in alltg:
                    return {"error": "jtl: a table target lands inside the guard stretch at 0x%08X" % q}
            if j["ng_land"] in alltg:
                return {"error": "jtl: landing is also a table target"}
    r["p4"] = sorted({j["p4"] for j in r["jts"] if j.get("p4")})
    return r
