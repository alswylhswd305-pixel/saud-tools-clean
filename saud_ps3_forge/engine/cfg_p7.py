# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P7 what-if rules (Claude, 2026-12-13 Asia/Kuwait). Original code. In-memory only: Saud's overnight_cfg5.py
# on disk is never changed. Loaded after cfg_p6; re-patches the SAME source text P6 patched (P6 patch + P7 patches).
#
# P7_EHDEAD (env P7_EHDEAD=1, WHAT-IF TIER, not standard GREEN): for the 4 libgcc unwinder entries only, the edges into
#   the eh_return install block are treated as never taken, because the pass-3 eh model shows they cannot run:
#     0x007147E0 _Unwind_RaiseException  : beq cr7 0x0071495C -> 0x00714A74 (personality returned HANDLER_FOUND);
#                eh_reach3 --a4 --r1 --r2 --r3 has 0 handler and 0 terminate events, so phase 1 never finds a handler.
#     0x00714C20 _Unwind_Resume_or_Rethrow: bne cr7 0x00714D08 -> 0x00714DE8 (forced-unwind phase 2 + install);
#                its only caller 0x00710250 is called only from 3 landing-pad-only sites; no pointer to either OPD.
#     0x00714E60 _Unwind_Resume          : beq cr7 0x00714FA8 -> 0x00714FC4 (install); all 16 direct call sites are
#                landing-pad-only; no pointer to its OPD.
#     0x007150A8 (_Unwind_ForcedUnwind, inferred): beq cr7 0x00715208 -> 0x007152D8 (install); no direct caller and no
#                pointer to its OPD.
#   Pass 2 of Saud's analyser does not follow those edges (pass 1 still reads and checks every word, so the install
#   block's call sites stay in the callee list and the lifted 1:1 check). The epilogue word `add r1,r1,rX` listed per
#   entry is then accepted as "r1 unchanged" ONLY if a must-constant data flow over the live edges proves rX == 0 at
#   that word on every live path (entry and any outside branch source = unknown).
# P7_ALLOCA (env P7_ALLOCA=1, candidate standard rule): gcc alloca `ld rS,0(r1) ; stdu rS,-N(r1)` (rS != r1) is accepted
#   only when rS holds the exact back-chain value of the current frame (Saud's own state: rS loaded by ld rS,0(r1)),
#   N > 0 and N % 16 == 0. Widening (the alloca may sit in a loop, e.g. DW_CFA_remember_state, so the depth is not
#   bounded): after it r1 is 'inside the latest alloca block of N bytes' (stack delta = AHUGE - N, a sentinel far from
#   every real delta); pointers into older blocks and slots recorded inside blocks are dropped at each alloca. While in
#   that state: a store r1+off must have 8 <= off < N (inside the latest block, not over the back-chain copy at 0(r1));
#   a store through a register pointing into the block must stay inside [r1+8, block end); a frame push is rejected;
#   return / jump out still need the original LR and stack delta 0, so the exit must restore r1 exactly with Saud's
#   own rules (ld rX,0(r1) gives the back chain, which every alloca top holds; mr r1,rX / ld r1,0(r1)).
import inspect
import os
import overnight_cfg5 as C5
import cfg_p4 as P4
import cfg_p6 as P6
from overnight_cfg5 import OP, RT, RA, RB, writes, branch, s16

ALLOW_EHDEAD = os.environ.get("P7_EHDEAD", "0") == "1"
ALLOW_ALLOCA = os.environ.get("P7_ALLOCA", "0") == "1"
EHDEAD = {
    0x007147E0: dict(name="_Unwind_RaiseException", dead=[(0x0071495C, 0x00714A74)], add=[0x00714A64],
                     why="phase 1 never returns HANDLER_FOUND (eh_reach3 a4 r1 r2 r3: 0 handler, 0 terminate events)"),
    0x00714C20: dict(name="_Unwind_Resume_or_Rethrow", dead=[(0x00714D08, 0x00714DE8)], add=[0x00714DE0],
                     why="never entered before the first install (only caller 0x00710250, called only from landing-pad-only sites)"),
    0x00714E60: dict(name="_Unwind_Resume", dead=[(0x00714FA8, 0x00714FC4)], add=[0x0071509C],
                     why="never entered before the first install (all 16 direct call sites are landing-pad-only)"),
    0x007150A8: dict(name="_Unwind_ForcedUnwind (inferred)", dead=[(0x00715208, 0x007152D8)], add=[0x007152D0],
                     why="never entered (no direct caller, no pointer to its OPD)"),
}
STATS = {"ehdead_ok": 0, "ehdead_fail": {}, "alloca_ok": 0}


def _bump(why):
    k = why.split(" at ")[0]
    STATS["ehdead_fail"][k] = STATS["ehdead_fail"].get(k, 0) + 1


# ------------------------------------------------------------------ in-memory patch of Saud's core (pass 2 only)
_EDGE_OLD = ('                else:\n'
             '                    nxt.append((t, s))\n'
             '                    if cond:\n'
             '                        nxt.append((pc + 4, s))\n')
_EDGE_NEW = ('                else:\n'
             '                    if (pc, t) not in _P7_DEAD_CUR:\n'
             '                        nxt.append((t, s))\n'
             '                    if cond:\n'
             '                        nxt.append((pc + 4, s))\n')
_ADD_OLD = ('            if wr and 1 in wr:\n'
            '                return {"error": f"unsupported write to r1 at 0x{pc:08X}"}\n')
_ADD_NEW = ('            if wr and 1 in wr and pc in _P7_EHADD_CUR and op == 31 and ((w >> 1) & 0x3FF) == 266 and RT(w) == 1 \\\n'
            '                    and RA(w) == 1 and not (w & 1):\n'
            '                _P7_EHPEND.append((pc, RB(w))); wr = set()\n'
            '            if wr and 1 in wr:\n'
            '                return {"error": f"unsupported write to r1 at 0x{pc:08X}"}\n')
_ALLOCA_OLD = '            elif op == 62 and RA(w) == 1 and (w & 3) in (0, 1):     # std / stdu rS,d(r1)\n'
_ALLOCA_NEW = ('            elif _P7_ALLOCA_ON[0] and op == 62 and RA(w) == 1 and (w & 3) == 1 and RT(w) != 1:   # P7_ALLOCA\n'
               '                off = s16(w & 0xFFFC)\n'
               '                if not (ff and pm.get(RT(w)) == ff[-1] and off < 0 and off % 16 == 0):\n'
               '                    return {"error": f"stdu with r1 base but not r1 at 0x{pc:08X}"}\n'
               '                _P7_ALLOCA_HIT.append(pc); dd = _P7_AHUGE + off; wr = set()\n'
               '                pm = {k_: v_ for k_, v_ in pm.items() if v_ > _P7_AHUGE}\n'
               '                sl = {x_ for x_ in sl if x_ > _P7_AHUGE}\n'
               '            elif _P7_ALLOCA_ON[0] and dd <= _P7_AHUGE and RA(w) == 1 and ((op == 62 and (w & 3) in (0, 1)) or op in (36, 37)):\n'
               '                off = s16(w & (0xFFFC if op == 62 else 0xFFFF))\n'
               '                if (op == 62 and (w & 3) == 1) or op == 37:\n'
               '                    return {"error": f"frame push after alloca at 0x{pc:08X} (P7_ALLOCA)"}\n'
               '                if not (8 <= off < _P7_AHUGE - dd):\n'
               '                    return {"error": f"r1-relative store outside the alloca block at 0x{pc:08X} (P7_ALLOCA)"}\n'
               + _ALLOCA_OLD)
_PSTD_OLD = '                addr = pm[RA(w)] + s16(w & 0xFFFC)\n'
_PSTW_OLD = '                addr = pm[RA(w)] + s16(w & 0xFFFF)\n'
_PCHK = ('                if _P7_ALLOCA_ON[0] and pm[RA(w)] <= _P7_AHUGE and not (dd + 8 <= addr < _P7_AHUGE):\n'
         '                    return {"error": f"store through an alloca pointer outside the block at 0x{pc:08X} (P7_ALLOCA)"}\n')
_src = P6._src
for _o, _n in ((P6._OLD, P6._NEW), (_EDGE_OLD, _EDGE_NEW), (_ADD_OLD, _ADD_NEW), (_ALLOCA_OLD, _ALLOCA_NEW),
               (_PSTD_OLD, _PSTD_OLD + _PCHK), (_PSTW_OLD, _PSTW_OLD + _PCHK)):
    assert _src.count(_o) == 1, "P7: patch anchor not found exactly once: %r" % _o[:60]
    _src = _src.replace(_o, _n)
C5._P7_DEAD_CUR = frozenset()
C5._P7_EHADD_CUR = frozenset()
C5._P7_EHPEND = []
C5._P7_ALLOCA_ON = [ALLOW_ALLOCA]
C5._P7_ALLOCA_HIT = []
C5._P7_AHUGE = -(1 << 40)
_ns = {}
exec(compile(_src, C5.__file__ + " [P6+P7 in-memory patch]", "exec"), C5.__dict__, _ns)
P6._core_patched = _ns["analyse"]          # P6's wrapper _core6 calls this name at call time
PATCH_TEXT = {"p6": {"old": P6._OLD, "new": P6._NEW}, "edge": {"old": _EDGE_OLD, "new": _EDGE_NEW},
              "add": {"old": _ADD_OLD, "new": _ADD_NEW}, "alloca": {"old": _ALLOCA_OLD, "new": _ALLOCA_NEW},
              "alloca_ptr_std": {"old": _PSTD_OLD, "new": _PSTD_OLD + _PCHK}, "alloca_ptr_stw": {"old": _PSTW_OLD, "new": _PSTW_OLD + _PCHK}}
TOP = P6.TOP
M64 = (1 << 64) - 1


def _reg_after(w, p, v, reg):
    """must-constant transfer for one register (same rules as P6 for r11, any register)."""
    if OP(w) == 17:
        return TOP
    br = branch(w, p)
    if br:
        k, t, link, cond = br
        if link and not (k == "b" and t == p + 4):
            return TOP
        return v
    op = OP(w)
    if op == 14 and RT(w) == reg:
        if RA(w) == 0:
            return s16(w & 0xFFFF) & M64
        return (v + s16(w & 0xFFFF)) & M64 if (RA(w) == reg and v != TOP) else TOP
    if op == 15 and RT(w) == reg:
        if RA(w) == 0:
            return (s16(w & 0xFFFF) << 16) & M64
        return (v + (s16(w & 0xFFFF) << 16)) & M64 if (RA(w) == reg and v != TOP) else TOP
    if op == 24 and RA(w) == reg:
        return (v | (w & 0xFFFF)) if (RT(w) == reg and v != TOP) else TOP
    wr = writes(w)
    if wr is None or reg in wr:
        return TOP
    return v


def ehcheck(a, read32, lim, r, pend, spec):
    """None-free result dict, or the reason (str)."""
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
            return "ehdead flow: unreadable word at 0x%08X" % p
        s_ = P6._succ(a, lim, w, p, jts)
        for q in s_:
            if not (a <= q < lim) and q not in fall:
                return "ehdead flow: successor 0x%08X outside the body at 0x%08X" % (q, p)
        succ[p] = [q for q in s_ if a <= q < lim]
        todo.extend(succ[p])
    if len(seen) != r["words"]:
        return "ehdead flow: walked %d words, analyser %d" % (len(seen), r["words"])
    dead = set(spec["dead"])
    for p, t in dead:
        br = branch(read32(p), p) if p in seen else None
        if not br or br[0] != "b" or br[2] or not br[3] or br[1] != t or t not in succ[p]:
            return "ehdead: listed dead edge 0x%08X->0x%08X is not a conditional in-body branch of the body" % (p, t)
    live, todo = set(), [a]
    while todo:
        p = todo.pop()
        if p in live:
            continue
        live.add(p)
        todo.extend(q for q in succ[p] if (p, q) not in dead)
    IN = {}
    for p in live:
        if p == a or any(not (a <= g < lim) for g in P4.GBR.get(p, ())):
            IN[p] = TOP
    out = {}
    for pc, reg in pend:
        if pc not in spec["add"]:
            return "ehdead: r1 add accepted at an unlisted word 0x%08X" % pc
        I2 = dict(IN)
        work = list(I2)
        while work:
            p = work.pop()
            o = _reg_after(read32(p), p, I2[p], reg)
            for q in succ[p]:
                if (p, q) in dead or q not in live:
                    continue
                nv = P6._join(I2.get(q), o)
                if nv != I2.get(q):
                    I2[q] = nv
                    work.append(q)
        if I2.get(pc) != 0:
            return "ehdead: r%d is not 0 on every live path at the r1 add 0x%08X" % (reg, pc)
        out["0x%08X" % pc] = "r%d=0" % reg
    return dict(dead_edges=["0x%08X->0x%08X" % e for e in sorted(dead)], dead_only_words=len(seen - live),
                live_words=len(live), r1_add_zero=out, why=spec["why"])


def _core7(a, read32, limit_end, toc, max_steps=400000):
    sv = (C5._P7_DEAD_CUR, C5._P7_EHADD_CUR, list(C5._P7_EHPEND), list(C5._P7_ALLOCA_HIT))
    spec = EHDEAD.get(a) if ALLOW_EHDEAD else None
    C5._P7_DEAD_CUR = frozenset(spec["dead"]) if spec else frozenset()
    C5._P7_EHADD_CUR = frozenset(spec["add"]) if spec else frozenset()
    del C5._P7_EHPEND[:]
    del C5._P7_ALLOCA_HIT[:]
    try:
        r = P6._core6(a, read32, limit_end, toc, max_steps)
        pend = list(C5._P7_EHPEND)
        hits = list(C5._P7_ALLOCA_HIT)
    finally:
        C5._P7_DEAD_CUR, C5._P7_EHADD_CUR = sv[0], sv[1]
        C5._P7_EHPEND[:] = sv[2]
        C5._P7_ALLOCA_HIT[:] = sv[3]
    if "error" in r:
        return r
    if spec:
        res = ehcheck(a, read32, limit_end, r, pend, spec)
        if isinstance(res, str):
            _bump(res)
            return {"error": res}
        STATS["ehdead_ok"] += 1
        r["p7_ehdead"] = res
    if hits:
        STATS["alloca_ok"] += 1
        r["p7_alloca"] = ["0x%08X" % p for p in sorted(set(hits))]
    return r


C5._analyse_p2 = _core7                  # Saud's analyse() wrapper (push3 part) looks _analyse_p2 up at call time
