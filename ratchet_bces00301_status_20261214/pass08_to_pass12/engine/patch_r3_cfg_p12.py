# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# One-off: turns the run-2 cfg_p12.py of this folder into the RUN 3 version (Claude, 2026-12-14). Refuses unless the file
# is byte-identical to pass9\engine_r2\cfg_p12.py; keeps that copy as cfg_p12.py.r2 (never overwritten).
import hashlib, os, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
p = os.path.join(HERE, "cfg_p12.py")
r2 = os.path.join(os.path.dirname(HERE), "engine_r2", "cfg_p12.py")
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest()
assert h(p) == h(r2), "cfg_p12.py is not the run-2 file"
bk = p + ".r2"
assert not os.path.exists(bk)
shutil.copy2(p, bk)
s = open(p, encoding="utf-8").read()
reps = [
('''             Saud's own rules (ld rX,0(r1) gives the back chain, mr r1,rX / ld r1,0(r1)). Pointers made from r1 after
             it are not tracked (the same as any untracked pointer in Saud's analyser).
"""''', '''             Saud's own rules (ld rX,0(r1) gives the back chain, mr r1,rX / ld r1,0(r1)).
             RUN 3 FIX (soundness): a std / stw through a TRACKED pointer whose value lies above an alloca top
             (_P7_AHUGE < v < _P7_AHUGE + 2^32: made from r1 after a P12 alloca of unknown size, or pointing above a P7
             block) is refused - its distance to the saved LR / back chain is not known. (Run 2 left such stores to
             Saud's exact back-chain match only; no run-2 green used P12_VALLOCA, so nothing proven relied on it.)

P12_MRCOPY   (env P12_MRCOPY=1, run 3) mr rA,rS with rS a tracked frame pointer (Saud's pm map) gives rA the same value
             (Saud's analyser tracks mr rA,r1 only). Exact copy: more pointers are checked, and mr r1,rA restores are
             judged with Saud's own frame rule.

P12_LEAFKEEP (env P12_LEAFKEEP=1, run 3; used only inside the P12_VALLOCA size proof) the straight-line walk back to the
             writer of rB may pass a `bl T` when T is the start of a GREEN row [T, lim) whose every word: makes no call
             (no bl / bcl / bctrl / blrl), no indirect jump (bcctr), no sc, no mtlr, no direct branch outside [T, lim),
             no multi-register op, and never writes rB; and whose last word lim-4 is an unconditional blr / b / trap.
             Then every run of T stays in [T, lim), LR keeps the return address q+4 and rB is unchanged after the call.
"""'''),
('''ALLOW_VALLOCA = os.environ.get("P12_VALLOCA", "0") == "1"
''', '''ALLOW_VALLOCA = os.environ.get("P12_VALLOCA", "0") == "1"
ALLOW_MRCOPY = os.environ.get("P12_MRCOPY", "0") == "1"
ALLOW_LEAFKEEP = os.environ.get("P12_LEAFKEEP", "0") == "1"
'''),
('''STATS = {"trap_rows": 0, "ts3_ok": 0, "ts3_fail": 0, "valloca_ok": 0, "valloca_fail": {}}
''', '''STATS = {"trap_rows": 0, "ts3_ok": 0, "ts3_fail": 0, "valloca_ok": 0, "valloca_fail": {}, "mrcopy_rows": 0, "leafkeep": {}}
'''),
('''_src = P7._src
for _o, _n in ((_TRAP1_OLD, _TRAP1_NEW), (_TRAP2_OLD, _TRAP2_NEW), (_TS3_OLD, _TS3_NEW), (_VA_ANCHOR, _VA_NEW)):
    assert _src.count(_o) == 1, "P12: patch anchor not found exactly once: %r" % _o[:70]
    _src = _src.replace(_o, _n)
PATCH_TEXT = {"trap_pass1": {"old": _TRAP1_OLD, "new": _TRAP1_NEW}, "trap_pass2": {"old": _TRAP2_OLD, "new": _TRAP2_NEW},
              "ts3": {"old": _TS3_OLD, "new": _TS3_NEW}, "valloca": {"insert_before": _VA_ANCHOR, "new": _VA_NEW}}
''', '''_MR_OLD = ('            if mr_src == 1 and RA(w) != 1:\\n'
           '                pv = (RA(w), dd)\\n')
_MR_NEW = (_MR_OLD +
           '            elif _P12_MRCOPY_ON[0] and mr_src is not None and mr_src != 1 and RA(w) != 1 and mr_src in pm:   # P12_MRCOPY\\n'
           '                pv = (RA(w), pm[mr_src]); _P12_MRCOPY_HIT.append(pc)\\n')
_PSCHK = ('                if _P12_VALLOCA_ON[0] and _P7_AHUGE < pm[RA(w)] < _P7_AHUGE + (1 << 32):   # P12 run-3 fix\\n'
          '                    return {"error": f"store through an r1 pointer made after an alloca at 0x{pc:08X} (P12_VALLOCA)"}\\n')
_PSTD_OLD = P7._PSTD_OLD + P7._PCHK
_PSTW_OLD = P7._PSTW_OLD + P7._PCHK

_src = P7._src
for _o, _n in ((_TRAP1_OLD, _TRAP1_NEW), (_TRAP2_OLD, _TRAP2_NEW), (_TS3_OLD, _TS3_NEW), (_VA_ANCHOR, _VA_NEW),
               (_MR_OLD, _MR_NEW), (_PSTD_OLD, _PSTD_OLD + _PSCHK), (_PSTW_OLD, _PSTW_OLD + _PSCHK)):
    assert _src.count(_o) == 1, "P12: patch anchor not found exactly once: %r" % _o[:70]
    _src = _src.replace(_o, _n)
assert _src.count(_PSCHK) == 2
PATCH_TEXT = {"trap_pass1": {"old": _TRAP1_OLD, "new": _TRAP1_NEW}, "trap_pass2": {"old": _TRAP2_OLD, "new": _TRAP2_NEW},
              "ts3": {"old": _TS3_OLD, "new": _TS3_NEW}, "valloca": {"insert_before": _VA_ANCHOR, "new": _VA_NEW},
              "mrcopy": {"old": _MR_OLD, "new": _MR_NEW},
              "ptr_store_std": {"old": _PSTD_OLD, "new": _PSTD_OLD + _PSCHK},
              "ptr_store_stw": {"old": _PSTW_OLD, "new": _PSTW_OLD + _PSCHK}}
'''),
('''            x = read32(q)
            if x is None or branch(x, q) or OP(x) == 17 or x == TRAPW:
                return None, "branch before the writer of r%d" % reg
''', '''            x = read32(q)
            if x is None or OP(x) == 17 or x == TRAPW:
                return None, "branch before the writer of r%d" % reg
            if branch(x, q):
                why = leafkeep(read32, x, q, reg)
                k_ = "ok" if why is None else why.split(" 0x")[0]
                STATS["leafkeep"][k_] = STATS["leafkeep"].get(k_, 0) + 1
                if why is not None:
                    return None, "branch before the writer of r%d (%s)" % (reg, why)
                C5._P12_LEAFKEEP_HIT.append(q)
                continue
'''),
('''def negsz(read32, a, pc, rb, itg):''', '''def leafkeep(read32, x, q, reg):
    """None when x at q is `bl T` to a green leaf row that never writes r<reg> (P12_LEAFKEEP); else the reason."""
    if not C5._P12_LEAFKEEP_ON[0]:
        return "P12_LEAFKEEP off"
    if OP(x) != 18 or (x & 3) != 1:
        return "not a direct bl"
    li = x & 0x03FFFFFC
    t = (q + (li - 0x04000000 if li & 0x02000000 else li)) & 0xFFFFFFFF
    lim = C5._P12_GREEN_LIM.get(t)
    if lim is None:
        return "callee 0x%08X is not a green row" % t
    last = read32(lim - 4)
    lb = branch(last, lim - 4) if last is not None else None
    if not (last == 0x4E800020 or last == TRAPW or (OP(last) == 18 and (last & 3) == 0 and lb and t <= lb[1] < lim)):
        return "callee 0x%08X does not end in blr / b / trap" % t
    for p in range(t, lim, 4):
        y = read32(p)
        if y is None:
            return "callee 0x%08X has an unreadable word" % t
        if y == TRAPW:
            continue
        if OP(y) == 17:
            return "callee 0x%08X has sc" % t
        if (y & 0xFC1FFFFF) == 0x7C0803A6 or (OP(y) == 31 and XO10(y) == 467 and ((y >> 11) & 0x3FF) == 0x100):
            return "callee 0x%08X writes LR" % t
        br = branch(y, p)
        if br:
            kind, tg, link, cond = br
            if link:
                return "callee 0x%08X makes a call" % t
            if kind == "bctr":
                return "callee 0x%08X has an indirect jump" % t
            if kind == "b" and not (t <= tg < lim):
                return "callee 0x%08X branches out" % t
        wr = writes(y)
        if wr is None:
            return "callee 0x%08X has a multi-register op" % t
        if reg in wr:
            return "callee 0x%08X writes r%d" % (t, reg)
    return None


def negsz(read32, a, pc, rb, itg):'''),
('''C5._P12_VALLOCA_HIT = []
C5._p12_ts3 = ts3
''', '''C5._P12_VALLOCA_HIT = []
C5._P12_MRCOPY_ON = [ALLOW_MRCOPY]
C5._P12_LEAFKEEP_ON = [ALLOW_LEAFKEEP]
C5._P12_MRCOPY_HIT = []
C5._P12_LEAFKEEP_HIT = []
C5._P12_GREEN_LIM = {}                     # green row start -> row end (set by the runner each round)
C5._p12_ts3 = ts3
'''),
('''    sv = (list(C5._P12_TRAPS), list(C5._P12_TS3), list(C5._P12_VALLOCA_HIT))
    del C5._P12_TRAPS[:]
    del C5._P12_TS3[:]
    del C5._P12_VALLOCA_HIT[:]
    try:
        r = _PREV(a, read32, limit_end, toc, max_steps)
        traps, t3, va = list(C5._P12_TRAPS), list(C5._P12_TS3), list(C5._P12_VALLOCA_HIT)
    finally:
        C5._P12_TRAPS[:] = sv[0]
        C5._P12_TS3[:] = sv[1]
        C5._P12_VALLOCA_HIT[:] = sv[2]
''', '''    sv = (list(C5._P12_TRAPS), list(C5._P12_TS3), list(C5._P12_VALLOCA_HIT), list(C5._P12_MRCOPY_HIT), list(C5._P12_LEAFKEEP_HIT))
    del C5._P12_TRAPS[:]
    del C5._P12_TS3[:]
    del C5._P12_VALLOCA_HIT[:]
    del C5._P12_MRCOPY_HIT[:]
    del C5._P12_LEAFKEEP_HIT[:]
    try:
        r = _PREV(a, read32, limit_end, toc, max_steps)
        traps, t3, va = list(C5._P12_TRAPS), list(C5._P12_TS3), list(C5._P12_VALLOCA_HIT)
        mc, lk = list(C5._P12_MRCOPY_HIT), list(C5._P12_LEAFKEEP_HIT)
    finally:
        C5._P12_TRAPS[:] = sv[0]
        C5._P12_TS3[:] = sv[1]
        C5._P12_VALLOCA_HIT[:] = sv[2]
        C5._P12_MRCOPY_HIT[:] = sv[3]
        C5._P12_LEAFKEEP_HIT[:] = sv[4]
'''),
('''    if va:
        r["p12_valloca"] = ["0x%08X" % p for p in sorted(set(va)) if a <= p < end]
        STATS["valloca_ok"] += 1
    return r
''', '''    if va:
        r["p12_valloca"] = ["0x%08X" % p for p in sorted(set(va)) if a <= p < end]
        STATS["valloca_ok"] += 1
    if mc:
        r["p12_mrcopy"] = ["0x%08X" % p for p in sorted(set(mc)) if a <= p < end]
        STATS["mrcopy_rows"] += 1
    if lk:
        r["p12_leafkeep"] = ["0x%08X" % p for p in sorted(set(lk)) if a <= p < end]
    return r
'''),
('''# SAUD P12 rules - Claude side pass 9, 2026-12-14 (Asia/Kuwait).''',
 '''# SAUD P12 rules - Claude side pass 9, 2026-12-14 (Asia/Kuwait), RUN 3 version (+ P12_MRCOPY, P12_LEAFKEEP, alloca pointer-store fix).'''),
]
for o, n in reps:
    assert s.count(o) == 1, o[:80]
    s = s.replace(o, n)
open(p, "w", encoding="utf-8").write(s)
print("patched", h(bk)[:16], "->", h(p)[:16])
