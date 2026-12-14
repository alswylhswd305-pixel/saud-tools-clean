# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P12 rules - Claude side pass 9, 2026-12-14 (Asia/Kuwait), RUN 3 version (+ P12_MRCOPY, P12_LEAFKEEP, alloca pointer-store fix). Original code. In-memory only: Saud's overnight_cfg5.py
# on disk is never changed. Loaded after cfg_p7 .. cfg_p10; re-patches the SAME source text P7 patched (P6 + P7 + P12
# patches) and wraps the pass-2 entry once more. NEW rules: need Saud's review before any merge.
"""Pass-9 rules for the exact CFG analyser.

P12_TRAP     (env P12_TRAP=1) the exact word 0x7FE00008 = tw 31,r0,r0 ('trap'). TO=31 asks for a trap on <, >, =, <u and
             >u, and every pair of operands meets one of them, so the word always raises the trap exception and never
             completes: it has no successor (pass 1 ends the path, pass 2 has no next state). A body whose every path ends
             in a trap, a no-return call or a no-return tail is no-return (runner: no-return fixed point).
             REVIEW: the lifter writes the word as "/* trap ... ignored */" and runs on, so on the (assert-failed) path
             that reaches the trap the lifted copy does not stop. Rows proven with a trap carry p12_trap_review.

P12_TS3      (env P12_TS3=1) a TOC switch for an indirect call through a function descriptor:
                 std r2,40(r1) ; <1..15 words> ; lwz r2,4(rX) ; bctrl ; ld r2,40(r1)
             Saud's TOCSWAP accepts the same three words with the std at most 4 words before. P12_TS3 allows up to 16
             words when every word between the std and the lwz: is not a branch / sc / trap, writes neither r1 nor r2,
             does not store into r1+[40,48) (D-form with base r1) and is no indexed store / dcbz with r1 as a base; and
             (wrapper) no word from the std+4 to the restore is the target of any direct branch in the image or of a
             jump table of the body. So the slot holds the own TOC at the bctrl and r2 is the own TOC after the restore.

P12_VALLOCA  (env P12_VALLOCA=1, needs P7_ALLOCA=1) gcc's variable-size alloca:  stdux rS,r1,rB  with rS = the exact
             back chain of the current frame (Saud's state: loaded by ld rS,0(r1)) and rB proven by the exact size idiom
             in the same straight-line block (no branch target in between, no other write):
                 sldi rT,rX,k ; rldicr rT,rT,64-k,me (me <= 59) ; neg rB,rT
             so rB = -v with 0 <= v < 2^63 and v a multiple of 2^(63-me) >= 16. v may be 0 (then r1 and 0(r1) do not
             change). The state after it is P7's alloca state with block size N = 0 (the smallest possible): every
             r1-based D-form store is then refused, a frame push is refused, and the exit must restore r1 exactly with
             Saud's own rules (ld rX,0(r1) gives the back chain, mr r1,rX / ld r1,0(r1)).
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
"""
import os
import struct
import overnight_cfg5 as C5
import cfg_p4 as P4
import cfg_p6 as P6
import cfg_p7 as P7
from overnight_cfg5 import OP, RT, RA, RB, XO10, writes, branch, s16

ALLOW_TRAP = os.environ.get("P12_TRAP", "0") == "1"
ALLOW_TS3 = os.environ.get("P12_TS3", "0") == "1"
ALLOW_VALLOCA = os.environ.get("P12_VALLOCA", "0") == "1"
ALLOW_MRCOPY = os.environ.get("P12_MRCOPY", "0") == "1"
ALLOW_LEAFKEEP = os.environ.get("P12_LEAFKEEP", "0") == "1"
TRAPW = 0x7FE00008
TS3_WIN = 16
STATS = {"trap_rows": 0, "ts3_ok": 0, "ts3_fail": 0, "valloca_ok": 0, "valloca_fail": {}, "mrcopy_rows": 0, "leafkeep": {}}

# ------------------------------------------------------------------ in-memory patch of Saud's core (P6 + P7 + P12)
_TRAP1_OLD = ('            seen.add(pc); order.append(pc)\n'
              '            wr = writes(w)\n')
_TRAP1_NEW = ('            seen.add(pc); order.append(pc)\n'
              '            if _P12_TRAP_ON[0] and w == 0x7FE00008:      # P12_TRAP: the trap never completes\n'
              '                _P12_TRAPS.append(pc); break\n'
              '            wr = writes(w)\n')
_TRAP2_OLD = ('        op = OP(w)\n'
              '        nxt = []\n')
_TRAP2_NEW = ('        op = OP(w)\n'
              '        nxt = []\n'
              '        if _P12_TRAP_ON[0] and w == 0x7FE00008:          # P12_TRAP: no next state\n'
              '            continue\n')
_TS3_OLD = ('                else:\n'
            '                    r2w = pc\n')
_TS3_NEW = ('                elif _P12_TS3_ON[0] and _p12_ts3(wat, pc) is not None:   # P12_TS3\n'
            '                    _P12_TS3.append((pc, _p12_ts3(wat, pc)))\n'
            '                else:\n'
            '                    r2w = pc\n')
_VA_ANCHOR = '            elif _P7_ALLOCA_ON[0] and op == 62 and RA(w) == 1 and (w & 3) == 1 and RT(w) != 1:   # P7_ALLOCA\n'
_VA_NEW = ('            elif _P12_VALLOCA_ON[0] and _P7_ALLOCA_ON[0] and op == 31 and XO10(w) == 181 and RA(w) == 1 and RT(w) != 1 \\\n'
           '                    and RB(w) not in (1, RT(w)):                      # P12_VALLOCA: stdux rS,r1,rB\n'
           '                if not (ff and pm.get(RT(w)) == ff[-1]):\n'
           '                    return {"error": f"stdux with r1 base but rS is not the exact back chain at 0x{pc:08X} (P12_VALLOCA)"}\n'
           '                why_ = _p12_negsz(read32, a, pc, RB(w), internal_targets)\n'
           '                if why_:\n'
           '                    return {"error": f"{why_} at 0x{pc:08X} (P12_VALLOCA)"}\n'
           '                _P12_VALLOCA_HIT.append(pc); dd = _P7_AHUGE; wr = set()\n'
           '                pm = {k_: v_ for k_, v_ in pm.items() if v_ > _P7_AHUGE}\n'
           '                sl = {x_ for x_ in sl if x_ > _P7_AHUGE}\n'
           + _VA_ANCHOR)

_MR_OLD = ('            if mr_src == 1 and RA(w) != 1:\n'
           '                pv = (RA(w), dd)\n')
_MR_NEW = (_MR_OLD +
           '            elif _P12_MRCOPY_ON[0] and mr_src is not None and mr_src != 1 and RA(w) != 1 and mr_src in pm:   # P12_MRCOPY\n'
           '                pv = (RA(w), pm[mr_src]); _P12_MRCOPY_HIT.append(pc)\n')
_PSCHK = ('                if _P12_PTRCHK_ON[0] and _P7_AHUGE < pm[RA(w)] < _P7_AHUGE + (1 << 32):   # P12 run-3 fix\n'
          '                    return {"error": f"store through an r1 pointer made after an alloca at 0x{pc:08X} (P12_VALLOCA)"}\n')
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


def _d_store(x):
    """(offset, size) of a D/DS-form store with base r1, or None when x is no such store."""
    op = OP(x)
    if RA(x) != 1:
        return None
    if op in (36, 37, 52, 53):
        return s16(x & 0xFFFF), 4
    if op in (38, 39):
        return s16(x & 0xFFFF), 1
    if op in (44, 45):
        return s16(x & 0xFFFF), 2
    if op in (54, 55):
        return s16(x & 0xFFFF), 8
    if op == 47:
        return s16(x & 0xFFFF), 4 * (32 - RT(x))
    if op == 62:
        return s16(x & 0xFFFC), 8 if (x & 3) in (0, 1) else 16
    return None


def ts3(wat, pc):
    """-> address of the std r2,40(r1) of a P12_TS3 switch ending with the lwz r2,4(rX) at pc, else None."""
    w = wat(pc)
    if w is None or OP(w) != 32 or RT(w) != 2 or (w & 0xFFFF) != 4 or RA(w) in (0, 1, 2):
        return None
    if wat(pc + 4) != 0x4E800421 or wat(pc + 8) != 0xE8410028:
        return None
    for k in range(1, TS3_WIN + 1):
        q = pc - 4 * k
        x = wat(q)
        if x is None:
            return None
        if x == 0xF8410028:
            return q
        if branch(x, q) or OP(x) == 17 or x == TRAPW:
            return None
        wr = writes(x)
        if wr is None or 1 in wr or 2 in wr:
            return None
        st = _d_store(x)
        if st is not None and st[0] < 48 and st[0] + st[1] > 40:
            return None
        if OP(x) == 31 and (XO10(x) in C5.ST31 or XO10(x) == 1014) and 1 in (RA(x), RB(x)):
            return None
    return None


def _rldicr(x):
    """-> (rs, ra, sh, me) for rldicr, else None."""
    if OP(x) != 30 or ((x >> 2) & 7) != 1:
        return None
    sh = ((x >> 11) & 31) | (((x >> 1) & 1) << 5)
    mf = (x >> 5) & 63
    me = ((mf & 1) << 5) | (mf >> 1)
    return (x >> 21) & 31, (x >> 16) & 31, sh, me


def leafkeep(read32, x, q, reg):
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


def negsz(read32, a, pc, rb, itg):
    """None when rB at pc is -v, v a non-negative multiple of 16, by the exact idiom in the same straight-line block;
    else the reason. itg: in-body branch targets of the analysed body (pass 1)."""
    def last_writer(p, reg):
        q = p
        while True:
            if q in itg or q in P4.GBR:
                return None, "branch target 0x%08X between the size idiom and its use" % q
            if q <= a:
                return None, "r%d is not written in the block before its use" % reg
            q -= 4
            x = read32(q)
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
            wr = writes(x)
            if wr is None:
                return None, "multi-register op before the writer of r%d" % reg
            if reg in wr:
                return q, x
    q1, x1 = last_writer(pc, rb)
    if q1 is None:
        return "P12_VALLOCA: " + x1
    if not (OP(x1) == 31 and XO10(x1) == 104 and RT(x1) == rb and not (x1 & 1)):
        return "P12_VALLOCA: r%d is not set by neg" % rb
    rt = RA(x1)
    q2, x2 = last_writer(q1, rt)
    if q2 is None:
        return "P12_VALLOCA: " + x2
    m2 = _rldicr(x2)
    if not m2 or m2[1] != rt or m2[3] > 59 or (x2 & 1):
        return "P12_VALLOCA: the neg operand r%d is not rldicr ..,me<=59" % rt
    rs = m2[0]
    q3, x3 = last_writer(q2, rs)
    if q3 is None:
        return "P12_VALLOCA: " + x3
    m3 = _rldicr(x3)
    if not m3 or m3[1] != rs or (x3 & 1):
        return "P12_VALLOCA: the rldicr operand r%d is not set by sldi" % rs
    k = m3[2]
    if not (1 <= k <= 63 and m3[3] == 63 - k and m2[2] == 64 - k):
        return "P12_VALLOCA: shift pair sldi %d / rldicr %d,%d is not the bounded idiom" % (k, m2[2], m2[3])
    return None


C5._P12_TRAP_ON = [ALLOW_TRAP]
C5._P12_TS3_ON = [ALLOW_TS3]
C5._P12_VALLOCA_ON = [ALLOW_VALLOCA]
C5._P12_TRAPS = []
C5._P12_TS3 = []
C5._P12_VALLOCA_HIT = []
C5._P12_MRCOPY_ON = [ALLOW_MRCOPY]
C5._P12_LEAFKEEP_ON = [ALLOW_LEAFKEEP]
C5._P12_PTRCHK_ON = [ALLOW_VALLOCA]          # run-3 pointer-store fix (own switch for the audit only)
C5._P12_MRCOPY_HIT = []
C5._P12_LEAFKEEP_HIT = []
C5._P12_GREEN_LIM = {}                     # green row start -> row end (set by the runner each round)
C5._p12_ts3 = ts3
C5._p12_negsz = negsz
_ns = {}
exec(compile(_src, C5.__file__ + " [P6+P7+P12 in-memory patch]", "exec"), C5.__dict__, _ns)
P6._core_patched = _ns["analyse"]          # P6's wrapper _core6 calls this name at call time
_PREV = C5._analyse_p2                     # the pass-6/7/8 wrapper chain (cfg_p9._core9)


def _core12(a, read32, limit_end, toc, max_steps=400000):
    sv = (list(C5._P12_TRAPS), list(C5._P12_TS3), list(C5._P12_VALLOCA_HIT), list(C5._P12_MRCOPY_HIT), list(C5._P12_LEAFKEEP_HIT))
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
    if "error" in r:
        if "P12_VALLOCA" in r["error"]:
            k = r["error"].split(" at 0x")[0]
            STATS["valloca_fail"][k] = STATS["valloca_fail"].get(k, 0) + 1
        return r
    end = r["end"]
    if t3:
        tg = {t for j in r["jts"] for t in j["targets"]}
        for pc, q in sorted(set(t3)):
            bad = [p for p in range(q + 4, pc + 12, 4) if p in P4.GBR or p in tg]
            if bad:
                STATS["ts3_fail"] += 1
                return {"error": "P12_TS3: branch target 0x%08X inside the TOC switch 0x%08X-0x%08X" % (bad[0], q, pc + 8)}
        r["p12_ts3"] = ["0x%08X:0x%08X" % (q, pc) for pc, q in sorted(set(t3)) if a <= pc < end]
        STATS["ts3_ok"] += 1
    if traps:
        r["p12_traps"] = ["0x%08X" % p for p in sorted(set(traps)) if a <= p < end]
    if va:
        r["p12_valloca"] = ["0x%08X" % p for p in sorted(set(va)) if a <= p < end]
        STATS["valloca_ok"] += 1
    if mc:
        r["p12_mrcopy"] = ["0x%08X" % p for p in sorted(set(mc)) if a <= p < end]
        STATS["mrcopy_rows"] += 1
    if lk:
        r["p12_leafkeep"] = ["0x%08X" % p for p in sorted(set(lk)) if a <= p < end]
    return r


C5._analyse_p2 = _core12                 # Saud's analyse() wrapper looks _analyse_p2 up at call time

_SUCC_PREV = P6._succ


def _succ12(a, lim, w, p, jts):
    """P6's successor helper (used by the P6 sc flow, P7 ehcheck, P8 _cfg -> P9 flow) with P12_TRAP: a trap has none."""
    if C5._P12_TRAP_ON[0] and w == TRAPW:
        return []
    return _SUCC_PREV(a, lim, w, p, jts)


P6._succ = _succ12                       # cfg_p6 / cfg_p7 / cfg_p8 look P6._succ up at call time


# ------------------------------------------------------------------ ELF section table (own reader, for data-word proofs)
def sections(b):
    """ELF64 big-endian section headers -> list of (addr, end, flags, type, index) of SHF_ALLOC sections."""
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 2, "not an ELF64 big-endian file"
    shoff = struct.unpack(">Q", b[0x28:0x30])[0]
    shentsize, shnum = struct.unpack(">HH", b[0x3A:0x3E])
    out = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size = struct.unpack(">IIQQQQ", b[o:o + 40])
        if flags & 2 and size:
            out.append((addr, addr + size, flags, typ, i))
    return sorted(out)


def exec_section_of(secs, p):
    """True / False: p lies in an SHF_ALLOC section with / without SHF_EXECINSTR; None: in no section."""
    for s, e, fl, typ, i in secs:
        if s <= p < e:
            return bool(fl & 4)
    return None
