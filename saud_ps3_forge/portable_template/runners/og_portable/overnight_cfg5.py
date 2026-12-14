# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# PORTABLE COPY (2026-12-13) of engine\og\overnight_cfg5.py. Only the hard-coded Ratchet path constants were replaced by values read from
# game_config.toml via og_paths.py ([hub_tools]); every proof / verification line below is byte-identical to the original.
# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""[push3 copy (2026-12-13): + P3_TOCSWAP2, P3_JTMASK, P3_JTNG, P3_WIDE | push2 copy: + CFG3_SC (li r11,N; sc = LV2 syscall, LR+volatiles clobbered), CFG3_TOCSWAP (std r2,40(r1)..lwz r2,4(rX);bctrl;ld r2,40(r1)), CFG3_JTGEN (bound check further back / clrlwi 8-bit index) | earlier: + opt-in rules CFG2_BCTRL (unconditional bctrl = external call, LR/volatiles clobbered) and CFG2_SELF (bl to own entry = recursive call)]
Exact control-flow analyser for the overnight rules (NEW rules, need Saud's review before any hub merge).

analyse(a, read32, limit_end, toc) walks every path from the start address:
  * direct branches inside the body are followed, outside targets are recorded as calls (bl) or tail jumps (b / bc);
  * bctr is accepted ONLY as a bounded jump table of the exact form
        cmplwi crK,rI,N ; bgt crK,... (or bgtlr) ; {lwz rT,d(r2) ; rldic rS,rI,2,30 | rlwinm rS,rI,2,0,29} ; lwzx rE,rS,rT ;
        extsw rE2,rE ; add rX,rE2,rT ; mtctr rX ; bctr
    with no branch landing inside the sequence after the bound check, no write to r2 anywhere, and every table target
    inside the function; the table is read through read32 (callers pass two independent ELF readers and compare);
  * bctrl, conditional bcctr, sc, bcl (except the bcl-to-next PIC idiom), zero words -> rejected;
  * link-register / stack discipline is simulated on every path: blr and every jump out need the ORIGINAL return address
    in LR and the stack pointer back at its entry value (mflr/mtlr, saves/loads of LR through the stack frame, stdu/stwu,
    addi r1, ld r1,0(r1) are tracked, plus exact frame pointers: ld rX,0(r1) (back chain), mr rX,r1, addi rX,r1,K;
    mr r1,rX is accepted only when rX holds exactly the entry value or a frame on the frame stack; any other write to r1 rejects).
Returns dict or {"error": why}."""
BLR, BCTR, BCTRL = 0x4E800020, 0x4E800420, 0x4E800421
import os as _o
ALLOW_BCTRL = _o.environ.get("CFG2_BCTRL", "1") == "1"
ALLOW_SELF = _o.environ.get("CFG2_SELF", "1") == "1"
ALLOW_SC = _o.environ.get("CFG3_SC", "1") == "1"
ALLOW_TOCSWAP = _o.environ.get("CFG3_TOCSWAP", "1") == "1"
NORET = set()   # proven no-return entries (filled by the caller: imports sys_process_exit* + fixed point)
ALLOW_TOCSWAP2 = _o.environ.get("P3_TOCSWAP2", "1") == "1"
ALLOW_JTMASK = _o.environ.get("P3_JTMASK", "1") == "1"
ALLOW_JTNG = _o.environ.get("P3_JTNG", "1") == "1"
ALLOW_WIDE = _o.environ.get("P3_WIDE", "1") == "1"
GEN_MB = tuple(range(0, 30))
ALLOW_JTGEN = _o.environ.get("CFG3_JTGEN", "1") == "1"


def s16(x):
    return x - 0x10000 if x & 0x8000 else x


def s32(x):
    return x - 0x100000000 if x & 0x80000000 else x


def fld(w, hi, lo):            # IBM bit numbering hi..lo (0 = msb)
    return (w >> (31 - lo)) & ((1 << (lo - hi + 1)) - 1)


RT = lambda w: fld(w, 6, 10)
RA = lambda w: fld(w, 11, 15)
RB = lambda w: fld(w, 16, 20)
OP = lambda w: w >> 26
XO10 = lambda w: (w >> 1) & 0x3FF

ST31 = {151, 183, 215, 247, 407, 439, 149, 181, 662, 918, 150, 214, 663, 695, 727, 759, 983, 231, 487, 135, 167, 199}
ST31_UPD = {183, 247, 439, 181, 695, 759}
NOWRITE31 = {0, 32, 278, 54, 86, 1014, 982, 246, 598, 854, 4, 68, 467, 144, 146, 178, 103, 359, 7, 39, 71, 6, 38, 535, 599}
UPD31_LOAD_FP = {567, 631}
RA31 = {28, 60, 444, 412, 124, 316, 284, 476, 24, 536, 792, 824, 27, 539, 794, 26, 58, 954, 922, 986, 413 << 1, (413 << 1) | 1}
LOADUPD31 = {55, 119, 311, 375, 53, 373}
MULTI = {597, 533, 725, 661}


def writes(w):
    """GPRs written by w (conservative: unknown forms report both RT and RA). None = multi-register / reject."""
    op = OP(w)
    if op in (14, 15, 7, 8, 12, 13):
        return {RT(w)}
    if op in (24, 25, 26, 27, 28, 29, 20, 21, 23, 30):
        return {RA(w)}
    if op in (32, 34, 40, 42):
        return {RT(w)}
    if op in (33, 35, 41, 43):
        return {RT(w), RA(w)}
    if op == 46:
        return set(range(RT(w), 32))
    if op == 58:
        return {RT(w), RA(w)} if (w & 3) == 1 else {RT(w)}
    if op in (36, 38, 44, 47, 48, 50, 52, 54, 10, 11, 2, 3, 4, 59, 63, 16, 18, 19):
        return set()
    if op in (37, 39, 45, 49, 51, 53, 55):
        return {RA(w)}
    if op == 62:
        return {RA(w)} if (w & 3) == 1 else set()
    if op == 31:
        x = XO10(w)
        if x in MULTI:
            return None
        if x in ST31:
            return {RA(w)} if x in ST31_UPD else set()
        if x in NOWRITE31:
            return set()
        if x in UPD31_LOAD_FP:
            return {RA(w)}
        if x in LOADUPD31:
            return {RT(w), RA(w)}
        if x in RA31 or (x >> 1) == 413:
            return {RA(w)}
        return {RT(w)}
    return {RT(w), RA(w)}


def branch(w, pc):
    """-> (kind, target, link, conditional) ; kind in b, blr, bctr ; None if not a branch."""
    op = OP(w)
    if op == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000:
            li -= 0x04000000
        return "b", (li if w & 2 else pc + li) & 0xFFFFFFFF, bool(w & 1), False
    if op == 16:
        bo = fld(w, 6, 10)
        bd = s16(w & 0xFFFC)
        return "b", (bd if w & 2 else pc + bd) & 0xFFFFFFFF, bool(w & 1), (bo & 0x14) != 0x14
    if op == 19 and XO10(w) in (16, 528):
        bo = fld(w, 6, 10)
        return ("blr" if XO10(w) == 16 else "bctr"), None, bool(w & 1), (bo & 0x14) != 0x14
    return None


def jump_table(ws_at, pc, read32, toc):
    """ws_at(addr) -> word. Exact jump-table form ending with bctr at pc. -> (bound_pc, seq_first_after_bound, targets) or error str."""
    w = [ws_at(pc - 4 * k) for k in range(9)]           # w[0]=bctr, w[1]=mtctr ...
    if None in w:
        return "jt: words not readable"
    if (w[1] & 0xFC1FFFFF) != 0x7C0903A6:
        return "jt: no mtctr before bctr"
    rx = RT(w[1])
    if not (OP(w[2]) == 31 and XO10(w[2]) & 0x1FF == 266 and RT(w[2]) == rx):
        return "jt: no add rX before mtctr"
    ra_, rb_ = RA(w[2]), RB(w[2])
    if not (OP(w[3]) == 31 and XO10(w[3]) == 986):
        return "jt: no extsw"
    re2, re = RA(w[3]), RT(w[3])
    if re2 == ra_:
        rt = rb_
    elif re2 == rb_:
        rt = ra_
    else:
        return "jt: add does not use extsw result"
    if not (OP(w[4]) == 31 and XO10(w[4]) == 23 and RT(w[4]) == re and rt in (RA(w[4]), RB(w[4]))):
        return "jt: no lwzx rE,rS,rT"
    rs = RB(w[4]) if RA(w[4]) == rt else RA(w[4])
    lw, sh = None, None
    for x in (w[5], w[6]):
        if OP(x) == 32 and RA(x) == 2 and RT(x) == rt:
            lw = x
        elif OP(x) == 30 and RA(x) == rs and ((x >> 2) & 7) == 2 and (((x >> 11) & 31) | (((x >> 1) & 1) << 5)) == 2 \
                and ((((x >> 6) & 31) | (((x >> 5) & 1) << 5))) == 30:
            sh = RT(x)                                    # rldic rS,rI,2,30 : RS field = rI
        elif OP(x) == 21 and RA(x) == rs and fld(x, 16, 20) == 2 and fld(x, 21, 25) == 0 and fld(x, 26, 30) == 29:
            sh = RT(x)                                    # rlwinm rS,rI,2,0,29
    if lw is None or sh is None:
        return "jt: no lwz rT,d(r2) + index shift"
    ri = sh
    if ri in (rt,) or ri == 2:
        return "jt: index register reused"
    c, b = w[8], w[7]
    if not (OP(c) == 10 and fld(c, 10, 10) == 0 and RA(c) == ri):
        return "jt: no cmplwi on the index right before"
    n = c & 0xFFFF
    crf = fld(c, 6, 8)
    bk = branch(b, pc - 28)
    if not (bk and bk[0] in ("b", "blr") and not bk[2] and fld(b, 6, 10) in (12, 13) and fld(b, 11, 15) == crf * 4 + 1):
        return "jt: no bgt/bgtlr on the compare"
    if toc is None:
        return "jt: unknown TOC"
    base = read32((toc + s16(lw & 0xFFFF)) & 0xFFFFFFFF)
    if base is None:
        return "jt: TOC entry not readable"
    if n + 1 > 4096:
        return "jt: table too large"
    tg = []
    for k in range(n + 1):
        e = read32(base + 4 * k)
        if e is None:
            return "jt: table not readable"
        tg.append((base + s32(e)) & 0xFFFFFFFF)
    return {"bound_pc": pc - 32, "guarded_from": pc - 24, "bctr": pc, "base": base, "n": n + 1, "targets": tg,
            "table_words": [base + 4 * k for k in range(n + 1)]}


VOL = {0} | set(range(3, 13))


def analyse(a, read32, limit_end, toc, max_steps=400000):
    def wat(p):
        return read32(p) if a <= p < limit_end else None
    # --- pass 1: reachable code + jump tables
    seen, order, todo = set(), [], [a]
    jts, calls, tails, internal_targets, backedges = {}, set(), set(), set(), 0
    r2w = None
    icalls = []
    selfcalls = []
    scs = []
    noret_calls = []
    fallnoret = []
    nblr = 0
    tocswaps = []
    tocswaps2 = []
    while todo:
        pc = todo.pop()
        while True:
            if pc in seen:
                break
            if not (a <= pc < limit_end):
                if pc == limit_end and pc in NORET:
                    tails.add(pc); fallnoret.append(pc); break
                return {"error": f"path leaves the map body at 0x{pc:08X}"}
            w = wat(pc)
            if w is None or w == 0:
                return {"error": f"unreadable/zero word at 0x{pc:08X}"}
            if OP(w) == 17:
                if not (ALLOW_SC and w == 0x44000002):
                    return {"error": "sc in body"}
                ok_sc = False
                for k_ in range(1, 5):
                    x_ = wat(pc - 4 * k_)
                    if x_ is None or branch(x_, pc - 4 * k_):
                        break
                    if (x_ & 0xFFFF0000) == 0x39600000:
                        ok_sc = True; break
                    if 11 in (writes(x_) or {11}):
                        break
                if not ok_sc:
                    return {"error": "sc without li r11,N right before"}
                seen.add(pc); order.append(pc); scs.append(pc); pc += 4; continue
            seen.add(pc); order.append(pc)
            wr = writes(w)
            if wr is None:
                return {"error": f"multi-register string op at 0x{pc:08X}"}
            if 2 in wr and w != 0xE8410028:          # ld r2,40(r1) = restore own saved TOC after a call
                if ALLOW_TOCSWAP and OP(w) == 32 and RT(w) == 2 and (w & 0xFFFF) == 4 and wat(pc + 4) == 0x4E800421 \
                        and wat(pc + 8) == 0xE8410028 and any(wat(pc - 4 * k_) == 0xF8410028 for k_ in range(1, 5)):
                    tocswaps.append(pc)
                elif ALLOW_TOCSWAP2 and OP(w) == 32 and RT(w) == 2 and (w & 0xFFFF) == 4 and wat(pc + 4) is not None \
                        and (wat(pc + 4) & 0xFC1FFFFF) == 0x7C0903A6 and RT(wat(pc + 4)) != 2 and wat(pc + 8) == 0x4E800421 \
                        and wat(pc + 12) == 0xE8410028 and any(wat(pc - 4 * k_) == 0xF8410028 for k_ in range(1, 5)):
                    tocswaps2.append(pc)
                else:
                    r2w = pc
            br = branch(w, pc)
            if not br:
                pc += 4; continue
            k, t, link, cond = br
            if k == "bctr":
                if link and not cond and ALLOW_BCTRL:
                    icalls.append(pc); pc += 4; continue
                if link or cond:
                    return {"error": f"indirect call / conditional bcctr at 0x{pc:08X}"}
                j = jump_table(wat, pc, read32, toc)
                if isinstance(j, str):
                    return {"error": j + f" at 0x{pc:08X}"}
                jts[pc] = j
                for x in j["targets"]:
                    if not (a <= x < limit_end):
                        return {"error": f"jump-table target 0x{x:08X} outside the body"}
                    internal_targets.add(x)
                    if x <= pc:
                        backedges += 1
                    todo.append(x)
                break
            if k == "blr":
                nblr += 1
                if link:
                    return {"error": "blrl"}
                if cond:
                    pc += 4; continue
                break
            inside = a <= t < limit_end
            if link:
                if inside and t == pc + 4:
                    pc += 4; continue                     # bcl 20,31,$+4 (PIC idiom)
                if inside and t == a and ALLOW_SELF:
                    calls.add(t); selfcalls.append(pc); pc += 4; continue
                if inside:
                    return {"error": f"bl to an internal address 0x{t:08X}"}
                calls.add(t)
                if t in NORET and not cond:
                    noret_calls.append(pc); break
                pc += 4; continue
            if not inside:
                tails.add(t)
                if cond:
                    pc += 4; continue
                break
            internal_targets.add(t)
            if t <= pc:
                backedges += 1
            if cond:
                todo.append(t); pc += 4; continue
            pc = t
    if jts and r2w is not None:
        return {"error": f"r2 written at 0x{r2w:08X} in a function with a jump table"}
    # the guarded sequence of every table must only be entered from its bound check
    for j in jts.values():
        for p in range(j["guarded_from"], j["bctr"] + 4, 4):
            if p in internal_targets and p != j.get("ng_land"):
                return {"error": f"a branch lands inside the jump-table sequence at 0x{p:08X}"}
    tablew = set()
    for j in jts.values():
        tablew |= set(j["table_words"])
    if tablew & seen:
        return {"error": "jump table overlaps reachable code"}
    end = max(seen) + 4
    deadok = set()
    for q_ in noret_calls:
        p_ = q_ + 4
        while p_ < limit_end and p_ not in seen:
            deadok.add(p_); p_ += 4
    fallset = set(fallnoret)
    for p in range(a, end, 4):
        if p not in seen and p not in tablew and p not in deadok and read32(p) not in (0x60000000, 0):
            return {"error": f"unreached non-padding word inside the body at 0x{p:08X}"}
    # --- pass 2: link register / stack discipline on every path
    # state: lr_orig, regs holding orig LR, r1 delta, frame stack, slots holding orig LR, regs holding an exact
    # entry-relative stack address (reg, delta) -- e.g. the back chain loaded by ld rX,0(r1), mr rX,r1, addi rX,r1,K
    start = (True, frozenset(), 0, (), frozenset(), frozenset())
    vis, work, steps = set(), [(a, start)], 0
    while work:
        pc, s = work.pop()
        if pc in fallset:
            continue
        if (pc, s) in vis:
            continue
        vis.add((pc, s)); steps += 1
        if steps > max_steps:
            return {"error": "too many states"}
        lr, hold, d, fr, slots, ptrs = s
        w = read32(pc)
        br = branch(w, pc)
        op = OP(w)
        nxt = []
        if op == 17:
            nxt.append((pc + 4, (False, frozenset(hold - VOL), d, fr, slots, frozenset(x for x in ptrs if x[0] not in VOL))))
            for p, s2 in nxt:
                if p not in seen and p not in fallset:
                    return {"error": f"path reaches unvisited 0x{p:08X}"}
                work.append((p, s2))
            continue
        if br:
            k, t, link, cond = br
            if k == "blr":
                if not (lr and d == 0):
                    return {"error": f"return at 0x{pc:08X} without the original LR / balanced stack"}
                if cond:
                    nxt.append((pc + 4, s))
            elif k == "bctr" and link:
                nxt.append((pc + 4, (False, frozenset(hold - VOL), d, fr, slots, frozenset(x for x in ptrs if x[0] not in VOL))))
            elif k == "bctr":
                for x in jts[pc]["targets"]:
                    nxt.append((x, s))
            else:
                inside = a <= t < end and t in seen
                if link:
                    s2 = (False, frozenset(hold - VOL), d, fr, slots, frozenset(x for x in ptrs if x[0] not in VOL))
                    if not (t in NORET and not cond):
                        nxt.append((pc + 4, s2))
                elif not inside:
                    if not (lr and d == 0):
                        return {"error": f"jump out at 0x{pc:08X} without the original LR / balanced stack"}
                    if cond:
                        nxt.append((pc + 4, s))
                else:
                    nxt.append((t, s))
                    if cond:
                        nxt.append((pc + 4, s))
        else:
            wr = writes(w)
            h, dd, ff, sl, l2 = set(hold), d, fr, set(slots), lr
            pm = dict(ptrs)
            pv = None                                     # new (reg, delta) produced by this instruction
            mr_src = RT(w) if (op == 31 and XO10(w) == 444 and RT(w) == RB(w) and not (w & 1)) else None   # mr rA,rS
            if op in (62, 58) and (w & 3) == 0 and RA(w) in pm and RA(w) != 1 and op == 62:   # std rS,d(rP) via frame pointer
                addr = pm[RA(w)] + s16(w & 0xFFFC)
                if ff and addr in (ff[1:] + (dd,)):
                    return {"error": f"store over the back chain at 0x{pc:08X}"}
                (sl.add if RT(w) in hold else sl.discard)(addr)
            elif op == 36 and RA(w) in pm and RA(w) != 1:  # stw rS,d(rP)
                addr = pm[RA(w)] + s16(w & 0xFFFF)
                if ff and addr in (ff[1:] + (dd,)):
                    return {"error": f"store over the back chain at 0x{pc:08X}"}
                (sl.add if RT(w) in hold else sl.discard)(addr)
            if mr_src is not None and RA(w) == 1:          # mr r1,rP: exact restore to a known frame only
                if mr_src not in pm:
                    return {"error": f"unsupported write to r1 at 0x{pc:08X}"}
                v = pm[mr_src]
                if v != dd:
                    if v == 0 and not ff:
                        pass
                    elif v in ff:
                        ff = ff[:ff.index(v)]
                    else:
                        return {"error": f"r1 set to an unknown frame at 0x{pc:08X}"}
                dd = v; wr = {1}
                nxt.append((pc + 4, (l2, frozenset(h), dd, ff, frozenset(sl), frozenset((k, x) for k, x in pm.items()))))
                for p_, s2_ in nxt:
                    if p_ not in seen and p_ not in fallset:
                        return {"error": f"path reaches unvisited 0x{p_:08X}"}
                    work.append((p_, s2_))
                continue
            if mr_src == 1 and RA(w) != 1:
                pv = (RA(w), dd)
            elif op == 14 and RA(w) == 1 and RT(w) != 1:
                pv = (RT(w), dd + s16(w & 0xFFFF))
            elif op in (58, 32) and RA(w) == 1 and RT(w) != 1 and (w & 0xFFFF) == 0 and ff and (op == 32 or (w & 3) == 0):
                pv = (RT(w), ff[-1])                      # back chain
            elif op in (58, 32) and RA(w) in pm and RA(w) != 1 and RT(w) != RA(w) and (op == 32 or (w & 3) == 0):
                addr = pm[RA(w)] + s16(w & (0xFFFC if op == 58 else 0xFFFF))
                (h.add if addr in slots else h.discard)(RT(w))
                wr = {RT(w)}
                for x_ in wr:
                    pm.pop(x_, None)
                nxt.append((pc + 4, (l2, frozenset(h), dd, ff, frozenset(sl), frozenset(pm.items()))))
                for p_, s2_ in nxt:
                    if p_ not in seen and p_ not in fallset:
                        return {"error": f"path reaches unvisited 0x{p_:08X}"}
                    work.append((p_, s2_))
                continue
            if (w & 0xFC1FFFFF) == 0x7C0802A6:            # mflr rX
                x = RT(w)
                (h.add if lr else h.discard)(x)
                wr = set()
            elif (w & 0xFC1FFFFF) == 0x7C0803A6:          # mtlr rX
                l2 = RT(w) in hold
            elif op == 62 and RA(w) == 1 and (w & 3) in (0, 1):     # std / stdu rS,d(r1)
                off = s16(w & 0xFFFC)
                if (w & 3) == 1:
                    if RT(w) != 1:
                        return {"error": f"stdu with r1 base but not r1 at 0x{pc:08X}"}
                    ff = ff + (dd,); dd = dd + off; wr = set()
                else:
                    if ff and (dd + off) in (ff[1:] + (dd,)):
                        return {"error": f"store over the back chain at 0x{pc:08X}"}
                    (sl.add if RT(w) in hold else sl.discard)(dd + off)
            elif op in (36, 37) and RA(w) == 1:             # stw / stwu rS,d(r1)
                off = s16(w & 0xFFFF)
                if op == 37:
                    if RT(w) != 1:
                        return {"error": f"stwu with r1 base but not r1 at 0x{pc:08X}"}
                    ff = ff + (dd,); dd = dd + off; wr = set()
                else:
                    if ff and (dd + off) in (ff[1:] + (dd,)):
                        return {"error": f"store over the back chain at 0x{pc:08X}"}
                    (sl.add if RT(w) in hold else sl.discard)(dd + off)
            elif op == 14 and RT(w) == 1 and RA(w) == 1:   # addi r1,r1,N
                dd = dd + s16(w & 0xFFFF)
                if dd == (ff[-1] if ff else 0) and ff:
                    ff = ff[:-1]
                wr = set()
            elif op in (58, 32) and RT(w) == 1 and RA(w) == 1 and (w & 0xFFFF) == 0 and ff:   # ld/lwz r1,0(r1)
                dd = ff[-1]; ff = ff[:-1]; wr = set()
            elif op in (58, 32) and RA(w) == 1 and RT(w) != 1 and (op == 32 or (w & 3) == 0):
                off = s16(w & (0xFFFC if op == 58 else 0xFFFF))
                (h.add if (dd + off) in slots else h.discard)(RT(w))
                wr = set()
            if wr and 1 in wr:
                return {"error": f"unsupported write to r1 at 0x{pc:08X}"}
            for x in (wr or ()):
                h.discard(x)
            for x in (writes(w) or ()):
                if x != 1:
                    pm.pop(x, None)
            if pv is not None:
                pm[pv[0]] = pv[1]
            if op == 31 and XO10(w) == 467 and fld(w, 11, 20) == 0x100:   # mtspr LR alt encoding guard
                l2 = RT(w) in hold
            nxt.append((pc + 4, (l2, frozenset(h), dd, ff, frozenset(sl), frozenset(pm.items()))))
        for p, s2 in nxt:
            if p not in seen and p not in fallset:
                return {"error": f"path reaches unvisited 0x{p:08X}"}
            work.append((p, s2))
    return {"start": a, "end": end, "words": len(seen), "calls": sorted(calls), "tails": sorted(tails),
            "out": sorted(calls | tails), "backedges": backedges, "jts": list(jts.values()),
            "cases": sum(j["n"] for j in jts.values()), "states": steps, "icalls": icalls, "selfcalls": selfcalls, "sc": scs, "tocswaps": tocswaps, "tocswaps2": tocswaps2,
            "noret_calls": noret_calls, "fallnoret": fallnoret, "nblr": nblr, "dead": sorted(deadok),
            "jt_gen": sum(1 for j in jts.values() if j.get("gen"))}


# --- JT side patch (2026-12-11): fall back to tables that Ghidra recovered AND our own reader re-derived (verify_tables.py) ---
import json as _json, os as _os
_VT = {}
_hd = _os.path.dirname(_os.path.abspath(__file__))
import sys as _sys
if _hd not in _sys.path:
    _sys.path.insert(0, _hd)
import og_paths as _ogp   # portable: path comes from game_config.toml [hub_tools].verified_tables ("" = none for this game)
_vp = _ogp.verified_tables()
if _os.path.exists(_vp):
    for _k, _v in _json.load(open(_vp)).items():
        _VT[int(_k, 16)] = _v
_jt_exact = jump_table
def jump_table(ws_at, pc, read32, toc):
    j = _jt_exact(ws_at, pc, read32, toc)
    if isinstance(j, str) and pc in _VT:
        v = _VT[pc]
        # words must still be readable inside the caller's body window and table words unchanged
        if all(ws_at(pc - 4 * k) is not None for k in range((pc - v["bound_pc"]) // 4 + 1)):
            if [ (v["base"] + (lambda e: e - (1 << 32) if e & 0x80000000 else e)(read32(t))) & 0xFFFFFFFF for t in v["table_words"]] == v["targets"]:
                return {k: v[k] for k in ("bound_pc", "guarded_from", "bctr", "base", "n", "targets", "table_words")}
    return j


# --- push2 (2026-12-13): generalized bounded jump table ---
def _safe_between(x):
    op = OP(x)
    if op in (14, 15, 24, 25, 32, 34, 40, 42, 48, 50, 36, 38, 44, 52, 54):
        return True
    if op in (58, 62):
        return (x & 3) in (0, 2) if op == 58 else (x & 3) == 0
    if op in (21, 30):
        return (x & 1) == 0
    if op == 31:
        return (x & 1) == 0 and XO10(x) in (444, 266, 40, 23, 21, 151, 149, 986, 954, 922, 10, 138, 8)
    return False


def jump_table_gen(ws_at, pc, read32, toc):
    w = [ws_at(pc - 4 * k) for k in range(5)]
    if None in w:
        return "jtg: words not readable"
    if (w[1] & 0xFC1FFFFF) != 0x7C0903A6:
        return "jtg: no mtctr before bctr"
    rx = RT(w[1])
    if not (OP(w[2]) == 31 and XO10(w[2]) & 0x1FF == 266 and RT(w[2]) == rx):
        return "jtg: no add"
    ra_, rb_ = RA(w[2]), RB(w[2])
    if not (OP(w[3]) == 31 and XO10(w[3]) == 986):
        return "jtg: no extsw"
    re2, re = RA(w[3]), RT(w[3])
    if re2 == ra_: rt = rb_
    elif re2 == rb_: rt = ra_
    else: return "jtg: add does not use extsw"
    if not (OP(w[4]) == 31 and XO10(w[4]) == 23 and RT(w[4]) == re and rt in (RA(w[4]), RB(w[4]))):
        return "jtg: no lwzx"
    rs = RB(w[4]) if RA(w[4]) == rt else RA(w[4])
    if rs == rt or rt == 2:
        return "jtg: reg reuse"
    lw = sh = ri = None; mask8 = False; mbv = 0; ng = None; bcp = crf = None; cmpp = rc = n = None; defp = None
    k = 5
    while k < 60:
        p = pc - 4 * k; x = ws_at(p)
        if x is None:
            return "jtg: sequence leaves body"
        k += 1
        if lw is None or sh is None:
            if branch(x, p):
                return "jtg: branch before index/base found"
            if lw is None and OP(x) == 32 and RA(x) == 2 and RT(x) == rt:
                lw = x; lwp = p; continue
            if sh is None and OP(x) == 21 and RA(x) == rs and fld(x, 16, 20) == 2 and fld(x, 21, 25) in (GEN_MB if ALLOW_JTMASK else (0, 22)) and fld(x, 26, 30) == 29 and not (x & 1):
                sh = p; ri = RT(x); mask8 = fld(x, 21, 25) == 22; mbv = fld(x, 21, 25); continue
            if sh is None and OP(x) == 30 and RA(x) == rs and ((x >> 2) & 7) == 2 and (((x >> 11) & 31) | (((x >> 1) & 1) << 5)) == 2 \
                    and ((((x >> 6) & 31) | (((x >> 5) & 1) << 5))) == 30 and not (x & 1):
                sh = p; ri = RT(x); continue
            wr = writes(x)
            if wr is None or (rt in wr and lw is None) or (rs in wr and sh is None) or not _safe_between(x):
                return "jtg: unsafe instruction inside the table sequence"
            if ri is not None and ri in wr:
                return "jtg: index rewritten"
            continue
        if ri == 2 or (ri == rt and not (sh < lwp)):
            return "jtg: index reg reuse"
        wr = writes(x)
        if bcp is None:
            bk = branch(x, p)
            if bk:
                if bk[0] in ("b", "blr") and not bk[2] and fld(x, 6, 10) in (12, 13) and fld(x, 11, 15) % 4 == 1:
                    bcp = p; crf = fld(x, 11, 15) // 4; continue
                if ALLOW_JTNG and bk[0] == "b" and bk[2] and not bk[3] and bk[1] in NORET:
                    y = ws_at(p - 4)
                    by = branch(y, p - 4) if y is not None else None
                    if by and by[0] == "b" and not by[2] and by[3] and fld(y, 6, 10) in (4, 5, 6, 7) and fld(y, 11, 15) % 4 == 1 and by[1] == p + 4:
                        bcp = p - 4; crf = fld(y, 11, 15) // 4; ng = (p + 4, p - 4); k += 1; continue
                return "jtg: other branch before bound"
            if wr is None or ri in wr or not _safe_between(x):
                return "jtg: index written / unsafe before bound branch"
            continue
        if cmpp is None:
            if OP(x) == 10 and fld(x, 6, 8) == crf and fld(x, 10, 10) == 0:
                cmpp = p; rc = RA(x); n = x & 0xFFFF
                if rc == ri:
                    break
                continue
            if branch(x, p) or wr is None or ri in wr or not _safe_between(x):
                return "jtg: unsafe between compare and bound branch"
            continue
        if OP(x) == 21 and RA(x) == rc and RT(x) == ri and fld(x, 16, 20) == 0 and fld(x, 21, 25) == 24 and fld(x, 26, 30) == 31 and not (x & 1):
            defp = p; break
        if branch(x, p) or wr is None or ri in wr or rc in wr or not _safe_between(x):
            return "jtg: unsafe between clrlwi and compare"
    else:
        return "jtg: bound not found"
    if cmpp is None:
        return "jtg: no cmplwi"
    # re-check the stretch cmp..bctr for writes to rc when rc != ri
    if rc != ri:
        if defp is None or not mask8:
            return "jtg: compare register not the 8-bit index"
        for p in range(cmpp + 4, sh, 4):
            w_ = writes(ws_at(p))
            if w_ is None or rc in w_:
                return "jtg: compare register rewritten"
    elif mask8 and n > 255:
        return "jtg: 8-bit index with bound > 255"
    if mbv not in (0, 22):
        if rc != ri or n + 1 > (1 << (30 - mbv)):
            return "jtg: masked index shift with bound larger than the mask"
    if toc is None:
        return "jtg: unknown TOC"
    base = read32((toc + s16(lw & 0xFFFF)) & 0xFFFFFFFF)
    if base is None:
        return "jtg: TOC entry not readable"
    if n + 1 > 4096:
        return "jtg: table too large"
    tg = []
    for k in range(n + 1):
        e = read32(base + 4 * k)
        if e is None:
            return "jtg: table not readable"
        tg.append((base + s32(e)) & 0xFFFFFFFF)
    g0 = (defp if defp is not None else cmpp) + 4
    return {"bound_pc": cmpp, "guarded_from": g0, "bctr": pc, "base": base, "n": n + 1, "targets": tg,
            "table_words": [base + 4 * k for k in range(n + 1)], "gen": True, "mask_mb": mbv,
            "ng_land": ng[0] if ng else None, "ng_src": ng[1] if ng else None}


_jt_prev = jump_table
def jump_table(ws_at, pc, read32, toc):
    j = _jt_prev(ws_at, pc, read32, toc)
    if isinstance(j, str) and ALLOW_JTGEN:
        g = jump_table_gen(ws_at, pc, read32, toc)
        if not isinstance(g, str):
            return g
        return j + " | " + g
    return j


# --- push3 (2026-12-13): P3_WIDE = sound widening of the "harmless instruction" set between bound check and bctr ---
# An instruction may sit between cmplwi and the bound branch / bctr when it cannot change the outcome: it is not a branch,
# trap, sc or CR writer (no record forms, no cmp, no mtcrf/stwcx./stdcx., no FP), its GPR writes are known, and the
# caller still rejects any write to the index / compare / table registers.
_WIDE = [False]
_safe_old = _safe_between
def _safe_new(x):
    op = OP(x)
    if op in (7, 8, 12, 13, 14, 15, 24, 25, 26, 27) or 32 <= op <= 55 and op not in (46, 47):
        return writes(x) is not None
    if op in (20, 21, 23, 30):
        return (x & 1) == 0
    if op == 58:
        return (x & 3) in (0, 1, 2)
    if op == 62:
        return (x & 3) in (0, 1)
    if op == 31:
        xo = XO10(x)
        return (x & 1) == 0 and xo not in (0, 32, 4, 68, 144, 146, 150, 214, 467, 339, 512, 19, 83) and writes(x) is not None
    return False
def _safe_between(x):
    if _safe_old(x):
        return True
    if ALLOW_WIDE and _safe_new(x):
        _WIDE[0] = True
        return True
    return False
_jt_p2 = jump_table
def jump_table(ws_at, pc, read32, toc):
    _WIDE[0] = False
    j = _jt_p2(ws_at, pc, read32, toc)
    if isinstance(j, dict) and _WIDE[0]:
        j = dict(j); j["wide"] = True
    return j
_analyse_p2 = analyse
def analyse(a, read32, limit_end, toc, max_steps=400000):
    r = _analyse_p2(a, read32, limit_end, toc, max_steps)
    if "error" in r:
        return r
    for j in r["jts"]:
        L = j.get("ng_land")
        if L is None:
            continue
        # the landing point after the no-return call may only be entered from its own guard branch
        src = []
        for p in range(a, limit_end, 4):
            w = read32(p)
            b_ = branch(w, p) if w is not None else None
            if b_ and b_[0] == "b" and not b_[2] and b_[1] == L:
                src.append(p)
        if src != [j["ng_src"]] or any(L in jj["targets"] for jj in r["jts"]):
            return {"error": f"jtng: landing 0x{L:08X} reached from {len(src)} branches"}
    return r
