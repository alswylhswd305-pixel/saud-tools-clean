# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P5 proof rules - Claude side pass 2, 2026-12-13 (Asia/Kuwait). Original code, layered on cfg_p4 and Saud's
# overnight_cfg5 (side copies, unchanged). NEW rules: need Saud's review before any merge.
"""Pass-2 rules for the exact CFG analyser.

P5_VENEER_NORET  a TOC veneer row whose words are EXACTLY
                     std r2,40(r1) ; addis r2,r2,h ; addi r2,r2,l ; lis r11,H ; addi|ori r11,r11,L ; mtctr r11 ; bctr
                 (padding after it allowed) has exactly one path: an unconditional jump to T = (H<<16)+L.
                 So: veneer is no-return  <=>  T is no-return.  Used only to grow Saud's no-return set.
                 (Saud's analyser reads the bctr as a jump table whose target lies outside the body and stops.)

P5_UNION         a row P whose path leaves its body ("path leaves the map body" / "jump out ... without the original
                 LR") is analysed TOGETHER with the rows that follow it, C1..Ck (k <= 3, <= 0x2000 bytes), when
                   - each Ci starts exactly where the union so far ends (no gap),
                   - no Ci start is an OPD descriptor target,
                   - every direct b/bc/bl in the whole executable that targets any word of Ci comes from inside the
                     union [P, end(Ck)) (global branch scan) - so Ci is entered only from P's own code,
                   - Saud's analyser then passes on [P, end(Ck)) with no error (LR/stack on every path, padding tail ...).
                 The runner adds the lifted-C++ checks on the union: P's lifted body hands over to func_C1 (trampoline
                 or call), each Ci to Ci+1 when the path continues; call sites of all lifted bodies == ELF bytes of the
                 union 1:1; ctr switches == tables; lv2_syscall count == sc words.
                 Result: P is proven with body [P, end(Ck)) (p5_boundary_review).  The yellow rows Ci become
                 "p5_chunk_of_P" (green only when P is green; p5_boundary_review) - they are pieces of P, not functions.

P5_TRAMP         Saud's fall-into-no-return check looked for "func_X(ctx)" in the lifted body; the lifter writes a
                 fall-through as "g_trampoline_fn = (void(*)(void*))func_X; return;" (same ctx, same state). Both forms
                 are accepted (runner).

P5_JTSEQ         P4_JTLAND refused a landing L when the words right before L are not an unconditional end. When those
                 words are EXACTLY the table words of a jump table recognised at the bctr just before them (Saud's
                 readers or P4, same proof), and none of them is a branch target, they are data: execution cannot run
                 into L from above (bctr ends the flow, the table is never executed).
"""
import re
import overnight_cfg5 as C5
import cfg_p4 as P4

MAX_ROWS = 3
MAX_BYTES = 0x2000
UNION_ERR = re.compile(r"^(path leaves the map body at|jump out at) ")
STATS = {"union_ok": 0, "union_fail": {}, "jtseq_ok": 0, "jtseq_fail": 0}
BCTR = 0x4E800420
_CTX = {"read32": None, "toc": None, "depth": 0}
_jump_table_p4 = P4.jump_table
_fall_in_p4 = P4._fall_in


def jump_table(ws_at, pc, read32, toc):
    """P4 reader chain, remembering read32/toc so P5_JTSEQ can re-read the previous table."""
    old = (_CTX["read32"], _CTX["toc"])
    _CTX["read32"], _CTX["toc"] = read32, toc
    try:
        return _jump_table_p4(ws_at, pc, read32, toc)
    finally:
        _CTX["read32"], _CTX["toc"] = old


def _fall_in(ws_at, L, lo, loc):
    if not _fall_in_p4(ws_at, L, lo, loc):
        return False
    if _CTX["read32"] is None or _CTX["depth"] >= 3:
        return True
    for k in range(1, 258):                       # at most 256 table words between the bctr and L
        p = L - 4 * k
        if p < lo:
            break
        if ws_at(p) != BCTR:
            continue
        if any(P4._is_target(q, loc) for q in range(p + 4, L, 4)):
            break
        _CTX["depth"] += 1
        try:
            j = _jump_table_p4(ws_at, p, _CTX["read32"], _CTX["toc"])
        finally:
            _CTX["depth"] -= 1
        if isinstance(j, dict) and set(j.get("table_words", ())) == set(range(p + 4, L, 4)):
            STATS["jtseq_ok"] += 1
            return False
        break
    STATS["jtseq_fail"] += 1
    return True


P4._fall_in = _fall_in              # jt_land looks _fall_in up in cfg_p4 at call time
C5.jump_table = jump_table          # Saud's analyse() looks jump_table up in its module at call time


def _s16(x):
    return x - 0x10000 if x & 0x8000 else x


def veneer_target(read32, a, end):
    """Exact 7-word TOC veneer -> jump target, else None."""
    ws = [read32(a + 4 * i) for i in range((end - a) // 4)]
    if len(ws) < 7 or any(w is None for w in ws[:7]):
        return None
    if any(w not in (0x60000000, 0) for w in ws[7:]):
        return None
    w0, w1, w2, w3, w4, w5, w6 = ws[:7]
    if w0 != 0xF8410028 or w5 != 0x7D6903A6 or w6 != 0x4E800420:
        return None
    if (w1 >> 26) != 15 or ((w1 >> 21) & 31) != 2 or ((w1 >> 16) & 31) != 2:      # addis r2,r2,h
        return None
    if (w2 >> 26) != 14 or ((w2 >> 21) & 31) != 2 or ((w2 >> 16) & 31) != 2:      # addi r2,r2,l
        return None
    if (w3 >> 26) != 15 or ((w3 >> 21) & 31) != 11 or ((w3 >> 16) & 31) != 0:     # lis r11,H
        return None
    hi = (w3 & 0xFFFF) << 16
    if (w4 >> 26) == 14 and ((w4 >> 21) & 31) == 11 and ((w4 >> 16) & 31) == 11:  # addi r11,r11,L
        t = (hi + _s16(w4 & 0xFFFF)) & 0xFFFFFFFF
    elif (w4 >> 26) == 24 and ((w4 >> 21) & 31) == 11 and ((w4 >> 16) & 31) == 11:  # ori r11,r11,L
        t = hi | (w4 & 0xFFFF)
    else:
        return None
    return t


def _fail(why):
    k = why.split(" at ")[0]
    STATS["union_fail"][k] = STATS["union_fail"].get(k, 0) + 1
    return why


def chunk_ok(c, ce, a, uend):
    """Every direct branch into [c, ce) comes from inside [a, uend); c is not an OPD target."""
    if c in P4.OPD_STARTS:
        return "chunk 0x%08X is an OPD descriptor target" % c
    for p in range(c, ce, 4):
        for s in P4.GBR.get(p, ()):
            if not (a <= s < uend):
                return "chunk word 0x%08X is a branch target from outside the union (0x%08X)" % (p, s)
    return None


def analyse_union(a, read32, lim, toc, rows_after, first_error):
    """rows_after: list of (start, end) of the rows that follow P in address order (first one should start at lim).
    Returns (result, [chunk starts]) or (None, why)."""
    if not UNION_ERR.match(first_error):
        return None, "not a leave/jump-out error"
    chunks, uend, err = [], lim, first_error
    for (c, ce) in rows_after[:MAX_ROWS]:
        if c != uend:
            return None, _fail("gap before next row 0x%08X" % c)
        if ce - a > MAX_BYTES + (lim - a):
            return None, _fail("union would exceed 0x%X bytes" % MAX_BYTES)
        chunks.append(c)
        uend = ce
        r = P4.analyse(a, read32, uend, toc)
        if "error" not in r:
            for k, c2 in enumerate(chunks):
                e2 = chunks[k + 1] if k + 1 < len(chunks) else uend
                w = chunk_ok(c2, e2, a, uend)
                if w:
                    return None, _fail(w)
            if r["end"] <= chunks[0]:
                return None, _fail("union not needed (reachable end before the first chunk)")
            STATS["union_ok"] += 1
            r["p5_union"] = list(chunks)
            r["p5_body_end"] = uend
            return r, chunks
        err = r["error"]
        if not UNION_ERR.match(err):
            return None, _fail("union analysis: " + err)
    return None, _fail("union still leaves after %d rows: %s" % (len(chunks), err))
