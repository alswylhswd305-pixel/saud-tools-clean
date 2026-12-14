# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fast template handler for 8-byte stubs: they never need Ghidra. Output is a DRAFT description, never a green."""
from .ppcbits import BCTR, NOP, TRAP, OP, RT, XO10, branch


def classify(elf, a, size=8):
    if size != 8:
        return None
    w = elf.words(a, 2)
    if not w:
        return {"kind": "unreadable"}
    w1, w2 = w
    if (w1 & 0xFC1FFFFF) == 0x7C0903A6 and w2 == BCTR:  # mtctr rX ; bctr
        r = RT(w1)
        return {"kind": "ctr_dispatch", "reg": r, "draft_name": "dispatch_r%d_%08X" % (r, a),
                "c": "/* 8-byte indirect tail jump */\nvoid dispatch_%08X(void) {\n  goto *(void *)r%d;  /* mtctr r%d ; bctr */\n}\n" % (a, r, r)}
    br = branch(w1, a)
    if br and br[0] == "b" and not br[2] and not br[3] and w2 == NOP:
        t = br[1]
        return {"kind": "tail_branch", "target": "%08X" % t, "draft_name": "tail_%08X" % t,
                "c": "/* 8-byte tail branch */\nvoid tail_%08X(void) {\n  FUN_%08x();  /* b 0x%08X ; nop */\n}\n" % (t, t, t)}
    if br and br[0] == "b" and br[2] and not br[3] and w2 == NOP:  # bl target ; nop  (call, then falls into the next body)
        t = br[1]
        return {"kind": "call_fallthrough", "target": "%08X" % t, "draft_name": "callthru_%08X" % t,
                "c": "/* 8-byte call fragment: bl 0x%08X ; nop, then falls through to the next function */\nFUN_%08x();\n" % (t, t)}
    if w1 == NOP and w2 == NOP:
        return {"kind": "padding", "draft_name": "pad_%08X" % a, "c": "/* 8 bytes of nop padding */\n"}
    if w1 == TRAP:
        return {"kind": "trap_stub", "draft_name": "trap_%08X" % a, "c": "/* trap ; unreachable */\nvoid trap_%08X(void) { __builtin_trap(); }\n" % a}
    if OP(w1) == 18 or OP(w1) == 16:
        return {"kind": "other_branch"}
    return {"kind": "unknown", "words": ["%08X" % w1, "%08X" % w2]}


def scan(elf, rows):
    out, counts = {}, {}
    for r in rows:
        if r["size"] != 8:
            continue
        a = int(r["addr"], 16)
        v = classify(elf, a, 8)
        out[r["addr"]] = v
        counts[v["kind"]] = counts.get(v["kind"], 0) + 1
    return out, counts
