# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P13 rule (pass 10; Claude, 2026-12-14 Asia/Kuwait). Original code. In-memory only: Saud's overnight_cfg5.py on
# disk is never changed. Loaded AFTER cfg_p12: it takes the P6+P7+P12 patched source text of Saud's core (cfg_p12._src),
# changes the one line that refuses a zero word, compiles it again and wraps pass 2 once more. Every other check of
# Saud's analyser and of P4..P12 runs unchanged on the result.
#
# P13_ILL0 (env P13_ILL0=1) the exact word 0x00000000 reached by a code path.
#   FACT: an instruction word of all zero bits is the PowerPC architecture's guaranteed-ILLEGAL instruction (primary
#   opcode 0 with every other bit 0; the architecture text "An instruction consisting entirely of binary 0s is
#   guaranteed always to be an illegal instruction", quoted in IBM's PowerPC 750GX user manual and on comp.arch; a Power
#   binutils maintainer (2024) states the same and notes it is written as `.long 0`). Executing it raises the
#   illegal-instruction program interrupt BEFORE it changes any register or memory. The local tools agree that it is no
#   instruction: capstone prints `.long 0x00000000`, Saud's reader 1 refuses it, the lifter writes
#   "/* TODO: .word 0x00000000 */" (a no-op) and runs on.
#   What happens after the interrupt is up to the system handler, outside the image. Two readings:
#     A  the handler does not come back to the next word (the thread stops): the path ends at the word;
#     B  the handler comes back to the next word with nothing changed (what the lifted copy does).
#   The rule analyses reading B: the word is a non-branch that stores nothing; Saud's writes() already treats an
#   unknown word as writing RT/RA (r0 unknown), which only removes facts. The paths of A are a prefix-closed subset of
#   the paths of B, so every per-path check (LR / stack on all path states, call sites == lifted 1:1, switches ==
#   table targets) that holds for B holds for A; the row keeps its blr reachable, so for its callers it counts as
#   RETURNING, which is the conservative side of every no-return fact (callers' code after the call is analysed too).
#   Interrupts that change program registers are outside the program here, as for every other instruction.
#   REVIEW: on hardware the usual handler outcome is A (the thread stops). On a path that reaches the word, the lifted
#   copy runs on where the PS3 stops. Rows with the word carry p13_ill0_review; new rows that rest on them carry
#   p13_ill0_dep_review (runner).
import os
import overnight_cfg5 as C5
import cfg_p6 as P6
import cfg_p12 as P12

ALLOW_ILL0 = os.environ.get("P13_ILL0", "0") == "1"
ILL0W = 0x00000000
STATS = {"ill0_rows": 0, "ill0_words": 0}

_Z_OLD = ('            if w is None or w == 0:\n'
          '                return {"error": f"unreadable/zero word at 0x{pc:08X}"}\n')
_Z_NEW = ('            if w is None or (w == 0 and not _P13_ILL0_ON[0]):\n'
          '                return {"error": f"unreadable/zero word at 0x{pc:08X}"}\n'
          '            if w == 0:                                    # P13_ILL0: illegal word, reading B (see cfg_p13)\n'
          '                _P13_ILL0_HIT.append(pc)\n')
_src = P12._src
assert _src.count(_Z_OLD) == 1, "P13: zero-word anchor not found exactly once"
_src = _src.replace(_Z_OLD, _Z_NEW)
PATCH_TEXT = {"ill0": {"old": _Z_OLD, "new": _Z_NEW}}

C5._P13_ILL0_ON = [ALLOW_ILL0]
C5._P13_ILL0_HIT = []
_ns = {}
exec(compile(_src, C5.__file__ + " [P6+P7+P12+P13 in-memory patch]", "exec"), C5.__dict__, _ns)
P6._core_patched = _ns["analyse"]          # P6's wrapper _core6 calls this name at call time
_PREV = C5._analyse_p2                     # cfg_p12._core12 (the pass-6..12 wrapper chain)
assert _PREV is P12._core12, "P13 must be loaded right after cfg_p12"


def _core13(a, read32, limit_end, toc, max_steps=400000):
    sv = list(C5._P13_ILL0_HIT)
    del C5._P13_ILL0_HIT[:]
    try:
        r = _PREV(a, read32, limit_end, toc, max_steps)
        hits = list(C5._P13_ILL0_HIT)
    finally:
        C5._P13_ILL0_HIT[:] = sv
    if "error" in r:
        return r
    if hits:
        inb = sorted({p for p in hits if a <= p < r["end"]})
        if inb:
            r["p13_ill0"] = ["0x%08X" % p for p in inb]
            STATS["ill0_rows"] += 1
            STATS["ill0_words"] += len(inb)
    return r


C5._analyse_p2 = _core13                 # Saud's analyse() wrapper looks _analyse_p2 up at call time
