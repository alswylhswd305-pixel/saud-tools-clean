# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Direct call-target scanner: bl (opcode 18, LK=1), clean room.

I-form branch: bits 0-5 = 18, bits 6-29 = LI (24 bits, the signed word offset >> 2), bit 30 = AA, bit 31 = LK.
Target = sign_extend(LI << 2) + (0 if AA else PC). Only LK=1 (bl / bla, a call that sets LR) gives a function start;
plain b (LK=0) is a jump inside or between functions and is ignored. Targets must be 4-byte aligned and executable."""


def sign26(x):
    x &= 0x03FFFFFC
    return x - 0x04000000 if x & 0x02000000 else x


def bl_target(w, pc):
    if (w >> 26) != 18 or not (w & 1):
        return None
    off = sign26(w & 0x03FFFFFC)
    return (off if (w & 2) else pc + off) & 0xFFFFFFFFFFFFFFFF


def scan_bl_targets(words, base, is_exec):
    """-> {target: [call sites]}"""
    out = {}
    for i, w in enumerate(words):
        if (w >> 26) == 18 and (w & 1):
            t = bl_target(w, base + 4 * i)
            if t is not None and (t & 3) == 0 and is_exec(t):
                out.setdefault(t, []).append(base + 4 * i)
    return out
