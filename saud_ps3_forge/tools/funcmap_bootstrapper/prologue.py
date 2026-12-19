# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Real PS3 PPC64 function-prologue scanner (clean room, from the public PowerPC instruction set).

64-bit PowerPC code saves the link register and builds its stack frame with 64-bit instructions:

  mflr  r0            0x7C0802A6   (mfspr r0, LR)
  std   r0, 16(r1)    0xF8010010   (ELFv1 linkage area: LR save slot at +16)
  std   r0, 8(r1)     0xF8010008   (alternate slot)
  stdu  r1, -N(r1)    0xF821xxxx   DS-form store with update, negative signed displacement

32-bit PowerPC prologues use stwu r1, -N(r1) (opcode 37) and stw r0, 4(r1) (opcode 36). Those are detected only so they
can be REJECTED as 64-bit function starts (they are reported as rejected_32bit and never become candidates).

Score (pattern strength), for a word at address A whose preceding word is not a fall-through predecessor
(a preceding bl / b / blr / bctr / unconditional branch ends the previous function):
  5  mflr r0 ; std r0, 16|8(r1) ; stdu r1, -N(r1)   (in any order within the first 4 words)
  4  mflr r0 ; stdu r1, -N(r1)   or   std r0, 16|8(r1) ; stdu r1, -N(r1)   or   mflr r0 ; std r0, 16|8(r1)
  3  stdu r1, -N(r1) alone, or mflr r0 at a boundary right after a terminator
"""

MFLR_R0 = 0x7C0802A6
STD_R0_16_R1 = 0xF8010010
STD_R0_8_R1 = 0xF8010008
BLR = 0x4E800020
BCTR = 0x4E800420


def is_stdu_r1_neg(w):
    if (w >> 26) != 62 or (w & 3) != 1:
        return False
    if ((w >> 21) & 31) != 1 or ((w >> 16) & 31) != 1:
        return False
    d = w & 0xFFFC
    return d >= 0x8000 and d != 0x8000 or d == 0x8000


def is_std_r0_slot(w):
    return w == STD_R0_16_R1 or w == STD_R0_8_R1


def is_stwu_r1_neg_32(w):
    return (w >> 26) == 37 and ((w >> 21) & 31) == 1 and ((w >> 16) & 31) == 1 and (w & 0x8000) != 0


def is_stw_r0_4_r1_32(w):
    return w == 0x90010004


def is_terminator(w):
    op = w >> 26
    if op == 18:                                   # b / ba / bl / bla
        return True
    if op == 19:
        xo = (w >> 1) & 0x3FF
        if xo in (16, 528) and ((w >> 21) & 31) == 20:   # blr / bctr (BO=20 always)
            return True
    if w == 0x44000002:                            # sc
        return True
    if op == 0 and w != 0:                         # trap / illegal word used as padding marker
        return False
    return False


def is_padding(w):
    return w == 0 or w == 0x60000000               # zero or nop


def scan_prologues(words, base):
    """words: sequence of 32-bit words starting at address base. -> (candidates, rejected_32bit)
    candidates: {addr: (score, pattern)}"""
    cands, rej = {}, []
    n = len(words)
    for i in range(n):
        w = words[i]
        prev = words[i - 1] if i > 0 else None
        boundary = prev is None or is_terminator(prev) or is_padding(prev)
        stdu = is_stdu_r1_neg(w)
        mflr = w == MFLR_R0
        slot = is_std_r0_slot(w)
        if not (stdu or mflr or slot):
            if is_stwu_r1_neg_32(w) or is_stw_r0_4_r1_32(w):
                rej.append(base + 4 * i)
            continue
        window = []
        for j in range(i, min(n, i + 4)):          # never look past the end of this function
            if j > i and is_terminator(words[j - 1]):
                break
            window.append(words[j])
        prevw = [words[j] for j in range(max(0, i - 3), i)]
        has_mflr = any(x == MFLR_R0 for x in window)
        has_slot = any(is_std_r0_slot(x) for x in window)
        has_stdu = any(is_stdu_r1_neg(x) for x in window)
        # the start is the first prologue word: skip if an earlier prologue word right before belongs to the same group
        if prevw and (prevw[-1] == MFLR_R0 or is_std_r0_slot(prevw[-1])) and not boundary:
            continue
        if has_mflr and has_slot and has_stdu:
            score, pat = 5, "mflr r0 + std r0,slot(r1) + stdu r1,-N(r1)"
        elif has_stdu and (has_mflr or has_slot):
            score, pat = 4, "stdu r1,-N(r1) with mflr/std"
        elif has_mflr and has_slot and (mflr or boundary):
            score, pat = 4, "mflr r0 + std r0,slot(r1) (no frame update)"
        elif stdu and boundary:
            score, pat = 3, "stdu r1,-N(r1) at boundary"
        elif mflr and boundary:
            score, pat = 3, "mflr r0 at boundary"
        else:
            continue
        if not boundary and score < 5:
            continue
        cands[base + 4 * i] = (score, pat)
    return cands, rej
