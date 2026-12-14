# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PowerPC word helpers (own code, taken from Saud's overnight_cfg.py so the forge has no outside imports)."""

BLR, BCTR, BCTRL, NOP, TRAP = 0x4E800020, 0x4E800420, 0x4E800421, 0x60000000, 0x7FE00008


def s16(x):
    return x - 0x10000 if x & 0x8000 else x


def s32(x):
    return x - 0x100000000 if x & 0x80000000 else x


def fld(w, hi, lo):  # IBM bit numbering hi..lo (0 = msb)
    return (w >> (31 - lo)) & ((1 << (lo - hi + 1)) - 1)


def RT(w): return fld(w, 6, 10)
def RA(w): return fld(w, 11, 15)
def RB(w): return fld(w, 16, 20)
def OP(w): return w >> 26
def XO10(w): return (w >> 1) & 0x3FF


ST31 = {151, 183, 215, 247, 407, 439, 149, 181, 662, 918, 150, 214, 663, 695, 727, 759, 983, 231, 487, 135, 167, 199}
ST31_UPD = {183, 247, 439, 181, 695, 759}
NOWRITE31 = {0, 32, 278, 54, 86, 1014, 982, 246, 598, 854, 4, 68, 467, 144, 146, 178, 103, 359, 7, 39, 71, 6, 38, 535, 599}
UPD31_LOAD_FP = {567, 631}
RA31 = {28, 60, 444, 412, 124, 316, 284, 476, 24, 536, 792, 824, 27, 539, 794, 26, 58, 954, 922, 986, 413 << 1, (413 << 1) | 1}
LOADUPD31 = {55, 119, 311, 375, 53, 373}
MULTI = {597, 533, 725, 661}


def writes(w):
    """GPRs written by w (conservative). None = multi-register form (caller rejects)."""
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
    """-> (kind, target, link, conditional); kind in b, blr, bctr; None if not a branch."""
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
