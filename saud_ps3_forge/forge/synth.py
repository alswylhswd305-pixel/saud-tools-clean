# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Invented-byte builders for tests and dry runs: a tiny big-endian PPU ELF64 and SPU ELF32, plus PowerPC / SPU word
encoders. Nothing here comes from a game, firmware or SDK; every byte is generated from the arguments."""
import struct


def be32(ws):
    return b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in ws)


def ppu_elf(segments, entry=None):
    """segments: [(vaddr, bytes, flags)] (flags: 5 = R+X code, 6 = R+W data) -> ELF64 big-endian bytes."""
    phoff, phn = 0x40, len(segments)
    off = phoff + 56 * phn
    off = (off + 0xF) & ~0xF
    ph, body = b"", b""
    cur = off
    for va, data, fl in segments:
        ph += struct.pack(">IIQQQQQQ", 1, fl, cur, va, va, len(data), len(data), 0x10)
        body += data
        pad = (-len(data)) % 0x10
        body += b"\0" * pad
        cur += len(data) + pad
    hdr = b"\x7fELF" + bytes([2, 2, 1, 0x66]) + b"\0" * 8
    hdr += struct.pack(">HHIQQQIHHHHHH", 2, 21, 1, entry if entry is not None else segments[0][0], phoff, 0, 0, 0x40, 56, phn, 64, 0, 0)
    return hdr + ph + b"\0" * (off - phoff - 56 * phn) + body


def spu_elf(words, vaddr=0):
    code = be32(words)
    hdr = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\0" * 8
    hdr += struct.pack(">HHIIIIIHHHHHH", 2, 23, 1, vaddr, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    ph = struct.pack(">IIIIIIII", 1, 84, vaddr, vaddr, len(code), len(code), 5, 0x80)
    return hdr + ph + code


# ---- PowerPC (PPU) encoders
def li(rt, v): return (14 << 26) | (rt << 21) | (v & 0xFFFF)
def lis(rt, v): return (15 << 26) | (rt << 21) | (v & 0xFFFF)
def addi(rt, ra, v): return (14 << 26) | (rt << 21) | (ra << 16) | (v & 0xFFFF)
def ori(ra, rs, v): return (24 << 26) | (rs << 21) | (ra << 16) | (v & 0xFFFF)
def ld(rt, d, ra): return (58 << 26) | (rt << 21) | (ra << 16) | (d & 0xFFFC)
def bl(frm, to): return (18 << 26) | ((to - frm) & 0x03FFFFFC) | 1
def b(frm, to): return (18 << 26) | ((to - frm) & 0x03FFFFFC)
BLR, SC, NOP = 0x4E800020, 0x44000002, 0x60000000


# ---- SPU encoders
def rdch(rt, ch): return (0x00D << 21) | ((ch & 0x7F) << 7) | (rt & 0x7F)
def rchcnt(rt, ch): return (0x00F << 21) | ((ch & 0x7F) << 7) | (rt & 0x7F)
def wrch(ch, rt): return (0x10D << 21) | ((ch & 0x7F) << 7) | (rt & 0x7F)
SPU_BI_LR = 0x35000000


class Asm:
    """Sequential PPU code at a base address with labels: a.at(name) records the current address."""
    def __init__(self, base):
        self.base, self.words, self.labels = base, [], {}

    @property
    def pc(self):
        return self.base + 4 * len(self.words)

    def at(self, name):
        self.labels[name] = self.pc
        return self.pc

    def emit(self, *ws):
        self.words += list(ws)
        return self

    def call(self, target):
        self.words.append(bl(self.pc, target))
        return self

    def pad_to(self, addr):
        while self.pc < addr:
            self.words.append(NOP)
        return self

    def bytes(self):
        return be32(self.words)
