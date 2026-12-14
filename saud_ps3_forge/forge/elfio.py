# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Standalone read-only big-endian ELF64 reader for PS3 PPU executables (no outside imports)."""
import bisect, hashlib, struct


class Elf:
    def __init__(self, path=None, data=None):
        self.path = path
        if data is None:
            with open(path, "rb") as f:
                data = f.read()
        self.b = bytes(data)
        self.segs, self.ph, self.secs = [], [], []
        self.entry = 0
        if len(self.b) < 0x40 or self.b[:4] != b"\x7fELF":
            raise ValueError("not an ELF file")
        if self.b[4] != 2 or self.b[5] != 2:
            raise ValueError("not a big-endian ELF64 file")
        self.machine = struct.unpack(">H", self.b[0x12:0x14])[0]
        self.entry = struct.unpack(">Q", self.b[0x18:0x20])[0]
        phoff = struct.unpack(">Q", self.b[0x20:0x28])[0]
        phn = struct.unpack(">H", self.b[0x38:0x3A])[0]
        for i in range(phn):
            o = phoff + i * 56
            t, fl, off, va, pa, fs, ms, al = struct.unpack(">IIQQQQQQ", self.b[o:o + 56])
            self.ph.append((t, va, fs, off, fl, ms))
            if t == 1 and fs:
                self.segs.append((va, va + fs, off, fl))
        self.segs.sort()
        self._starts = [s[0] for s in self.segs]
        shoff = struct.unpack(">Q", self.b[0x28:0x30])[0]
        shn = struct.unpack(">H", self.b[0x3C:0x3E])[0]
        if shoff and shoff + 64 * shn <= len(self.b):
            for i in range(shn):
                nm, ty, fl, ad, off, sz, lk, inf, al, es = struct.unpack(">IIQQQQIIQQ", self.b[shoff + 64 * i:shoff + 64 * i + 64])
                if ad and sz and (fl & 2):
                    self.secs.append((ad, ad + sz, fl, i))

    def sha256(self):
        return hashlib.sha256(self.b).hexdigest()

    def seg_of(self, a):
        i = bisect.bisect_right(self._starts, a) - 1
        if i >= 0 and self.segs[i][0] <= a < self.segs[i][1]:
            return self.segs[i]
        return None

    def is_exec(self, a):
        s = self.seg_of(a)
        return bool(s and (s[3] & 1))

    def read(self, a, n):
        s = self.seg_of(a)
        if not s or a + n > s[1]:
            return None
        o = s[2] + a - s[0]
        return self.b[o:o + n]

    def u32(self, a):
        r = self.read(a, 4)
        return struct.unpack(">I", r)[0] if r else None

    def words(self, a, n):
        r = self.read(a, 4 * n)
        return list(struct.unpack(">%dI" % n, r)) if r and len(r) == 4 * n else None

    def cstr(self, a, n=200):
        out = bytearray()
        while len(out) < n:
            r = self.read(a + len(out), 1)
            if not r or r == b"\0":
                break
            out += r
        return out.decode("latin1")

    def printable_string(self, a, min_len=4):
        s = self.cstr(a)
        if len(s) >= min_len and all(32 <= ord(c) < 127 or c in "\t\n\r" for c in s):
            nxt = self.read(a + len(s), 1)
            if nxt == b"\0":
                return s
        return None

    def opd_entries(self, lo, hi):
        """code -> toc from 8-byte .opd descriptors in [lo, hi)."""
        out = {}
        for va in range(lo, hi, 8):
            w = self.words(va, 2)
            if w:
                out.setdefault(w[0], w[1])
        return out
