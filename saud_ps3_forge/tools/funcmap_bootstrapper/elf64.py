# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure-Python big-endian ELF64 reader for PS3 PPU executables (clean room, standard library only).

Written from the public ELF specification (System V gABI, ELF64 structures) and the public 64-bit PowerPC ELF ABI
(EM_PPC64 = 21, ELFOSABI 0x66 used by PS3 files). Supports files WITH section headers (named sections .text, .opd,
.symtab, .rodata, ...) and stripped files WITHOUT section headers (only program headers / PT_LOAD segments), which is
common for retail EBOOT.elf images.

Nothing is written; the file is read once into memory."""
import bisect
import hashlib
import struct
from array import array

EM_PPC64 = 21
PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4
SHT_SYMTAB, SHT_STRTAB, SHT_DYNSYM = 2, 3, 11
SHF_ALLOC, SHF_EXECINSTR = 2, 4
STT_FUNC = 2


class ElfError(ValueError):
    pass


class Section:
    __slots__ = ("index", "name", "type", "flags", "addr", "offset", "size", "link", "info", "addralign", "entsize")

    def __init__(self, index, name, type_, flags, addr, offset, size, link, info, addralign, entsize):
        (self.index, self.name, self.type, self.flags, self.addr, self.offset, self.size, self.link, self.info,
         self.addralign, self.entsize) = index, name, type_, flags, addr, offset, size, link, info, addralign, entsize

    def __repr__(self):
        return "<Section %s addr=0x%X size=0x%X>" % (self.name, self.addr, self.size)


class Segment:
    __slots__ = ("type", "flags", "offset", "vaddr", "filesz", "memsz")

    def __init__(self, type_, flags, offset, vaddr, filesz, memsz):
        self.type, self.flags, self.offset, self.vaddr, self.filesz, self.memsz = type_, flags, offset, vaddr, filesz, memsz

    @property
    def executable(self):
        return bool(self.flags & PF_X)


class Elf64BE:
    def __init__(self, path=None, data=None):
        if data is None:
            with open(path, "rb") as f:
                data = f.read()
        self.path = path
        b = self.b = bytes(data)
        if len(b) < 64 or b[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        if b[4] != 2:
            raise ElfError("not ELF64 (EI_CLASS=%d)" % b[4])
        if b[5] != 2:
            raise ElfError("not big-endian (EI_DATA=%d); PS3 PPU ELFs are ELFDATA2MSB" % b[5])
        (self.type, self.machine, _ver, self.entry, phoff, shoff, self.flags, _ehsize, phentsize, phnum,
         shentsize, shnum, shstrndx) = struct.unpack_from(">HHIQQQIHHHHHH", b, 16)
        if self.machine != EM_PPC64:
            raise ElfError("not EM_PPC64 (e_machine=%d)" % self.machine)
        self.segments = []
        for i in range(phnum):
            o = phoff + i * (phentsize or 56)
            if o + 56 > len(b):
                break
            t, fl, off, va, _pa, fs, ms, _al = struct.unpack_from(">IIQQQQQQ", b, o)
            self.segments.append(Segment(t, fl, off, va, fs, ms))
        self.loads = sorted([s for s in self.segments if s.type == PT_LOAD and s.filesz], key=lambda s: s.vaddr)
        self._load_starts = [s.vaddr for s in self.loads]
        self.sections = []
        if shoff and shnum and shoff + (shentsize or 64) * shnum <= len(b):
            raw = []
            for i in range(shnum):
                o = shoff + i * (shentsize or 64)
                raw.append(struct.unpack_from(">IIQQQQIIQQ", b, o))
            shstr = b""
            if shstrndx < shnum:
                r = raw[shstrndx]
                shstr = b[r[4]:r[4] + r[5]]
            for i, (nm, ty, fl, ad, off, sz, lk, inf, al, es) in enumerate(raw):
                name = ""
                if nm < len(shstr):
                    e = shstr.find(b"\0", nm)
                    name = shstr[nm:e if e >= 0 else len(shstr)].decode("latin1")
                self.sections.append(Section(i, name, ty, fl, ad, off, sz, lk, inf, al, es))

    # ---------------------------------------------------------------- basics
    def sha256(self):
        return hashlib.sha256(self.b).hexdigest()

    def section(self, name):
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def load_of(self, va):
        i = bisect.bisect_right(self._load_starts, va) - 1
        if i >= 0:
            s = self.loads[i]
            if s.vaddr <= va < s.vaddr + s.filesz:
                return s
        return None

    def is_exec(self, va):
        s = self.load_of(va)
        return bool(s and s.executable)

    def read(self, va, n):
        s = self.load_of(va)
        if not s or va + n > s.vaddr + s.filesz:
            return None
        o = s.offset + va - s.vaddr
        return self.b[o:o + n]

    def section_bytes(self, sec):
        return self.b[sec.offset:sec.offset + sec.size]

    def exec_ranges(self):
        """[(start, end)] of executable content: executable SHF_EXECINSTR sections if present, else executable PT_LOADs."""
        out = [(s.addr, s.addr + s.size) for s in self.sections
               if s.flags & SHF_EXECINSTR and s.flags & SHF_ALLOC and s.addr and s.size and s.type != 8]
        if not out:
            out = [(s.vaddr, s.vaddr + s.filesz) for s in self.loads if s.executable]
        return sorted(out)

    def words(self, start, end):
        """Big-endian 32-bit words of [start, end) from the loaded image as an array('I') (fast indexed access)."""
        s = self.load_of(start)
        if not s:
            return array("I")
        end = min(end, s.vaddr + s.filesz)
        n = max(0, (end - start) // 4)
        o = s.offset + start - s.vaddr
        a = array("I")
        a.frombytes(self.b[o:o + 4 * n])
        if struct.pack("=I", 1) == struct.pack("<I", 1):
            a.byteswap()
        return a

    # ---------------------------------------------------------------- symbols
    def symbols(self):
        """[{'name', 'value', 'size', 'type', 'shndx'}] from .symtab (and .dynsym if present)."""
        out = []
        for sec in self.sections:
            if sec.type not in (SHT_SYMTAB, SHT_DYNSYM) or not sec.size:
                continue
            strs = b""
            if sec.link < len(self.sections):
                strs = self.section_bytes(self.sections[sec.link])
            data = self.section_bytes(sec)
            entsize = sec.entsize or 24
            for o in range(0, len(data) - entsize + 1, entsize):
                nm, info, _other, shndx, val, sz = struct.unpack_from(">IBBHQQ", data, o)
                name = ""
                if nm < len(strs):
                    e = strs.find(b"\0", nm)
                    name = strs[nm:e if e >= 0 else len(strs)].decode("latin1")
                out.append({"name": name, "value": val, "size": sz, "type": info & 0xF, "bind": info >> 4,
                            "shndx": shndx, "table": sec.name})
        return out
