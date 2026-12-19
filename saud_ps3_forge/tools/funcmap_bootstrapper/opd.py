# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PS3 .opd (Official Procedure Descriptor) scanner, clean room.

Two descriptor layouts are recognised (public 64-bit PowerPC ELF ABI, ELFv1 function descriptors, and the compact
32-bit-field layout used by PS3 PPU binaries, whose addresses fit in 32 bits):

  * 24-byte ELFv1 descriptor: three big-endian u64 = (entry PC, TOC base, environment pointer)
  * 8-byte compact PS3 descriptor: two big-endian u32 = (entry PC, TOC base)

A descriptor is accepted only when the entry PC is 4-byte aligned and lies inside an executable range. When the file has
a section named .opd its layout is chosen from sh_entsize when that is 8 or 24, otherwise by scoring both layouts.
Without section headers (stripped retail EBOOT.elf) every non-executable PT_LOAD segment is scanned for the longest
plausible runs of descriptors, and runs are also anchored at the ELF entry point (on PS3 e_entry is the address of the
entry descriptor)."""
import struct

from .elf64 import PT_LOAD


def _exec_checker(exec_ranges, data_ranges=()):
    rs = sorted(exec_ranges)
    ds = sorted(data_ranges)

    def ok(pc):
        if pc & 3:
            return False
        for a, b in rs:
            if a <= pc < b:
                return True
        return False
    return ok


def decode_compact(data, off):
    return struct.unpack_from(">II", data, off)


def decode_elfv1(data, off):
    pc, toc, env = struct.unpack_from(">QQQ", data, off)
    return pc, toc, env


def scan_region(data, base_va, layout, is_exec, min_run=1, toc_ok=None):
    """Scan a byte region laid out at base_va. Returns (entries, runs) where entries = [(desc_va, pc, toc, env)]."""
    size = 8 if layout == "compact8" else 24
    n = len(data) // size
    good = []
    for i in range(n):
        off = i * size
        if layout == "compact8":
            pc, toc = decode_compact(data, off)
            env = 0
        else:
            pc, toc, env = decode_elfv1(data, off)
            if pc >> 32 or toc >> 32:
                good.append(None)
                continue
        ok = (pc & 3) == 0 and is_exec(pc) and (toc_ok is None or toc_ok(toc))
        good.append((base_va + off, pc, toc, env) if ok else None)
    entries, runs, cur = [], [], []
    for g in good + [None]:
        if g is not None:
            cur.append(g)
        else:
            if len(cur) >= min_run:
                runs.append((cur[0][0], cur[-1][0] + size, len(cur)))
                entries.extend(cur)
            cur = []
    return entries, runs


def _score(entries):
    # prefer more valid entries, then entries whose TOC looks like a data pointer (non-zero)
    return (len(entries), sum(1 for e in entries if e[2]))


def scan_opd(elf, min_run_stripped=3):
    """-> dict(layout, source, entries=[{opd, pc, toc, env}], runs=[(start, end, count)])"""
    is_exec = _exec_checker(elf.exec_ranges())
    data_ranges = [(s.addr, s.addr + s.size) for s in elf.sections
                   if s.addr and s.size and s.flags & 2 and not s.flags & 4] or \
                  [(s.vaddr, s.vaddr + s.memsz) for s in elf.loads if not s.executable]

    def toc_ok(toc):
        # the TOC base is a data address (or 0 for code that does not use r2); it is never inside code
        return not is_exec(toc)
    sec = elf.section(".opd")
    if sec is not None and sec.size:
        data = elf.section_bytes(sec)
        cands = {}
        for layout in ("compact8", "elfv1_24"):
            if (layout == "compact8" and sec.entsize == 24) or (layout == "elfv1_24" and sec.entsize == 8):
                continue
            cands[layout] = scan_region(data, sec.addr, layout, is_exec, toc_ok=toc_ok)
        if not cands:
            cands = {l: scan_region(data, sec.addr, l, is_exec, toc_ok=toc_ok) for l in ("compact8", "elfv1_24")}
        layout = max(cands, key=lambda l: _score(cands[l][0]))
        entries, runs = cands[layout]
        source = "section .opd"
    else:
        best = None
        for seg in elf.loads:
            if seg.executable:
                continue
            data = elf.b[seg.offset:seg.offset + seg.filesz]
            for layout in ("compact8", "elfv1_24"):
                entries, runs = scan_region(data, seg.vaddr, layout, is_exec, min_run=min_run_stripped, toc_ok=toc_ok)
                cand = (len(entries), layout, entries, runs)
                if best is None or cand[0] > best[0] or (cand[0] == best[0] and layout == "compact8" and best[1] != "compact8"
                                                          and cand[0] >= 0.9 * best[0] and best[0] > 0):
                    best = cand
        if best is None or not best[2]:
            entries, runs, layout = [], [], None
        else:
            _, layout, entries, runs = best
        source = "non-executable PT_LOAD scan (no .opd section)"
    out = [{"opd": d, "pc": pc, "toc": toc, "env": env} for (d, pc, toc, env) in entries]
    # entry descriptor: e_entry points at a descriptor on PS3
    entry_desc = None
    raw = elf.read(elf.entry, 8) if elf.entry else None
    if raw and len(raw) == 8:
        pc, toc = struct.unpack(">II", raw)
        if is_exec(pc):
            entry_desc = {"opd": elf.entry, "pc": pc, "toc": toc, "env": 0, "layout": "compact8"}
        else:
            raw24 = elf.read(elf.entry, 24)
            if raw24 and len(raw24) == 24:
                pc, toc, env = struct.unpack(">QQQ", raw24)
                if not (pc >> 32) and is_exec(pc):
                    entry_desc = {"opd": elf.entry, "pc": pc, "toc": toc, "env": env, "layout": "elfv1_24"}
    if entry_desc and not any(e["opd"] == entry_desc["opd"] for e in out):
        out.append({k: entry_desc[k] for k in ("opd", "pc", "toc", "env")})
        source += " + entry descriptor"
    out.sort(key=lambda e: e["opd"])
    return {"layout": layout, "source": source, "entries": out, "runs": runs,
            "entry_descriptor": entry_desc}
