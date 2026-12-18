# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Invented ELF + funcmap fixture for test_resolve_yellow (no game bytes)."""
import json, os, struct, sys
sys.path.insert(0, os.getcwd())
from forge import synth as S


def cmplwi(crf, ra, u):
    return (10 << 26) | (crf << 23) | (ra << 16) | (u & 0xFFFF)


def bc(bo, bi, frm, to):
    return (16 << 26) | (bo << 21) | (bi << 16) | ((to - frm) & 0xFFFC)


def bgt(crf, frm, to):
    return bc(12, crf * 4 + 1, frm, to)


def beq_fwd(frm, to):
    return bc(12, 2, frm, to)


def slwi(ra, rs, sh):
    return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | ((31 - sh) << 1)


def lwzx(rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (23 << 1)


def add(rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (266 << 1)


def mtctr(rs):
    return (31 << 26) | (rs << 21) | (9 << 16) | (467 << 1)


BCTR = 0x4E800420


def uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        done = (v == 0 and not b & 0x40) or (v == -1 and b & 0x40)
        out.append(b if done else b | 0x80)
        if done:
            return bytes(out)


def eh_frame(fdes):
    """fdes: [(pc, end, landing_pad or None)] -> (eh_frame bytes, lsda bytes at fixed layout)
    Layout: CIE at +0 ('zL', lsda enc pcrel? use absptr 0x03), FDEs follow. Returns (eh, lsdas dict offset->bytes)"""
    cie_body = struct.pack(">I", 0) + bytes([1]) + b"zLR\0" + uleb(1) + sleb(-4) + uleb(65) + uleb(3) + bytes([0x03, 0x03, 0x03])
    cie = struct.pack(">I", len(cie_body)) + cie_body
    out = bytearray(cie)
    lsdas = {}
    for pc, end, lp in fdes:
        fde_at = len(out)
        cid = fde_at + 4 - 0   # CIE at offset 0 of section
        lsda_placeholder = lp is not None
        body = struct.pack(">I", cid) + struct.pack(">I", pc) + struct.pack(">I", end - pc)
        if lsda_placeholder:
            body += uleb(4) + struct.pack(">I", 0xEEEE0000 | len(lsdas))   # patched by caller
            lsdas[len(lsdas)] = (fde_at, pc, lp)
        else:
            body += uleb(0)
        out += struct.pack(">I", len(body)) + body
    out += struct.pack(">I", 0)
    return bytes(out), lsdas


def lsda_for(pc, lp):
    """LSDA: lpstart omitted (0xFF), ttype omitted, cs encoding uleb128 (0x01); one site with landing pad lp."""
    site = uleb(0) + uleb(lp - pc) + uleb(lp - pc) + uleb(0)
    return bytes([0xFF, 0xFF, 0x01]) + uleb(len(site)) + site


def build(folder):
    os.makedirs(folder, exist_ok=True)
    a = S.Asm(0x10000)
    rows = []

    def row(addr, end, state, why="matched, not identified yet"):
        rows.append({"addr": "0x%08X" % addr, "end": "0x%08X" % end, "size": end - addr, "state": state, "why": why,
                     "name": "", "job": "", "rule": "", "evidence": "", "hint": "", "file": "", "line": 0,
                     "strings": [], "checks": []})

    # P: green parent 0x10000..0x10020 ; interior label 0x1000C reached by beq from 0x10004
    a.pad_to(0x10000)
    a.emit(S.li(3, 1), beq_fwd(0x10004, 0x1000C), S.li(3, 2), S.li(3, 3), S.li(3, 4), S.li(3, 5), S.BLR, S.NOP)
    row(0x10000, 0x10020, "green")
    row(0x1000C, 0x10020, "yellow")
    # negative interior: 0x1004C inside parent 0x10040 but called by bl from 0x10100
    a.pad_to(0x10040)
    a.emit(S.li(3, 1), S.li(3, 2), S.li(3, 3), S.li(3, 4), S.li(3, 5), S.BLR, S.NOP, S.NOP)
    row(0x10040, 0x10060, "green")
    row(0x1004C, 0x10060, "yellow")
    # caller
    a.pad_to(0x10100)
    a.emit(S.bl(0x10100, 0x1004C), S.BLR)
    row(0x10100, 0x10108, "green")

    # jump table with bounds: 0x10200
    a.pad_to(0x10200)
    a.emit(cmplwi(0, 3, 3), bgt(0, 0x10204, 0x1023C), S.lis(4, 2), S.addi(4, 4, 0), slwi(5, 3, 2), lwzx(6, 4, 5),
           add(6, 4, 6), mtctr(6), BCTR)
    a.emit(S.li(3, 10), S.BLR, S.li(3, 20), S.BLR, S.li(3, 30), S.BLR, S.li(3, 40), S.BLR)
    row(0x10200, a.pc, "yellow", "computed_jump: guard not confirmed by the proof")
    # jump table without bounds: 0x10300
    a.pad_to(0x10300)
    a.emit(S.lis(4, 2), S.addi(4, 4, 0x40), slwi(5, 3, 2), lwzx(6, 4, 5), add(6, 4, 6), mtctr(6), BCTR)
    a.emit(S.li(3, 10), S.BLR, S.li(3, 20), S.BLR, S.li(3, 30), S.BLR, S.li(3, 40), S.BLR)
    row(0x10300, a.pc, "yellow", "computed_jump: guard not confirmed by the proof")

    # unknown callers: 0x10400 referenced by an OPD descriptor and a data pointer
    a.pad_to(0x10400)
    a.emit(S.li(3, 7), S.BLR)
    row(0x10400, 0x10408, "yellow", "start_check: no direct b/bl and no OPD descriptor points at this start")
    # unknown callers negative: 0x10420 nothing references it
    a.pad_to(0x10420)
    a.emit(S.li(3, 8), S.BLR)
    row(0x10420, 0x10428, "yellow", "start_check: no direct b/bl and no OPD descriptor points at this start")

    # EH landing pad row 0x10510 inside FDE function 0x10500 (yellow parent)
    a.pad_to(0x10500)
    a.emit(S.li(3, 1), S.bl(0x10504, 0x10100), S.li(3, 2), S.BLR, S.li(3, 9), S.BLR, S.NOP, S.NOP)
    row(0x10500, 0x10520, "yellow")
    row(0x10510, 0x10520, "yellow")

    # padding rows
    a.pad_to(0x10600)
    a.emit(S.NOP, S.NOP)
    row(0x10600, 0x10608, "yellow")
    a.pad_to(0x10610)
    a.emit(0, 0)
    row(0x10610, 0x10618, "yellow")
    # referenced nop row (negative): branch target
    a.pad_to(0x10620)
    a.emit(S.NOP, S.NOP)
    row(0x10620, 0x10628, "yellow")
    # red row: zero word inside code that is called
    a.pad_to(0x10700)
    a.emit(S.li(3, 1), 0, S.BLR)
    row(0x10700, 0x1070C, "red", "illegal: illegal/unknown instruction word 0x00000000 reached at 0x00010704")
    a.pad_to(0x10720)
    a.emit(S.bl(0x10720, 0x10700), S.b(0x10724, 0x10620), S.BLR)
    row(0x10720, 0x1072C, "green")
    # ASCII data row
    a.pad_to(0x10740)
    a.emit(0x48656C6C, 0x6F210000)
    row(0x10740, 0x10748, "yellow")
    code_end = a.pc
    code = a.bytes()

    # data segment
    data = bytearray(0x400)
    def put(off, words):
        for i, w in enumerate(words):
            struct.pack_into(">I", data, off + 4 * i, w & 0xFFFFFFFF)
    # rel_s32 tables: entry = target - table
    put(0x00, [0x10224 - 0x20000, 0x1022C - 0x20000, 0x10234 - 0x20000, 0x1023C - 0x20000])
    put(0x40, [0x1031C - 0x20040, 0x10324 - 0x20040, 0x1032C - 0x20040, 0x10334 - 0x20040])
    put(0x80, [0x10400, 0x20000])          # OPD descriptor for 0x10400
    put(0x90, [0x20080])                   # data pointer to that OPD

    eh, lsd = eh_frame([(0x10500, 0x10520, 0x10510)])
    eh = bytearray(eh)
    ls = lsda_for(0x10500, 0x10510)
    # patch LSDA pointer: find placeholder
    idx = eh.find(struct.pack(">I", 0xEEEE0000))
    assert idx > 0
    lsda_va = 0x18000 + len(eh)
    struct.pack_into(">I", eh, idx, lsda_va)
    ehb = bytes(eh) + ls

    # sections
    segs = [(0x10000, code + b"\0" * (0x18000 - 0x10000 - len(code)) + ehb, 5), (0x20000, bytes(data), 6)]
    elf = bytearray(S.ppu_elf(segs, entry=0x20000))
    # append section headers: null, code(text), data, eh_frame
    def off_of(va):
        # recompute from program headers
        phoff = struct.unpack(">Q", elf[0x20:0x28])[0]
        phn = struct.unpack(">H", elf[0x38:0x3A])[0]
        for i in range(phn):
            o = phoff + i * 56
            t, fl, off, v, pa, fs, ms, al = struct.unpack(">IIQQQQQQ", elf[o:o + 56])
            if t == 1 and v <= va < v + fs:
                return off + va - v
    eh_off = off_of(0x18000)
    shoff = len(elf)
    shs = [struct.pack(">IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
           struct.pack(">IIQQQQIIQQ", 0, 1, 6, 0x10000, off_of(0x10000), code_end - 0x10000, 0, 0, 4, 0),
           struct.pack(">IIQQQQIIQQ", 0, 1, 3, 0x20000, off_of(0x20000), len(data), 0, 0, 4, 0),
           struct.pack(">IIQQQQIIQQ", 0, 1, 2, 0x18000, eh_off, len(ehb), 0, 0, 4, 0)]
    elf += b"".join(shs)
    struct.pack_into(">Q", elf, 0x28, shoff)
    struct.pack_into(">HHH", elf, 0x3A, 64, 4, 0)
    ep = os.path.join(folder, "synth.elf")
    fp = os.path.join(folder, "funcmap_synth.json")
    with open(ep, "wb") as f:
        f.write(bytes(elf))
    with open(fp, "w", encoding="utf-8") as f:
        json.dump({"summary": {"synthetic": True}, "rows": rows}, f, indent=1)
    return ep, fp
