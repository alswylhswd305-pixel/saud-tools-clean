# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for forge.jump_tables (static PS3 PPU jump-table analyzer)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import elfio, jump_tables, synth as S  # noqa: E402


def _cmplwi(crf, ra, uimm):
    return (10 << 26) | (crf << 23) | (ra << 16) | (uimm & 0xFFFF)


def _bc_gt(crf, rel_bytes):
    # bgt crf, target -> bo=12, bi=crf*4+1
    bi = crf * 4 + 1
    return (16 << 26) | (12 << 21) | (bi << 16) | (rel_bytes & 0xFFFC)


def _slwi(ra, rs, sh):
    return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (0 << 6) | ((31 - sh) << 1)


def _lwzx(rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (23 << 1)


def _lhax(rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (343 << 1)


def _add(rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (266 << 1)


def _mtctr(rs):
    # spr=9 -> bits 11..15 = 9, bits 16..20 = 0
    return (31 << 26) | (rs << 21) | (9 << 16) | (467 << 1)


def _build_fixture_elf():
    """Build a synthetic PS3 PPU ELF with 3 jump tables: rel_s32, abs32, rel_s16."""
    a = S.Asm(0x10000)

    # Function 1 (0x10000): rel_s32 jump table at 0x20000 (4 cases, bounds cmplwi + bgt)
    f1_start = a.pc
    a.emit(
        _cmplwi(0, 3, 3),            # 0x10000: cmplwi cr0, r3, 3
        _bc_gt(0, 0x38),             # 0x10004: bgt default (0x1003C)
        S.lis(4, 0x0002),            # 0x10008: lis r4, 0x0002
        S.addi(4, 4, 0x0000),        # 0x1000C: addi r4, r4, 0 -> 0x20000
        _slwi(5, 3, 2),              # 0x10010: slwi r5, r3, 2
        _lwzx(6, 4, 5),              # 0x10014: lwzx r6, r4, r5
        _add(6, 4, 6),               # 0x10018: add r6, r4, r6
        _mtctr(6),                   # 0x1001C: mtctr r6
        0x4E800420,                  # 0x10020: bctr
    )
    c0 = a.pc; a.emit(S.li(3, 10), S.BLR)   # 0x10024
    c1 = a.pc; a.emit(S.li(3, 20), S.BLR)   # 0x1002C
    c2 = a.pc; a.emit(S.li(3, 30), S.BLR)   # 0x10034
    c3 = a.pc; a.emit(S.li(3, 40), S.BLR)   # 0x1003C
    f1_end = a.pc

    # Function 2 (0x10100): abs32 pointer table at 0x20040 (3 cases, probed without bounds)
    a.pad_to(0x10100)
    f2_start = a.pc
    a.emit(
        S.lis(4, 0x0002),
        S.ori(4, 4, 0x0040),         # r4 = 0x20040
        _slwi(5, 3, 2),
        _lwzx(6, 4, 5),
        _mtctr(6),
        0x4E800420,
    )
    p0 = a.pc; a.emit(S.li(3, 1), S.BLR)
    p1 = a.pc; a.emit(S.li(3, 2), S.BLR)
    p2 = a.pc; a.emit(S.li(3, 3), S.BLR)
    f2_end = a.pc

    # Function 3 (0x10200): rel_s16 halfword table at 0x20080 (3 cases)
    a.pad_to(0x10200)
    f3_start = a.pc
    a.emit(
        _cmplwi(0, 3, 2),
        _bc_gt(0, 0x28),
        S.lis(4, 0x0002),
        S.addi(4, 4, 0x0080),        # table_va = 0x20080
        _slwi(5, 3, 1),
        _lhax(6, 4, 5),
        S.lis(7, 0x0001),
        S.addi(7, 7, 0x0200),        # base_va = 0x10200
        _add(6, 7, 6),
        _mtctr(6),
        0x4E800420,
    )
    h0 = a.pc; a.emit(S.li(3, 100), S.BLR)
    h1 = a.pc; a.emit(S.li(3, 200), S.BLR)
    h2 = a.pc; a.emit(S.li(3, 300), S.BLR)
    f3_end = a.pc

    # Build .rodata at 0x20000
    import struct
    ro = bytearray(0x100)
    # 0x20000: rel_s32 relative to 0x20000
    for i, t in enumerate((c0, c1, c2, c3)):
        struct.pack_into(">i", ro, i * 4, t - 0x20000)
    # 0x20040: abs32 pointers
    for i, t in enumerate((p0, p1, p2)):
        struct.pack_into(">I", ro, 0x40 + i * 4, t)
    # 0x20080: rel_s16 relative to 0x10200
    for i, t in enumerate((h0, h1, h2)):
        struct.pack_into(">h", ro, 0x80 + i * 2, t - 0x10200)

    elf_bytes = S.ppu_elf([(0x10000, a.bytes(), 5), (0x20000, bytes(ro), 4)], entry=0x10000)
    rows = [
        {"addr": "0x%08X" % f1_start, "end": "0x%08X" % f1_end, "size": f1_end - f1_start, "state": "yellow", "name": "sw_rel32"},
        {"addr": "0x%08X" % f2_start, "end": "0x%08X" % f2_end, "size": f2_end - f2_start, "state": "yellow", "name": "sw_abs32"},
        {"addr": "0x%08X" % f3_start, "end": "0x%08X" % f3_end, "size": f3_end - f3_start, "state": "yellow", "name": "sw_rel16"},
    ]
    return elf_bytes, rows, ((c0, c1, c2, c3), (p0, p1, p2), (h0, h1, h2))


class TestJumpTables(unittest.TestCase):
    def test_recovers_all_three_table_kinds(self):
        elf_bytes, rows, expected = _build_fixture_elf()
        with tempfile.TemporaryDirectory() as td:
            elf_p = os.path.join(td, "test.elf")
            fm_p = os.path.join(td, "fm.json")
            with open(elf_p, "wb") as f:
                f.write(elf_bytes)
            with open(fm_p, "w", encoding="utf-8") as f:
                json.dump({"summary": {}, "rows": rows}, f)
            res = jump_tables.scan(elfio.Elf(elf_p), fm_p)
            self.assertEqual(res["bctr_sites"], 3)
            self.assertEqual(res["tables_found"], 3)
            self.assertEqual(res["valid_tables"], 3)
            self.assertEqual(res["in_func_tables"], 3)
            by_name = {t["func_name"]: t for t in res["tables"]}
            self.assertEqual(by_name["sw_rel32"]["entry_kind"], "rel_s32")
            self.assertEqual([e["target"] for e in by_name["sw_rel32"]["entries"]],
                             ["0x%08X" % x for x in expected[0]])
            self.assertEqual(by_name["sw_abs32"]["entry_kind"], "abs32")
            self.assertEqual([e["target"] for e in by_name["sw_abs32"]["entries"]],
                             ["0x%08X" % x for x in expected[1]])
            self.assertEqual(by_name["sw_rel16"]["entry_kind"], "rel_s16")
            self.assertEqual([e["target"] for e in by_name["sw_rel16"]["entries"]],
                             ["0x%08X" % x for x in expected[2]])

    def test_cli_outputs_json_and_markdown(self):
        elf_bytes, rows, _ = _build_fixture_elf()
        with tempfile.TemporaryDirectory() as td:
            elf_p = os.path.join(td, "test.elf")
            fm_p = os.path.join(td, "fm.json")
            out_d = os.path.join(td, "out")
            with open(elf_p, "wb") as f:
                f.write(elf_bytes)
            with open(fm_p, "w", encoding="utf-8") as f:
                json.dump({"summary": {}, "rows": rows}, f)
            p = subprocess.run(
                [sys.executable, "-B", "-m", "forge", "jump-tables", "--elf", elf_p, "--funcmap", fm_p, "--out", out_d],
                cwd=FORGE, capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            r = json.loads(p.stdout)
            self.assertTrue(r["originals_unchanged"])
            self.assertEqual(r["tables_found"], 3)
            self.assertEqual(r["total_branches"], 10)
            self.assertTrue(os.path.isfile(os.path.join(out_d, "jump_tables.json")))
            self.assertTrue(os.path.isfile(os.path.join(out_d, "jump_tables.md")))


if __name__ == "__main__":
    unittest.main()
