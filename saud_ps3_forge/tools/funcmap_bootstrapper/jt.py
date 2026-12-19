# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Jump-table target collection so switch-case labels are not mistaken for new function starts.

Primary source: the repository's own jump-tables tool (forge.jump_tables.scan), which recovers mtctr/bctr tables from the
code and .rodata. Clean fallback when that tool is unavailable or raises: a conservative .rodata scan that accepts only
runs of >= 3 consecutive 4-byte big-endian words that are aligned executable addresses and are also reachable as
internal branch (b / bc, LK=0) targets. Fallback results are marked in the report."""
import os
import sys

_FORGE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _from_jump_tables_tool(elf_path, toc=None):
    if _FORGE_ROOT not in sys.path:
        sys.path.insert(0, _FORGE_ROOT)
    from forge import elfio, jump_tables  # noqa: E402  (the repo's own clean-room tool)
    res = jump_tables.scan(elfio.Elf(elf_path), None, toc)
    targets, tables = set(), []
    for t in res.get("tables", []):
        tt = []
        for e in t.get("entries", []):
            if e.get("in_exec"):
                v = int(e["target"], 16)
                targets.add(v)
                tt.append(v)
        tables.append({"bctr_pc": t.get("bctr_pc"), "table_va": t.get("table_va"), "targets": len(tt)})
    return targets, {"source": "forge.jump_tables.scan", "tables_found": res.get("tables_found"),
                     "bctr_sites": res.get("bctr_sites"), "tables": tables}


def _internal_branch_targets(elf):
    out = set()
    for a, b in elf.exec_ranges():
        ws = elf.words(a, b)
        for i, w in enumerate(ws):
            pc = a + 4 * i
            op = w >> 26
            if w & 1:
                continue                                    # LK=1: a call, not an internal branch
            if op == 18 and not (w & 2):
                off = w & 0x03FFFFFC
                off = off - 0x04000000 if off & 0x02000000 else off
                out.add((pc + off) & 0xFFFFFFFF)
            elif op == 16 and not (w & 2):
                off = w & 0xFFFC
                off = off - 0x10000 if off & 0x8000 else off
                out.add((pc + off) & 0xFFFFFFFF)
    return out


def _fallback(elf):
    import struct
    branch = _internal_branch_targets(elf)
    targets = set()
    secs = [s for s in elf.sections if s.name in (".rodata", ".data.rel.ro") and s.addr]
    regions = [(s.addr, elf.section_bytes(s)) for s in secs]
    if not regions:
        regions = [(s.vaddr, elf.b[s.offset:s.offset + s.filesz]) for s in elf.loads if not s.executable]
    for base, data in regions:
        run = []
        for o in range(0, len(data) - 3, 4):
            v = struct.unpack_from(">I", data, o)[0]
            if (v & 3) == 0 and elf.is_exec(v) and v in branch:
                run.append(v)
            else:
                if len(run) >= 3:
                    targets.update(run)
                run = []
        if len(run) >= 3:
            targets.update(run)
    return targets, {"source": "fallback .rodata run scan", "tables_found": None}


def collect_jump_table_targets(elf, elf_path, toc=None, enabled=True):
    if not enabled:
        return set(), {"source": "disabled (--no-jump-tables)"}
    try:
        if not elf_path:
            raise RuntimeError("no ELF path for the jump-tables tool")
        return _from_jump_tables_tool(elf_path, toc)
    except Exception as e:  # noqa: BLE001  (tool missing or failed: use the clean fallback)
        t, info = _fallback(elf)
        info["tool_error"] = "%s: %s" % (type(e).__name__, e)
        return t, info
