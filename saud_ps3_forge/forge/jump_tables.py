# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static PS3 PPU jump-table analyzer (clean-room, read-only).

Scans a decrypted PS3 PPU ELF (and optional funcmap JSON) for indirect branch
patterns (mtctr + bctr paired with indexed loads lwzx/lwax/lhax/lhzx/lbzx from
.rodata offset or pointer tables) and maps every (case_index -> target_va)
branch before touching any function.
"""
import bisect
import json
import struct

from . import elfio, outputs, ppcbits as B

try:
    import capstone as _capstone  # optional; pure-Python ppcbits is always primary
    HAS_CAPSTONE = True
except Exception:
    _capstone = None
    HAS_CAPSTONE = False


def _load_funcmap_ranges(path):
    """Return sorted list of (start, end, name, state) from pass10r or Proofline JSON."""
    if not path:
        return [], []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    rows = data.get("rows") if isinstance(data, dict) else data
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return [], []
    ranges = []
    for r in rows:
        if not isinstance(r, dict) or "addr" not in r:
            continue
        a = outputs.hx(r["addr"])
        sz = int(r.get("size") or 0)
        e = outputs.hx(r["end"]) if r.get("end") else (a + sz)
        if e <= a:
            e = a + 4
        ranges.append((a, e, r.get("name") or "", r.get("state") or r.get("status") or ""))
    ranges.sort()
    starts = [x[0] for x in ranges]
    return ranges, starts


def _default_toc(elf):
    """Read TOC base (r2) from the ELF entry OPD descriptor if valid."""
    if elf.entry:
        w = elf.words(elf.entry, 2)
        if w and elf.is_exec(w[0]) and w[1]:
            return w[1]
    return None


def _is_bctr(w):
    return B.OP(w) == 19 and B.XO10(w) == 528 and not (w & 1)


def _mtctr_src(w):
    if B.OP(w) == 31 and B.XO10(w) == 467:
        spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
        if spr == 9:
            return B.RT(w)
    return None


def _resolve_const_reg(insns, idx, reg, elf, toc):
    """Walk backward from insns[idx-1] to resolve a constant address loaded into reg."""
    lo_add = 0
    lo_or = 0
    has_lo_add = False
    has_lo_or = False
    cur = reg
    for j in range(idx - 1, max(-1, idx - 32), -1):
        pc, w = insns[j]
        op = B.OP(w)
        # mr cur, rS  (or rA, rS, rS)
        if op == 31 and B.XO10(w) == 444 and B.RA(w) == cur and B.RT(w) == B.RB(w):
            cur = B.RT(w)
            continue
        # addi cur, rA, simm
        if op == 14 and B.RT(w) == cur:
            ra = B.RA(w)
            simm = B.s16(w & 0xFFFF)
            if ra == 0:
                return (simm + lo_add) & 0xFFFFFFFF
            if ra == cur and not has_lo_add and not has_lo_or:
                lo_add += simm
                has_lo_add = True
                continue
            if ra != cur and not has_lo_add and not has_lo_or:
                lo_add = simm
                has_lo_add = True
                cur = ra
                continue
            return None
        # addis cur, rA, simm (lis when rA == 0)
        if op == 15 and B.RT(w) == cur:
            ra = B.RA(w)
            hi = B.s16(w & 0xFFFF) << 16
            if ra == 0:
                if has_lo_or:
                    return ((hi & 0xFFFFFFFF) | lo_or) & 0xFFFFFFFF
                return (hi + lo_add) & 0xFFFFFFFF
            if ra == 2 and toc is not None:
                base = (toc + hi) & 0xFFFFFFFF
                if has_lo_add:
                    return (base + lo_add) & 0xFFFFFFFF
                return base
            return None
        # ori cur, rS, uimm
        if op == 24 and B.RA(w) == cur:
            uimm = w & 0xFFFF
            if not has_lo_or and not has_lo_add:
                lo_or = uimm
                has_lo_or = True
                cur = B.RT(w)
                continue
            return None
        # lwz cur, d(r2) -> load pointer from TOC
        if op == 32 and B.RT(w) == cur and B.RA(w) == 2 and toc is not None:
            slot = (toc + B.s16(w & 0xFFFF)) & 0xFFFFFFFF
            val = elf.u32(slot)
            if val is not None:
                return (val + lo_add) & 0xFFFFFFFF
            return None
        # mflr cur after bl +4 (PIC base)
        if op == 31 and B.XO10(w) == 339 and B.RT(w) == cur:
            spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
            if spr == 8 and j > 0:
                prev_pc, prev_w = insns[j - 1]
                br = B.branch(prev_w, prev_pc)
                if br and br[0] == "b" and br[2] and br[1] == prev_pc + 4:
                    return (prev_pc + 4 + lo_add) & 0xFFFFFFFF
            return None
        wr = B.writes(w)
        if wr is None or cur in wr:
            return None
    return None


def _find_bounds(insns, idx):
    """Look backward for a switch range check (cmplwi/cmpwi + conditional branch) -> case_count or None."""
    cmp_val = {}
    for j in range(max(0, idx - 32), idx):
        _, w = insns[j]
        op = B.OP(w)
        if op in (10, 11):
            crf = B.fld(w, 6, 8)
            imm = (w & 0xFFFF) if op == 10 else B.s16(w & 0xFFFF)
            if 1 <= imm <= 2048:
                cmp_val[crf] = (imm, op == 10)
        elif op == 16:
            bo = B.fld(w, 6, 10)
            bi = B.fld(w, 11, 15)
            crf = bi >> 2
            cc = bi & 3
            if crf not in cmp_val:
                continue
            imm, _unsigned = cmp_val[crf]
            br_true = (bo & 0x1C) == 0x0C
            br_false = (bo & 0x1C) == 0x04
            if br_true and cc == 1:
                return imm + 1
            if br_false and cc == 0:
                return imm
            if br_false and cc == 1:
                return imm + 1
            if br_true and cc == 0:
                return imm
    return None


def _decode_table_entry(elf, table_va, idx, kind, stride, base_va, shift):
    ea = (table_va + idx * stride) & 0xFFFFFFFF
    raw = elf.read(ea, stride)
    if not raw or len(raw) != stride:
        return None, None
    if kind == "abs32":
        v = struct.unpack(">I", raw)[0]
        return v, v
    if kind == "rel_s32":
        v = struct.unpack(">i", raw)[0]
        return v, (base_va + (v << shift)) & 0xFFFFFFFF
    if kind == "rel_u32":
        v = struct.unpack(">I", raw)[0]
        return v, (base_va + (v << shift)) & 0xFFFFFFFF
    if kind == "rel_s16":
        v = struct.unpack(">h", raw)[0]
        return v, (base_va + (v << shift)) & 0xFFFFFFFF
    if kind == "rel_u16":
        v = struct.unpack(">H", raw)[0]
        return v, (base_va + (v << shift)) & 0xFFFFFFFF
    if kind == "rel_u8":
        v = raw[0]
        return v, (base_va + (v << shift)) & 0xFFFFFFFF
    return None, None


def _analyze_bctr(elf, insns, bctr_idx, func_info, toc, max_probe=512):
    """Attempt to recover a jump table feeding the bctr at insns[bctr_idx]."""
    bctr_pc, _ = insns[bctr_idx]
    ctr_reg = None
    mtctr_idx = None
    for j in range(bctr_idx - 1, max(-1, bctr_idx - 20), -1):
        _, w = insns[j]
        src = _mtctr_src(w)
        if src is not None:
            ctr_reg = src
            mtctr_idx = j
            break
    if ctr_reg is None:
        return None

    cur_reg = ctr_reg
    base_reg = None
    base_va = None
    add_idx = None
    shift = 0
    load_kind = None
    stride = None
    table_va = None
    load_idx = None

    for j in range(mtctr_idx - 1, max(-1, mtctr_idx - 24), -1):
        _, w = insns[j]
        op = B.OP(w)
        xo = B.XO10(w) if op == 31 else -1

        # add cur_reg, rA, rB (op=31, xo=266)
        if load_kind is None and add_idx is None and op == 31 and xo == 266 and B.RT(w) == cur_reg:
            ra, rb = B.RA(w), B.RB(w)
            va_a = _resolve_const_reg(insns, j, ra, elf, toc)
            va_b = _resolve_const_reg(insns, j, rb, elf, toc)
            if va_a is not None and va_b is None:
                base_reg, base_va, cur_reg, add_idx = ra, va_a, rb, j
                continue
            if va_b is not None and va_a is None:
                base_reg, base_va, cur_reg, add_idx = rb, va_b, ra, j
                continue
            add_idx = j
            base_reg = ra
            cur_reg = rb
            continue

        # rlwinm cur_reg, rS, sh, mb, me (left shift by sh, e.g. slwi by 2)
        if load_kind is None and op == 21 and B.RA(w) == cur_reg:
            sh = B.fld(w, 16, 20)
            mb = B.fld(w, 21, 25)
            me = B.fld(w, 26, 30)
            if mb == 0 and me == 31 - sh and sh in (1, 2, 3):
                shift += sh
                cur_reg = B.RT(w)
                continue

        # extsw / extsh / extsb cur_reg, rS
        if load_kind is None and op == 31 and xo in (986, 922, 954) and B.RA(w) == cur_reg:
            cur_reg = B.RT(w)
            continue

        # Indexed loads into cur_reg: lwzx (23), lwax (341), lhax (343), lhzx (279), lbzx (87)
        if op == 31 and B.RT(w) == cur_reg and xo in (23, 341, 343, 279, 87):
            ra, rb = B.RA(w), B.RB(w)
            va_a = _resolve_const_reg(insns, j, ra, elf, toc) if ra != 0 else None
            va_b = _resolve_const_reg(insns, j, rb, elf, toc)
            if va_a is not None:
                table_va = va_a
            elif va_b is not None:
                table_va = va_b
            else:
                table_va = None
            if table_va is not None:
                if add_idx is None:
                    if xo == 23:
                        load_kind, stride = "abs32", 4
                    else:
                        return None
                else:
                    if xo in (23, 341):
                        load_kind, stride = "rel_s32", 4
                    elif xo == 343:
                        load_kind, stride = "rel_s16", 2
                    elif xo == 279:
                        load_kind, stride = "rel_u16", 2
                    elif xo == 87:
                        load_kind, stride = "rel_u8", 1
                load_idx = j
                break

        wr = B.writes(w)
        if wr is None or cur_reg in wr:
            if add_idx is not None and base_va is None and base_reg is not None:
                break
            return None

    if load_kind is None or load_idx is None or table_va is None:
        return None

    if load_kind != "abs32" and base_va is None:
        base_va = table_va

    if elf.seg_of(table_va) is None:
        return None

    bound = _find_bounds(insns, mtctr_idx)
    f_start = func_info[0] if func_info else max(0, bctr_pc - 0x10000)
    f_end = func_info[1] if func_info else (bctr_pc + 0x10000)

    def _plausible_target(tva):
        if tva is None or (tva & 3) != 0 or not elf.is_exec(tva):
            return False
        if func_info:
            return f_start <= tva < f_end
        return abs(tva - bctr_pc) <= 0x20000

    entries = []
    if bound is not None and 2 <= bound <= max_probe:
        for i in range(bound):
            raw_v, tva = _decode_table_entry(elf, table_va, i, load_kind, stride, base_va, shift)
            if tva is None:
                break
            in_exec = bool(elf.is_exec(tva) and (tva & 3) == 0)
            in_func = bool(f_start <= tva < f_end) if func_info else in_exec
            entries.append({
                "case": i,
                "raw": raw_v,
                "target": "0x%08X" % tva,
                "in_exec": in_exec,
                "in_func": in_func,
            })
        if entries and not any(e["in_exec"] for e in entries) and load_kind == "rel_s32" and base_va != table_va:
            alt = []
            for i in range(bound):
                raw_v, tva = _decode_table_entry(elf, table_va, i, load_kind, stride, table_va, shift)
                if tva is None:
                    break
                in_exec = bool(elf.is_exec(tva) and (tva & 3) == 0)
                in_func = bool(f_start <= tva < f_end) if func_info else in_exec
                alt.append({"case": i, "raw": raw_v, "target": "0x%08X" % tva, "in_exec": in_exec, "in_func": in_func})
            if sum(1 for e in alt if e["in_exec"]) > sum(1 for e in entries if e["in_exec"]):
                entries = alt
                base_va = table_va
    else:
        for i in range(max_probe):
            raw_v, tva = _decode_table_entry(elf, table_va, i, load_kind, stride, base_va, shift)
            if not _plausible_target(tva):
                break
            entries.append({
                "case": i,
                "raw": raw_v,
                "target": "0x%08X" % tva,
                "in_exec": True,
                "in_func": bool(f_start <= tva < f_end) if func_info else True,
            })

    if len(entries) < 2:
        return None
    valid_exec = sum(1 for e in entries if e["in_exec"])
    if valid_exec == 0:
        return None
    all_exec = valid_exec == len(entries)
    all_in_func = all(e["in_func"] for e in entries)
    return {
        "bctr_pc": "0x%08X" % bctr_pc,
        "func_addr": ("0x%08X" % func_info[0]) if func_info else None,
        "func_end": ("0x%08X" % func_info[1]) if func_info else None,
        "func_name": func_info[2] if func_info else "",
        "func_state": func_info[3] if func_info else "",
        "table_va": "0x%08X" % table_va,
        "base_va": ("0x%08X" % base_va) if base_va is not None else None,
        "entry_kind": load_kind,
        "stride": stride,
        "shift": shift,
        "bound_source": "cmp_branch" if bound is not None else "probed",
        "entry_count": len(entries),
        "unique_targets": len({e["target"] for e in entries}),
        "all_targets_exec": all_exec,
        "all_targets_in_func": all_in_func,
        "entries": entries,
    }


def scan(elf, funcmap_path=None, toc=None, only_funcs=None, limit=None):
    """Scan an Elf for jump tables. Returns structured dict."""
    ranges, _starts = _load_funcmap_ranges(funcmap_path)
    if toc is None:
        toc = _default_toc(elf)
    want_set = {outputs.hx(x) for x in only_funcs} if only_funcs else None

    tables = []
    bctr_sites = 0
    unresolved_bctr = 0

    if ranges:
        scan_ranges = [(a, e, nm, st) for (a, e, nm, st) in ranges if want_set is None or a in want_set]
        for a, e, nm, st in scan_ranges:
            if limit is not None and len(tables) >= limit:
                break
            nwords = (e - a) // 4
            if nwords <= 0:
                continue
            ws = elf.words(a, nwords)
            if not ws:
                continue
            insns = [(a + 4 * i, ws[i]) for i in range(nwords)]
            for idx, (_pc, w) in enumerate(insns):
                if not _is_bctr(w):
                    continue
                bctr_sites += 1
                jt = _analyze_bctr(elf, insns, idx, (a, e, nm, st), toc)
                if jt is not None:
                    tables.append(jt)
                    if limit is not None and len(tables) >= limit:
                        break
                else:
                    unresolved_bctr += 1
    else:
        for va_lo, va_hi, _off, fl in elf.segs:
            if not (fl & 1):
                continue
            nwords = (va_hi - va_lo) // 4
            ws = elf.words(va_lo, nwords)
            if not ws:
                continue
            for idx, w in enumerate(ws):
                if not _is_bctr(w):
                    continue
                pc = va_lo + 4 * idx
                if want_set is not None and pc not in want_set:
                    continue
                bctr_sites += 1
                win_lo = max(0, idx - 48)
                insns = [(va_lo + 4 * k, ws[k]) for k in range(win_lo, idx + 1)]
                jt = _analyze_bctr(elf, insns, len(insns) - 1, None, toc)
                if jt is not None:
                    tables.append(jt)
                    if limit is not None and len(tables) >= limit:
                        break
                else:
                    unresolved_bctr += 1

    valid = sum(1 for t in tables if t["all_targets_exec"])
    in_func = sum(1 for t in tables if t["all_targets_in_func"])
    total_branches = sum(t["entry_count"] for t in tables)
    return {
        "elf_sha256": elf.sha256(),
        "toc": ("0x%08X" % toc) if toc is not None else None,
        "decoder": "ppcbits" + ("+capstone_available" if HAS_CAPSTONE else ""),
        "bctr_sites": bctr_sites,
        "tables_found": len(tables),
        "valid_tables": valid,
        "in_func_tables": in_func,
        "unresolved_bctr": unresolved_bctr,
        "total_branches": total_branches,
        "tables": tables,
    }


def render_markdown(res, max_tables=50, max_cases_per_table=32):
    L = [
        "# PS3 PPU Jump Table Analysis",
        "",
        "| Metric | Value |",
        "|---|---|",
        "| ELF SHA-256 | `%s` |" % res["elf_sha256"][:16],
        "| TOC base (r2) | `%s` |" % (res["toc"] or "n/a"),
        "| bctr sites scanned | %d |" % res["bctr_sites"],
        "| Jump tables recovered | %d |" % res["tables_found"],
        "| Valid (all targets exec) | %d |" % res["valid_tables"],
        "| All targets inside function | %d |" % res["in_func_tables"],
        "| Unresolved bctr sites | %d |" % res["unresolved_bctr"],
        "| Total branch entries | %d |" % res["total_branches"],
        "",
    ]
    for idx, t in enumerate(res["tables"][:max_tables], 1):
        fn = t["func_addr"] or t["bctr_pc"]
        nm = (" (`%s`)" % t["func_name"]) if t["func_name"] else ""
        st = (" [%s]" % t["func_state"]) if t["func_state"] else ""
        L.append("## %d. Switch at `%s` in `%s`%s%s" % (idx, t["bctr_pc"], fn, nm, st))
        L.append("")
        L.append("- Table VA: `%s` | Kind: `%s` (stride %d, shift %d) | Base: `%s` | Cases: %d (%d unique targets) | Bound: `%s`" % (
            t["table_va"], t["entry_kind"], t["stride"], t["shift"],
            t["base_va"] or "n/a", t["entry_count"], t["unique_targets"], t["bound_source"]))
        L.append("")
        L.append("```text")
        L.append("switch @ %s (table %s)" % (t["bctr_pc"], t["table_va"]))
        shown = t["entries"][:max_cases_per_table]
        for k, e in enumerate(shown):
            arm = "\\--" if (k == len(shown) - 1 and len(shown) == len(t["entries"])) else "|--"
            tag = "ok:in_func" if e["in_func"] else ("ok:exec" if e["in_exec"] else "WARN:non_exec")
            L.append("  %s case %3d -> %s  [%s]" % (arm, e["case"], e["target"], tag))
        if len(t["entries"]) > max_cases_per_table:
            L.append("  \\-- ... (%d more cases in jump_tables.json)" % (len(t["entries"]) - max_cases_per_table))
        L.append("```")
        L.append("")
    if len(res["tables"]) > max_tables:
        L.append("_Showing first %d of %d jump tables. Full data is in `jump_tables.json`._" % (max_tables, len(res["tables"])))
    return "\n".join(L) + "\n"


def run(elf_path, funcmap_path=None, toc=None, only_funcs=None, limit=None, out=None):
    inputs = [elf_path] + ([funcmap_path] if funcmap_path else [])
    d = outputs.out_dir(out, "jump_tables", inputs)
    w = outputs.Writer(d, inputs)
    with outputs.guard(inputs) as g:
        elf = elfio.Elf(elf_path)
        res = scan(elf, funcmap_path=funcmap_path, toc=toc, only_funcs=only_funcs, limit=limit)
    w.json("jump_tables.json", res)
    w.text("jump_tables.md", render_markdown(res))
    return {
        "out_dir": d,
        "elf_sha256": res["elf_sha256"],
        "bctr_sites": res["bctr_sites"],
        "tables_found": res["tables_found"],
        "valid_tables": res["valid_tables"],
        "in_func_tables": res["in_func_tables"],
        "unresolved_bctr": res["unresolved_bctr"],
        "total_branches": res["total_branches"],
        "originals_unchanged": not g.changed,
    }
