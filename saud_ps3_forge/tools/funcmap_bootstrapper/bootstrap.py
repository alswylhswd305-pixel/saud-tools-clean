# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""bootstrap-funcmap: build a first function map for a PS3 PPU ELF64 from static evidence only.

Evidence sources (provenance): opd, symtab, bl_target, prologue, ghidra.
Confidence: high / medium / low (see README.md).
Every discovered function is written with state "yellow": a bootstrap map is a list of CANDIDATES, not proofs.
green is only given by the proof tools (proof / resolve-yellow). Function coverage is not a playable percentage."""
import bisect
import hashlib
import json
import os

from . import calls, ghidra as gh, jt, opd, prologue
from .elf64 import STT_FUNC, Elf64BE

PROVENANCE_ORDER = ("opd", "symtab", "bl_target", "prologue", "ghidra")


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _symtab_functions(elf, opd_by_desc, is_exec):
    out = {}
    opd_sec = elf.section(".opd")
    for s in elf.symbols():
        if s["type"] != STT_FUNC or not s["value"]:
            continue
        v = s["value"]
        in_opd_sec = opd_sec is not None and opd_sec.addr <= v < opd_sec.addr + opd_sec.size
        if v in opd_by_desc:
            pc, via = opd_by_desc[v], "opd_descriptor"
        elif in_opd_sec:
            w = elf.read(v, 8)
            pc, via = (int.from_bytes(w[:4], "big"), "opd_descriptor") if w else (None, None)
        elif is_exec(v):
            pc, via = v, "code"
        else:
            pc, via = None, None
        if pc is None or pc & 3 or not is_exec(pc):
            continue
        out.setdefault(pc, {"names": [], "sizes": [], "via": via})
        if s["name"]:
            out[pc]["names"].append(s["name"])
        if s["size"]:
            out[pc]["sizes"].append(s["size"])
    return out


def bootstrap(elf_path, use_jump_tables=True, ghidra_mode="off", ghidra_home=None, ghidra_functions=None,
              out_dir=None, toc=None, min_confidence="low"):
    elf = Elf64BE(elf_path)
    ranges = elf.exec_ranges()
    starts = [a for a, _ in ranges]

    def is_exec(a):
        i = bisect.bisect_right(starts, a) - 1
        return i >= 0 and ranges[i][0] <= a < ranges[i][1]

    ev = {}          # pc -> dict(provenance=set, ...)

    def add(pc, prov):
        e = ev.setdefault(pc, {"provenance": set()})
        e["provenance"].add(prov)
        return e

    # ---- .opd
    op = opd.scan_opd(elf)
    opd_by_desc = {e["opd"]: e["pc"] for e in op["entries"]}
    toc_votes = {}
    for e in op["entries"]:
        if e["pc"] & 3 or not is_exec(e["pc"]):
            continue
        x = add(e["pc"], "opd")
        x.setdefault("opd", []).append("0x%08X" % e["opd"])
        x["toc"] = e["toc"]
        toc_votes[e["toc"]] = toc_votes.get(e["toc"], 0) + 1

    # ---- .symtab
    syms = _symtab_functions(elf, opd_by_desc, is_exec)
    for pc, s in syms.items():
        x = add(pc, "symtab")
        if s["names"]:
            x["sym_name"] = s["names"][0]
        if s["sizes"]:
            x["sym_size"] = max(s["sizes"])

    # ---- code scans
    pro_rej = []
    bl_all = {}
    pro_all = {}
    for a, b in ranges:
        ws = elf.words(a, b)
        for t, sites in calls.scan_bl_targets(ws, a, is_exec).items():
            bl_all.setdefault(t, []).extend(sites)
        c, rej = prologue.scan_prologues(ws, a)
        pro_all.update(c)
        pro_rej += rej
    for t, sites in bl_all.items():
        x = add(t, "bl_target")
        x["bl_callers"] = len(sites)
    for pc, (score, pat) in pro_all.items():
        x = add(pc, "prologue")
        x["prologue_score"] = score
        x["prologue_pattern"] = pat

    # ---- optional Ghidra
    g_info = {"status": "off"}
    gfuncs = {}
    if ghidra_functions:
        with open(ghidra_functions, encoding="utf-8") as f:
            txt = f.read()
        try:
            d = json.loads(txt)
            items = d.get("functions", d) if isinstance(d, dict) else d
            for it in items:
                if isinstance(it, dict):
                    gfuncs[int(str(it.get("entry", it.get("start", it.get("addr")))), 16)] = it.get("name", "")
                else:
                    gfuncs[int(str(it), 16)] = ""
        except ValueError:
            for ln in txt.splitlines()[1:]:
                p = ln.split(",")
                try:
                    gfuncs[int(p[0], 16)] = p[1] if len(p) > 1 else ""
                except ValueError:
                    pass
        g_info = {"status": "imported", "file": os.path.basename(ghidra_functions), "functions": len(gfuncs)}
    elif ghidra_mode in ("auto", "on", "dry-run"):
        if out_dir is None and ghidra_mode != "dry-run":
            raise ValueError("Ghidra needs an output folder")
        g_info = gh.run_ghidra(elf_path, out_dir or ".", ghidra_home, dry_run=(ghidra_mode == "dry-run"))
        gfuncs = g_info.get("functions", {})
        if ghidra_mode == "on" and g_info["status"] != "ok":
            g_info["note"] = "Ghidra requested but not usable; continued with the built-in scanners"
    for pc, nm in gfuncs.items():
        if pc & 3 == 0 and is_exec(pc):
            x = add(pc, "ghidra")
            if nm and "sym_name" not in x:
                x["ghidra_name"] = nm

    # ---- jump tables
    entry_pc = op["entry_descriptor"]["pc"] if op.get("entry_descriptor") else None
    jt_targets, jt_info = jt.collect_jump_table_targets(elf, elf_path, toc, enabled=use_jump_tables)
    excluded = []
    for pc in sorted(jt_targets):
        e = ev.get(pc)
        if not e:
            continue
        strong = e["provenance"] & {"opd", "symtab"} or pc == entry_pc
        if strong:
            e["jump_table_target_but_kept"] = True
            continue
        excluded.append({"addr": "0x%08X" % pc, "provenance": sorted(e["provenance"])})
        del ev[pc]

    # ---- confidence
    rank = {"low": 0, "medium": 1, "high": 2}
    funcs = []
    for pc in sorted(ev):
        e = ev[pc]
        p = e["provenance"]
        score = e.get("prologue_score", 0)
        if p & {"opd", "symtab"} or pc == entry_pc:
            conf = "high"
        elif "bl_target" in p and ("prologue" in p or "ghidra" in p):
            conf = "high"
        elif "bl_target" in p or "ghidra" in p or score >= 4:
            conf = "medium"
        else:
            conf = "low"
        if rank[conf] < rank[min_confidence]:
            continue
        funcs.append((pc, e, conf))

    # ---- rows: end = next start in the same executable range (or the range end); sym_size used when smaller? no: keep next start
    rows = []
    pcs = [pc for pc, _, _ in funcs]
    for pc, e, conf in funcs:
        i = bisect.bisect_right(starts, pc) - 1
        rend = ranges[i][1]
        k = bisect.bisect_right(pcs, pc)
        end = pcs[k] if k < len(pcs) and pcs[k] < rend else rend
        end = _trim_tail(elf, pc, end)
        prov = [x for x in PROVENANCE_ORDER if x in e["provenance"]]
        name = e.get("sym_name") or e.get("ghidra_name") or ""
        row = {"addr": "0x%08X" % pc, "end": "0x%08X" % end, "size": end - pc, "state": "yellow",
               "why": "bootstrap candidate (%s, confidence %s): not yet proven" % ("+".join(prov), conf),
               "name": name, "job": "", "rule": "", "evidence": ["bootstrap:" + x for x in prov],
               "hint": name, "file": "", "line": 0, "strings": [], "checks": [],
               "provenance": prov, "confidence": conf}
        for k2 in ("toc", "opd", "prologue_score", "prologue_pattern", "bl_callers", "sym_size", "jump_table_target_but_kept"):
            if k2 in e:
                row[k2] = e[k2]
        rows.append(row)

    by_prov, by_conf = {}, {"high": 0, "medium": 0, "low": 0}
    for r in rows:
        by_conf[r["confidence"]] += 1
        for p in r["provenance"]:
            by_prov[p] = by_prov.get(p, 0) + 1
    toc_base = toc if toc is not None else (max(toc_votes, key=toc_votes.get) if toc_votes else None)
    summary = {
        "tool": "saud_ps3_forge bootstrap-funcmap",
        "elf_sha256": elf.sha256(),
        "functions": len(rows),
        "states": {"yellow": len(rows), "green": 0, "guarded": 0, "not_code": 0, "red": 0},
        "by_confidence": by_conf,
        "by_provenance": by_prov,
        "opd": {"layout": op["layout"], "source": op["source"], "descriptors": len(op["entries"]),
                "entry_descriptor_pc": ("0x%08X" % entry_pc) if entry_pc is not None else None},
        "toc_base": ("0x%08X" % toc_base) if toc_base is not None else None,
        "symtab_functions": len(syms),
        "bl_targets": len(bl_all),
        "prologue_candidates": len(pro_all),
        "rejected_32bit_prologues": len(pro_rej),
        "jump_tables": dict(jt_info, targets=len(jt_targets), excluded_candidates=len(excluded)),
        "ghidra": {k: v for k, v in g_info.items() if k not in ("functions", "command")} |
                  ({"command": [("analyzeHeadless" if i == 0 else c) for i, c in enumerate(g_info["command"])]}
                   if "command" in g_info else {}),
        "note": "Bootstrap candidates are yellow. Function coverage is not a playable percentage.",
    }
    functions = [{"start": r["addr"], "end": r["end"], **({"name": r["name"]} if r["name"] else {})} for r in rows]
    return {"summary": summary, "rows": rows, "functions": functions, "excluded_jump_table_targets": excluded,
            "rejected_32bit_prologues": ["0x%08X" % x for x in pro_rej]}


def _trim_tail(elf, pc, end):
    """Drop trailing zero / nop padding words from [pc, end)."""
    ws = elf.words(pc, end)
    n = len(ws)
    while n > 1 and ws[n - 1] in (0, 0x60000000):
        n -= 1
    return pc + 4 * n


def render_report(res):
    s = res["summary"]
    L = ["# bootstrap-funcmap report", "",
         "Static candidate discovery only. Every row is **yellow** (candidate, not proven). "
         "Function coverage is not a playable percentage.", "",
         "| Item | Value |", "|---|---|",
         "| ELF SHA-256 | %s |" % s["elf_sha256"],
         "| Functions (candidates) | %d |" % s["functions"],
         "| Confidence high / medium / low | %d / %d / %d |" % (s["by_confidence"]["high"], s["by_confidence"]["medium"], s["by_confidence"]["low"]),
         "| .opd layout | %s (%s) |" % (s["opd"]["layout"], s["opd"]["source"]),
         "| .opd descriptors | %d |" % s["opd"]["descriptors"],
         "| TOC base | %s |" % s["toc_base"],
         "| symtab functions | %d |" % s["symtab_functions"],
         "| bl targets | %d |" % s["bl_targets"],
         "| prologue candidates | %d |" % s["prologue_candidates"],
         "| rejected 32-bit prologues | %d |" % s["rejected_32bit_prologues"],
         "| jump-table targets | %d (excluded candidates: %d) |" % (s["jump_tables"]["targets"], s["jump_tables"]["excluded_candidates"]),
         "| jump-table source | %s |" % s["jump_tables"].get("source"),
         "| Ghidra | %s |" % s["ghidra"].get("status"), "",
         "| Provenance | Functions |", "|---|---|"]
    for p in PROVENANCE_ORDER:
        L.append("| %s | %d |" % (p, s["by_provenance"].get(p, 0)))
    if res["excluded_jump_table_targets"]:
        L += ["", "## Excluded jump-table targets (not function starts)", ""]
        for x in res["excluded_jump_table_targets"][:200]:
            L.append("- %s (%s)" % (x["addr"], ", ".join(x["provenance"])))
    return "\n".join(L) + "\n"


def run(elf, out=None, use_jump_tables=True, ghidra_mode="off", ghidra_home=None, ghidra_functions=None, toc=None,
        min_confidence="low"):
    if _FORGE_ROOT_IMPORT():
        from forge import outputs
    before = _sha(elf)
    if out:
        d = os.path.abspath(out)
        os.makedirs(d, exist_ok=True)
    else:
        d = outputs.out_dir(None, "bootstrap_funcmap", [elf])
    res = bootstrap(elf, use_jump_tables, ghidra_mode, ghidra_home, ghidra_functions, d, toc, min_confidence)
    w = outputs.Writer(d, [elf])
    w.json("funcmap.json", {"summary": res["summary"], "rows": res["rows"]})
    w.json("functions.json", res["functions"])
    w.json("bootstrap_details.json", {"excluded_jump_table_targets": res["excluded_jump_table_targets"],
                                      "rejected_32bit_prologues": res["rejected_32bit_prologues"]})
    w.text("bootstrap_report.md", render_report(res))
    s = dict(res["summary"])
    s["out_dir"] = d
    s["originals_unchanged"] = _sha(elf) == before
    return s


def _FORGE_ROOT_IMPORT():
    import sys
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if root not in sys.path:
        sys.path.insert(0, root)
    return True
