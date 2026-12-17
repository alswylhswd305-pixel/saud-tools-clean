# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge proof: run the unified pass-N chain on every yellow row of a funcmap, read-only, from ELF bytes.

Global facts the rules need are rebuilt from the ELF the same way engine/run_p4.build_globals does: every direct b/bc
target in executable segments (GBR), code addresses named by an OPD descriptor whose second word is a known TOC
(OPD_STARTS), and every map row start (ROW_STARTS). The no-return set starts empty (conservative: more code to prove).

No auto-green: a function's own control-flow proof is not enough. A record stays green only when every direct callee
(result "out") is green in the funcmap or was proven in this run (fixed point); otherwise it is demoted to yellow with
the reason "callee 0x... not proven". Output: proof_records.json (proof.records_to_json) + proof_summary.json.
"""
import json, os, struct

from .base import FunctionInput, ProofContext, ProofState, records_to_json


def _toc_of_entry(elf):
    w = elf.words(elf.entry, 2)
    return w[1] if w else None


def setup_globals(mods, elf, rows, tocs):
    P4, C5 = mods["P4"], mods["C5"]
    gbr, opd = {}, set()
    exe = [(va, ve) for va, ve, off, fl in elf.segs if fl & 1]
    for va, ve, off, fl in elf.segs:
        n = (ve - va) // 4
        ws = struct.unpack(">%dI" % n, elf.b[off:off + 4 * n])
        if fl & 1:
            for j, w in enumerate(ws):
                if (w >> 26) in (16, 18):
                    br = C5.branch(w, va + 4 * j)
                    if br and br[1] is not None:
                        gbr.setdefault(br[1], set()).add(va + 4 * j)
        else:
            for j in range(n - 1):
                if ws[j + 1] in tocs and any(s <= ws[j] < e for s, e in exe):
                    opd.add(ws[j])
    P4.GBR.clear(); P4.GBR.update(gbr)
    P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(opd)
    P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(int(str(r["addr"]), 16) for r in rows)
    C5.NORET.clear()
    return len(gbr), len(opd)


def prove(elf, rows, level=9, toc=None, limit=None):
    from . import load_pass
    P = load_pass(level)
    toc = toc if toc is not None else _toc_of_entry(elf)
    setup_globals(P.mods, elf, rows, {toc} if toc is not None else set())
    green0 = {int(str(r["addr"]), 16) for r in rows if r.get("state") == "green"}
    ys = [r for r in rows if r.get("state") == "yellow"]
    if limit:
        ys = ys[:limit]
    fns = [FunctionInput(int(str(r["addr"]), 16), int(str(r.get("end_original", r["end"])), 16), toc) for r in ys]
    ctx = ProofContext(elf.u32, toc, keep_raw=True)
    st = ProofState(fns)
    if level == 10:
        raise SystemExit("proof: p10 needs import-stub rows + lifted bodies; run engine/run_p10.py for it")
    recs = P.run_pass(st, ctx)
    # cascade: callees must be green
    proven = {r.addr for r in recs if r.state == "green"}
    changed = True
    while changed:
        changed = False
        for r in recs:
            if r.state != "green":
                continue
            outs = [t for t in (r.raw or {}).get("out") or () if t != r.addr]
            bad = [t for t in outs if t not in green0 and t not in proven]
            if bad:
                r.state, r.rule, r.reason = "yellow", "NOT_PROMOTED", "callee 0x%08X not proven (cascade, no auto-green)" % bad[0]
                r.evidence = dict(r.evidence, own_cfg_proof_rule=r.rules_fired[-1] if r.rules_fired else "BASE_CFG")
                proven.discard(r.addr)
                changed = True
    for r in recs:
        r.raw = None
    return recs


def run(elf_path, funcmap_path, level=9, toc=None, out=None, limit=None):
    from forge import outputs
    from forge.elfio import Elf
    ins = [elf_path, funcmap_path]
    with outputs.guard(ins) as g:
        elf = Elf(elf_path)
        with open(funcmap_path, encoding="utf-8") as f:
            d = json.load(f)
        rows = d["rows"] if isinstance(d, dict) else d
        recs = prove(elf, rows, level, toc, limit)
        dd = outputs.out_dir(out, "proof_p%d" % level, ins)
        w = outputs.Writer(dd, ins)
        rj = records_to_json(recs)
        w.json("proof_records.json", rj)
        by_rule = {}
        for r in rj:
            by_rule[r["rule"]] = by_rule.get(r["rule"], 0) + 1
        summ = {"level": "p%d" % level, "yellow_rows_tried": len(rj), "proven": sum(1 for r in rj if r["state"] == "green"),
                "rejected_with_reason": sum(1 for r in rj if r["state"] == "yellow" and r["reason"]), "by_rule": by_rule,
                "wording": "deterministic recorded control-flow verification proofs (not Coq/Isabelle machine-checked proofs)"}
        w.json("proof_summary.json", summ)
    return dict(summ, out_dir=dd, records=os.path.join(dd, "proof_records.json"), originals_unchanged=not g.changed)
