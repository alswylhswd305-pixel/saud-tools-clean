# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calls CellScope 0.5.1 (MIT, FL4R3/Sean Hill) as a library from its own folder and keeps only what the forge uses.

The result is cached as JSON in runs/cache/ so the 25-30 s analysis runs once per ELF (keyed by its SHA-256).
"""
import json, os, sys, time

from . import safety


def _import_cellscope(src):
    sys.dont_write_bytecode = True  # never write __pycache__ into the CellScope folder
    if src and src not in sys.path:
        sys.path.insert(0, src)
    import cellscope  # noqa: E402
    return cellscope


def run(elf_path, cellscope_src):
    cs = _import_cellscope(cellscope_src)
    t0 = time.time()
    pm = cs.analyze(elf_path)
    secs = time.time() - t0
    an = pm.analyzer
    funcs = {}
    for a, f in an.functions.items():
        funcs["%08X" % a] = {"end": "%08X" % f.end, "calls": sorted("%08X" % c for c in f.calls),
                             "callers": sorted("%08X" % c for c in f.callers),
                             "strings": [[("%08X" % s), t] for s, t in f.string_refs][:40],
                             "data_refs": sorted("%08X" % d for d in f.data_refs)[:200]}
    strings = {}
    for d in (pm.strings or {}), (an.strings or {}):
        for a, t in d.items():
            strings["%08X" % a] = t
    imports = {}
    if pm.libraries:
        for a, s in pm.libraries.by_address().items():
            imports["%08X" % a] = {"label": s.label, "name": getattr(s, "name", "") or "", "library": getattr(s, "library", "") or "",
                                   "nid": ("0x%08X" % s.nid) if isinstance(getattr(s, "nid", None), int) else str(getattr(s, "nid", ""))}
    # TOC slot -> pointer value, for every TOC-slot reference CellScope recorded (lets DAT_ slots resolve to strings)
    toc_slots = {}
    for r in an.refs:
        if r.kind in ("toc", "indirect"):
            toc_slots.setdefault("%08X" % r.to, None)
    return {"format": "forge-cellscope/1", "cellscope_version": cs.__version__, "seconds": round(secs, 2),
            "toc_base": "%08X" % pm.toc_base if pm.toc_base else None, "toc_confidence": pm.toc_confidence,
            "opd_count": len(pm.opd.entries), "opd_range": ["%08X" % pm.opd.start, "%08X" % pm.opd.end],
            "embedded_spu": [["%X" % o, n] for o, n in pm.embedded_spu],
            "stats": an.stats(), "functions": funcs, "strings": strings, "imports": imports,
            "toc_slots": sorted(toc_slots)}


def load_or_run(cfg, elf_sha, log=print):
    root = cfg["paths"]["forge_root"]
    cache = os.path.join(root, "runs", "cache", "cellscope_%s.json" % elf_sha[:16])
    if os.path.exists(cache):
        with open(cache, encoding="utf-8") as f:
            return json.load(f), cache, True
    log("running CellScope 0.5.1 (about 30 s) ...")
    d = run(cfg["paths"]["elf"], cfg["paths"].get("cellscope_src"))
    safety.write_json(cache, d, root, indent=None)
    return d, cache, False
