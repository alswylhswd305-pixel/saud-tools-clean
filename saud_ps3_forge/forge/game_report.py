# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge game-report --config games/<TITLE_ID>/game_config.toml: every v1.0 static tool from ONE game config.

Inputs come only from the config (no game-specific path in code): paths.elf, the funcmap (funcmaps.push3_map ->
funcmaps.original_map -> paths.funcmap), paths.recompiled_cpp_dir, and the optional [static_tools] section
(proof_records, hle_handlers, exports, spu_images, rsx_supported, lift_snippets, proof_level, toc). %VAR% / $VAR /
${VAR} in paths are expanded from the environment; relative paths are relative to the config file.

Modes:
  (default)    run each tool whose inputs exist; a tool whose inputs are missing is reported as skipped with the reason.
  --dry-run    read-only check: validate the config and report which inputs each tool would use and which are missing.
  --synthetic  build an invented fixture set (forge.synth; no game bytes) in the output folder and run EVERY tool on it,
               to prove the whole pipeline runs from this config on this machine.
The report gives exact counts (proven functions, rejected-with-reason functions, unresolved yellow functions, audit
findings by rule, wait-graph cycles and unmatched waits, RSX gaps, lift-check results). It never prints a single
"percent complete" number: function counts are not the playable share of a game.
"""
import json, os, re, subprocess, sys, tomllib

from . import outputs

FORGE_ROOT = outputs.FORGE_ROOT
TEMPLATE_RUNNERS = os.path.join(FORGE_ROOT, "portable_template", "runners")


def expand(v, base):
    if not v:
        return "", None
    s = re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%", lambda m: os.environ.get(m.group(1), m.group(0)), v)
    s = os.path.expandvars(s)
    left = re.findall(r"%[A-Za-z_][A-Za-z0-9_]*%|\$\{?[A-Za-z_]\w*\}?", s)
    if os.sep == "/":
        s = s.replace("\\", "/")
    if not os.path.isabs(s) and not re.match(r"^[A-Za-z]:[\\/]", s):
        s = os.path.join(base, s)
    return os.path.normpath(s), ("unresolved environment variable %s" % left[0]) if left else None


def load_config(path):
    sys.path.insert(0, TEMPLATE_RUNNERS)
    try:
        import game_config
        cfg = game_config.load(path)          # validates the shape exactly like the template runners
    finally:
        sys.path.remove(TEMPLATE_RUNNERS)
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    base = os.path.dirname(os.path.abspath(path))
    p, fm, stt = raw.get("paths", {}), raw.get("funcmaps", {}), raw.get("static_tools", {})
    funcmap = fm.get("push3_map") or fm.get("original_map") or p.get("funcmap") or ""
    want = {"elf": p.get("elf", ""), "funcmap": funcmap, "lifted_dir": p.get("recompiled_cpp_dir", "")}
    for k in ("proof_records", "hle_handlers", "exports", "spu_images", "rsx_supported", "lift_snippets", "mem_guard_log"):
        want[k] = stt.get(k, "")
    inputs = {}
    for k, v in want.items():
        path_, why = expand(v, base)
        exists = bool(path_) and not why and os.path.exists(path_)
        inputs[k] = {"configured": v, "path": path_ if v else "", "exists": exists,
                     "problem": None if exists or not v else (why or "not found on this machine")}
    lvl = str(stt.get("proof_level", "") or "p9").lstrip("pP")
    toc = stt.get("toc", "") or None
    return {"title_id": cfg.game.title_id, "title": cfg.game.title, "key": cfg.game.key, "config": os.path.abspath(path),
            "inputs": inputs, "proof_level": int(lvl), "toc": int(toc, 0) if toc else None}


TOOLS = {"proof": ("elf", "funcmap"), "export-functions": ("funcmap",), "audit-lifted": ("lifted_dir",),
         "wait-graph": ("elf", "funcmap"), "rsx-inventory": ("elf",), "lift-check": ("lift_snippets",),
         "jump-tables": ("elf",), "dep-tree": ("funcmap",), "mem-guard": ("mem_guard_log",),
         "resolve-yellow": ("elf", "funcmap")}


def plan(info):
    ins = info["inputs"]
    out = {}
    for t, need in TOOLS.items():
        miss = [k for k in need if not ins[k]["exists"]]
        if t == "proof" and ins["proof_records"]["exists"]:
            miss = []
        out[t] = {"runs": not miss, "needs": list(need),
                  "missing": [{"input": k, "configured": ins[k]["configured"], "problem": ins[k]["problem"] or "not configured"} for k in miss]}
    return out


# ------------------------------------------------------------------ synthetic fixture set (invented bytes only)
def build_synthetic(d, title_id):
    from . import synth as S
    os.makedirs(d, exist_ok=True)
    TOC = 0x28000
    STUB = {"sys_event_flag_wait": 0x10800, "sys_event_flag_set": 0x10810, "sys_cond_wait": 0x10820}
    a = S.Asm(0x10000)
    rows = []

    def fn(name, addr, body, state="yellow", why="not yet proven"):
        a.pad_to(addr)
        st = a.pc
        body(a)
        rows.append({"addr": "0x%08X" % st, "end": "0x%08X" % a.pc, "size": a.pc - st, "state": state, "why": why, "name": name,
                     "rule": "", "evidence": {}, "checks": []})

    def obj(x, v):
        x.emit(S.lis(3, v >> 16), S.addi(3, 3, v & 0xFFFF))
    fn("leaf_one", 0x10000, lambda x: x.emit(S.li(3, 1), S.BLR))
    fn("leaf_two", 0x10010, lambda x: x.emit(S.li(3, 2), S.BLR))
    fn("computed_jump", 0x10020, lambda x: x.emit(0x7C6903A6, 0x4E800420))          # mtctr r3; bctr (no table)
    fn("thread_a", 0x10100, lambda x: (obj(x, 0x200010), x.call(STUB["sys_event_flag_wait"]), obj(x, 0x200020),
                                       x.call(STUB["sys_event_flag_set"]), x.emit(S.BLR)))
    fn("thread_b", 0x10200, lambda x: (obj(x, 0x200020), x.call(STUB["sys_event_flag_wait"]), obj(x, 0x200010),
                                       x.call(STUB["sys_event_flag_set"]), x.emit(S.BLR)))
    fn("lonely_waiter", 0x10300, lambda x: (obj(x, 0x200030), x.call(STUB["sys_cond_wait"]), x.emit(S.BLR)))
    fn("set_texture", 0x10400, lambda x: x.emit(S.lis(3, 4), S.ori(3, 3, 0x1A04), S.lis(4, 0), S.ori(4, 4, 0x9B21), S.BLR))
    for name, ad in sorted(STUB.items(), key=lambda kv: kv[1]):
        fn(name, ad, lambda x: x.emit(S.li(12, 0), S.BLR), state="green", why="")
        rows[-1].update(rule="import_nid", evidence={"nid_method": "synthetic"})
    data = S.be32([0x10000, TOC, 0x10010, TOC, 0x00040208, 8 | (2 << 5) | (1 << 8), 0x00041A04, (0x86 << 8) | 0x21])
    data += S.be32([7004, 6, 36 + 32, 0, 0, 0, 0, 32, 36]) + b"\x11" * 32
    elf = S.ppu_elf([(0x10000, a.bytes(), 5), (0x20000, data, 6)], entry=0x20000)
    paths = {"elf": os.path.join(d, "SYNTH_%s.elf" % title_id), "funcmap": os.path.join(d, "funcmap_synth.json"),
             "lifted_dir": os.path.join(d, "lifted"), "lift_snippets": os.path.join(d, "lift_snippets.c"),
             "hle_handlers": os.path.join(d, "hle_handlers.txt"),
             "mem_guard_log": os.path.join(d, "mem_guard_trace.jsonl")}
    with open(paths["elf"], "wb") as f:
        f.write(elf)
    with open(paths["funcmap"], "w", encoding="utf-8") as f:
        json.dump({"summary": {"title_id": title_id, "synthetic": True}, "rows": rows}, f, indent=1)
    os.makedirs(paths["lifted_dir"], exist_ok=True)
    with open(os.path.join(paths["lifted_dir"], "ppu_recomp_synth.c"), "w", encoding="utf-8") as f:
        f.write("/* invented lifted code for a dry run */\n"
                "void func_00010000(ppu_context* ctx) {\n    ctx->gpr[3] = 1;\n    return;\n}\n"
                "void func_00010800(ppu_context* ctx) {\n    ps3_hle_call(0x11111111u, ctx); return;\n}\n"
                "void func_00010810(ppu_context* ctx) {\n    ps3_hle_call(0x22222222u, ctx); return;\n}\n"
                "void helper(u32 ea, u32 v) {\n    *(u32*)(vm_base + ea) = v;\n}\n")
    with open(paths["hle_handlers"], "w", encoding="utf-8") as f:
        f.write("0x11111111\n")
    with open(paths["lift_snippets"], "w", encoding="utf-8") as f:
        f.write("/* @insn 0x38640005 */ ctx->gpr[3] = ctx->gpr[4] + 5;\n"
                "/* @insn 0x7C642A14 */ ctx->gpr[3] = ctx->gpr[4] + ctx->gpr[5];\n"
                "/* @insn 0x7C642850 */ ctx->gpr[3] = ctx->gpr[4] - ctx->gpr[5];\n")   # subf is rb - ra: deliberately wrong
    with open(paths["mem_guard_log"], "w", encoding="utf-8") as f:
        f.write('{"seq":1,"timestamp_ns":100,"pc_va":"0x00010000","func_name":"leaf_one","op":"WRITE","guest_addr":"0x00020010","size":4,"old_val":"0x0","new_val":"0x1","violation":"OK","region":"watched"}\n')
        f.write('{"seq":2,"timestamp_ns":200,"pc_va":"0x00010010","func_name":"leaf_two","op":"WRITE","guest_addr":"0x00020010","size":4,"old_val":"0x1","new_val":"0xDEAD","violation":"PROTECTED_WRITE","region":"watched"}\n')
    return paths


# ------------------------------------------------------------------ run
def _run_proof(elf, funcmap, level, toc, out):
    cmd = [sys.executable, "-B", "-m", "forge", "proof", "--elf", elf, "--funcmap", funcmap, "--level", str(level), "--out", out]
    if toc is not None:
        cmd += ["--toc", hex(toc)]
    p = subprocess.run(cmd, cwd=FORGE_ROOT, capture_output=True, text=True)     # own process: one chain level per process
    if p.returncode:
        raise RuntimeError("proof failed: " + p.stderr[-1500:])
    return json.loads(p.stdout)


def run(config, out=None, dry_run=False, synthetic=False, backend="auto"):
    info = load_config(config)
    d = outputs.out_dir(out, "game_report_%s" % (info["title_id"] or "game"), [config])
    w = outputs.Writer(d, [config])
    rep = {"title_id": info["title_id"], "title": info["title"], "config": os.path.relpath(info["config"], FORGE_ROOT).replace(os.sep, "/"),
           "mode": "dry-run" if dry_run else ("synthetic" if synthetic else "real"),
           "inputs": {k: {kk: vv for kk, vv in v.items() if kk != "path"} for k, v in info["inputs"].items()},
           "plan": plan(info), "tools": {}}
    if dry_run:
        rep["counts"] = None
        w.json("game_report.json", rep)
        w.text("game_report.md", render(rep))
        rep["out_dir"] = d
        return rep
    if synthetic:
        sp = build_synthetic(os.path.join(d, "synthetic_inputs"), info["title_id"])
        ins = {k: {"path": v, "exists": True} for k, v in sp.items()}
        for k in ("proof_records", "exports", "spu_images", "rsx_supported"):
            ins[k] = {"path": "", "exists": False}
        rep["plan"] = {t: {"runs": True, "needs": list(n), "missing": []} for t, n in TOOLS.items()}
    else:
        ins = info["inputs"]
    P = lambda k: ins[k]["path"] if ins[k]["exists"] else None
    T = rep["tools"]
    from . import audit_lifted, dep_tree, export_functions, jump_tables, lift_check, mem_guard, resolve_yellow, rsx_inventory, wait_graph
    records = P("proof_records")
    if rep["plan"]["proof"]["runs"]:
        if records:
            T["proof"] = {"status": "loaded", "records": "static_tools.proof_records"}
        else:
            r = _run_proof(P("elf"), P("funcmap"), info["proof_level"], info["toc"], os.path.join(d, "proof"))
            records = r["records"]
            T["proof"] = {"status": "ran", **{k: r[k] for k in ("level", "yellow_rows_tried", "proven", "rejected_with_reason", "by_rule")}}
    if rep["plan"]["export-functions"]["runs"]:
        r = export_functions.run(P("funcmap"), records, os.path.join(d, "export_functions"))
        T["export-functions"] = {"status": "ran", **{k: r[k] for k in ("exported_green", "yellow_not_exported", "not_code_excluded")}}
    if rep["plan"]["audit-lifted"]["runs"]:
        r = audit_lifted.run(P("lifted_dir"), P("hle_handlers"), os.path.join(d, "audit_lifted"), P("exports"))
        T["audit-lifted"] = {"status": "ran", "files": r["files"], "findings": r["findings"], "by_rule": r["by_rule"]}
    if rep["plan"]["wait-graph"]["runs"]:
        spu = [P("spu_images")] if P("spu_images") else []
        r = wait_graph.run(P("elf"), P("funcmap"), spu, os.path.join(d, "wait_graph"), info["toc"])
        T["wait-graph"] = {"status": "ran", **{k: r[k] for k in ("sync_sites", "objects", "cycles", "unmatched_waits", "spu_sites")}}
    if rep["plan"]["rsx-inventory"]["runs"]:
        r = rsx_inventory.run(P("elf"), P("rsx_supported"), P("funcmap"), os.path.join(d, "rsx_inventory"))
        T["rsx-inventory"] = {"status": "ran", **{k: r[k] for k in ("method_sites", "texture_formats", "surface_color_formats",
                                                                   "vertex_programs", "fragment_programs", "unsupported_gaps")}}
    if rep["plan"]["lift-check"]["runs"]:
        r = lift_check.run(P("lift_snippets"), 16, 20261217, backend, None, None, os.path.join(d, "lift_check"))
        T["lift-check"] = {"status": "ran", "instructions": r["instructions"], "by_status": r["by_status"], "backend": r["backend"]}
    if rep["plan"]["jump-tables"]["runs"]:
        r = jump_tables.run(P("elf"), P("funcmap"), info["toc"], None, None, os.path.join(d, "jump_tables"))
        T["jump-tables"] = {"status": "ran", "bctr_sites": r["bctr_sites"], "tables_found": r["tables_found"], "valid_tables": r["valid_tables"], "total_branches": r["total_branches"]}
    if rep["plan"]["dep-tree"]["runs"]:
        r = dep_tree.run(P("funcmap"), P("elf"), None, 10, 4, os.path.join(d, "dep_tree"))
        T["dep-tree"] = {"status": "ran", "call_edges": r["call_edges"], "top_blocker": r["top_blocker"], "top_sole_blocker_unlocks": r["top_sole_blocker_unlocks"]}
    if rep["plan"]["mem-guard"]["runs"]:
        r = mem_guard.analyze(P("mem_guard_log"), os.path.join(d, "mem_guard"))
        T["mem-guard"] = {"status": "ran", "total_events": r["total_events"], "total_violations": r["total_violations"], "first_violation_kind": r["first_violation_kind"]}
    if rep["plan"]["resolve-yellow"]["runs"]:
        r = resolve_yellow.run(P("elf"), P("funcmap"), os.path.join(d, "resolve_yellow"), info["toc"], info["title_id"])
        T["resolve-yellow"] = {"status": "ran", "rows_examined": r["rows_examined"], "before": r["before"], "after": r["after"],
                               "diagnosis_counts": r["diagnosis_counts"], "green_without_proof": len(r["green_without_proof"])}
    for t, pl in rep["plan"].items():
        if not pl["runs"]:
            T[t] = {"status": "skipped", "reason": "; ".join("%s: %s" % (m["input"], m["problem"]) for m in pl["missing"])}
    # exact counts (None = that tool did not run; never a percent)
    ex = T.get("export-functions", {})
    pr = T.get("proof", {})
    yellow = ex.get("yellow_not_exported")
    rej = pr.get("rejected_with_reason") if pr.get("status") == "ran" else None
    rep["counts"] = {
        "proven_functions": ex.get("exported_green"),
        "rejected_with_reason_functions": rej,
        "unresolved_yellow_functions": (yellow - rej) if (yellow is not None and rej is not None) else yellow,
        "audit_findings": T.get("audit-lifted", {}).get("findings"),
        "audit_findings_by_rule": T.get("audit-lifted", {}).get("by_rule"),
        "wait_graph_cycles": T.get("wait-graph", {}).get("cycles"),
        "wait_graph_unmatched_waits": T.get("wait-graph", {}).get("unmatched_waits"),
        "rsx_unsupported_gaps": T.get("rsx-inventory", {}).get("unsupported_gaps"),
        "lift_check_mismatches": T.get("lift-check", {}).get("by_status", {}).get("mismatch", 0) if "lift-check" in T and T["lift-check"]["status"] == "ran" else None,
        "jump_tables_found": T.get("jump-tables", {}).get("tables_found"),
        "dep_tree_top_sole_blocker_unlocks": T.get("dep-tree", {}).get("top_sole_blocker_unlocks"),
        "mem_guard_violations": T.get("mem-guard", {}).get("total_violations"),
        "resolve_yellow_after": T.get("resolve-yellow", {}).get("after"),
    }
    rep["note"] = "Counts are exact tool outputs. Function counts are NOT the share of the game that is playable; no percent is given."
    w.json("game_report.json", rep)
    w.text("game_report.md", render(rep))
    rep["out_dir"] = d
    return rep


def render(rep):
    L = ["# game-report: %s (%s)" % (rep["title_id"], rep["title"]), "", "Config: %s  Mode: %s" % (rep["config"], rep["mode"]), "",
         "| Tool | Status | Detail |", "|---|---|---|"]
    for t, pl in rep["plan"].items():
        tr = rep["tools"].get(t)
        if tr is None:
            st = "would run" if pl["runs"] else "would skip"
            det = "; ".join("%s (%s)" % (m["input"], m["problem"]) for m in pl["missing"]) or "inputs present"
        else:
            st = tr["status"]
            det = tr.get("reason") or ", ".join("%s=%s" % (k, v) for k, v in tr.items() if k != "status")
        L.append("| %s | %s | %s |" % (t, st, det))
    if rep.get("counts"):
        L += ["", "## Exact counts", "", "| Count | Value |", "|---|---|"]
        L += ["| %s | %s |" % (k, "n/a (tool did not run)" if v is None else v) for k, v in rep["counts"].items()]
        L += ["", rep.get("note", "")]
    return "\n".join(L) + "\n"
