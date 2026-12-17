# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SAUD PS3 Forge command line.  python -m forge <scan|verify|decompile|enrich|export|serve|export-functions|...> [options]

Every command checks the SHA-256 of the original inputs before and after, and writes only under runs/ or reports/.
"""
import argparse, datetime, json, os, sys, time

from . import __version__, config, safety


def _run_dir(root, tag):
    d = os.path.join(root, "runs", datetime.datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + tag)
    safety.safe_path(d, root)
    os.makedirs(d, exist_ok=False)
    return d


def _log(*a):
    print(*a, file=sys.stderr, flush=True)


def _rows(ctx, args):
    if getattr(args, "addr", None):
        out = []
        for x in args.addr:
            r = ctx.fm.row(int(x, 16))
            if r:
                out.append(r)
        return out
    if getattr(args, "all_yellow", False):
        return ctx.fm.yellow()
    return ctx.sample_yellow(args.sample, args.seed)


def cmd_scan(ctx, args):
    from . import veneer
    ctx.load_cellscope()
    ys = ctx.fm.yellow()
    v, vc = veneer.scan(ctx.elf, ys)
    cs = ctx.cs
    cs_set = set(int(k, 16) for k in cs["functions"])
    fm_set = set(ctx.fm.by_addr)
    inside = sum(1 for a in cs_set - fm_set if ctx.fm.containing(a))
    ce, cr = ctx.calls()
    res = {"elf_sha256": ctx.elf_sha, "funcmap_rows": len(ctx.fm.rows), "funcmap_states": ctx.fm.counts(),
           "funcmap_schema_errors": ctx.fm.schema_errors, "cellscope_functions": len(cs_set), "overlap": len(cs_set & fm_set),
           "cellscope_only": len(cs_set - fm_set), "cellscope_only_inside_funcmap_ranges": inside,
           "funcmap_only": len(fm_set - cs_set), "toc_base": cs["toc_base"], "opd_count": cs.get("opd_count"),
           "imports": len(cs["imports"]), "strings": len(cs["strings"]), "cellscope_seconds": cs["seconds"],
           "yellow_8byte_stubs": sum(vc.values()), "veneer_classes": vc,
           "call_edges": sum(len(x) for x in ce.values()), "opd_entries": len(ctx.opd())}
    return res


def cmd_verify(ctx, args):
    from . import jumptables
    p = ctx.cfg["paths"]
    G = [json.loads(l) for l in open(p["ghidra_tables"], encoding="utf-8") if l.strip()]
    labels = jumptables.load_labels(p["labels_scan"]) if p.get("labels_scan") else None
    tg = jumptables.load_targets(p["jt_targets"])
    t0 = time.time()
    acc, rej = jumptables.Verifier(ctx.elf, labels).verify_all(G, tg)
    secs = round(time.time() - t0, 2)
    res = {"ghidra_functions": len(G), "ghidra_tables": sum(len(x.get("tables", [])) for x in G), "accepted": len(acc),
           "rejected": len(rej), "seconds": secs}
    reasons = {}
    for _, _, why in rej:
        reasons[why] = reasons.get(why, 0) + 1
    res["reject_reasons"] = reasons
    for key, k in (("jt_verified_v2", "match_jt2"), ("jt_verified_v1", "match_jt1")):
        if p.get(key) and os.path.exists(p[key]):
            ref = json.load(open(p[key], encoding="utf-8"))
            same = set(ref) == set(acc)
            content = same and all(json.dumps(json.loads(json.dumps(acc[x])), sort_keys=True) == json.dumps(ref[x], sort_keys=True) for x in ref) \
                if isinstance(ref, dict) else None
            res[k] = {"ref_count": len(ref), "same_keys": same, "same_content": content, "kept": len(set(ref) & set(acc))}
    d = _run_dir(ctx.root, "verify")
    safety.write_json(os.path.join(d, "verified_tables.json"), acc, ctx.root)
    safety.write_json(os.path.join(d, "rejected_tables.json"), rej, ctx.root)
    res["run_dir"] = d
    return res


def _decompile(ctx, rows, run_dir):
    from . import ghidra_runner
    big = [r for r in rows if r["size"] != 8]
    bs = int(ctx.cfg.get("ghidra", {}).get("batch_size", 2000))
    allrows, total_s, rcs = [], 0.0, []
    for i in range(0, len(big), bs):
        sub = os.path.join(run_dir, "part%03d" % (i // bs)) if len(big) > bs else run_dir
        r = ghidra_runner.decompile(ctx, big[i:i + bs], sub, log=_log)
        allrows += r["rows"]
        total_s += r["seconds"]
        rcs.append(r["rc"])
        _log("ghidra batch %d: %d/%d ok in %.1f s" % (i // bs, r["ok"], r["targets"], r["seconds"]))
    return {"targets": len(big), "skipped_8byte": len(rows) - len(big), "ok": sum(1 for x in allrows if x.get("ok")),
            "seconds": round(total_s, 2), "rc": rcs}, allrows


def _enrich(ctx, rows, decomp_rows, run_dir):
    from . import bundle, enrich, veneer
    ctx.load_cellscope()
    ctx.calls()
    byaddr = {int(x["func"], 16): x for x in decomp_rows if x.get("ok")}
    tot = {"functions": 0, "veneer": 0, "missing_c": 0, "before": {}, "after": {}, "fun_named": 0, "dat_named": 0,
           "strings_injected": 0, "with_strings": 0, "callers_attached": 0, "callees_attached": 0, "with_callers": 0, "with_callees": 0}
    t0 = time.time()
    for r in rows:
        a = int(r["addr"], 16)
        if r["size"] == 8:
            v = veneer.classify(ctx.elf, a, 8)
            c = v.get("c") or "/* 8-byte stub: %s */\n" % v["kind"]
            c2, st, ex = enrich.enrich_c(ctx, a, c)
            bundle.write(ctx, run_dir, a, c2, st, ex, "veneer:" + v["kind"])
            tot["veneer"] += 1
        elif a in byaddr:
            c2, st, ex = enrich.enrich_c(ctx, a, byaddr[a]["c"])
            bundle.write(ctx, run_dir, a, c2, st, ex, "ghidra12.2+enrich")
        else:
            tot["missing_c"] += 1
            continue
        tot["functions"] += 1
        for k in ("before", "after"):
            for kk, vv in st[k].items():
                tot[k][kk] = tot[k].get(kk, 0) + vv
        tot["fun_named"] += st["fun_named"]
        tot["dat_named"] += st["dat_named"]
        tot["strings_injected"] += st["strings_injected"]
        tot["with_strings"] += 1 if st["strings_injected"] else 0
        tot["callers_attached"] += st["callers"]
        tot["callees_attached"] += st["callees"]
        tot["with_callers"] += 1 if st["callers"] else 0
        tot["with_callees"] += 1 if st["callees"] else 0
    tot["seconds"] = round(time.time() - t0, 2)
    return tot


def cmd_decompile(ctx, args):
    rows = _rows(ctx, args)
    d = _run_dir(ctx.root, "decompile")
    res, _ = _decompile(ctx, rows, d)
    res["run_dir"] = d
    return res


def cmd_enrich(ctx, args):
    import glob
    jl = sorted(glob.glob(os.path.join(args.run, "**", "decomp.jsonl"), recursive=True))
    dec = []
    for p in jl:
        dec += [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
    rows = _rows(ctx, args)
    d = _run_dir(ctx.root, "enrich")
    res = _enrich(ctx, rows, dec, d)
    res["run_dir"] = d
    return res


def cmd_export(ctx, args):
    """decompile + enrich + bundles in one command (use --all-yellow for the full batch)."""
    t0 = time.time()
    rows = _rows(ctx, args)
    d = _run_dir(ctx.root, "export_all" if args.all_yellow else "export")
    dres, dec = _decompile(ctx, rows, os.path.join(d, "decomp_run"))
    eres = _enrich(ctx, rows, dec, d)
    res = {"rows": len(rows), "decompile": dres, "enrich": eres, "total_seconds": round(time.time() - t0, 2), "run_dir": d}
    safety.write_json(os.path.join(d, "export_summary.json"), res, ctx.root)
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m forge", description="SAUD PS3 Forge %s" % __version__)
    ap.add_argument("--config", help="path to config.toml")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("scan", help="readers: ELF + funcmap + CellScope + veneer classes + call graph")
    sp.add_parser("verify", help="jump-table proof on Ghidra switch tables")
    for name in ("decompile", "enrich", "export"):
        p = sp.add_parser(name)
        p.add_argument("--sample", type=int, default=50)
        p.add_argument("--seed", type=int, default=20261211)
        p.add_argument("--all-yellow", action="store_true", help="every yellow function (full batch)")
        p.add_argument("--addr", nargs="*", help="explicit addresses (hex)")
        if name == "enrich":
            p.add_argument("--run", required=True, help="run folder that holds decomp.jsonl")
    sp.add_parser("serve", help="stdio MCP server for Claude Desktop / Basalt")
    from . import cli_v1
    cli_v1.add_parsers(sp)
    args = ap.parse_args(argv)
    if args.cmd in cli_v1.COMMANDS:          # v1.0 static tools: no config.toml, no Context
        return cli_v1.dispatch(args)
    cfg = config.load(args.config)
    from .context import Context
    if args.cmd == "serve":
        from . import mcp_server
        ctx = Context(cfg, need_cellscope=False, log=_log)
        cache = __import__("glob").glob(os.path.join(ctx.root, "runs", "cache", "cellscope_%s.json" % ctx.elf_sha[:16]))
        if cache:
            ctx.load_cellscope()
        mcp_server.main(ctx)
        return 0
    with safety.Guard(config.originals(cfg)) as g:
        t0 = time.time()
        ctx = Context(cfg, log=_log)
        res = globals()["cmd_" + args.cmd](ctx, args)
        res["elapsed_seconds"] = round(time.time() - t0, 2)
    res["originals_unchanged"] = not g.changed
    res["originals_checked"] = len(g.before)
    rep = os.path.join(cfg["paths"]["forge_root"], "reports", "%s_%s.json" % (args.cmd, datetime.datetime.now().strftime("%Y%m%d_%H%M%S")))
    safety.write_json(rep, res, cfg["paths"]["forge_root"])
    out = {k: v for k, v in res.items() if k != "reject_reasons"}
    print(json.dumps(out, indent=1))
    print("report: " + rep)
    return 0
