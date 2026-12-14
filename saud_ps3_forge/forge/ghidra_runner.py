# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs Ghidra 12.2 headless (Apache-2.0, external program) on a COPY of the Ghidra project inside runs/.

The project is opened with -readOnly -noanalysis, so Ghidra discards every change; outputs go to runs/<date>/.
"""
import json, os, shutil, subprocess, time

from . import safety

HERE = os.path.dirname(os.path.abspath(__file__))


def ensure_project(cfg, log=print):
    p = cfg["paths"]
    dst = p["ghidra_project_dir"]
    safety.safe_path(dst, p["forge_root"])
    if not os.path.isdir(dst):
        log("copying Ghidra project (side copy) -> %s" % dst)
        shutil.copytree(p["ghidra_project_src"], dst)
    return dst


def write_targets(ctx, path, rows):
    lines = ["%s %s %X" % (r["addr"][2:], r["end"][2:], ctx.toc_for(int(r["addr"], 16))) for r in rows]
    safety.write_text(path, "\n".join(lines) + "\n", ctx.root)
    return len(lines)


def run_script(cfg, script, args, out_dir, timeout=None, log=print):
    p = cfg["paths"]
    root = p["forge_root"]
    proj = ensure_project(cfg, log)
    safety.safe_path(out_dir, root)
    os.makedirs(out_dir, exist_ok=True)
    exe = os.path.join(p["ghidra_home"], "support", "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    cmd = [exe, proj, p["ghidra_project_name"], "-process", p["ghidra_program"], "-noanalysis", "-readOnly",
           "-scriptPath", os.path.join(HERE, "ghidra_scripts"), "-postScript", script] + list(args) + \
          ["-log", os.path.join(out_dir, "headless.log"), "-scriptlog", os.path.join(out_dir, "script.log")]
    env = dict(os.environ)
    if p.get("java_home"):
        env["JAVA_HOME"] = p["java_home"]
        env["PATH"] = os.path.join(p["java_home"], "bin") + os.pathsep + env.get("PATH", "")
    t0 = time.time()
    with open(os.path.join(out_dir, "console.txt"), "w", encoding="utf-8") as con:
        rc = subprocess.run(cmd, stdout=con, stderr=subprocess.STDOUT, env=env, timeout=timeout).returncode
    return rc, round(time.time() - t0, 2)


def decompile(ctx, rows, run_dir, log=print):
    """Ghidra C for the given funcmap rows (8-byte stubs are skipped: veneer.py handles them)."""
    out_dir = os.path.join(run_dir, "decomp")
    tpath = os.path.join(out_dir, "targets.txt")
    os.makedirs(out_dir, exist_ok=True)
    n = write_targets(ctx, tpath, rows)
    jl = os.path.join(out_dir, "decomp.jsonl")
    rc, secs = run_script(ctx.cfg, "SaudDecompC.java", [tpath, jl, os.path.join(out_dir, "c")], out_dir, log=log)
    res = []
    if os.path.exists(jl):
        with open(jl, encoding="utf-8") as f:
            res = [json.loads(l) for l in f if l.strip()]
    return {"rc": rc, "seconds": secs, "targets": n, "ok": sum(1 for x in res if x.get("ok")), "rows": res, "jsonl": jl}
