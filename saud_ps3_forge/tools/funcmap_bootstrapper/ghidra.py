# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional Ghidra headless integration for the funcmap bootstrapper (Ghidra is Apache-2.0 and runs as an external program;
no Ghidra code is included here).

Finds analyzeHeadless (Linux/macOS) or analyzeHeadless.bat (Windows) under --ghidra-home / GHIDRA_HOME. Always works on a
throw-away project inside the output folder, never modifies the input ELF. When Ghidra is not installed, the status is
"unavailable" and the bootstrapper continues with its own scanners. --ghidra-dry-run only prints the command."""
import csv
import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = "SaudExportFunctions.java"


def find_analyze_headless(ghidra_home=None, platform=None):
    """Return the analyzeHeadless path or None. platform: 'nt' or 'posix' (default: current OS)."""
    home = ghidra_home or os.environ.get("GHIDRA_HOME") or ""
    plat = platform or os.name
    names = ["analyzeHeadless.bat", "analyzeHeadless"] if plat == "nt" else ["analyzeHeadless", "analyzeHeadless.bat"]
    if home:
        for sub in ("support", ""):
            for n in names:
                p = os.path.join(home, sub, n) if sub else os.path.join(home, n)
                if os.path.isfile(p):
                    return p
        return None
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def build_command(exe, project_dir, elf, out_csv):
    return [exe, project_dir, "saud_bootstrap", "-import", elf, "-readOnly", "-scriptPath", HERE,
            "-postScript", SCRIPT, out_csv, "-deleteProject"]


def run_ghidra(elf, out_dir, ghidra_home=None, dry_run=False, timeout=1800, platform=None):
    """-> dict(status, command, functions={pc: name}, message). status: ok | unavailable | dry_run | error"""
    exe = find_analyze_headless(ghidra_home, platform)
    project_dir = os.path.join(out_dir, "ghidra_project")
    out_csv = os.path.join(out_dir, "ghidra_functions.csv")
    cmd = build_command(exe or os.path.join(ghidra_home or os.environ.get("GHIDRA_HOME") or "<GHIDRA_HOME>", "support",
                                            "analyzeHeadless.bat" if (platform or os.name) == "nt" else "analyzeHeadless"),
                        project_dir, os.path.abspath(elf), out_csv)
    if dry_run:
        return {"status": "dry_run", "command": cmd, "functions": {}, "message": "dry run: Ghidra was not started"}
    if not exe:
        return {"status": "unavailable", "command": cmd, "functions": {},
                "message": "analyzeHeadless / analyzeHeadless.bat not found (set --ghidra-home or GHIDRA_HOME)"}
    os.makedirs(project_dir, exist_ok=True)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": "error", "command": cmd, "functions": {}, "message": "%s: %s" % (type(e).__name__, e)}
    funcs = {}
    if os.path.exists(out_csv):
        with open(out_csv, encoding="utf-8", newline="") as f:
            for row in csv.reader(f):
                if len(row) >= 2 and row[0].lower() != "entry":
                    try:
                        funcs[int(row[0], 16)] = row[1]
                    except ValueError:
                        pass
    status = "ok" if p.returncode == 0 and os.path.exists(out_csv) else "error"
    return {"status": status, "command": cmd, "functions": funcs, "returncode": p.returncode,
            "message": (p.stdout or "")[-500:] if status == "ok" else ((p.stderr or "") + (p.stdout or ""))[-800:]}
