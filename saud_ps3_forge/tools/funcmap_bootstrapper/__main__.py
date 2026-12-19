# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m funcmap_bootstrapper --elf FILE [--out DIR] ...  (same options as: python -m forge bootstrap-funcmap)"""
import argparse
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "funcmap_bootstrapper"

from .bootstrap import run  # noqa: E402


def add_arguments(p):
    p.add_argument("--elf", required=True, help="your own decrypted PS3 PPU ELF (big-endian ELF64, read-only)")
    p.add_argument("--out", help="output folder (default runs/<ts>_bootstrap_funcmap)")
    p.add_argument("--no-jump-tables", action="store_true", help="do not exclude jump-table targets")
    p.add_argument("--ghidra", choices=("off", "auto", "on", "dry-run"), default="off",
                   help="optional Ghidra headless: auto = use if found, on = request it, dry-run = only show the command")
    p.add_argument("--ghidra-home", help="Ghidra install folder (default env GHIDRA_HOME)")
    p.add_argument("--ghidra-functions", help="function list exported by Ghidra (CSV 'entry,name' or JSON), read-only")
    p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (r2) for jump-table analysis")
    p.add_argument("--min-confidence", choices=("low", "medium", "high"), default="low")


def run_args(a):
    return run(a.elf, a.out, not a.no_jump_tables, a.ghidra, a.ghidra_home, a.ghidra_functions, a.toc, a.min_confidence)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="funcmap_bootstrapper", description=__doc__)
    add_arguments(ap)
    a = ap.parse_args(argv)
    print(json.dumps(run_args(a), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
