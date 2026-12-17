# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""v1.0 static subcommands (no emulator, no config.toml needed): each reads only the files you name, guards them by
SHA-256, and writes only into a fresh output folder (default <forge_root>/runs/<timestamp>_<tool>/)."""
import json, sys

COMMANDS = {}


def command(name, help_):
    def deco(f):
        COMMANDS[name] = (help_, f)
        return f
    return deco


def add_parsers(sp):
    for name, (help_, f) in COMMANDS.items():
        p = sp.add_parser(name, help=help_)
        f(p, None)


def dispatch(args):
    res = COMMANDS[args.cmd][1](None, args)
    print(json.dumps(res, indent=1, default=str))
    return 0 if res.get("originals_unchanged", True) else 1


@command("export-functions", "proven (green) boundaries in ps3recomp ppu_lifter --functions format + proof sidecar + yellow list")
def _export(p, args):
    if p is not None:
        p.add_argument("--funcmap", help="SAUD funcmap_result_*.json (read-only)")
        p.add_argument("--proof-records", help="JSON list of unified proof records (read-only)")
        p.add_argument("--out", help="output folder (default runs/<ts>_export_functions)")
        p.add_argument("--no-names", action="store_true", help="do not write names.json")
        return
    from . import export_functions
    return export_functions.run(args.funcmap, args.proof_records, args.out, names=not args.no_names)


@command("audit-lifted", "static audit of ps3recomp-lifted / HLE C sources: guest pointers, byte swaps, self stub calls, unregistered NIDs")
def _audit(p, args):
    if p is not None:
        p.add_argument("dir", help="folder (or one file) of generated C/C++ sources (read-only)")
        p.add_argument("--hle-handlers", help="NIDs that have an HLE handler: JSON list/dict or one per line")
        p.add_argument("--exports", help="NIDs this library/PRX exports itself: JSON list/dict or one per line")
        p.add_argument("--out", help="output folder (default runs/<ts>_audit_lifted)")
        return
    from . import audit_lifted
    return audit_lifted.run(args.dir, args.hle_handlers, args.out, args.exports)


@command("wait-graph", "static PPU/SPU wait graph from ELF + funcmap: wait cycles and waits with no signaller")
def _wait(p, args):
    if p is not None:
        p.add_argument("--elf", required=True, help="your own decrypted PPU ELF (read-only)")
        p.add_argument("--funcmap", required=True, help="funcmap_result_*.json (read-only; only green names are trusted)")
        p.add_argument("--spu", nargs="*", default=[], help="extra SPU ELF / raw SPU images (read-only)")
        p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (r2) to resolve TOC-slot objects to addresses")
        p.add_argument("--out", help="output folder (default runs/<ts>_wait_graph)")
        return
    from . import wait_graph
    return wait_graph.run(args.elf, args.funcmap, args.spu, args.out, args.toc)


@command("rsx-inventory", "static RSX inventory: GCM method words, texture/render-target formats, Cg shaders, backend gaps")
def _rsx(p, args):
    if p is not None:
        p.add_argument("--elf", required=True, help="your own decrypted PPU ELF (read-only)")
        p.add_argument("--supported", help="backend support list (JSON or TOML); default forge/data/rsx_backend_supported.example.toml")
        p.add_argument("--funcmap", help="optional funcmap (green cellGcm* names -> call sites)")
        p.add_argument("--out", help="output folder (default runs/<ts>_rsx_inventory)")
        return
    from . import rsx_inventory
    return rsx_inventory.run(args.elf, args.supported, args.funcmap, args.out)


@command("lift-check", "per-instruction check of lifted C against the clean-room PPU reference model (seeded random inputs)")
def _lift(p, args):
    if p is not None:
        p.add_argument("snippets", help="lifted C with /* @insn 0xWORD */ markers, or a JSON list of {word, pc, c}")
        p.add_argument("--trials", type=int, default=64, help="random states per instruction (default 64)")
        p.add_argument("--seed", type=int, default=20261217)
        p.add_argument("--backend", choices=("auto", "cc", "eval"), default="auto", help="auto = C compiler if found, else evaluator")
        p.add_argument("--cc", help="C compiler to use (default: gcc, clang or cc on PATH)")
        p.add_argument("--prelude", help="extra C helper definitions (compiler backend)")
        p.add_argument("--out", help="output folder (default runs/<ts>_lift_check)")
        return
    from . import lift_check
    return lift_check.run(args.snippets, args.trials, args.seed, args.backend, args.cc, args.prelude, args.out)
