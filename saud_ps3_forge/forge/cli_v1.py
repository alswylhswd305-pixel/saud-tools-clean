# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""v1.0 static subcommands (no emulator, no config.toml needed): each reads only the files you name, guards them by
SHA-256, and writes only into a fresh output folder (default <forge_root>/runs/<timestamp>_<tool>/)."""
import json, os, sys

COMMANDS = {}
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)          # the unified proof engine package (saud_ps3_forge/proof)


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


@command("proof", "unified pass 4-9 proof engine on every yellow funcmap row (recorded control-flow proofs, cascade, no auto-green)")
def _proof(p, args):
    if p is not None:
        p.add_argument("--elf", required=True, help="your own decrypted PPU ELF (read-only)")
        p.add_argument("--funcmap", required=True, help="funcmap_result_*.json (read-only)")
        p.add_argument("--level", type=int, default=9, choices=range(4, 10), help="highest pass of the rule chain (4..9, default 9)")
        p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (default: from the ELF entry descriptor)")
        p.add_argument("--limit", type=int, help="only the first N yellow rows")
        p.add_argument("--out", help="output folder (default runs/<ts>_proof_pN)")
        return
    from proof import runner
    return runner.run(args.elf, args.funcmap, args.level, args.toc, args.out, args.limit)


@command("game-report", "run every static tool from one games/<TITLE_ID>/game_config.toml and report exact counts")
def _report(p, args):
    if p is not None:
        p.add_argument("--config", dest="game_config", required=True, help="games/<TITLE_ID>/game_config.toml")
        g = p.add_mutually_exclusive_group()
        g.add_argument("--dry-run", action="store_true", help="read-only: validate the config and list the inputs each tool would use")
        g.add_argument("--synthetic", action="store_true", help="run every tool on an invented fixture set (no game files)")
        p.add_argument("--backend", choices=("auto", "cc", "eval"), default="auto", help="lift-check backend")
        p.add_argument("--out", help="output folder (default runs/<ts>_game_report_<TITLE_ID>)")
        return
    from . import game_report
    return game_report.run(args.game_config, args.out, args.dry_run, args.synthetic, args.backend)
