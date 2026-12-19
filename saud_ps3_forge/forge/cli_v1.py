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
    text = res.pop("_text", None) if isinstance(res, dict) else None
    if text is not None:                     # tools that print an English table unless --json is given
        print(text, end="" if text.endswith("\n") else "\n")
    else:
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


@command("jump-tables", "static PS3 PPU jump-table analyzer: recover switch tables and (case -> target_va) branches before touching a function")
def _jump_tables(p, args):
    if p is not None:
        p.add_argument("--elf", required=True, help="your own decrypted PPU ELF (read-only)")
        p.add_argument("--funcmap", help="optional funcmap JSON (pass10r or Proofline, read-only)")
        p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (r2); default from ELF entry descriptor")
        p.add_argument("--func", nargs="*", help="optional function address(es) (hex) to inspect")
        p.add_argument("--limit", type=int, help="maximum jump tables to recover")
        p.add_argument("--out", help="output folder (default runs/<ts>_jump_tables)")
        return
    from . import jump_tables
    return jump_tables.run(args.elf, args.funcmap, args.toc, args.func, args.limit, args.out)


@command("dep-tree", "reverse-dependency and impact-tree tracker for pass10r / Proofline funcmaps")
def _dep_tree(p, args):
    if p is not None:
        p.add_argument("--funcmap", required=True, help="funcmap JSON (pass10r or Proofline, read-only)")
        p.add_argument("--elf", help="optional decrypted PPU ELF to extract exact direct call graph (read-only)")
        p.add_argument("--root", nargs="*", help="target function address(es) (hex) to inspect")
        p.add_argument("--top", type=int, default=10, help="rank top N highest-impact blockers when --root is omitted (default 10)")
        p.add_argument("--max-depth", type=int, default=4, help="maximum ASCII tree depth (default 4)")
        p.add_argument("--out", help="output folder (default runs/<ts>_dep_tree)")
        return
    from . import dep_tree
    return dep_tree.run(args.funcmap, args.elf, args.root, args.top, args.max_depth, args.out)


@command("mem-guard", "runtime memory guard: emit clean-room C11 header or analyze JSONL/CSV trace for first corruption")
def _mem_guard(p, args):
    if p is not None:
        sub = p.add_subparsers(dest="mg_action", required=True)
        pe = sub.add_parser("emit-header", help="emit saud_mem_guard.h and side integration config into a fresh folder")
        pe.add_argument("--title-id", default="GENERIC", help="game title ID for side config header")
        pe.add_argument("--guest-min", default="0x00010000", help="valid guest VA minimum (hex)")
        pe.add_argument("--guest-max", default="0x10000000", help="valid guest VA maximum (hex)")
        pe.add_argument("--out", help="output folder (default runs/<ts>_mem_guard_header)")
        pa = sub.add_parser("analyze", help="analyze a JSONL or CSV runtime memory guard trace")
        pa.add_argument("--log", required=True, help="path to JSONL or CSV trace file (read-only)")
        pa.add_argument("--out", help="output folder (default runs/<ts>_mem_guard_analyze)")
        return
    from . import mem_guard
    if args.mg_action == "emit-header":
        return mem_guard.emit_header(args.title_id, args.guest_min, args.guest_max, args.out)
    return mem_guard.analyze(args.log, args.out)


@command("resolve-yellow", "diagnose every yellow funcmap row, apply the matching strategy (interior label, jump-table bounds / guard, callers, EH tables, untranslated words, padding) and re-check; green only with a recorded proof")
def _resolve_yellow(p, args):
    if p is not None:
        p.add_argument("--config", dest="game_config", help="games/<TITLE_ID>/game_config.toml (paths.elf + funcmap)")
        p.add_argument("--elf", help="your own decrypted PPU ELF (read-only); overrides the config")
        p.add_argument("--funcmap", help="funcmap JSON, pass10r or Proofline (read-only); overrides the config")
        p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (r2); default from the config or the ELF entry descriptor")
        p.add_argument("--label", help="label written into the report")
        p.add_argument("--out", help="output folder (default runs/<ts>_resolve_yellow)")
        return
    from . import resolve_yellow
    elf, fm, toc, label = args.elf, args.funcmap, args.toc, args.label
    if args.game_config:
        from . import game_report
        info = game_report.load_config(args.game_config)
        ins = info["inputs"]
        if not elf and ins["elf"]["exists"]:
            elf = ins["elf"]["path"]
        if not fm and ins["funcmap"]["exists"]:
            fm = ins["funcmap"]["path"]
        if toc is None:
            toc = info["toc"]
        label = label or info["title_id"]
    if not elf or not fm:
        raise SystemExit("resolve-yellow: --elf and --funcmap are required (directly or via --config)")
    return resolve_yellow.run(elf, fm, args.out, toc, label, args.game_config)


def _bootstrap_module():
    tools = os.path.join(_ROOT, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    from funcmap_bootstrapper import __main__ as fb
    return fb


@command("bootstrap-funcmap", "PS3-accurate funcmap bootstrapper: .opd (8/24-byte) + .symtab + bl targets + PPC64 prologues, jump-table targets excluded, optional Ghidra headless; candidates are yellow")
def _bootstrap(p, args):
    if p is not None:
        p.add_argument("--elf", required=True, help="your own decrypted PS3 PPU ELF (big-endian ELF64, read-only)")
        p.add_argument("--out", help="output folder (default runs/<ts>_bootstrap_funcmap)")
        p.add_argument("--no-jump-tables", action="store_true", help="do not exclude jump-table targets")
        p.add_argument("--ghidra", choices=("off", "auto", "on", "dry-run"), default="off",
                       help="optional Ghidra headless: auto = use if found, on = request it, dry-run = only show the command")
        p.add_argument("--ghidra-home", help="Ghidra install folder (default env GHIDRA_HOME)")
        p.add_argument("--ghidra-functions", help="function list exported by Ghidra (CSV 'entry,name' or JSON), read-only")
        p.add_argument("--toc", type=lambda x: int(x, 0), help="TOC base (r2) for jump-table analysis")
        p.add_argument("--min-confidence", choices=("low", "medium", "high"), default="low")
        return
    return _bootstrap_module().run_args(args)


@command("proof-stats", "count auto-resolved vs manual-resolved functions and every state (green, yellow, guarded, not_code, interior_label, red) per game")
def _proof_stats(p, args):
    if p is not None:
        p.add_argument("inputs", nargs="+", help="funcmap JSON(.gz), proof records JSON, resolve-yellow output, or status folders (read-only)")
        p.add_argument("--game", help="game name used for all inputs (default: title_id / game in the file, or folder name)")
        p.add_argument("--all-maps", action="store_true", help="keep every funcmap of a game instead of only the newest")
        p.add_argument("--json", action="store_true", help="print the JSON report instead of the table")
        p.add_argument("--out", help="output folder (default runs/<ts>_proof_stats)")
        return
    from . import proof_stats
    return proof_stats.run(args.inputs, args.game, args.out, args.all_maps, args.json)


@command("spu-lift-check", "static SPU instruction coverage: decode SPU ELF32 / raw SPU images and list instructions the SPU lifter does not support")
def _spu_lift(p, args):
    if p is not None:
        p.add_argument("inputs", nargs="+", help="SPU ELF32, raw SPU image, or PPU ELF64 with embedded SPU images (read-only)")
        p.add_argument("--supported", help="SPU lifter table: JSON list / object or one mnemonic per text line")
        p.add_argument("--lifted", help="lifted SPU C/C++ file or folder (/* spu: MNEMONIC */ comments or spu_MNEMONIC() calls)")
        p.add_argument("--functions", help="SPU function start addresses (JSON list or one hex address per line)")
        p.add_argument("--raw", action="store_true", help="treat inputs as raw SPU images even if they start with an ELF header")
        p.add_argument("--base", type=lambda x: int(x, 0), default=0, help="local-store address of a raw image (default 0)")
        p.add_argument("--no-embedded", action="store_true", help="do not scan PPU ELF64 inputs for embedded SPU images")
        p.add_argument("--json", action="store_true", help="print the JSON report instead of the table")
        p.add_argument("--out", help="output folder (default runs/<ts>_spu_lift_check)")
        return
    from . import spu_lift_check
    return spu_lift_check.run(args.inputs, args.supported, args.lifted, args.functions, args.out, args.raw, args.base,
                              not args.no_embedded, args.json)


@command("nid-coverage", "pre-lift firmware NID coverage: imported NIDs per library from the PRX import tables vs HLE handlers")
def _nid_cov(p, args):
    if p is not None:
        p.add_argument("--elf", help="your own decrypted PS3 PPU ELF64 or PRX ELF32 (read-only)")
        p.add_argument("--imports-json", help="fallback import list: [{module, nid}] or {module: [nid, ...]} (read-only)")
        p.add_argument("--handlers", nargs="*", default=[], help="handler NID lists: JSON list / dict or one NID per text line")
        p.add_argument("--hle-source", help="runtime / HLE C/C++ file or folder with REGISTER_NID / NID_0x... registrations")
        p.add_argument("--json", action="store_true", help="print the JSON report instead of the table")
        p.add_argument("--out", help="output folder (default runs/<ts>_nid_coverage)")
        return
    from . import nid_coverage
    return nid_coverage.run(args.elf, args.imports_json, args.handlers, args.hle_source, args.out, args.json)


@command("doctor", "environment and project self-diagnostic: toolchain, SAUD_*/RECOMP_* variables, optional funcmap / ELF / runtime log triage; one copy-paste report")
def _doctor(p, args):
    if p is not None:
        p.add_argument("--repo", help="repository folder for the git commit check (default: nearest git repository)")
        p.add_argument("--funcmap", help="funcmap JSON or .json.gz (read-only): row counts per state")
        p.add_argument("--runtime-log", help="runtime log such as stderr.txt (read-only): error / crash / stub signatures")
        p.add_argument("--elf", help="your own decrypted PS3 PPU ELF64 or SPU ELF32 (read-only): header sanity check")
        p.add_argument("--json", action="store_true", help="print the JSON report instead of the text report")
        p.add_argument("--out", help="output folder for doctor_report.txt and doctor_report.json (default: print only)")
        return
    from . import doctor
    return doctor.run(args.repo, args.funcmap, args.runtime_log, args.elf, args.json, args.out)
