# saud-tools-clean

Original PS3-to-PC static-recompilation helper tools by the repository owner (see `NOTICE`): the SAUD Hub / SAUD Sword
(function maps, PS3 ELF/PRX/NID analysis, pre-flight boards, Part Switch bisecting, SPU replay compare, game registry),
the SAUD PS3 Forge (read-only analysis library + MCP server), the yellow-function proof engine (passes 4-7) and its
portable multi-game template, the Radar capture checker, the Physics Inspector, the Audio Tool, the Strategic Engine
experiments and the Hermes memory scripts. They are built to work next to
[ps3recomp](https://github.com/sp00nznet/ps3recomp) projects, with RPCS3 used only as an external reference program.

> Function coverage % is NOT the % of the game that is playable.

## Project Goal

Created by **Saud Hamad Alsuwaileh (Kuwait)**. The long-term goal of `saud-tools-clean` is to build clean-room, verifiable static analysis and helper tooling aimed at reaching 100% verified function translation across PlayStation 3 games — starting with *Ratchet & Clank: Quest for Booty* (`BCES00301`) as the first reference milestone — while clearly tracking automated vs. manual function resolution progress and keeping every output reproducible and legally clean.

No game files, firmware, keys or lifted game code are included. You must supply your own legally obtained game files.
No RPCS3 or other GPL code is included.

Ratchet & Clank BCES00301 PC-port status and handoff for new contributors: [ratchet_bces00301_status_20261214/HANDOFF.md](ratchet_bces00301_status_20261214/HANDOFF.md)

## What each tool does

| Tool | Folder | What it does |
|---|---|---|
| SAUD Hub / Sword | `saud_hub/` | Desktop app (`fcg_app.pyw`) and tools: function map and green/yellow/red status per function (`hub_funcmap.py`, `fcg_engine.py`), original-vs-converted coverage, pre-flight board (`hub_preflight.py`), Part Switch bisecting (`fcg_partswitch.py`), water-boundary A/B test (`fcg_waterboundary.py`), SPU replay compare (`hub_spureplay.py`), Zword bridge (`hub_zword.py`, `zword_layer.py`), unified window (`hub_unified.py`), and a **game registry** (`hub_games_registry.json`): games are data, not code |
| Physics Inspector | `saud_hub/inspectors/physics/` | Compares PC-build measurements with RPCS3 measurements per game profile; ships one measured fixture so its test runs |
| Game watch | `saud_hub/salem_side/` | Game-watch helper with permission levels |
| SAUD PS3 Forge | `saud_ps3_forge/forge/` | Offline, read-only analysis library: ELF reader, funcmap loader, jump-table proof, veneer classes, call-graph context, PowerPC text decoder (`ppcdis.py`), RTTI class names (`rtti.py`), headless-Ghidra runner, stdio MCP server |
| Proof engine (passes 4-7) | `saud_ps3_forge/engine/` | Proof-rule modules `cfg_p4`..`cfg_p10` and runners `run_p4`..`run_p10` that try to promote yellow (unclear) functions to green with exact control-flow proofs on a **side copy** of a function map. Written against Ratchet & Clank BCES00301; originals are never written. Each pass layers on the previous one |
| Engine tools | `saud_ps3_forge/tools/` | `fdis.py` (read-only function disassembly, needs `capstone`), `classify_yellow.py` (evidence-only classification of yellow functions), `sha_originals.py` (SHA-256 guard for original inputs), `saud_name_verify.py` (SAUD Name Verifier: re-derives function-name claims from the ELF bytes) |
| Analysis scripts | `saud_ps3_forge/analysis/` | One-off investigation scripts used in the passes (EH-function reachability, what-if EH-dead tier, interior labels, import stubs, pass number summaries) |
| Portable template | `saud_ps3_forge/portable_template/` | Runs the proof pipeline on **any** PS3 game from one `games/<TITLE_ID>/game_config.toml`; includes configs for BCES00301, BLUS30471, BLJM60313, NPUA80480 and an empty `_template` |
| Pass reports | `saud_ps3_forge/reports/` | Written reports of passes 1-7, the EH-dead what-if run and the water chain proof |
| Radar | `radar/` | Geometry/audio capture comparison and mesh-stretch checker (`demo/` has invented sample captures) |
| Audio Tool | `audio_tool/` | Audio delay/stutter analysis (`analyze`, `compare`); build/run/fix commands need the separate SAUD Universal Recomp `saud` package |
| Strategic Engine | `strategic_engine/` | Strategic Engine S3-S6 experiments |
| Hermes memory | `hermes_memory/` | Local-assistant memory/time-hook scripts |
| `sf_explorer.py`, `sf_devmem.py` | root | Function-map index and read-only guest-memory reader used by the Hub (`sf_devmem` works on Windows only) |
| Reports | `reports/` | Review reports |

## Static tools summary (v1.0.0)

Author of the v1.0.0 static tools: Saud Hamad Alsuwaileh. Commands run as `python -m forge <command>` from `saud_ps3_forge/`.
See `CHANGELOG.md`.

| Tool | What it proves | Inputs | Outputs | No-emulator |
|---|---|---|---|---|
| `proof` (unified engine, passes 4-10) | Which yellow functions have a recorded deterministic control-flow proof (green) and why the rest stay yellow | Your ELF + funcmap JSON | Side-copy funcmap, `ProofRecord` JSON per function | yes |
| `export-functions` | That every exported range is a proven function (half-open `[start, end)`) | Funcmap JSON (+ proof records) | ps3recomp `--functions` JSON, `--names` JSON, proof sidecar, yellow list | yes |
| `audit-lifted` | Exact locations of 4 lifted-C hazards (guest pointer as host, missing bswap, self stub call, unregistered NID) | Folder of lifted C (+ exports list) | Findings JSON + Markdown | yes |
| `wait-graph` | Static PPU/SPU wait-signal edges, wait cycles and waits with no signaller | Your ELF / SPU images | Graph JSON, DOT, Markdown | yes |
| `rsx-inventory` | Which RSX methods, formats and shader profiles are used and which the backend list does not cover | Your ELF / command buffers / shaders + backend TOML | Inventory JSON + gaps Markdown | yes |
| `lift-check` | Per-instruction agreement between a PPU reference model and the lifted C | Lifted C + instruction words | Match/mismatch JSON per instruction | yes |
| `jump-tables` | Static PS3 PPU jump-table recovery: maps every `(case -> target_va)` branch and validates executable/in-function targets before touching a function | Your ELF (+ optional funcmap JSON) | Jump-table JSON + ASCII/Markdown branch diagrams | yes |
| `dep-tree` | Reverse-dependency and impact-tree tracker: ranks top yellow/red blockers and computes exact sole-blocker unlock cones | Funcmap JSON (`pass10r` or `Proofline`, + optional ELF) | Dependency tree JSON + ASCII/Markdown report | yes |
| `mem-guard` | Clean-room C11 runtime memory auditor (`saud_mem_guard.h`) and trace analyzer that pinpoints the first memory corruption, canary break, or OOB write | Runtime JSONL/CSV trace (or `emit-header` for side integration) | Side C11 headers + incident report JSON & Markdown | yes |
| `resolve-yellow` | Diagnoses every yellow funcmap row (interior label, unbounded jump table, unknown callers, EH-only, untranslated words / padding, other), applies the matching strategy and re-checks; green only with a recorded proof; `guarded`, `not_code` and `interior_label` are separate buckets | `--config games/<TITLE_ID>/game_config.toml` or `--elf` + `--funcmap` (pass10r or Proofline) | `resolve_yellow.json`, `resolve_yellow.md`, side map copy, `guarded_snippets.h` | yes |
| `game-report` | Exact counts from every tool above for one game | `games/<TITLE_ID>/game_config.toml` | One report folder under `runs/` (counts only, no percents) | yes |

## Requirements

* Python 3.10+ (the Forge needs 3.11+ for `tomllib`).
* `pip install -r requirements.txt` (Pillow, numpy, requests, psutil, pywin32 on Windows, capstone for `tools/fdis.py`).
* `tkinter` for the Hub's file dialogs (ships with the python.org installers; on Linux install `python3-tk`).
* Optional: `pytest` (the commands below also work with `python -m unittest` where noted).
* Windows is the primary platform (`.bat` launchers, Win32 window capture). The analysis code and most tests also run on Linux/macOS.
* Your own legally obtained game files (EBOOT.elf, funcmaps, converter output). Nothing of the kind is in this repo.

## Install

```bash
git clone https://github.com/alswylhswd305-pixel/saud-tools-clean
cd saud-tools-clean
python -m pip install -r requirements.txt
```

## Run

### SAUD Hub / Sword

```bash
cd saud_hub
python fcg_engine.py stats                 # works on an empty workspace
python fcg_app.pyw                         # the desktop window (Windows: START_SAUD_SWORD.bat)
```

Games are defined in `hub_games_registry.json`. To use it, copy `hub_config.example.json` to `hub_config.json` and set your own
paths (it is git-ignored); without a `registry_file` entry the Hub uses its legacy `strikeforce_*` configuration keys.

### SAUD PS3 Forge

```bash
cd saud_ps3_forge
cp config.example.toml config.toml         # then set your own paths (or set SAUD_FORGE_DATA, CELLSCOPE_SRC, GHIDRA_HOME, JAVA_HOME)
python -m forge scan                       # readers + CellScope cache + veneer classes + call graph
python -m forge verify                     # jump-table proof
python -m forge serve                      # stdio MCP server
```

See `saud_ps3_forge/README.md` for the safety rules (writes only under `runs/` and `reports/`, SHA-256 guard, no auto-green).

### Proof engine (passes 4-7)

The runners read paths from constants at the top of `run_p4.py` and `engine/og/` (written for the author's Ratchet & Clank workspace;
each is `os.path.expandvars(r"%USERPROFILE%\...")`, so edit them to your layout). `SAUD_ELF` names your own decrypted EBOOT.elf for
`tools/fdis.py`; `SAUD_HUB_DIR` and `SAUD_NAME_VERIFY_DIR` default to this repo's `saud_hub/` and `saud_ps3_forge/tools/`.

### Unified proof engine (`saud_ps3_forge/proof/`)

One interface over passes 4-10: `proof.p4` .. `proof.p10` are numbered rule modules that share `RulePass.run_pass(state, ctx)`
and return `ProofRecord`s (`pass`, `rule`, `addr`, `end`, `state`, `rules_fired`, `evidence`, `reason`). A function is `green`
only when the pass returned a complete recorded proof; every other function stays `yellow` with the exact rejection reason.
These are deterministic, recorded control-flow verification proofs read from ELF bytes, not machine-checked mathematical
proofs (no Coq / Isabelle). The rule code stays in `engine/cfg_p4`..`cfg_p10` and the runners `run_p4`..`run_p10` are unchanged,
so old scripts, tests and reports reproduce identically. `proof/tests/test_proof_unified.py` replays every call the old engine
tests make through the unified engine and requires identical results (green/yellow, reason and raw proof data).

```bash
cd saud_ps3_forge && python -m unittest discover -s proof/tests -t .
```

### Export proofs to ps3recomp (`python -m forge export-functions`)

Exports proven (`green`) function boundaries directly in the JSON format accepted by ps3recomp's
`tools/ppu_lifter.py --functions` (MIT, checked against master `e85647a`: `[{"start": "0x...", "end": "0x..."}, ...]`,
half-open `[start, end)`), along with a sidecar proof file (`functions_proof.json`), a yellow list with the exact reason
each non-exported function stayed yellow (`functions_yellow.json`; no auto-green), and optional `names.json` for
`ppu_lifter.py --names`.

```bash
cd saud_ps3_forge
python -m forge export-functions --funcmap funcmap_result.json --proof-records records.json --out runs/export
```

### Static audit of lifted code (`python -m forge audit-lifted <dir>`)

Scans ps3recomp-generated and HLE C/C++ sources without compiling or running them, and reports `file`, `line`, `rule`,
`confidence`, `message` and the source line (`audit_lifted.json` + `audit_lifted.md`) for four bug classes:
`GUEST_PTR_AS_HOST` (guest EA used as a host pointer without `vm_base`/`g2h`), `MISSING_BSWAP` (2/4/8-byte access to
big-endian guest memory with no byte swap), `SELF_STUB_CALL` (a library/PRX calls its own export through an import stub, or
an entry passes a host address to another entry of the same library) and `UNREGISTERED_NID` (`ps3_hle_call` to a NID with
no registered handler; give `--hle-handlers FILE` for an exact cross-check).

```bash
python -m forge audit-lifted path/to/ppu_recomp_out --hle-handlers handlers.txt [--exports my_prx_exports.json]
```

### Static wait graph (`python -m forge wait-graph`)

Finds PPU/SPU synchronization points from the ELF bytes and the funcmap (read-only): `bl` calls to functions with a proven
(green) sync-API name and direct `li r11,N; sc` system calls (`sys_event_flag`, `sys_event_queue`/`sys_event_port`,
`sys_cond`, `sys_mutex`, `sys_lwmutex`, `sys_lwcond`, `sys_semaphore`, SPURS event flags/semaphores), plus SPU `rdch` /
`rchcnt` / `wrch` channel operations in every SPU ELF embedded in the PPU ELF (or given with `--spu`). It builds a
"who waits for which object, who signals it" graph and reports wait cycles (SCCs of 2+ functions) and waits with no static
signaller (`wait_graph.json` + `wait_graph.md`).

```bash
python -m forge wait-graph --elf EBOOT.elf --funcmap funcmap_result.json [--spu extra_spu.elf] [--toc 0x...]
```

### Static RSX inventory (`python -m forge rsx-inventory`)

A read-only ELF scanner for GCM command-buffer method words (NV4097: static command lists in data, and headers built with
`lis/ori` in code), render-target formats (`SET_SURFACE_FORMAT`), texture formats (`SET_TEXTURE_FORMAT` /
`SET_TEXTURE_OFFSET`), `cellGcm*` call sites (proven funcmap names) and embedded Cg vertex/fragment programs
(`sce_vp_rsx` / `sce_fp_rsx`), each with its virtual and file address. It compares what it finds with a backend support list
(JSON or TOML; example `saud_ps3_forge/forge/data/rsx_backend_supported.example.toml`, edit it to match your backend) and
lists every unsupported format with the exact sites (`rsx_inventory.json` + `rsx_inventory.md`).

```bash
python -m forge rsx-inventory --elf EBOOT.elf --supported my_backend.toml [--funcmap funcmap_result.json]
```

### Per-instruction PPU lift checker (`python -m forge lift-check`)

A clean-room Python reference model of PPU instruction semantics (`forge/ppu_ref.py`; not an emulator: one instruction at a
time, no OS, no GPU, no game loop) covers integer arithmetic/logic (`add addi addis subf mullw ori oris andi. xori rlwinm slw srw
srawi`, plus `addc`/`addo`/record forms), branches (`b bl bc bclr`), big-endian loads/stores (`lbz lhz lwz ld stb sth stw std`
with update and indexed forms), CR0/XER (SO, OV, CA) updates, and a VMX subset (`vaddfp vsubfp vmaddfp vand vor vxor vperm lvx
stvx`). For lifted C split per instruction (`/* @insn 0xWORD */` markers or JSON) it runs seeded random states through both
and reports every differing field (GPRs, CR, XER, LR, CTR, next PC, memory bytes, vector lanes; float lanes allow 1 ulp).
Backends: `cc` (compiles a harness with gcc / clang / cc when present) and `eval` (a deterministic C-subset evaluator, no
compiler needed; used automatically when no compiler is found).

```bash
python -m forge lift-check lifted_snippets.c [--backend auto|cc|eval] [--trials 64] [--seed 20261217]
```

### Portable template (any game)

```bash
cd saud_ps3_forge/portable_template
python -B runners/init_game.py --title-id BLES00000 --title "My game" --elf EBOOT.elf --funcmap funcmap_result.json --copy-elf --dry-run
python -B runners/run_pipeline.py --config games/BLES00000/game_config.toml --check            # read-only check
python -B runners/run_pipeline.py --config games/BLES00000/game_config.toml --stages p4,p5,p6  # long proof run
```

`init_game.py` never overwrites an existing config (`--force` backs it up first) and never touches the original files.
`README_TEMPLATE.md` describes the template in detail. `tests/verify_template.py` is the author's local verification: it needs the
real game files listed in the configs, so it is not part of the test suite below.

### Portable across games (`python -m forge game-report`)

Every v1.0 tool runs from one `games/<TITLE_ID>/game_config.toml` with no game-specific path in code. Inputs: `paths.elf`, the
funcmap (`funcmaps.push3_map` -> `original_map` -> `paths.funcmap`), `paths.recompiled_cpp_dir` and the optional
`[static_tools]` section (`proof_records`, `hle_handlers`, `exports`, `spu_images`, `rsx_supported`, `lift_snippets`,
`proof_level`, `toc`). `python -m forge proof` runs the unified engine on every yellow row (callees must be proven too;
no auto-green). The report gives exact counts (proven, rejected-with-reason and unresolved yellow functions, audit findings by
rule, wait cycles and unmatched waits, RSX gaps, lift-check mismatches) and never a single "percent complete" number.
`--dry-run` only checks the config and lists missing inputs; `--synthetic` runs every tool on invented fixtures. The four
shipped configs (`BCES00301`, `BLUS30471`, `BLJM60313`, `NPUA80480`) are checked by `tests/test_game_report.py`.

```bash
cd saud_ps3_forge
python -m forge game-report --config portable_template/games/BLUS30471/game_config.toml --dry-run
python -m forge game-report --config portable_template/games/BLUS30471/game_config.toml            # your own files
python -m forge game-report --config portable_template/games/BLUS30471/game_config.toml --synthetic
```

### Radar and Audio Tool

```bash
python radar/radar.py --help
python radar/radar.py mesh-check CURRENT_SCAN.json [--reference REFERENCE_SCAN.json] [--out reports/mesh_run]
python audio_tool/audio_tool.py --help
```

## Tests

All tests use invented or synthetic data. Run them from the folder shown.

```bash
cd saud_hub && python -m pytest -q                     # Hub, Sword, physics fixture, game watch
cd saud_ps3_forge && python -m pytest -q tests         # Forge selftests
cd saud_ps3_forge/engine && python run_tests.py        # engine passes 4-10, one process per file
cd saud_ps3_forge && python -m unittest discover -s proof/tests -t .   # unified proof engine
cd radar && python -m pytest -q
```

Tests that need your own game data (for example the Forge tests that read `${SAUD_FORGE_DATA}/EBOOT_copy.elf`, or the real-ELF
checks in the engine, env `SAUD_ELF`) fail or skip when that data is missing. Some `test_hub_registry` checks assume Windows paths.

## Folder map

```
saud_hub/                       Hub / Sword app, tools, tests, example profiles
  inspectors/physics/           Physics Inspector (+ one measured fixture)
  salem_side/                   game-watch helper
saud_ps3_forge/
  forge/  tests/                Forge library and selftests (+ ppcdis.py, rtti.py, test_p4_tools.py)
  engine/                       cfg_p4..p10, run_p4..p10, probe_*, test_cfg_*, run_tests.py
    og/                         overnight_* base analyser the passes layer on
  tools/                        fdis, classify_yellow, sha_originals, saud_name_verify
  analysis/                     investigation scripts
  portable_template/            core/ runners/ games/ reviews/ tests/
  reports/                      written pass reports
radar/  audio_tool/  strategic_engine/  hermes_memory/  reports/
sf_explorer.py  sf_devmem.py
```

### Workspace location

By default every tool stays inside the repository. Point the tools at your own converter workspace with environment variables:

| Variable | Meaning |
|---|---|
| `SAUD_WORKSPACE` | Root of your ps3recomp workspace (default: the original `<ws>/sfauto/tools/saud_hub` layout if present, else the repo root) |
| `SAUD_CODEX_DIR` | Folder the game scanner searches (default: the `Codex` folder inside your Documents folder). Profiles and proof maps use `%SAUD_CODEX_DIR%` as a placeholder for it; the Hub sets it to the parent of the workspace when it is not set |
| `SAUD_RECOMP_SOURCE` | Lifted sources for `redfix/fcg_redfix.py` |
| `SAUD_LLVM_BIN`, `SAUD_RPCS3_DEV_FLASH` | Toolchain / reference paths for the audio tool and AI player |
| `SAUD_HUB_CONFIG` | Alternative `hub_config.json` |
| `SAUD_ELF`, `SAUD_HUB_DIR`, `SAUD_NAME_VERIFY_DIR` | Engine/tool inputs listed above |

Per-game profiles (`*_profiles/*.json`, `games/*/game_config.toml`) are examples from the author's own work; paths in them use
`%USERPROFILE%` and must be adapted to your machine.

## License

Dual-licensed: GNU AGPL-3.0-or-later (see `LICENSE`) or a separate commercial licence (see `COMMERCIAL-LICENSE.md`).
Copyright (C) 2026 the repository owner (see NOTICE). Third-party notices (ps3recomp MIT) are in `NOTICE.md`; `capstone` (BSD) and
Zword (Apache-2.0) are used as external programs/libraries and are not bundled.


## resolve-yellow

```
python -m forge resolve-yellow --config portable_template/games/<TITLE_ID>/game_config.toml --out <fresh folder>
python -m forge resolve-yellow --elf <EBOOT_copy.elf> --funcmap <funcmap.json> [--toc 0x...] --out <fresh folder>
```

For every yellow (and red) row the tool records why it is yellow and tries the matching strategy:

- interior label: merged into its parent only if it is enclosed, has no OPD descriptor, no external b/bc/bl, no fall-through from outside, is not an EH landing pad, and no data word, lis+addi or jump table outside the parent names it. It takes the parent status: green only when the parent is green.
- unbounded jump table: looks for a dominating unsigned bounds check (cmplwi/cmplw/cmpli + conditional branch) on the table index. Verified -> proof recorded. Not verified -> `guarded` with a C bounds guard (log + trap) in `guarded_snippets.h`, never green.
- unknown callers: records OPD descriptors, data pointers, lis+addi materialisations and stores of the address (provenance only, never green by itself).
- EH-only: parses .eh_frame CIE/FDE and LSDA landing pads from the ELF (evidence only).
- untranslated words: separates valid PPC words from data; pure unreferenced alignment padding (nop 0x60000000 or zero 0x00000000) and unreferenced ASCII/data rows become `not_code` with proof.
- rows under a standing `hold:` decision in the map are analysed but never change status.

Inputs are guarded by SHA-256 before and after (`originals_unchanged`). `game-report` also runs it.
