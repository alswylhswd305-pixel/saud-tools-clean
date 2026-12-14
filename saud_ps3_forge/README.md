# SAUD PS3 Forge 1.0.0

**License:** covered by the repository's AGPL-3.0-or-later license (root `LICENSE`) and the separate commercial license (`LICENSE-COMMERCIAL`). See also `LICENSE.md`. Copyright (C) 2026 the repository owner (see NOTICE)

**Setup:** copy `config.example.toml` to `config.toml` and set your own paths (or set `SAUD_FORGE_DATA`, `CELLSCOPE_SRC`, `GHIDRA_HOME`, `JAVA_HOME`). Game files, funcmaps and ELF/EBOOT files are NOT included in this repository; you must supply your own legally obtained copies.

One offline tool that joins:
- **our funcmap** (the most complete function map: 31976 rows for Ratchet BCES00301),
- **CellScope 0.5.1** data (TOC, .opd, imports/NIDs, strings, references), called as a library,
- **Ghidra 12.2 headless** C output (run on a side copy of the project, `-readOnly`),
- **our jump-table proof** (guard dominance, from our own ELF bytes),
- **veneer templates** for 8-byte stubs,
- a **stdio MCP server** (standard library only) for Claude Desktop and Basalt Qwen4.

## Safety rules built in
- Writes only under `runs\` and `reports\` (`forge\safety.py` refuses anything else and never overwrites).
- SHA-256 of every original input is taken before and after each command; a change is a hard failure.
- No delete function exists. Replaced files go to `superseded\`.
- No auto-green: enrichment adds proven names only; `forge_propose_name` writes DRAFT lines to `runs\drafts\`.
- The ghidra-mcp proxy is off by default, loopback only, and never forwards scripts.

## Commands (run inside this folder)
```
py -3.12 -m forge scan                       # readers + CellScope cache + veneer classes + call graph
py -3.12 -m forge verify                     # jump-table proof vs jt / jt2
py -3.12 -m forge export --sample 50         # Ghidra C + enrichment + bundles for the seed-20261211 sample
py -3.12 -m forge export --all-yellow        # FULL batch: all 13504 yellow functions (needs Saud's go-ahead)
py -3.12 -m forge serve                      # stdio MCP server
py -3.12 tests\run_tests.py                  # all selftests
```

## Claude Desktop MCP entry (add it yourself; the forge never edits that config)
```json
"saud-ps3-forge": {
  "command": "<path to your python.exe>",
  "args": ["-m", "forge", "serve"],
  "cwd": "<path to this saud_ps3_forge folder>"
}
```

## Layout
- `forge\safety.py` path confinement, SHA-256 guard
- `forge\config.py` reads `config.toml` / `config.example.toml` (paths only)
- `forge\elfio.py` standalone ELF64 big-endian reader
- `forge\funcmap_io.py` read-only funcmap loader
- `forge\cs_adapter.py` CellScope library call + JSON cache
- `forge\ppcbits.py` PowerPC word helpers
- `forge\jumptables.py` jump-table proof (standalone)
- `forge\veneer.py` 8-byte stub templates
- `forge\ghidra_runner.py` headless Ghidra on a project copy in `runs\`
- `forge\ghidra_scripts\` SaudDecompC.java, SaudJumpTables.java
- `forge\context.py` shared read-only view (TOC per function, call graph, strings)
- `forge\enrich.py` replaces FUN_/_opd_FUN_/DAT_ only with proven facts, adds header
- `forge\bundle.py` per-function .json/.c/.md
- `forge\mcp_server.py` stdio MCP server
- `forge\ppcdis.py` compact PowerPC (PPU) text decoder (integer, branch, load/store forms)
- `forge\rtti.py` C++ class names from the ELF's own RTTI and vtables
- `forge\ghidra_mcp_proxy.py` optional read-only proxy (off)
- `forge\cli.py` command line
- `tests\` selftests (`run_tests.py`)

## Added in release 20261213 (beside `forge\` and `tests\`)
- `engine\` proof-rule modules cfg_p4..cfg_p10, runners run_p4..run_p10, probes, tests (`python run_tests.py`)
- `tools\` fdis.py, classify_yellow.py, sha_originals.py, saud_name_verify.py
- `analysis\` investigation scripts used in the passes
- `portable_template\` the same pipeline for any game, driven by `games\<TITLE_ID>\game_config.toml`
- `reports\` written pass reports
See the repository README for run instructions.
