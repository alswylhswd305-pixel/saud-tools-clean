# Changelog

Author: Saud Hamad Alsuwaileh (Kuwait)

All tools below are static and offline: they read your own files and never run an emulator. Every "green" result has a
recorded proof; everything else stays yellow with an explicit reason. Passes 4-10 are deterministic, recorded
control-flow verification proofs, not Coq/Isabelle formal proofs.

## [1.0.0] - 2026-12-17

### Added
- **Unified proof engine** `saud_ps3_forge/proof/`: one `RulePass` / `run_pass` interface and one `ProofRecord` for passes
  4-10. It wraps the unchanged engine modules `cfg_p4`..`cfg_p10`; a regression test replays every old engine test call
  through the new interface and requires identical results (128 replays, 0 mismatches). `python -m forge proof` runs it.
- **`export-functions`**: writes the proven function list for ps3recomp `tools/ppu_lifter.py --functions`
  (`[{"start","end"}]`, half-open ranges), an optional `--names` file, a proof sidecar and a yellow list with reasons.
- **`audit-lifted`**: static scan of lifted C with 4 rules (GUEST_PTR_AS_HOST, MISSING_BSWAP, SELF_STUB_CALL,
  UNREGISTERED_NID), each with positive and negative tests.
- **`wait-graph`**: static PPU/SPU synchronisation graph (SPU channel reads/writes, sync calls), cycle detection
  (Tarjan SCC) and waits with no signaller.
- **`rsx-inventory`**: static scan of NV4097 command words, texture/surface formats and Cg shader profiles, with gaps
  against a backend support list (`forge/data/rsx_backend_supported.example.toml`).
- **`lift-check`**: per-instruction PPU reference model compared with lifted C, using a C-subset evaluator or a C
  compiler harness.
- **`game-report`**: runs every static tool from `games/<TITLE_ID>/game_config.toml` (new optional `[static_tools]`
  section) and reports exact counts only. Verified on the BCES00301, BLUS30471, BLJM60313 and NPUA80480 configs.
- README sections for every new tool and one summary table.

### Unchanged
- Old entry points (`run_p4`..`run_p10`, existing `python -m forge` commands, the Hub) keep working. No files were deleted.
- Originals stay read-only behind the SHA-256 guard; output goes only to `runs/`, `reports/` or a folder you choose.

### Legal
- Clean-room: no RPCS3 or other GPL code is run, imported or copied. ps3recomp (MIT) file formats are targeted, with
  attribution in `NOTICE.md`. No game files, ELFs, firmware, keys or lifted game code; tests use invented fixtures only.
