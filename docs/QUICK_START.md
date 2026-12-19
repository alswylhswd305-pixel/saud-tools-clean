# Quick Start: PS3 Pipeline with SAUD PS3 Forge

Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
SPDX-License-Identifier: AGPL-3.0-or-later

Welcome! This guide takes you from a fresh clone of `saud-tools-clean` to a first run of a PS3 game build made with
[ps3recomp](https://github.com/sp00nznet/ps3recomp). The SAUD PS3 Forge tools (`python -m forge ...`) are static
analysis helpers: they read your files, never modify them, and write reports into a fresh output folder.

> **Function coverage % is NOT the % of the game that is playable.**
> A funcmap can be 99% green while the game still crashes, shows black screens or misses graphics, because runtime,
> firmware (HLE), SPU and RSX behaviour decide playability.

You must supply your own legally obtained game files. No game files, firmware or keys are included in this repository.

## 1. Prerequisites

- Python 3.11 or newer.
- `git`.
- Optional: `pytest` (tests), a C compiler (`gcc` / `clang`) and `cmake` (lift-check compiler backend and builds),
  Ghidra (`analyzeHeadless`, optional bootstrap helper), `dxc` (optional shader compiler for RSX work).
- A decrypted PS3 PPU executable (ELF) from your own game copy. Encrypted SELF / EBOOT files must be decrypted first.

## 2. Install and verify (one command each)

```bash
git clone https://github.com/alswylhswd305-pixel/saud-tools-clean.git
cd saud-tools-clean
python -m pip install pytest numpy pillow
python -m pytest -q
```

Then check your environment:

```bash
cd saud_ps3_forge
python -m forge doctor
```

All `python -m forge` commands below are run from the `saud_ps3_forge/` folder.

## 3. Pipeline stages

| # | Stage | What it does | Command |
|---|---|---|---|
| 1 | `setup` | Clone, install, run the tests, check the environment | `python -m pytest -q` (from the repository root), then `python -m forge doctor` |
| 2 | `bootstrap` | Build a first function map from your PPU ELF (.opd, symbols, call targets, prologues); candidates are yellow | `python -m forge bootstrap-funcmap --elf game.elf --out runs/bootstrap` |
| 3 | `audit` | Static audit of lifted C/C++ sources: guest pointers, byte swaps, self stub calls, unregistered NIDs | `python -m forge audit-lifted lifted_cpp_dir --out runs/audit` |
| 4 | `resolve-yellow` | Diagnose every yellow row, apply the matching strategy and re-check; green only with a recorded proof | `python -m forge resolve-yellow --elf game.elf --funcmap funcmap.json --out runs/resolve_yellow` |
| 5 | `lift-check` | Compare lifted PPU C against the clean-room PPU reference model, instruction by instruction | `python -m forge lift-check lifted_snippets.c --out runs/lift_check` |
| 6 | `spu-lift-check` | Decode SPU images and list SPU instructions the SPU lifter does not support | `python -m forge spu-lift-check spu_images.elf --json` |
| 7 | `nid-coverage` | List imported firmware NIDs per library and which ones have no HLE handler yet | `python -m forge nid-coverage --elf game.elf --hle-source runtime_src_dir --json` |
| 8 | `proof-stats` | Count auto-resolved vs manual-resolved functions and every state (green, yellow, guarded, not_code, interior, red) | `python -m forge proof-stats funcmap.json` |
| 9 | `build` | Export proven function boundaries for the ps3recomp lifter, then build the ps3recomp project | `python -m forge export-functions --funcmap funcmap.json --out runs/export` |
| 10 | `first-run` | Run the built game, capture its error output, and triage it with doctor | `python -m forge doctor --funcmap funcmap.json --elf game.elf --runtime-log stderr.txt` |

Replace `game.elf`, `funcmap.json` and folder names with your own paths. Every command also accepts `-h` for all options.
Stages 9 and 10 happen inside your ps3recomp project; the forge tools only prepare and check inputs and logs.

## 4. When you are stuck

1. Save the error output of the failing run to a file, for example `stderr.txt`.
2. Run:

   ```bash
   python -m forge doctor --runtime-log stderr.txt
   ```

   Add `--funcmap funcmap.json` and `--elf game.elf` if you have them. Use `--json` for JSON output, or
   `--out doctor_out` to also write `doctor_out/doctor_report.txt` and `doctor_out/doctor_report.json`.
3. Read the **Verdict** (OK / WARN / FAIL) and the hints at the end of the report.
4. If you still need help, open a GitHub issue with the
   [support request template](../.github/ISSUE_TEMPLATE/support-request.md) and paste the whole Doctor Report.

The Doctor Report replaces local home folders and user names with `<USER_HOME>` / `<USER>` and redacts values of
variables whose names look like keys, tokens, secrets, passwords or credentials. Still read the report before posting it.

## 5. Safety rules used by the tools

- Inputs are read-only and guarded by SHA-256 before and after.
- Outputs go to a new folder; existing files are never overwritten.
- Nothing is uploaded anywhere by these tools.
