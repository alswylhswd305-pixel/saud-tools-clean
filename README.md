# saud-tools-clean

Original PS3-to-PC static-recompilation helper tools by **Saud Hamad Alsuwailih (Kuwait)**: the SAUD Hub
(function maps, PS3 ELF/PRX/NID analysis, pre-flight boards, Part Switch bisecting, SPU replay compare),
the Radar capture checker, the Physics Inspector, the Audio Tool, the Strategic Engine experiments and the
Hermes memory scripts. They are built to work next to [ps3recomp](https://github.com/sp00nznet/ps3recomp)
projects, with RPCS3 used only as an external reference program.

> Function coverage % is NOT the % of the game that is playable.

No game files, firmware, keys or lifted game code are included. You must supply your own legally obtained
game files. No RPCS3 or other GPL code is included.

## Layout

| Folder | What it is |
|---|---|
| `saud_hub/` | SAUD Hub desktop app and its tools (`fcg_engine.py`, `hub_funcmap.py`, `hub_preflight.py`, `fcg_partswitch.py`, `hub_spureplay.py`, ...) plus per-game example profiles |
| `saud_hub/inspectors/physics/` | Physics Inspector (PC build vs RPCS3 measurements) |
| `saud_hub/salem_side/` | Game-watch helper with permission levels |
| `radar/` | Radar geometry/audio capture comparison and mesh checker (`demo/` has invented sample captures) |
| `audio_tool/` | Audio delay/stutter analysis (`analyze`, `compare`); build/run/fix commands need the separate SAUD Universal Recomp `saud` package |
| `strategic_engine/` | Strategic Engine S3-S6 experiments |
| `hermes_memory/` | Local-assistant memory/time-hook scripts |
| `sf_explorer.py`, `sf_devmem.py` | Function-map index and read-only guest-memory reader used by the Hub (`sf_devmem` works on Windows only) |
| `reports/` | Review reports |

## Quickstart

```bash
git clone https://github.com/alswylhswd305-pixel/saud-tools-clean
cd saud-tools-clean
python -m pip install -r requirements.txt                  # Python 3.10+
cd saud_hub && python -m unittest discover -p "test_*.py"  # Hub tests (invented data only)
python fcg_engine.py stats                                 # works on an empty workspace
```

Most tools were written for Windows (`.bat` launchers, Win32 window capture); the analysis parts and the
tests also run on Linux/macOS.

### Workspace location

By default every tool stays inside the repository. Point the tools at your own converter workspace with
environment variables:

| Variable | Meaning |
|---|---|
| `SAUD_WORKSPACE` | Root of your ps3recomp workspace (default: the original `<ws>/sfauto/tools/saud_hub` layout if present, else the repo root) |
| `SAUD_CODEX_DIR` | Folder the game scanner searches (default `~/Documents/Codex`) |
| `SAUD_RECOMP_SOURCE` | Lifted sources for `redfix/fcg_redfix.py` |
| `SAUD_LLVM_BIN`, `SAUD_RPCS3_DEV_FLASH` | Toolchain / reference paths for the audio tool and AI player |

Per-game profiles (`*_profiles/*.json`) are examples from the author's own work; paths in them use
`%USERPROFILE%` and must be adapted to your machine.

## License

Copyright (C) 2026 Saud Hamad Alsuwailih (Kuwait).
Dual-licensed: GNU AGPL-3.0-or-later (see `LICENSE`) or a separate commercial licence (see
`COMMERCIAL-LICENSE.md`). Third-party notices (ps3recomp MIT) are in `NOTICE.md`.
