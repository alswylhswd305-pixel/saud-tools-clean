# AutoConverter package used for the BCES00301 conversion

This folder holds the author's SAUD AutoConverter package (`saud.autoconv`), the tool that produced the first lifted
BCES00301 project. The files are copied unchanged from the author's working folder (latest versions by date, 2026-12-02 to 2026-12-08).
They are the author's own Python tooling. They are **not** the lifter: the lifter is ps3recomp's `tools/ppu_lifter.py` (MIT), which
this package calls as a separate program. No lifted game code is in this folder.

## What produced the BCES00301 project

The conversion log of run `20261204-201134` (2026-12-04, 20:07 to 20:11 Kuwait time) records these commands. Paths are written
relative to your own folders; `<ps3recomp>` is your ps3recomp checkout and `<work>` the AutoConverter work folder of the game.

```
python -m saud convert <your game ISO or folder> [--work <work root>]
```

| Stage | Command recorded in the log |
|---|---|
| decrypt | the owner's RPCS3 `--decrypt` on a work copy (RPCS3 is external and is not shipped) |
| load | `python -B <ps3recomp>\tools\ppu_loader.py <work>\elf\EBOOT.elf -o <work>\out` |
| lift | `python -I -B <ps3recomp>\tools\ppu_lifter.py <work>\elf\EBOOT.elf --functions <work>\out\EBOOT.functions.json --hle-stubs <work>\out\EBOOT.imports.json -o <work>\project\recompiled -j <jobs>` |
| lift_nids | `python -I -B <ps3recomp>\tools\gen_hle_nids.py --all --out <work>\project\recompiled\ppu_hle_nids.cpp` |
| spu | `python -I -B <ps3recomp>\tools\build_spu_workloads.py --input <work>\elf\EBOOT.elf [--input <runtime SPU dump>]... --lifted <work>\project\spu --out <work>\project\spu\spu_workloads.c --constructor --allow-partial --title BCES00301` |

`jobs` is half the CPU count (at least 1), or 2 while another game instance is running. The lift and spu command tails are cut off
in the log lines; the missing arguments are taken from the source (`saud/autoconv.py`, `st_lift` and the spu stage).
The report of that run: all 10 stages passed (boot test, not a full play proof); 22,577 functions, 128 firmware imports,
32 lifted C++ files, 1 of 1 embedded SPU program lifted.

## Files

| File | Role |
|---|---|
| `saud/__init__.py`, `saud/__main__.py` | package and `python -m saud` entry (`convert` calls `autoconv`) |
| `saud/autoconv.py` | the engine: stages preflight, analyze, extract, decrypt, load, project, lift, spu, build, run_test |
| `saud/autoconv_gui.py` | the Tk window around the engine |
| `saud/pkg.py` | PS3 PKG reader (used for PSN packages; not needed for a disc ISO) |
| `saud/toolchain.py` | `python -m saud tools`: finds the build tools and reads their versions |
| `saud/fixmemory.py`, `saud/fixlib.py` | fix memory and fix library used by the engine loop |
| `saud/link_verifier.py` | checks firmware import registrations in the project stage |
| `saud/hangdump.py` | hang diagnosis after a stalled boot test |
| `saud/spu_jobs.py`, `saud/spu_overlay.py`, `saud/spu_wws_jobmods.py` | lifting of SPU jobs, overlays and WWS job modules found at run time |
| `saud/builder.py` | release-candidate builder, used only by the later feature stage |

## Not included, and why

* The ps3recomp tools themselves (`ppu_loader.py`, `ppu_lifter.py`, `gen_hle_nids.py`, `build_spu_workloads.py`, `spu_disasm`,
  `wrap_spu_elf`, `lift_jobmods`): they belong to ps3recomp (MIT). Get them from https://github.com/sp00nznet/ps3recomp.
  Note: in the author's checkout, `tools/ppu_lifter.py` and `tools/spu_lifter.py` have local modifications (see `../../BUILD_RC1.md`).
* `audio_tool.py`: only an optional analyzer after a failed audio check in the play test (its import failure is caught). A different
  version is already in the repository's `audio_tool/` folder.
* Optional modules that the engine imports only in side paths and guards with `try`: `local_ai`, `hoststack`, `fixdb`, `sfauto`.
* The `.saud_tool.json` files, backups (`.bak_*`), the fix-memory database, reports and logs.

## Honest limits

* This package was **not run from this repository**. It expects the ps3recomp checkout, the runtime layer and the HLE pack as sibling
  folders of its own parent folder (see `WS`, `PROJECT_ROOT`, `RUNTIME_LAYER`, `HLE_PACK` at the top of `autoconv.py`).
* The lifted project it writes is game code and is never published.
