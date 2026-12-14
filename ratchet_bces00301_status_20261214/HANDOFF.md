# Ratchet & Clank (BCES00301) rc1 PC port: handoff

Status date: 2026-12-14 (Kuwait time, UTC+3). This is a working handoff, not a release. There is **no completion percentage** on purpose:
function-map coverage (98.74% green, see `STATUS.md`) is **not** the share of the game that is playable.

## 1. What the project is

A static recompilation of the PlayStation 3 game's EBOOT (PowerPC, PPU code) into a native Windows D3D12 executable ("rc1"),
using [ps3recomp](https://github.com/sp00nznet/ps3recomp)-based tooling plus the tools in this repository (function maps,
yellow-function proof engine, PS3 Forge, Hub, Radar, Audio Tool). RPCS3 is used only as an external reference program that you run
and compare against. No RPCS3 or other GPL code is copied into anything here, and none may be.

## 2. What you need

* **Your own legally dumped copy of the game** (title ID BCES00301). The tools check input files against SHA-256 values you record
  from your own copy. This repository ships **no game data of any kind**: no EBOOT/ELF/SELF, PKG, ISO, extracted assets, textures,
  movies, audio, shaders or lifted game code.
* Python 3.11+ (the Forge needs `tomllib`), the packages in `requirements.txt`, Windows as the primary platform.
* RPCS3 installed separately, only as a reference to compare frames, audio and behaviour.
* Your own save data (see `8, item 1: no save file is published).

## 3. Deliberately excluded (legal)

These are **not** in this repo and must never be committed:

* `rc1.exe` and any other built binary or intermediate output: they contain recompiled game code.
* The shader cache (`sf_psolib_v1.bin`): derived from the game's shaders.
* The game itself, all extracted or upscaled assets, saves, and disassembly dumps of game code beyond short addresses and mnemonics in reports.
* The private working log between the owner and the AI assistants: its plan is summarised in this file instead.

**You must rebuild rc1 yourself from your own game copy.** **Known gap:** the exact rc1 rebuild recipe and sources currently exist only on the
author's machine and are **not in this repository**. Nothing here is a complete, tested "build rc1" command list, and none is
invented in this document. What the repo does give you is the analysis side (function map and proof engine, `6`). Recovering or
rewriting the build recipe is the first task for anyone who wants a runnable rc1 (see `8, item 0).

## 4. Safety rules (apply to every step)

1. Originals are read-only. Never write to your game dump, the original function map, or your known-good rc1 build.
2. Work on **side copies**; take a **backup** before every change; record **SHA-256** of every original before and after (`saud_ps3_forge/tools/sha_originals.py`).
3. No deletions of existing files; replaced files go to a "superseded" folder.
4. **Never skip draws (or any work) to hide a bug.** A fix must reproduce the original behaviour, not mask the symptom.
5. No GPL code (RPCS3 included). Reference RPCS3 only by running it and observing. Re-check the licence of every tool you add.
6. Zero regressions: any row that was green must stay green, any measured value that was good must stay good. Measure before and after.
7. Nothing private is committed: no keys or credentials, emails, personal notes or personal paths.

## 5. Where things live

* Pass reports (passes 1-7, EH-dead what-if run, water chain proof): `saud_ps3_forge/reports/`.
* Proof-engine modules and runners (passes 4-10): `saud_ps3_forge/engine/`; tools: `saud_ps3_forge/tools/`.
* Portable multi-game template: `saud_ps3_forge/portable_template/`.
* This folder: `README.md` (English and Arabic), `STATUS.md` (numbers), `pass10_p13/` (draft rule files).
* **Not in the repo yet:** pass 8-9 reports and the pass-9 runners/rules (`cfg_p12`, `run_p11`, `run_p12`). The pass 10 draft files in `pass10_p13/` import them, so they cannot run from this repo alone (known gap).

## 6. How to reach the function-map state

1. Clone the repo, `python -m pip install -r requirements.txt`.
2. Put your own decrypted EBOOT.elf and your own function map somewhere outside the repo. Record SHA-256 of both (`sha_originals.py`).
3. Hub: `cd saud_hub && python fcg_engine.py stats`, then `python fcg_app.pyw` for the green/yellow/red board (copy `hub_config.example.json` to `hub_config.json` and set your paths).
4. Forge (read-only analysis): `cd saud_ps3_forge`, copy `config.example.toml` to `config.toml`, then `python -m forge scan` and `python -m forge verify`.
5. Proof engine: edit the path constants at the top of `run_p4.py` and `engine/og/` for your layout and run the passes in order on a **side copy** of the map. Each pass layers on the previous one.
6. Classify what is still yellow with `tools/classify_yellow.py` and disassemble single functions with `tools/fdis.py` (needs `capstone`).

The map reached this way is one input to rc1. Turning it into a running exe is the part that is a known gap (section 3).

## 7. Current status and open items

Numbers are in `STATUS.md`. Short version: pass 9 = 26964 functions, 26624 green (98.74%), 3 yellow, 0 red, 0 regressions. Pass 10 is a **draft**
(new rule P13_ILL0, 12/12 unit tests, 2 rows gained in the 16:11 run, audit 1527 of 1527 identical): not reviewed by the owner.

Open items, in this order:

1. **Water** inside/under the ship renders wrong. Next step: frame capture of rc1 versus RPCS3 at the same spot, never skipping draws.
2. **Performance**: one game thread sits at 100% of a core while the GPU is at 36%. In-stage FPS is 31-44. Sample the hot thread before changing anything.
3. **SPU code is still interpreted** (instruction by instruction). Static SPU recompilation has not started.
4. **Audio output is unverified** (cellAudio reports READY; nobody has measured actual sound).
5. **Movies are low-resolution assets.** AI upscaling is planned (Real-ESRGAN ncnn, BSD-3 licence); nothing is installed.
6. **The yellow functions**: prove the 3 left (0x005B0BD8, 0x005B1754, 0x0062BE94) match original behaviour.
7. **Animation issues** reported by the owner: **not yet measured or diagnosed.** No capture, no numbers, no cause.

## 8. How to continue (step by step)

Do the items in order unless blocked. For each: first concrete action, how to verify, item-specific safety.
All the global rules in section 4 apply to every item.

### Item 0. Get a runnable rc1 (prerequisite, known gap)

* **First action:** with your own game copy, reproduce the function map (section 6), then locate or rewrite the recomp-to-exe build step with ps3recomp-based tooling. The author's recipe is not in this repo; ask the repo owner for it or rebuild it from the ps3recomp documentation. Do not copy any binary from anyone.
* **Verify:** the exe boots to the menu on your machine and the menu FPS is in the same range as the table in `STATUS.md` (around 81 FPS on the author's machine; yours will differ).
* **Safety:** build into a new side folder; keep the exe and shader cache out of git (add them to `.gitignore` before you build).

### Item 1. Water inside/under the ship

* **Scene access (honest note):** **no save file is published.** Save data is game/user data and cannot ship in this repo. You must reach the ship scene in your own copy of the game, or create your own save there, in both rc1 and RPCS3.
* **First action:** stand at the same spot and camera angle in rc1 and RPCS3 and capture one frame in each with a frame-capture tool (for example RenderDoc, MIT licence; check the licence yourself before installing). Save captures to a side folder.
* **Verify:** per water draw, compare in both captures: draw count and order, shaders, depth values, blend state, texture sampling. The existing water-boundary A/B script (`saud_hub/fcg_waterboundary.py`) and the proof in `saud_ps3_forge/reports/WATER_CHAIN_PROOF.md` show what has already been established. After a fix, re-capture and diff again; frames must match the RPCS3 reference as closely as you can measure, with a before/after image pair.
* **Safety:** never skip or disable draws to make water look right; changes go in side files only; the game files stay untouched; captures contain game data, so do not commit them.

### Item 2. Performance (below target)

* **First action:** record a baseline (FPS, frame time, draws per frame, per-thread CPU, GPU load) with a tool such as PresentMon (MIT) and the Windows resource tools, at a fixed scene. Then take **sampling-profiler samples of the saturated game thread** and list the top functions by time. **Change nothing until this list exists.**
* **Verify:** same scene, same settings, before and after: frame time and thread loads. A target FPS is not defined in this repo; agree one first. Also confirm the picture is unchanged (frame diff).
* **Safety:** no frame-rate caps are the baseline (D3D12_VSYNC=0, FPS_CAP=0 in the measured runs). Do not reduce draws, resolution or effects to buy speed. Map hot addresses back to function-map rows before touching any code.

### Item 3. SPU (still interpreted)

* **First action:** write a design note first: which SPU programs run (list them with a counter from the interpreter), their sizes, and which one is hottest. Pick one small SPU program for a first measured slice.
* **Verify:** replay compare, native result versus interpreter result on the same inputs, bit for bit (the repo has an SPU replay compare in `saud_hub/hub_spureplay.py`). Then measure time per call, native versus interpreted.
* **Safety:** write the recompiler yourself from public Cell/SPU architecture documentation. **No RPCS3 code** (it is GPL); you may run RPCS3 to compare output. The interpreter stays as the fallback and the reference.

### Item 4. Audio (unverified)

* **First action:** run rc1 into a known spot with audio (menu music or an effect) and capture the output with a loopback recorder; also look at the audio-library call counts in the runtime log.
* **Verify:** the capture is not silent, and compared with an RPCS3 recording of the same spot it matches in timing and level (`audio_tool/` has `analyze` and `compare` for delay and stutter). If silent, find where the chain stops (cellAudio queue, mixer, device) with logs.
* **Safety:** captures are game audio: keep them out of git.

### Item 5. Movies (low-res)

* **First action:** list the movie files in your own copy and note their resolution and codec (read only). Pick one short clip as a test.
* **Verify:** upscale the test clip into a side folder, compare it against the original side by side, and check playback timing and audio sync in rc1. Real-ESRGAN (ncnn build, BSD-3 licence) is the planned model; it is **not installed** and you must check its licence and model licences yourself.
* **Safety:** upscaled movies are derived from game data: never commit them. The original movie files are never overwritten.

### Item 6. The three yellow functions

* **0x005B0BD8:** it contains an all-zero word at 0x005B0BDC. On PowerPC that word is a guaranteed illegal instruction; the lifted copy no-ops it where the PS3 would fault. **First action:** read `pass10_p13/cfg_p13.py` (the P13_ILL0 rule and its stated reading A and B), review it critically, and check in an RPCS3 run whether the path is ever reached. **Verify:** 12/12 unit tests, audit of all existing greens identical, and a decision on what the PS3 handler does on that word.
* **0x005B1754:** calls 0x005B0BD8, so it follows the answer for that row.
* **0x0062BE94:** a 12-case switch reached through function descriptors. The proof is missing that the jump-table index register r4 is zero-extended at 0x0062BF68. The descriptor at 0x0062BF48 is stored into a run-time handler table (by 0x0065AA6C) and removed by 0x0065A6F8, so its callers cannot be listed statically. **First action:** trace at run time (in RPCS3 or rc1) what values r4 takes when the handler is called. It probably stays yellow in static proof; say so honestly if it does.
* **Safety:** work on a side copy of the map; a row turns green only with an exact proof, never by assumption; no green is granted automatically.

### Item 7. Animation issues (not yet measured or diagnosed)

* **First action:** ask the owner for the exact symptom list and the places where each one happens. Nothing about them is recorded here.
* **Verify:** reproduce each in rc1, then record the same moment in RPCS3 (video and, if you can, per-frame bone/transform values with the Radar capture checker in `radar/`). Only then form a hypothesis, and test the common causes one by one (timing/delta-time, SPU-produced data, streaming/load-in, culling) before changing anything.
* **Safety:** same rules; no masking of the symptom.

## 9. Known gaps (summary)

* rc1 build recipe and sources are not in this repo.
* Pass 8-9 reports and the pass-9 runner/rule files are not in this repo; pass 10 files here cannot run alone.
* No save file for the ship scene (cannot be published).
* No target FPS defined.
* No measurements yet for audio, SPU, movies or animation.
