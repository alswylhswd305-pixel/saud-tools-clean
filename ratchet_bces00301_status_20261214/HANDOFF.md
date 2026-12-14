# Ratchet & Clank (BCES00301) rc1 PC port: handoff

Status date: 2026-12-14 (Kuwait time, UTC+3). This is a working handoff, not a release. There is **no completion percentage** on purpose:
function-map coverage (98.75% green, see `STATUS.md`) is **not** the share of the game that is playable.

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
* Your own save data (see section 8, item 1: no save file is published).

## 3. Deliberately excluded (legal)

These are **not** in this repo and must never be committed:

* `rc1.exe` and any other built binary or intermediate output: they contain recompiled game code.
* The shader cache (`sf_psolib_v1.bin`): derived from the game's shaders.
* The game itself, all extracted or upscaled assets, saves, and disassembly dumps of game code beyond short addresses and mnemonics in reports.
* The private working log between the owner and the AI assistants: its plan is summarised in this file instead.

**You must rebuild rc1 yourself from your own game copy.** The author's real build scripts are published in `rc1_build/` and explained in **`BUILD_RC1.md`** (toolchain, the stages from the lifted project to the side link, the compile and link commands, the `SAUD_NO_WATER` switch, and the run-time environment of the measured rc1). **Known gaps** are listed there and in section 9: the lifted game code, the objects, two runtime files are **not** in this repository (the AutoConverter package, the `sfauto\fix*` sources and the toolchain versions were added later, see section 9), and the rebuild was never reproduced from this repository on a clean machine. Nothing is invented: where a step is missing it says so.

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
* Proof-engine modules and runners, passes 4-7: `saud_ps3_forge/engine/`; tools: `saud_ps3_forge/tools/`.
* **Passes 8, 9 and 10** (since this update): `pass08_to_pass12/` (engine copies, runners, tests, reports; naming table in its README) and `pass10_p13/` (the P13_ILL0 rule, its tests, reports and verification scripts).
* **Function-map results** (sanitized, review-only): `maps/`.
* **How rc1 was built:** `BUILD_RC1.md`, with the author's scripts and small sources in `rc1_build/`.
* **Findings of 2026-12-14 16:47:** `CLAUDE_FINDINGS_20261214_1647.md` and `proposed_20261214/`. Sections 2-5 are proposals (not applied, not tested). Water (section 1): fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3.
* **Converter, sfauto sources, toolchain:** `rc1_build/autoconv/`, `rc1_build/sfauto/`, `rc1_build/TOOLCHAIN_VERSIONS.md`.
* **Progress clip:** `video/`.
* Portable multi-game template: `saud_ps3_forge/portable_template/`.
* This folder: `README.md` (English and Arabic), `STATUS.md` (numbers), `BUILD_RC1.md`, `HANDOFF.md`.
* **Not in the repo:** lifted game code, objects, exes, the shader cache, saves, game files, private chat logs (the plan and results from them are summarised in this file and in `STATUS.md`).

## 6. How to reach the function-map state

1. Clone the repo, `python -m pip install -r requirements.txt`.
2. Put your own decrypted EBOOT.elf and your own function map somewhere outside the repo. Record SHA-256 of both (`sha_originals.py`).
3. Hub: `cd saud_hub && python fcg_engine.py stats`, then `python fcg_app.pyw` for the green/yellow/red board (copy `hub_config.example.json` to `hub_config.json` and set your paths).
4. Forge (read-only analysis): `cd saud_ps3_forge`, copy `config.example.toml` to `config.toml`, then `python -m forge scan` and `python -m forge verify`.
5. Proof engine: set the environment variables the runners read (`SAUD_WORK_DIR`, `SAUD_ELF`, `SAUD_HUB_DIR`, `SAUD_NAME_VERIFY_DIR`; see the top of each runner) for your layout and run the passes in order on a **side copy** of the map. Each pass layers on the previous one. Passes 8-10 are in `pass08_to_pass12/` and `pass10_p13/`; `pass08_to_pass12/engine/run_all_tests.py` runs all their unit tests (204 run, 0 failed, 6 skipped without a game).
6. Classify what is still yellow with `tools/classify_yellow.py` and disassemble single functions with `tools/fdis.py` (needs `capstone`).

The map reached this way is one input to rc1. Turning it into a running exe is described in `BUILD_RC1.md`, with the gaps listed there and in section 9.

## 7. Current status and open items

Numbers are in `STATUS.md`. Short version: **pass 10 (final, 2026-12-14 16:27)** = 26964 functions, **26626 green (98.75%)**, 337 interior labels, **1 yellow**, 0 red, 0 regressions; proven rows 1532 to 1534; independent verify ok; P13 tests 12/12; Forge self-tests 26/26 (push3 profile 22/26, the same 4 known map-pinned failures).
Two of the three former yellow rows are now **green pending the owner's review, not final**: 0x005B0BD8 (rule `p13_ill0_plainleaf`, flag `p13_ill0_review`) and its dependent 0x005B1754 (`p13_cascade`, flag `p13_ill0_dep_review`). On real hardware the all-zero word at 0x005B0BDC most likely stops the thread, while the lifted copy runs on; the proof analyses the "handler continues" reading. 0x0062BE94 stays yellow.

Open items, in this order:

1. **Water** inside/under the ship: fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3. The cause found and the fix are in `CLAUDE_FINDINGS_20261214_1647.md`, section 1. Next step: compare the side build with RPCS3 at the same spot, and look at the residual glow. Never skip draws.
2. **Performance**: one game thread sits at 100% of a core while the GPU is at 36%. In-stage FPS is 31-44. Sample the hot thread before changing anything.
3. **SPU:** most SPU code already runs as lifted native code; only 64 self-modifying-code sites go to the interpreter (see `CLAUDE_FINDINGS_20261214_1647.md`, section 5). A plan for lifting those sites is written; the first part is not built.
4. **Audio output is unverified** (cellAudio reports READY; nobody has measured actual sound).
5. **Movies are low-resolution assets.** AI upscaling is planned (Real-ESRGAN ncnn, BSD-3 licence); nothing is installed.
6. **The yellow function and the two review rows**: 0x0062BE94 is still yellow; 0x005B0BD8 and 0x005B1754 are green only pending review (item 6 below).
7. **Animation issues** reported by the owner: **not yet measured or diagnosed.** No capture, no numbers, no cause.

## 8. How to continue (step by step)

Do the items in order unless blocked. For each: first concrete action, how to verify, item-specific safety.
All the global rules in section 4 apply to every item.

### Item 0. Get a runnable rc1 (prerequisite, known gap)

* **First action:** with your own game copy, reproduce the function map (section 6), then follow `BUILD_RC1.md` stage by stage with your own paths. Start with the gaps listed there: you need the AutoConverter output (the lifted project) for your game, the `sfauto\fix*` sources or your own replacements, and a ps3recomp checkout (MIT). Do not copy any binary from anyone.
* **Verify:** the exe boots to the menu on your machine and the menu FPS is in the same range as the table in `STATUS.md` (around 81 FPS on the author's machine; yours will differ).
* **Safety:** build into a new side folder; keep the exe and shader cache out of git (add them to `.gitignore` before you build).

### Item 1. Water inside/under the ship

* **Status (2026-12-14, after 16:57):** fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3. The side build uses the blend-colour change in `proposed_20261214/` (patch script and two diffs). Use the side build, not plain rc1, for the comparison below.
* **Scene access (honest note):** **no save file is published.** Save data is game/user data and cannot ship in this repo. You must reach the ship scene in your own copy of the game, or create your own save there, in both rc1 and RPCS3.
* **First action:** stand at the same spot and camera angle in rc1 and RPCS3 and capture one frame in each with a frame-capture tool (for example RenderDoc, MIT licence; check the licence yourself before installing). Save captures to a side folder.
* **Verify:** per water draw, compare in both captures: draw count and order, shaders, depth values, blend state, texture sampling. The existing water-boundary A/B script (`saud_hub/fcg_waterboundary.py`) and the proof in `saud_ps3_forge/reports/WATER_CHAIN_PROOF.md` show what has already been established. After a fix, re-capture and diff again; frames must match the RPCS3 reference as closely as you can measure, with a before/after image pair.
* **Safety:** never skip or disable draws to make water look right; changes go in side files only; the game files stay untouched; captures contain game data, so do not commit them.

### Item 2. Performance (below target)

* **First action:** record a baseline (FPS, frame time, draws per frame, per-thread CPU, GPU load) with a tool such as PresentMon (MIT) and the Windows resource tools, at a fixed scene. Then take **sampling-profiler samples of the saturated game thread** and list the top functions by time. **Change nothing until this list exists.**
* **Verify:** same scene, same settings, before and after: frame time and thread loads. A target FPS is not defined in this repo; agree one first. Also confirm the picture is unchanged (frame diff).
* **Safety:** no frame-rate caps are the baseline (D3D12_VSYNC=0, FPS_CAP=0 in the measured runs). Do not reduce draws, resolution or effects to buy speed. Map hot addresses back to function-map rows before touching any code.

### Item 3. SPU (mostly lifted; the self-modifying-code sites still go to the interpreter)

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

### Item 6. The yellow function and the two rows awaiting review

* **0x005B0BD8 (green pending review):** it contains an all-zero word at 0x005B0BDC. On PowerPC that word is a guaranteed illegal instruction; the lifted copy no-ops it where the PS3 would most likely stop the thread. **First action:** read `pass10_p13/reports/PASS10_REPORT_20261214.md` section 2 and `pass10_p13/cfg_p13.py` (readings A and B), review critically, and check in an RPCS3 run whether the path is ever reached. **Verify:** 12/12 unit tests, audit of all 1527 existing side greens identical, and a decision on what the PS3 handler does on that word. If the decision is reading A, the row must be demoted again.
* **0x005B1754 (green pending review):** calls 0x005B0BD8, so it follows the answer for that row (flag `p13_ill0_dep_review`).
* **0x0062BE94:** a 12-case switch reached through function descriptors. The proof is missing that the jump-table index register r4 is zero-extended at 0x0062BF68. The descriptor at 0x0062BF48 is stored into a run-time handler table (by 0x0065AA6C) and removed by 0x0065A6F8, so its callers cannot be listed statically. **First action:** trace at run time (in RPCS3 or rc1) what values r4 takes when the handler is called. It probably stays yellow in static proof; say so honestly if it does.
* **Safety:** work on a side copy of the map; a row turns green only with an exact proof, never by assumption; no green is granted automatically. The two review rows must not be called final until the owner decides.

### Item 7. Animation issues (not yet measured or diagnosed)

* **First action:** ask the owner for the exact symptom list and the places where each one happens. Nothing about them is recorded here.
* **Verify:** reproduce each in rc1, then record the same moment in RPCS3 (video and, if you can, per-frame bone/transform values with the Radar capture checker in `radar/`). Only then form a hypothesis, and test the common causes one by one (timing/delta-time, SPU-produced data, streaming/load-in, culling) before changing anything.
* **Safety:** same rules; no masking of the symptom.

## 9. Known gaps (summary)

* **rc1 rebuild:** the scripts are published (`rc1_build/`, `BUILD_RC1.md`). The AutoConverter package (`rc1_build/autoconv/`), the `sfauto\fix*` sources (`rc1_build/sfauto/`) and the toolchain versions (`rc1_build/TOOLCHAIN_VERSIONS.md`) are now published too. Still missing: the lifted game code, the objects, `saud_spu_channels.c`, `saud_lv2_register.c`, the ps3recomp lifter and the local changes in the author's ps3recomp checkout. The rebuild was never reproduced from this repository.
* The two review rows (0x005B0BD8, 0x005B1754) are green only pending the owner's review; 0x0062BE94 stays yellow because a memory data-flow proof (every indirect call that reaches 0x0062BF48 passes a zero-extended r3) does not exist in the engine.
* The result maps in `maps/` are sanitized: the engine cannot be run from them; you need your own EBOOT and map.
* 6 of the 204 unit tests and `test_run_p13_leaf` need the real ELF and the author's side map; they were run by the author (see `STATUS.md`), not in this repo's clean-machine run.
* No save file for the ship scene (cannot be published).
* No target FPS defined.
* No measurements yet for audio, SPU, movies or animation.
* The items in sections 2-5 of `CLAUDE_FINDINGS_20261214_1647.md` are proposals only: not applied and not tested. The water fix (section 1) was fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3. Two questions there are open for the owner (the installed ffmpeg is a GPL build; whether the Real-ESRGAN approval of 2026-11-30 covers Ratchet).
