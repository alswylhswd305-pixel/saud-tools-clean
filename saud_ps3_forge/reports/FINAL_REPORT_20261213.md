# Claude yellow pass 1 - BCES00301 (Ratchet & Clank: Quest for Booty) - 2026-12-13 (Asia/Kuwait)

Side folder: `%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213\`
Nothing was merged into Push 3, the live forge, rc1 or any game file. No deletions, no installs, no publishing, no commits.

## 1. Result in one table (versus Salem's 40 / 3 baseline)

"classified" = own (direct) evidence or proven. One-hop hints ("inferred only") are listed apart and are **not** counted.
"proven" = passes the exact-CFG GREEN proof on the side P4 map (Saud's push3 engine + 2 new rules). It still needs Saud's review before merge.

| | total | classified (baseline) | classified (now) | proven (baseline) | proven (now) | inferred only | remaining unclassified |
|---|---|---|---|---|---|---|---|
| Half 1 (Salem, #1-936) | 936 | 26 (2.78%) | **256 (27.35%)** | 0 | **176 (18.80%)** | 143 | 680 |
| Half 2 (Hermes, #937-1872) | 936 | 14 (1.50%) | **314 (33.55%)** | 3 | **294 (31.41%)** | 30 | 622 |
| All | 1872 | 40 (2.14%) | **570 (30.45%)** | 3 (0.16%) | **470 (25.11%)** | 173 | 1302 |

Source: `classify/progress_vs_baseline.json` (written by the new `forge_progress` tool logic, `Context.progress()`).

Side P4 map totals: GREEN 25092 -> **25562** (94.8005% of 26964 code rows), YELLOW 1872 -> **1402**, regressions **0**,
stop reason "2 consecutive rounds with 0 new greens", 516 s, 4 rounds (`engine/out/P4_SUMMARY_20261213_180843.json`).

Honest limits:
- Of the 470 proven, **225 have no semantic category** (structure proven, purpose unknown) and 110 have only one-hop hints.
- "category" is an evidence category (what the cited strings / class / imports are about), never a claimed function name.
- Salem's 40: 28 are now proven (Half 1: 15, Half 2: 13). The other 12 stay yellow (reasons in WATER_CHAIN_PROOF.md section 3 and in the classification file).

## 2. Baseline check (Saud's stopping point against the files)

| claim | file evidence | match |
|---|---|---|
| 1872 yellow | push3 map: 1872 yellow rows; split halves 936 + 936 | yes |
| 40 classified = 26 H1 + 14 H2 | `salem_out/water_particle_yellow_analysis.json` classes | yes |
| 3 proven: 0x006FE358, 0x006FDC70, 0x006FD738 | Salem report + JSON | yes |
| 0 written into Push 3 | all 1872 incl. those 3 are `yellow` in `funcmap_result_push3.json` (asserted in classify_yellow.py) | yes |
| remaining 1832 = 910 + 922 | 936-26, 936-14 | yes |

Mismatches found (reported only; Salem's files were not edited):
1. `salem_out/jt_6FE358.json` has `"all_in_body": false`, but its target list `0x6FE528..0x6FEA00` lies inside the body `0x006FE358..0x006FF4A4`, as the report itself says.
2. Salem's report names capstone 5.0.7; the venv `side_4tool_json_stage_20261213/.venv` holds capstone **5.0.9** (used read-only by `tools/fdis.py`, nothing installed).

## 3. Proof method (new rules, layered on Saud's overnight_cfg5 readers)

Saud's GREEN definition is unchanged: two ELF readers agree, LR/stack on every path, padding-only tail, lifted C++ call sites == ELF bytes 1:1, start check, M1-M5, all callees green (greatest fixpoint), stop after 2 rounds with 0 gains.

New readers (`engine/cfg_p4.py`), used only where Saud's exact / JT-side / jtg / P3_WIDE readers fail:
- **P4_JTLAND** - a table block reached only by the taken edge of its own `ble` guard (`cmplwi crK,rC,N` with rC == index, or rC = clrlwi(index,24) with an 8-bit shift). Checks: global scan of every b/bc target (exactly one source), no fall-through into the landing, landing is not a function entry or OPD start, no branch target inside the guard stretch, no write to the index / compare register.
- **P4_CJT** - computed jump: exactly 1 mtctr + 1 bcctr, no call, no sc, no CTR-decrementing bc, entry..mtctr straight-line, value-set evaluation (li/lis/addi/addis/add/subf/subfic/rlwinm/ori/mr) gives a finite target set. May extend the body over an unowned gap (<= 0x400 bytes, up to the next row start) only when the targets lie in it; such rows get `p4_boundary_review`.
- **Lifted-C++ table check** - every `switch ((uint32_t)ctx->ctr)` case set in `ppu_recomp_00N.cpp` must equal the ELF table's distinct target set, for every table.

Promotions by final rule (sum 470): p4_cascade 321, p4c_tocswap 110, p4_jtgen_p4jtland 12, p4_jtgen_tocswap_p4jtland 6, p4_scc 5, p4c_sc 5, og_callgreen 4, p4c_tocswap_p3tocswap2 3, p4c_p3tocswap2 1, p4c_tocswap_noret 1, p4c_tocswap_sc 1, p4_jtgen_p4cjt_p4gapext 1.
18 rows use P4_JTLAND, 1 uses P4_CJT + gap (0x00494080); the other 451 use no new jump-table reader and passed in the fixpoint (cascade, SCC group, og cascade) once their callees were green.

Still yellow on the side map (1402) by stage: dependency 967, cfg_reader1 219, start_check 179, boundary 32, lifted_cpp_extra 4, lifted_cpp 1.

## 4. Water / reflection / particle (priority item)

Full card: `reports/WATER_CHAIN_PROOF.md`. Short form:
- The water engine **0x00371EE0 is proven**, with its whole chain: 0x004D7AA0, 0x004D9010, 0x004CED68, 0x004D6808, 0x004D8E88, 0x00494080, 0x006FD738, 0x006FDC70, 0x006FE358 (10 of 10).
- The chain had 2 real roots: **0x00494080** (computed bctr into an unowned 8-word tail; P4_CJT + gap) and **0x006FE358** (second jump table behind a guarded landing; P4_JTLAND). Both match the lifted C++ switches exactly.
- New effect evidence: 0x004E0200 is a slot of the `EffectsConduit::VisualEffectsSubsystem` vtable (RTTI), proven.
- Reflection: **0** yellow functions have any reflection evidence.

## 5. Classification method (`tools/classify_yellow.py`)

Direct tiers, first non-empty wins: Salem's analysis > own strings > RTTI class (`cpp_class:<Name>`) > imports called through veneers.
Inferred (reported apart): callee / caller strings, source-file bracket. A callee with >= 40 callers (e.g. the lwmutex lock wrapper, 158 callers) is a generic helper and does **not** classify its callers.
Fix history (both runs kept): `classify/yellow_classification_run1_untiered.json` used a majority vote over all direct evidence, so 176 functions that only lock a mutex were labelled `thread_sync`; the tiered run (`classify/yellow_classification.json`) fixes that.

Direct categories now: file_io 64 (36 of them `fios::` RTTI classes), thread_sync 37, lua_script 36, audio_or_io 18 (Salem), memory 14, audio 13, gameplay 11, system 9, jobs_spu 9, render_gpu 7, water_fx_dependency 4 (Salem), gameplay_or_audio_name_only 3 (Salem), water 3, libc_runtime 3, compression 2, network 1, particle_fx 1.
RTTI in this EBOOT is sparse: 57 type names, 39 typeinfo objects, 38 vtables, 281 functions in vtables.

## 6. Top remaining root blockers (for pass 2)

| root | dependents | stage / reason (from the P4 attempts log) |
|---|---|---|
| 0x007102D8 (H2) | 437 | cfg_reader1: path leaves the map body at 0x00710340 |
| 0x00561840 (H1) | 359 | cfg_reader1: path leaves the map body at 0x00561CA4 (falls into a yellow row) |
| 0x00560238 (H1) | 348 | cfg_reader1: path leaves the map body at 0x00560294 (falls into a yellow row) |
| 0x00564210 (H1) | 222 | cfg_reader1: jt landing 0x0056495C reachable by fall-through; another bcctr at 0x00564974 |
| 0x00317974 (H1) | 28 | cfg_reader1: call in the body (CTR volatile); landing reachable by fall-through |
| 0x005D2D80 (H1) | 27 | cfg_reader1 |
| 0x0063F5C0 (H2) | 25 | cfg_reader1: table register rewritten |
| 0x0063F6D8 (H2) | 22 | cfg_reader1: table register rewritten |

What I read for 0x007102D8 (facts): the body ends `bl 0x007147E0 ; nop ; mr r3,r29 ; bl 0x0070F0C8 ; nop` with no blr and falls into row 0x00710340 (green `callthru_00717050`, 8 bytes: `bl 0x00717050 ; nop`). 0x00717050 calls a TOC-held handler if set, else 0x00705B60, which writes messages with `sc` (r11 = 0x193) and calls `sys_process_exit`. Callees 0x007147E0 (cfg_reader1: "unsupported write to r1 at 0x00714A64") and 0x0070F0C8 (waits on 0x0070FB60, 0x00714E60) are also yellow.
Hypothesis only (not verified, not used anywhere): the shape matches a C++ throw path (raise -> begin-catch -> terminate).
Proposal (not implemented, needs Saud's boundary review): analyse a row together with a fall-through chunk when the chunk has no other b/bl/OPD reference (not yet checked for 0x00710340) and ends in a proven no-return call. Even then 0x007102D8 also needs a model for the r1 write in 0x007147E0.
Small next rule seen in Salem's audio rows 0x005E8960, 0x005EC274, 0x006C8070: "sc without li r11,N right before" (the syscall number is set earlier).

## 7. Tool improvements (all staged; live forge untouched)

| change | where | test |
|---|---|---|
| P4_JTLAND + P4_CJT readers + lifted switch check | `engine/cfg_p4.py`, runner `engine/run_p4.py`, probe `engine/probe_p4.py` | `engine/test_cfg_p4.py --real`: **22/22 OK** (JTLAND: 1 positive + 11 negatives; CJT: 1 positive + 7 negatives; 2 real-function tests with 10 in-memory mutations of 0x006FE358 / 0x00494080) |
| forge: PPC disassembler (no capstone needed) | `forge_staged/forge/ppcdis.py` (new) | 30 known words cross-checked with capstone listings |
| forge: RTTI reader (Itanium typeinfo / vtables) | `forge_staged/forge/rtti.py` (new) | demangle tests + real WaterEffectsSubsystem vtable == `side_water_20261213/water_vtable_funcs.json` (10 slots) |
| forge MCP: 5 new tools `forge_disasm`, `forge_class_of`, `forge_blocker`, `forge_classify`, `forge_progress` | `forge_staged/forge/mcp_server.py`, `context.py` | through `Server.handle`; progress uses the strict count |
| forge config: Push 3 profile, split halves + attempts logs hashed as originals, `[baseline]` 40/3 | `forge_staged/config.py`, `config_push3.toml` | covered by the safety guard in run_tests |
| yellow classifier with evidence tiers | `tools/classify_yellow.py` | run outputs above |
| capstone word-by-word lister (data printed as .long) | `tools/fdis.py` | used for all listings in this report |
| SHA proof tool (refuses to overwrite) | `tools/sha_originals.py` | before / after files below |

Forge selftest on the staged copy: **26/26 OK** (19 original + 7 new), `originals_unchanged: true` (`forge_staged/reports/selftest_20261213_182130.json`). Earlier baseline run before my changes: 19/19 OK (`selftest_20261213_181048.json`).
Review diff for merge: `reports/forge_staged_vs_original.diff` (755 lines; forge/config.py, context.py, mcp_server.py, new ppcdis.py, rtti.py, tests/test_mcp.py, new tests/test_p4_tools.py, config.toml forge_root, config_push3.toml).
The original forge tests were run with the default config only; they were not run against `config_push3.toml` because several of them check the old JT map by design.

## 8. Needs Saud's OK (nothing done)
1. Merge the 470 side P4 rows into a Push 4 map (each row says "needs Saud review before merge"; 1 row, 0x00494080, also has `p4_boundary_review`).
2. Merge `forge_staged` into the live forge.
3. The fall-through-chunk boundary proposal in section 6.

## 9. Known side-effects (none deleted)
- 3 empty files `engine/out/p4_attempts_20261213_180743.jsonl`, `..._180806.jsonl`, `..._180822.jsonl`: created when probe scripts imported run_p4 before the log was moved into `main()`. Left in place.
- `forge_staged/forge/__pycache__` was copied with the forge folder (files dated 2026-12-11); no new `__pycache__` was created anywhere under `%SAUD_WORK_DIR%` during this pass (checked with find -newer).
- Backups made before edits: `forge_staged/tests/test_mcp.py.bak_20261213_pre_newtools`, `tools/classify_yellow.py.bak_20261213_pre_tiers`, `forge_staged/config.toml.orig_copy`.

## 10. SHA-256 proof (68 originals, before == after, 0 changed)
Before: `proof/sha_before.json` (31 files) and `proof/sha_before_2.json` (68 files); after: `proof/sha_after.json` (68 files). Key ones:

| file | SHA-256 before = after |
|---|---|
| side_overnight_20261213/push3/funcmap_result_push3.json | 98190DE1419F1D766323C6A4FE719269070B81A1A7A8E233AB7313E2F882F206 |
| side_overnight_20261213/push2/funcmap_result_push2.json | 2CCB7B50F639A362534208E49E7EF3EEC0286AC60B088577B4614A7CDD1A8E75 |
| release_candidate/SAUD_PS3_BCES00301_rc1.exe | 75138C6A73B4D18EA5A0494C9E7F0F7E3C2A749837B1574B20A6B9575ECC67CA |
| BCES00301/elf/EBOOT.elf (= EBOOT_side_copy.elf) | 4D35A01D5154D2CA301B813BF293965F96E44E0F964A67A0496B0256C1BF04F1 |
| saud_ps3_forge/config.toml | BA337432F04CA7C7E10E967ECFDA49F3400FA60614596D1BE8F5407EF104DC27 |
| side_split_20261213/split_salem_half1.json | 297E20FD6B62CCAF88F25451D26A2D4D310362F4F3E2442430B2C85855EC3197 |
| side_split_20261213/split_hermes_half2.json | C751FCED5E086552DEEBC8F9AC1EC6D5352604171128B4465AAC628AB1685B29 |
| side_split_20261213/split_verify.json | A19682B42F241928441A270B279E6119D3261F81E9E3CBCF6F0E7DF07A25D24F |
| salem_out/water_particle_yellow_analysis.json | 957FC36845600B9ACF1485D635AA35693DD2F1086489462530408791A634DA0C |

The rest (all salem_out files, the orig hub map, the ghidra / overnight maps, hub_funcmap.py, saud_name_verify.py, the live forge mcp_server.py / jumptables.py, all ppu_recomp_*.cpp) are in the proof files, all unchanged.

## 11. New files (all under the side folder)
- reports: `reports/FINAL_REPORT_20261213.md`, `reports/WATER_CHAIN_PROOF.md`, `reports/forge_staged_vs_original.diff`
- classification: `classify/yellow_classification.json`, `classify/yellow_classification_run1_untiered.json`, `classify/progress_vs_baseline.json`
- proof: `proof/sha_before.json`, `proof/sha_before_2.json`, `proof/sha_after.json`
- engine: `engine/cfg_p4.py`, `engine/run_p4.py`, `engine/probe_p4.py`, `engine/test_cfg_p4.py`; `engine/og/*.py` (unchanged copies of push3 og); `engine/og/STATUS.md`; `engine/og/BCES00301_c7ac8b/` (side P4 map `funcmap_result_SIDE.json`, detail_p4r1..r4_{cfg,libsig,nid,reach,veneer,wrap}.json, evidence_log.csv/.jsonl, method_log.json, untrusted_original_greens.json)
- engine output: `engine/out/P4_SUMMARY_20261213_180843.json`, `engine/out/p4_attempts_20261213_180843.jsonl`, `engine/out/run1_console.txt`, `engine/out/run1_stderr.txt` (empty), 3 empty attempts files (section 9)
- tools: `tools/classify_yellow.py` (+ .bak), `tools/fdis.py`, `tools/sha_originals.py`
- caches / listings: `cache/push3_index.json`, `cache_dis_6FE358.txt`, `cache_dis_564E58.txt`
- forge_staged: full copy of forge/, tests/, README, LICENSE, NOTICE, THIRD_PARTY_NOTICES; new `forge/ppcdis.py`, `forge/rtti.py`, `tests/test_p4_tools.py`, `config_push3.toml`; edited `forge/config.py`, `forge/context.py`, `forge/mcp_server.py`, `tests/test_mcp.py`, `config.toml` (forge_root only); `reports/selftest_*.json`; `runs/cache/`, `runs/selftest_tmp/` (written by the selftests)
