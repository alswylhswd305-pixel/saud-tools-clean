# Yellow pass 2 report (BCES00301), 2026-12-13

Claude, side folder `side_claude_yellow_20261213\pass2\`. All numbers below were read from the output files named here. Nothing was merged, committed, deleted or published. Originals unchanged (72 of 72 files, same SHA-256 before and after).

## 1. Result

| | pass 1 (P4) | pass 2 (P5) | change |
|---|---|---|---|
| GREEN rows in the side map | 25562 | 25967 | +405 |
| YELLOW rows in the side map | 1402 | 997 | -405 |
| RED | 0 | 0 | 0 |
| green % of 26964 code rows | | 96.3025 | |
| regressions vs pass-1 greens | 0 | 0 | |

Run: `pass2\engine\run_p5.py`, 3 rounds, 571 s, stopped after 2 rounds with 0 new greens. Round 1 gained 405 (396 P5 rows + 8 chunk rows + 1 row from Saud's og cascade, `wrap`). Rounds 2 and 3 gained 0.

Strict progress on the 1872 split rows (forge `Context.progress()` with `forge_staged\config_push3.toml`, same numbers as `pass2\report_numbers.py`):

| | total | classified | proven ready-green | inferred only | remaining |
|---|---|---|---|---|---|
| Half 1 (Salem) | 936 | 583 (62.29%) | 557 (59.51%) | 23 | 353 |
| Half 2 (Hermes) | 936 | 333 (35.58%) | 318 (33.97%) | 28 | 603 |
| All | 1872 | 916 (48.93%) | 875 (46.74%) | 51 | 956 |
| pass 1, All | 1872 | 570 (30.45%) | 470 (25.11%) | 173 | 1302 |
| Salem baseline | | 40 (26 + 14) | 3 | | |

Definition: classified = direct evidence or proven ready-green; inferred-only is counted apart; remaining = total - classified. "Inferred only" fell from 173 to 51 because 122 rows that only had inferred evidence are now proven.

- All 470 pass-1 proofs are still proven (0 lost). The water chain is still 10 of 10 proven.
- Salem's 40: 34 proven (was 28). The 6 not proven: 0x003A1F9C (start_check), 0x003A1FA4, 0x003A2060, 0x005E8960, 0x005EC274, 0x006C8070 (cfg_reader1).
- 449 proven rows still have no semantic category (proof of code shape, not of meaning).

## 2. New rules (cfg_p5.py, run_p5.py), tests 18 of 18 OK

`pass2\engine\test_cfg_p5.py --real`: 18 tests, all OK. The pass-1 P4 tests were re-run unchanged in `engine\`: 22 of 22 OK.

| rule | what it accepts | refuses |
|---|---|---|
| P5_VENEER_NORET | an exact 7-word TOC veneer (`std r2,40(r1); addis/addi r2; lis/addi-or-ori r11; mtctr r11; bctr`) is no-return iff its target is | any other word, any extra word before padding |
| P5_UNION | a row whose path leaves its map body may be analysed together with up to 3 following rows (at most 0x2000 bytes) | a gap between rows; a chunk that is an OPD target; any branch into a chunk from outside the union; the union still leaving |
| P5_TRAMP | the lifter's trampoline form `g_trampoline_fn = (void(*)(void*))func_X; return;` as the C++ hand-over for fall-into-noreturn | |
| P5_SJLJ | call sites wrapped as `SAUD_GUEST_LONGJMP(ctx, func_X(ctx)...)` / `SAUD_GUEST_SETJMP(...)` count as the same call (macros in `BCES00301\sjlj_test\saud_guest_sjlj.h` lines 92-109 run the call unchanged) | |
| P5_JTSEQ | a jump-table landing whose only preceding words are exactly the data words of the table read at the preceding `bctr` is not a fall-through landing | any table word that is a branch target; a table that does not end exactly at the landing |

Real-data checks in the tests:
- 2349 rows named `toc_veneer`; the exact pattern decodes all 2349 and every decoded target equals the target in the name.
- 0x00564210 (9 tables): landings 0x0056495C and 0x0056498C are accepted by P5_JTSEQ; P4 alone refuses them; 3 one-word mutations are refused (bound 4 to 5 at 0x00564924, bctr to bctrl at 0x00564944, ble to bgt at 0x0056470C).

No-return set: 40 entries in pass 1, 92 now (73 by Saud's criteria, 9 by union, 9 by veneer, plus 1 seed: the `sys_process_exit*` import rows the fixpoint starts from).

Engine counters, counted per analysis call across all 3 rounds (not distinct rows): union accepted 625; JTSEQ accepted 205, refused 420.

## 3. What the 405 new greens are

| final rule | rows |
|---|---|
| p5_scc (no new feature; proven only by the greatest fixpoint, i.e. on or above a call cycle) | 266 |
| p5c_noret (calls a no-return function that is newly provable) | 91 |
| p5c_tocswap | 10 |
| p5_chunk (fall-through chunk of a union, see section 4) | 8 |
| p5_noret_p5union | 4 |
| p5_tocswap_noret_p5union | 4 |
| p5_cascade | 7 |
| p5_jtgen_p4jtland | 3 |
| p5c_tocswap_noret | 3 |
| p5_jtgen_noret_p4jtland | 2 |
| p5c_jtgen | 2 |
| p5c_jtgen_noret | 2 |
| p5_jtgen_tocswap_p4jtland | 1 |
| p5c_fallnoret | 1 |
| og_callgreen (Saud's og cascade) | 1 |

Half 1 got 381, Half 2 got 24.

Call cycles (measured from direct `b`/`bl` words plus veneer targets inside the 404 pass-2 function rows; indirect calls not counted): 3 cycles of 38, 11 and 2 rows. The 38-row cycle spans 0x0055F670 to 0x00579DB8 (16 of its rows are in category lua_script). Of the 266 p5_scc rows, 16 are inside a cycle and 250 only depend on one. In an earlier chat message I called the 266 rows "one recursive group around the Lua VM"; that was not measured and is wrong. The measured numbers above replace it.

## 4. Rows that need Saud's boundary review before any merge

These rows are green only because P5_UNION treats the next map row as part of the same function. Each chunk is entered only from its parent body, and the lifted C++ hands over to the chunk (checked), but the map boundary itself is a judgement Saud should confirm.

| parent | rule | chunk (p5_chunk) |
|---|---|---|
| 0x00560238 | p5_tocswap_noret_p5union | 0x00560294 |
| 0x00561840 | p5_tocswap_noret_p5union | 0x00561CA4 |
| 0x00700FC8 | p5_noret_p5union | 0x00701014 |
| 0x0070EFE8 | p5_noret_p5union | 0x0070F0BC |
| 0x007101C0 | p5_tocswap_noret_p5union | 0x007101E4 |
| 0x00710348 | p5_tocswap_noret_p5union | 0x007103C4 |
| 0x00714240 | p5_noret_p5union | 0x007143CC |
| 0x007170D0 | p5_noret_p5union | 0x007170DC |

Each row carries `side_p5`, `p5_body_end`, `p5_union_chunks` / `p5_chunk_of` and `p5_boundary_review` in the pass-2 side map.

## 5. What still blocks (997 yellow)

Stage of the first blocker for the 997 not-proven split rows: dependency 589, cfg_reader1 205, start_check 171, boundary 32.

Top root blockers (dependents = yellow rows that wait on it):

| root | dependents | reason |
|---|---|---|
| 0x007147E0 | 436 | unwinder with eh_return (`add r1,r1,r10; blr`): unsupported write to r1. Needs its own rule; not attempted. |
| 0x00317974 | 28 | jump table with prologue instructions between `cmplwi` and the bound branch |
| 0x005D2D80 | 27 | jump table with another branch before the bound |
| 0x0063F5C0 | 25 | table base loaded through a second pointer (`lwz r30,-0x6E64(r2)` then `lwz r9,-0x8000(r30)`) |
| 0x0063F6D8 | 22 | same failure text as 0x0063F5C0 (table register rewritten); form not checked by hand |
| 0x007156F0 | 16 | index written before the bound branch |
| 0x0066BBC0 | 12 | table register rewritten; form not checked by hand |
| 0x00708E08 | 10 | a branch lands inside the jump-table sequence |
| 0x00409CF0 | 8 | table register rewritten |
| 0x004C1B18 | 8 | other branch before bound |
| 0x006C3D40 | 7 | path leaves the map body at 0x006C3FB8; P5_UNION did not accept it |
| 0x006B4D08 | 7 | `sc` without `li r11,N` right before |

Other known gaps: 24 rows with `sc` not directly after `li r11,N` (needs r11 data-flow inside C5; e.g. 0x00288D88 is a branch target between them), and 171 rows with no direct `b`/`bl` or OPD reference (start check).

Checked for 0x0063F5C0: TOC 0x0085DA08; `*(r2-0x6E64)` = 0x0080B7C4; 0x0080B7C4 - 0x8000 = 0x008037C4, whose first word is 0x0063F5FC, the table start right after the `bctr`. So that table is reachable by a fixed 2-step load. A rule for it is possible but not written.

## 6. Files

New (all under `%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213\`):

- `pass2\engine\cfg_p5.py`, `run_p5.py`, `test_cfg_p5.py`, `probe_p5.py`, `probe_noret.py`
- `pass2\engine\og\*.py` and `cfg_p4.py`, `run_p4.py`, `probe_p4.py`, `test_cfg_p4.py` (copies of pass-1 engine; the copy of `test_cfg_p4.py` has a wrong tools path in TestReal, so the P4 tests are run from `engine\`)
- `pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json` (pass-2 side map, started as a copy of the pass-1 map; SHA-256 now 03E086DEE90240D470F8F784892B25D85007B74481B6953C9DEA2CD077B2BB1C) plus the og cascade outputs next to it (`detail_p5r1..3_*.json`, `evidence_log.*`, `method_log.json`, `untrusted_original_greens.json`, `..\STATUS.md`)
- `pass2\engine\out\P5_SUMMARY_20261213_190105.json`, `p5_attempts_20261213_190105.jsonl`, `run_console.txt`, `run_stderr.txt` (empty)
- `pass2\classify\yellow_classification.json` (SHA-256 9A891B0FD0360B865343667C37383BE24FEF9AFE9CCD4188D211908023345233), `pass2\classify\progress_vs_baseline.json`
- `pass2\report_numbers.py`, `pass2\dis_564210.txt`, `pass2\dis_7147E0.txt`
- `pass2\reports\PASS2_REPORT_20261213.md` (this file) and `PASS2_REPORT_20261213.md.bak_draft1` (my first draft, kept before 4 wording fixes)
- `proof\sha_before_pass2.json`, `proof\sha_after_pass2.json`
- `forge_staged\reports\selftest_20261213_191211.json` (26 of 26 OK, originals unchanged)

Edited (my own side files; backup first):

- `tools\classify_yellow.py`: `--map`, `--attempts` (repeatable, first wins), `--out` (refuses to overwrite), `proof_pass` field. Backup `tools\classify_yellow.py.bak_20261213_pre_pass2`. Known text glitch: its `meaning` string still says "P4 side map"; the pass-2 file was built from the P5 side map.
- `tools\sha_originals.py`: 4 pass-1 results added as read-only originals (68 to 72 files).
- `forge_staged\config_push3.toml`: `attempts_logs` gains the P5 attempts file; `classification` points to `pass2\classify\yellow_classification.json`. Backup `forge_staged\config_push3.toml.bak_20261213_pass1`.

## 7. SHA-256 of originals, before and after pass 2

Before: `proof\sha_before_pass2.json` (2026-12-13 18:27:26). After: `proof\sha_after_pass2.json` (2026-12-13 19:12:24). 72 files, 0 changed.

| file | SHA-256 (before = after) |
|---|---|
| push3 `funcmap_result_push3.json` | 98190DE1419F1D766323C6A4FE719269070B81A1A7A8E233AB7313E2F882F206 |
| hub original `funcmap_result.json` | 42DC02BA177F05F6C76649754C516C71968C7D6A101AD99CA0490948BF0037F6 |
| `SAUD_PS3_BCES00301_rc1.exe` | 75138C6A73B4D18EA5A0494C9E7F0F7E3C2A749837B1574B20A6B9575ECC67CA |
| game `EBOOT.elf` | 4D35A01D5154D2CA301B813BF293965F96E44E0F964A67A0496B0256C1BF04F1 |
| `split_salem_half1.json` | 297E20FD6B62CCAF88F25451D26A2D4D310362F4F3E2442430B2C85855EC3197 |
| `split_hermes_half2.json` | C751FCED5E086552DEEBC8F9AC1EC6D5352604171128B4465AAC628AB1685B29 |
| `salem_out\water_particle_yellow_analysis.json` | 957FC36845600B9ACF1485D635AA35693DD2F1086489462530408791A634DA0C |
| pass-1 side map `engine\og\...\funcmap_result_SIDE.json` | 65A89032516819FB3A10335E4FE4F257F52675CE4CDCE3C8643A8860DEF5A50E |
| pass-1 `p4_attempts_20261213_180843.jsonl` | 5B7BA88BC50F732EBEA404133D38C7BCC943F4817DD5A1A3A445E60BF8FFCC5E |
| pass-1 `classify\yellow_classification.json` | 86807106BB2AB246840B1AEF7130CD33E7C7E7C20415CDC1500720A9A5BABEE1 |

The other 62 (31 lifted `ppu_recomp_*.cpp`, the other `salem_out` files, split helpers, push2/overnight maps, forge sources) are listed in the two proof files with the same hashes.

## 8. Not done

- Nothing merged into Saud's maps; the pass-2 side map is a candidate only.
- 0x007147E0 (eh_return unwinder, 436 dependents) not attempted.
- `sc` r11 data-flow, the two-step table load (0x0063F5C0) and guard-with-prologue (0x00317974) not attempted.
- The 8 union parents and 8 chunks need Saud's boundary review (section 4).
- Side effect: `tools\__pycache__\fdis.cpython-312.pyc` (8275 bytes, 18:33:43) was written in my side folder when a pass-2 probe imported `fdis.py` without `-B`. Not deleted (no-deletion rule); it is not an original.
