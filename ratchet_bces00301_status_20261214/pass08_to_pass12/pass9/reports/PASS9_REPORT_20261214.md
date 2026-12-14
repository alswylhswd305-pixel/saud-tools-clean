# Pass 9 report: BCES00301 (Ratchet) yellow rows

Claude, 2026-12-14 (Asia/Kuwait). Side folder: `<HOME>\SAUD_Strategic_Trial\saud_ps3_forge\side_claude_yellow_20261213\pass9\`.

Saud's instruction for this pass:
- reach 0 yellow with proven methods only;
- move an interior label out of yellow ONLY when it is proven to be inside another function, count it apart as `interior_label`, and keep the before/after lists;
- rows that cannot be proven stay yellow with the reason.

Nothing was deleted, installed, committed or published.

## 1. Result (measured)

| | before pass 9 (pass-8 classification) | after pass 9 |
|---|---|---|
| total rows | 1872 | 1872 |
| proven (green) | 1514 (80.88%) | 1532 (81.84%) |
| of which standard | 1061 (56.68%) | 1077 (57.53%) |
| of which EH tier (labelled) | 453 (24.20%) | 455 (24.31%) |
| interior_label (NOT green, counted apart) | 0 | 337 (18.00%) |
| still yellow (unresolved) | 358 (19.12%) | **3 (0.16%)** |

Per half:

| half | total | proven | standard | EH tier | interior_label | still yellow |
|---|---|---|---|---|---|---|
| H1 | 936 | 677 | 677 | 0 | 257 | 2 |
| H2 | 936 | 855 | 400 | 455 | 80 | 1 |

Bookkeeping: the 358 rows yellow before = 18 new green + 337 interior_label + 3 still yellow. `lists_pass9.py` asserts this.

The before and after lists are in `reports\`:
- `yellow_before_pass9.txt` (358);
- `green_new_pass9.txt` (18);
- `interior_label_pass9.txt` (337, with kind, host and entry evidence);
- `yellow_after_pass9.txt` (3, with the reason).

0 yellow was NOT reached. The 3 rows below stay yellow because no proven method closes them.

## 2. Still yellow (3), with the reason

| row | half | stage | reason |
|---|---|---|---|
| 0x005B0BD8 | 1 | cfg_reader1 | the word at 0x005B0BDC is zero (unreadable for Saud's reader 1); the lifted copy writes a TODO no-op there. No rule proves what a zero word does, and guessing is not allowed. |
| 0x005B1754 | 1 | dependency | waits on its callee 0x005B0BD8 (above) |
| 0x0062BE94 | 2 | cfg_reader1 | jt9: the switch index r4 is not proven zero-extended at the branch 0x0062BF68 (in 0x0062BF48). r4 comes from r3 of 0x0062BF48, which is reached only through an OPD named by data, so no call site bounds it. |

interior9 also checked these 3. None is inside a green row or in a green row's FDE range, and no green row runs into it, so none is an interior label.

## 3. New green rows (18)

These come from engine run 3 (`engine_r3`, the official pass-9 run). Each carries `side_p12` and its rule; the review flags are in the map row.

| row | half | rule | EH tier |
|---|---|---|---|
| 0x002D7428 | 1 | p12_tocswap_p12ts3 | no |
| 0x002DE598 | 1 | p12_tocswap_p12ts3 | no |
| 0x005E001C | 1 | p12_cascade | no |
| 0x005E1A8C | 1 | p12_cascade | no |
| 0x005E26FC | 1 | p12_cascade | no |
| 0x005EF9D0 | 1 | p12c_tocswap | no |
| 0x005F2B38 | 1 | p12c_tocswap | no |
| 0x006A15E8 | 2 | p12_p12valloca_p12mrcopy | no |
| 0x006A9220 | 2 | p12_p12valloca | no |
| 0x006A9448 | 2 | p12_p12valloca_p12leafkeep | no |
| 0x006C3B60 | 2 | p12c_fallnoret | no |
| 0x006C3D40 | 2 | p12_p12trap | no |
| 0x006C8070 | 2 | p12_jtgen_sc_fallnoret_p6scflow_p12trap_p12mrcopy | no |
| 0x006C9938 | 2 | p12_sc_p12trap_p12mrcopy | no |
| 0x006D1288 | 2 | p12_tocswap_p3tocswap2_p12mrcopy_p12untr | no (untrusted-dependent, flagged for review) |
| 0x0074A100 | 2 | p12_cascade | no |
| 0x0074BFB8 | 2 | p12_noret_p12unref | **yes** (inherited) |
| 0x00756110 | 2 | p12_noret_p12unref | **yes** (inherited) |

### The P12 rules (`engine_r3\cfg_p12.py`; each has its own env switch)

| rule | what it proves |
|---|---|
| P12_TRAP | 0x7FE00008 (trap) ends a path |
| P12_TS3 | TOC-switch calls (`std r2,40(r1)` ... `lwz r2,4(rX); bctrl; ld r2,40(r1)`, at most 16 checked words between) |
| P12_VALLOCA | gcc variable-size alloca (`stdux` with the size idiom), checked through Saud's frame state |
| P12_MRCOPY (run 3) | `mr rA,rS` copies Saud's frame-pointer fact |
| P12_LEAFKEEP (run 3) | the VALLOCA size register survives a `bl` to a green leaf that provably never writes it (memset 0x00700C58) |
| P12_UNREF | a dead-function start |
| P12_UNTR | re-proves untrusted original greens |

### Engine runs

| run | folder | result | status |
|---|---|---|---|
| 1 | `pass9\engine` | +12 green | superseded: old cfg_p12 without the `_succ` trap fix |
| 2 | `pass9\engine_r2` | +15 green, 0 regressions | superseded |
| 3 | `pass9\engine_r3` | +18 green (run 2's 15 + 0x006A15E8, 0x006A9220, 0x006A9448); green 26624; 0 regressions; untouched True | **official**; 635 s; summary `engine_r3\out\P12_SUMMARY_20261214_151019.json` |

### Soundness fix in run 3, and the audit

**The gap.** While building run 3 I found a gap in my own VALLOCA rule: pointers made from r1 after an alloca were not bounded by P7's pointer-store check.

**The fix.** Run 3 refuses std/stw through such a pointer. The switch is `C5._P12_PTRCHK_ON`, on with VALLOCA.

**The audit** (`audit_r3` in the summary) re-analysed every side green twice: A = MRCOPY/LEAFKEEP/PTRCHK off, B = all on.
- 1509 compared, 1509 the same.
- 1500 both ok; 9 both error (rows proven by more than a single-body re-analysis: P5 union, P4 gap, EH-dead tier).
- 0 changed in either direction.

So no green relied on the gap. Run 2 had no VALLOCA greens.

**Unit tests:**
- `test_cfg_p12.py`: 43/43 OK.
- test_cfg_p6, p7, p9 and p10: all OK.

**The leafkeep no-return note.** `p12_stats.leafkeep` = {ok 28, callee 13}. The 13 "callee 0x00700C58 is not a green row" refusals happen in the no-return fixpoint, before the green-row limits are set for the round.
- A refusal only means fewer no-return facts. It cannot make a row green.
- The 39 VALLOCA refusals "branch target 0x0069AE58 between the size idiom and its use" are also refusals.

**EH inheritance.** 0x0074BFB8 and 0x00756110 call EH-tier rows, so they carry eh_tier and are counted in the EH tier, not the standard one. `pass9_verify` V3 re-derived this from the ELF bytes: 0 missing, 0 extra.

## 4. Interior labels (337): what was proven

**Tool.** `probe\interior9.py`, read-only. It writes `probe\interior9_out.json`, SHA 31B375A33B5C9225F2FCBD904B3030E9F92E78EFE76B24463015477307E81499.

**Map it ran on.** The run-3 side map before the change, SHA 7F716D30144221D185EE38C35C6FA680AC1894DDA8B2E75B8AE12524BDF97B55.

**Run command:**

```
P7_EHDEAD=1 P7_ALLOCA=1 P8_JTNV=1 P8_JTMULTI=1 P9_IDX=1 P9_ARGZX=1 P9_OPDREF=1 P10_IMPORT=1 P12_TRAP=1 P12_TS3=1 P12_VALLOCA=1 P12_MRCOPY=1 P12_LEAFKEEP=1 py -3.12 -B probe/interior9.py <engine_r3> <recompiled> probe/lpads9_out.json probe/interior9_out.json
```

It took 173 s.

### Kinds

| kind | count | what is proven |
|---|---|---|
| label | 326 | X lies inside a green host P, P's own flow (Saud's analyser, both readers agree; 1 by the plain walk) reaches X, and the entry evidence below holds |
| fde_tail | 9 | X lies inside the .eh_frame FDE range of a green F, and no other green row starts between F and X |
| fall_tail | 1 | green P's own flow reaches its last word (0x006F0944 - 4), which runs on into X |
| return_slot | 1 | X (0x00696648) is the word after a `bl T` in the host, and T returns |

### Entry evidence, required for every label, return_slot and fall_tail

| evidence | count | meaning |
|---|---|---|
| fallthrough | 52 | X-4 is reached and runs on into X (non-branch, not sc/trap, or a conditional branch without link) |
| fallthrough + framed_branch | 212 | both |
| framed_branch | 61 | every host branch into X is taken while the host's frame is allocated, so it is not a tail call into a separate function |
| return_point | 3 | X-4 is `bl T` and T provably returns |
| fde_range | 9 | the fde_tail kind |

**The return_point rows.** These are 0x00696648, 0x0006CC90 and 0x007754DC.
- In the last two, T is an exact 7-word TOC veneer (`cfg_p5.veneer_target`, both readers agree), so T returns when its target returns.
- Before I added the veneer rule, these 2 stayed refused. The test run on the same map gave 335 proven (`probe\test3_interior9_on_run3.json`).

**Checks on every interior row (J1-J5):**
- J1: no outside code branch or link into X.
- J2: no data word names X, and no code builds X with lis.
- J3: X is not an EH landing pad (`probe\lpads9_out.json`).
- J4: the lifted func_X is dead, or is named only by its host.
- J5: the host passes M1-M5, and the lifted code has a loc_X label.

**Hosts.** 23 interior rows have an EH-tier host. `interior_label_with_eh_tier_host` lists them, and each row keeps `interior_host_eh_tier`.

### Applying the proofs

`probe\apply_interior9.py` applied them to `engine_r3\og\BCES00301_c7ac8b\funcmap_result_SIDE.json`:
- backup first: `snapshots\before_interior9_20261214_153103.json`, SHA 7F716D30...;
- 337 rows changed to state `interior_label`, with fields kind, host, proof and why;
- `only_proven_rows_changed` is True;
- new map SHA 96F9A4BB6502D0821D02D3C711388DE3B0E1B1B2F0E114BCD766B9CC7B60E237;
- summary: `probe\apply_interior9_summary.json`.

## 5. Independent verify (`pass9_verify.py`, own ELF reader `tools\fdis.Img`)

The output is in `reports\pass9_verify.json`. **ok: true.**
- **V1:** 0 other rows changed against the pass-8 map. 0 pass-8 greens lost.
- **V2:** all 18 new greens were yellow before and carry side_p12 and a rule.
- **V3:** EH inheritance re-derived from the bytes. 2 rows depend on the EH tier, both carry eh_tier; 0 missing, 0 extra.
- **V4:** 0 problems. Every interior row is proven, was yellow in pass 8, and **no bl/bcl in an executable section targets it** (own section-table reader, 30 sections).

**One correction.** My first V4 counted every bl-shaped word in an executable *segment*. It flagged 24 interior rows. In all 24, the bl-shaped words sit in non-exec *sections* of that segment (data, e.g. 0x007DEA14 for 0x0006CC90). They are now listed apart under `interior_bl_shaped_data_words`. The first script is kept as `pass9_verify.py.bak_20261214_pre_sections`.

## 6. Forge (staged copy only)

**Config.** `forge_staged\config_push3.toml` now points at `pass9\classify\yellow_classification.json` and adds the run-3 attempts log.
- Backup: `config_push3.toml.bak_20261214_pass8`.
- Script: `pass9\point_forge_pass9.py`.
- `forge.context.progress()` now has `interior_label`, `interior_label_pct` and `unresolved` (backup `context.py.bak_20261214_pre_pass9`). The old keys are unchanged against pass 8 (checked).

**Forge progress** (`reports\forge_progress_pass9_after.json`):
- ALL: proven 1532 (standard 1077 + EH tier 455); interior_label 337; unresolved 3.
- The pass-8 view is kept in `forge_progress_pass8_before.json`.

**Classifier.** `tools\classify_yellow.py` gained interior_label support (backup `.bak_20261214_pre_pass9`). It reproduces the pass-8 classification exactly (`reports\repro_pass8_classify\`).

### Selftests (`forge_staged\reports\`)

| run | result |
|---|---|
| default config, 1st run | **25/26, 1 error** (`selftest_20261214_153302.json`). The report does not name the test, and I did not capture the traceback. |
| default config, the next 7 runs | 26/26 each (`153324`, `153333`, `153458`, `153502`, `153507`, `153512`, `153516`). The error did not come back. It is unexplained; I am reporting it and not hiding it. |
| push3 profile, pass 9 | 22/26 (`153307`, `153353`). The same 4 JT-map-pinned failures as every push3 profile: test_live_stdio, test_funcmap_exact, test_sample_matches_t263, test_all_1495_classified. test_progress OK. |
| push3 profile, pass 8 (backup) | 22/26 (`153311`), the same 4 failures |

## 7. Originals

- `proof\sha_before_pass9.json` == `proof\sha_after_pass9.json`: 77 files, 0 differences.
- rc1, push2, push3, `funcmap_result_push3.json`, `side_split_20261213\`, the game files and `salem_out\` were not touched.

## 8. New / changed files

The SHA-256 of every pass-9 file is in `reports\new_files_sha256.txt` (61 files, written by `pass9\sha_list_pass9.py`).

Written after that list:
- `reports\yellow_before_pass9.txt`, `yellow_after_pass9.txt`, `green_new_pass9.txt`, `interior_label_pass9.txt` (by `pass9\lists_pass9.py`);
- this report;
- the default-config selftest reports `153458` to `153516`.

## 9. What would close the last 3

Each needs a new proof, and none is available from the current rules:
- **0x005B0BD8:** proof of what the zero word means at run time, e.g. that it is never reached.
- **0x005B1754:** follows 0x005B0BD8.
- **0x0062BE94:** a bound on r4 from every data-named caller.

They stay yellow until such a proof exists.
