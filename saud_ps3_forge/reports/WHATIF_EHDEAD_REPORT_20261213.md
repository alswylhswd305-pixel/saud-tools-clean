# What-if: EH-dead tier for 0x007147E0 (side_claude_yellow_20261213\whatif_ehdead, 2026-12-13 21:22 Asia/Kuwait, Claude)

The "EH-dead tier + what-if" option was chosen.

**Scope**
- This folder holds three side runs, each on its OWN copy of the pass-3 side map (510a1299...).
- Nothing was merged, committed, deleted, installed or published.
- Every row that turned green here is tagged `whatif_run`. Rows from W1/W3 also say "NOT standard GREEN - do not merge".

## 1. Result

| run | rules | new green | of the 436 dependents of 0x007147E0 | regressions | originals |
|---|---|---|---|---|---|
| W1 | EH-dead tier only | 0 | 0 | 0 | untouched |
| W2 | alloca rule only (standard rules) | 7 | 0 | 0 | untouched |
| W3 | EH-dead tier + alloca rule | 416 | 404 proven, 32 still yellow | 0 | untouched |

**Why W1 gives 0.** The EH-dead tier makes all 4 unwinder entries pass Saud's analyser, but they call the unwinder core (0x00712C40, 0x00713F48, 0x007146C8, 0x00714AE0). That core waits on 0x007124E8, the CFA interpreter, which Saud's analyser rejects for its alloca. So the tier alone unlocks nothing; this is the pass-2 "solo unlock 1" effect, now explained.

**Why W2 gives 7.** The alloca rule (a candidate STANDARD rule) proves the unwinder core: 0x007124E8, 0x00712C40, 0x00713058, 0x00713F48, 0x00714498, 0x007146C8, 0x00714AE0. These 7 rows do not depend on the EH-dead tier. W2's 7 rows are a subset of W3's 416.

**W3 split of the 416:**
- 7 need only the alloca rule (the W2 rows);
- 408 depend on a P7_EHDEAD row (the 4 entries and 404 callers, transitively through the promoted callee lists);
- 1 row (0x00647240, from Saud's own `wrap` cascade) is a wrapper whose only call goes to 0x00639EF8, which is EH-dependent;
- so **409 of the 416 rest on the EH-dead tier**.

The 32 dependents still yellow in W3 wait on other roots:
- 0x0063F6D8: 16;
- 0x0066BBC0: 9;
- 0x00634194, 0x00708E08, 0x006810E0: 2 each;
- 0x006327C4, 0x006847E4: 1 each.

### Progress of the split yellows (strict, same classifier; `whatif_ehdead\classify_wN\yellow_classification.json`)

| | pass 3 | W2 (alloca, standard) | W3 (EH-dead + alloca, what-if) |
|---|---|---|---|
| H1 classified / proven | 657 / 643 | 657 / 643 | 657 / 643 |
| H2 classified / proven | 369 / 361 (38.57%) | 376 / 368 (39.32%) | 785 / 777 (83.01%) |
| ALL classified | 1026 (54.81%) | 1033 (55.18%) | 1442 (77.03%) |
| ALL proven | 1004 (53.63%) | 1011 (54.01%) | 1420 (75.85%) |
| ALL remaining | 846 | 839 | 430 |
| whole map green | 26096 (96.7809%) | 26103 (96.8069%) | 26512 (98.3237%) |

- W1 is identical to pass 3: 0 changed rows.
- All runs: 0 proofs lost against pass 3; the water chain is still 10/10; Salem's 40 still 36.
- Top root blockers left in W3:
  - 0x0063F6D8 (22);
  - 0x0066BBC0 (12);
  - 0x00708E08 (10);
  - 0x00409CF0 (8);
  - 0x004C1B18 (8);
  - 0x006C3D40 (7).

## 2. The EH-dead tier (P7_EHDEAD, what-if only)

**Definition.** For the 4 libgcc unwinder entries only, the edge into the eh_return install block is treated as never taken. Pass 2 of Saud's analyser (LR / stack discipline) does not follow that edge.

Pass 1 is unchanged. It still reads and checks every word, so the install block's callees stay in the callee list and in the lifted 1:1 call check, and they must be green too.

The epilogue word `add r1,r1,r10` is then accepted as "r1 unchanged" only when a must-constant data flow over the live edges proves r10 == 0 at that word on every live path. In that flow:
- the entry and any word with a branch source outside the body start as unknown;
- any call or `sc` makes r10 unknown;
- any other write to r10 makes it unknown unless it is li/lis/addi/ori.

| entry | dead edge | why the edge cannot run (evidence) |
|---|---|---|
| 0x007147E0 `_Unwind_RaiseException` | beq cr7 0x0071495C -> 0x00714A74 (personality returned 6 = HANDLER_FOUND) | eh_reach3 --a4 --r1 --r2 --r3: 0 handler and 0 terminate events, so phase 1 never finds a handler (`pass3\eh_reach3_a4_r1_r2_r3.json`) |
| 0x00714C20 `_Unwind_Resume_or_Rethrow` | bne cr7 0x00714D08 -> 0x00714DE8 (forced-unwind phase 2 + install) | never entered before the first install: its only caller 0x00710250 is called only from 3 landing-pad-only sites (0x0070E820, 0x0070EC70, 0x0070FC94); nothing points to either OPD (0x00837FD0, 0x00837D88) |
| 0x00714E60 `_Unwind_Resume` | beq cr7 0x00714FA8 -> 0x00714FC4 (install) | all 16 direct call sites are landing-pad-only; nothing points to its OPD 0x00837FD8 |
| 0x007150A8 (`_Unwind_ForcedUnwind`, inferred) | beq cr7 0x00715208 -> 0x007152D8 (install) | no direct caller; nothing points to its OPD 0x00837FE0 |

Evidence files in `whatif_ehdead\` (each with the script that made it):
- `ehdead_evidence.json` (`ehdead_evidence.py`; it asserts eh_reach3 still reports 0 events);
- `ehdead_refs_out_1.txt` and `ehdead_refs_out_2.txt` (`ehdead_refs.py`);
- `ehdead_lp_sites_out.txt` (`ehdead_lp_sites.py`).

"Nothing points to" means:
- no code branch;
- no data word equal to the OPD address;
- no lis + low-half pair that computes it.

"Landing-pad-only" means the eh_reach3 R2/R3 meaning: the code is reachable only through a landing pad, so it runs only after an install. The first install never happens (induction).

**Measured on the real rows** (probe, then the run). For 0x007147E0:
- dead edge 0x0071495C -> 0x00714A74;
- 26 words only behind it, 165 live words;
- r10 = 0 proven at 0x00714A64.

The other three:
- 0x00714C20: 29 dead-only words, r10 = 0 at 0x00714DE0.
- 0x00714E60: 56 dead-only words; no live path reaches its r1 add (it never returns normally).
- 0x007150A8: 5 dead-only words, r10 = 0 at 0x007152D0.

**Limits.**
- It rests on the pass-3 model: A1 and A2 (libgcc / personality semantics) are assumed, and A4 is backed by a byte scan with stated limits.
- A pointer built at run time (not present in the image) is not covered.
- The lifted C++ of the 4 entries still has the wrong eh_return epilogue. The tier says that epilogue path never runs; it does not fix it.

## 3. The alloca rule (P7_ALLOCA, candidate standard rule)

0x007124E8 (the CFA program interpreter; the `DW_CFA_remember_state` push) does `ld r0,0(r1) ; stdu r0,-0x940(r1)` inside its loop. That is a gcc alloca, and the stack depth has no static bound. Saud's analyser rejects it ("stdu with r1 base but not r1"); a plain extension gave "too many states".

The rule accepts `stdu rS,-N(r1)` (rS != r1) only when:
- rS holds the exact back-chain value of the current frame (Saud's own state: rS was loaded by `ld rS,0(r1)`);
- N > 0 and N % 16 == 0.

It then widens the state: the stack delta becomes a sentinel "inside the latest alloca block of N bytes", and pointers into older blocks and slots recorded inside blocks are dropped. While in that state:
- a store r1+off must have 8 <= off < N: inside the latest block, and not over the back-chain copy at 0(r1);
- a store through a register that points into the block must stay inside [r1+8, block end);
- a frame push is rejected;
- return and jump-out still need the original LR and stack delta 0. So the exit must restore r1 exactly through Saud's own rules (`ld rX,0(r1)` gives the back chain, which every alloca top holds; then `mr r1,rX` or `ld r1,0(r1)`).

0x007124E8 exits with `ld r11,0(r1)` ... `mr r1,r11 ; blr` and passes (probe and run: feats jtgen, noret, p6jtsym, p7alloca; alloca at 0x00712C34).

The rule is in-memory only, and Saud's `overnight_cfg5.py` is unchanged. The patch texts are stored in the first record of each `p7_attempts_*.jsonl` and in `cfg_p7.PATCH_TEXT`. They are:
- the P6 sc patch;
- the dead-edge skip in pass 2;
- the r1-add acceptance;
- the alloca branch;
- 2 pointer-store checks.

## 4. Tests (`whatif_ehdead\engine\test_cfg_p7.py`)

21 of 21 OK.

EH-dead tests (9):
- positive: dead edge, r10=0, 3 dead-only words, pass 1 still 14 words;
- rule off;
- entry not listed;
- r10 != 0 on the live path;
- r10 clobbered by a call;
- add word not listed;
- wrong dead edge (the fall-through): rejected by the LR check;
- a second live entry into the install block: rejected by the LR check;
- unconditional dead edge.

Alloca tests (11):
- positive;
- alloca inside a loop (finite: 16 states);
- rule off;
- stored value not the back chain;
- store over the back-chain copy;
- store beyond the block;
- store through a block pointer beyond the block;
- frame push after alloca;
- return without restoring r1;
- LR slot overwritten through the frame pointer (rejected), with a control without the overwrite (OK).

Unchanged-analysis test (1): a plain function gives the same result with the rules on and off.

The P4 + P5 + P6 suites with cfg_p7 loaded: 65 run, OK, 2 skipped, with the rules off and with both rules on.

In the first draft, 2 negative tests (r10 clobbered by a call; LR slot overwritten) passed only because of a side error ("without the original LR"), since their mutation also broke the LR reload, and the others asserted only "some error". All of them were rewritten to assert their exact error text. The first draft is kept as `test_cfg_p7.py.bak_v1`; `cfg_p7.py.bak_v1` holds the first (non-widening) alloca version, which gave "too many states" on 0x007124E8.

## 5. Runs (`whatif_ehdead\engine_wN\out\`)

| run | secs | rounds | stuck by stage at the end |
|---|---|---|---|
| W1 | 436 | 3 (0, 0, 0) | cfg_reader1 166, start_check 171, dependency 499, boundary 32 |
| W2 | 651 | 3 (7, 0, 0) | cfg_reader1 169, start_check 171, dependency 489, boundary 32 |
| W3 | 652 | 3 (416 = 415 P7 + 1 wrap cascade, 0, 0) | cfg_reader1 164, start_check 171, dependency 85, boundary 32 |

- W3 by final rule:
  - p7_cascade 317;
  - p7c_noret 71;
  - p7c_tocswap 10;
  - p7c_tocswap_noret 5;
  - p7c_tocswap_p3tocswap2 3;
  - p7c_cpptrail_noret 2;
  - p7_noret_p7ehdead 2;
  - one row each: p7_tocswap_p7ehdead, p7_p7ehdead, p7_jtgen_noret_p6jtsym_p7alloca, p7c_noret_p5union, p7c_fallnoret, og_wrapper.
- In W1, the 4 entries moved from cfg_reader1 to dependency (they now wait on the alloca chain).
- The 3 runs ran in parallel, each in its own engine copy.

## 6. Files

The SHA-256 of all 100 new or changed files is in `whatif_ehdead\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| whatif_ehdead\engine\cfg_p7.py (new; identical in engine_w1..w3) | ccfe0e52cf0850ca7b3e1e7c4683e699ff03567912c870b3cda7a8fee269dbe9 |
| whatif_ehdead\engine\run_p7.py (new; identical in engine_w1..w3) | 5becb60d4ea3cab9c0dc675f2c7a2dd2f4a95e8c815e0099c96fb0de879918de |
| whatif_ehdead\engine\test_cfg_p7.py (new) | bfbb1e7b5faf9b726bae057ef252711dd719540d46d510cbf8597ff73c6b924a |
| engine_w1 side map (rows identical to pass 3; file bytes rewritten by the runner) | a91d8ea0e12ab5f60ff1106b53ca6d6a08c3d450ac12dcd11d1c80d995b2eb60 |
| engine_w2 side map | eb12cf897a5b4f0b3ecd7fb35002d07d23a46d1812b62334a2a5c20be8f67212 |
| engine_w3 side map | f8643a2d0e98952a3b1cd85d0c79ccd6b0f35b637912bf70904cf33a0b541709 |
| P7_SUMMARY_W1 / W2 / W3 | 4983274e... / c3f92d28... / 6c028246... (full values in the list) |
| whatif_ehdead\whatif_numbers_out.json | c6a697db2c69d90da128472603691cd862176d069b73e63ddaaa14f5146365ff |
| tools\classify_yellow.py (changed: proof_pass "whatif_<run>" for whatif rows) | ea3611795cadec245b50acc9b7ed9b1f32e426b926ddfc899c86315b5242ff0f |
| tools\classify_yellow.py.bak_20261213_pre_whatif (backup) | d8b0fba6ee4a06a05b2ce2412b91c29d762e6febedddaac1b2e5f83ec59e93e2 |

- The staged forge config was NOT changed in this step. It still reads the pass-3 classification.

## 7. SHA-256 of the originals and side effects
- `proof\sha_after_pass3.json` (taken before this step) vs `proof\sha_after_whatif.json`: 77 files, 0 differences.
- Each run's own check (before == after): push3 map, orig, rc1, pass-1 map, pass-2 map and pass-3 map; untouched True in all 3.
- The pass-3 side map is still 510a1299045a356738d6e74ac244551f1ad44809ce816577f994e7b26cc5c8f5.
- Side effects:
  - `og\__pycache__\overnight_cfg5.cpython-312.pyc` in each engine copy is a byte-identical copy from `pass3\engine\og\` (copied with the folder). No new .pyc was written (runs used -B).
  - Saud's cascade wrote `detail_p7wN*.json`, `method_log.json` and `STATUS.md` inside each copy only.

## 8. Decision for Saud
- The alloca rule is a standard-style rule. Its 7 rows (W2) could go into a normal pass 4 after review.
- The EH-dead tier is worth 409 more rows (W3), and lifts H2 from 38.57% to 83.01% proven. It stays a model-based tier:
  - (a) accept it as a labelled tier in pass 4; or
  - (b) keep W3 as a measurement only and fix eh_return in the lifter, after which the same 409 rows could be proven by the standard route.
