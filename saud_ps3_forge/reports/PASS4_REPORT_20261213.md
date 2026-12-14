# Pass 4: the alloca rule only (side_claude_yellow_20261213\pass4, 2026-12-13 21:40 Asia/Kuwait, Claude)

Saud's choice after the EH-dead what-if: **"Alloca rule only"**. Pass 4 = Saud's analyser + P4/P5/P6 + **P7_ALLOCA**. The EH-dead tier is OFF and guarded: the runner refuses `P7_EHDEAD=1` in pass-4 mode.

**Scope**
- One run on a fresh copy of the pass-3 side map (510a1299...).
- Nothing was merged, committed, deleted, installed or published.
- Every new row says "SIDE GREEN 2026-12-13 Claude pass 4 (...) - needs Saud review before merge".

## 1. Result (measured)

| | pass 3 | pass 4 |
|---|---|---|
| whole map green | 26096 (96.7809%) | 26103 (96.8069%) |
| whole map yellow | 868 | 861 |
| new green | - | 7 (all split yellows, all in H2) |
| regressions | - | 0 |
| originals untouched | - | True |

The 7 new rows are the unwinder core. They are the same 7 as what-if W2.

| row | final rule | note |
|---|---|---|
| 0x007124E8 | p7_jtgen_noret_p6jtsym_p7alloca | CFA interpreter; alloca at 0x00712C34 |
| 0x00712C40 | p7c_noret | waited on 0x007124E8 |
| 0x00713058 | p7_cascade | |
| 0x00713F48 | p7c_noret_p5union | union body; carries `p5_boundary_review` |
| 0x00714498 | p7_cascade | |
| 0x007146C8 | p7c_tocswap_noret | |
| 0x00714AE0 | p7c_tocswap | |

- No row carries a `whatif_run` tag; the count in the map is 0.
- No row depends on the EH-dead tier: depends_on_ehdead 0, and ehdead_ok 0 in the stats.
- Run: 592 s, 3 rounds (7, 0, 0); stop reason "2 consecutive rounds with 0 new greens"; stderr 0 bytes.

### Split yellows (strict; forge `Context.progress` gives the same numbers)

| | pass 3 | pass 4 |
|---|---|---|
| H1 classified / proven | 657 / 643 | 657 / 643 |
| H2 classified / proven | 369 / 361 | 376 / 368 (40.17% / 39.32%) |
| ALL classified | 1026 (54.81%) | 1033 (55.18%) |
| ALL proven | 1004 (53.63%) | 1011 (54.01%) |
| inferred only | 33 | 33 |
| remaining | 846 | 839 |

- Proven by pass: 1 = 466, 2 = 404, 3 = 129, 4 = 7, og_cascade = 5.
- 0 proofs lost against pass 3; the water chain is still 10/10; Salem's 40 still 36.
- 0x007147E0 still blocks 436 rows. It still fails on its own eh_return epilogue (`unsupported write to r1 at 0x00714A64`). The 3 unproven callees the probe listed for it (0x00712C40, 0x00713F48, 0x007146C8) are now green, and W3 showed that the epilogue is its only remaining blocker. The next roots:
  - 0x0063F6D8 (22);
  - 0x0066BBC0 (12);
  - 0x00708E08 (10);
  - 0x00409CF0 (8);
  - 0x004C1B18 (8);
  - 0x006C3D40 (7).

## 2. The rule

P7_ALLOCA, as described in `whatif_ehdead\reports\WHATIF_EHDEAD_REPORT_20261213.md` section 3. Short form:
- `stdu rS,-N(r1)` is accepted only if rS holds the exact back chain of the current frame, and N > 0 and N % 16 == 0.
- The state is then widened to "inside the latest alloca block".
- Stores must stay inside the block and above the back-chain copy.
- No frame push is allowed inside an alloca.
- Return needs the original LR and an exact r1 restore by Saud's own rules.

The engine is `pass4\engine\cfg_p7.py`, byte-identical to the what-if copy. The patch is in memory only; Saud's `overnight_cfg5.py` is unchanged. The patch texts are in the first record of `pass4\engine\out\p7_attempts_PASS4_20261213_212852.jsonl` (key `patch`; `ehdead` is null).

`pass4\engine\run_p7.py` is the what-if runner plus a PASS4 mode:
- env `P7_PASS4=1`, with an assert that P7_EHDEAD=0 and P7_ALLOCA=1 (checked: `P7_EHDEAD=1` gives "AssertionError: pass 4 = P7_EHDEAD=0 P7_ALLOCA=1 only");
- the pass-4 why text;
- no `whatif_run` tag.

## 3. Tests
- In `pass4\engine`, with P7_ALLOCA=1: P4 + P5 + P6 + P7 suites ran 86 tests, OK, 2 skipped.
- Forge selftest (`forge_staged\tests\run_tests.py`):
  - default `config.toml`: 26 of 26 OK (`reports\selftest_20261213_213959.json`).
  - `--config config_push3.toml` (now pass 4): 22 passed, 4 failed (`selftest_20261213_213922.json`, re-run `selftest_20261213_213944.json`).
  - `--config config_push3.toml.bak_20261213_pass3` (the pass-3 profile): the same 4 failed (`selftest_20261213_214004.json`).
  - The 4 failing tests are pinned to the original JT map: `test_funcmap_exact` expects 18471 green / 13504 yellow, `test_sample_matches_t263`, `test_all_1495_classified`, and `test_live_stdio` expects a row to be yellow. They fail on the push-3 data, not because of pass 4.
  - **Correction:** the "Selftest 26/26 OK" in the pass-3 report was a run with the default config.toml (7 originals), not with config_push3.toml.

## 4. Changed files (backed up first)

| file | before | after | backup |
|---|---|---|---|
| tools\classify_yellow.py (proof_pass 4 for side_p7 rows without whatif_run) | ea3611795cadec245b50acc9b7ed9b1f32e426b926ddfc899c86315b5242ff0f | 354db4b42706093faa888c5bfee933d830cf507df9d9534a42b7c1f38fff0d37 | .bak_20261213_pre_pass4 |
| forge_staged\config_push3.toml (classification -> pass 4; p7 PASS4 attempts appended) | 909c5efef9fc38fd752a813106af154c8da29c94a5e7d1e3bfee91ecb84aec63 | 70f8212e3ab05a950a20de350f35820942f4752f99377390d3ed81de96786b49 | .bak_20261213_pass3 |

The classifier change leaves the what-if result unchanged: W2 re-classified with the new classifier gives identical functions and top blockers.

## 5. New files

The SHA-256 of all 100 new or changed files is in `pass4\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| pass4\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json (pass-4 side map) | 59f2c8ef659129d137584038400144e242a2577a0342f2e986c4ab253d44aaae |
| pass4\engine\out\P7_SUMMARY_PASS4_20261213_212852.json | bfc25d192146ff629c0625daddf3360035b09d92f0791fdb6e3165746a39168d |
| pass4\engine\out\p7_attempts_PASS4_20261213_212852.jsonl | 8a2786d093d7067e604871a08e50ab2a8debd6b77f2111f6045f446f0bbcbf4e |
| pass4\engine\run_p7.py | 0eb687249ec9541c16a78af714db2f7a25b9be810efe7110ac9ed775be3954ff |
| pass4\engine\cfg_p7.py | ccfe0e52cf0850ca7b3e1e7c4683e699ff03567912c870b3cda7a8fee269dbe9 |
| pass4\classify\yellow_classification.json | 0a26f6cd20fcfb8c73f1a30f996cbd066f09615c21b794e9a0941dd3ca5eb5f3 |
| pass4\pass4_numbers_out.json | 350f7ab3e572889dffc753a912095c25743007491ddb8617a8151289ee03bf1d |

## 6. SHA-256 of the originals
- `proof\sha_before_pass4.json` vs `proof\sha_after_pass4.json`: 77 files, 0 differences.
- The run's own check covers the push3 map, orig, rc1, and the pass-1, pass-2 and pass-3 maps: untouched True.
- Maps that are unchanged:
  - pass-3 side map: 510a1299045a356738d6e74ac244551f1ad44809ce816577f994e7b26cc5c8f5;
  - what-if W1: a91d8ea0...;
  - what-if W2: eb12cf89...;
  - what-if W3: f8643a2d....
- Side effects:
  - `pass4\engine\og\__pycache__\overnight_cfg5.cpython-312.pyc` is a byte-identical copy from pass 3 (cmp OK); no new .pyc was written.
  - Saud's cascade wrote `detail_p7pass4r*`, `method_log.json` and `STATUS.md` inside `pass4\engine\og\` only.

## 7. Next
- 0x007147E0 (436) stays yellow until Saud picks the EH-dead tier or an eh_return fix in the lifter.
- Standard-rule targets for a pass 5:
  - the r30 minimal-TOC table base (0x0063F6D8, 22);
  - sldi of a 64-bit index (0x0066BBC0, 12);
  - a branch into a jump-table sequence (0x00708E08, 10);
  - a missing bounding compare (0x00409CF0, 0x004C1B18).
