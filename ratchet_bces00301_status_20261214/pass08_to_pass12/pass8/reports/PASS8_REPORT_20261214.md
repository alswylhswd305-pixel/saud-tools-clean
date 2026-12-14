# saud_ps3_forge pass 8: the labelled EH tier (2026-12-14, Claude side session)

Saud chose option (a) from `whatif_ehdead_p7\reports\EH_DECISION_BRIEF_20261214.md`: a labelled EH tier in pass 8, counted apart from standard GREEN. This report covers that pass. Everything is in side folders only: nothing is merged, and the forge config still reads pass 7.

Folder: `<HOME>\SAUD_Strategic_Trial\saud_ps3_forge\side_claude_yellow_20261213\pass8\`

## 1. What pass 8 is

- **Engine:** `pass8\engine\` is a byte-identical copy of `pass7\engine\` (152 files, 0 mismatches), plus the new runner `run_p11.py`. It runs on a fresh copy of the pass-7 map (SHA D1AB04F2..., checked before the run).
- **Rules:** all pass-7 rules plus the EH-dead tier.
  - Command: `P7_EHDEAD=1 P7_ALLOCA=1 P8_JTNV=1 P8_JTMULTI=1 P9_IDX=1 P9_ARGZX=1 P9_OPDREF=1 P10_IMPORT=1 py -3.12 -B run_p11.py`.
- **Runner:** `run_p11.py` is a copy of the W4 runner with these changes:
  - MODE `PASS8`. No `whatif_run` tag.
  - Every new green row carries:
    - `side_p11=True`;
    - `eh_tier=True`;
    - `eh_tier_model` (the eh_reach3 model, A1-A4 + R1-R3);
    - `eh_tier_via` (`ehdead_edge`, `callee` or `og_cascade`);
    - a `why` that begins `SIDE GREEN EH-TIER 2026-12-14 Claude pass 8 ... counted APART from standard GREEN - needs Saud review before merge`.
  - Saud's og cascade rows get the same label.
  - The EH dependence is computed before the map is written.
- **Tests in the pass-8 engine (all flags on):** test_cfg_p7 + test_cfg_p10 = 37 run, 37 OK.

## 2. Run (measured)

| | value |
|---|---|
| time | 602 s, stop: 2 rounds with 0 new greens |
| rounds | 453 / 0 / 0 (round 1: 452 by the engine + 1 og wrapper) |
| stderr | 0 bytes |
| regressions | 0 |
| originals untouched (runner check) | True |
| whole map green | 26153 -> 26606 (98.6723%) |
| whole map yellow | 811 -> 358 |
| new rows | 453 (all 453 are split yellows) |
| eh_tier_via | callee 448, ehdead_edge 4, og_cascade 1 |
| new rows NOT resting on the EH tier | 0 |
| EH-dead entries | 0x007147E0, 0x00714C20, 0x00714E60, 0x007150A8 |
| P7 stats | ehdead_ok 164, ehdead_fail 0, alloca_ok 39 |

## 3. Independent check of the map (`pass8_verify.py` -> `pass8_verify_out.json`)

- **New rows match W4:** 453 rows, the same set as what-if W4, with the same rule on every row.
- **Nothing else changed:**
  - green rows lost: 0;
  - rows that changed but are not new: 0.
- **Labels:** 0 of the new rows are badly labelled. Every one has `eh_tier=True`, `side_p11=True`, a valid `eh_tier_via` and the pass-8 `why`, and none has `whatif_run` or `side_w4`.
- **The og cascade row 0x00647240** (Saud's wrapper rule): its only call goes to 0x00639EF8, which is an EH-tier row. Checked: True.
- **Maps unchanged:** the pass-7 map and the W4 map are unchanged.
- **Pass-8 map SHA:** E5F74C43DF88624C27A29CA007054E2754AD29509165DC88A4963D2BAD93DA20

## 4. Split yellows (1872) - standard and EH tier counted apart (`pass8_numbers.py` -> `pass8_numbers_out.json`)

| | pass 7 | pass 8 standard | pass 8 EH tier | pass 8 together |
|---|---|---|---|---|
| ALL proven | 1061 (56.68%) | 1061 (56.68%) | 453 (24.20%) | 1514 (80.88%) |
| H1 proven | 670 | 670 | 0 | 670 (71.58%) |
| H2 proven | 391 | 391 | 453 | 844 (90.17%) |
| ALL classified | 1074 (57.37%) | 1074 | - | 1527 (81.57%) |
| ALL remaining | 798 | - | - | 345 |

- **Standard rows:** the proof_pass of every standard row is unchanged. Rows lost against pass 7: none.
- **EH-rooted rows:** all 448 split yellows rooted at 0x007147E0 in pass 7 are proven, and 0 are left.
- **0x0066BBC0:** proven on the EH tier (rule p7c_jtgen_p6toc2_p8jtsym8_p9zx_p9argzx).
- **Same as W4:** the proven set and the rules equal what-if W4 exactly. Pass 8 adds the label and removes the what-if tag.
- **Interior labels:** none of the 305 is proven (all 305 are left).
- **Left: 358 = 305 interior labels + 53 others (H1 9, H2 44).** Top reasons among the 53:

| reason | rows |
|---|---|
| no direct b/bl or OPD reference | 19 |
| unreached word at 0x00775FD8 / 0x00775C80 / 0x00775FE8 | 5 / 3 / 3 |
| waits on 0x006C3D40 | 2 |
| return without the original LR at 0x00775EBC | 2 |
| r1 write | 3 |
| r2 written | 2 |

The rest are single rows; the full list is in `pass8_numbers_out.json`.

- **Top root blocker left:** 0x006C3D40 (7 dependents; this is the `tw 31` run-through from the pass-7 report).

## 5. Classifier (`tools\classify_yellow.py`)

- **Backup:** `tools\classify_yellow.py.bak_20261214_pre_pass8` (SHA 0736364C..., the same as the pass-7 classifier).
- **Change:**
  - `proof_pass` is 8 for `side_p11` rows.
  - Rows proven only on the tier get `eh_tier: true` and `eh_tier_via`.
  - The `meaning` block gets an `eh_tier` line only when such rows exist.
- **New SHA:** E6E4BA0AFEB123011D51A47C50A7922F57B5DB9171BB618CE488723E87E92805.
- **Reproduction:** the edited classifier gives exactly the pass-7 classification on the pass-7 inputs. Functions, meaning, top blockers and RTTI are all identical. On the W4 inputs it gives exactly the W4 classification.
- **Pass-8 classification:** `pass8\classify\yellow_classification.json` (SHA F4B99ADB...).

## 6. Forge: not changed, one finding

- `forge_staged\config_push3.toml` still reads the pass-7 classification (SHA 2475B731..., the same before and after).
- **Read-only measurement:** I loaded the config in memory and pointed it at the pass-8 file. `Context.progress` then shows **1514 proven (80.88%)** as ONE number: H1 670, H2 844.
- **Cause:** `forge\context.py` `progress()` counts every `proven_ready_green` row and does not read `eh_tier`.
- **To keep the tiers apart in the forge:** `progress()` needs a small change (a separate `proven_eh_tier` count) before the config points at pass 8. Both steps need Saud's OK.

## 7. Files Saud's og cascade wrote in the pass-8 copy (`pass8\engine\og\`)

- **Written:**
  - 18 files `detail_p11r1..3_{cfg,libsig,nid,reach,veneer,wrap}.json`;
  - `method_log.json`;
  - `evidence_log.csv`;
  - `evidence_log.jsonl`;
  - `og\STATUS.md`;
  - the side map.
- **Same bytes as the pass-7 copy:** `untrusted_original_greens.json`.
- **New .pyc:** none.

## 8. SHA-256 of the originals

- **77 originals:** `proof\sha_before_pass8.json` == `proof\sha_after_pass8.json` (0 differences). `sha_before_pass8.json` also equals `sha_after_w4.json`.
- **Maps, checked by the runner before and after (unchanged):**

| map | SHA-256 |
|---|---|
| push3 | 98190DE1419F1D766323C6A4FE719269070B81A1A7A8E233AB7313E2F882F206 |
| pass-6 | D1EC37CE5EE607995CFAE83FA07E029D6899F5C9E209034C454692D9478AE915 |
| pass-7 | D1AB04F2C7BF0F568F5EC4F8D00CFDE3A85DFC8816F0EBE7F7AA5B5789A64A43 |
| W4 | 9B28FD92330843418BF821DC093D7BFD64A7739F664EAD4C6C52E866E44417F1 |

- **Every new or changed file:** `pass8\reports\new_files_sha256.txt`.
- Nothing merged, deleted, installed, committed or published.
