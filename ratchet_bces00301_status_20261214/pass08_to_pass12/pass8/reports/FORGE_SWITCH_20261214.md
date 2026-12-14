# Forge: EH tier shown apart + config pointed at pass 8 (2026-12-14, Claude side session)

The owner approved both steps (2026-12-14, 14:16). Only the staged forge copy `side_claude_yellow_20261213\forge_staged\` was changed, each file after a backup. Saud's own forge and `config.toml` were not touched.

## 1. progress() split (`forge_staged\forge\context.py`)

- **Backup:** `context.py.bak_20261214_pre_ehsplit` (SHA AAE90469B4B67FFA18626ED0BAF522D64BCC651F0A82C34C8AA71992D319B348).
- **New SHA:** 9DD2E45D91A59A9FF783CA1A73BF86AA651D9D85B4F624DB0AD86B73E04823D2.
- **Change:** additive only. Each half and `all` get these new keys:
  - `proven_standard` (+ pct);
  - `proven_eh_tier` (+ pct);
  - `classified_standard` (+ pct).
  - `all` also gets `eh_tier_note`.
- **Unchanged:** every old key keeps its meaning. `proven_ready_green` is the total, and it equals `proven_standard` + `proven_eh_tier`.
- **Check on the pass-7 file:** every old key is identical to the output saved before the change (`forge_progress_pass7_before.json`). The new keys show standard = total and EH tier = 0.

## 2. Test (`forge_staged\tests\test_p4_tools.py`)

- **Backup:** `test_p4_tools.py.bak_20261214_pre_ehsplit` (SHA D25894C6A086C3BB4190BC20084A537799ABCC6DD98C418F0F87F8F3480E473D).
- **New SHA:** 8DF2EF81F298D37B1C9F3C5C160093BC6FC3894C72D375B313DFFFE329710463.
- **Change:** test_progress now also asserts:
  - standard + EH tier == total;
  - classified_standard <= classified;
  - proven_standard <= classified_standard.
- The number of tests is unchanged (26).

## 3. Config (`forge_staged\config_push3.toml`)

- **Backup:** `config_push3.toml.bak_20261214_pass7` (SHA 2475B73115CCAB025C7E78091EA46507EF8AEA30D73C101D5C417BC31F4FCDE7, the pass-7 profile).
- **New SHA:** 77E85237234C9DEDCC6F8772251152BA1913D4462FEFF46A0E5DCAB0C69CC471.
- **Change:**
  - `classification` now reads `pass8\classify\yellow_classification.json`;
  - `attempts_logs` gets `pass8\engine\out\p11_attempts_20261214_135644.jsonl`;
  - the comment names the backups.

## 4. Selftests (measured)

| run | result | report |
|---|---|---|
| default `config.toml` | 26 / 26 OK, originals unchanged | `forge_staged\reports\selftest_20261214_142420.json` |
| `--config config_push3.toml` (pass 8) | 22 / 26 (see below), originals unchanged; test_progress OK | `selftest_20261214_142425.json` |
| `--config config_push3.toml.bak_20261214_pass7` (pass-7 profile, for comparison) | 22 / 26, the same 4 failures | `selftest_20261214_142441.json` |

The 4 failures are pinned to the original JT map:
- test_live_stdio;
- test_funcmap_exact;
- test_sample_matches_t263;
- test_all_1495_classified.

They fail with every push3 profile, as in passes 1-7.

## 5. Forge progress on pass 8 (through the forge's own MCP tool `forge_progress`; saved in `forge_progress_pass8_after.json`)

| | standard proven | EH-tier proven | total proven | classified (standard / total) | remaining |
|---|---|---|---|---|---|
| H1 (936) | 670 (71.58%) | 0 | 670 (71.58%) | 677 / 677 | 259 |
| H2 (936) | 391 (41.77%) | 453 (48.40%) | 844 (90.17%) | 397 / 850 | 86 |
| ALL (1872) | 1061 (56.68%) | 453 (24.20%) | 1514 (80.88%) | 1074 / 1527 | 345 |

`forge_classify 0x0066BBC0` now returns proof_pass 8, eh_tier true, eh_tier_via callee.

Not changed: `forge_blocker` still reports only `proven_ready_green_on_side_map`, without the tier. `forge_classify` already returns the `eh_tier` key.

## 6. SHA-256 of the originals

- **77 originals:** `proof\sha_before_forge8.json` == `proof\sha_after_forge8.json` (0 differences), and both equal `proof\sha_after_pass8.json`.
- **New .pyc:** none.
- **Every new or changed file:** `pass8\reports\forge_switch_sha256.txt`.
- Nothing merged, deleted, installed, committed or published.
