# pass08_to_pass12: the proof-engine rule modules, runners, tests and reports for passes 8 to 12 (and the base for pass 10)

The proof engine promotes yellow function-map rows to green with exact, byte-level proofs, one layered pass after another. Passes 4 to 7 are in
`../../saud_ps3_forge/engine/` (published earlier); this folder adds the later ones. Nothing here contains game data: Python modules and
tests, plus reports that quote addresses and mnemonics only.

## Naming quirk (important)

The runner and rule file names are one or more numbers ahead of the pass numbers, because the "P" numbers counted rule sets, not passes:

| Pass | Runner | Rules | Notes |
|---|---|---|---|
| 4 | `run_p7.py` (mode PASS4) | `cfg_p7.py` | standard rules plus the alloca rule |
| 5 | `run_p8.py` | `cfg_p8.py` | jump-table readers (P8_JTNV, P8_JTMULTI) |
| 6 | `run_p9.py` | `cfg_p9.py` | P9_IDX, P9_ARGZX |
| 7 | `run_p10.py` | `cfg_p10.py` | P10_IMPORT |
| 8 | `run_p11.py` | (pass 7 rules) | the labelled EH-dead tier (P7_EHDEAD=1, P7_ALLOCA=1) |
| 9 | `run_p12.py` | `cfg_p12.py` | run 3 version: P12_TRAP, P12_TS3, P12_VALLOCA, P12_MRCOPY, P12_LEAFKEEP |
| 10 | `run_p13.py` (in `../pass10_p13/`) | `cfg_p13.py` | P13_ILL0 |

Each report says which files it used.

## Layout

| Path | What |
|---|---|
| `engine/cfg_p4..p10.py, cfg_p12.py` | the rule modules, layered (each imports the earlier ones) |
| `engine/run_p4..p12.py` | the pass runners (they write only side copies of the map and hash the originals before and after) |
| `engine/test_cfg_p*.py` | unit tests of the rule modules |
| `engine/og/` | the "overnight green" core the passes patch in memory (`overnight_cfg*.py`, `overnight_green.py`, `overnight_verify_ext.py`) |
| `engine/probe_*.py`, `smoke_r3.py`, `patch_r3_*.py` | probes, smoke test and the one-off patch scripts that produced the pass 9 run-3 files |
| `engine/assemble_pass10.py` | builds a **new** folder `engine_with_p13/` from `engine/` plus the files of `../pass10_p13/` (refuses to overwrite), because the pass 10 runner imports both |
| `engine/run_all_tests.py` | runs every test module in its own process and prints pass/fail/skip counts |
| `pass8/` | pass 8 numbers/verify scripts and reports |
| `pass9/` | pass 9 reports, the lists, verify and Forge-pointing scripts, the interior-label probe (`probe/`) and `engine_r3/` (the run-3 rule files) |
| `tools/` | `classify_yellow.py` (newer than the copy in `saud_ps3_forge/tools`), `fdis.py`, `sha_originals.py` |

Reports to read first: `pass9/reports/PASS9_REPORT_20261214.md` and `../pass10_p13/reports/PASS10_REPORT_20261214.md` (it also records the pass 8 to pass 10 method).

## Run the tests (standard library only)

```
cd ratchet_bces00301_status_20261214/pass08_to_pass12/engine
python assemble_pass10.py            # creates ../engine_with_p13/ (once; delete or rename it to repeat)
cd ../engine_with_p13
python run_all_tests.py
```

The script finds `saud_hub/` and `saud_ps3_forge/tools/` of this repository by itself (override with `SAUD_HUB_DIR`, `SAUD_NAME_VERIFY_DIR`).
Tests that need your own decrypted EBOOT are skipped unless `SAUD_ELF` points at it.

**Result on a clean machine without a game (2026-12-14, Linux, Python 3.13):**

```
test_cfg_p10   OK  ran=16 failed=0 skipped=0
test_cfg_p12   OK  ran=43 failed=0 skipped=1
test_cfg_p13   OK  ran=12 failed=0 skipped=2
test_cfg_p4    OK  ran=20 failed=0 skipped=1
test_cfg_p5    OK  ran=18 failed=0 skipped=2
test_cfg_p6    OK  ran=25 failed=0 skipped=0
test_cfg_p7    OK  ran=21 failed=0 skipped=0
test_cfg_p8    OK  ran=15 failed=0 skipped=0
test_cfg_p9    OK  ran=34 failed=0 skipped=0
test_run_p13_leaf  SKIPPED (needs your own side map and the pass 10 flags)
TOTAL ran=204 failed=0 skipped=6
```

The 6 skips need the real ELF. In the author's runs with the ELF, P13 was 12/12, `test_run_p13_leaf` 5/5, `test_cfg_p12` 43/43.

## Running a pass for real

The runners need your own decrypted `EBOOT.elf` and your own function map. Set `SAUD_WORK_DIR` (side-copy folders), `SAUD_ELF`, `SAUD_HUB_DIR` and
`SAUD_NAME_VERIFY_DIR` (see the top of each runner), work on side copies, and use the flag set of the pass (the pass 10 line is in the
PASS10 report, section 3). The sanitized result maps are in `../maps/` for review.

## What was changed for publishing

Personal paths became `<HOME>` or environment variables; an SPDX header was added; Windows line endings became Unix; a few comment lines that quoted a private chat were reworded. The logic is unchanged.
