# Pass 7: unnamed import stubs + blocker map (side_claude_yellow_20261213\pass7, 2026-12-13 23:36 Asia/Kuwait, Claude)

Pass 7 was approved: attack the 19 yellow callees of 0x0066BBC0 and the next blockers.

Pass 7 = Saud's analyser + P4/P5/P6 + P7_ALLOCA + P8 + P9 + **P10_IMPORT** (new). The EH-dead tier is OFF: the runner asserts P7_EHDEAD=0.

**Scope**
- One run on a fresh copy of the pass-6 side map (d1ec37ce...).
- Nothing was merged, committed, deleted, installed or published.
- New green rows carry `side_p10` and "SIDE GREEN 2026-12-13 Claude pass 7 (...) - needs Saud review before merge".

**Short answer:** the 19 callees cannot be done in a standard pass. All of them, through 0x00685B40, wait on 0x007147E0 (the EH function); see section 2. Pass 7 proves the independent blockers that are sound to prove (+11). It also measures where the rest of the yellow rows come from: 305 are interior labels of green functions, not function entries (section 4).

## 1. Result (measured)

| | pass 6 | pass 7 |
|---|---|---|
| whole map green | 26142 (96.9515%) | 26153 (96.9923%) |
| whole map yellow | 822 | 811 |
| new green | - | 11 (all split yellows: 4 in H1, 7 in H2) |
| regressions | - | 0 |
| originals untouched | - | True |

Run: 683 s, 3 rounds (11, 0, 0), stop reason "2 consecutive rounds with 0 new greens", stderr 0 bytes.

**The 11 new rows:**
- **P10_IMPORT stubs (7):** 0x0077A6AC, 0x0077A6CC, 0x0077A6EC, 0x0077A74C, 0x0077A7AC, 0x0077A82C, 0x0077A86C.
- **Callers that waited only on those stubs (4):**
  - 0x00281C60 (p7c_tocswap);
  - 0x00281D88 (p7_cascade);
  - 0x00281FD0 (p7_cascade);
  - 0x002822B8 (p7c_jtgen_tocswap, 32 cases).
- depends_on_p10 = 11 of 11.

### Split yellows (strict; forge `Context.progress` gives the same numbers)

| | pass 6 | pass 7 |
|---|---|---|
| H1 classified / proven | 677 / 666 | 677 / 670 (72.33% / 71.58%) |
| H2 classified / proven | 390 / 384 | 397 / 391 (42.41% / 41.77%) |
| ALL classified | 1067 (57.00%) | 1074 (57.37%) |
| ALL proven | 1050 (56.09%) | 1061 (56.68%) |
| inferred only | 26 | 21 |
| remaining | 805 | 798 |

- Proven by pass: 1 = 466, 2 = 404, 3 = 129, 4 = 7, 5 = 21, 6 = 18, 7 = 11, og_cascade = 5.
- 0 proofs lost against pass 6; the water chain is still 10/10; Salem's 40 still 36.

**What the 811 unproven split yellows are now:**
- **305 interior labels of green functions** (section 4). They are not counted as proven.
- **The other 506:** 448 rows are rooted at 0x007147E0 (0 of those 448 are interior labels; checked).
## 2. What blocks the rest (measured on the pass-6 map, before any new rule)

### All 19 callees of 0x0066BBC0 wait on 0x007147E0

Each of the 19 callees waits on 0x00685B40. Its chain is:
- 0x00685B40;
- 0x007798F8;
- 0x00778FB8;
- 0x0070E3F8 / 0x0070E848;
- 0x007102D8;
- **0x007147E0** (`_Unwind_RaiseException`, unsupported r1 write at 0x00714A64).

| | rows |
|---|---|
| waiting on 0x00685B40 (transitively) | 164 |
| waiting on 0x007147E0 | 447 |
| split yellows rooted only at 0x007147E0 | 448 of 822 |

So 0x0066BBC0 cannot turn green until Saud decides on the EH tier (or a lifter eh_return fix). No pass-7 rule touches it.

### Root causes of the 822 unproven split yellows

| root cause | root rows | rows rooted there | pass-7 outcome |
|---|---|---|---|
| r1 write (0x007147E0 + 7 others) | 8 | 456 | EH decision; the other 4 non-EH rows are variable-size `stdux r11,r1,r0` allocas (not done, see 5) |
| start check: no direct b/bl or OPD reference | 171 | 178 | no aligned word and no lis+addi/ori pair names any of them (own scan). Most are interior labels (section 4) |
| unreached word / jump out / return without LR | 130 | 130 | fragments of a parent function; most are interior labels (section 4) |
| import stub CTR "not base + entry" | 7 | 15 | **P10_IMPORT** (section 3) |
| path leaves the map body | 5 | 11 | 2 are an ignored `trap` (lifter finding, section 5) |
| boundary / r2 written / unreadable | 32 + 2 + 1 | 37 | not attacked |

**Wider unions give nothing (measured).** P5_UNION was rerun on all 822 yellow rows with limits raised from 3 rows / 0x2000 bytes to 64 rows / 0x20000 bytes:
- the same 465 rows pass the per-row check;
- 0 new rows pass.

The unions stop at gaps and at chunks of an earlier parent, not at the limit (`pass7\engine\out\probe_u3.txt`, `probe_u64.txt`).

## 3. The new rule (`pass7\engine\cfg_p10.py`, original code)

### P10_IMPORT: import stubs whose NID has no known name

Saud's NID method makes an import stub green only when a known name hashes to its NID. 7 stubs (0x0077A6AC, 0x0077A6CC, 0x0077A6EC, 0x0077A74C, 0x0077A7AC, 0x0077A82C, 0x0077A86C) stay yellow for that reason only.

A stub is accepted as "the import stub of (library, NID)" when all of these hold:
- **Exact words:** the row's words are exactly the 8-word stub `li r12,0 ; oris r12,r12,HI ; lwz r12,LO(r12) ; std r2,40(r1) ; lwz r0,0(r12) ; lwz r2,4(r12) ; mtctr r0 ; bctr`, or the 7-word `lis r12,HI` form. Both ELF readers agree on the words, and the row ends right after the `bctr`.
- **One libstub record:** the slot `(HI<<16)+LO` lies in the stub table of exactly one sceLibStub record. My own reader parses the 0x2C-byte records: nfunc at +6, library name at +0x10, NID table at +0x14, stub table at +0x18. It finds all 9 records: sysPrxForUser, sys_fs, sys_io, cellGcmSys, cellAudio, cellSysutil, cellSysmodule, cellSpurs, cellSync.
- **Two readers agree:** that NID equals the slot / NID in Saud's M2 check (the first reader).
- **Exact lifted body:** the lifted body is exactly `PPU_MM_SNAP` + `ps3_hle_call(0xNIDu, ctx); return;`.
- **Row checks:** M1 to M5 are all ok.

**Path facts:**
- no LR or r1 write;
- `std r2,40(r1)` writes the caller's TOC save slot (ABI);
- `bctr` is a tail jump out to the firmware function;
- there is no callee inside the image.

**Not in the no-return set:** an unknown name means an unknown no-return status, so the stub is not added to the no-return set. Callers keep analysing the words after the call, which is conservative.

**Control:** the green stub 0x0077AEAC gets the same answer from my reader as from Saud's (cellSpurs, 0xD2E23FA9).

**Review flag:** rows carry `p10_import_unnamed_review`, because Saud's own rule asks for a name.

All 7 NIDs are cellSysutil:

| stub | NID |
|---|---|
| 0x0077A6AC | 0x6D087930 |
| 0x0077A6CC | 0x749C9B5F |
| 0x0077A6EC | 0x7FB3C6A5 |
| 0x0077A74C | 0x93CED48D |
| 0x0077A7AC | 0xA5F12145 |
| 0x0077A82C | 0xE22ED55D |
| 0x0077A86C | 0xE8DEE79C |

## 4. Finding (no map change): 305 yellow rows are interior labels of green functions

Example: green 0x000D98F8 holds the yellow rows 0x000D9998 ... 0x000D9E34.
- Its lifted body has them as `loc_000D9A0C:` with `goto`.
- The lifter also emitted separate copies `func_000D9A0C` ... that hand over to each other.

`pass7\probe\interior_labels.py` (read-only on its inputs) lists a yellow row X only when all of these hold:

| check | condition |
|---|---|
| I1 | X is inside a green row P (row end inside P, first word not padding) |
| I2 | P's checks M1-M5 are ok (one lifted line per word), and `loc_X:` exists when something branches to X |
| I3 | every direct b/bc into X comes from inside P and does not link |
| I4 | no aligned image word and no lis+addi/ori pair equals X |
| I5 | X is not one of the 26 C++ landing pads (own LSDA reader: 51 call sites, the same count as pass 3) |
| I6 | `func_X` is unreachable in the lifted call graph from every root (code-built or data-named address, landing pad, lifted text outside functions) |

**Result:**
- 305 rows are listed, in 33 green parents (0x00451350 alone holds 166); 0 have a live copy.
- 19 live rows hold an undecoded `bctr` (7 of them are the import stubs). No listed row lies inside any of them.

**Assumptions for Saud:**
- **A1:** not_code rows are data and never run. Several `bl`/`bla` "sources" are data words inside not_code rows, for example `bla 0x000D9E34` at 0x007DAF68.
- **A2:** `function_table[]` is reached only with a computed address (`ps3_indirect_call` / `ps3_indirect_call_to`).

**These rows stay yellow.** Their own copies are dead and unverified, so I did not count them as proven. The fix is Saud's: drop them from the function list (then the lifter stops emitting the dead copies).

Evidence file: `pass7\reports\interior_labels_20261213_final.json`.

## 5. Findings without a rule

- **The lifter ignores `trap`.** It lifts `tw 31,r0,r0` as `/* trap ... ignored */` and continues; 93 `tw 31` and 4 `twi 31` words exist in the image. At 0x006C3FB4 and 0x006C9D34 the trap is the last word of a row, and the lifted code then trampolines into the next function (0x006C3FB8, 0x006C9D38). These are the 2 "path leaves the map body" rows 0x006C3D40 and 0x006C9938. A "trap ends the path" rule would hide this, so both stay yellow.
- **Variable-size alloca.** 4 rows use `stdux r11,r1,r0` with a computed size: 0x005F4750, 0x006A15E8 (two in a row), 0x006A9220, 0x006A9448. P7_ALLOCA covers only constant `stdu`. A sound rule needs a size bound (the size can be 0), so it is not done; about 8 split rows wait on these.

## 6. Tests and probes

`pass7\engine\test_cfg_p10.py`: 16 of 16 OK. Every refusal asserts its exact text.

Cases tested:
- 8-word and 7-word stubs;
- P10_IMPORT off;
- a row longer than the stub;
- a changed stub word;
- `bctrl` in place of `bctr`;
- a slot outside every stub table;
- two records covering the slot;
- the first reader's NID differs;
- the first reader's slot differs;
- a row check not ok;
- a lifted body with another NID;
- an extra lifted line;
- a missing lifted body;
- a negative low half;
- the 7-word form with the wrong register.

All suites P4 to P10 (with `tools` on the import path, which the P4 TestReal class needs): 151 run, 2 failures, 2 skipped.
- The 2 failures are the same `test_cfg_p8` wording tests as in pass 6 (P9 on). Both bodies are still refused with the P9 text, asserted in `test_cfg_p9`.

Probes (read-only; every one prints the map SHA before and after, all unchanged):
- `probe_p10.py`: 7 of 7 stubs OK; 9 libstub records read; P10 stats import_ok 7, import_fail {}.
- `probe_p10u.py`: union limits 3 / 0x2000 against 64 / 0x20000 give the same 465 per-row passes (`out\probe_u3.txt`, `out\probe_u64.txt`).
- Scout scripts (copied from my scratch folder into `pass7\probe\` so they can be re-run):
  - `probe_start7.py`: the 171 start-check rows: 0 named by an aligned word, 0 built by lis+addi/ori;
  - `trapscan7.py`: 93 `tw 31`, 4 `twi 31`, 2 right before another row;
  - `libstub7.py`: the 7 stubs plus the control stub.
- `probe\interior_labels.py`: the interior-label tool. `probe\probe_interior.py` was the earlier scouting probe; its outputs `out\probe_interior*.txt` record each refinement step.

## 7. Process notes (nothing hidden)

- **First interior evidence file:** `pass7\reports\interior_labels_20261213.json` is from the first version of the tool. Its label rule was too strict, and it had no landing-pad check and no whole-program liveness, so it lists 0 rows. It is superseded by `interior_labels_20261213_final.json`, and it was kept (not deleted). The tool refuses to overwrite its output, so each later version wrote to my scratch folder first.
- **No separate before-snapshot:** I took no new `proof\sha_before_pass7.json`. Nothing touched the originals after `proof\sha_after_pass6.json`, so that file is the before state. Against `proof\sha_after_pass7.json`: 77 files, 0 differences. The run's own check (push3 map, orig, rc1, pass-1 to pass-6 maps): untouched True.
- **Rule names:** the runner keeps the earlier rule-name prefixes (`p7_` / `p7c_`). Pass-7 rows are told apart by `side_p10`, the `p10_import` rule and the why text.

## 8. Changed files (backed up first)

| file | before | after | backup |
|---|---|---|---|
| tools\classify_yellow.py (proof_pass 7 for side_p10 rows) | 5d9d2b2c058e94c92f2fe7a3a82cfc2e72850f877cdbc54066e4934269be1729 | 0736364c307b847374b2c3d571898fc691edbf302ea356bfdbd6658cf70a9423 | .bak_20261213_pre_pass7 |
| forge_staged\config_push3.toml (classification -> pass 7; p10 attempts appended) | c7ac73b6125f0a8ea1b3f580b40ac26917b9a69658ba389b600da8da22361495 | 2475b73115ccab025c7e78091ea46507ef8aea30d73c101d5c417bc31f4fcde7 | .bak_20261213_pass6 |

The classifier change leaves the pass-6 classification identical (re-checked).

Forge selftest:
- default config.toml: 26 of 26 OK (`selftest_20261213_233551.json`).
- config_push3.toml (now pass 7): the same 4 tests pinned to the original JT map fail as before (`selftest_20261213_233555.json`).

## 9. New files

The SHA-256 of all 82 new or changed files is in `pass7\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| pass7\engine\cfg_p10.py (new rule) | 7bb1736423f46421fcce99f5678f2a0761455873b7db49b8ce4064bc2807f4fc |
| pass7\engine\run_p10.py (pass-7 runner) | f36f63cdbc3dc0730cbb865b42ee721047b66997d74f8c5652aa41bfdae7c846 |
| pass7\engine\test_cfg_p10.py | ff9590dfb0bc314bd6629e850a53453dd7fd6f117a67befe3897440f24492223 |
| pass7\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json (pass-7 side map) | d1ab04f2c7bf0f568f5ec4f8d00cfde3a85dfc8816f0ebe7f7aa5b5789a64a43 |
| pass7\engine\out\P10_SUMMARY_20261213_232349.json | 24f815e47c2d42c550e2dadfb04c9f54b73322f7f1dc496f62a30862d3a4001d |
| pass7\engine\out\p10_attempts_20261213_232349.jsonl | b03d25d01905f8c7c3f90e0a104cb041addfc4ae4ea6d10f49c7ad3b0f9b0d18 |
| pass7\classify\yellow_classification.json | de2cb3ee182ffb1581652baef3539eb7baee6aa27bed32d08e5170c809bc669f |
| pass7\pass7_numbers_out.json | e84ebe5014f5769fdd9a3f98b80d295a096864c70d9a17abad98368aeb1b3722 |
| pass7\probe\interior_labels.py | 4c8bc27264188e9cb9463b1c769699eab403077e80fd1a8a3d57177cb89c18e1 |
| pass7\reports\interior_labels_20261213_final.json | ddd82494f5980ac49f2e782f03fbeda89ffc0aec4f1babfa2880adf42eccb236 |

The engine copies of cfg_p4 to cfg_p9, run_p4 to run_p9 and their tests are byte-identical to pass 6.

## 10. SHA-256 of the originals
- `proof\sha_after_pass6.json` (the before state) vs `proof\sha_after_pass7.json`: 77 files, 0 differences.
- Maps that are unchanged:
  - pass-6 side map: d1ec37ce5ee607995cfae83fa07e029d6899f5c9e209034c454692d9478ae915;
  - pass-5 side map: decaee83534e740e7ef02d99fd346418f787e9b2d19af718a2e5de3fe3542af0.
- `pass7\engine\og\__pycache__\overnight_cfg5.cpython-312.pyc` is a byte-identical copy; no new .pyc was written.
- Saud's cascade wrote `detail_p10r*`, `method_log.json` and `STATUS.md` inside `pass7\engine\og\` only.

## 11. Decisions for Saud
1. P10_IMPORT: accept unnamed import stubs (library + NID read from the ELF, both readers agree), or keep names mandatory for imports.
2. The 305 interior labels: drop them from the function list (then the dead lifted copies disappear), after checking the assumptions A1 (not_code rows never run) and A2 (the address table is reached only with computed addresses).
3. The EH tier for 0x007147E0: still the decision that blocks 448 split yellows, including the 19 callees of 0x0066BBC0.
4. The lifter ignores `trap` (`tw 31`); 2 places fall into the next function.
