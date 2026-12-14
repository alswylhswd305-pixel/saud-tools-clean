# Pass 6: P9 index facts (side_claude_yellow_20261213\pass6, 2026-12-13 22:58 Asia/Kuwait, Claude)

Pass 6 was approved: attack the next blockers after pass 5 (0x0066BBC0, 0x00409CF0, 0x004C1B18). Pass 6 = Saud's analyser + P4/P5/P6 + P7_ALLOCA + P8 + **P9** (new: P9_IDX, P9_ARGZX, P9_OPDREF). The EH-dead tier is OFF: the runner asserts P7_EHDEAD=0.

**Scope**
- One run on a fresh copy of the pass-5 side map (decaee83...).
- Nothing was merged, committed, deleted, installed or published.
- Every new row carries `side_p9` and "SIDE GREEN 2026-12-13 Claude pass 6 (...) - needs Saud review before merge".

## 1. Result (measured)

| | pass 5 | pass 6 |
|---|---|---|
| whole map green | 26124 (96.8847%) | 26142 (96.9515%) |
| whole map yellow | 840 | 822 |
| new green | - | 18 (all split yellows: 16 in H1, 2 in H2) |
| regressions | - | 0 |
| originals untouched | - | True |

- Run: 636 s, 3 rounds (18, 0, 0), stop reason "2 consecutive rounds with 0 new greens", stderr 0 bytes.
- 4 rows are read by P9 directly; the other 14 were waiting only on them (depends_on_p9 = 18 of 18).

| row | P9 reading | pass-5 dependents |
|---|---|---|
| 0x00409CF0 | idx, 2 tables (bctr 0x0040A6FC and 0x0040B240), each jtmulti with 2 entry paths, n = 6; eq(r15, r20) + zx(r20) proven on every path start | 8 |
| 0x004C1B18 | idx, bctr 0x004C2008, n = 14; eq(r7, r10) + zx(r10) at 0x004C1EEC (`lbz r7` ; `clrlwi r10,r7,24` = a copy) | 8 |
| 0x006847E4 | zx(r28) at 0x0068487C + P8 jtnv r30 seed, n = 6; `p6_toc2_review` | 2 |
| 0x00684CBC | zx(r28) at 0x00684D60 + P8 jtnv r30 seed, n = 6; `p6_toc2_review` | 0 |

The 14 rows that followed:
- 0x00284700, 0x00288868, 0x00288BA0, 0x002891C0, 0x00289E60;
- 0x0028BD08, 0x00366230, 0x00372430, 0x00372A50, 0x003736A8;
- 0x004C3558, 0x004C3A28, 0x004C3AD0, 0x004CD050.

**Cross-check:** every P9 table base equals the bctr address + 4, where the disassembly shows the table words.

**0x0066BBC0 (pass-5 root of 12) is read but not green.** P9_ARGZX proves r5 zero-extended:
- at all 4 direct callers (0x0066C198, 0x0066C410, 0x0066C668, 0x0066C8B4), each by the width flow on the caller's own CFG (checked by hand for the first two: r5 comes from `lwz`);
- its only data reference is its OPD descriptor 0x00834630, which nothing can reach.

The table reads as n = 138, which matches `cmplwi r5,0x89`. The function now waits on 19 yellow callees (0x0066537C ... 0x0066B858), so it stays yellow.

**P9_ARGZX and P9_OPDREF turned 0 rows green in this pass.**

**Refused on purpose:** 0x0062BE94. Its caller 0x0062BF48 passes r4 at 0x0062BF68 without a proven zero-extension.

### Split yellows (strict; forge `Context.progress` gives the same numbers)

| | pass 5 | pass 6 |
|---|---|---|
| H1 classified / proven | 663 / 650 | 677 / 666 (72.33% / 71.15%) |
| H2 classified / proven | 388 / 382 | 390 / 384 (41.67% / 41.03%) |
| ALL classified | 1051 (56.14%) | 1067 (57.00%) |
| ALL proven | 1032 (55.13%) | 1050 (56.09%) |
| inferred only | 32 | 26 |
| remaining | 821 | 805 |

- Proven by pass: 1 = 466, 2 = 404, 3 = 129, 4 = 7, 5 = 21, 6 = 18, og_cascade = 5.
- 0 proofs lost against pass 5; the water chain is still 10/10; Salem's 40 still 36.
- **0x007147E0 now blocks 448 rows** (445 in pass 5).
- Next roots:
  - 0x006C3D40 (7): the path leaves the map body at 0x006C3FB8;
  - 0x00413C5C (6), 0x00415240 (2) and 0x0041540C (2): no direct reference;
  - 0x0077A6AC..0x0077A86C (2-3 each): `bctr` stubs whose CTR is not derived from constants.
## 2. The new rules (`pass6\engine\cfg_p9.py`, original code, in-memory only)

Like P8, P9 only adds a new way to read a jump table that every earlier reader rejected with "no compare bounds the index". Everything after that is unchanged:
- Saud's pass 1 and pass 2;
- the P6 and P8 post checks;
- the lifted call-site and lifted-switch comparison.

Saud's `overnight_cfg5.py` on disk is unchanged. P9 wraps `jump_table` and `_analyse_p2` like P6 to P8 do. It also adds one in-memory term kind to P6's bound helper: `inz` = "a register value whose high 32 bits are zero".

### P9_IDX: index facts at the read path start

**The problem:** the bound compare and the table index use registers that are related only before the read path starts. For example (0x00409CF0):
- `clrlwi r20,r10,24` and `clrldi r15,r10,56`;
- calls;
- `cmplwi r20,5` and the index taken from r15.

**How it works:**
- **Read:** it is repeated with one guessed fact pair at the path start:
  - `zx(rc)`: the compared register has zero high 32 bits;
  - `eq(ri, rc)`: the index register holds the same 64-bit value.
- **Proof:** every fact is proven after pass 1 by a must-flow over the exact CFG of the analysed body (the same CFG as P8).

**The flow tracks, per register:**
- a bit-width bound: lbz 8, lhz 16, lwz 32, li, rlwinm (mb <= me), rldicl, andi., and, or;
- register-equality classes:
  - `mr`;
  - a mask that keeps every bit the source can have is a copy;
  - two equal masks of the same unchanged source are equal;
- the masks that are still available.

**Flow rules:**
- Calls and `sc` keep r14..r31 (Saud's own pass-2 rule, as in P8).
- Any other write makes the register unknown.
- A word branched to from outside the body, or another OPD entry, makes everything unknown.

### P9_ARGZX: the argument is zero-extended by every caller

This covers the case where `zx(rc)` fails only because rc still holds an argument register r3..r10 as it was at the function entry (0x0066BBC0: `cmplwi r5,0x89` at the entry, then `sldi r9,r5,2`).

The fact moves to the callers. All of the following must hold:
- The function's address is not named by any aligned image word.
- Its address cannot be built by code (scans below).
- Nothing falls into it.
- At **every** direct b / bl / bc to it, the same flow proves the argument register zero-extended. That flow runs on the caller's own exact CFG, from Saud's analysis of the caller row.
- A caller that itself needs P9_ARGZX is rejected.
- A branch to the function's own entry is rejected.

### P9_OPDREF (inside P9_ARGZX): an OPD descriptor that nothing can reach

**Accepted case:** a function whose only data references are its own OPD descriptors, when no descriptor can be reached:
- no aligned image word names the descriptor;
- no TOC value is within 16-bit reach of it;
- no code word pair could build its address.

**Address-building scans** (used for the descriptor and for the function's own address). They are over-approximations: any such words anywhere in the image reject:
- `addis rX,r2,H` (rX != r2) with the matching low half in any addi / li / ori / lwz / ld whose base is not r2;
- a lone `addis r2,r2,H` with the matching low half in any such word. The 899 TOC-switch stubs (`addis r2,r2,-1 ; addi r2,r2,0x26dc`) are completed at once into another TOC value and are not lone; 1 lone value was measured;
- `lis rX,H` with the matching low half in a word whose base is not r2 (any word for a `lis r2`; 0 were measured).

**Why the own-address scan is needed:** the image has far-call stubs `lis r11,H ; addi r11,r11,L ; mtctr r11 ; bctr` that reach code without a direct branch.

**Assumption:** like Saud's analyser, these scans take r2 to always hold one of the image's 3 TOC values.

**Review flags:** every P9_ARGZX row carries `p9_argzx_review`; rows that also rely on P9_OPDREF carry `p9_opd_review`.

## 3. Tests and probe

`pass6\engine\test_cfg_p9.py`: 34 of 34 OK. Every negative test asserts its exact error text.

P9_IDX tests:
- positive: two masks of one source, then a call;
- P9 off: the P8 text;
- another mask source;
- the source rewritten between the masks;
- an `mr` copy;
- a 64-bit compared register;
- volatile registers across the call;
- a join that loses the fact, and its control;
- `lbz` + `clrlwi` copy: positive, the volatile case, and a 16-bit value where the mask drops bits (refused).

P9_ARGZX and P9_OPDREF tests:
- positive with 2 callers (`lwz`, `rlwinm`);
- one 64-bit caller;
- ARGZX off;
- named by OPD or by a data pointer;
- OPD descriptor unreached (positive), and OPDREF off;
- descriptor named by data;
- descriptor in TOC reach;
- addis r2 pair: refused, with a control that passes;
- lone `addis r2,r2`;
- lis pair;
- the function's own address built by lis: refused, with a control that passes;
- `lis r2`;
- fall-in;
- no caller;
- caller not in a row.

Two P8 negative bodies are re-checked with P9 on (see below).

All suites P4 to P9 (with `tools` on the import path, which the P4 TestReal class needs):

| P9 | run | failures | skipped |
|---|---|---|---|
| off | 135 | 0 | 2 |
| on | 135 | 2 | 2 |

The 2 failures with P9 on are in `test_cfg_p8`, which asserts the P8 wording ("no compare bounds the index"). Both bodies are still refused, with the P9 flow text ("jt9: r5 is not r4 ..." / "jt9: r3 is not r4 ..."); `test_cfg_p9.TestP8BodiesStillRejected` asserts those exact texts.

Probe (`pass6\engine\probe_p9.py`; read-only, map SHA unchanged before and after): the 6 pass-5 rows that failed with "no compare bounds the index" were probed while the rules were built:
- 4 are read;
- 0x0066BBC0 is read and waits on callees;
- 0x0062BE94 is refused (64-bit caller).

**Two rule fixes made during probing:**
1. The read now tries without P8 seeds first. Otherwise an unused r31 seed blocked 0x00409CF0.
2. The own-address scan was added after the probe showed far-call stubs.

## 4. Process notes (nothing hidden)

- **First run stopped:** the first pass-6 run (stamp 20261213_224527) was stopped by me after about 1 minute, before round 1 ended. The runner lacked the `p9_argzx_review` / `p9_opd_review` flags and had an inexact evidence text.
  - The side map was unchanged (decaee83... checked).
  - No process was left (checked).
  - Its 3 empty files remain in `out\`: p9_attempts_20261213_224527.jsonl, run9_console.txt, run9_stderr.txt.
  - The real run is stamp 20261213_224633 (run9b_console.txt / run9b_stderr.txt).
- **Stray command:** one setup command contained a stray `rm -f /dev/null`. It touched no file; /dev/null still works (checked).
- **Rule names:** the runner keeps the earlier rule-name prefixes (`p7_` / `p7c_` + features). Pass-6 rows are told apart by `side_p9`, the `p9idx` / `p9zx` / `p9argzx` features and the why text.

## 5. Changed files (backed up first)

| file | before | after | backup |
|---|---|---|---|
| tools\classify_yellow.py (proof_pass 6 for side_p9 rows) | b7dcc5370091f9c5e5554e745e0300ac9a1a6abd40dfee0cea615a4b5868f200 | 5d9d2b2c058e94c92f2fe7a3a82cfc2e72850f877cdbc54066e4934269be1729 | .bak_20261213_pre_pass6 |
| forge_staged\config_push3.toml (classification -> pass 6; p9 attempts appended) | 15feefca34586a2aefccfe6813ee22bb91aa65fea5b402a9ee92f8b44d444c69 | c7ac73b6125f0a8ea1b3f580b40ac26917b9a69658ba389b600da8da22361495 | .bak_20261213_pass5 |

The classifier change leaves the pass-5 classification identical (re-checked).

Forge selftest:
- default config.toml: 26 of 26 OK (`selftest_20261213_225754.json`).
- config_push3.toml (now pass 6): the same 4 tests pinned to the original JT map fail as before (`selftest_20261213_225800.json`).

## 6. New files

The SHA-256 of all 66 new or changed files is in `pass6\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| pass6\engine\cfg_p9.py (new rules) | a849250eafa8d4539412810204a87dd609e00c91f81aa62b1abd2f906c92947c |
| pass6\engine\run_p9.py (pass-6 runner) | 4ec5a46671b20f2bc41057ce65b07daa300ba1dcbe33626246f94039abf4bcb6 |
| pass6\engine\test_cfg_p9.py | 8b578903f998d5556ffc951243953866e23fa6d5f8d543219316f68d9474d950 |
| pass6\engine\probe_p9.py | 89a393bebbbc8922b9613d92a9086bce6e0cc7c1871ec9e66f948f2ebba2db65 |
| pass6\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json (pass-6 side map) | d1ec37ce5ee607995cfae83fa07e029d6899f5c9e209034c454692d9478ae915 |
| pass6\engine\out\P9_SUMMARY_20261213_224633.json | 1c85f915000cf5d979785424a1675a3d8d2b8c4d7a6fc566a2fd72dbca41b5ce |
| pass6\engine\out\p9_attempts_20261213_224633.jsonl | ae44f160d9d19f7f88d2fc17b40eb9ae4ec8735da453514af065b7644e270a8c |
| pass6\classify\yellow_classification.json | 90838d85be81d0b85ef430bb3fa13b154a36532422eeceb81104e38b3c99480d |
| pass6\pass6_numbers_out.json | dbd42e8417f0088b73fa616e7d727da8d66899ef461c8096b83873299116841f |

The engine copies of cfg_p4 to cfg_p8, run_p4 to run_p8 and their tests are byte-identical to pass 5.

## 7. SHA-256 of the originals
- `proof\sha_before_pass6.json` vs `proof\sha_after_pass6.json`: 77 files, 0 differences. The before-file also equals `sha_after_pass5.json`.
- The run's own check covers the push3 map, orig, rc1, and the pass-1 to pass-5 maps: untouched True.
- Maps that are unchanged:
  - pass-5 side map: decaee83534e740e7ef02d99fd346418f787e9b2d19af718a2e5de3fe3542af0;
  - pass-4 side map: 59f2c8ef659129d137584038400144e242a2577a0342f2e986c4ab253d44aaae.
- Side effects:
  - `pass6\engine\og\__pycache__\overnight_cfg5.cpython-312.pyc` is a byte-identical copy; no new .pyc was written.
  - Saud's cascade wrote `detail_p9r*`, `method_log.json` and `STATUS.md` inside `pass6\engine\og\` only.

## 8. Review points for Saud
- P9_IDX reuses the chain's call rule (r14..r31 survive calls, Saud's pass 2). It adds only facts proven by the width / equality flow on the exact CFG.
- P9_ARGZX moves a fact to the callers. That is sound only if every way into the function is seen:
  - direct branches;
  - data words naming it;
  - OPD descriptors;
  - fall-in;
  - code-built addresses (lis / addis r2 / TOC reach).
- The code-built scans assume r2 always holds a TOC value (as Saud's analyser does). No green row depends on P9_ARGZX in this pass.
