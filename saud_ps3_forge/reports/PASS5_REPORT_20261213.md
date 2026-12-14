# Pass 5: P8 jump-table readers (side_claude_yellow_20261213\pass5, 2026-12-13 22:12 Asia/Kuwait, Claude)

Pass 5 was approved: attack the next standard blockers after pass 4. Pass 5 = Saud's analyser + P4/P5/P6 + P7_ALLOCA + **P8** (new: P8_JTNV, P8_JTMULTI). The EH-dead tier is OFF: the runner asserts P7_EHDEAD=0.

**Scope**
- One run on a fresh copy of the pass-4 side map (59f2c8ef...).
- Nothing was merged, committed, deleted, installed or published.
- Every new row carries `side_p8` and "SIDE GREEN 2026-12-13 Claude pass 5 (...) - needs Saud review before merge".

## 1. Result (measured)

| | pass 4 | pass 5 |
|---|---|---|
| whole map green | 26103 (96.8069%) | 26124 (96.8847%) |
| whole map yellow | 861 | 840 |
| new green | - | 21 (all split yellows: 7 in H1, 14 in H2) |
| regressions | - | 0 |
| originals untouched | - | True |

- Run: 623 s, 3 rounds (21, 0, 0), stop reason "2 consecutive rounds with 0 new greens", stderr 0 bytes.
- 6 rows are read by P8 directly; the other 15 were waiting only on them (depends_on_p8 = 21 of 21).

| row | P8 reading | pass-4 dependents |
|---|---|---|
| 0x0063F6D8 | jtnv: r30 = word at TOC slot 0x00856BA4 (flow-proven at 0x0063F740), two-level TOC, n = 8; `p6_toc2_review` | 22 |
| 0x00708E08 | jtmulti: 2 entry paths, bounds [24, 24], n = 25 | 10 |
| 0x003F7B60 | jtmulti: 2 entry paths, bounds [13, 13], n = 14 | 4 |
| 0x003EF4A0 | jtmulti: 2 entry paths, bounds [13, 13], n = 14 | 0 |
| 0x00274318 | jtmulti: 2 entry paths, bounds [6, 6], n = 7 | 0 |
| 0x002785A8 | jtmulti: 2 entry paths, bounds [6, 6], n = 7 | 0 |

The 15 rows that followed:
- 0x00283E78, 0x003F8670, 0x00404390, 0x00626EB0, 0x0063A8E8;
- 0x0063AEA0, 0x0063CD68, 0x0063FC70, 0x006F0230, 0x006F0F18;
- 0x006F1498, 0x006F3848, 0x006F7270, 0x006FA288, 0x00707918.

**Cross-check:** every P8 table base equals the bctr address + 4, where the disassembly shows the table words. For 0x0063F6D8 that base (0x0063F76C) is reached only through the two TOC loads.

**Read but still waiting on callees:** P8 also reads the tables of 0x006327C4 (jtnv + jtmulti), 0x00634194, 0x00638940 and 0x006810E0 (n = 137, matching `cmplwi 0x88`). They pass every check of their own but still wait on yellow callees:
- 0x0070E848;
- 0x007523F8;
- 0x00633C98;
- others listed by `probe_p8.py`.

**Not solved:** 0x006847E4 and 0x00684CBC (P8 finds the TOC base but "no compare bounds the index" on the path from 0x0068487C / 0x00684D60).

### Split yellows (strict; forge `Context.progress` gives the same numbers)

| | pass 4 | pass 5 |
|---|---|---|
| H1 classified / proven | 657 / 643 | 663 / 650 (70.83% / 69.44%) |
| H2 classified / proven | 376 / 368 | 388 / 382 (41.45% / 40.81%) |
| ALL classified | 1033 (55.18%) | 1051 (56.14%) |
| ALL proven | 1011 (54.01%) | 1032 (55.13%) |
| inferred only | 33 | 32 |
| remaining | 839 | 821 |

- Proven by pass: 1 = 466, 2 = 404, 3 = 129, 4 = 7, 5 = 21, og_cascade = 5.
- 0 proofs lost against pass 4; the water chain is still 10/10; Salem's 40 still 36.
- **0x007147E0 now blocks 445 rows, up from 436.** Rows that waited on both 0x0063F6D8 and 0x007147E0 now wait only on 0x007147E0.
- Next roots:
  - 0x0066BBC0 (12): a 32-bit compare, but a 64-bit `sldi` of the argument r5;
  - 0x00409CF0 (8): index r15, compare on r20;
  - 0x004C1B18 (8): index r7, compare on r10;
  - 0x006C3D40 (7): path leaves the map body;
  - 0x00413C5C (6): no direct reference;
  - 0x0077A6AC..0x0077A86C (2-3 each): `bctr` stubs.
## 2. The new rules (`pass5\engine\cfg_p8.py`, original code, in-memory only)

Both rules only add a new way to read a jump table: a `bctr` that every earlier reader rejected. Everything after that is unchanged:
- Saud's pass 1 and pass 2;
- the P6 post checks;
- the lifted call-site and lifted-switch comparison.

Saud's `overnight_cfg5.py` on disk is unchanged. P8 adds no new text patch to his source; it wraps `jump_table` and `_analyse_p2` like P6 and P7 do.

### P8_JTNV: table base through a callee-saved register

This is the gcc minimal-TOC idiom:
1. The prologue does `lwz r30,d(r2)`.
2. Then come one or more calls.
3. Near the `bctr`, `lwz r9,d2(r30)` loads the table base (a two-level TOC, flagged `p6_toc2_review` as in P6).

P6 could not read it, because its region stops at calls and so loses r30.

**How it works:**
- **Guess:** a callee-saved register r14..r31 whose only TOC loads in the body are `lwz r,d(r2)` with a single d.
- **Read:** P6's own symbolic table read runs with that value at the region start.
- **Proof:** after pass 1, every seed the read used is proven by a must-flow over the exact CFG of the analysed body (the analyser's own word set and table targets). At the region start, the register must hold "the word at TOC slot A" on every path.

**Flow rules:**
- At the function entry, r2 is the own TOC and the register is unknown.
- At any word branched to from outside the body, or at another OPD entry, everything is unknown.
- `lwz r,d(r2)` with the own TOC gives "word at toc+d".
- Any other write makes the register unknown.
- A call or `sc` keeps r14..r31 and makes r2 unknown until `ld r2,40(r1)`. Keeping r14..r31 follows Saud's own pass 2, which keeps `hold - VOL` and pointer registers outside `VOL = {r0, r3..r12}` across every call.

### P8_JTMULTI: table sequence entered from several bound-checked paths

This is the gcc merged switch tail: two `switch` sites load the same table and jump into one shared `lwzx ... bctr`.

**How it works:**
- Every entry of the shared sequence start gets its own backward path. An entry is the fall-through or a direct `b` / `bc` source; an entry from a call, `bcctr` or another function is rejected.
- Paths follow P6's region rules: straight line, single-entry links, at most 4 segments and 96 words.
- Each path must give the same TOC table base and a bounded index. n = 1 + the largest bound.
- After pass 1, no table target may land inside any path, or on a non-first segment start (the merge point included).

Saud's readers sometimes already accept such a table, but with a guarded range that holds the merge point. His own check then rejects the function ("a branch lands inside the jump-table sequence"). **Only for that error**, the body is analysed once more, with P8 asked first for every table whose earlier reading has a static branch target inside its guarded range. P8's reading is guarded from the merge point + 4 and goes through the same checks. Every other function keeps the earlier readers' result.

## 3. Tests

`pass5\engine\test_cfg_p8.py`: 15 of 15 OK. Every negative test asserts its exact error text.

JTNV tests (8):
- positive: an r30 seed across a call, two-level TOC, n = 3;
- P6 alone rejects the same body;
- another r30 value on one path: rejected by the flow;
- control: the same two paths without the write: OK;
- volatile register (r11) not carried over the call;
- outside entry between the load and the call: rejected by the flow;
- two different TOC loads into r30: no seed;
- a rewrite inside the region wins.

JTMULTI tests (7):
- positive: two paths, bounds [1, 2], n = 3, guarded from the merge point + 4;
- Saud's readers and P6 alone reject the same body;
- an unbounded second path;
- another table base on one path;
- an entry from outside the body;
- a table target on the merge point: rejected by the post check;
- the index taken from an unbounded register on one path.

The P4 + P5 + P6 + P7 suites with cfg_p8 loaded: 86 run, OK, 2 skipped, with P8 off and with P8 on.

Probe on the real rows (`pass5\engine\probe_p8.py`; read-only, map SHA unchanged before and after): 8 of the 10 pass-4 rows with a P8 pattern pass all their own checks.

**Note on rule names:** the runner keeps pass 4's rule-name prefixes (`p7_` / `p7c_` + features). Pass-5 rows are told apart by `side_p8`, by the `p8jtnv` / `p8jtmulti` features and by the why text.

## 4. Changed files (backed up first)

| file | before | after | backup |
|---|---|---|---|
| tools\classify_yellow.py (proof_pass 5 for side_p8 rows) | 354db4b42706093faa888c5bfee933d830cf507df9d9534a42b7c1f38fff0d37 | b7dcc5370091f9c5e5554e745e0300ac9a1a6abd40dfee0cea615a4b5868f200 | .bak_20261213_pre_pass5 |
| forge_staged\config_push3.toml (classification -> pass 5; p8 attempts appended) | 70f8212e3ab05a950a20de350f35820942f4752f99377390d3ed81de96786b49 | 15feefca34586a2aefccfe6813ee22bb91aa65fea5b402a9ee92f8b44d444c69 | .bak_20261213_pass4 |

The classifier change leaves the pass-4 classification identical (re-checked).

Forge selftest:
- default config.toml: 26 of 26 OK (`reports\selftest_20261213_221157.json`).
- config_push3.toml (now pass 5): the same 4 tests pinned to the original JT map fail as with pass 3 and pass 4 (`selftest_20261213_221202.json`).

## 5. New files

The SHA-256 of all 59 new or changed files is in `pass5\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| pass5\engine\cfg_p8.py (new rules) | e042e91075b96443cc7b3b2ee71c40eb4dd3b39295d9c041aa6c783129a8ba6d |
| pass5\engine\run_p8.py (pass-5 runner) | 9509d98a2f80571ecdffcad913a972d42b9b9f6ba04539721d6f3b5f04c5e662 |
| pass5\engine\test_cfg_p8.py | 37607cb6ed47e1b5ad11225ab02509a32637f90171b5dddeea7ae0773d86a244 |
| pass5\engine\probe_p8.py | 630c6eafe384483d236f05861be3ca58099eae21526e983e796cc7300fbfd00a |
| pass5\probe\xref.py (read-only branch xref) | b05dc5f893997d514966054b696fc25a88b5307b6109477d767ac9f38169f67c |
| pass5\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json (pass-5 side map) | decaee83534e740e7ef02d99fd346418f787e9b2d19af718a2e5de3fe3542af0 |
| pass5\engine\out\P8_SUMMARY_20261213_220024.json | b72529dce6ea07de645810fff73e8b0399847bcfbc6a1fa5eb3b11ec9644f22d |
| pass5\engine\out\p8_attempts_20261213_220024.jsonl | 242fb2898d920f4465e3d1f828b3d27734950b513bbc1e4c9c9aed75c943ac87 |
| pass5\classify\yellow_classification.json | 0a5a27a2d14a8103d18611f60c7b066e1e568da3835f4cc34d85e1743a88907a |
| pass5\pass5_numbers_out.json | cf9413cc75066494e55940ae2a53ecf80abe630517a9e41f9a8bcd9e1585ebbf |

## 6. SHA-256 of the originals
- `proof\sha_before_pass5.json` vs `proof\sha_after_pass5.json`: 77 files, 0 differences.
- The run's own check covers the push3 map, orig, rc1, and the pass-1 to pass-4 maps: untouched True.
- Maps that are unchanged:
  - pass-4 side map: 59f2c8ef659129d137584038400144e242a2577a0342f2e986c4ab253d44aaae;
  - pass-3 side map: 510a1299045a356738d6e74ac244551f1ad44809ce816577f994e7b26cc5c8f5.
- Side effects:
  - `pass5\engine\og\__pycache__\overnight_cfg5.cpython-312.pyc` is a byte-identical copy (cmp OK); no new .pyc was written.
  - Saud's cascade wrote `detail_p8r*`, `method_log.json` and `STATUS.md` inside `pass5\engine\og\` only.

## 7. Review points for Saud
- P8_JTNV and the minimal-TOC base reuse two assumptions that are already in the chain:
  - r14..r31 survive calls (Saud's own pass 2);
  - TOC and minimal-TOC words hold their image values (P6 k1 / k2; k2 rows keep `p6_toc2_review`).
- P8_JTMULTI's forced second analysis only replaces an earlier reading that Saud's own check had just rejected.
