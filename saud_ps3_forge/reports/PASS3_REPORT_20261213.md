# Pass 3 report - side_claude_yellow_20261213 (2026-12-13 20:34 Asia/Kuwait, Claude)

All numbers below come from files written or read in this pass. Every new GREEN row is a SIDE GREEN marked
"needs Saud review before merge". Nothing in this pass was merged, committed, deleted, installed or published.

## 1. Summary

| item | value |
|---|---|
| engine start (pass-2 side map copy) | green 25967, yellow 997, not_code 5012 |
| engine final (pass-3 side map) | green 26096, yellow 868, red 0, total 26964, green_pct 96.7809 |
| new SIDE GREEN | 129 (round 1: 129, round 2: 0, round 3: 0; stop after 2 rounds with 0 new) |
| regressions | 0 |
| originals untouched (engine check) | True |
| run time | 821 s |
| split yellows proven (1872) | 875 -> 1004 (46.74% -> 53.63%) |
| split yellows classified (strict) | 916 -> 1026 (48.93% -> 54.81%) |
| proofs lost since pass 2 | 0 |
| water chain (10) | still 10/10 proven |
| Salem's 40 | 34 -> 36 proven |
| 0x007147E0 (436 dependents) | NOT made GREEN. Its eh_return path is shown dead under a stated model (section 2); Saud must decide the tier |
| originals SHA-256 | 77 files, before == after |

## 2. The blocker 0x007147E0 (436 dependents)

### 2.1 What the function is
- 0x007147E0 is libgcc `_Unwind_RaiseException`. It has two exits through one epilogue: `addi r1,r1,0x1040 ; add r1,r1,r10 ; blr`.
- On the normal exit, `li r10,0` runs first.
- On the eh path, at 0x00714A74, the function calls `bl 0x00714240` (install_context), then `clrldi r10,r3,32`, `lwz r0,0x524(r1)` and `std r0,0x1050(r1)`. That last store overwrites the saved LR with the landing-pad address.
- The eh path is reached only by `beq cr7` at 0x0071495C, when the personality returned 6 (`_URC_HANDLER_FOUND`).
- Saud's analyser stops at `add r1,r1,r10` (0x00714A64) with "unsupported write to r1". Three more unwinder entries fail the same way and stay yellow:
  - 0x00714C20 (`_Unwind_Resume_or_Rethrow`, at 0x00714DE0);
  - 0x00714E60 (`_Unwind_Resume`, at 0x0071509C);
  - 0x007150A8 (at 0x007152D0; no callers).

### 2.2 The lifted C++ is not equal to the bytes on the eh path
`ppu_recomp_003.cpp` (read-only; SHA-256 da0b3fd240040f9e8cfe7cba4803d92c02657076a99409efb8e802faf51fc74d): `func_007147E0` starts at line 282800, and lines 282986-282988 are:
```
ctx->gpr[1] = ctx->gpr[1] + (int64_t)(0x1040);
ctx->gpr[1] = ctx->gpr[1] + ctx->gpr[10];
return;
```
- `blr` is lifted as a host `return;`. That is correct only when LR still holds the original return address.
- On the eh path, the guest LR is the patched landing-pad address, so the lifted code would return to its host caller instead.
- So under Saud's GREEN definition (lifted code equals the ELF bytes on every path) the row can be GREEN only if:
  - (a) the eh path is proven dead, or
  - (b) the lifter/runtime learns eh_return.

### 2.3 Can the eh path ever run? (read-only model, `eh_scan.py` + `eh_reach2.py` + new `eh_reach3.py`)
Function names in this section (std::terminate, set_terminate, `__cxa_throw`, `__cxa_begin_catch`, ...) are inferred from
code shape and the libgcc/libsupc++ layout, not from symbols (section names are zeroed).


**`eh_scan_v2.json` (parser of `.eh_frame`, CIE/FDE and LSDA, own code)**
- `.eh_frame` is section 5 at 0x0077AF2C, size 0x1E0C.
- CIEs 22; FDEs 150 (123 with a personality CIE; 15 with an LSDA).
- 1 personality: OPD 0x00837D70 -> 0x0070FCA0.
- 51 call sites: 27 with a landing pad, 18 handler sites, 9 cleanup-only sites.
- 0 parse problems.

**Model.** The eh_return path runs only in phase 2, after phase 1 found a handler. An install happens when phase 2 meets a landing pad. eh_reach computes, as a fixed point over all 26964 code bodies, which throw outcomes ("plain" or "after a cleanup") can escape each function, and lists every frame where an escaping throw would cause an install.
- A1: libgcc unwind-dw2 semantics. A frame without an FDE ends the search (no phase 2).
- A2: 0x0070FCA0 is `__gxx_personality_v0` (site missing -> terminate; cleanup -> continue in phase 1; action -> handler).
- A3: every unresolved indirect call or tail in frame-owning code may throw, with any outcome (conservative). Tail calls leave no frame, and TOC veneers are transparent.
- A4: the 4 handler-pointer calls are resolved by data:
  - 0x00717080 -> 0x007170D0;
  - 0x007170C0 -> 0x00717050;
  - 0x007101DC -> 0x007170D0;
  - 0x00710210 -> 0x00717050.
- R1: indirect-call targets are code addresses of OPD descriptors whose TOC is shared by at least 16 descriptors (22615 targets).
- R2: an induction on the FIRST install. Code reachable only through a landing pad runs only after an install, so its call sites are skipped when asking whether a first install can happen.
- R3 (new): a call to a proven no-return function does not fall through. The set is the engine's own proven set: 92 functions (saud 73, union 9, veneer 9), file `noret_set_pass3.json`.
- R4 (new, optional): functions reachable only from landing-pad code are inactive before the first install.

**Results** (each line is a saved JSON file in `pass3\`):

| run | eh_return reachable | install events | may_throw bodies |
|---|---|---|---|
| eh_reach2_plain (A1-A3) | True | 29 (6 handler) | 4500 |
| eh_reach2_a4 | True | 23 | 4496 |
| eh_reach2_a4_r1 | True | 23 | 4496 |
| eh_reach2_a4_r2 | True | 8 | 4488 |
| eh_reach2_a4_r1_r2 | True | 8 (all terminate-after-cleanup) | 4488 |
| **eh_reach3_a4_r1_r2_r3** | **False** | **0** (0 terminate events) | 4485 |
| eh_reach3_a4_r1_r2_r3_r4 | False | 0 | 670 (23039 of 26964 bodies active) |
| control: eh_reach3_r1_r2_r3 (no A4) | True | 6 (handler) | 4489 |
| control: eh_reach3_a4_r1_r2_r3_control (noret set without 0x00705B60 and 0x00717050) | True | 3 | 4487 |

**Why R3 removes the last 8 events.** Measured in-process with the same code, read-only. R3 grows the landing-pad-only words from 217 to 326:
- 0x0070F0C8 (`__cxa_begin_catch`): its calls to `_Unwind_Resume` (0x0070F190) and 0x0070FB60 (0x0070F19C) follow `bl 0x00717050` at 0x0070F180. 0x00717050 is std::terminate, which is proven no-return. With R3 nothing can escape 0x0070F0C8.
- 0x007101F0: the code after `bctrl ; bl 0x00705B60` (0x00710210 / 0x00710218) is reachable only as a landing pad. That covers the calls at 0x00710224, 0x0071022C, 0x00710238 and 0x00710244.
- 0x0070FCA0: the same pattern after `bl 0x00717050` at 0x00710180 (calls 0x00710194-0x007101B4).
- 0x0070FB60: 12 call sites, 0x0070FBC4-0x0070FC94.

**A4 byte check** (new; `eh_a4_check.py`, `eh_a4_callers.py`, `eh_a4_imm.py` with saved `_out.txt` files):
- std::terminate 0x00717050 (OPD 0x008380C0) reads its handler variable at 0x0093CC00 through TOC slot 0x00857EFC (TOC 0x0085DA08). The initial value is OPD 0x008380D0 -> 0x007170D0, which only calls 0x00705B60 and is proven no-return.
- std::unexpected 0x00717090 reads 0x0093CC04 (slot 0x00857F00). The initial value is OPD 0x008380C0 -> 0x00717050 (std::terminate).
- The only stores through a loaded slot within 8 words are 0x00717118 (in set_terminate 0x007170E8) and 0x00717190 (in set_unexpected 0x00717160).
- Each setter is referenced only by its own OPD word (0x008380D8 / 0x008380E0). No code branch, no data word and no lis+low-half pair references those OPDs. So the setters have no callers that this scan can see.
- `__cxa_throw` (0x007102D8) copies both handlers into the exception header (stores at 0x00710320 and 0x00710324 go to the header, not to the variables). It then calls 0x007147E0.
- Limits, stated:
  - the store scan is an 8-word window after each load;
  - a write through a pointer copied elsewhere is not tracked;
  - 5 other loads (0x00056390, 0x001D100C, 0x001D10FC, 0x0072A154, 0x0072A178) match the slot offset only if their r2 is 0x0085DA08. Their code (float-constant loads, vtable-style stores) suggests another TOC, but this is not proven.

**Conclusion (honest).** Under A1-A4 and R1-R3, no first install is reachable, so the eh_return path of 0x007147E0 (and of the other unwinder entries) cannot run. The two controls show the result depends on A4 and on the no-return proofs of 0x00705B60 / 0x00717050.

This is still a MODEL result: A1 and A2 are identity assumptions about libgcc/libsupc++ semantics, not proofs from bytes. So I did not mark 0x007147E0 GREEN. Saud's decision:
- (a) Accept an "EH-dead" tier for 0x007147E0, 0x00714C20, 0x00714E60 and 0x007150A8. Then a what-if run on a new side copy would measure how many of the 436 dependents it really unlocks. In pass 2 the solo unlock of 0x007147E0 alone was 1, because the dependents also wait on the other unwinder entries.
- (b) Stage a lifter/runtime eh_return fix (blr after eh_return must jump to the guest LR). That is the standard-GREEN route and a toolchain change.

## 3. New rules (P6, `pass3\engine\cfg_p6.py`, original code, in-memory only)

### P6_SCFLOW: `sc` with r11 proven by data flow
- Saud's core analyser rejects `sc` unless `li r11,N` is the word right before it. P6 patches ONLY that check, in memory.
- It does this through `inspect.getsource` of `overnight_cfg5._analyse_p2`, asserting the text occurs exactly once. The file on disk is never changed. Patch text (also stored as the first record of the attempts file):
  - old: `if not ok_sc: return {"error": "sc without li r11,N right before"}`
  - new: `if not ok_sc: if not _P6_SCFLOW_ON[0]: return {...same error...}; _P6_SCPEND.append(pc)`
- After the core succeeds, `scflow()` re-walks the reachable words with the analyser's own successor rules and checks the word count equals the core's.
- It then runs a must-constant data flow on r11:
  - entry, or any word with a branch source outside the body, is TOP;
  - li/lis set a constant, and addi/ori fold it;
  - any other write, call or `sc` gives TOP.
- Every pending `sc` must see one integer constant on every path, otherwise the row fails. The proven numbers are stored in `p6_scflow`.

### P6_JTSYM: symbolic jump-table proof
- It walks back from `bctr` over fall-through segments (up to 4 segments, 96 words).
  - It stops at calls, unconditional ends, other bcctr, `sc`, branch targets, OPD starts and row starts.
  - It follows a single-source landing only when there is exactly one in-body b-kind source, no fall-in, or a fall-in only after a proven no-return `bl`.
- It evaluates the segments symbolically and requires CTR = extsw(ld4(B + (I << 2))) + B.
  - B must be a TOC-slot value (k1) or a minimal-TOC value (k2: V + d where V is loaded from a TOC slot).
  - The index bound must come from a compare (unsigned, or signed only when the value is known non-negative) whose CR field reaches the branch unchanged, with bound <= 4095.
- The table is read from the ELF.
- Post-checks:
  - no table target inside any segment (strictly after its start);
  - no later segment start is a table target;
  - Saud's core check: no internal target lands in [guarded_from, bctr].
- Assumptions:
  - the TOC values 0x0085DA08, 0x008400E8 and 0x0084DA0C, as in P4/P5;
  - for k2 (toc2), the minimal-TOC slot keeps its ELF value at run time. These rows carry `p6_toc2_review`.

### Tests
- `test_cfg_p6.py`: 25 of 25 OK (SCFLOW 8, JTSYM 13, full analyse 4). They include negative and mutation controls:
  - different constants on two paths;
  - a call clobbering r11;
  - an external entry;
  - the noret landing without proof;
  - a second branch source;
  - index rewritten;
  - mask-only bound;
  - wrong CR field;
  - record form between compare and branch;
  - signed compare;
  - sldi of a 64-bit value;
  - branch into the region;
  - wrong toc2 slot;
  - table target on the landing or in a segment;
  - rule off.
- The P4 and P5 suites with cfg_p6 loaded: 40 run, OK, 2 skipped.

## 4. Run results (`pass3\engine\out\P6_SUMMARY_20261213_200552.json`)

**By final rule (129 rows):**

| rule | rows |
|---|---|
| p6_cascade | 57 |
| p6c_tocswap | 26 |
| p6_sc_p6scflow | 20 |
| p6_jtgen_p6jtsym | 5 |
| p6c_sc | 4 |
| p6c_noret | 4 |
| p6_jtgen_noret_p6jtsym | 3 |
| p6_tocswap_sc_p6scflow | 2 |
| p6_jtgen_p6jtsym_p6toc2 | 2 |
| p6_jtgen_tocswap_p6jtsym | 1 |
| p6_jtgen_p4jtland_p6jtsym | 1 |
| p6_sc_noret_p6scflow | 1 |
| p6c_tocswap_sc | 1 |
| p6c_p3tocswap2 | 1 |
| p6c_tocswap_noret_p5union | 1 |

**Rows proven directly by a new P6 rule (35):**
- P6_JTSYM (12):
  - 0x00117BA8, 0x001A8708, 0x00317974, 0x003E9898, 0x005C7E34;
  - 0x0070F5A0, 0x00712000, 0x007156F0 (noret landing);
  - 0x005D2D80 (with p4jtland);
  - 0x00583270 (tocswap);
  - 0x0063F5C0 and 0x00662A00 (toc2: Saud review).
- P6_SCFLOW (23):
  - 0x00288C48, 0x0043E430, 0x0043F398, 0x0043F980, 0x0043FAE0;
  - 0x004935D8, 0x004F0048;
  - 0x005E7DE4, 0x005E7F24, 0x005E8554, 0x005E8650, 0x005E8960, 0x005E8E40, 0x005ED720;
  - 0x006B37A0, 0x006B4BC8, 0x006B4D08;
  - 0x006C9D68, 0x006CB850, 0x006D9AF0;
  - 0x007035D8 (noret);
  - 0x005EC274 and 0x005ED370 (tocswap).

The other 94 rows were proven by the existing rules once their callees were green (cascade).

**Round 1 P6 counters.** These count analyse calls, not unique functions.
- scflow_ok 1333, scflow_fail 0.
- jtsym_ok 259.
- jtsym_fail:
  - no compare bounds the index: 90;
  - no TOC-loaded table base: 98;
  - CTR is not base + entry: 20638 (mostly veneers).

**Still yellow by stage (868):** dependency 495, start_check 171, cfg_reader1 170, boundary 32.

## 5. Progress table (split yellows; `pass3\classify\yellow_classification.json`; cross-checked with forge `Context.progress`)

| | pass 2 | pass 3 |
|---|---|---|
| H1 classified | 583 / 936 (62.29%) | 657 / 936 (70.19%) |
| H1 proven | 557 (59.51%) | 643 (68.70%) |
| H1 inferred-only / remaining | 23 / 353 | 7 / 279 |
| H2 classified | 333 / 936 (35.58%) | 369 / 936 (39.42%) |
| H2 proven | 318 (33.97%) | 361 (38.57%) |
| H2 inferred-only / remaining | 28 / 603 | 26 / 567 |
| ALL classified | 916 / 1872 (48.93%) | 1026 / 1872 (54.81%) |
| ALL proven | 875 (46.74%) | 1004 (53.63%) |
| ALL inferred-only / remaining | 51 / 956 | 33 / 846 |
| proven by pass (all) | p1 466, p2 404, og 5 | p1 466, p2 404, **p3 129**, og 5 |
| proven without a category | 449 | 541 |

**Salem's 40:** 36 proven. Not yet:
- 0x003A1F9C (start_check: no direct b/bl or OPD reference);
- 0x003A1FA4 and 0x003A2060 (unreached word at 0x003A4260);
- 0x006C8070 (path leaves the map body at 0x006C9930).

## 6. Not done, and why (top root blockers left, with dependents)
- 0x007147E0 (436): see section 2; this is Saud's decision.
- 0x0063F6D8 (22), 0x006327C4 (5) and 0x00634194 (4); also 0x00638940, 0x006810E0 and 0x006847E4: the table base is in r30 (a minimal TOC) loaded BEFORE calls. A proof would need the callee-saved-register ABI assumption, which I did not add.
- 0x0066BBC0 (12): the index is `sldi` of a 64-bit value (a correct reject).
- 0x00708E08 (10) and 0x003F7B60 (4): a branch lands inside the jump-table sequence (merge).
- 0x00409CF0 (8) and 0x004C1B18 (8): no compare bounds the index on the path (the compare is elsewhere).
- 0x006C3D40 (7): the path leaves the map body at 0x006C3FB8.
- 0x007124E8 (7): `stdu` with an r1 base but not r1 at 0x00712C34.
- 0x00413C5C (6): start_check, no direct reference.
- `sc` row 0x006C8070: the path leaves the map body.

## 7. Review lists for Saud
- All 129 rows have `side_p6=True`, `side_method`, and why = "SIDE GREEN 2026-12-13 Claude P6 pass 3 (<rule>) - needs Saud review before merge".
- toc2 review (`p6_toc2_review=True`): 0x0063F5C0 and 0x00662A00.
- New chunk/boundary rows in pass 3: none (chunks 0). The pass-2 boundary list is unchanged.

## 8. Files

The SHA-256 of every new or changed file (73 entries) is in `pass3\reports\new_files_sha256.txt`. Key files:

| file | SHA-256 |
|---|---|
| pass3\engine\cfg_p6.py (new) | 44ede99fba0ff4c3fa70ddcd286abbc8747a33f8e31640ac85fa01dec8f48842 |
| pass3\engine\run_p6.py (new) | a050d0d591e1a6cb3ce1ae3663c1a3d01cb1ad33ae84ad5de7af3b04218ea421 |
| pass3\engine\test_cfg_p6.py (new) | 908f2cf79c519cc7b17ea7e7144180c5165864004fe9fee8bb190206c8b1f3d7 |
| pass3\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json (pass-3 side map) | 510a1299045a356738d6e74ac244551f1ad44809ce816577f994e7b26cc5c8f5 |
| pass3\engine\out\P6_SUMMARY_20261213_200552.json | c6e7f4001a36c8d3b9d35a52cd4988d2ff466931e68cd11d4c9c94adb5814a68 |
| pass3\engine\out\p6_attempts_20261213_200552.jsonl | 4c275bf152541f87688a3028a509fff45bd0095fb8c9c7d26622e3e57eb7d832 |
| pass3\classify\yellow_classification.json | 347087d5d64a8f30682ecc8235ea5100fc5668d479b6efdec397d1bc16ac6d60 |
| pass3\eh_reach3.py (new) | f5f381ad06b94dfc3e8a401f2a80c15a9a0738c12aecf7b38aa57a14b66f99a5 |
| tools\classify_yellow.py (changed: side_p6 -> proof_pass 3) | d8b0fba6ee4a06a05b2ce2412b91c29d762e6febedddaac1b2e5f83ec59e93e2 |
| tools\classify_yellow.py.bak_20261213_pre_pass3 (backup) | f06997b97bd4ce219a76d7ffd0472f2c4a65102507310f3fc5bff9907fa6668c |
| forge_staged\config_push3.toml (changed: pass-3 classification + p6 attempts) | 909c5efef9fc38fd752a813106af154c8da29c94a5e7d1e3bfee91ecb84aec63 |
| forge_staged\config_push3.toml.bak_20261213_pass2 (backup) | c420f725592c18f966636d319fba9c9d45b0c5de5ffccfe4e5abc38eb78b18e4 |

- Other backups: eh_scan.py.bak_v1 and .bak_v2, eh_reach.py.bak_v1, eh_reach2.py.bak_v1, test_cfg_p6.py.bak_v1.
- Staged forge selftest after the config change: 26 of 26 OK, originals_unchanged true (`forge_staged\reports\selftest_20261213_203339.json`).

## 9. SHA-256 of the originals and side effects
- `proof\sha_before_pass3.json` vs `proof\sha_after_pass3.json`: 77 files, 0 differences.
- Engine check (before == after):
  - push3 map 98190DE1419F1D766323C6A4FE719269070B81A1A7A8E233AB7313E2F882F206;
  - orig 42DC02BA177F05F6C76649754C516C71968C7D6A101AD99CA0490948BF0037F6;
  - rc1 75138C6A73B4D18EA5A0494C9E7F0F7E3C2A749837B1574B20A6B9575ECC67CA;
  - pass-1 map 65A89032516819FB3A10335E4FE4F257F52675CE4CDCE3C8643A8860DEF5A50E;
  - pass-2 map 03E086DEE90240D470F8F784892B25D85007B74481B6953C9DEA2CD077B2BB1C.
- Side effects:
  - Saud's overnight_green cascade wrote `detail_p6r1..3_*.json`, `method_log.json` and `STATUS.md` inside the pass-3 side copy only.
  - `pass3\engine\__pycache__` and `pass3\engine\og\__pycache__` are copies from `pass2\engine` (copied 19:48 with the engine folder: cfg_p4, cfg_p5, overnight_cfg5). Pass 3 wrote no new .pyc (runs used -B).
  - `pass3\err.txt` (empty) is left from earlier.
- Nothing deleted, nothing installed, nothing published, no commit.
