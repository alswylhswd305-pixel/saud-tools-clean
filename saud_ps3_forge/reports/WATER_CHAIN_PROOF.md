# Water / reflection / particle chain - proof card (Claude, 2026-12-13)

Side result only. Nothing here is merged into Push 3. Every row below is GREEN on the **side P4 map**
(`engine/og/BCES00301_c7ac8b/funcmap_result_SIDE.json`) and carries `side_p4=True` and
"needs Saud review before merge" in its `why` field.

Sources: `engine/out/P4_SUMMARY_20261213_180843.json`, `engine/out/p4_attempts_20261213_180843.jsonl`,
`classify/yellow_classification.json`, lifted C++ in `BCES00301/project/recompiled/ppu_recomp_00N.cpp`.

## 1. The chain and its single root

Salem stopped with the water engine `0x00371EE0` yellow because of yellow callees. The callee graph
of the chain roots in two functions that Push 3's readers could not prove:

| root | why Push 3 stopped | P4 rule that proves it |
|---|---|---|
| `0x00494080` (Duff-style memset head) | computed `bctr` at `0x004940E4` into an 8-word tail `0x004940E8..0x00494104` that **no map row owns** | P4_CJT + gap extension (body extended to `0x00494180`) |
| `0x006FE358` (_Putfld, printf engine) | its **second** jump table, `bctr` at `0x006FEA60`, is entered through a landing block reached only by the taken edge of `ble cr7,0x006FEA48` at `0x006FE778` | P4_JTLAND |

### 0x00494080 - P4_CJT (computed jump)
- Exactly one `mtctr` and one `bctr`, no call, no `sc`, no CTR-decrementing `bc`; entry..mtctr is straight-line.
- Value-set evaluation (li/lis/addi/addis/add/subf/subfic/rlwinm/ori/mr only) gives a finite set of **8 targets**,
  all inside `0x004940E8..0x00494104` (attempts log: `{"bctr": "0x004940E4", "n": 8, "distinct": 8, "p4": "cjt"}`).
- The 8 targets lie in an unowned gap before the next row start; the body is extended over it (gap <= 0x400 bytes).
- Lifted C++ check: `func_00494080` (ppu_recomp_002.cpp line 128290) already holds an 8-case
  `switch ((uint32_t)ctx->ctr)` for exactly `0x004940E8..0x00494104`, plus the tail, the nops and the
  trampoline to `func_00494180`. Case set == ELF target set.
- Row evidence: "LR/stack on all 34 path states; padding-only tail; lifted call sites == ELF bytes 1:1;
  lifted ctr switches == ELF table targets; body extended over unowned gap to 0x00494180".
- Boundary note for Saud: `p4_body_end` / `p4_boundary_review` are set on this row because the end moved.

### 0x006FE358 - P4_JTLAND (guarded landing)
- Table 1: `bctr` at `0x006FE3D4`, 84 entries, 10 distinct targets - already readable by Saud's readers.
- Table 2: `bctr` at `0x006FEA60`, 25 entries, 4 distinct targets (`0x006FE77C, 0x006FEF2C, 0x006FEF54, 0x006FEF78`).
  Guard: `lbz r9 ; addi r9,r9,-0x62 ; clrlwi r0,r9,24 ; cmplwi cr7,r0,0x18 ; ble cr7,0x006FEA48` at `0x006FE778`.
  The landing `0x006FEA48` is preceded by `b 0x006FE56C` + `nop`, so it is **not** reachable by fall-through.
- Checks done: global scan of every b/bc target (one source only), no fall-through, landing is not a function
  entry / OPD start, no branch target inside the guard stretch, no write to the index or compare register.
- Lifted C++ check: `func_006FE358` (ppu_recomp_003.cpp line 255694) has 2 switches, 10 cases and 4 cases;
  each equals the ELF table's distinct target set.
- Row evidence: "LR/stack on all 1220 path states; ... lifted ctr switches == ELF table targets".
- Mismatch found in Salem's files (reported, not edited): `salem_out/jt_6FE358.json` says `"all_in_body": false`,
  but its own target list (`0x6FE528..0x6FEA00`) lies inside the body `0x006FE358..0x006FF4A4`.

## 2. Status after P4 (Salem's water rows + their dependency rows)

| addr | half | Salem class | P4 rule | LR/stack path states |
|---|---|---|---|---|
| `0x00371EE0` | 1 | water_path_true | p4c_tocswap | 193 |
| `0x004D7AA0` | 1 | water_path_true | p4_cascade | 71 |
| `0x004D9010` | 1 | water_path_true | p4_cascade | 112 |
| `0x006FD738` | 2 | water_path_true (printf) | p4_cascade | 36 |
| `0x006FDC70` | 2 | water_path_true (_Printf) | p4c_tocswap | 439 |
| `0x006FE358` | 2 | water_path_true (_Putfld) | p4_jtgen_p4jtland | 1220 |
| `0x004CED68` | 1 | second_level_yellow_under_water_fx | p4_cascade | 197 |
| `0x004D6808` | 1 | second_level_yellow_under_water_fx | p4_cascade | 469 |
| `0x004D8E88` | 1 | second_level_yellow_under_water_fx | p4_cascade | 98 |
| `0x00494080` | 1 | second_level_yellow_under_water_fx | p4_jtgen_p4cjt_p4gapext | 34 |

All 10 are proven on the side map. The water engine `0x00371EE0` is proven.

Other effect rows with evidence (new, not in Salem's 40):

| addr | half | evidence | state |
|---|---|---|---|
| `0x004E0200` | 1 | RTTI: slot of `EffectsConduit::VisualEffectsSubsystem` vtable (direct) | proven (p4_cascade) |
| `0x004D0A00` | 1 | one-hop particle string (inferred only) | proven (p4_cascade) |
| `0x00288C48` | 1 | one-hop particle string (inferred only) | yellow, cfg_reader1 |
| `0x0028BD08` | 1 | one-hop particle string (inferred only) | yellow, dependency |
| `0x00366230` | 1 | one-hop particle string (inferred only) | yellow, dependency |

**Reflection:** 0 yellow functions have any reflection evidence (strings, RTTI, imports or one-hop). Stated as found, not guessed.

## 3. Still open near the water path
- Salem's `render_fx_relevant` rows: 1 of 7 proven (`0x003A51E0`). `0x003A1F9C` start_check;
  `0x003A1FA4` / `0x003A2060` cfg_reader1 (unreached non-padding word at `0x003A4260`); `0x00518510`,
  `0x00518A40`, `0x0051A838` wait on yellow lua helpers.
- Salem's lua helpers `0x0058A6E8`, `0x0058E080` wait on `0x0058A600` (+ `0x005596B8`, `0x00559D80`).
- `0x00564E58` (lua, landing checked by hand and correct) waits on 6 yellow callees including the
  big root blockers `0x00561840` and `0x00564210` (see FINAL_REPORT section 6).
