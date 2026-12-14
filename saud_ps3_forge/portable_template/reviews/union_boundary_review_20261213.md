<!-- SPDX-License-Identifier: AGPL-3.0-or-later (see the repository LICENSE) -->
# Union boundary review (P5 pass) - BCES00301
**Date:** 2026-12-13 19:45:56 (Asia/Kuwait UTC+3) - **READ-ONLY** (no merging, and no file outside `side_portable_template_20261213` touched)

## Result: 8/8 SAFE_TO_MERGE — 0/8 NEEDS_SAUD_CHECK

| # | Parent | chunk | Gap | Entry into the chunk | Ends in (no-return) | External refs | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | 0x00560238-0x00560294 (92B) | 0x00560294-0x005602A0 (12B) | 0B | fall-through | bl 0x00724FFC | 0 | **SAFE_TO_MERGE** |
| 2 | 0x00561840-0x00561CA4 (1124B) | 0x00561CA4-0x00561CB0 (12B) | 0B | fall-through | bl 0x00724FFC | 0 | **SAFE_TO_MERGE** |
| 3 | 0x00700FC8-0x00701014 (76B) | 0x00701014-0x00701020 (12B) | 0B | cond. branch @ 00701000 | bl 0x00705B60 | 0 | **SAFE_TO_MERGE** |
| 4 | 0x0070EFE8-0x0070F0BC (212B) | 0x0070F0BC-0x0070F0C8 (12B) | 0B | cond. branch @ 0070F060 | bl 0x00717050 | 0 | **SAFE_TO_MERGE** |
| 5 | 0x007101C0-0x007101E4 (36B) | 0x007101E4-0x007101F0 (12B) | 0B | fall-through | bl 0x00717050 | 0 | **SAFE_TO_MERGE** |
| 6 | 0x00710348-0x007103C4 (124B) | 0x007103C4-0x007103D0 (12B) | 0B | fall-through | bl 0x007101F0 | 0 | **SAFE_TO_MERGE** |
| 7 | 0x00714240-0x007143CC (396B) | 0x007143CC-0x007143D8 (12B) | 0B | cond. branch @ 0071433C,007143A0 | bl 0x00705B60 | 0 | **SAFE_TO_MERGE** |
| 8 | 0x007170D0-0x007170DC (12B) | 0x007170DC-0x007170E8 (12B) | 0B | fall-through | bl 0x00705B60 | 0 | **SAFE_TO_MERGE** |

## Method (all read-only)
1. I read the pass 2 map `pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json` and the ELF copy `EBOOT_copy.elf` (SHA-256 `4D35A01D5154D2CA301B813BF293965F96E44E0F964A67A0496B0256C1BF04F1` = the same EBOOT hash as in the pass 2 report).
2. I disassembled the parent and the chunk with capstone (the venv that already existed, no install) and followed the branches inside the parent.
3. I scanned **every** executable word in the ELF for a `b/bl/bc` that reaches the start of the chunk, and **every** 4-byte word in all sections that equals the chunk address (OPD / vtable / jump tables), and `lis+addi/ori` pairs that build the address: **0 results for all 8**.
4. I walked the control flow from the start of the parent to see whether the chunk entry is reached, and whether all parent words are reachable (matches Claude's count, see note 2).
5. I verified the no-return propagation from the bytes: the called function's row has no `blr/bctr` and ends by calling `exit`.
6. I checked the lifted C++: `g_trampoline_fn = func_<chunk>` exists in the parent (conditional, with the same branch condition in cases 3, 4 and 7), and there is no other user of the chunk apart from the function table in `ppu_recomp_030.cpp`.

## No-return chain evidence (from the bytes)
- `0x00724FFC`: TOC veneer that jumps to 0x006F28A8, which is exit(); the exit row never has a blr and ends by calling _Exit (0x006F8DB0)
- `0x00705B60`: a function that prints an error message with sc number 0x193 (sys_tty_write) 7 times, then calls exit(1) at 0x00705CD8; it has no blr
- `0x00717050`: wrapper: an optional handler via bctrl, then it falls into 0x00717088, which is bl 0x00705B60 (no-return). Address 0x00717088 is referenced by nothing except the branch at 0x00717068 inside 0x00717050 itself; there is no blr in either row
- `0x007101F0`: bctrl then an unconditional bl 0x00705B60 at 0x00710218, so it never returns (no blr)

## Per-pair detail

### 1) 0x00560238 → 0x00560294 — **SAFE_TO_MERGE**
- parent: `0x00560238-0x00560294` (92 B, rule `p5_tocswap_noret_p5union`), chunk: `0x00560294-0x005602A0` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x00560290 E8410028 ld r2, 0x28(r1)` (not a terminator -> falls through to the chunk)
- flow: **fall_through_after_indirect_call_return (bctrl; ld r2)**
- chunk: `00560294  38600001  li r3, 1 ; 00560298  481C4D65  bl 0x724ffc ; 0056029C  E8410028  ld r2, 0x28(r1)`
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 23/23, chunk entry reached: true, my total 25 vs 25 for Claude
- the row after the chunk: `0x005602A0` (green); last callee is no-return: `0x00724FFC` — TOC veneer (7 exact words) -> 0x006F28A8 exit(); the exit row contains no blr/bctr and ends by calling _Exit 0x006F8DB0
- lifted C++: ppu_recomp_002.cpp:369584, ppu_recomp_030.cpp:178904
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (fall-through), and it ends with a call that does not return (0x00724FFC), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (fall-through), and it ends in a never-returning call (0x00724FFC), so it cannot leak into the next row 0x005602A0.

### 2) 0x00561840 → 0x00561CA4 — **SAFE_TO_MERGE**
- parent: `0x00561840-0x00561CA4` (1124 B, rule `p5_tocswap_noret_p5union`), chunk: `0x00561CA4-0x00561CB0` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x00561CA0 E8410028 ld r2, 0x28(r1)` (not a terminator -> falls through to the chunk)
- flow: **fall_through_after_indirect_call_return (bctrl; ld r2)**
- chunk: `00561CA4  38600001  li r3, 1 ; 00561CA8  481C3355  bl 0x724ffc ; 00561CAC  E8410028  ld r2, 0x28(r1)`
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 281/281, chunk entry reached: true, my total 283 vs 281 for Claude
- the row after the chunk: `0x00561CB0` (green); last callee is no-return: `0x00724FFC` — TOC veneer (7 exact words) -> 0x006F28A8 exit(); the exit row contains no blr/bctr and ends by calling _Exit 0x006F8DB0
- lifted C++: ppu_recomp_002.cpp:371505, ppu_recomp_030.cpp:178919
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (fall-through), and it ends with a call that does not return (0x00724FFC), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (fall-through), and it ends in a never-returning call (0x00724FFC), so it cannot leak into the next row 0x00561CB0.
- ⚠ Claude counts 281 reachable words vs my 283 (parent 281 + 2 chunk words): my walk only knows 6 no-return callees, Claude's set has 92, so Claude correctly drops 2 words after other no-return calls (e.g. 0x005611B0, 0x0055F670, 0x00578128). No boundary impact. Only a count difference; no effect on the boundary.

### 3) 0x00700FC8 → 0x00701014 — **SAFE_TO_MERGE**
- parent: `0x00700FC8-0x00701014` (76 B, rule `p5_noret_p5union`), chunk: `0x00701014-0x00701020` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x00701010 4E800020 blr ` (terminator blr)
- flow: **conditional_branch_to_out_of_line_cold_block** — `0x00701000 bne- cr7, 0x701014`
- chunk: `00701014  48004B4D  bl 0x705b60 ; 00701018  60000000  nop  ; 0070101C  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 19/19, chunk entry reached: true, my total 20 vs 20 for Claude
- the row after the chunk: `0x00701020` (green); last callee is no-return: `0x00705B60` — prints an error via sc 0x193 (sys_tty_write) and calls exit(1) at 0x00705CD8; 0 blr in 0x00705B60..0x00705CE0
- lifted C++: ppu_recomp_003.cpp:259156, ppu_recomp_030.cpp:184344
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (conditional branch at 0x00701000), and it ends with a call that does not return (0x00705B60), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (conditional branch(es) at 0x00701000), and it ends in a never-returning call (0x00705B60), so it cannot leak into the next row 0x00701020.

### 4) 0x0070EFE8 → 0x0070F0BC — **SAFE_TO_MERGE**
- parent: `0x0070EFE8-0x0070F0BC` (212 B, rule `p5_noret_p5union`), chunk: `0x0070F0BC-0x0070F0C8` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x0070F0B8 4BFFFFB0 b 0x70f068` (terminator b)
- flow: **conditional_branch_to_out_of_line_cold_block** — `0x0070F060 blt- cr7, 0x70f0bc`
- chunk: `0070F0BC  48007F95  bl 0x717050 ; 0070F0C0  60000000  nop  ; 0070F0C4  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 53/53, chunk entry reached: true, my total 54 vs 54 for Claude
- the row after the chunk: `0x0070F0C8` (green); last callee is no-return: `0x00717050` — wrapper: optional handler via bctrl, then falls into 0x00717088 = bl 0x00705B60 (no-return). 0x00717088 is referenced only by the branch at 0x00717068 inside 0x00717050; 0 blr in both rows
- lifted C++: ppu_recomp_003.cpp:275988, ppu_recomp_030.cpp:184532
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (conditional branch at 0x0070F060), and it ends with a call that does not return (0x00717050), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (conditional branch(es) at 0x0070F060), and it ends in a never-returning call (0x00717050), so it cannot leak into the next row 0x0070F0C8.
- ⚠ Depends on 0x00717050 being no-return; that itself rests on its neighbouring row 0x00717088 (same row-split pattern). Verified from bytes: 0x00717088 is entered only from 0x00717068 inside 0x00717050 and there is no blr in either row. Dependency: the correctness of this pair depends on the boundary of row 0x00717088 (verified from the bytes).

### 5) 0x007101C0 → 0x007101E4 — **SAFE_TO_MERGE**
- parent: `0x007101C0-0x007101E4` (36 B, rule `p5_tocswap_noret_p5union`), chunk: `0x007101E4-0x007101F0` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x007101E0 E8410028 ld r2, 0x28(r1)` (not a terminator -> falls through to the chunk)
- flow: **fall_through_after_indirect_call_return (bctrl; ld r2)**
- chunk: `007101E4  48006E6D  bl 0x717050 ; 007101E8  60000000  nop  ; 007101EC  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 9/9, chunk entry reached: true, my total 10 vs 10 for Claude
- the row after the chunk: `0x007101F0` (green); last callee is no-return: `0x00717050` — wrapper: optional handler via bctrl, then falls into 0x00717088 = bl 0x00705B60 (no-return). 0x00717088 is referenced only by the branch at 0x00717068 inside 0x00717050; 0 blr in both rows
- lifted C++: ppu_recomp_003.cpp:277379, ppu_recomp_030.cpp:184561
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (fall-through), and it ends with a call that does not return (0x00717050), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (fall-through), and it ends in a never-returning call (0x00717050), so it cannot leak into the next row 0x007101F0.
- ⚠ Depends on 0x00717050 being no-return; that itself rests on its neighbouring row 0x00717088 (same row-split pattern). Verified from bytes: 0x00717088 is entered only from 0x00717068 inside 0x00717050 and there is no blr in either row. Dependency: the correctness of this pair depends on the boundary of row 0x00717088 (verified from the bytes).
- ⚠ The previous map row 0x007101B4-0x007101C0 (12 bytes, yellow, bl 0x00714E60) is outside this pair and was not reviewed. The previous yellow row is outside this review.

### 6) 0x00710348 → 0x007103C4 — **SAFE_TO_MERGE**
- parent: `0x00710348-0x007103C4` (124 B, rule `p5_tocswap_noret_p5union`), chunk: `0x007103C4-0x007103D0` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x007103C0 8069000C lwz r3, 0xc(r9)` (not a terminator -> falls through to the chunk)
- flow: **fall_through_after_prologue**
- chunk: `007103C4  4BFFFE2D  bl 0x7101f0 ; 007103C8  60000000  nop  ; 007103CC  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 31/31, chunk entry reached: true, my total 32 vs 32 for Claude
- the row after the chunk: `0x007103D0` (green); last callee is no-return: `0x007101F0` — bctrl then an unconditional bl 0x00705B60 at 0x00710218, so it never returns (0 blr in the row)
- lifted C++: ppu_recomp_003.cpp:277539, ppu_recomp_030.cpp:184568
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (fall-through), and it ends with a call that does not return (0x007101F0), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (fall-through), and it ends in a never-returning call (0x007101F0), so it cannot leak into the next row 0x007103D0.

### 7) 0x00714240 → 0x007143CC — **SAFE_TO_MERGE**
- parent: `0x00714240-0x007143CC` (396 B, rule `p5_noret_p5union`), chunk: `0x007143CC-0x007143D8` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x007143C8 4BFFFFE4 b 0x7143ac` (terminator b)
- flow: **conditional_branch_to_out_of_line_cold_block** — `0x0071433C bne- cr7, 0x7143cc`, `0x007143A0 bne- cr7, 0x7143cc`
- chunk: `007143CC  4BFF1795  bl 0x705b60 ; 007143D0  60000000  nop  ; 007143D4  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 99/99, chunk entry reached: true, my total 100 vs 100 for Claude
- the row after the chunk: `0x007143D8` (green); last callee is no-return: `0x00705B60` — prints an error via sc 0x193 (sys_tty_write) and calls exit(1) at 0x00705CD8; 0 blr in 0x00705B60..0x00705CE0
- lifted C++: ppu_recomp_003.cpp:282427, ppu_recomp_003.cpp:282454, ppu_recomp_030.cpp:184655
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (conditional branch at 0x0071433C, 0x007143A0), and it ends with a call that does not return (0x00705B60), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (conditional branch(es) at 0x0071433C, 0x007143A0), and it ends in a never-returning call (0x00705B60), so it cannot leak into the next row 0x007143D8.

### 8) 0x007170D0 → 0x007170DC — **SAFE_TO_MERGE**
- parent: `0x007170D0-0x007170DC` (12 B, rule `p5_noret_p5union`), chunk: `0x007170DC-0x007170E8` (12 B), gap: **0 B**, rows adjacent: true
- last instruction of the parent: `0x007170D8 F8010080 std r0, 0x80(r1)` (not a terminator -> falls through to the chunk)
- flow: **fall_through_after_prologue**
- chunk: `007170DC  4BFEEA85  bl 0x705b60 ; 007170E0  60000000  nop  ; 007170E4  60000000  nop `
- external refs: direct branches **0**, data/OPD words **0**, address built with lis/addi **0**
- reachability: parent words 3/3, chunk entry reached: true, my total 4 vs 4 for Claude
- the row after the chunk: `0x007170E8` (green); last callee is no-return: `0x00705B60` — prints an error via sc 0x193 (sys_tty_write) and calls exit(1) at 0x00705CD8; 0 blr in 0x00705B60..0x00705CE0
- lifted C++: ppu_recomp_003.cpp:285985, ppu_recomp_030.cpp:184710
- **Reason:** all static checks passed: no gap, no other entry into the chunk, entered only from the parent (fall-through), and it ends with a call that does not return (0x00705B60), so it does not leak into the next row.
- **Reason:** All static checks pass: no gap, no other way into the chunk, reached only from the parent (fall-through), and it ends in a never-returning call (0x00705B60), so it cannot leak into the next row 0x007170E8.
- ⚠ Parent is only a 3-word prologue (stdu/mflr/std); it is an OPD target (0x008380D0) with 0 direct callers, so the whole function body is the chunk. Merging is natural, but this is the pair where the row split looks most arbitrary. The parent is only a 3-word prologue and the whole body is in the chunk.

## Limits
- Static check only: an address computed entirely at run time cannot be ruled out statically; but no branches, pointers or code-built addresses reach any chunk.
- "SAFE_TO_MERGE" concerns only the row-boundary judgement; actually merging them in your maps is your decision. Claude did not merge anything.
- The tool file: `reviews\union_boundary_review_tool.py` (read-only) and the machine results `union_boundary_review_20261213.json`.
- Note 2: Claude's count of reachable words in pair 0x00561840 is 281 vs my 283, because my set knows only 6 no-return functions and his set has 92; no effect on the boundary.
