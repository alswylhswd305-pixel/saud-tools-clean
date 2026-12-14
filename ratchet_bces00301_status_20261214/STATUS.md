# Function-map status (Ratchet & Clank BCES00301)

All times are Kuwait time (UTC+3) on 2026-12-14. These numbers are from the author's side copies of the function map; the game itself is not in this repo.
Function coverage is **not** playability.

## Pass 10 (final, 2026-12-14 16:27) - the current state

| Item | Pass 9 (15:38) | Pass 10 (final) |
|---|---|---|
| Functions (rows) | 26964 | 26964 |
| Green | 26624 (98.74%) | **26626 (98.75%)** |
| Interior labels (counted apart) | 337 (326 labels, 9 FDE tails, 1 fall tail, 1 return slot) | 337 (same rows) |
| Yellow rows (not interior) | 3 | **1** |
| Red | 0 | 0 |
| Regressions | 0 | 0 |

The map file's own yellow count is 338 (= 337 interior labels + 1 real yellow row).

In the proof view of the 1872 rows that were once yellow: proven 1532 to **1534** (standard 1077 to 1079, EH tier 455 to 455), interior labels 337, still yellow 3 to **1** (half 1: 0 yellow, half 2: 1 yellow).

### The three former yellow rows

| Address | State | Note |
|---|---|---|
| 0x005B0BD8 | **green, pending the owner's review (not final)** | rule `p13_ill0_plainleaf`, flag `p13_ill0_review`. It contains an all-zero word at 0x005B0BDC, a guaranteed-illegal instruction on PowerPC. The rule analyses reading B (the handler continues); on hardware reading A (the thread stops) is the usual outcome, so on a path that reaches the word the lifted copy runs where the PS3 would stop. No existing green reaches the word. |
| 0x005B1754 | **green, pending the owner's review (not final)** | rule `p13_cascade`, flag `p13_ill0_dep_review`: its own analysis passed and its only unproven callee is 0x005B0BD8, so it follows that row's review. |
| 0x0062BE94 | **still yellow** | 12-case switch; no proof that the jump-table index r4 is zero-extended at 0x0062BF68. Its only direct caller 0x0062BF48 is a callback stored in a run-time list (`stw r25,8(r9)` in 0x0065AA6C, removed by 0x0065A6F8), so its callers cannot be listed statically. It probably stays yellow. |

### Pass 10 run and checks (author's measurements)

* Run: 906 s, 3 rounds, finished 16:20:28; **+2 green, 0 regressions**; stop reason "2 consecutive rounds with 0 new greens".
* Audit: every side green (1527) re-analysed with P13 off and on: 1527 identical, 0 changed, no green reaches a zero word.
* Independent verify (`pass10_p13/scripts/pass10_verify.py`, own ELF and section readers): **ok true**; 0 other rows changed, 0 pass-9 greens changed or lost, neither new row depends on the EH tier, the 337 interior labels are identical.
* Tests: P13 12/12; `test_run_p13_leaf` 5/5; P12 43/43; P10 16/16, P9 34/34, P7 21/21, P6 25/25; Forge self-tests 26/26 (default config); the "push3" profile 22/26, the same 4 known failures as every push3 profile (`test_live_stdio`, `test_funcmap_exact`, `test_sample_matches_t263`, `test_all_1495_classified`, all pinned to the older jump-table map).
* The tests as shipped in this repo, run without a game on a clean Linux box: 204 ran, 0 failed, 6 skipped (they need the real ELF); see `pass08_to_pass12/README.md`.
* The final maps (sanitized, review-only) are in `maps/`; the full report is `pass10_p13/reports/PASS10_REPORT_20261214.md`.

Reading the numbers: 1872 is the size of the proof view (rows that were yellow at some point), not the number of functions.

## rc1 performance (measured from logs, 2026-12-14)

| Scene | Measured |
|---|---|
| Menu | about 81 FPS, 1-8 draws per frame |
| In stage | 31-37 FPS at 823-1380 draws per frame |
| Sample at 16:12 | 44.24 FPS, average frame 22.61 ms, max 36 ms |
| First 10-minute run of rc1 (2026-12-13) | title FPS average 79.22 (min 21.65, max 83), 602 s |

* One game thread at 100% of a core; the other threads 23-62%; GPU 3D load 36%; 28 CPU cores.
* No frame caps: D3D12_VSYNC=0, FPS_CAP=0 (the environment is in `BUILD_RC1.md`).
* Not yet done: any function-level profile of the saturated thread. Nothing has been changed for performance yet.

## Findings of 2026-12-14 16:47 (audio, movies, performance, SPU: PROPOSED, NOT APPLIED, NOT TESTED)

* Summary: `CLAUDE_FINDINGS_20261214_1647.md`. Water fix files: `proposed_20261214/apply_bc_patch.py`, `commands_bc.diff`, `backend_bc.diff`.
* Water: the sea surface is blended with a constant blend colour that is never set (method 0x031C not handled, `OMSetBlendFactor` never called), so the sea covers 267,990 of 675,840 px (39.7%). The 2026-12-08 analysis was wrong: draw 10049 is the floor tiles. Status: fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3.
* Audio: rc1 is near silent (RMS -44.6 dBFS); the silence is already in the game's port data; the upstream cause is not found.
* Movies: 45 Bink 1 files; only `s11_works_rt` is a real movie.
* Performance (menu state): two threads at 99%, mostly waiting in `sys_timer_usleep`; an in-stage sample is needed.
* SPU: most SPU code already runs lifted; only 64 self-modifying-code sites use the interpreter. A plan is written; the first part is not built.
* Water fix screenshots (fix ON / fix OFF, automated side-build runs, about 98 s after launch): `screenshots/water_fix_20261214/`. Not yet compared with RPCS3.
* Progress clip: `video/` (its pass 10 card says "draft, under review"; two rows are pending the owner's review).
