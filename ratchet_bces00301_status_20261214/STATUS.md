# Function-map status (Ratchet & Clank BCES00301)

All times are Kuwait time (UTC+3) on 2026-12-14. These numbers are from the author's side copies of the function map; the game itself is not in this repo.
Function coverage is **not** playability.

## Pass 9 (2026-12-14 15:38)

| Item | Value |
|---|---|
| Functions (rows) | 26964 |
| Green | 26624 (98.74%) |
| Interior labels | 337 (326 labels, 9 FDE tails, 1 fall tail, 1 return slot) |
| Yellow | 3 |
| Red | 0 |
| Regressions | 0 |

### The three yellow rows

| Address | State |
|---|---|
| 0x005B0BD8 | Contains a zero word at 0x005B0BDC. The lifted copy no-ops it where the PS3 would fault. It is a sync-and-return routine called at the top of the main loop. |
| 0x005B1754 | Calls 0x005B0BD8, so it depends on it. |
| 0x0062BE94 | A 12-case switch reached through function descriptors. There is no proof that the jt9 index r4 is zero-extended at 0x0062BF68. The descriptor at 0x0062BF48 is stored into a run-time handler table by 0x0065AA6C (`stw r25,8(r9)`) and removed by 0x0065A6F8, so its callers cannot be listed. It likely stays yellow. |

## Pass 10: IN PROGRESS / DRAFT (not reviewed by the owner)

* New rule **P13_ILL0**: an all-zero word is a guaranteed-illegal instruction on PowerPC (files in `pass10_p13/`).
* Unit tests: 12/12 for the P13 module (the working notes also report the older P6, P7, P9, P10 and P12 suites passing with P13 loaded; that is not in the log files here, so re-run them yourself).
* Run at 16:11: gained 2 rows (`p13_ill0_plainleaf` 1, `p13_cascade` 1).
* Audit: 1527 compared, 1527 identical, 0 changed.

What the runner log (`run_p13_stdout.txt`, copied in `pass10_p13/`) shows, verbatim values:

* Round 1: `PASS10 noreturn 95 {'saud': 73, 'union': 9, 'veneer': 9, 'p12_trap': 3} veneers 2349 yellow 340`; `audit_p13 {'compared': 1527, 'identical': 1527, 'changed': 0, 'rows_using_ill0': []}`; `'gained': 2`, `'by_rule': {'p13_ill0_plainleaf': 1, 'p13_cascade': 1}`, 373 s.
* Round 2: `yellow 338`, `'gained': 0`, 678 s.
* In the p9 statistics of both rounds: `post_fail` "r4 is not zero-extended at the branch" (14 in round 1, 28 in round 2) and `jt9_fail` "no compare bounds the index" (6 and 12): the same kind of gap that keeps 0x0062BE94 yellow.
* The engine's own status file (`STATUS.md` in `pass10_p13/`, updated 16:16:40) says: green 26626 / yellow 338 / red 0 (total 26964), +660 green since its start.

Reading the numbers: the runner's "yellow" count includes the 337 interior labels, so 340 = 337 + 3 and 338 = 337 + 1; this is consistent with 2 of the 3 yellow rows being gained, but treat the exact split as unverified until the pass is reviewed. The run may have been still running when these files were copied; this is a snapshot.

## rc1 performance (measured from logs, 2026-12-14)

| Scene | Measured |
|---|---|
| Menu | about 81 FPS, 1-8 draws per frame |
| In stage | 31-37 FPS at 823-1380 draws per frame |
| Sample at 16:12 | 44.24 FPS, average frame 22.61 ms, max 36 ms |

* One game thread at 100% of a core; the other threads 23-62%; GPU 3D load 36%; 28 CPU cores.
* No frame caps: D3D12_VSYNC=0, FPS_CAP=0.
* Not yet done: any function-level profile of the saturated thread. Nothing has been changed for performance yet.
