# pass10_p13: pass 10 (rule P13_ILL0), final state of 2026-12-14 16:27

Pass 10 was finalised at 16:27 (Kuwait time, UTC+3). **The two new greens are "green pending the owner's review", not final**:
both carry review flags in the map (`p13_ill0_review`, `p13_ill0_dep_review`), because on real hardware the likely outcome of the all-zero word is that the thread stops there, while the lifted copy runs on.

| File or folder | What it is |
|---|---|
| `cfg_p13.py` | the P13_ILL0 rule (readings A and B are explained at the top) |
| `test_cfg_p13.py` | unit tests of the rule, 12/12 in the author's run (2 real-ELF tests skip without `SAUD_ELF`) |
| `test_run_p13_leaf.py` | the plain-leaf test on real rows, 5/5 in the author's run (needs the author's side map) |
| `smoke_p13.py` | read-only smoke test on the yellow rows |
| `run_p13.py` | the pass 10 runner |
| `make_run_p13.py`, `patch_run_p13_leaf.py` | one-off scripts that produced `run_p13.py` (each asserts its anchor appears exactly once) |
| `run_p13_stdout.txt` | console output of the final run (906 s, 3 rounds, finished 16:20:28) |
| `STATUS.md` | the proof engine's own status file, 16:20:26 |
| `reports/` | `PASS10_REPORT_20261214.md` (the full report: method, tests, the reason 0x0062BE94 stays yellow) and its lists, verify result and SHA list |
| `scripts/` | `lists_pass10.py`, `pass10_verify.py` (independent verification), `point_forge_pass10.py`, `sha_list_pass10.py` |

How to run them: the pass 10 runner imports the pass 8 and 9 modules, which are now in `../pass08_to_pass12/engine/`. Use `../pass08_to_pass12/engine/assemble_pass10.py` to combine them (see that folder's README). The final map is in `../maps/`.

Final numbers are in `../STATUS.md`. Edits made only for publishing: personal paths became `<HOME>` or environment variables, an SPDX header was added, Windows line endings became Unix, and comment lines that quoted a private chat were reworded. Nothing here contains game data; mnemonics and addresses only.
