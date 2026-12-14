# pass10_p13: DRAFT files for pass 10 (rule P13_ILL0)

Draft, **not reviewed by the owner**. Snapshot copied on 2026-12-14 around 16:18 Kuwait time while the work was still running.

| File | What it is |
|---|---|
| `cfg_p13.py` | The P13_ILL0 rule module (an all-zero word is a guaranteed-illegal instruction on PowerPC; two readings A and B are explained at the top) |
| `test_cfg_p13.py` | Unit tests for the rule (12/12 passed in the author's run) |
| `test_run_p13_leaf.py` | Test for the plain-leaf path of the runner |
| `smoke_p13.py` | Read-only smoke test on the three yellow rows |
| `run_p13.py` | The pass 10 runner |
| `make_run_p13.py`, `patch_run_p13_leaf.py` | One-off patch scripts that produced run_p13 from the pass 9 runner (each asserts its anchor occurs exactly once) |
| `run_p13_stdout.txt` | Console output of the run (see `../STATUS.md`) |
| `STATUS.md` | The proof engine's own status file at 16:16:40 |

Notes:

* These files import `cfg_p12`, `run_p11` and the pass 8-9 side map, which are **not in this repo yet**, so they cannot be run from this repo alone (known gap).
* The tests and smoke test expect your own decrypted EBOOT side copy; the path in `test_cfg_p13.py` is a placeholder (`<HOME>`) you must change.
* Edits made only for publishing: personal paths replaced by `<HOME>`, Windows line endings converted to Unix, and two comment lines that quoted a private chat were reworded. Nothing else differs from the working files.
* Nothing here contains game data; mnemonics and addresses only.
