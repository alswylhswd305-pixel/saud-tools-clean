# SAUD Hub: tool chains and the 5 permission levels

Status legend: **WORKS** = built and run on real data on this PC; **DESIGN ONLY** = written down, nothing implemented.

## Permission levels (set by Saud, 2026-12-08)

| Level | Name | Meaning | State |
|---|---|---|---|
| 1 | Discovery | discover and register functions and tools | ALLOWED |
| 2 | Understanding & Diagnosis | read logs, stacks, maps, notes; find what is wrong; write a report | ALLOWED |
| 3 | Isolated Experiment | try fixes on a separate copy | LATER (disabled) |
| 4 | Verification | compare performance, graphics, audio, stability | LATER (disabled) |
| 5 | Self-Repair | apply confirmed fixes automatically | LOCKED (needs Saud's explicit approval) |

* Each `<tool>.saud_tool.json` may declare `"perm_level": 1..5` (+ `"perm_reason"`, and `"perm_level_by": "author"` so the manifest writer never overwrites it). Without it the hub infers a level and marks it `inferred` (`*` in the window).
* Floors that even a declared level cannot go below: starts a game -> 3; name/purpose says apply / restore / install / auto-fix -> 5; `hub_level_overrides.json` (floors only, can raise, never lower).
* Enforcement: `hub_levels.check/require` (attached to `hub_core` at run time as `hub_core.check_tool_level / require_tool_level / PERMISSION_LEVELS`; hub_core.py itself was not edited). `hub_toolbox.launch` and every step of `hub_pipeline` call it. A refused tool is not started and the refusal is written into the report. **WORKS** (tests: test_hubtools.py).
* Levels 3-5 cannot be switched on from the UI, a config file or an environment variable. Opening one is a code change in `hub_levels.py` (`ALLOWED_MAX`) and needs Saud's explicit approval.

## Chain 1: "the game freezes" -> diagnosis report  (Level 1-2 only) **WORKS**
`hub_pipeline.py`: freeze evidence (result json) -> stop point (host stacks, named from EBOOT.functions.json) -> `sbr_find_missing` (L2) -> `smart_queue` (L2, only with an RPCS3 log) -> fix memory (`hub_memory`) -> `diagnosis.md/.json` in `hub_cache\diagnosis\`.
It starts from the files a finished run left behind. `run_until_freeze.py` itself starts a game (Level 3/4), so it is NOT part of the chain; it is the way to create the input.

## Chain 2: auto-fix  **DESIGN ONLY, Level 3 (experiment) -> Level 4 (verify) -> Level 5 (apply)**
1. (L2) From the diagnosis, a person picks one candidate fix. Nothing is picked automatically.
2. (L3, later) Copy the build to a side folder (`<tag>_exp`), apply the candidate there with a backup of every touched file, build a side exe. Original build and `GAME_LOCK` untouched.
3. (L4, later) Run the side exe through the harness N times (the freeze fix was judged on 15 runs); compare freeze rate, FPS, picture vs reference, audio, with the measured counts.
4. (L5, locked) Only with Saud's explicit approval for that fix: copy the verified side exe over the target, keep the previous one as the registered "last stable" build.

## Chain 3: auto-restore of a known-good build  **DESIGN ONLY, Level 5**
Needs a registry of "last stable" builds per game (exe path, sha256, date, what was verified). That registry does not exist yet (listed as missing). Restore = copy back + sha check + log line; never deletes anything.

## Not built (honest list)
PC-vs-RPCS3 visual defect detector; last-stable-build registry; screenshot -> functions end-to-end (no per-function hit log in builds yet; draw -> PPU function link missing); a Manager area tool (the manager view is built in: lock, running windows, chat headings).
