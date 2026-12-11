# Part Switch (inside First Connection Game)

Switch OFF one part of the port at a time, take the same screenshot, and see which part changes (or fixes) the picture.
This copy of First Connection Game has a **Part Switch** button in the top bar (key `P`). The original
`first_connection_game` folder is not changed.

## Start

- Double-click `START_FCG.bat` in this folder, then click **Part Switch** (top right).
- Or from a command line: `python fcg_partswitch.py --list` (no window).

## What the panel does

1. **Parts**: the kill switches that really exist in the exe, read from `partswitch_profiles/BCES00301.json`. Each one shows
   its environment variable, what it turns off, the source file and line where the code reads it, and the risk.
   Switches that are still missing (for example one SPU image at a time) are listed at the bottom with the reason.
2. **Plan (dry run)**: shows every harness command a bisect would run. Nothing is launched.
3. **Compare runs that already exist**: pick a baseline run (all parts on), an optional second all-on run (measures the
   normal difference between two runs: camera and timing), and one run per part. No game launch.
4. **Live bisect**: only when `GAME_LOCK.txt` says `free ...` and no `SAUD_PS3_*` process is running. It backs up the lock,
   takes it, runs the harness (`BCES00301\cl1\run_cl.py`) for baseline, baseline again, and one run per part, releases
   the lock, and writes a note in `SALEM_CLAUDE_CHAT.md` (after a backup copy). Tags whose result file exists are refused,
   so earlier runs are never overwritten.

## How the comparison works

- The FPS overlay and the corner text are masked (profile `masks`).
- "Line up slower runs": a run with a part off can reach the same scene later (SPU code in the interpreter is slow),
  so it picks that run's screenshot that looks most like the baseline. The table shows the time used and the same-time shot.
- Numbers: `changed_pct` = share of pixels whose grey value differs by more than 24; `mean_abs` = mean difference (0..255).
  With a bad area (x0,y0,x1,y1 in 0..1) the same numbers are also given for that box.
- With a second all-on run the verdict says "within run-to-run noise" when a part changes no more than two normal runs do.
- Reference: the closest-looking RPCS3 frame from `reference_dir` (check by eye that it is the same scene).
- "changed" is not "fixed". Look at the annotated picture.

## Output (`partswitch_results\<time>_<baseline>\`)

`results.json`, `annotations.txt`, `thumb_*.png`, and `annot_<part>.png` (baseline | part off | reference, red boxes on
the areas that changed, English and Arabic labels).

## Tests

`PARTSWITCH_TESTS.bat` or `python test_partswitch.py`: invented pictures and a fake harness, no game. Prints `ALL OK`.

## Another game

Copy `partswitch_profiles/BCES00301.json`, change the paths, the parts and the known runs, and set
`"partswitch_profile": "path\\to\\it.json"` in `fcg_config.json`. In the hub, a file
`partswitch_profiles/<TITLE_ID>.json` is picked up for every game with that title id.

A profile may have **no harness** (`"harness": {"script": "", "why": "..."}`), like `BLUS30471.json` (Strikeforce, added
2026-12-08): the hub then lists the real kill switches (file:line in the current shared runtime, checked by
`test_partswitch.test_no_harness_profile`), the plan works as a dry run, and every live run is refused with the reason.

## Water Boundary Mode (2026-12-08, `fcg_waterboundary.py`)

Same checkpoint, two spots: one that should be dry (inside the ship), one that should be wet (outside). For each spot
it records separately (1) is water visible in the screenshot (share of bright blue pixels in the spot's box, rule in the
profile) and (2) does the game think the player is in water (a cell of guest memory read with `sf_devmem`). Then
A -> B -> A: baseline, ONE water-related switch, baseline again. Visible but the game says dry = rendering; the game says
in water = physics boundary. The outside spot must stay wet.

    python saud_hub.py --game BCES00301_c7ac8b --partswitch --water plan --switch DECKSKIP --json   (dry run)
    python saud_hub.py --game BCES00301_c7ac8b --partswitch --water learn                           (find position + flag)
    python saud_hub.py --game BCES00301_c7ac8b --partswitch --water run --switch DECKSKIP           (A -> B -> A)
    python saud_hub.py --game BCES00301_c7ac8b --partswitch --water report --water-dir DIR          (print a result)

- `learn` and `run` take and release `GAME_LOCK.txt` themselves and refuse when it is taken or a `SAUD_PS3_*` process runs.
- Settings live in the profile section `water_boundary`: cells (address, type), trace period, flag, spots (time window or
  a `when` condition on a cell), the colour rule, and the switches with the source line that reads them.
- `flag` can be a real game flag (`"wet": [...]` or `"dry": [...]`) or a PROXY (`"wet_below": height`,
  `"valid_above": h` ignores impossible heights such as 0.0 during a respawn). The report always says which one was used.
- Results: `partswitch_results\<time>_water_aba_<switch>\` (`results.json`, `trace_A1/B/A2.csv`, picture).
- Known limits (measured on Ratchet, 2026-12-08): no real game water flag was found (Ratchet never entered water on the
  test route), so the Ratchet profile uses the height proxy; the outside spot was not reached on that route; a death
  inside the time window spoils the picture measure.
- Tests: `python test_waterboundary.py` (invented memory, fake harness, no game) -> `ALL OK`.
