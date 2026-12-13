# SAUD Hub

One desktop app for all of Saud's PS3-to-PC conversion tools. It is a side copy of First Connection Game (FCG) with Part Switch.
The original `first_connection_game` and `first_connection_game_partswitch` folders are not changed.

> **Function coverage % is NOT the % of the game that is playable.** It only counts functions in the converted C++ against the
> function list found in the original EBOOT. A game can be at 100 % coverage and still crash on the title screen.

## Start

* Double-click `START_HUB.bat`, or run `python saud_hub.py` (GUI, the same window style as FCG: Edge `--app` window on 127.0.0.1).
* `python saud_hub.py --game BLUS30471` opens the GUI directly on one game.
* Tests: `RUN_HUB_TESTS.bat` (or `python -m unittest test_hub test_fcg test_partswitch`).
* Python 3.10+. Most of the Hub uses the standard library (plus tkinter for the Open file/folder dialogs), but some tools import
  external packages: Pillow, numpy, requests, psutil, and pywin32 (`win32gui`, Windows only). Install them with
  `python -m pip install -r ../requirements.txt`.

## Features

| Feature | What it does now |
|---|---|
| Games (key **G**) | Lists every game found: Strikeforce (`port\`), every `SAUD_Universal_Recomp\<TITLE>` workspace, every AutoConverter output under `Codex\SAUD_PS3_AutoConverter_work\`. **Add game by folder** saves the folder to `hub_games.json` (a `.bak` copy is made before every change). Switching game rebuilds the map for that game. |
| Open / drag-and-drop | Drop a file anywhere on the window, or use **Open file** / **Open folder**. The hub detects: EBOOT.BIN / SELF, decrypted PPU ELF, PARAM.SFO, lifted `ppu_recomp_*.cpp`, `EBOOT.functions.json`, sampler profile, screenshot, hits file, folder of a game. It then shows which game it belongs to (matched by title ID or file hash) and jumps there. Dropped files are copied to `hub_cache\uploads\` (the browser does not give the real path). |
| Original vs converted | For the selected game: original list = `out\EBOOT.functions.json` (from the decrypted EBOOT); converted = every `void func_XXXXXXXX(ppu_context*)` body in the lifted `.cpp` files. Each original function gets a colour (below). Header shows measured counts and %. |
| Function map | The FCG map, now with a separate **data, harmless** colour. |
| Part Switch | Kept from FCG partswitch (turn one part off with a real kill switch, same screenshot, compare), now per game (`partswitch_profiles\<TITLE_ID>.json`). A game without a profile shows "No Part Switch profile for this game" instead of using another game's parts. |
| AutoConverter | Button opens `SAUD_PS3_AutoConverter.vbs` (launch only, asks first). The AutoConverter takes no game argument, so the hub shows the source path to pick in it. |
| Live / ran | "Ran" colour comes only from existing sampler outputs (`profile_*.txt`). A hits-file reader exists (`--hits`, cyan rings in the UI) but no build writes per-function hits yet. See `LIVE_MODE_DESIGN.md`. |
| Screenshot to functions | Drop a screenshot: the hub lists functions recorded in profile / hoststack / hangdump files written near the screenshot time. That means "active around that time", not "drew this frame". See `SCREENSHOT_TO_FUNCTIONS.md`. |
| History | Per-function notes (which build fixed it, before/after image paths) in `hub_cache\<game>\func_history.json`, editable in the function panel. A `.bak` is written before every save. |

## Colours

| Colour | Meaning |
|---|---|
| green | Converted, no TODO left. In the map: also seen running in a sampler profile. |
| yellow | Converted (map); in the coverage list: merged into another function (`loc_` label, no own body). |
| red-real | Has a real untranslated instruction: a non-`.word` TODO (for example `vmx_x531 v0, v17, v2`), a `.word` that decodes to a real PPU instruction form, or a branch into an undecoded region. Needs work. |
| grey "data, harmless" | Only TODO `.word` values that look like data (see heuristic). The code around them is converted. |
| missing | In the original list but no body in the converted C++. |

### Red-data heuristic (`hub_core.classify_word`)

A TODO `.word 0xW` is counted as **data** if any of these is true:
1. `W < 0x10000` (small integer), or `W >= 0xFFFF0000` (small negative integer);
2. the primary opcode `W >> 26` is one that does not exist on the Cell PPU: 0, 1, 5, 6, 9, 22, 56, 57, 60, 61;
3. it looks like a float32 constant: low 16 bits are zero and the exponent is 111..150.

Anything else is **real**. Words with opcode 17 (`sc`) or 19 (branch to LR/CTR and CR ops) are counted as real even if some may be
data, so red-real can be a little too high, never too low. Any non-`.word` TODO is real.

## Measured counts (2026-12-08)

Coverage = original functions that have a body. Clean = green + data. "All bodies" also includes functions the lifter found beyond the original list.

| Game | Original | Converted bodies | Coverage % | Clean % | Original list: green / data / yellow / red-real / missing | All bodies: clean / red-real / data | Ran (sampler) |
|---|---|---|---|---|---|---|---|
| Ratchet & Clank QfB BCES00301 | 22577 | 31976 | 100.0 | 100.0 | 22317 / 260 / 0 / 0 / 0 | 31694 / 1 / 281 | none recorded |
| Strikeforce BLUS30471 | 6444 | 23659 | 100.0 | 100.0 | 6355 / 89 / 0 / 0 / 0 | 17664 / 5231 / 764 | 9 of the original list (198 functions seen, 71 profiles) |
| inFamous NPUA80480 | 8480 | 34613 | 100.0 | 100.0 | 8426 / 54 / 0 / 0 / 0 | 28143 / 5857 / 613 | none recorded |
| Samurai Warriors 3 Z BLJM60313 | 5843 | 28978 | 100.0 | 100.0 | 5801 / 42 / 0 / 0 / 0 | 20989 / 7264 / 725 | none recorded |

All red-real functions are outside the original EBOOT list (functions the lifter found on its own). In Strikeforce, inFamous and SW3Z they
come mostly from non-`.word` TODOs (untranslated VMX forms such as `vmx_x531`) and op 17/19 words. Ratchet has 1.

## For AI agents

Every command prints one JSON object. Errors exit with code 2 and print `{"error": "..."}`.

```
python saud_hub.py --list-games --json
python saud_hub.py --game BLUS30471 --coverage --json
python saud_hub.py --game BLUS30471 --funcs --status red-real --limit 50 --json      # green|data|yellow|red-real|missing|ran|all
python saud_hub.py --open C:\path\to\file_or_folder --json                           # what is it, which game
python saud_hub.py --add-game C:\path\to\workspace --json
python saud_hub.py --game BCES00301_c7ac8b --partswitch --list --json
python saud_hub.py --game BCES00301_c7ac8b --partswitch --plan --parts a,b --secs 60 --json   # plan only, runs nothing
python saud_hub.py --find-tool frame monitor --json                                  # search TOOLS_INDEX.md
python saud_hub.py --game BLUS30471 --shot-functions RUN_DIR --shot shot.png --json
python saud_hub.py --game BLUS30471 --history 004C2B28 --json
python saud_hub.py --game BLUS30471 --history-add 004C2B28 --build rc17 --note "fixed" --before a.png --after b.png --json
python saud_hub.py --game BLUS30471 --hits hits.txt --json                           # lines: <t_ms> func_XXXXXXXX <count>
python saud_hub.py --autoconverter-info --json
python saud_hub.py --launch-autoconverter --yes --json                               # opens the AutoConverter GUI only
python measure_all.py [GAME_KEY ...]                                                 # writes hub_cache\measure\summary.json
```

Game keys come from `--list-games` (for example `BLUS30471`, `BCES00301_c7ac8b`). Config: `hub_config.json` or env `SAUD_HUB_CONFIG`.

## Files

`saud_hub.py` CLI + launcher, `hub_core.py` games / coverage / open / history / tools, `fcg_app.pyw` server + window, `fcg_engine.py` map,
`fcg_ui.html` UI, `test_hub.py` tests, `hub_cache\` all generated data (per-game copy of `index.db`, scans, history, uploads).
`README_FCG.md` is the original FCG readme. `README_PROGRAMMERS.md` is a short guide for outside programmers.

## License

AGPL-3.0-or-later OR the SAUD commercial license. See `LICENSE`, `COMMERCIAL-LICENSE.md`, `NOTICE`, `NOTICE.md`.
