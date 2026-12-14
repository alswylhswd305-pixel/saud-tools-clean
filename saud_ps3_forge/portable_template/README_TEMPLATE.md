<!-- SPDX-License-Identifier: AGPL-3.0-or-later (see the repository LICENSE) -->
# Saud's universal template for analysing any PS3 game (saud_ps3_forge)

The template works with **any PlayStation 3 game** in only two steps, without changing a single line of the proof logic, and without any game path or machine path inside the code. Every game path lives in one file: `games/<TITLE_ID>/game_config.toml`.

## 1) The universal method: two steps

All commands are run from the template folder (`side_portable_template_20261213`) with `python -B` (no `__pycache__` files).

### Step 1: register the game (once per game)

```
python -B runners\init_game.py --title-id BLES00000 --title "Game name" --elf <EBOOT.elf> --funcmap <funcmap_result.json> --recompiled-cpp-dir <lifted C++ folder> --copy-elf --dry-run
```

- The first time, run it with `--dry-run`: it prints the plan and the resulting config and writes nothing. Then run the command again without `--dry-run`.
- It creates `games\<TITLE_ID>\game_config.toml` from `games\_template` and checks the inputs (title id is 4 capital letters + 5 digits, the ELF really is an ELF, the files and folders exist).
- It creates the side result folders: `work\<TITLE_ID>\p4_out`, `p5_out`, `p6_out` and `classify_out` (the map folders `p4_og`, `p5_og` and `p6_og` are created by the runners when they run).
- `--copy-elf`: copies the ELF to `work\<TITLE_ID>\elf_copy\EBOOT_copy.elf` and uses the copy (the original is only read and never touched).
- Optional options: `--labels-scan`, `--rc-exe`, `--hub-dir`, `--name-verify-dir`, `--verified-tables` and `--key`. If you do not give `--hub-dir` and `--name-verify-dir`, it takes them from the first registered game that has these two folders.
- It refuses to overwrite an existing `game_config.toml`. With `--force` it first copies the old one to `game_config.toml.bak_<date_time>`. It never deletes anything.

### Step 2: check, then run

```
python -B runners\run_pipeline.py --config games\<TITLE_ID>\game_config.toml --check
python -B runners\run_pipeline.py --config games\<TITLE_ID>\game_config.toml --stages p4,p5,p6
```

- `--check` checks without writing and without running: it verifies the config, the paths, reading the ELF, the code files and the imports (including `cfg_p4`, `cfg_p5` and `cfg_p6`), and the folders it will write to.
- `--stages`: any set of `p4`, `p5`, `p6` and `classify` (default `p4,p5,p6`). They run in order, each stage in its own `python -B` process, and it stops at the first failure with a clear message.
- A real run checks all stages first (preflight) and does not start if one fails. The proof stages are long (up to about 40 minutes per stage).
- One stage can be run directly: `python -B runners\run_p4.py --config ... [--check] [--no-og]` (the same for `run_p5.py`, `run_p6.py` and `classify_yellow.py`).

## 2) How the stages work universally (defaults)

| Item | Default if left empty in the config |
|---|---|
| Code folder `og_dir` (for p4, p5 and p6) | `runners\og_portable` (contains `overnight_cfg5.py`, `overnight_green.py` and `og_paths.py`) |
| Map copy and logs | `work\<TITLE_ID>\p4_og`, then `p5_og`, then `p6_og` (a copy of the map; never written over an existing copy) |
| Stage results `out_dir` | `work\<TITLE_ID>\p4_out`, then `p5_out`, then `p6_out` |
| `funcmaps.push3_map` | falls back to `funcmaps.original_map`, then `paths.funcmap` (a new game has no push3 map) |
| `p5.pass1_map` | the P4 side map of the same game |
| `p6.pass2_map` | the P5 side map of the same game |
| `hub_tools.verified_tables` empty | 0 manually verified tables, without any error |

- `og_dir` and `out_dir` are optional: set a value only to reuse an old work folder (the runner then writes into it).
- `[p6]` is a new optional section (`og_dir`, `out_dir` and `pass2_map`) in `games\_template`, `BCES00301` and `BLUS30471`.
- `run_p6.py` is derived from Claude's runner for stage 3 without changing the proof logic (the only difference is the path and config lines, and `tests\verify_template.py` checks this automatically).

## 3) The layers

| Layer | Location | Content | Edited? |
|---|---|---|---|
| **Fixed** (knows no game) | `core/` | `cfg_p4.py`, `cfg_p5.py` and `cfg_p6.py` (proof rules from Claude, byte-for-byte copies), `ppcdis.py`, `rtti.py` | **No**. Their SHA-256 hashes are pinned in `tests\core_sha256_pinned_20261213.json` |
| **Per game** | `games/<TITLE_ID>/game_config.toml` | title id, ELF, maps, lifted C++, hub folders, keywords, manually verified functions | **Yes** (this file only) |
| **Runners** | `runners/` | `init_game.py`, `run_pipeline.py`, `run_p4.py`, `run_p5.py`, `run_p6.py`, `classify_yellow.py`, `game_config.py` and `og_portable/` | No. They all read `--config` |

Ready references: `games/BCES00301` (Ratchet & Clank: Quest for Booty) and `games/BLUS30471` (Dynasty Warriors: Strikeforce).

## 4) Verification

```
python -B tests\verify_template.py
```

It checks without writing anything: (1) compiling every `.py` file in memory without `__pycache__` and without `SyntaxWarning`, (2) zero game paths or machine paths (`BCES00301`, `ratchet_fixall`, `BLUS30471` and `%USERPROFILE%`) inside `core` and `runners`, (3) loading the configs and defaults, (4) the `--check` checks for every runner, every game, the empty template and `run_pipeline`, (5) a test of `init_game.py --dry-run` for a made-up game `NPUB99999` (in memory), (6) that `og_portable` and the runners differ from Claude's originals only in the path lines, (7) the `core` hashes against the pinned file and against the read-only originals in `side_claude_yellow_20261213`.

## 5) What each game needs from outside the template (known limits)

- **hub folder:** the game must be known to the hub tools (`hub_funcmap.resolve_game(key)` reads `hub_cache\<key>`) and have a function map `funcmap_result.json` and a decrypted ELF copy. `--check` verifies that the hub modules exist but does not run them.
- **Lifted C++:** stages p4, p5 and p6 compare the lifted code (`func_XXXXXXXX`) with the ELF bytes, so `--recompiled-cpp-dir` must be for the same game.
- **classify stage:** optional; it needs the `forge` package prepared for the game and the `split_half1/2`, `salem_analysis` and `push3_attempts` files (filled in by hand in `[classify]`).
- `ppcdis.py` imports `ppcbits` from the `forge` package; the current runners do not use it directly.

## 6) Safety and legality

- **Originals are never touched:** the ELF, maps and exe are only read. The runners write only to `data_dir` and `out_dir` (by default inside `work\<TITLE_ID>`), and compute SHA-256 before and after.
- **No deletion:** every modified file has a `.bak_20261213_universal` copy next to it (and with `--force`, a copy with the date and time).
- The logic is built on your code and Claude's original code. There is no copying from GPL or from RPCS3.
- Do not put keys or personal data in any config file. The only thing allowed: the full name and country in the license files (LICENSE and NOTICE).

## 7) Notes from earlier stages (for the record)

- `runners/og_portable/`: copies of `overnight_cfg5.py` and `overnight_green.py` in which only the fixed paths (hub, name_verify and verified_tables) were changed, through `og_paths.py`. In this update, a `data_root()` function was added to `og_paths.py` and a `_DATA()` function to `overnight_green.py`, so that the side map and logs are written in the game's folder (`work\<TITLE_ID>\pN_og`) instead of the code folder.
- `reviews/union_boundary_review_20261213.md` and `.json`: boundary review of the 8 union pairs (8/8 SAFE_TO_MERGE, nothing was merged).
- The `reviews/` folder contains `_probe*.py` files and `_raw_probe.json`, which are temporary tools (not deleted).
