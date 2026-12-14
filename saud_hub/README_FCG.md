# First Connection Game

A Windows app that draws every function of the Dynasty Warriors: Strikeforce ps3recomp port as a dot, and every call as
a link between two dots. Click a dot to see who calls it, what it calls, a generated name and a short explanation.
The goal of the "game": turn the map green, one connection at a time.

It is built on top of `sfauto-tools/sf_explorer.py` (SAUD Source Code Explorer). It uses the same `index.db`, the same
paths, and the same notes table, so `sf_explorer.py notes` also lists what you write in the app.

## Colours

| Colour | Meaning | What makes a function this colour |
|---|---|---|
| green | working and understood | an exact firmware name with a real handler, a name you gave it, a VERIFIED note, or a `[GREEN]`/`[VERIFIED]` tag in your journal |
| yellow | working as far as we know, but the name is a guess | everything that is not red and has no green reason |
| red (diamond) | broken, stub, or hang | untranslated instructions (`/* TODO: ... */`), a branch into a region the lifter could not decode, a firmware import whose handler is a stub, missing or partial, a thread SPINNING or STUCK in it in a hang report, a `[RED]`/`[BROKEN]`/`[HANG]`/`[STUB]` tag, or you marked it red |

A thin red ring means "hang suspect": a thread was BLOCKED in it in a hang report. That alone does not make it red
(set `"hang_blocked_is_red": true` if you want that). A ringed dot is a firmware import stub; a hollow dot is a call
target that has no lifted body.

Every colour comes with its reason, and the reason points at the file and line it came from. If you set a colour by
hand, the panel still shows what the automatic rule would say.

## Start it (Windows)

You need Python 3.10 or newer. Nothing else to install: it uses the Python standard library and Microsoft Edge, which
every Windows 10/11 already has (Chrome or Brave also work).

| Double-click | What it does |
|---|---|
| `START_FCG.bat` | opens the map of your port, in its own window |
| `START_DEMO.bat` | opens a small invented port (747 functions) so you can try the app without the game |
| `RUN_TESTS.bat` | runs the 17 tests |

Or from a command line:

```
python fcg_app.pyw                          open the map (same as START_FCG.bat)
python fcg_app.pyw --config my.json        use another config file
python fcg_app.pyw --demo                  build and open the demo workspace (./demo)
python fcg_app.pyw --shortcut              put a "First Connection Game" shortcut on the desktop
python fcg_app.pyw --no-window             only print the local address, open it in any browser
python fcg_app.pyw --export-static map.html            one read-only HTML file of the map, no lifted code
python ../sf_explorer.py map               the same app, started from sf_explorer
python fcg_engine.py stats                 colour counts and the most common red reasons, in the console
python fcg_engine.py func 0x004A21D0       everything the app shows for one function, in the console
```

The first start reads all `ppu_recomp_*.cpp` files once (about 17 MB per second). Later starts only read files that
changed. Closing the window stops the app.

## Using it

- Mouse: wheel zooms, drag moves, click picks a function, double-click opens its Connections view.
- Keys: `/` search, `M` map, `C` connections, `F` fit, `L` all links, `Backspace` one step back on your path, `Esc` clear, `?` help.
- Search finds names, `func_` addresses, plain addresses, strings the function uses, note and evidence text, and
  the firmware functions it calls (type `cellFsOpen` to find every caller of it).
- Address layout puts functions in address order (neighbours in the file are neighbours on screen). Calls layout pulls
  functions that call each other together; it is computed once and saved.
- The right panel, with nothing selected, is the score and the quest list: red functions with the most callers first
  ("fix first"), hang suspects, and the yellow functions with the most callers ("naming one of these explains every
  place that calls it").
- With a function selected: name and where the name came from, colour and why, what it does, callers, callees
  (tail calls are marked), facts (file, line, area, system calls, firmware calls, loops, float/vector use, how often it
  was seen running in a profile), evidence lines, notes, and the lifted C on request.
- Edit: give it a name, set a colour, write an explanation, add a note, tick "verified". Saved into `index.db`
  (table `fcg_user`, notes into sf_explorer's `notes`). Giving a function a name makes it green unless it is red.
- "Ask local AI" (optional): suggests a name and an explanation with an Ollama model running on this PC. Only
  127.0.0.1 is allowed; nothing leaves the machine. It only fills the form; you decide whether to save.

## How the names are made

No guessing from memory: every name is built from what is in the lifted code and your files, and the panel says which.

1. A name you saved, a `[NAME:x]` tag, or a `name: x` note: used exactly.
2. Firmware imports: the real function name from the NID tables (for example `cellFsOpen`).
3. Thin wrappers around one firmware call: `wrap_cellFsOpen_10400`.
4. Everything else: area + verb + shape + address, for example `thread_yield_3004F4`. The area comes from a region in
   the config, the firmware or system calls it makes, the strings it uses, or (failing those) what its callees do.
   The shape says what the body looks like: `leaf`, `loop`, `dispatch`, `math`, `vecmath`, `ret0`, `nop`, `big`, ...

## Where the evidence comes from

All optional. Whatever is found is listed under "Data" in the app. Paths can be changed in `fcg_config.json`
(copy `fcg_config.example.json`; `{root}` is the Strikeforce workspace and `{tools}` is `sfauto-tools`).

| Input | Used for |
|---|---|
| `port/recompiled/ppu_recomp_*.cpp` | functions, calls, tail calls, system calls, untranslated instructions |
| `sfauto/explorer/index.db` (sf_explorer) | functions, calls, TOC strings, notes; filled from the sources if empty |
| `out/EBOOT.imports.json`, nid-autolink `report.json`/`.csv` | firmware import names and whether their handler is real |
| `play_cwd/stubhit_table.tsv` | which imports were really called at run time |
| hang reports (`saud.hangdump`) | SPINNING/STUCK = red, BLOCKED = hang suspect |
| `profile_*.txt` (`sf_sampler`) | "seen running" |
| `ENGINEERING_JOURNAL.md`, `PROGRESS.md`, docs | `[NAME:x]`, `[GREEN]`, `[RED]`, ... tags and context lines |

## Privacy

The app runs only on this PC: a local web server bound to 127.0.0.1 on a random port, with a random token on every
request. The static export leaves the lifted code out unless you add `--with-code`. Do not publish lifted or
recompiled game code.

## Files

| File | What it is |
|---|---|
| `fcg_app.pyw` | the Windows app: local server and window |
| `fcg_ui.html` | the map and panels |
| `fcg_engine.py` | reads the code and evidence, names, colours, explanations, layout |
| `make_demo.py` | writes the invented demo workspace |
| `test_fcg.py` | tests (engine, demo, edits, server) |
| `fcg_config.example.json` | example config |

---

## Short summary

**First Connection Game** is a Windows program that draws every function of the Strikeforce build recompiled with ps3recomp as a dot,
and every call as a line between two dots. Click any dot to see who calls it, what it calls, a suggested name and a short explanation.

- **Green**: working and understood (a real name, a name you gave it, or a VERIFIED note).
- **Yellow**: working as far as we know, but the name is a guess.
- **Red**: broken, an empty stub, or a cause of a hang.

**Start:** double-click `START_FCG.bat`. To try it without the game: `START_DEMO.bat`. It needs only Python 3.10 or newer.

Every colour comes with its reason and the file and line it came from. Names, colours and notes you save are stored in the same
`index.db` that `sf_explorer.py` uses. The program runs only on your computer and sends nothing to the internet.

## Part Switch (this copy only)

This copy (`first_connection_game_partswitch`) adds a **Part Switch** button: switch off one part of the game at a time
(real kill switches such as `SAUD_SPU_RECOMP_OFF=1`), take the same screenshot, and compare. See `README_PARTSWITCH.md`.
