# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""saud_hub.py -- SAUD Hub from the command line (for Saud and for AI agents). Add --json for machine output.

  python saud_hub.py                                   open the window (same as START_HUB.bat)
  python saud_hub.py --gui [--game KEY]                open the window on one game
  python saud_hub.py --list-games --json               every game the hub found (key, title id, folders)
  python saud_hub.py --router plan|route|bench|models|config-check|log ...   MODEL ROUTER: each task to the best local Ollama model, failed answers handed to the next stronger one (see hub_modelrouter.py)
  python saud_hub.py --game BCES00301 --coverage --json      original vs converted counts (no per-function rows)
  python saud_hub.py --game BCES00301 --funcs --status red-real --limit 50 --json
                                                       per-function rows: green | data | yellow | red-real | missing | ran
  python saud_hub.py --open PATH --json                what is this file/folder (EBOOT.BIN, ELF, PARAM.SFO, ...)?
  python saud_hub.py --game BCES00301 --partswitch --list --json    kill switches that really exist
  python saud_hub.py --game BCES00301 --partswitch --plan --json    dry run: the commands a bisect would run (launches nothing)
  python saud_hub.py --game BCES00301 --partswitch --water plan [--switch ID] --json   Water Boundary Mode: dry run
  python saud_hub.py --game BCES00301 --partswitch --water learn|run|report [--switch ID] [--water-dir DIR] --json
                                                       learn / run START THE GAME (they take GAME_LOCK); see README_PARTSWITCH.md
  python saud_hub.py --find-tool screenshot annotate --json        search TOOLS_INDEX.md: reuse a tool before writing one
  python saud_hub.py --game BCES00301 --shot-functions RUN_DIR [--shot PNG] [--window 30] --json
  python saud_hub.py --game BCES00301 --history 0x00193CA0 --json  per-function history
  python saud_hub.py --game BCES00301 --history-add 0x00193CA0 --build cl1k --note "..." [--before P] [--after P]
  python saud_hub.py --hits FILE --json                read a per-function hits file (LIVE_MODE_DESIGN.md format)
  python saud_hub.py --autoconverter-info --json       where SAUD PS3 AutoConverter is and how it starts
  python saud_hub.py --preflight check --game BLJM60313 [--profile NAME] [--json]   pre-flight board (hub_preflight.py):
                                                       switches / launch profiles, stage 1 checks, silent boot, Play
  python saud_hub.py --live --game BLJM60313 [--attach]    LIVE board while the game plays (green/yellow/red per check + timeline); never starts a game
  python saud_hub.py --live --replay --run-dir DIR         the same board over a recorded run (audio_tool run folder); see hub_live.py
  python saud_hub.py --game KEY --launch-autoconverter --yes        open the AutoConverter window (changes nothing)
  python saud_hub.py --funcmap [run|summary|func ADDR|negatives|ui] --game BLJM60313 [--json]   Function Identity Map (hub_funcmap.py):
                                                       ID card + 5 byte checks per lifted function, green % in 10% steps

Function coverage % is NOT the % of the game that is playable. Exit code 0 = ok, 2 = error (JSON: {"error": ...}).
"""
import argparse, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_core as HC  # noqa: E402


def out(obj, as_json):
    # Redirected output (file/pipe) uses the Windows ANSI code page and cannot hold the Arabic names:
    # 'UnicodeEncodeError: charmap' was measured on --list-games --json > file (2026-12-08). Write UTF-8 there.
    try:
        if not sys.stdout.isatty() and (sys.stdout.encoding or "").lower().replace("-", "") != "utf8":
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if as_json:
        print(json.dumps(obj, indent=1, ensure_ascii=False))
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            print(f"{k}: {json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v}")
    else:
        print(obj)


def main(argv=None):
    _argv = sys.argv[1:] if argv is None else list(argv)
    if "--live" in _argv:                                  # [live] LIVE board (hub_live.py): tail a running game / replay a recorded run
        import hub_live as HL
        return HL.main([x for x in _argv if x != "--live"])
    if _argv[:1] == ["--router"]:                         # [router] model router (hub_modelrouter.py): task -> best local model + failure hand-off
        import hub_modelrouter as MR
        return MR.main(_argv[1:])
    if _argv[:1] == ["--aiplayer"]:                       # [aiplayer] AI player + bug hunter (hub_aiplayer.py), own sub-commands
        import hub_aiplayer as AIP
        return AIP.main(_argv[1:])
    if _argv[:1] == ["--preflight"]:                       # [preflight] pre-launch check board, own sub-commands
        import hub_preflight as PF
        return PF.main(_argv[1:])
    if _argv[:1] == ["--funcmap"]:                        # [funcmap] Function Identity + Match Map, own sub-commands
        import hub_funcmap as FMAP
        return FMAP.main(_argv[1:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--gui", action="store_true")
    ap.add_argument("--game")
    ap.add_argument("--list-games", action="store_true")
    ap.add_argument("--coverage", action="store_true")
    ap.add_argument("--funcs", action="store_true")
    ap.add_argument("--status", default="all")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--open")
    ap.add_argument("--add-game")
    ap.add_argument("--partswitch", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--parts"); ap.add_argument("--secs", type=int); ap.add_argument("--at", type=float)
    ap.add_argument("--water", choices=["learn", "plan", "run", "report"])       # [water-boundary]
    ap.add_argument("--switch"); ap.add_argument("--water-tag"); ap.add_argument("--water-dir")
    ap.add_argument("--find-tool", nargs="+")
    ap.add_argument("--shot-functions", metavar="RUN_DIR")
    ap.add_argument("--shot"); ap.add_argument("--window", type=float, default=30)
    ap.add_argument("--history"); ap.add_argument("--history-add")
    ap.add_argument("--build"); ap.add_argument("--note", default=""); ap.add_argument("--before", default=""); ap.add_argument("--after", default="")
    ap.add_argument("--hist-status", default="fixed")
    ap.add_argument("--hits")
    ap.add_argument("--autoconverter-info", action="store_true")
    ap.add_argument("--launch-autoconverter", action="store_true")
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args(argv)
    c = HC.cfg_paths()
    J = a.json
    try:
        def game():
            games = HC.discover(c)
            if not a.game:
                raise KeyError("give --game KEY (see --list-games)")
            return HC.get_game(a.game, games)
        if a.list_games:
            return out({"games": [{k: g[k] for k in ("key", "title_id", "title", "kind", "root", "sources", "functions_json", "elf",
                                                     "partswitch_profile")} for g in HC.discover(c)]}, J)
        if a.coverage:
            cov = HC.coverage(game(), c, log=(lambda *x: print(*x, file=sys.stderr)))
            return out({k: v for k, v in cov.items() if k not in ("rows", "extra")}, J)
        if a.funcs:
            cov = HC.coverage(game(), c)
            rows = cov["rows"]
            if a.status == "ran":
                rows = [r for r in rows if r["ran"]]
            elif a.status != "all":
                rows = [r for r in rows if r["status"] == a.status]
            return out({"game": cov["game"], "status": a.status, "total": len(rows), "offset": a.offset,
                        "rows": rows[a.offset:a.offset + a.limit], "warning": HC.NOT_PLAYABLE}, J)
        if a.open:
            return out(HC.open_path(a.open, c), J)
        if a.add_game:
            return out({"ok": True, "game": HC.add_game(a.add_game, c)}, J)
        if a.partswitch:
            import fcg_partswitch as PS
            g = game()
            if not g.get("partswitch_profile"):
                raise RuntimeError(f"no Part Switch profile for {g['key']} (only partswitch_profiles/<TITLE_ID>.json games have one)")
            p = PS.load_profile(g["partswitch_profile"])
            if a.water:                                      # [water-boundary] Water Boundary Mode
                import fcg_waterboundary as WB
                return out(WB.hub_cli(p, a, log=(lambda *x: print(*x, file=sys.stderr, flush=True))), J)
            if a.plan:
                return out(PS.plan(p, a.parts.split(",") if a.parts else None, a.secs, a.at), J)
            return out({"title_id": p.get("title_id"), "game": p.get("game"), "profile": g["partswitch_profile"],
                        "parts": [{"id": x["id"], "env": x["env"], "name": x["name"], "source": x.get("source", ""), "risk": x.get("risk", "")} for x in p["parts"]],
                        "missing_switches": p.get("proposed_parts", []), "safety": PS.safety(p)}, J)
        if a.find_tool:
            return out(HC.find_tool(" ".join(a.find_tool), c), J)
        if a.shot_functions:
            return out(HC.activity_for_shot(a.shot_functions, a.shot, a.window), J)
        if a.history:
            g = game(); return out({"game": g["key"], "addr": a.history, "entries": HC.history_get(g["key"], a.history, c),
                                    "file": HC.history_path(g["key"], c)}, J)
        if a.history_add:
            g = game(); return out({"game": g["key"], "entries": HC.history_add(g["key"], a.history_add, a.build, a.note, a.before, a.after,
                                                                              a.hist_status, "agent (cli)", c)}, J)
        if a.hits:
            h = HC.read_hits(a.hits)
            return out({"file": a.hits, "functions": len(h), "hits": {f"func_{k:08X}": {"count": v[0], "last_t_ms": v[1]} for k, v in sorted(h.items())}}, J)
        if a.autoconverter_info:
            return out(HC.autoconverter_entry(c), J)
        if a.launch_autoconverter:
            if not a.yes:
                raise RuntimeError("add --yes to really open the AutoConverter window")
            return out(HC.launch_autoconverter(game() if a.game else None, c), J)
        import runpy                                         # no command: open the window
        sys.argv = [os.path.join(HERE, "fcg_app.pyw")] + (["--game", a.game] if a.game else [])
        runpy.run_path(os.path.join(HERE, "fcg_app.pyw"), run_name="__main__")
    except Exception as e:
        out({"error": f"{e.__class__.__name__}: {e}"}, True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
