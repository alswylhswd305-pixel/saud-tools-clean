"""saud -- SAUD Universal Recomp command line.

  python -m saud fixdb stats | search [TEXT] [--kind K] [--status S] [--arch A] | show KEY | history KEY
                       rollback KEY | export FILE [--all] | import FILE | match PROFILE.json | verify-evidence [--root DIR]
  python -m saud find-spu  --images DIR [--ghidra] [--out DIR]       (saud.function_finder)
  python -m saud formal    [--ops a,sf,...] [--report FILE]          (saud.formal)
  python -m saud tools [detect|snapshot|verify|plan]                 (toolchain detection + environment lock, saud.toolchain)
  python -m saud kb    harvest|diagnose|repair|patches|reproduce|handoff|report|selfcheck   (saud.knowledge)
  python -m saud build | pipeline | prompts                          (see each module's --help)
  python -m saud convert SOURCE [--work DIR]                         (SAUD PS3 AutoConverter engine, saud.autoconv)
  python -m saud fixmem stats|list|show|seed|match                   (AutoConverter fix memory, saud.fixmemory)
  python -m saud verify GAME_DIR [--gui] [--json FILE] [--html FILE] (Code Alignment & Link Verifier, saud.link_verifier)
  python -m saud diagnose GAME_WORK_DIR [--model TAG] [--timeout S]  (local-only Ollama diagnosis of a stall, saud.local_ai)
  python -m saud profile PROFILE.csv [--top N] [--json]              (SAUD Profile: top SPU/SPURS tasks, saud.profile)
Options: --db PATH (default db/saud_fixdb.sqlite)
"""
import argparse, json, os, sys


def cmd_fixdb(a):
    from saud.fixdb import FixDB
    db = FixDB(a.db) if a.db else FixDB()
    s = a.sub
    if s == "stats":
        print(json.dumps(db.stats(), indent=1))
    elif s == "search":
        for r in db.search(a.arg or "", kind=a.kind, status=a.status, arch=a.arch):
            print(f"{r['key']:44} v{r['version']:<2} {r['kind']:17} {r['status']:9} {r['title'][:90]}")
    elif s == "show":
        print(json.dumps(db.get(a.arg), indent=1, ensure_ascii=False))
    elif s == "history":
        for r in db.history(a.arg):
            print(f"v{r['version']} {'*' if r['active'] else ' '} {r['created']} {r['status']:9} {r['note'] or ''}")
    elif s == "rollback":
        print("new version", db.rollback(a.arg))
    elif s == "export":
        print(db.export(a.arg, a.all), "records ->", a.arg)
    elif s == "import":
        print(db.import_(a.arg), "records added or changed")
    elif s == "match":
        prof = json.load(open(a.arg, encoding="utf-8"))
        for r, sat, miss in db.match(prof):
            print(f"{'CANDIDATE' if not miss else 'blocked  '} {r['key']:44} ok={sat} missing={miss}")
        print("(offers only: nothing is applied; a fix is reused only after its own tests pass on the new game)")
    elif s == "verify-evidence":
        root = a.root or os.getcwd(); bad = 0
        for r in db.search():
            for e in r.get("evidence") or []:
                if not os.path.exists(os.path.join(root, e["path"])):
                    bad += 1
                    print(f"MISSING {r['key']}: {e['path']}")
        print("evidence paths missing:", bad)
        return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="saud")
    ap.add_argument("--db", default="")
    sp = ap.add_subparsers(dest="cmd", required=True)
    f = sp.add_parser("fixdb")
    f.add_argument("sub", choices=["stats", "search", "show", "history", "rollback", "export", "import", "match", "verify-evidence"])
    f.add_argument("arg", nargs="?")
    f.add_argument("--kind"); f.add_argument("--status"); f.add_argument("--arch"); f.add_argument("--all", action="store_true")
    f.add_argument("--root")
    sp.add_parser("find-spu", add_help=False)
    sp.add_parser("formal", add_help=False)
    sp.add_parser("tools", add_help=False)
    sp.add_parser("kb", add_help=False)
    sp.add_parser("features", add_help=False)
    sp.add_parser("gfxaudit", add_help=False)
    sp.add_parser("input", add_help=False)
    sp.add_parser("pipeline", add_help=False)
    sp.add_parser("prompts", add_help=False)
    sp.add_parser("build", add_help=False)
    sp.add_parser("convert", add_help=False)     # SAUD PS3 AutoConverter engine (saud.autoconv)
    sp.add_parser("fixmem", add_help=False)      # AutoConverter fix memory (saud.fixmemory)
    sp.add_parser("verify", add_help=False)      # Code Alignment & Link Verifier (saud.link_verifier)
    sp.add_parser("diagnose", add_help=False)    # local-only AI diagnosis of a stalled game folder (saud.local_ai)
    sp.add_parser("profile", add_help=False)     # SAUD Profile summary of a runtime SPU profile CSV (saud.profile)
    a, a.rest = ap.parse_known_args(argv)      # sub-tools parse their own options
    if a.cmd == "convert":
        from saud import autoconv
        return autoconv.main(a.rest)
    if a.cmd == "fixmem":
        from saud import fixmemory
        return fixmemory.main(a.rest)
    if a.cmd == "verify":
        from saud import link_verifier
        return link_verifier.main(a.rest)
    if a.cmd == "diagnose":
        from saud import local_ai
        return local_ai.main(a.rest)
    if a.cmd == "profile":
        from saud import profile
        return profile.main(a.rest)
    # GPU-test isolation (2026-11-29: a pipeline log scan during a crowd A/B added ~3.5 ms CPU per frame, 53.3 vs 59.6 fps):
    # while a game test is running every saud command runs at IDLE priority
    try:
        from saud import turbo
        if turbo.game_running():
            import ctypes
            ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x40)   # IDLE_PRIORITY_CLASS
            print("[saud] game test running: this command runs at idle priority", file=sys.stderr)
    except Exception:
        pass
    if a.cmd == "build":
        from saud import builder
        return builder.main(a.rest)
    if a.cmd == "prompts":
        from saud import prompts
        return prompts.main(a.rest)
    if a.cmd == "pipeline":
        from saud import pipeline
        return pipeline.main(a.rest)
    if a.cmd == "fixdb":
        return cmd_fixdb(a) or 0
    if a.cmd == "find-spu":
        from saud import function_finder
        return function_finder.main(a.rest)
    if a.cmd == "formal":
        from saud import formal
        return formal.main(a.rest)
    if a.cmd == "tools":
        from saud import toolchain
        return toolchain.main(a.rest)
    if a.cmd == "input":
        from saud import inputdesign
        return inputdesign.main(a.rest)
    if a.cmd == "gfxaudit":
        from saud import gfxaudit
        return gfxaudit.main(a.rest)
    if a.cmd == "features":
        from saud import features
        return features.main(a.rest)
    if a.cmd == "kb":
        from saud import knowledge
        return knowledge.main(a.rest)


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    sys.exit(main())
