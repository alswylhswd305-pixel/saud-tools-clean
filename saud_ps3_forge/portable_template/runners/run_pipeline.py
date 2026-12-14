# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
r"""run_pipeline.py - step 2 of the universal workflow: run (or just check) the proof pipeline of ANY PS3 game.

  python -B runners\run_pipeline.py --config games\<TITLE_ID>\game_config.toml --check
  python -B runners\run_pipeline.py --config games\<TITLE_ID>\game_config.toml [--stages p4,p5,p6] [--no-og]

--stages   comma list of p4, p5, p6, classify (default p4,p5,p6). Stages run in the order given, each as its own  python -B  process.
--check    read-only dry run of every requested stage (config, paths, ELF readability, code files, imports, planned output folders);
           nothing is written and nothing is run. A normal run does this check first and refuses to start when a stage would FAIL.
--no-og    passed to p4/p5/p6 (skips the overnight_green cascade after each round).
Stops at the first stage that fails and says which. The proof stages are the long ones (up to ~40 minutes each) - this tool never runs
them unless you leave out --check. Standard library only."""
import argparse
import os
import subprocess
import sys
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC  # noqa: E402

SCRIPTS = {"p4": "run_p4.py", "p5": "run_p5.py", "p6": "run_p6.py", "classify": "classify_yellow.py"}
CANON = ("p4", "p5", "p6", "classify")


def parse_stages(s):
    out = []
    for x in s.split(","):
        x = x.strip().lower()
        if not x:
            continue
        if x not in SCRIPTS:
            raise ValueError("unknown stage %r (use p4, p5, p6, classify)" % x)
        if x not in out:
            out.append(x)
    if not out:
        raise ValueError("no stage given")
    return out


def run_stage(stage, config, extra, check):
    cmd = [sys.executable, "-B", os.path.join(HERE, SCRIPTS[stage]), "--config", config] + (["--check"] if check else []) + list(extra)
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SAUD_GAME_CONFIG"] = config
    t0 = time.time()
    rc = subprocess.call(cmd, env=env, cwd=os.path.dirname(HERE))
    return rc, time.time() - t0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run or check the whole proof pipeline of one PS3 game (config-driven).")
    ap.add_argument("--config", required=True, metavar="PATH", help="games/<TITLE_ID>/game_config.toml")
    ap.add_argument("--stages", default="p4,p5,p6", help="comma list of p4,p5,p6,classify (default p4,p5,p6)")
    ap.add_argument("--check", action="store_true", help="read-only dry run of every requested stage")
    ap.add_argument("--no-og", action="store_true", help="p4/p5/p6: skip the overnight_green cascade")
    a = ap.parse_args(argv)
    try:
        stages = parse_stages(a.stages)
        cfg = GC.load(a.config)
    except (ValueError, GC.ConfigError) as e:
        print("run_pipeline: %s" % e)
        return 2
    config = cfg.path
    order = [s for s in CANON if s in stages]
    if order != stages:
        print("note: stages given out of the usual order %s; running as given: %s" % ("->".join(CANON), "->".join(stages)))
    extra = ["--no-og"] if a.no_og else []
    print("run_pipeline: %s (%s) key=%s  stages=%s  mode=%s" % (cfg.game.title_id, cfg.game.title, cfg.game.key, ",".join(stages), "CHECK (read-only)" if a.check else "RUN"))
    rows = []
    if a.check:
        worst = 0
        for st in stages:
            print("\n=== check %s ===" % st, flush=True)
            rc, dt = run_stage(st, config, [], True)
            rows.append((st, "OK" if rc == 0 else "FAIL", dt))
            worst = max(worst, rc)
        print("\nsummary: " + "  ".join("%s=%s" % (s, r) for s, r, _ in rows))
        return 1 if worst else 0
    for st in stages:                              # preflight: refuse to start a long run that cannot work
        print("\n=== preflight %s ===" % st, flush=True)
        rc, _ = run_stage(st, config, [], True)
        if rc != 0:
            print("run_pipeline: preflight FAILED for stage %s - nothing was run." % st)
            return 1
    for st in stages:
        print("\n=== run %s ===" % st, flush=True)
        rc, dt = run_stage(st, config, extra if st != "classify" else [], False)
        rows.append((st, "OK" if rc == 0 else "FAIL rc=%d" % rc, dt))
        print("=== %s finished: %s (%.0f s) ===" % (st, rows[-1][1], dt), flush=True)
        if rc != 0:
            print("run_pipeline: stopped at stage %s (later stages not run)." % st)
            break
    print("\nsummary: " + "  ".join("%s=%s" % (s, r) for s, r, _ in rows))
    return 0 if rows and all(r == "OK" for _, r, _ in rows) and len(rows) == len(stages) else 1


if __name__ == "__main__":
    sys.exit(main())
