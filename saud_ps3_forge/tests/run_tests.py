# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs every selftest: python tests/run_tests.py [--config config.toml]. Prints PASS/FAIL counts and writes a report."""
import json, os, sys, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

if __name__ == "__main__":
    if "--config" in sys.argv:
        os.environ["FORGE_CONFIG"] = sys.argv[sys.argv.index("--config") + 1]
    from forge import config, safety
    cfg = config.load()
    t0 = time.time()
    with safety.Guard(config.originals(cfg)) as g:
        suite = unittest.defaultTestLoader.discover(HERE, pattern="test_*.py")
        res = unittest.TextTestRunner(verbosity=2).run(suite)
    out = {"tests_run": res.testsRun, "passed": res.testsRun - len(res.failures) - len(res.errors) - len(res.skipped),
           "failed": len(res.failures), "errors": len(res.errors), "skipped": len(res.skipped),
           "seconds": round(time.time() - t0, 2), "originals_unchanged": not g.changed, "originals": g.after}
    rep = os.path.join(cfg["paths"]["forge_root"], "reports", "selftest_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
    safety.write_json(rep, out, cfg["paths"]["forge_root"])
    print(json.dumps({k: v for k, v in out.items() if k != "originals"}, indent=1))
    print("report: " + rep)
    sys.exit(0 if res.wasSuccessful() and not g.changed else 1)
