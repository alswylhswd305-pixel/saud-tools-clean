# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""measure_all.py -- measured counts for every game the hub finds: coverage (original vs converted) and the function
map colours (green / yellow / red-real / data). Writes hub_cache/measure/summary.json. Reads game folders only."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import hub_core as HC, fcg_engine as F

if __name__ == "__main__":
    c = HC.cfg_paths(); out = {}
    keys = sys.argv[1:] or [g["key"] for g in HC.discover(c)]
    for k in keys:
        g = HC.get_game(k, HC.discover(c)); t0 = time.time()
        cov = HC.coverage(g, c, log=print)
        fm = F.FunctionMap(F.load_config(HC.fcg_config(g, c)), log=print).build()
        m = fm.counts()
        out[k] = {"label": g["label"], "coverage": {x: cov[x] for x in ("original", "converted", "counts", "coverage_pct", "clean_pct", "ran")},
                  "map": m, "secs": round(time.time() - t0, 1)}
        print(k, json.dumps(out[k]["map"]), flush=True)
    HC.wj(os.path.join(c["cache"], "measure", "summary.json"), out)
    print("wrote", os.path.join(c["cache"], "measure", "summary.json"))
