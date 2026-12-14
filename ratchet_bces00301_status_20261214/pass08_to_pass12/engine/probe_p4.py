# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Probe the P4 rules on chosen yellow addresses (read-only: builds the context, prints check_all verdicts, writes nothing).
import json, sys, time
sys.dont_write_bytecode = True
import run_p4 as R

addrs = [int(x, 16) for x in sys.argv[1:]]
cx = R.OG.Ctx(R.KEY)
print("globals", R.build_globals(cx))
allstarts = sorted(int(r["addr"], 16) for r in cx.d["rows"])
ok, fail = R.check_all(cx, addrs, allstarts)
for a in addrs:
    if a in ok:
        r = ok[a]
        print("0x%08X OK words=%d out=%d cases=%d p4=%s ext=%s" % (a, r["words"], len(r["out"]), r["cases"], r.get("p4"), r.get("p4_body_end")))
        for j in r["jts"]:
            print("   table bctr=0x%08X n=%d distinct=%d p4=%s land=%s src=%s" % (j["bctr"], j["n"], len(set(j["targets"])), j.get("p4"),
                  ("0x%08X" % j["ng_land"]) if j.get("ng_land") else None, ("0x%08X" % j["ng_src"]) if j.get("ng_src") else None))
        ng = [("0x%08X" % t, cx.R[t]["state"] if t in cx.R else "?") for t in r["out"] if t not in cx.green]
        print("   not-green callees:", ng)
    else:
        print("0x%08X FAIL" % a, fail.get(a))
print(json.dumps(R.P4.STATS))
