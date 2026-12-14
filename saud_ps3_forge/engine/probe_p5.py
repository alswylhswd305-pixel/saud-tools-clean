# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Probe the P5 rules on chosen addresses (read-only: builds the context, the no-return set and check_all verdicts;
# writes nothing).  Usage: python -B probe_p5.py 0xADDR ...   (--all: every yellow row, prints stage counts)
import collections, json, sys, time
sys.dont_write_bytecode = True
import run_p5 as R

t0 = time.time()
cx = R.OG.Ctx(R.KEY)
R.build_globals(cx)
geo = R.Geo(cx)
N, via, nven = R.noret_fixpoint(cx, geo)
print("noreturn", len(N), via, "veneers decoded", nven, "secs", round(time.time() - t0))
if "--all" in sys.argv:
    addrs = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
else:
    addrs = [int(x, 16) for x in sys.argv[1:] if not x.startswith("--")]
ok, fail = R.check_all(cx, addrs, geo)
S = R.gfp(cx, ok)
if "--all" in sys.argv:
    print("checked", len(addrs), "ok", len(ok), "in gfp", len(S), "union ok", sum(1 for a in ok if ok[a].get("p5_union")),
          "union in gfp", sum(1 for a in S if ok[a].get("p5_union")))
    print("fail stages", collections.Counter(v[0] for v in fail.values()))
    c = collections.Counter(v[0] + ": " + v[1][:60] for v in fail.values() if v[0] != "start_check")
    for k, n in c.most_common(12):
        print("  ", n, k)
    # root blockers: failing rows that ok-but-unproven rows (transitively) wait on
    imp = collections.Counter()
    for a in set(ok) - S:
        seen, todo, roots = set(), [a], set()
        while todo:
            x = todo.pop()
            for t in ok[x]["out"] if x in ok else []:
                if t in cx.green or t in S or t in seen:
                    continue
                seen.add(t)
                if t in ok:
                    todo.append(t)
                else:
                    roots.add(t)
        for r in roots:
            imp[r] += 1
    for r, n in imp.most_common(15):
        print("   root 0x%08X blocks %d  %s" % (r, n, fail.get(r, (cx.R.get(r, {}).get("state"), ""))))
else:
    for a in addrs:
        if a in ok:
            r = ok[a]
            ng = [("0x%08X" % t, cx.R[t]["state"] if t in cx.R else "?") for t in r["out"] if t not in cx.green and t not in S]
            print("0x%08X OK inS=%s words=%d union=%s fallnoret=%s noret=%d not-green: %s" % (
                a, a in S, r["words"], ["0x%08X" % c for c in r.get("p5_union", [])], ["0x%08X" % c for c in r.get("fallnoret", [])],
                len(r.get("noret_calls", [])), ng[:8]))
        else:
            print("0x%08X FAIL" % a, fail.get(a))
    for a in addrs:
        print("   inN 0x%08X %s" % (a, a in N))
print(json.dumps(R.P5.STATS))
