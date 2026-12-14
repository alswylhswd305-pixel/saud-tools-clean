# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 7 scouting probe (2026-12-13, Claude): read-only. Re-runs the pass-6 checks (Saud + P4..P9) on every yellow
# row of this engine's side map copy (= the pass-6 map) with the P5_UNION limits set from the environment, and
# prints which rows pass the per-row check and the union failure kinds. Writes nothing.
#   P10U_ROWS=3 P10U_BYTES=0x2000 P7_ALLOCA=1 P8_JTNV=1 P8_JTMULTI=1 P9_IDX=1 P9_ARGZX=1 P9_OPDREF=1 py -3.12 -B probe_p10u.py
import collections, json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p9 as R9                  # noqa: E402  (imports only; main() is not run)

R5, OG, KEY, P9 = R9.R5, R9.OG, R9.KEY, R9.P9
P5 = R5.P5
N = int(os.environ.get("P10U_ROWS", "3"))
B = int(os.environ.get("P10U_BYTES", "0x2000"), 16)


def main():
    P5.MAX_ROWS, P5.MAX_BYTES = N, B
    R5.Geo.after.__defaults__ = (N,)
    print("union limits rows", N, "bytes 0x%X" % B, "map sha", R9.sha(R9.SIDE))
    cx = OG.Ctx(KEY)
    R9.build_globals(cx)
    print("p9", R9.install9(cx))
    geo = R5.Geo(cx)
    Nr, via, nven = R5.noret_fixpoint(cx, geo)
    print("noreturn", len(Nr), via)
    Y = sorted(a for a, r in cx.R.items() if r["state"] == "yellow")
    ok, fail = R5.check_all(cx, Y, geo)
    un = {a: r for a, r in ok.items() if r.get("p5_union")}
    print("yellow", len(Y), "row check ok", len(ok), "of which union", len(un))
    for a in sorted(un):
        r = un[a]
        print("  0x%08X union %s end 0x%08X unproven_callees %d" % (a, ",".join("0x%08X" % c for c in r["p5_union"]), r["p5_body_end"],
                                                                     sum(1 for t in r["out"] if t not in cx.green and t != a)))
    k = collections.Counter(fail[a][0] + " " + fail[a][1].split(" at ")[0][:70] for a in fail)
    for x, n in k.most_common(14):
        print("  fail", n, x)
    print("union stats", json.dumps(P5.STATS, default=str)[:1500])
    print("ok rows", json.dumps(sorted("0x%08X" % a for a in ok)))
    print("map sha after", R9.sha(R9.SIDE))


if __name__ == "__main__":
    main()
