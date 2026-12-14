# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only probe: run the P7 what-if checks (Saud + P4 + P5 + P6 + P7, mode from env P7_EHDEAD / P7_ALLOCA) on chosen
# yellow rows of this engine's side map copy and print the result per row. Writes nothing.
#   py -3.12 -B probe_p7.py [0xADDR ...]
import json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p7 as R7                  # noqa: E402  (imports only; main() is not run)

R5, OG, KEY, P7 = R7.R5, R7.OG, R7.KEY, R7.P7
DEFAULT = ["0x007147E0", "0x00714C20", "0x00714E60", "0x007150A8", "0x007124E8", "0x00712C40", "0x007146C8", "0x00714AE0", "0x00713F48"]


def main():
    want = [int(x, 16) for x in (sys.argv[1:] or DEFAULT)]
    print("mode", R7.MODE, "map sha", R7.sha(R7.SIDE))
    cx = OG.Ctx(KEY)
    R7.build_globals(cx)
    geo = R5.Geo(cx)
    N, via, nven = R5.noret_fixpoint(cx, geo)
    print("noreturn", len(N), via)
    Y = [a for a in want if cx.R.get(a, {}).get("state") == "yellow"]
    ok, fail = R5.check_all(cx, Y, geo)
    for a in Y:
        if a in ok:
            r = ok[a]
            print("0x%08X OK   feats=%s out=%d unproven_callees=%s ehdead=%s alloca=%s" % (
                a, R7.feats_of(a, r), len(r["out"]), ["0x%08X" % t for t in r["out"] if t not in cx.green and t != a],
                json.dumps(r.get("p7_ehdead")), r.get("p7_alloca")))
        else:
            print("0x%08X FAIL %s: %s" % (a, fail[a][0], fail[a][1][:300]))
    print(json.dumps(P7.STATS, default=str))
    print("map sha after", R7.sha(R7.SIDE))


if __name__ == "__main__":
    main()
