# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only probe: run the pass-6 checks (Saud + P4 + P5 + P6 + P7_ALLOCA + P8 + P9) on chosen yellow rows of this
# engine's side map copy (the pass-5 copy) and print the result per row. Writes nothing.
#   P7_ALLOCA=1 py -3.12 -B probe_p9.py [0xADDR ...]   (no arguments: every row whose pass-5 failure is a P9 pattern)
import json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p9 as R9                  # noqa: E402  (imports only; main() is not run)

R5, OG, KEY, P9 = R9.R5, R9.OG, R9.KEY, R9.P9
P5ATT = os.path.join(R9.SIDEF, "pass5", "engine", "out", "p8_attempts_20261213_220024.jsonl")
PATTERNS = ("no compare bounds the index",)


def default_rows():
    out = []
    for l in open(P5ATT, encoding="utf-8"):
        d = json.loads(l)
        if d.get("pass_") == "final_state" and any(p in d.get("reason", "") for p in PATTERNS):
            out.append(d["addr"])
    return sorted(out)


def main():
    want = [int(x, 16) for x in (sys.argv[1:] or default_rows())]
    print("rows", len(want), "map sha", R9.sha(R9.SIDE))
    cx = OG.Ctx(KEY)
    R9.build_globals(cx)
    print("p9 rows / dataref", R9.install9(cx))
    geo = R5.Geo(cx)
    N, via, nven = R5.noret_fixpoint(cx, geo)
    print("noreturn", len(N), via)
    Y = [a for a in want if cx.R.get(a, {}).get("state") == "yellow"]
    ok, fail = R5.check_all(cx, Y, geo)
    for a in Y:
        if a in ok:
            r = ok[a]
            p9 = [dict(bctr="0x%08X" % j["bctr"], kind=j["p9"], n=j["n"], facts=j["p9_facts"], p8=j["p8"]) for j in r["jts"] if j.get("p9")]
            print("0x%08X OK   feats=%s argzx=%s out=%d unproven_callees=%s p9=%s" % (
                a, R9.feats_of(a, r), r.get("p9_argzx"), len(r["out"]),
                ["0x%08X" % t for t in r["out"] if t not in cx.green and t != a], json.dumps(p9)))
        else:
            print("0x%08X FAIL %s: %s" % (a, fail[a][0], fail[a][1][-260:]))
    print(json.dumps(P9.STATS, default=str))
    print("map sha after", R9.sha(R9.SIDE))


if __name__ == "__main__":
    main()
