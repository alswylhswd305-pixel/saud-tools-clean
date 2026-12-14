# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only probe: run the pass-5 checks (Saud + P4 + P5 + P6 + P7_ALLOCA + P8) on chosen yellow rows of this
# engine's side map copy (the pass-4 copy) and print the result per row. Writes nothing.
#   P7_ALLOCA=1 py -3.12 -B probe_p8.py [0xADDR ...]   (no arguments: every row whose pass-4 failure is a P8 pattern)
import json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p8 as R8                  # noqa: E402  (imports only; main() is not run)

R5, OG, KEY, P8 = R8.R5, R8.OG, R8.KEY, R8.P8
P4ATT = os.path.join(R8.SIDEF, "pass4", "engine", "out", "p7_attempts_PASS4_20261213_212852.jsonl")
PATTERNS = ("jts: no TOC-loaded table base in CTR", "a branch lands inside the jump-table sequence")


def default_rows():
    out = []
    for l in open(P4ATT, encoding="utf-8"):
        d = json.loads(l)
        if d.get("pass_") == "final_state" and any(p in d.get("reason", "") for p in PATTERNS):
            out.append(d["addr"])
    return sorted(out)


def main():
    want = [int(x, 16) for x in (sys.argv[1:] or default_rows())]
    print("rows", len(want), "map sha", R8.sha(R8.SIDE))
    cx = OG.Ctx(KEY)
    R8.build_globals(cx)
    geo = R5.Geo(cx)
    N, via, nven = R5.noret_fixpoint(cx, geo)
    print("noreturn", len(N), via)
    Y = [a for a in want if cx.R.get(a, {}).get("state") == "yellow"]
    ok, fail = R5.check_all(cx, Y, geo)
    for a in Y:
        if a in ok:
            r = ok[a]
            p8 = [dict(bctr="0x%08X" % j["bctr"], kind=j["p8"], n=j["n"], paths=len(j["p8_paths"]), bounds=j["p8_bounds"],
                       seeds=j["p8_seeds"], toc2=j.get("p6_toc2")) for j in r["jts"] if j.get("p8")]
            print("0x%08X OK   feats=%s out=%d unproven_callees=%s p8=%s" % (
                a, R8.feats_of(a, r), len(r["out"]), ["0x%08X" % t for t in r["out"] if t not in cx.green and t != a], json.dumps(p8)))
        else:
            print("0x%08X FAIL %s: %s" % (a, fail[a][0], fail[a][1][-300:]))
    print(json.dumps(P8.STATS, default=str))
    print("map sha after", R8.sha(R8.SIDE))


if __name__ == "__main__":
    main()
