# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only probe: run the pass-3 checks (Saud + P4 + P5 + P6) on chosen yellow rows of the pass-3 side map copy and
# print the result per row. Writes nothing.   py -3.12 -B probe_p6.py [0xADDR ...]   (default: the pass-3 target rows)
import json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p6 as R6                  # noqa: E402  (imports only; main() is not run)

R5, OG, KEY, P6 = R6.R5, R6.OG, R6.KEY, R6.P6
DEFAULT = ["0x00317974", "0x005D2D80", "0x0063F5C0", "0x0063F6D8", "0x007156F0", "0x00712000", "0x0070F5A0", "0x0066BBC0",
           "0x00409CF0", "0x004C1B18", "0x003E9898", "0x006327C4", "0x00634194", "0x00662A00", "0x005C7E34", "0x00638940",
           "0x00708E08", "0x007124E8", "0x00583270", "0x006810E0", "0x006847E4"]


def main():
    want = [int(x, 16) for x in (sys.argv[1:] or DEFAULT)]
    cx = OG.Ctx(KEY)
    R6.build_globals(cx)
    geo = R5.Geo(cx)
    N, via, nven = R5.noret_fixpoint(cx, geo)
    print("noreturn", len(N), via)
    if "--sc" in sys.argv:
        pass
    att = {}
    p2 = os.path.join(os.path.dirname(os.path.dirname(HERE)), "pass2", "engine", "out", "p5_attempts_20261213_190105.jsonl")
    for l in open(p2, encoding="utf-8"):
        x = json.loads(l)
        if x.get("pass_") == "final_state":
            att[int(x["addr"], 16)] = x
    if not sys.argv[1:]:
        want += sorted(a for a, x in att.items() if x["stage"] == "cfg_reader1" and x["reason"].startswith("sc without"))
    Y = [a for a in want if cx.R.get(a, {}).get("state") == "yellow"]
    ok, fail = R5.check_all(cx, Y, geo)
    for a in Y:
        if a in ok:
            r = ok[a]
            print("0x%08X OK   feats=%s out=%d unproven_callees=%d scflow=%s jtsym=%s" % (
                a, R6.feats_of(a, r), len(r["out"]), sum(1 for t in r["out"] if t not in cx.green and t != a), r.get("p6_scflow"),
                [(hex(j["bctr"]), j["n"], j["p6_toc2"]) for j in r["jts"] if j.get("p6")]))
        else:
            print("0x%08X FAIL %s: %s" % (a, fail[a][0], fail[a][1][:300]))
    print(json.dumps(P6.STATS, indent=0, default=str)[:3000])


if __name__ == "__main__":
    main()
