# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 6 (2026-12-13, Claude): numbers of the pass-6 run against pass 5 (read-only; prints JSON).
# Usage: py -3.12 -B -I pass6_numbers.py <pass5 classification> <P9 summary> <pass6 classification>
import collections, json, sys


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def prog(F):
    out = {}
    for h in (1, 2, 0):
        S = [f for f in F if h == 0 or f["half"] == h]
        cls = sum(1 for f in S if f["level"] == "direct" or f["proven_ready_green"])
        pr = sum(f["proven_ready_green"] for f in S)
        out["all" if h == 0 else "half%d" % h] = dict(total=len(S), classified=cls, classified_pct=round(100.0 * cls / len(S), 2),
                                                       proven=pr, proven_pct=round(100.0 * pr / len(S), 2),
                                                       proven_by_pass=dict(sorted(collections.Counter(str(f.get("proof_pass")) for f in S if f["proven_ready_green"]).items())),
                                                       inferred_only=sum(1 for f in S if f["level"] == "inferred" and not f["proven_ready_green"]),
                                                       remaining=len(S) - cls)
    return out


C4, s, C5 = load(sys.argv[1]), load(sys.argv[2]), load(sys.argv[3])
F4, F5 = C4["functions"], C5["functions"]
p4 = {f["addr"] for f in F4 if f["proven_ready_green"]}
p5 = {f["addr"] for f in F5 if f["proven_ready_green"]}
FF = {f["addr"]: f for f in F5}
roots4 = {x["addr"]: x["dependents"] for x in C4["top_root_blockers"]}
water = ["0x00371EE0", "0x004D7AA0", "0x004D9010", "0x004CED68", "0x004D6808", "0x004D8E88", "0x00494080", "0x006FD738", "0x006FDC70", "0x006FE358"]
res = dict(
    summary={k: s[k] for k in ("mode", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows", "by_final_rule",
                               "p9_rows", "depends_on_p9", "og_cascade_rows_dependence_unknown", "regressions", "stuck_by_stage", "untouched")},
    p9_stats={k: v for k, v in s["p9_stats"].items() if k not in ("jt9_fail", "post_fail")}, p9_fail_kinds=s["p9_stats"]["jt9_fail"], p9_post_fail=s["p9_stats"]["post_fail"],
    pass5=prog(F4), pass6=prog(F5), new_vs_pass5=len(p5 - p4), lost_vs_pass5=sorted(p4 - p5),
    p9_rows_pass5_dependents={a: roots4.get(a, 0) for a in s["p9_rows"]},
    water_still_proven=all(FF[a]["proven_ready_green"] for a in water),
    salem40_proven=sum(1 for f in F5 if f["salem_baseline"] and f["proven_ready_green"]),
    top_root_blockers=[(x["addr"], x["dependents"], " ".join(x["stage_reason"])[:110]) for x in C5["top_root_blockers"][:12]])
print(json.dumps(res, indent=1))
