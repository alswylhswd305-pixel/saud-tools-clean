# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 7 (2026-12-13, Claude): numbers of the pass-7 run against pass 6 (read-only; prints JSON).
# Usage: py -3.12 -B -I pass7_numbers.py <pass6 classification> <P10 summary> <pass7 classification> <interior_labels json>
# The interior-label rows stay YELLOW in the map; they are counted here on their own (a boundary finding, not a proof).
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


C6, s, C7, IL = load(sys.argv[1]), load(sys.argv[2]), load(sys.argv[3]), load(sys.argv[4])
F6, F7 = C6["functions"], C7["functions"]
p6 = {f["addr"] for f in F6 if f["proven_ready_green"]}
p7 = {f["addr"] for f in F7 if f["proven_ready_green"]}
FF = {f["addr"]: f for f in F7}
roots6 = {x["addr"]: x["dependents"] for x in C6["top_root_blockers"]}
water = ["0x00371EE0", "0x004D7AA0", "0x004D9010", "0x004CED68", "0x004D6808", "0x004D8E88", "0x00494080", "0x006FD738", "0x006FDC70", "0x006FE358"]
lab = set(IL["listed"])
rem = [f for f in F7 if not f["proven_ready_green"]]
il_rem = [f for f in rem if f["addr"] in lab]
res = dict(
    summary={k: s[k] for k in ("mode", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows", "by_final_rule",
                               "p10_rows", "depends_on_p10", "og_cascade_rows_dependence_unknown", "regressions", "stuck_by_stage", "untouched")},
    p10_stats=s["p10_stats"],
    pass6=prog(F6), pass7=prog(F7), new_vs_pass6=len(p7 - p6), new_rows=sorted(p7 - p6), lost_vs_pass6=sorted(p6 - p7),
    p10_rows_pass6_dependents={a: roots6.get(a, 0) for a in s["p10_rows"]},
    water_still_proven=all(FF[a]["proven_ready_green"] for a in water),
    salem40_proven=sum(1 for f in F7 if f["salem_baseline"] and f["proven_ready_green"]),
    interior_labels=dict(listed=len(lab), split_yellows_listed=sum(1 for f in F7 if f["addr"] in lab),
                         remaining_split_yellows=len(rem), of_them_interior_labels=len(il_rem),
                         by_half={h: sum(1 for f in il_rem if f["half"] == h) for h in (1, 2)},
                         by_blocker_stage=dict(collections.Counter(f["blocker"]["stage"] for f in il_rem).most_common()),
                         by_blocker_reason=dict(collections.Counter(f["blocker"]["reason"].split(" at ")[0].split(" | ")[-1][:60] for f in il_rem).most_common(8)),
                         remaining_not_interior=len(rem) - len(il_rem)),
    top_root_blockers=[(x["addr"], x["dependents"], " ".join(x["stage_reason"])[:110]) for x in C7["top_root_blockers"][:12]])
print(json.dumps(res, indent=1))
