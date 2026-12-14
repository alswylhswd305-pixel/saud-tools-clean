# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Collect every number for the pass-3 report from the output files (read-only; prints JSON, writes nothing).
# Usage: py -3.12 -I report_numbers.py <P6_SUMMARY json> <pass3 classification json> <pass2 classification json>
import collections, json, sys


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def per_half(F):
    out = {}
    for h in (1, 2, 0):
        S = [f for f in F if h == 0 or f["half"] == h]
        cls = sum(1 for f in S if f["level"] == "direct" or f["proven_ready_green"])
        pr = sum(f["proven_ready_green"] for f in S)
        out["all" if h == 0 else "half%d" % h] = dict(
            total=len(S), classified=cls, classified_pct=round(100.0 * cls / len(S), 2),
            proven=pr, proven_pct=round(100.0 * pr / len(S), 2),
            proven_by_pass=dict(collections.Counter(str(f.get("proof_pass")) for f in S if f["proven_ready_green"])),
            inferred_only=sum(1 for f in S if f["level"] == "inferred" and not f["proven_ready_green"]),
            remaining=len(S) - cls,
            proven_no_category=sum(1 for f in S if f["proven_ready_green"] and f["level"] == "none"),
            salem40_proven=sum(1 for f in S if f["salem_baseline"] and f["proven_ready_green"]))
    return out


s = load(sys.argv[1])
C3 = load(sys.argv[2])
c3 = C3["functions"]
c2 = load(sys.argv[3])["functions"]
p2 = {f["addr"] for f in c2 if f["proven_ready_green"]}
p3 = {f["addr"] for f in c3 if f["proven_ready_green"]}
water = ["0x00371EE0", "0x004D7AA0", "0x004D9010", "0x004CED68", "0x004D6808", "0x004D8E88", "0x00494080", "0x006FD738", "0x006FDC70", "0x006FE358"]
F3 = {f["addr"]: f for f in c3}
res = dict(
    summary={k: s[k] for k in ("completed", "secs", "stop_reason", "start", "final", "delta_green", "by_final_rule", "regressions", "stuck_by_stage", "untouched")},
    rounds=[{k: r.get(k) for k in ("round", "p6_promoted", "chunks", "gained", "noreturn", "noreturn_via", "og_cascade", "p6_by_rule", "secs")} for r in s["rounds"]],
    p6_stats=s["p6_stats"],
    progress_pass3=per_half(c3), progress_pass2=per_half(c2),
    lost_since_pass2=sorted(p2 - p3), new_in_pass3=len(p3 - p2),
    new_in_pass3_list=sorted(p3 - p2),
    water_still_proven=all(F3[a]["proven_ready_green"] for a in water),
    salem40_proven=sum(1 for f in c3 if f["salem_baseline"] and f["proven_ready_green"]),
    new_by_rule=dict(collections.Counter(F3[a]["p4_rule"] for a in p3 - p2)),
    top_root_blockers=C3["top_root_blockers"][:12])
print(json.dumps(res, indent=1))
