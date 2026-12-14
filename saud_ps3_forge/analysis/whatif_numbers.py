# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# What-if EH-dead (2026-12-13, Claude): collect the numbers of the W1/W2/W3 runs against pass 3 (read-only; prints JSON).
# Usage: py -3.12 -I whatif_numbers.py <pass3 classification> W1=<summary>,<classification> W2=... W3=...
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
                                                       proven_by_pass=dict(collections.Counter(str(f.get("proof_pass")) for f in S if f["proven_ready_green"])),
                                                       inferred_only=sum(1 for f in S if f["level"] == "inferred" and not f["proven_ready_green"]),
                                                       remaining=len(S) - cls)
    return out


C3 = load(sys.argv[1])
F3 = C3["functions"]
p3 = {f["addr"] for f in F3 if f["proven_ready_green"]}
D = {f["addr"] for f in F3 if not f["proven_ready_green"] and "0x007147E0" in (f.get("root_blockers") or [])}
water = ["0x00371EE0", "0x004D7AA0", "0x004D9010", "0x004CED68", "0x004D6808", "0x004D8E88", "0x00494080", "0x006FD738", "0x006FDC70", "0x006FE358"]
res = dict(pass3=prog(F3), dependents_of_007147E0_in_pass3=len(D), runs={})
for arg in sys.argv[2:]:
    w, rest = arg.split("=", 1)
    sp, cp = rest.split(",")
    s, C = load(sp), load(cp)
    F = C["functions"]; FF = {f["addr"]: f for f in F}
    pw = {f["addr"] for f in F if f["proven_ready_green"]}
    stillD = [a for a in sorted(D) if not FF[a]["proven_ready_green"]]
    roots = collections.Counter(r for a in stillD for r in (FF[a].get("root_blockers") or []))
    res["runs"][w] = dict(
        summary={k: s[k] for k in ("mode", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows", "by_final_rule",
                                   "ehdead_rows", "alloca_rows", "depends_on_ehdead", "depends_on_alloca", "depends_on_both",
                                   "og_cascade_rows_dependence_unknown", "tagged_whatif", "regressions", "stuck_by_stage", "untouched")},
        rounds=[{k: r.get(k) for k in ("round", "p7_promoted", "chunks", "gained", "og_cascade", "secs")} for r in s["rounds"]],
        p7_stats=s["p7_stats"], progress=prog(F), new_vs_pass3=len(pw - p3), lost_vs_pass3=sorted(p3 - pw),
        dependents_proven=len(D) - len(stillD), dependents_still=len(stillD), still_dependents_roots=roots.most_common(10),
        water_still_proven=all(FF[a]["proven_ready_green"] for a in water),
        salem40_proven=sum(1 for f in F if f["salem_baseline"] and f["proven_ready_green"]),
        top_root_blockers=C["top_root_blockers"][:10])
print(json.dumps(res, indent=1))
