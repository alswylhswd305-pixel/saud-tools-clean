# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): numbers against pass 8 (read-only; prints JSON).
# Usage: py -3.12 -B -I pass9_numbers.py <pass8 classification> <P12 summary> <pass9 classification> <apply_interior9 summary>
#                                        <pass9 side map>
# Standard GREEN, EH-tier GREEN and interior_label are always counted apart; unresolved = still yellow.
import collections, json, sys


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def prog(F):
    out = {}
    for h in (1, 2, 0):
        S = [f for f in F if h == 0 or f["half"] == h]
        n = len(S)
        pr = sum(f["proven_ready_green"] for f in S)
        eh = sum(1 for f in S if f["proven_ready_green"] and f.get("eh_tier"))
        il = sum(1 for f in S if f.get("interior_label") and not f["proven_ready_green"])
        cls = sum(1 for f in S if f["level"] == "direct" or f["proven_ready_green"])
        pc = lambda x: round(100.0 * x / n, 2)
        out["all" if h == 0 else "half%d" % h] = dict(
            total=n, proven=pr, proven_pct=pc(pr), proven_standard=pr - eh, proven_standard_pct=pc(pr - eh),
            proven_eh_tier=eh, proven_eh_tier_pct=pc(eh), interior_label=il, interior_label_pct=pc(il),
            unresolved=n - pr - il, unresolved_pct=pc(n - pr - il), classified=cls, classified_pct=pc(cls),
            proven_by_pass=dict(sorted(collections.Counter(str(f.get("proof_pass")) for f in S if f["proven_ready_green"]).items())))
    return out


C8, s, C9, ap, mp = load(sys.argv[1]), load(sys.argv[2]), load(sys.argv[3]), load(sys.argv[4]), load(sys.argv[5])
F8, F9 = {f["addr"]: f for f in C8["functions"]}, {f["addr"]: f for f in C9["functions"]}
p8 = {a for a, f in F8.items() if f["proven_ready_green"]}
p9 = {a for a, f in F9.items() if f["proven_ready_green"]}
il9 = {a for a, f in F9.items() if f.get("interior_label")}
R = {r["addr"]: r for r in mp["rows"]}
new = sorted(p9 - p8)
flags = collections.Counter(k for a in new for k in R[a] if k.endswith("_review") and R[a][k])
left = sorted(a for a in F9 if a not in p9 and a not in il9)
res = dict(
    engine={k: s[k] for k in ("mode", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows", "by_final_rule",
                              "eh_tier_inherited", "untrusted_dependent", "tagged_og", "regressions", "untouched")},
    untrusted_reproven=s["untrusted_reproven"],
    pass8=prog(list(F8.values())), pass9=prog(list(F9.values())),
    new_green_vs_pass8=len(new), lost_vs_pass8=sorted(p8 - p9),
    pass8_rows_unchanged=all(F9[a].get("proof_pass") == F8[a].get("proof_pass") and F9[a].get("p4_rule") == F8[a].get("p4_rule")
                             and bool(F9[a].get("eh_tier")) == bool(F8[a].get("eh_tier")) for a in p8),
    new_green=[dict(addr=a, rule=F9[a]["p4_rule"], proof_pass=F9[a]["proof_pass"], eh_tier=bool(F9[a].get("eh_tier")), half=F9[a]["half"])
               for a in new],
    new_green_eh_tier=sorted(a for a in new if F9[a].get("eh_tier")),
    review_flags_on_new_rows=dict(flags),
    interior=dict(count=len(il9), by_kind=dict(collections.Counter(F9[a].get("interior_kind") for a in il9)),
                  by_half=dict(collections.Counter(F9[a]["half"] for a in il9)),
                  host_eh_tier=sorted(a for a in il9 if F9[a].get("interior_host_eh_tier")),
                  applied_summary={k: ap[k] for k in ("applied", "states_before", "states_after", "by_kind", "map_sha256_before", "map_sha256_after", "backup")}),
    still_yellow=[dict(addr=a, half=F9[a]["half"], stage=(F9[a].get("blocker") or {}).get("stage"),
                       reason=(F9[a].get("blocker") or {}).get("reason")) for a in left],
    still_yellow_by_stage=dict(collections.Counter((F9[a].get("blocker") or {}).get("stage") for a in left)),
    top_root_blockers=[(x["addr"], x["dependents"], " ".join(x["stage_reason"] or [])[:110]) for x in C9["top_root_blockers"][:12]])
print(json.dumps(res, indent=1))
