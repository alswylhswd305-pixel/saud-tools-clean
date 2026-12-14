# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 8 (2026-12-14, Claude): labelled EH tier on the pass-7 map. Numbers against pass 7 and what-if W4 (read-only; prints JSON).
# Usage: py -3.12 -B -I pass8_numbers.py <pass7 classification> <P11 summary> <pass8 classification> <p11 attempts jsonl>
#                                        <interior_labels json> <W4 classification>
# Standard GREEN and EH-tier rows (eh_tier=True, proof_pass 8) are always counted apart.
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
        eh = sum(1 for f in S if f["proven_ready_green"] and f.get("eh_tier"))
        wi = sum(1 for f in S if f["proven_ready_green"] and str(f.get("proof_pass")).startswith("whatif_"))
        cls_std = sum(1 for f in S if f["level"] == "direct" or (f["proven_ready_green"] and not f.get("eh_tier")
                                                                 and not str(f.get("proof_pass")).startswith("whatif_")))
        out["all" if h == 0 else "half%d" % h] = dict(
            total=len(S), classified=cls, classified_pct=round(100.0 * cls / len(S), 2),
            classified_without_eh_tier=cls_std, classified_without_eh_tier_pct=round(100.0 * cls_std / len(S), 2),
            proven=pr, proven_pct=round(100.0 * pr / len(S), 2),
            proven_standard=pr - eh - wi, proven_standard_pct=round(100.0 * (pr - eh - wi) / len(S), 2),
            proven_eh_tier=eh, proven_eh_tier_pct=round(100.0 * eh / len(S), 2), proven_whatif=wi,
            proven_by_pass=dict(sorted(collections.Counter(str(f.get("proof_pass")) for f in S if f["proven_ready_green"]).items())),
            remaining=len(S) - cls)
    return out


C7, s, C8, attp, IL, CW = load(sys.argv[1]), load(sys.argv[2]), load(sys.argv[3]), sys.argv[4], load(sys.argv[5]), load(sys.argv[6])
F7, F8, FW = C7["functions"], C8["functions"], CW["functions"]
p7 = {f["addr"] for f in F7 if f["proven_ready_green"]}
p8 = {f["addr"] for f in F8 if f["proven_ready_green"]}
pw = {f["addr"] for f in FW if f["proven_ready_green"]}
e8 = {f["addr"] for f in F8 if f.get("eh_tier")}
eh7 = {f["addr"] for f in F7 if not f["proven_ready_green"] and "0x007147E0" in f["root_blockers"]}
F8d = {f["addr"]: f for f in F8}
F7d = {f["addr"]: f for f in F7}
fin = {}
with open(attp, encoding="utf-8") as f:
    for line in f:
        d = json.loads(line)
        if d.get("pass_") == "final_state":
            fin[d["addr"]] = (d["stage"], d["reason"])
eh_left = sorted(eh7 - p8)
lab = set(IL["listed"])
left = [f for f in F8 if not f["proven_ready_green"]]
left_not_label = [f for f in left if f["addr"] not in lab]
reason = collections.Counter()
for f in left_not_label:
    b = f.get("blocker") or {}
    reason[(b.get("stage") or "?") + ": " + str(b.get("reason") or "?")[:70]] += 1
res = dict(
    summary={k: s[k] for k in ("mode", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows", "by_final_rule",
                               "ehdead_rows", "depends_on_ehdead", "og_cascade_rows_dependence_checked_after_run", "eh_tier_via",
                               "new_rows_not_eh_dependent", "tagged_og_eh_tier", "regressions", "stuck_by_stage", "untouched")},
    pass7=prog(F7), pass8=prog(F8), w4=prog(FW),
    new_vs_pass7=len(p8 - p7), lost_vs_pass7=sorted(p7 - p8),
    new_rows_all_eh_tier=(p8 - p7) == e8, standard_rows_unchanged=all(F8d[a].get("proof_pass") == F7d[a].get("proof_pass") for a in p7),
    same_proven_set_as_w4=p8 == pw, same_rules_as_w4=all(F8d[a]["p4_rule"] == {f["addr"]: f for f in FW}[a]["p4_rule"] for a in p8 & pw),
    eh_tier_via_split=dict(collections.Counter(F8d[a].get("eh_tier_via") for a in e8)),
    eh_rooted_in_pass7=len(eh7), eh_rooted_now_proven=len(eh7 & p8), eh_rooted_still_yellow=len(eh_left),
    new_not_eh_rooted=sorted((p8 - p7) - eh7),
    interior_labels_proven=sorted(lab & p8), interior_labels_left=len(lab - p8),
    left_total=len(left), left_not_interior_label=len(left_not_label),
    left_not_label_by_half=dict(collections.Counter(f["half"] for f in left_not_label)),
    left_not_label_by_reason=dict(reason.most_common(20)),
    x0066BBC0=dict(proven=("0x0066BBC0" in p8), eh_tier=F8d["0x0066BBC0"].get("eh_tier"), rule=F8d["0x0066BBC0"]["p4_rule"],
                   final_state=fin.get("0x0066BBC0")),
    top_root_blockers=[(x["addr"], x["dependents"], " ".join(x["stage_reason"] or [])[:110]) for x in C8["top_root_blockers"][:12]])
print(json.dumps(res, indent=1))
