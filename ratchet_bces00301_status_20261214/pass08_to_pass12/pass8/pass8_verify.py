# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 8 (2026-12-14, Claude): independent check of the pass-8 side map against the pass-7 map and the what-if W4 map.
# Read-only; prints JSON. Usage: py -3.12 -B -I pass8_verify.py <pass7 map> <pass8 map> <W4 map>
import collections, hashlib, json, re, sys


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()


def rows(p):
    with open(p, encoding="utf-8") as f:
        return {r["addr"]: r for r in json.load(f)["rows"]}


P7, P8, W4 = sys.argv[1:4]
s0 = {k: sha(p) for k, p in (("pass7", P7), ("w4", W4))}
R7, R8, RW = rows(P7), rows(P8), rows(W4)
new8 = sorted(a for a, r in R8.items() if r["state"] == "green" and R7[a]["state"] != "green")
neww = sorted(a for a, r in RW.items() if r["state"] == "green" and R7[a]["state"] != "green")
changed_not_new = [a for a in R8 if a not in set(new8) and json.dumps(R8[a], sort_keys=True) != json.dumps(R7[a], sort_keys=True)]
bad_label = [a for a in new8 if not (R8[a].get("eh_tier") is True and R8[a].get("side_p11") is True
                                     and R8[a].get("eh_tier_via") in ("ehdead_edge", "callee", "og_cascade")
                                     and "whatif_run" not in R8[a] and "side_w4" not in R8[a]
                                     and str(R8[a].get("why", "")).startswith("SIDE GREEN EH-TIER 2026-12-14 Claude pass 8"))]
tier = {a for a in new8 if R8[a].get("eh_tier")}
og = [a for a in new8 if R8[a].get("eh_tier_via") == "og_cascade"]
og_check = {}
for a in og:
    outs = sorted(set("0x%08X" % int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]{8}", str(R8[a].get("evidence", "")))) - {a})
    og_check[a] = dict(rule=R8[a].get("rule"), evidence=str(R8[a].get("evidence"))[:160], targets=outs,
                       every_target_is_eh_tier=bool(outs) and all(t in tier for t in outs))
rule_diff = [a for a in new8 if a in RW and RW[a].get("rule") != R8[a].get("rule")]
s1 = {k: sha(p) for k, p in (("pass7", P7), ("w4", W4))}
print(json.dumps(dict(
    pass7_green=sum(r["state"] == "green" for r in R7.values()), pass8_green=sum(r["state"] == "green" for r in R8.values()),
    pass8_states=dict(collections.Counter(r["state"] for r in R8.values())),
    new_rows=len(new8), new_rows_w4=len(neww), same_new_set_as_w4=new8 == neww, rule_differs_from_w4=rule_diff[:20],
    lost_green=[a for a, r in R7.items() if r["state"] == "green" and R8[a]["state"] != "green"],
    rows_changed_that_are_not_new=len(changed_not_new), changed_examples=changed_not_new[:10],
    new_rows_badly_labelled=bad_label[:20], new_rows_bad_label_count=len(bad_label),
    eh_tier_via=dict(collections.Counter(R8[a].get("eh_tier_via") for a in new8)),
    og_cascade_rows=og_check, pass7_and_w4_maps_unchanged=s0 == s1, sha=s1, pass8_map_sha=sha(P8)), indent=1))
