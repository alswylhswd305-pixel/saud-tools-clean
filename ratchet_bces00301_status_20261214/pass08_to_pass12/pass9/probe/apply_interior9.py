# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): apply the interior-label proofs of interior9.py to the pass-9 side map (our own copy).
# Owner approval (2026-12-14): interior labels may leave the yellow list ONLY when each is proven to be inside another
# function (not a real entry); separate "interior_label" count; before / after lists kept.
# Usage: py -3.12 -B -I apply_interior9.py <side map json> <interior9 json> <out summary json>
#  - refuses unless the map's SHA-256 equals the one interior9 proved on (nothing changed in between)
#  - backs the map up first (snapshots/before_interior9_<stamp>.json, refuses to overwrite), then changes ONLY the proven
#    rows: state yellow -> interior_label, plus the proof fields; every other row stays byte-identical (checked)
import collections, hashlib, json, os, shutil, sys, time

MAPP, PROOF, OUTP = sys.argv[1:4]
assert not os.path.exists(OUTP), "refusing to overwrite " + OUTP


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest().upper()


pr = json.load(open(PROOF, encoding="utf-8"))
s0 = sha(MAPP)
assert os.path.abspath(pr["inputs"]["map"]) == os.path.abspath(MAPP), (pr["inputs"]["map"], MAPP)
assert pr["inputs"]["map_sha256"] == s0, "map changed after the proof was made"
stamp = time.strftime("%Y%m%d_%H%M%S")
snapd = os.path.join(os.path.dirname(MAPP), "snapshots")
os.makedirs(snapd, exist_ok=True)
BK = os.path.join(snapd, "before_interior9_%s.json" % stamp)
assert not os.path.exists(BK)
shutil.copy2(MAPP, BK)
assert sha(BK) == s0
d = json.load(open(MAPP, encoding="utf-8"))
before_cnt = collections.Counter(r["state"] for r in d["rows"])
before_yellow = sorted(r["addr"] for r in d["rows"] if r["state"] == "yellow")
assert before_yellow == pr["yellow_list_before"], "yellow list differs from the proof's list"
keep = {r["addr"]: json.dumps(r, sort_keys=True) for r in d["rows"]}
P = set(pr["interior_list"])
ts = time.strftime("%Y-%m-%d %H:%M:%S")
n = 0
for r in d["rows"]:
    if r["addr"] not in P:
        continue
    rec = pr["rows"][r["addr"]]
    assert r["state"] == "yellow" and rec["proven"], r["addr"]
    r.update(state="interior_label", state_before="yellow", interior_kind=rec["kind"], interior_host=rec["host"],
             interior_host_rule=rec.get("host_rule"), interior_host_eh_tier=bool(rec.get("host_eh_tier")),
             interior_proof={k: v for k, v in rec.items() if k not in ("proven",)},
             why=("INTERIOR LABEL 2026-12-14 Claude pass 9 (%s inside 0x%s; interior9 K/J checks, see interior_proof) - not a function "
                  "entry: moved out of the yellow list with Saud's approval of 2026-12-14; counted apart as interior_label; "
                  "needs Saud review before merge") % (rec["kind"], rec["host"][2:]) + (" | host is an EH-tier row" if rec.get("host_eh_tier") else ""),
             side_p12_interior=True, side_ts=ts)
    n += 1
tmp = MAPP + ".tmp"
json.dump(d, open(tmp, "w", encoding="utf-8"))
os.replace(tmp, MAPP)
d2 = json.load(open(MAPP, encoding="utf-8"))
changed = [r["addr"] for r in d2["rows"] if json.dumps(r, sort_keys=True) != keep[r["addr"]]]
assert sorted(changed) == sorted(P), "rows other than the proven ones changed"
after_cnt = collections.Counter(r["state"] for r in d2["rows"])
after_yellow = sorted(r["addr"] for r in d2["rows"] if r["state"] == "yellow")
out = dict(created=ts + " Asia/Kuwait", tool="pass9/probe/apply_interior9.py (Claude)", map=MAPP, map_sha256_before=s0, map_sha256_after=sha(MAPP),
           backup=BK, backup_sha256=sha(BK), proof=PROOF, proof_sha256=sha(PROOF), applied=n,
           states_before=dict(before_cnt), states_after=dict(after_cnt),
           interior_label_count=after_cnt.get("interior_label", 0),
           interior_label_with_eh_tier_host=sorted(a for a in P if pr["rows"][a].get("host_eh_tier")),
           by_kind=dict(collections.Counter(pr["rows"][a]["kind"] for a in P)),
           yellow_list_before=before_yellow, yellow_list_after=after_yellow, interior_list=sorted(P),
           only_proven_rows_changed=True)
json.dump(out, open(OUTP, "x"), indent=1)
print(json.dumps({k: out[k] for k in ("applied", "states_before", "states_after", "by_kind", "map_sha256_after")}))
