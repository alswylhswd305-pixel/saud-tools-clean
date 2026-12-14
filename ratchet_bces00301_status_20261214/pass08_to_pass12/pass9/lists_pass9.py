# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): the before / after lists Saud asked for (read-only inputs; writes NEW text files, refuses to
# overwrite). Usage: py -3.12 -B -I lists_pass9.py <pass8 classification> <pass9 classification> <interior9 json> <out dir>
#   yellow_before_pass9.txt   rows not proven before pass 9 (pass-8 classification, proven_ready_green False)
#   yellow_after_pass9.txt    rows not proven and not interior_label after pass 9, with the reason
#   green_new_pass9.txt       rows that were yellow before pass 9 and are proven now (rule, eh_tier)
#   interior_label_pass9.txt  rows moved out of yellow as interior labels (kind, host, entry evidence)
import json, os, sys

C8, C9 = (json.load(open(p, encoding="utf-8"))["functions"] for p in sys.argv[1:3])
I9 = json.load(open(sys.argv[3], encoding="utf-8"))["rows"]
OUT = sys.argv[4]
K8 = {f["addr"]: f for f in C8}
K9 = {f["addr"]: f for f in C9}
assert set(K8) == set(K9), "row sets differ"


def proven(f):
    return bool(f.get("proven_ready_green"))


before = sorted(a for a, f in K8.items() if not proven(f))
inter = sorted(a for a, f in K9.items() if f.get("interior_label"))
after = sorted(a for a, f in K9.items() if not proven(f) and not f.get("interior_label"))
newg = sorted(a for a in before if proven(K9[a]))
assert set(before) == set(after) | set(inter) | set(newg), "before != after + interior + new green"
assert not (set(after) & set(inter)) and not (set(newg) & set(inter))
files = {
    "yellow_before_pass9.txt": ["%s  half %s" % (a, K8[a].get("half")) for a in before],
    "yellow_after_pass9.txt": ["%s  half %s  stage %s  reason: %s" % (a, K9[a].get("half"), (K9[a].get("blocker") or {}).get("stage"),
                                                                   (K9[a].get("blocker") or {}).get("reason")) for a in after],
    "green_new_pass9.txt": ["%s  half %s  rule %s  eh_tier %s" % (a, K9[a].get("half"), K9[a].get("p4_rule"), bool(K9[a].get("eh_tier"))) for a in newg],
    "interior_label_pass9.txt": ["%s  half %s  kind %s  host %s  host_eh_tier %s  entry_evidence %s" % (
        a, K9[a].get("half"), I9[a].get("kind"), I9[a].get("host"), bool(I9[a].get("host_eh_tier")),
        "+".join(I9[a].get("entry_evidence") or ["fde_range"])) for a in inter],
}
for n in files:
    assert not os.path.exists(os.path.join(OUT, n)), n
for n, lines in files.items():
    with open(os.path.join(OUT, n), "x", encoding="utf-8") as o:
        o.write("# %s: %d rows (Claude, pass 9, 2026-12-14)\n" % (n, len(lines)))
        o.write("\n".join(lines) + ("\n" if lines else ""))
print(json.dumps({n: len(l) for n, l in files.items()}))
