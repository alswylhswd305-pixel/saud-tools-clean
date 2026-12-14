# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 10 (2026-12-14, Claude): before / after lists (read-only inputs; writes NEW text files, refuses to overwrite).
# Usage: py -3.12 -B -I lists_pass10.py <pass9 classification> <pass10 classification> <out dir>
#   yellow_before_pass10.txt   rows still yellow after pass 9 (not proven, not interior_label), with the pass-9 reason
#   yellow_after_pass10.txt    rows still yellow after pass 10, with the reason
#   green_new_pass10.txt       rows yellow after pass 9 and proven now (rule, eh_tier)
#   interior_label_pass10.txt  interior-label count before / after (the rows themselves are listed in pass 9)
import json, os, sys

C9, C10 = (json.load(open(p, encoding="utf-8"))["functions"] for p in sys.argv[1:3])
OUT = sys.argv[3]
K9 = {f["addr"]: f for f in C9}
K10 = {f["addr"]: f for f in C10}
assert set(K9) == set(K10), "row sets differ"


def proven(f):
    return bool(f.get("proven_ready_green"))


def reason(f):
    b = f.get("blocker") or {}
    return "stage %s  reason: %s" % (b.get("stage"), b.get("reason"))


before = sorted(a for a, f in K9.items() if not proven(f) and not f.get("interior_label"))
after = sorted(a for a, f in K10.items() if not proven(f) and not f.get("interior_label"))
newg = sorted(a for a in before if proven(K10[a]))
lost = sorted(a for a, f in K9.items() if proven(f) and not proven(K10[a]))
i9 = sorted(a for a, f in K9.items() if f.get("interior_label"))
i10 = sorted(a for a, f in K10.items() if f.get("interior_label"))
assert not lost, "proven rows lost: %s" % lost[:5]
assert set(before) == set(after) | set(newg), "before != after + new green"
assert i9 == i10, "interior-label set changed"
files = {
    "yellow_before_pass10.txt": ["%s  half %s  %s" % (a, K9[a].get("half"), reason(K9[a])) for a in before],
    "yellow_after_pass10.txt": ["%s  half %s  %s" % (a, K10[a].get("half"), reason(K10[a])) for a in after],
    "green_new_pass10.txt": ["%s  half %s  rule %s  eh_tier %s  proof_pass %s" % (a, K10[a].get("half"), K10[a].get("p4_rule"), bool(K10[a].get("eh_tier")),
                                                                                K10[a].get("proof_pass")) for a in newg],
    "interior_label_pass10.txt": ["interior_label rows: pass 9 %d, pass 10 %d, same set: %s (list: pass9\\reports\\interior_label_pass9.txt)" % (
        len(i9), len(i10), i9 == i10)],
}
for n in files:
    assert not os.path.exists(os.path.join(OUT, n)), n
for n, lines in files.items():
    with open(os.path.join(OUT, n), "x", encoding="utf-8") as o:
        o.write("# %s: %d lines (Claude, pass 10, 2026-12-14)\n" % (n, len(lines)))
        o.write("\n".join(lines) + ("\n" if lines else ""))
print(json.dumps({n: len(l) for n, l in files.items()}))
