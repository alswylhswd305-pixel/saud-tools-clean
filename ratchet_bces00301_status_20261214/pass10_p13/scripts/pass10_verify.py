# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 10 (2026-12-14, Claude): independent checks of the pass-10 side map against the FINAL pass-9 map (read-only;
# prints JSON). Usage: py -B -I pass10_verify.py <tools dir> <pass9 final map> <pass10 final map> <pass10 interior json>
#  V1 every row that is not new green and not interior_label is byte-identical to the pass-9 row; no pass-9 green lost;
#     every pass-9 green row is byte-identical (zero regressions)
#  V2 every new green row was yellow in pass 9, carries side_p13 (new in pass 10) and a rule
#  V3 EH inheritance, re-derived from the ELF bytes (own reader): a new green row with a direct b/bl target outside its
#     body that is an EH-tier row must itself carry eh_tier (transitively through new rows)
#  V4 interior rows: the same set as pass 9, same kind / host / host_eh_tier; proven in the pass-10 interior run; no
#     direct bl / bcl word in an SHF_EXECINSTR section targets one of them (own section-table reader)
#  V5 P13_ILL0 rows: every listed word is 0x00000000 in the ELF bytes and lies in an exec section inside the row; every new
#     row with a direct b/bl target that is a P13 row (transitively) carries p13_ill0_dep_review
import collections, json, sys

sys.path.insert(0, sys.argv[1])
from fdis import Img  # noqa: E402

M9, M10 = ({r["addr"]: r for r in json.load(open(p, encoding="utf-8"))["rows"]} for p in sys.argv[2:4])
I10 = json.load(open(sys.argv[4], encoding="utf-8"))
img = Img()
b = bytes(img.d)


def w(p):
    for va, end, off, fl in img.segs:
        if va <= p < end:
            return int.from_bytes(img.d[off + p - va:off + p - va + 4], "big")
    return None


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


shoff = int.from_bytes(b[0x28:0x30], "big")
shentsize, shnum = int.from_bytes(b[0x3A:0x3C], "big"), int.from_bytes(b[0x3C:0x3E], "big")
SECS = []
for i in range(shnum):
    o = shoff + i * shentsize
    flags, addr, size = int.from_bytes(b[o + 8:o + 16], "big"), int.from_bytes(b[o + 16:o + 24], "big"), int.from_bytes(b[o + 32:o + 40], "big")
    if flags & 2 and size:
        SECS.append((addr, addr + size, bool(flags & 4)))


def exsec(p):
    for a_, e_, x_ in SECS:
        if a_ <= p < e_:
            return x_
    return None


assert set(M9) == set(M10), "row sets differ"
new = sorted(a for a, r in M10.items() if r["state"] == "green" and M9[a]["state"] != "green")
inter9 = sorted(a for a, r in M9.items() if r["state"] == "interior_label")
inter10 = sorted(a for a, r in M10.items() if r["state"] == "interior_label")
v1 = [a for a in M10 if a not in new and M10[a]["state"] != "interior_label" and json.dumps(M10[a], sort_keys=True) != json.dumps(M9[a], sort_keys=True)]
lost = [a for a, r in M9.items() if r["state"] == "green" and (M10[a]["state"] != "green" or json.dumps(M10[a], sort_keys=True) != json.dumps(r, sort_keys=True))]
v2 = [a for a in new if M9[a]["state"] != "yellow" or not M10[a].get("side_p13") or not M10[a].get("rule")]
KEYS = ("state", "interior_kind", "interior_host", "interior_host_eh_tier", "state_before")
v4_set = inter9 != inter10
v4_fields = [a for a in inter10 if a in M9 and any(M10[a].get(k) != M9[a].get(k) for k in KEYS)]
lim = {a: int(r.get("end_original") or r["end"], 16) for a, r in M10.items()}
eh = {a for a, r in M10.items() if r["state"] == "green" and r.get("eh_tier")}


def outs(a):
    A = int(a, 16); o = set()
    for p in range(A, lim[a], 4):
        x = w(p)
        op = x >> 26
        if op in (16, 18):
            t = ((s(x & 0x03FFFFFC, 26) if op == 18 else s(x & 0xFFFC, 16)) + (0 if x & 2 else p)) & 0xFFFFFFFF
            if not (A <= t < lim[a]) and "0x%08X" % t in M10:
                o.add("0x%08X" % t)
    return o


O = {a: outs(a) for a in new}
dep = set(); ch = True
while ch:
    ch = False
    for a in new:
        if a not in dep and any(t in eh or t in dep for t in O[a]):
            dep.add(a); ch = True
v3 = sorted(a for a in dep if not M10[a].get("eh_tier"))
v3_extra = sorted(a for a in new if M10[a].get("eh_tier") and a not in dep)
z = {a for a in new if M10[a].get("p13_ill0")}
v5_words = []
for a in sorted(z):
    for q in M10[a]["p13_ill0"]:
        p = int(q, 16)
        if w(p) != 0 or exsec(p) is not True or not (int(a, 16) <= p < lim[a]):
            v5_words.append(q)
zdep = set(); ch = True
while ch:
    ch = False
    for a in new:
        if a not in z and a not in zdep and any(t in z or t in zdep for t in O[a]):
            zdep.add(a); ch = True
v5_dep = sorted(a for a in zdep if not M10[a].get("p13_ill0_dep_review"))
called = collections.defaultdict(list)
for va, end, off, fl in img.segs:
    if not fl & 1:
        continue
    for j in range((end - va) // 4):
        x = int.from_bytes(img.d[off + 4 * j:off + 4 * j + 4], "big")
        if x >> 26 in (16, 18) and x & 1:
            p = va + 4 * j
            op = x >> 26
            called["0x%08X" % (((s(x & 0x03FFFFFC, 26) if op == 18 else s(x & 0xFFFC, 16)) + (0 if x & 2 else p)) & 0xFFFFFFFF)].append((p, exsec(p)))
code_called = {t for t, l in called.items() if any(x_ is not False for p, x_ in l)}
v4_bad = [a for a in inter10 if not I10["rows"].get(a, {}).get("proven") or a in code_called]
print(json.dumps(dict(new_green=new, interior_label_pass9=len(inter9), interior_label_pass10=len(inter10),
                      V1_other_rows_changed=v1[:20], V1_count=len(v1), pass9_green_changed_or_lost=lost[:20], regressions=len(lost),
                      V2_bad=v2, V3_eh_inheritance_missing=v3, V3_eh_tier_without_byte_dependence=v3_extra, eh_dependent_new=sorted(dep),
                      V4_interior_set_differs=v4_set, V4_interior_fields_differ=v4_fields, V4_bad=v4_bad,
                      V5_p13_rows=sorted(z), V5_word_not_zero_or_not_exec=v5_words, V5_p13_dependents=sorted(zdep), V5_dep_flag_missing=v5_dep,
                      sections=len(SECS),
                      ok=not (v1 or lost or v2 or v3 or v4_set or v4_fields or v4_bad or v5_words or v5_dep)), indent=1))
