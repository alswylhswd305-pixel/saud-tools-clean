# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): independent checks of the pass-9 side map against the pass-8 map (read-only; prints JSON).
# Usage: py -3.12 -B -I pass9_verify.py <tools dir> <pass8 map> <pass9 map> <interior9 json>
#  V1 every row that is not new green / interior_label is byte-identical to the pass-8 row (no other change)
#  V2 every new green row was yellow in pass 8, carries side_p12 and a rule; no pass-8 green row was lost
#  V3 EH inheritance, re-derived from the ELF bytes (own reader): a new green row with a direct b/bl target outside its body that
#     is an EH-tier row (final map) must itself carry eh_tier (transitively through new rows)
#  V4 interior rows: state interior_label, proven in interior9, were yellow in pass 8; no direct bl / bcl word in an
#     SHF_EXECINSTR SECTION targets one of them (own section-table reader below, independent of cfg_p12.sections);
#     bl-shaped words in non-exec sections of an executable segment are DATA and are listed apart
import collections, json, struct, sys

sys.path.insert(0, sys.argv[1])
from fdis import Img  # noqa: E402

M8, M9 = ({r["addr"]: r for r in json.load(open(p, encoding="utf-8"))["rows"]} for p in sys.argv[2:4])
I9 = json.load(open(sys.argv[4], encoding="utf-8"))
img = Img()


def w(p):
    for va, end, off, fl in img.segs:
        if va <= p < end:
            return int.from_bytes(img.d[off + p - va:off + p - va + 4], "big")
    return None


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


new = sorted(a for a, r in M9.items() if r["state"] == "green" and M8[a]["state"] != "green")
inter = sorted(a for a, r in M9.items() if r["state"] == "interior_label")
v1 = [a for a in M9 if a not in new and a not in inter and json.dumps(M9[a], sort_keys=True) != json.dumps(M8[a], sort_keys=True)]
lost = [a for a, r in M8.items() if r["state"] == "green" and M9[a]["state"] != "green"]
v2 = [a for a in new if M8[a]["state"] != "yellow" or not M9[a].get("side_p12") or not M9[a].get("rule")]
lim = {a: int(r.get("end_original") or r["end"], 16) for a, r in M9.items()}
eh = {a for a, r in M9.items() if r["state"] == "green" and r.get("eh_tier")}


def outs(a):
    A = int(a, 16); o = set()
    for p in range(A, lim[a], 4):
        x = w(p)
        op = x >> 26
        if op in (16, 18):
            t = ((s(x & 0x03FFFFFC, 26) if op == 18 else s(x & 0xFFFC, 16)) + (0 if x & 2 else p)) & 0xFFFFFFFF
            if not (A <= t < lim[a]) and "0x%08X" % t in M9:
                o.add("0x%08X" % t)
    return o


O = {a: outs(a) for a in new}
dep = set()
ch = True
while ch:
    ch = False
    for a in new:
        if a not in dep and any(t in eh or t in dep for t in O[a]):
            dep.add(a); ch = True
v3 = sorted(a for a in dep if not M9[a].get("eh_tier"))
v3_extra = sorted(a for a in new if M9[a].get("eh_tier") and a not in dep)
b = bytes(img.d)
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
code_called = {t for t, l in called.items() if any(x_ is not False for p, x_ in l)}   # exec section or no section: counts
v4 = [a for a in inter if M8[a]["state"] != "yellow" or not I9["rows"][a]["proven"] or a in code_called]
data_bl = {a: ["0x%08X" % p for p, x_ in called[a]] for a in inter if a in called and a not in code_called}
print(json.dumps(dict(new_green=len(new), interior_label=len(inter), V1_other_rows_changed=v1[:20], V1_count=len(v1), lost_green=lost,
                      V2_bad=v2, V3_eh_inheritance_missing=v3, V3_eh_tier_without_byte_dependence=v3_extra, eh_dependent_new=len(dep),
                      V4_bad=v4, interior_bl_from_code=sorted(set(inter) & code_called), interior_bl_shaped_data_words=data_bl,
                      sections=len(SECS),
                      ok=not (v1 or lost or v2 or v3 or v4)), indent=1))
