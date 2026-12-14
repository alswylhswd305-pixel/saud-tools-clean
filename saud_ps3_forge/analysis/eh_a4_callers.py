# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only. Who can call std::set_terminate 0x007170E8 / std::set_unexpected 0x00717160?
# Direct b/bl/bc to the entry, data words equal to the entry (OPD descriptors or function pointers), and TOC veneer rows
# of the pass-3 side map whose name targets the entry; then the same for every veneer / OPD found (one more hop).
# Usage: py -3.12 -I eh_a4_callers.py <base dir>
import json, sys
base = sys.argv[1]
sys.path.insert(0, base + "/tools")
from fdis import Img
im = Img()
rows = json.load(open(base + "/pass3/engine/og/BCES00301_c7ac8b/funcmap_result_SIDE.json", encoding="utf-8"))["rows"]
ven = {}
for r in rows:
    n = r.get("name") or ""
    if n.startswith("toc_veneer_to_"):
        ven.setdefault(int(n[len("toc_veneer_to_"):], 16), []).append(int(r["addr"], 16))


def refs(t):
    out = []
    for va, end, off, fl in im.segs:
        for q in range(va, end, 4):
            w = im.u32(q)
            if fl & 1:
                op = w >> 26
                if op == 18 and not w & 2:
                    d = w & 0x03FFFFFC
                    if d & 0x02000000: d -= 0x04000000
                    if (q + d) & 0xFFFFFFFF == t: out.append(("code_b%s" % ("l" if w & 1 else ""), "0x%08X" % q))
                elif op == 16 and not w & 2:
                    d = w & 0xFFFC
                    if d & 0x8000: d -= 0x10000
                    if (q + d) & 0xFFFFFFFF == t: out.append(("code_bc", "0x%08X" % q))
            elif w == t:
                out.append(("data_word", "0x%08X" % q))
    for v in ven.get(t, []):
        out.append(("toc_veneer_row", "0x%08X" % v))
    return out


for name, t in (("set_terminate", 0x007170E8), ("set_unexpected", 0x00717160)):
    r1 = refs(t)
    print(name, "0x%08X" % t, "references:", r1)
    for kind, a in r1:
        if kind in ("data_word", "toc_veneer_row"):
            print("   hop 2 for", kind, a, refs(int(a, 16)))
