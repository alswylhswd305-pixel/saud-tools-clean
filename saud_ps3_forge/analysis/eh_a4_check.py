# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only. Evidence for assumption A4 of eh_reach2/eh_reach3: the terminate / unexpected handler
# variables read by 0x00717050 (std::terminate) and 0x00717090 (std::unexpected) are never written by code, so the
# handler calls at 0x00717080 / 0x007170C0 always reach the initial (data) handler.
# Method: find the OPD(s) of the two functions -> their TOC; slot = TOC - 0x5B0C / - 0x5B08; var = u32(slot);
# list every TOC-like data word equal to var (other slots), every code word that loads such a slot through r2 with the
# matching TOC, and every store word in the 8 words after such a load that uses the loaded register as base.
# Usage: py -3.12 -I eh_a4_check.py <base dir>
import sys
base = sys.argv[1]
sys.path.insert(0, base + "/tools")
from fdis import Img
im = Img()
FUN = {0x00717050: 0xA4F4, 0x00717090: 0xA4F8}
segs = list(im.segs)
opd = {}
for va, end, off, fl in segs:
    if fl & 1:
        continue
    for q in range(va, end - 8, 4):
        c = im.u32(q)
        if c in FUN:
            opd.setdefault(c, []).append((q, im.u32(q + 4)))
print("OPD entries:", {"0x%08X" % k: [("0x%08X" % a, "toc 0x%08X" % t) for a, t in v] for k, v in opd.items()})
for f, d in FUN.items():
    tocs = {t for a, t in opd.get(f, [])}
    for toc in sorted(tocs):
        slot = (toc + d - 0x10000) & 0xFFFFFFFF
        var = im.u32(slot)
        init = im.u32(var) if var else None
        print("fn 0x%08X toc 0x%08X slot 0x%08X var 0x%08X initial value 0x%08X -> code 0x%08X" % (f, toc, slot, var, init, im.u32(init) if init else 0))
        slots = []
        for va, end, off, fl in segs:
            if fl & 1:
                continue
            for q in range(va, end, 4):
                if im.u32(q) == var:
                    slots.append(q)
        print("  data words equal to var:", ["0x%08X" % s for s in slots])
        # code loads of any such slot via any TOC value t: d16 = slot - t must fit and the load must use r2
        alltocs = sorted({t for v in opd.values() for a, t in v} | {0x0085DA08, 0x008400E8, 0x0084DA0C})
        hits = []
        for va, end, off, fl in segs:
            if not fl & 1:
                continue
            for p in range(va, end, 4):
                w = im.u32(p); op = w >> 26
                if op not in (32, 58) or (w >> 16) & 31 != 2:
                    continue
                dd = w & 0xFFFF
                if op == 58:
                    dd &= 0xFFFC
                if dd & 0x8000:
                    dd -= 0x10000
                for s in slots:
                    if s - dd in alltocs:
                        rt = (w >> 21) & 31
                        stores = []
                        for k in range(1, 9):
                            w2 = im.u32(p + 4 * k); o2 = w2 >> 26
                            if o2 in (36, 37, 38, 39, 44, 45, 62) and (w2 >> 16) & 31 == rt:
                                stores.append("0x%08X:%08X" % (p + 4 * k, w2))
                        hits.append(("0x%08X" % p, "slot 0x%08X" % s, "toc 0x%08X" % (s - dd), stores))
        print("  code loads of those slots:", len(hits))
        for h in hits:
            print("   ", h)
