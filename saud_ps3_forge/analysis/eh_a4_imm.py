# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only. Computed-address check for the OPDs of set_terminate / set_unexpected:
# every code word addi/addic/ori/lwz/ld with low half 0x80D8 or 0x80E0, with the lis (addis rX,0,hi) in the 8 words before.
# Usage: py -3.12 -I eh_a4_imm.py <base dir>
import sys
sys.path.insert(0, sys.argv[1] + "/tools")
from fdis import Img
im = Img()
for name, t in (("set_terminate OPD", 0x008380D8), ("set_unexpected OPD", 0x008380E0)):
    lo = t & 0xFFFF; hi = ((t - (lo - 0x10000 if lo & 0x8000 else lo)) >> 16) & 0xFFFF; hi_or = t >> 16
    hits = []
    for va, end, off, fl in im.segs:
        if not fl & 1: continue
        for q in range(va, end, 4):
            w = im.u32(q); op = w >> 26
            if w & 0xFFFF != lo or op not in (14, 12, 24, 32, 58): continue
            ra = (w >> 16) & 31
            for k in range(1, 9):
                w2 = im.u32(q - 4 * k)
                if w2 >> 26 == 15 and (w2 >> 16) & 31 == 0 and (w2 >> 21) & 31 == ra and w2 & 0xFFFF == (hi_or if op == 24 else hi):
                    hits.append("0x%08X" % q)
    print(name, "0x%08X" % t, "lis+lo pairs:", hits)
