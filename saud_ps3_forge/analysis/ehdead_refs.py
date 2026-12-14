# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# What-if EH-dead (2026-12-13, Claude), read-only. Who references the given addresses?
# For each address X: code b/bl/bc to X, data words equal to X, and lis + low-half pairs (addi/ori/ld/lwz, 8-word window)
# that compute X. Usage: py -3.12 -I ehdead_refs.py <base dir> 0xADDR [0xADDR ...]
import sys
sys.path.insert(0, sys.argv[1] + "/tools")
from fdis import Img
im = Img()
for X in [int(x, 16) for x in sys.argv[2:]]:
    lo = X & 0xFFFF; hi = ((X - (lo - 0x10000 if lo & 0x8000 else lo)) >> 16) & 0xFFFF; hi_or = X >> 16
    code, data, pairs = [], [], []
    for va, end, off, fl in im.segs:
        for q in range(va, end, 4):
            w = im.u32(q)
            if not fl & 1:
                if w == X: data.append("0x%08X" % q)
                continue
            op = w >> 26
            if op in (16, 18) and not w & 2:
                d = (w & 0x03FFFFFC) if op == 18 else (w & 0xFFFC)
                if op == 18 and d & 0x02000000: d -= 0x04000000
                if op == 16 and d & 0x8000: d -= 0x10000
                if (q + d) & 0xFFFFFFFF == X: code.append(("bl" if w & 1 else "b") + " 0x%08X" % q)
            if w & 0xFFFF == lo and op in (14, 12, 24, 32, 58):
                ra = (w >> 16) & 31
                for k in range(1, 9):
                    w2 = im.u32(q - 4 * k)
                    if w2 >> 26 == 15 and (w2 >> 16) & 31 == 0 and (w2 >> 21) & 31 == ra and w2 & 0xFFFF == (hi_or if op == 24 else hi):
                        pairs.append("0x%08X" % q)
    print("0x%08X" % X, "code:", code, "data:", data, "lis+lo:", pairs)
