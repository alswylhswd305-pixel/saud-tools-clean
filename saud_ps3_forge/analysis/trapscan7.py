# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# read-only: unconditional traps (tw 31 / twi 31) in code, and those whose next word starts another map row
import json, sys
sys.path.insert(0, sys.argv[1])
from fdis import Img
img = Img()
R = json.load(open(sys.argv[2]))["rows"]
starts = {int(r["addr"], 16): r["state"] for r in R}
n = nt = 0; fall = []
for va, end, off, fl in img.segs:
    if not fl & 1:
        continue
    for p in range(va, end - 3, 4):
        w = int.from_bytes(img.d[off + p - va:off + p - va + 4], "big")
        if (w & 0xFFE007FE) == 0x7FE00008:       # tw 31,rA,rB
            n += 1
            if p + 4 in starts: fall.append(("0x%08X" % p, starts[p + 4]))
        elif (w >> 21) == (3 << 5 | 31):        # twi 31,rA,SIMM
            nt += 1
            if p + 4 in starts: fall.append(("0x%08X" % p, starts[p + 4]))
print("tw 31", n, "twi 31", nt, "trap right before another row start", len(fall))
import collections; print(collections.Counter(s for _, s in fall)); print(fall[:12])
