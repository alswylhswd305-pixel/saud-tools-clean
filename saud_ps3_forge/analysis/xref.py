# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 5 probe (2026-12-13, Claude): read-only. Lists every direct b / bc word in the executable segments
# of the side EBOOT copy whose target is one of the given addresses.
# Usage: py -3.12 -B -I xref.py 0x0070910C 0x004C1FF0 ...
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
from fdis import Img  # noqa: E402


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


img = Img()
want = {int(x, 16) for x in sys.argv[1:]}
hits = {a: [] for a in want}
for va, end, off, fl in img.segs:
    if not fl & 1:
        continue
    for p in range(va, end - 3, 4):
        w = int.from_bytes(img.d[off + p - va:off + p - va + 4], "big")
        op = w >> 26
        if op == 18:
            t = (s(w & 0x03FFFFFC, 26) + (0 if w & 2 else p)) & 0xFFFFFFFF
            kind = "bl" if w & 1 else "b"
        elif op == 16:
            t = (s(w & 0xFFFC, 16) + (0 if w & 2 else p)) & 0xFFFFFFFF
            bo = (w >> 21) & 31
            kind = ("bcl" if w & 1 else "bc") + (" (always)" if bo & 0x14 == 0x14 else " BO=%d BI=%d" % (bo, (w >> 16) & 31))
        else:
            continue
        if t in want:
            hits[t].append("0x%08X %s %08X" % (p, kind, w))
for a in sorted(hits):
    print("0x%08X <- %s" % (a, hits[a] or "none"))
