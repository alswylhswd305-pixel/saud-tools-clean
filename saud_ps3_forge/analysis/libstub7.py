# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# read-only, own reader: find the sceLibStub record (0x2C bytes) whose function-stub table holds each slot,
# then the NID at the same index and the library name. Slots come from the stub words (lis/oris r12 + lwz r12,L(r12)).
import sys
sys.path.insert(0, sys.argv[1])
from fdis import Img
img = Img()
def u32(a):
    for va, end, off, fl in img.segs:
        if va <= a and a + 4 <= end:
            return int.from_bytes(img.d[off + a - va:off + a - va + 4], "big")
def u16(a):
    w = u32(a & ~3)
    return (w >> 16) & 0xFFFF if a & 2 == 0 else w & 0xFFFF
def cstr(a):
    s = b""
    while len(s) < 64:
        w = u32(a & ~3)
        if w is None: break
        b = w.to_bytes(4, "big")[a & 3]
        if b == 0: break
        s += bytes([b]); a += 1
    return s.decode("ascii", "replace")
recs = []
for va, end, off, fl in img.segs:
    pass
    for p in range(va, end - 0x2C, 4):
        if img.d[off + p - va] != 0x2C: continue
        nf = u16(p + 6); ln, nt, ft = u32(p + 0x10), u32(p + 0x14), u32(p + 0x18)
        if 0 < nf < 2000 and ln and nt and ft and u32(nt) is not None and u32(ft) is not None:
            recs.append((p, nf, ln, nt, ft))
for a in [int(x, 16) for x in sys.argv[2:]]:
    w0, w1, w2 = u32(a), u32(a + 4), u32(a + 8)
    hi = (w1 & 0xFFFF) << 16 if (w1 >> 26) == 25 else ((w0 & 0xFFFF) << 16 if (w0 >> 26) == 15 else 0)
    lo = w2 & 0xFFFF; lo = lo - 0x10000 if lo & 0x8000 else lo
    slot = (hi + lo) & 0xFFFFFFFF
    hit = [(p, (slot - ft) // 4, nt, ln) for p, nf, ln, nt, ft in recs if ft <= slot < ft + 4 * nf and (slot - ft) % 4 == 0]
    for p, i, nt, ln in hit:
        print("0x%08X slot 0x%08X libstub@0x%08X idx %d lib %-20s NID 0x%08X" % (a, slot, p, i, cstr(ln), u32(nt + 4 * i)))
    if not hit: print("0x%08X slot 0x%08X no libstub record" % (a, slot))
print("records", len(recs))
