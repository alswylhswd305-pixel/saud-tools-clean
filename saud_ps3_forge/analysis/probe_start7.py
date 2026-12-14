# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 7 scouting probe (read-only, Claude 2026-12-13): how can the start_check rows be reached?
# Usage: py -3.12 -B -I probe_start7.py <tools dir> <p9 attempts jsonl> <side map json>
import collections, json, sys

sys.path.insert(0, sys.argv[1])
from fdis import Img  # noqa: E402


def s16(v):
    return v - 0x10000 if v & 0x8000 else v


img = Img()
fs = {}
for l in open(sys.argv[2], encoding="utf-8"):
    d = json.loads(l)
    if d.get("pass_") == "final_state":
        fs[d["addr"]] = (d["stage"], d["reason"])
R = {r["addr"]: r for r in json.load(open(sys.argv[3]))["rows"]}
SC = sorted(int(a, 16) for a, (st, _) in fs.items() if st == "start_check")
want = set(SC)

words = {}
named = collections.defaultdict(list)       # aligned word == start
built = collections.defaultdict(list)       # lis/addis rX,0,H ... addi/ori rY,rX,L within 8 words
for va, end, off, fl in img.segs:
    n = (end - va) // 4
    ws = [int.from_bytes(img.d[off + 4 * j:off + 4 * j + 4], "big") for j in range(n)]
    for j, w in enumerate(ws):
        p = va + 4 * j
        if fl & 1:
            words[p] = w
        if w in want:
            named[w].append(p)
        if fl & 1 and w >> 26 == 15 and (w >> 16) & 31 == 0:          # lis rX,H
            rx, h = (w >> 21) & 31, w & 0xFFFF
            for k in range(1, 9):
                if j + k >= n:
                    break
                x = ws[j + k]
                op = x >> 26
                if op == 14 and (x >> 16) & 31 == rx:                   # addi rY,rX,L
                    t = ((h << 16) + s16(x & 0xFFFF)) & 0xFFFFFFFF
                    if t in want:
                        built[t].append((p, va + 4 * (j + k), "addi"))
                    break
                if op == 24 and (x >> 21) & 31 == rx:                   # ori rY,rX,L
                    t = ((h << 16) | (x & 0xFFFF)) & 0xFFFFFFFF
                    if t in want:
                        built[t].append((p, va + 4 * (j + k), "ori"))
                    break
prev = collections.Counter()
out = []
for a in SC:
    pw = words.get(a - 4)
    k = ("blr" if pw == 0x4E800020 else "trap" if pw == 0x7FE00008 else "nop" if pw == 0x60000000 else "zero" if pw == 0
         else "b" if pw is not None and pw >> 26 == 18 and not pw & 1 else "bctr" if pw == 0x4E800420 else "other")
    prev[k] += 1
    r = R.get("0x%08X" % a, {})
    out.append(dict(a="0x%08X" % a, size=r.get("size"), prev=k, named=["0x%08X" % p for p in named.get(a, [])][:4],
                    built=[("0x%08X" % p, "0x%08X" % q, m) for p, q, m in built.get(a, [])][:4], hint=r.get("hint", "")[:50]))
print("start_check rows", len(SC), "prev word", dict(prev))
print("named by an aligned word", sum(1 for o in out if o["named"]), "built by lis+addi/ori", sum(1 for o in out if o["built"]))
for o in out:
    if o["named"] or o["built"]:
        print(json.dumps(o))
print("sizes of unreferenced:", sorted(o["size"] or 0 for o in out if not o["named"] and not o["built"])[-12:])
