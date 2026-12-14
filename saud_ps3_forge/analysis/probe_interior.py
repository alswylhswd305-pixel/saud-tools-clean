# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 7 scouting probe (2026-12-13, Claude): read-only. Which yellow rows X lie inside the body of a green row P and
# are entered only by P's own direct branches? Prints counts and the candidates. Writes nothing.
# Usage: py -3.12 -B -I probe_interior.py <tools dir> <side map json> <lifted dir>
import bisect, collections, json, os, re, sys

sys.path.insert(0, sys.argv[1])
from fdis import Img  # noqa: E402


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


img = Img()
rows = json.load(open(sys.argv[2]))["rows"]
R = {int(r["addr"], 16): r for r in rows}
lim = {a: int(r.get("end_original", r["end"]), 16) for a, r in R.items()}
green = sorted(a for a, r in R.items() if r["state"] == "green")
yellow = sorted(a for a, r in R.items() if r["state"] == "yellow")
ys = set(yellow)

# direct branch sources into every yellow start; aligned words naming them; lis/addis(0)+addi/ori pairs building them
src = collections.defaultdict(list)
named = collections.Counter()
built = collections.Counter()
for va, end, off, fl in img.segs:
    n = (end - va) // 4
    ws = [int.from_bytes(img.d[off + 4 * j:off + 4 * j + 4], "big") for j in range(n)]
    for j, w in enumerate(ws):
        p = va + 4 * j
        if w in ys:
            named[w] += 1
        if not fl & 1:
            continue
        op = w >> 26
        if op == 18:
            t = (s(w & 0x03FFFFFC, 26) + (0 if w & 2 else p)) & 0xFFFFFFFF
            if t in ys:
                src[t].append((p, bool(w & 1)))
        elif op == 16:
            t = (s(w & 0xFFFC, 16) + (0 if w & 2 else p)) & 0xFFFFFFFF
            if t in ys:
                src[t].append((p, bool(w & 1)))
        elif op == 15 and (w >> 16) & 31 == 0:
            rx, h = (w >> 21) & 31, w & 0xFFFF
            for k in range(1, 9):
                if j + k >= n:
                    break
                x = ws[j + k]
                if x >> 26 == 14 and (x >> 16) & 31 == rx and ((h << 16) + s(x & 0xFFFF, 16)) & 0xFFFFFFFF in ys:
                    built[((h << 16) + s(x & 0xFFFF, 16)) & 0xFFFFFFFF] += 1
                if x >> 26 == 24 and (x >> 21) & 31 == rx and ((h << 16) | (x & 0xFFFF)) in ys:
                    built[(h << 16) | (x & 0xFFFF)] += 1
                if x >> 26 in (14, 24) and ((x >> 16) & 31 if x >> 26 == 14 else (x >> 21) & 31) == rx:
                    break

# lifted references to func_X: per lifted function (definition line "void func_F(") the set of func_X it names;
# a line outside any definition is owned by None (always live)
refby = collections.defaultdict(set)              # X -> lifted functions F (or None) whose text names func_X
FN = re.compile(r"func_([0-9A-F]{8})")
DISP = re.compile(r'^\s*\{ 0x([0-9A-F]{8})ULL, func_\1, "func_\1" \},\s*$')
DEAD_NOTCODE = os.environ.get("P10I_NOTCODE_DEAD") == "1"
for fn in sorted(os.listdir(sys.argv[3])):
    if not re.fullmatch(r"ppu_recomp_\d{3}\.cpp", fn):
        continue
    cur = None
    with open(os.path.join(sys.argv[3], fn), encoding="utf-8", errors="replace") as f:
        for line in f:
            if "func_" not in line:
                if line.startswith("}"):
                    cur = None
                continue
            ms = list(FN.finditer(line))
            if line.startswith("void func_") and line.rstrip().endswith("{"):
                cur = int(ms[0].group(1), 16); ms = ms[1:]
            disp = cur is None and DISP.match(line)
            for m in ms:
                v = int(m.group(1), 16)
                if v in ys:
                    refby[v].add("DISPATCH" if disp else cur)

notcode = sorted((a, lim[a]) for a, r in R.items() if r["state"] == "not_code")
ncs = [a for a, _ in notcode]


def in_notcode(p):
    i = bisect.bisect_right(ncs, p) - 1
    return i >= 0 and notcode[i][0] <= p < notcode[i][1]


why = collections.Counter()
cand = []
for x in yellow:
    i = bisect.bisect_left(green, x) - 1
    P = None
    while i >= 0:                                   # nearest green row whose limit covers x
        if green[i] < x < lim[green[i]]:
            P = green[i]; break
        i -= 1
        if x - green[i + 1] > 0x40000:
            break
    if P is None:
        why["not inside a green row"] += 1; continue
    if lim[x] > lim[P]:
        why["row end beyond the parent"] += 1; continue
    ss = [(p, l) for p, l in src.get(x, []) if not (DEAD_NOTCODE and in_notcode(p))]
    if not ss and not os.environ.get("P10I_FALLIN") == "1":
        why["no direct branch"] += 1; continue
    if any(l for _, l in ss):
        why["called with bl / bcl"] += 1; continue
    if any(not (P <= p < lim[P]) for p, _ in ss):
        why["branch from outside the parent"] += 1; continue
    if named[x]:
        why["named by an aligned word"] += 1; continue
    if built[x]:
        why["built by lis + addi / ori"] += 1; continue
    why["pre-candidate"] += 1
    cand.append((x, P, len(ss)))
# live closure: a pre-candidate named by a lifted function that is not a pre-candidate (or by text outside any
# function) has a live lifted copy; so has every pre-candidate named by a live one
C0 = {x for x, _, _ in cand}
live = set()
ch = True
while ch:                                         # greatest dead set: drop x while a live referrer names it
    ch = False
    for x in C0 - live:
        if any(f is None or (f != "DISPATCH" and (f not in C0 or f in live) and not (DEAD_NOTCODE and R.get(f, {}).get("state") == "not_code"))
               for f in refby.get(x, ())):
            live.add(x); ch = True
why["live lifted copy (named from outside the dead cluster)"] = len(live)
fin = [(x, P, n) for x, P, n in cand if x not in live]
why["CANDIDATE"] = len(fin)
print("yellow", len(yellow), dict(why))
print("parents", len({P for _, P, _ in fin}), collections.Counter(R[P].get("rule") for _, P, _ in fin).most_common(8))
for x, P, n in fin:
    print("0x%08X 0x%08X %s %d" % (x, P, R[P].get("rule"), n))
# debug: referrers of a few pre-candidates and why they are live
if os.environ.get("P10I_DEBUG"):
    for x in [int(v, 16) for v in os.environ["P10I_DEBUG"].split(",")]:
        print("DEBUG 0x%08X refby %s" % (x, sorted((str(f) if not isinstance(f, int) else "0x%08X %s %s %s" % (f, R.get(f, {}).get("state"), "C0" if f in C0 else "-", "live" if f in live else "")) for f in refby.get(x, ()))))
