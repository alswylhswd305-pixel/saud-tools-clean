# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 7 finding tool (2026-12-13, Claude): read-only on its inputs; writes ONE new JSON file (refuses to overwrite).
# Which yellow rows X are interior labels of a green row P (not function entries), and is the lifter's separate copy
# func_X dead? The map is NOT changed: the rows stay yellow; this is a boundary finding for Saud.
# Usage: py -3.12 -B -I interior_labels.py <tools dir> <side map json> <lifted dir> <out json> <pass-3 eh_scan_v2.json>
#
# X is listed when ALL hold (measured on the given map):
#   I1  a green row P has P < X < lim(P) and lim(X) <= lim(P) (nearest such P); X's first word is not padding;
#       P's green proof says every non-padding word of P's body is reached, so X is code of P;
#   I2  P's row checks M1-M5 are ok (M2: one lifted instruction line per word of P, so X's word is lifted inside P), and
#       when some word branches to X, P's lifted body has the internal label "loc_X:" (reached by goto, not func_X);
#   I3  every direct b / bc word in the executable segments that targets X lies inside [P, lim(P)) and does not link
#       (words inside not_code rows are data and are not counted - assumption A1);
#   I4  no aligned image word equals X (so no OPD descriptor and no data pointer names X), and no lis / addis rX,0,H
#       followed within 8 words by addi / ori rY,rX,L builds X;
#   I5  X is not one of the 27 C++ landing pads (pass-3 eh_scan: FDE pc + LSDA landing-pad offset), the only addresses
#       the unwinder enters by a computed address;
#   I6  the lifted copy func_X is dead: it is not reachable in the lifted call graph (every "func_F" named in a lifted
#       function's text = an edge) from the roots = every lifted function of a non-not_code row whose start is named by
#       an aligned image word or built by lis + addi/ori, every landing pad, and every func_F named by lifted text
#       outside any function except F's own entry in the address table function_table[] ({ 0x..ULL, func_F, .. }).
# Assumptions to review: A1 not_code rows are data and never run, so their lifted copies are never entered;
# A2 function_table[] is reached only through ps3_indirect_call / ps3_indirect_call_to with a computed guest address,
# and the roots cover the computed addresses (a jump table of another row that targets X is not covered: live rows
# with an undecoded bctr are listed).
import bisect, collections, hashlib, json, os, re, sys, time

sys.path.insert(0, sys.argv[1])
from fdis import Img  # noqa: E402

OUTP = sys.argv[4]
assert not os.path.exists(OUTP), "refusing to overwrite " + OUTP


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest().upper()


MAPP, LIFT = sys.argv[2], sys.argv[3]
sha0 = sha(MAPP)
img = Img()
rows = json.load(open(MAPP))["rows"]
R = {int(r["addr"], 16): r for r in rows}
lim = {a: int(r.get("end_original", r["end"]), 16) for a, r in R.items()}
green = sorted(a for a, r in R.items() if r["state"] == "green")
yellow = sorted(a for a, r in R.items() if r["state"] == "yellow")
notcode = sorted(a for a, r in R.items() if r["state"] == "not_code")
T = set(R)
eh = json.load(open(sys.argv[5]))


def u8(va):
    for sv, se, so, sf in img.segs:
        if sv <= va < se:
            return img.d[so + va - sv]
    raise ValueError("0x%X not in a segment" % va)


def uleb(va):
    r = k = 0
    while True:
        b = u8(va); va += 1; r |= (b & 0x7F) << k; k += 7
        if not b & 0x80:
            return r, va


def enc(e, va):                                # only the encodings GCC uses in call-site tables here
    if e == 0x01:
        return uleb(va)
    if e == 0x03:
        return int.from_bytes(bytes(u8(va + i) for i in range(4)), "big"), va + 4
    raise ValueError("call-site encoding 0x%02X" % e)


LP, lsda_sites = set(), 0
for f in eh["fdes_with_lsda_list"]:            # own reader of the 15 LSDAs pass 3 found: every landing pad (lp != 0)
    pc, q = int(f["pc"], 16), int(f["lsda"], 16)
    lps_enc = u8(q); q += 1
    assert lps_enc == 0xFF, "LPStart present in LSDA 0x%X" % int(f["lsda"], 16)
    tt = u8(q); q += 1
    if tt != 0xFF:
        _, q = uleb(q)
    cse = u8(q); q += 1
    n, q = uleb(q); qe = q + n
    while q < qe:
        st, q = enc(cse, q); ln, q = enc(cse, q); lp, q = enc(cse, q); _, q = uleb(q)
        lsda_sites += 1
        if lp:
            LP.add((pc + lp) & 0xFFFFFFFF)
assert lsda_sites == eh["call_sites"] and len(LP) <= eh["sites_with_landing_pad"], (lsda_sites, len(LP))


def in_notcode(p):
    i = bisect.bisect_right(notcode, p) - 1
    return i >= 0 and notcode[i] <= p < lim[notcode[i]]


src = collections.defaultdict(list)
named = collections.Counter()
built = collections.Counter()
words = {}
for va, end, off, fl in img.segs:
    n = (end - va) // 4
    ws = [int.from_bytes(img.d[off + 4 * j:off + 4 * j + 4], "big") for j in range(n)]
    for j, w in enumerate(ws):
        p = va + 4 * j
        if w in T:
            named[w] += 1
        if not fl & 1:
            continue
        words[p] = w
        op = w >> 26
        if op in (16, 18):
            t = ((s(w & 0x03FFFFFC, 26) if op == 18 else s(w & 0xFFFC, 16)) + (0 if w & 2 else p)) & 0xFFFFFFFF
            if t in T:
                src[t].append((p, bool(w & 1)))
        elif op == 15 and (w >> 16) & 31 == 0:
            rx, h = (w >> 21) & 31, w & 0xFFFF
            for k in range(1, 9):
                if j + k >= n:
                    break
                x = ws[j + k]
                if x >> 26 == 14 and (x >> 16) & 31 == rx:
                    v = ((h << 16) + s(x & 0xFFFF, 16)) & 0xFFFFFFFF
                    if v in T:
                        built[v] += 1
                    break
                if x >> 26 == 24 and (x >> 21) & 31 == rx:
                    v = (h << 16) | (x & 0xFFFF)
                    if v in T:
                        built[v] += 1
                    break

refby = collections.defaultdict(set)
edges = collections.defaultdict(set)         # lifted function -> functions it names
outside = set()                              # functions named by lifted text outside any function (not their table entry)
labels = collections.defaultdict(set)        # lifted function -> its loc_ labels (only for green parents, filled below)
FN = re.compile(r"func_([0-9A-F]{8})")
LOC = re.compile(r"^loc_([0-9A-F]{8}):")
DISP = re.compile(r'^\s*\{ 0x([0-9A-F]{8})ULL, func_\1, "func_\1" \},\s*$')
gset = set(green)
nfiles = 0
for fn in sorted(os.listdir(LIFT)):
    if not re.fullmatch(r"ppu_recomp_\d{3}\.cpp", fn):
        continue
    nfiles += 1
    cur = None
    with open(os.path.join(LIFT, fn), encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("loc_") and cur in gset:
                m = LOC.match(line)
                if m:
                    labels[cur].add(int(m.group(1), 16))
                continue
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
                if cur is not None:
                    edges[cur].add(v)
                elif not (disp and v == int(disp.group(1), 16)):
                    outside.add(v)

why = collections.Counter()
cand = {}
for x in yellow:
    i = bisect.bisect_left(green, x) - 1
    P = None
    while i >= 0 and x - green[i] <= 0x40000:
        if green[i] < x < lim[green[i]]:
            P = green[i]; break
        i -= 1
    if P is None:
        why["I1 not inside a green row"] += 1; continue
    if lim[x] > lim[P] or words.get(x) in (None, 0, 0x60000000):
        why["I1 row end beyond the parent / padding start"] += 1; continue
    ss = [(p, l) for p, l in src.get(x, []) if not in_notcode(p)]
    if not all(c.get("ok") for c in R[P].get("checks", [])) or len(R[P].get("checks", [])) != 5:
        why["I2 parent row checks M1-M5 not all ok"] += 1; continue
    if ss and x not in labels.get(P, ()):
        why["I2 branched to, but no loc_ label in the lifted parent"] += 1; continue
    if any(l for _, l in ss):
        why["I3 called with bl / bcl"] += 1; continue
    if any(not (P <= p < lim[P]) for p, _ in ss):
        why["I3 branch from outside the parent"] += 1; continue
    if named[x] or built[x]:
        why["I4 named by a word / built by lis"] += 1; continue
    if x in LP:
        why["I5 landing pad"] += 1; continue
    cand[x] = dict(parent="0x%08X" % P, parent_rule=R[P].get("rule"), branches_from_parent=len(ss), label=x in labels.get(P, ()),
                   branches_in_not_code=len(src.get(x, [])) - len(ss))
ncset = set(notcode)
roots = {f for f in R if f not in ncset and (named[f] or built[f])} | {f for f in LP if f in R} | {f for f in outside if f not in ncset}
live, todo, via = set(), list(roots), {}
while todo:
    f = todo.pop()
    if f in live or f in ncset:
        continue
    live.add(f)
    for g in edges.get(f, ()):
        if g not in live and g not in ncset:
            via.setdefault(g, f); todo.append(g)
D = set(cand) - live


def chain(x):
    c = [x]
    while c[-1] in via and len(c) < 12:
        c.append(via[c[-1]])
    return " <- ".join("func_%08X (%s)" % (f, R.get(f, {}).get("state")) for f in c) + (" [root]" if c[-1] in roots else "")


live_why = {x: chain(x) for x in cand if x in live}
fin = sorted(D)
why["I6 live lifted copy"] = len(live_why)
why["LISTED"] = len(fin)
# A2 evidence: rows that are not green, not listed and hold a non-link bctr word (a table no reader decoded)
bctr_rows = []
for a in sorted(R):
    if R[a]["state"] == "green" or a in D or R[a]["state"] == "not_code" or a not in live:
        continue
    if any(words.get(p) == 0x4E800420 for p in range(a, lim[a], 4)):
        bctr_rows.append("0x%08X" % a)
inside_bctr = sorted("0x%08X" % x for x in fin for b in bctr_rows if int(b, 16) <= x < lim[int(b, 16)])
out = dict(created=time.strftime("%Y-%m-%d %H:%M:%S") + " Asia/Kuwait", tool="pass7/probe/interior_labels.py (Claude, read-only)",
           inputs=dict(map=MAPP, map_sha256=sha0, lifted_dir=LIFT, lifted_files=nfiles, eh_scan=sys.argv[5]),
           rules={"I1": "inside the body of a green row P, row end inside P, first word not padding",
                  "I2": "P's row checks M1-M5 ok (one lifted line per word); if any word branches to X, the lifted P has the label loc_X:",
                  "I3": "every direct b/bc into X is inside P and does not link (words in not_code rows not counted: A1)",
                  "I4": "no aligned image word == X; no lis/addis rX,0,H + addi/ori rY,rX,L (within 8 words) == X",
                  "I5": "X is not a C++ landing pad (pass-3 eh_scan)",
                  "I6": "func_X is not reachable in the lifted call graph from the roots (address named by a word / built by lis, landing pads, lifted text outside functions); not_code copies never run (A1)"},
           assumptions={"A1": "not_code rows are data and never run (Saud's map state)",
                        "A2": "function_table[] is reached only by ps3_indirect_call(_to) with a computed guest address; I4 covers data words and lis pairs, not a jump table of another row (rows with an undecoded bctr listed below)"},
           counts=dict(why), parents=dict(collections.Counter(cand[x]["parent"] for x in fin)),
           roots=len(roots), live_functions=len(live), landing_pads=sorted("0x%08X" % x for x in LP), lsda_call_sites=lsda_sites, live_rows_with_undecoded_bctr=bctr_rows, listed_inside_those_rows=inside_bctr,
           listed={"0x%08X" % x: cand[x] for x in fin},
           live={"0x%08X" % x: live_why.get(x) for x in cand if x not in D},
           map_sha256_after=sha(MAPP))
assert out["map_sha256_after"] == sha0
json.dump(out, open(OUTP, "x"), indent=1)
print(json.dumps({k: out[k] for k in ("counts", "parents", "roots", "live_functions")}), "landing pads", len(LP), "live bctr rows", len(bctr_rows))
