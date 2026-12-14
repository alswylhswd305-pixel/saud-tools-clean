# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 interior-label PROOF (2026-12-14, Claude). Read-only on every input; writes ONE new JSON (refuses to overwrite).
# Saud (2026-12-14): interior labels may leave the yellow list ONLY when each one is proven to be inside another function
# (not a real entry); separate "interior_label" count; before / after lists. This tool only proves and lists; the map is
# changed by apply_interior9.py.
# Usage (same env flags as the pass-9 engine run, so the analyser is the pass-9 one):
#   py -3.12 -B interior9.py <engine dir> <lifted dir> <lpads9_out.json> <out json>
#
# A yellow row X is PROVEN interior when its kind's containment holds and J1..J5 hold:
#   K1 label        a green row P has P < X < lim(P), lim(X) <= lim(P) (every green row containing X is tried, nearest first); X's first word is not padding; and X is REACHED
#                   from P's entry by P's own flow: Saud's analyser (pass-9 rules, no-return set of this map) walks P on
#                   [P, lim(P)) with BOTH ELF readers to the same word set and X is in it (reach=saud_cfg); when the
#                   analyser refuses P: a direct-flow walk from P (calls return unless the callee is in the no-return
#                   set, both edges of a conditional branch, unconditional direct branches, stops at blr / bctr / trap)
#                   reaches X (reach=walk).
#   K4 return slot  as K1, but X's first word is a nop that directly follows a bl inside P (the call's return point).
#   K2 fde_tail     X lies in the compiler-written FDE range [F, fe) (.eh_frame) of F, F a green row start, F < X;
#                   X's row ends by fe (or the words from fe to lim(X) are padding); no other green row (other than a
#                   proven fall-through chunk of F) starts between F and X.
#   K3 fall_tail    X == lim(P) for a green row P whose last word (X-4) is not padding, not an unconditional end and not
#                   a call to a no-return function: P's code runs on into X. X's own flow never runs past lim(X).
# Entry evidence (K1 / K4 / K3; a host counts only with at least one): E1 fallthrough - X-4 is reached by the host's
#   own flow and runs on into X (non-branch word other than sc / trap, or a conditional branch without link); E1c
#   return_point - X-4 is reached and is bl T to a green T whose own flow reaches a blr; E2 framed_branch - every host
#   branch into X is taken while the host's frame is allocated (frame pushes since its entry, Saud's frame rules: stdu /
#   stwu push, addi r1 / ld r1,0(r1) / mr r1,rX after ld rX,0(r1) pop, stdux alloca push): a tail call needs r1 back at
#   its entry value; E4 switch_case - X is a target of a jump table of the host (Saud's analyser, both readers).
# Common checks:
#   J1 every direct b / bc / bl word in an SHF_EXECINSTR section (own ELF section-table reader) that targets X lies inside
#      the host range (K1/K4 [P, lim(P)); K2 [F, fe); K3 [P, lim(X))) and does not link. Branch-shaped words in sections
#      without SHF_EXECINSTR are DATA by the ELF section table (S1) and are listed per row (this replaces assumption A1).
#   J2 no aligned image word == X; no lis / addis rX,0,H + addi / ori rY,rX,L within 8 words builds X.
#   J3 X is not a C++ landing pad (pass-9 lpads9: FDE pc + LSDA landing-pad offset).
#   J4 the lifted copy func_X: K1/K4 not reachable in the lifted call graph from the roots (as the pass-7 probe: data /
#      lis-named starts, landing pads, names outside functions); K2/K3 named by no lifted function other than the host
#      (the host's lifted copy hands over to func_X at its end: g_trampoline_fn = func_X).
#   J5 the host row's checks M1-M5 are ok; K1/K4: when a code word branches to X, the lifted P has the label loc_X:.
import bisect, collections, hashlib, json, os, re, sys, time

ENG, LIFT, LPADS, OUTP = sys.argv[1:5]
assert not os.path.exists(OUTP), "refusing to overwrite " + OUTP
sys.path.insert(0, ENG)
sys.argv = [sys.argv[0]]
import run_p12 as R12          # noqa: E402  (engine modules; main() is not run)
import cfg_p12 as P12          # noqa: E402
import cfg_p8 as P8            # noqa: E402
import cfg_p9 as P9            # noqa: E402
from run_p5 import C5, P4, OG, H, KEY, SIDE  # noqa: E402
R5 = R12.R5
NOP = 0x60000000
PADW = (NOP, 0)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest().upper()


def s(v, bits):
    return v - (1 << bits) if v >> (bits - 1) else v


T0 = time.time()
MAPP = SIDE
sha0 = sha(MAPP)
cx = OG.Ctx(KEY)
R12.build_globals(cx)
R12.R11.install9(cx)
geo = R5.Geo(cx)
NORET, via, _ = R12.noret_fixpoint12(cx, geo)
rows = cx.d["rows"]
R = {int(r["addr"], 16): r for r in rows}
lim = {a: int(r.get("end_original") or r["end"], 16) for a, r in R.items()}
green = sorted(a for a, r in R.items() if r["state"] == "green")
gset = set(green)
yellow = sorted(a for a, r in R.items() if r["state"] == "yellow")
ncset = {a for a, r in R.items() if r["state"] == "not_code"}
T = set(R)
u32 = cx.vel.u32


def r1(p):
    x = cx.el.words(p, 1)
    return x[0] if x else None


secs = P12.sections(cx.vel.b)
pads = {int(p["lp"], 16) for p in json.load(open(LPADS, encoding="utf-8"))["list"]}
# FDE ranges from the pass-3 .eh_frame reader (same file the lpads9 probe used)
EH = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(LPADS)))), "pass3", "eh_scan_v2.json"), encoding="utf-8"))
FDES = sorted((int(f["pc"], 16), int(f["end"], 16)) for f in EH["fdes"])

# ---- image scan (second ELF reader): branch sources, naming words, lis-built addresses
src = collections.defaultdict(list)          # target -> [(pc, link, exec_section)]
named = collections.Counter()
built = collections.Counter()
for (v, fs, ms, off, fl) in cx.vel.segs:
    n = fs // 4
    import struct
    ws = struct.unpack(">%dI" % n, cx.vel.b[off:off + 4 * n])
    for j, w in enumerate(ws):
        p = v + 4 * j
        if w in T:
            named[w] += 1
        if not fl & 1:
            continue
        op = w >> 26
        if op in (16, 18):
            t = ((s(w & 0x03FFFFFC, 26) if op == 18 else s(w & 0xFFFC, 16)) + (0 if w & 2 else p)) & 0xFFFFFFFF
            if t in T:
                src[t].append((p, bool(w & 1), P12.exec_section_of(secs, p)))
        elif op == 15 and (w >> 16) & 31 == 0:
            rx, h = (w >> 21) & 31, w & 0xFFFF
            for k in range(1, 9):
                if j + k >= n:
                    break
                x = ws[j + k]
                if x >> 26 == 14 and (x >> 16) & 31 == rx:
                    vv = ((h << 16) + s(x & 0xFFFF, 16)) & 0xFFFFFFFF
                    if vv in T:
                        built[vv] += 1
                    break
                if x >> 26 == 24 and (x >> 21) & 31 == rx:
                    vv = (h << 16) | (x & 0xFFFF)
                    if vv in T:
                        built[vv] += 1
                    break

# ---- lifted call graph + loc_ labels (as the pass-7 probe)
edges = collections.defaultdict(set)
outside = set()
labels = collections.defaultdict(set)
namedby = collections.defaultdict(set)       # func_X -> lifted functions whose text names it
FN = re.compile(r"func_([0-9A-F]{8})")
LOC = re.compile(r"^loc_([0-9A-F]{8}):")
DISP = re.compile(r'^\s*\{ 0x([0-9A-F]{8})ULL, func_\1, "func_\1" \},\s*$')
nfiles = 0
for fn in sorted(os.listdir(LIFT)):
    if not re.fullmatch(r"ppu_recomp_\d{3}\.cpp", fn):
        continue
    nfiles += 1
    cur = None
    with open(os.path.join(LIFT, fn), encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("loc_") and cur is not None:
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
                vv = int(m.group(1), 16)
                if cur is not None:
                    edges[cur].add(vv); namedby[vv].add(cur)
                elif not (disp and vv == int(disp.group(1), 16)):
                    outside.add(vv)
roots = {f for f in R if f not in ncset and (named[f] or built[f])} | {f for f in pads if f in R} | {f for f in outside if f not in ncset}
live, todo = set(), list(roots)
while todo:
    f = todo.pop()
    if f in live or f in ncset:
        continue
    live.add(f)
    todo.extend(g for g in edges.get(f, ()) if g not in live and g not in ncset)


# ---- reach of X from a host P
_reach_cache = {}
_succ_cache = {}        # (P, L) -> (successor map of Saud's analyser flow, jump-table targets) when both readers agree
VOLR = {0} | set(range(3, 13))


def wsucc(p):
    """successors of the word at p for the direct-flow walk (calls return unless the callee is no-return)."""
    w = u32(p)
    if w is None or w == P12.TRAPW:
        return []
    br = C5.branch(w, p)
    if not br:
        return [p + 4]
    k, t, link, cond = br
    if k in ("blr", "bctr"):
        return [p + 4] if ((k == "bctr" and link) or cond) else []
    if link:
        return [] if (t in NORET and not cond) else [p + 4]
    return [t, p + 4] if cond else [t]


def _pop(fr):
    """frame state after a restore from the back chain at the current top (an alloca top holds the frame's back chain)."""
    while fr and fr[-1] == "v":
        fr = fr[:-1]
    return fr[:-1] if fr else None


def fstep(st0, w, p):
    """frame state after the word w at p. s = (frames, bc): frames = tuple of frame pushes since P's entry (None =
    unknown), bc = frozenset of (reg, frames after mr r1,reg) for registers loaded by ld / lwz reg,0(r1)."""
    fr, bc = st0
    if fr is None or w is None:
        return (None, frozenset())
    op, rt, ra = w >> 26, (w >> 21) & 31, (w >> 16) & 31
    br = C5.branch(w, p)
    if br and br[2]:                                              # call: volatile registers do not survive
        return (fr, frozenset(x for x in bc if x[0] not in VOLR))
    if op == 62 and (w & 3) == 1 and ra == 1:                     # stdu rS,d(r1)
        d = s(w & 0xFFFC, 16)
        return ((fr + (-d,)) if (rt == 1 and d < 0 and len(fr) < 8) else None, frozenset())
    if op == 37 and ra == 1:                                      # stwu rS,d(r1)
        d = s(w & 0xFFFF, 16)
        return ((fr + (-d,)) if (rt == 1 and d < 0 and len(fr) < 8) else None, frozenset())
    if op == 31 and ((w >> 1) & 0x3FF) in (181, 183) and ra == 1:  # stdux / stwux rS,r1,rB (alloca)
        return ((fr + ("v",)) if (fr and len(fr) < 8) else None, frozenset())
    if op == 14 and rt == 1 and ra == 1:                          # addi r1,r1,N
        n_ = s(w & 0xFFFF, 16)
        if n_ == 0:
            return (fr, bc)
        return ((fr[:-1] if (fr and fr[-1] == n_) else None), frozenset())
    if op in (58, 32) and rt == 1 and ra == 1 and (w & 0xFFFF) == 0:   # ld / lwz r1,0(r1)
        return (_pop(fr), frozenset())
    if op == 31 and ((w >> 1) & 0x3FF) == 444 and ra == 1 and rt == ((w >> 11) & 31) and not (w & 1):   # mr r1,rX
        return (dict(bc).get(rt), frozenset())
    wr = C5.writes(w)
    if wr is None or 1 in wr:
        return (None, frozenset())
    bc2 = frozenset(x for x in bc if x[0] not in wr)
    if op in (58, 32) and ra == 1 and rt != 1 and (w & 0xFFFF) == 0:   # ld / lwz rX,0(r1): the back chain
        r_ = _pop(fr)
        if r_ is not None:
            bc2 = bc2 | {(rt, r_)}
    return (fr, bc2)


def explore(P, L, succ=None):
    """pc -> set of frame states over the host flow from P inside [P, L) (Saud's analyser successors when given)."""
    st = {}
    todo = [(P, ((), frozenset()))]
    n = 0
    while todo:
        p, s0 = todo.pop()
        if not (P <= p < L) or s0 in st.get(p, ()):
            continue
        st.setdefault(p, set()).add(s0)
        n += 1
        if n > 400000:
            return None
        s1 = fstep(s0, u32(p), p)
        for q in (succ.get(p, []) if succ is not None else wsucc(p)):
            todo.append((q, s1))
    return st


def returns(T, depth=0):
    """True when T is a green row whose own flow (Saud's analyser, both readers) reaches a blr that can return; an exact
    7-word TOC veneer (cfg_p5.veneer_target, both readers agree) returns when its jump target does (bctr, LR kept)."""
    if T not in gset or depth > 4:
        return False
    v1, v2 = R12.P5.veneer_target(r1, T, lim[T]), R12.P5.veneer_target(u32, T, lim[T])
    if v1 is not None and v1 == v2:
        return returns(v1, depth + 1)
    reach = cfg_reached(T, lim[T])
    if not isinstance(reach, set):
        return False
    return any(u32(p) is not None and (C5.branch(u32(p), p) or (None,))[0] == "blr" and not C5.branch(u32(p), p)[2] for p in reach)


def evidence(P, X, st, sc):
    """entry evidence that X is entered as part of P's own body (not as a function); [] when there is none.
    E1  fallthrough    X-4 is reached and runs on into X: a non-branch word (not sc / trap) or a conditional branch
                       without link (its not-taken path)
    E1c return_point   X-4 is reached and is bl T to a green T that returns (blr reached in T's own flow): X is the
                       return point of P's own call
    E2  framed_branch  every branch of P's flow into X is taken while P's frame is allocated (frames pushed since P's
                       entry): a tail call into a separate function needs r1 back at its entry value
    E4  switch_case    X is a target of a jump table of P (Saud's analyser tables, both readers)"""
    ev = []
    q = X - 4
    succ = sc[0] if sc else None
    nxt = (succ.get(q, []) if succ is not None else wsucc(q)) if q in st else []
    if X in nxt:
        w = u32(q)
        br = C5.branch(w, q) if w is not None else None
        if w is not None and w != P12.TRAPW and ((br is None and (w >> 26) != 17) or (br and br[3] and not br[2])):
            ev.append("fallthrough")
        elif br and br[2] and br[0] == "b" and not br[3] and returns(br[1]):
            ev.append("return_point")
    srcs = []
    for p in st:
        w = u32(p)
        br = C5.branch(w, p) if w is not None else None
        if br and br[0] == "b" and not br[2] and br[1] == X:
            srcs.append(p)
    if srcs and all(s_[0] for p in srcs for s_ in st[p]):
        ev.append("framed_branch")
    if sc and X in sc[1]:
        ev.append("switch_case")
    return ev


def cfg_reached(P, L):
    if (P, L) in _reach_cache:
        return _reach_cache[(P, L)]
    toc = H.toc_of(cx.inp, P)
    out = None
    ra = P4.analyse(P, r1, L, toc)
    rb = P4.analyse(P, u32, L, toc)
    if "error" not in ra and "error" not in rb:
        sa, sb = P8._cfg(P, r1, L, ra), P8._cfg(P, u32, L, rb)
        if isinstance(sa, dict) and isinstance(sb, dict) and set(sa) == set(sb) and all(sorted(sa[k]) == sorted(sb[k]) for k in sa):
            out = set(sa)
            _succ_cache[(P, L)] = (sa, {t for j in ra["jts"] for t in j["targets"]})
        else:
            out = "readers / flow differ" if isinstance(sa, dict) and isinstance(sb, dict) else (sa if isinstance(sa, str) else sb)
    else:
        out = ra.get("error") or rb.get("error")
    _reach_cache[(P, L)] = out
    return out


def walk(P, L):
    seen, todo = set(), [P]
    while todo:
        p = todo.pop()
        while P <= p < L and p not in seen:
            seen.add(p)
            w = u32(p)
            if w is None or w == P12.TRAPW:
                break
            br = C5.branch(w, p)
            if not br:
                p += 4; continue
            k, t, link, cond = br
            if k in ("blr", "bctr"):
                if (k == "bctr" and link) or cond:
                    p += 4; continue
                break
            if link:
                if t in NORET and not cond:
                    break
                p += 4; continue
            if cond:
                todo.append(t); p += 4; continue
            p = t
    return seen


def ends_flow(p):
    """True when the word at p never runs on to p+4: blr / bctr / b without link and condition, trap, call to no-return."""
    w = u32(p)
    if w == P12.TRAPW:
        return True
    br = C5.branch(w, p) if w is not None else None
    if not br:
        return False
    k, t, link, cond = br
    if cond:
        return False
    if not link:
        return True
    return k == "b" and t in NORET


def is_call(p):
    br = C5.branch(u32(p), p) if u32(p) is not None else None
    return bool(br and br[0] == "b" and br[2] and not br[3] and br[1] != p + 4)


def fde_of(X):
    i = bisect.bisect_right(FDES, (X, 0xFFFFFFFF)) - 1
    return FDES[i] if i >= 0 and FDES[i][0] <= X < FDES[i][1] else None


def j_checks(X, lo, hi, kind, P):
    """J1..J5 -> (None, detail) or (reason, detail)"""
    code = [(p, l) for p, l, ex in src.get(X, []) if ex]
    data = ["0x%08X" % p for p, l, ex in src.get(X, []) if not ex]
    det = dict(code_branches=len(code), data_branch_words=data)
    if any(ex is None for p, l, ex in src.get(X, [])):
        return "J1 a branch-shaped word lies in no ELF section", det
    if any(l for p, l in code):
        return "J1 called with bl / bcl", det
    if any(not (lo <= p < hi) for p, l in code):
        return "J1 branch from outside the host range", det
    if named[X] or built[X]:
        return "J2 named by %d image word(s) / built by lis %d time(s)" % (named[X], built[X]), det
    if X in pads:
        return "J3 landing pad", det
    if kind in ("fall_tail", "fde_tail"):
        nb = sorted(namedby.get(X, ()) - {P})
        if nb or X in roots:
            return "J4 lifted func_X named by %s" % (", ".join("func_%08X" % f for f in nb) or "a root"), det
        det["lifted_named_by"] = sorted("func_%08X" % f for f in namedby.get(X, ()))
    elif X in live:
        return "J4 lifted func_X is live", det
    ck = R[P].get("checks", [])
    if len(ck) != 5 or not all(c.get("ok") for c in ck):
        return "J5 host row checks M1-M5 not all ok", det
    # the loc_X label may sit in any lifted function that starts inside the host range before X (the lifter splits a long
    # host at the map's other row starts)
    holders = sorted(f for f, ls in labels.items() if X in ls and lo <= f < X)
    if kind in ("label", "return_slot") and code and not holders:
        return "J5 branched to, but no loc_ label in a lifted function of the host range", det
    det["loc_label"] = bool(holders)
    det["loc_label_in"] = ["func_%08X" % f for f in holders]
    return None, det


res, why = {}, collections.Counter()
for X in yellow:
    rec = dict(kind=None)
    # every green row containing X, nearest first; the host is the first one whose own flow reaches X
    i = bisect.bisect_left(green, X) - 1
    cands = []
    while i >= 0 and X - green[i] <= 0x40000:
        if green[i] < X < lim[green[i]]:
            cands.append(green[i])
        i -= 1
    P = cands[0] if cands else None
    fd = fde_of(X)
    if P is not None:
        first = u32(X)
        kind = "label" if first not in PADW else ("return_slot" if (first == NOP and P <= X - 4 and is_call(X - 4)) else None)
        if kind is None:
            rec.update(kind=None, reason="K1 padding start that is not a call-return slot", host="0x%08X" % P)
        else:
            # first Saud's analyser flow (both readers) on every containing green row, then the direct-flow walk;
            # a host counts only when X is reached AND entered as part of the host's body (entry evidence E1/E1c/E2/E4)
            tried, how, ev = [], None, []
            for mode in ("saud_cfg", "walk"):
                for P in cands:
                    if lim[X] > lim[P]:
                        if mode == "saud_cfg":
                            tried.append("0x%08X: row end of X beyond the host end" % P)
                        continue
                    if mode == "saud_cfg":
                        reach = cfg_reached(P, lim[P])
                        sc = _succ_cache.get((P, lim[P]))
                        if not isinstance(reach, set) or sc is None:
                            tried.append("0x%08X saud_cfg: analyser refused the host: %s" % (P, str(reach)[:110]))
                            continue
                        if X not in reach:
                            tried.append("0x%08X saud_cfg: analyser reached %d words, X not in them" % (P, len(reach)))
                            continue
                        st = explore(P, lim[P], sc[0])
                    else:
                        sc = None
                        st = explore(P, lim[P])
                    if st is None:
                        tried.append("0x%08X %s: frame-state walk too large" % (P, mode))
                        continue
                    if X not in st:
                        tried.append("0x%08X %s: X not reached" % (P, mode))
                        continue
                    ev = evidence(P, X, st, sc)
                    if ev:
                        how = mode
                        tried.append("0x%08X %s: X reached; entry evidence %s" % (P, mode, "+".join(ev)))
                        break
                    tried.append("0x%08X %s: X reached, but no entry evidence (no plain fall-through, no proven call return, "
                                 "every branch into X taken without the host frame: a tail call into a separate function is not "
                                 "excluded)" % (P, mode))
                if how:
                    break
            if kind == "return_slot" and how and not (P <= X - 4 and is_call(X - 4)):
                how = None
            rec.update(kind=kind, host="0x%08X" % P, host_rule=R[P].get("rule"), host_eh_tier=bool(R[P].get("eh_tier")),
                       host_end="0x%08X" % lim[P], reach=how, entry_evidence=ev if how else [], reach_note=tried[-1] if tried else "",
                       hosts_tried=tried)
            if how is None:
                rec["reason"] = ("K1 no green row containing X reaches it with entry evidence (%d tried): %s" % (len(cands), tried[-1] if tried else ""))[:300]
            else:
                bad, det = j_checks(X, P, lim[P], kind, P)
                rec.update(det)
                if bad:
                    rec["reason"] = bad
    elif fd and fd[0] in gset and fd[0] < X:
        F, fe = fd
        tail_ok = all(u32(p) in PADW for p in range(fe, lim[X], 4))
        rec.update(kind="fde_tail", host="0x%08X" % F, host_rule=R[F].get("rule"), host_eh_tier=bool(R[F].get("eh_tier")),
                   fde="0x%08X-0x%08X" % (F, fe), host_row_end="0x%08X" % lim[F], reach="X" if X in walk(F, fe) else "not reached (dead code)",
                   code_between_host_row_and_X=[("0x%08X" % a2, R[a2]["state"]) for a2 in sorted(R) if lim[F] <= a2 < X])
        other = [a2 for a2 in sorted(R) if F < a2 < X and R[a2]["state"] == "green" and R[a2].get("p5_chunk_of") != "0x%08X" % F]
        if other:
            rec["reason"] = "K2 another green row starts inside the FDE range before X: %s" % ", ".join("0x%08X" % a2 for a2 in other[:4])
        elif not tail_ok:
            rec["reason"] = "K2 row runs past the FDE end with non-padding words"
        else:
            bad, det = j_checks(X, F, fe, "fde_tail", F)
            rec.update(det)
            if bad:
                rec["reason"] = bad
    else:
        Ps = [g for g in green if lim[g] == X]
        P = Ps[-1] if Ps else None
        lastw = u32(X - 4)
        runs_on = P is not None and lastw not in PADW and not ends_flow(X - 4)
        if not runs_on:
            rec.update(kind=None, reason="not inside a green row, not in a green row's FDE range, no green row runs into it",
                       fde=("0x%08X-0x%08X" % fd) if fd else None)
        else:
            wk = walk(X, lim[X])
            past = (lim[X] - 4) in wk and not ends_flow(lim[X] - 4)
            stP = explore(P, lim[P])                       # P's own flow must reach its last word, which runs on into X
            ev3 = []
            if stP and (X - 4) in stP:
                br3 = C5.branch(lastw, X - 4)
                if lastw != P12.TRAPW and ((br3 is None and (lastw >> 26) != 17) or (br3 and br3[3] and not br3[2])):
                    ev3.append("fallthrough")
                elif br3 and br3[2] and br3[0] == "b" and not br3[3] and returns(br3[1]):
                    ev3.append("return_point")
            rec.update(kind="fall_tail", host="0x%08X" % P, host_rule=R[P].get("rule"), host_eh_tier=bool(R[P].get("eh_tier")),
                       host_last_word="0x%08X %08X" % (X - 4, lastw), x_flow_words=len(wk), entry_evidence=ev3)
            if past:
                rec["reason"] = "K3 X's own flow runs past the end of its row"
            elif not ev3:
                rec["reason"] = "K3 the host's own flow does not reach its last word / the last word does not run on into X"
            else:
                bad, det = j_checks(X, P, lim[X], "fall_tail", P)
                rec.update(det)
                if bad:
                    rec["reason"] = bad
    rec["proven"] = rec.get("kind") is not None and "reason" not in rec
    res["0x%08X" % X] = rec
    why["PROVEN " + rec["kind"] if rec["proven"] else ("not proven: " + rec.get("reason", "?"))] += 1

proven = sorted(k for k, v in res.items() if v["proven"])
out = dict(created=time.strftime("%Y-%m-%d %H:%M:%S") + " Asia/Kuwait", tool="pass9/probe/interior9.py (Claude, read-only)",
           inputs=dict(map=MAPP, map_sha256=sha0, engine=ENG, lifted_dir=LIFT, lifted_files=nfiles, lpads9=LPADS, lpads9_sha256=sha(LPADS),
                       elf=cx.d["summary"]["inputs"]["consumed_elf"], eh_scan_fdes=len(FDES)),
           rules={"K1": "label: inside green P, reached from P's entry (saud_cfg both readers, else direct-flow walk)",
                  "K4": "return_slot: as K1, first word = nop right after a bl inside P",
                  "K2": "fde_tail: inside the FDE range of a green F (compiler-written function range)",
                  "K3": "fall_tail: green P's last word runs on into X; X's flow ends inside its row",
                  "J1": "code branches (SHF_EXECINSTR sections) only from the host range, none links; data-section words listed",
                  "J2": "no image word names X, no lis+addi/ori builds X", "J3": "not a landing pad",
                  "J4": "lifted func_X dead (K2/K3: named only by the host)", "J5": "host M1-M5 ok; loc_X label (in a lifted function of the host range) when branched to"},
           noreturn=len(NORET), noreturn_via=via, sections=["0x%08X-0x%08X flags 0x%X" % (a_, e_, fl_) for a_, e_, fl_, t_, i_ in secs],
           counts=dict(why), yellow_before=len(yellow), proven=len(proven),
           by_kind=dict(collections.Counter(res[k]["kind"] for k in proven)),
           by_reach=dict(collections.Counter(res[k].get("reach") for k in proven if res[k]["kind"] in ("label", "return_slot"))),
           by_entry_evidence=dict(collections.Counter("+".join(res[k].get("entry_evidence") or ["fde_range"]) for k in proven)),
           proven_with_eh_tier_host=sorted(k for k in proven if res[k].get("host_eh_tier")),
           rows=res, yellow_list_before=["0x%08X" % a for a in yellow],
           yellow_list_after=["0x%08X" % a for a in yellow if not res["0x%08X" % a]["proven"]],
           interior_list=proven, secs=round(time.time() - T0), map_sha256_after=sha(MAPP))
assert out["map_sha256_after"] == sha0, "map changed while reading"
json.dump(out, open(OUTP, "x"), indent=1)
print(json.dumps({k: out[k] for k in ("counts", "yellow_before", "proven", "by_kind", "by_reach", "by_entry_evidence", "secs")}))
