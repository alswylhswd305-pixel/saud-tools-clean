# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Standalone jump-table proof (own code, from Saud's jt2 verify2.py; no overnight_cfg import, no fixed paths).

A Ghidra switch table is ACCEPTED only when, from our own ELF bytes:
  guard  = cmplwi/cmpldi crF,rX,N + (bgt|bgtlr fall-through | ble taken) that DOMINATES the bctr,
  no write to the index between the guard and its use,
  base   = lwz rT,d(r2) or lwz rT,d(rB) with rB having exactly one dominating lwz/addi-from-r2 definition,
  r2 never written in the function, every target inside the function, targets equal Ghidra's cases,
  and (when a lifted-label scan is given) every target has a lifted loc_ label.
Anything else is REJECTED with the reason. Zero false positives is the rule: when unsure, reject.
"""
import json
from . import ppcbits as OC
from .ppcbits import BCTR

RT, RA, RB, OP, fld, XO = OC.RT, OC.RA, OC.RB, OC.OP, OC.fld, OC.XO10


def _build(r32, VER):
    def sh2(x):
        if OP(x)==30 and ((x>>2)&7) in (1,2):
            sh = ((x>>11)&31)|(((x>>1)&1)<<5); mb = ((x>>6)&31)|(((x>>5)&1)<<5)
            if sh==2 and ((((x>>2)&7)==2 and 22 <= mb <= 30) or (((x>>2)&7)==1 and mb==61)): return RA(x), fld(x,6,10), ("rldic" if ((x>>2)&7)==2 else "rldicr"), mb
        if OP(x)==21 and fld(x,16,20)==2 and fld(x,26,30)==29: return RA(x), fld(x,6,10), "rlwinm", fld(x,21,25)
        return None
    def copy32(x):   # clrldi rA,rS,32 / clrlwi rA,rS,k / mr -> (dst, src, zero-extends-32)
        if OP(x)==30 and ((x>>2)&7)==0 and (((x>>11)&31)|(((x>>1)&1)<<5))==0 and ((((x>>6)&31)|(((x>>5)&1)<<5)))==32: return RA(x), fld(x,6,10), True
        if OP(x)==31 and XO(x)==444 and fld(x,6,10)==RB(x) and not (x&1): return RA(x), fld(x,6,10), False
        return None
    def succ(a, e, q, w, stop_bctr):
        br = OC.branch(w, q)
        if not br: return [q+4]
        k, t, link, cond = br
        if k == "bctr":
            if link: return [q+4]
            if q == stop_bctr: return []
            if q in VER: return list(VER[q])
            return None            # unknown indirect flow -> caller rejects
        if k == "blr":
            if link: return None
            return [q+4] if cond else []
        if link: return [q+4]
        out = [t] if a <= t < e else []
        return out + ([q+4] if cond else [])
    def reach(a, e, start, stops, avoid_edge=None, bctr=None, visit=None):
        """BFS over instructions; returns set of reached pcs (None if unknown flow). stops are reached but not expanded."""
        seen, todo = set(), list(start)
        while todo:
            q = todo.pop()
            if q in seen or not (a <= q < e): continue
            seen.add(q)
            if q in stops: continue
            w = r32(q)
            if w is None: return None
            if visit and visit(q, w): return "hit"
            s = succ(a, e, q, w, bctr)
            if s is None: return None
            if avoid_edge and q == avoid_edge[0]: s = [x for x in s if x != avoid_edge[1]] if avoid_edge[1] is not None else s
            todo.extend(s)
        return seen
    def resolve(a, e, toc, pc):
        W = lambda p: r32(p) if a <= p < e else None
        w1,w2,w3,w4 = W(pc-4),W(pc-8),W(pc-12),W(pc-16)
        if None in (w1,w2,w3,w4): return "words outside body"
        if (w1 & 0xFC1FFFFF)!=0x7C0903A6: return "no mtctr"
        rx=RT(w1)
        if not (OP(w2)==31 and XO(w2)&0x1FF==266 and RT(w2)==rx): return "no add"
        if not (OP(w3)==31 and XO(w3)==986): return "no extsw"
        re_, rl = RA(w3), RT(w3)
        if re_==RA(w2): rT=RB(w2)
        elif re_==RB(w2): rT=RA(w2)
        else: return "add/extsw mismatch"
        if not (OP(w4)==31 and XO(w4)==23 and RT(w4)==rl and rT in (RA(w4),RB(w4))): return "no lwzx"
        rS = RB(w4) if RA(w4)==rT else RA(w4)
        use = pc-16
        ws = {q: W(q) for q in range(a, e, 4)}
        if any(v is None for v in ws.values()): return "unreadable body"
        if any((2 in (OC.writes(v) if OC.writes(v) is not None else {2})) and v != 0xE8410028 for v in ws.values()): return "r2 written in function"
        # the shift and the table-base load: nearest linear defs before use (straight line, no branch target in between)
        tgt_in = set()
        for q, v in ws.items():
            br = OC.branch(v, q)
            if br and br[1] is not None and a <= br[1] < e: tgt_in.add(br[1])
        def lin_def(reg, frm):
            q = frm - 4
            while q >= a:
                v = ws[q]
                if OC.branch(v, q): return None
                wr = OC.writes(v)
                if wr is None: return None
                if reg in wr: return q
                if q in tgt_in: return None
                q -= 4
            return None
        sp = lin_def(rS, use); lp = lin_def(rT, use)
        if sp is None or lp is None: return "shift/base def not straight-line before use"
        S = sh2(ws[sp]); L = ws[lp]
        if not S or S[0] != rS: return "no index*4 shift"
        rI = S[1]
        if OP(L) != 32 or RT(L) != rT: return "base not lwz"
        rB = RA(L); d = OC.s16(L & 0xFFFF)
        # no write to rT/rS between their defs and use: guaranteed by lin_def (nearest straight-line def)
        if rB == 2:
            base = r32((toc + d) & 0xFFFFFFFF); how = "lwz(r2)"
        else:
            defs = [q for q, v in ws.items() if rB in (OC.writes(v) or set())]
            if len(defs) != 1: return "base reg has %d defs" % len(defs)
            dq = defs[0]; dv = ws[dq]
            if OP(dv) == 32 and RA(dv) == 2 and RT(dv) == rB: ptr = r32((toc + OC.s16(dv & 0xFFFF)) & 0xFFFFFFFF)
            elif OP(dv) == 14 and RA(dv) == 2 and RT(dv) == rB: ptr = (toc + OC.s16(dv & 0xFFFF)) & 0xFFFFFFFF
            else: return "base reg def not from r2"
            r = reach(a, e, [a], {lp}, None, pc, visit=None) if False else None
            # dominance: lp unreachable from entry when dq is removed
            rr = reach(a, e, [a], {dq}, None, pc)
            if rr is None: return "unknown indirect flow"
            if lp in rr: return "base reg def does not dominate"
            if ptr is None: return "toc ptr unreadable"
            base = r32((ptr + d) & 0xFFFFFFFF); how = "lwz(r%d<-r2)" % rB
        if base is None: return "toc entry unreadable"
        # guard search: any cmp crF on rI (or on the source of a single copy into rI) followed linearly by a bgt/ble/bgtlr crF
        cands = []
        for q, v in ws.items():
            if OP(v) == 10:
                crf = fld(v, 6, 8); rX = RA(v); n = v & 0xFFFF
                p = q + 4; ok = True
                while p < e:
                    x = ws[p]
                    if p in tgt_in: ok = False; break
                    br = OC.branch(x, p)
                    if br:
                        bo, bi = fld(x, 6, 10), fld(x, 11, 15)
                        if bi == crf * 4 + 1 and br[3] and not br[2] and br[0] in ("b", "blr"):
                            if bo in (12, 13): cands.append((q, p, crf, rX, n, "gt", br[1]))
                            elif bo in (4, 5) and br[0] == "b": cands.append((q, p, crf, rX, n, "le", br[1]))
                        break
                    wr = OC.writes(x)
                    if wr is None or (rX in wr and not (copy32(x) and copy32(x)[1] == rX and copy32(x)[0] != rX)): ok = False; break
                    if (OP(x) in (10, 11) or (OP(x) == 31 and XO(x) in (0, 32))) and fld(x, 6, 8) == crf: ok = False; break
                    if crf == 0 and ((x & 1) and OP(x) in (31, 20, 21, 23, 30) or OP(x) in (28, 29)): ok = False; break
                    p += 4
        for (cq, gq, crf, rX, n, kind, bt) in cands:
            inr = gq + 4 if kind == "gt" else bt
            dflt = bt if kind == "gt" else gq + 4
            # 1) every path entry->use crosses the in-range edge
            rr = reach(a, e, [a], set(), (gq, inr), pc)
            if rr is None: return "unknown indirect flow"
            if use in rr or sp in rr: continue
            # 2) index register protected from the in-range edge to the shift
            cp = None
            if rX != rI:
                cps = [q for q, v in ws.items() if copy32(v) and copy32(v)[0] == rI and copy32(v)[1] == rX]
                if len(cps) != 1: continue
                cp = cps[0]
            lin = cp is not None and cq < cp < gq      # copy sits in the straight cmp..guard segment (already scanned)
            bad = []
            def vis(q, w):
                wr = OC.writes(w) or set()
                if q == cp: return False
                if rI in wr or (cp is not None and not lin and rX in wr): bad.append(q); return True
                return False
            rr2 = reach(a, e, [inr], {sp, gq, cq}, None, pc, visit=vis)
            if rr2 is None: return "unknown indirect flow"
            if rr2 == "hit": continue
            if cp is not None and not lin:
                rr3 = reach(a, e, [inr], {cp, gq, cq}, None, pc)
                if rr3 is None or sp in rr3: continue
            if cp is not None and not copy32(ws[cp])[2] and False: pass
            # 3) shift form safety
            kindS, mb = S[2], S[3]
            z32 = cp is not None and copy32(ws[cp])[2]
            if kindS == "rldicr" and not z32: continue
            if kindS == "rldic" and mb < 30 and not z32: continue
            if kindS == "rlwinm" and n * 4 >= (1 << (32 - mb)): continue
            if n + 1 > 4096: return "table too large"
            tgs = []
            for k in range(n + 1):
                v = r32(base + 4 * k)
                if v is None: return "table unreadable"
                tgs.append((base + OC.s32(v)) & 0xFFFFFFFF)
            return {"default": dflt, "bound_pc": cq, "guarded_from": gq + 4, "bctr": pc, "base": base, "n": n + 1, "targets": tgs,
                    "table_words": [base + 4 * k for k in range(n + 1)], "guard": kind, "base_how": how, "copy": cp}
        return "no dominating cmplwi guard" if cands else "no cmplwi+branch guard in function"
    return resolve


def load_labels(scan_path):
    """lifted loc_ labels per function start from the hub funcmap_scan.json (read-only)."""
    with open(scan_path, encoding="utf-8") as f:
        sc = json.load(f)["files"]
    labels = {}
    for fn, v in sc.items():
        for a, lf in v["data"].items():
            labels[int(a)] = set(lf[6])
    return labels


def load_targets(path):
    """targets.txt lines: start end toc [..] (hex) -> {start: (end, toc)}"""
    out = {}
    with open(path) as f:
        for l in f:
            p = l.split()
            if len(p) >= 3:
                out[int(p[0], 16)] = (int(p[1], 16), int(p[2], 16))
    return out


class Verifier:
    def __init__(self, elf, labels=None):
        self.elf = elf
        self.labels = labels
        self.VER = {}
        self.resolve = _build(self.r32, self.VER)

    def r32(self, a):
        return self.elf.u32(a)

    def verify_one(self, a, e, toc, switch_pc, ghidra_cases):
        """-> (True, table dict) or (False, reason)"""
        s = switch_pc
        if self.r32(s) != BCTR:
            return False, "switch not a bctr"
        j = self.resolve(a, e, toc, s)
        if isinstance(j, str):
            return False, j
        gs = set(ghidra_cases)
        ours = set(j["targets"])
        if gs not in (ours, ours | ({j["default"]} if j["default"] is not None else set())):
            return False, "targets differ from Ghidra"
        if not all(a <= v < e for v in ours):
            return False, "target outside function"
        if self.labels is not None and not all(v in self.labels.get(a, set()) for v in ours if v != a):
            return False, "target without lifted loc_ label"
        return True, j

    def verify_all(self, ghidra_rows, targets, rounds=3):
        """Same 3-round order as jt2: tables accepted in one round let other tables in the same function resolve."""
        acc, rej = {}, []
        for it in range(rounds):
            for x in ghidra_rows:
                a = int(x["func"], 16)
                if a not in targets:
                    continue
                e, toc = targets[a]
                for tb in x.get("tables", []):
                    s = int(tb["switch"], 16)
                    key = "%08X" % s
                    if key in acc:
                        continue
                    ok, res = self.verify_one(a, e, toc, s, [int(v, 16) for v in tb["cases"]])
                    if ok:
                        acc[key] = dict(res, func="%08X" % a, ghidra_cases=len(set(tb["cases"])))
                        self.VER[s] = set(res["targets"])
                    elif it == rounds - 1:
                        rej.append((x["func"], tb["switch"], res))
        return acc, rej
