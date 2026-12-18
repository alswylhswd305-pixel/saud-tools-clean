# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""resolve-yellow: diagnose every yellow funcmap row, apply the strategy that matches its cause, and re-check.

    python -m forge resolve-yellow --config games/<TITLE_ID>/game_config.toml [--out DIR]
    python -m forge resolve-yellow --elf <EBOOT.elf> --funcmap <funcmap.json> [--out DIR]

Clean-room, pure Python, read-only on the ELF and the funcmap (SHA-256 before and after). Writes only into a fresh
output folder: resolve_yellow.json, resolve_yellow.md, resolve_yellow_map.json (side copy of the map with the new
statuses) and guarded_snippets.h (only when at least one row became "guarded").

Statuses (each bucket is reported on its own; "guarded", "not_code" and "interior_label" are NEVER counted as green):
  green           only when a concrete, auditable proof record is attached (today only: proven interior label of a
                  GREEN parent function).
  interior_label  proven interior label of a parent that is not green (merged into the parent; not a function).
  guarded         unbounded jump table without a proven bounds check: a C bounds guard (log + trap) is emitted.
  not_code        every word of the row is proven data / padding and nothing references it.
  yellow / red    unchanged.

Strategies by diagnosis:
  interior_label        enclosed in one parent row; no OPD descriptor; no external b/bc/bl; no fall-through from
                        outside the parent; not an EH landing pad; no aligned data word / lis+addi materialisation /
                        jump-table entry from outside the parent names it.
  unbounded_jump_table  jump table recovered by forge.jump_tables; a cmplwi/cmplw/cmpli/cmpwi + conditional branch is
                        searched backwards, checked for dominance (CFG dominators) and for the index register; if
                        verified the proof is recorded (the row is green only if the table bound was its only open
                        reason); otherwise a guard is emitted and the row becomes "guarded".
  unknown_callers       OPD descriptors, aligned data pointers, lis/addis + addi/ori materialisations and the stores
                        of those values are collected as caller provenance. Reachability evidence only: it never
                        makes a row green by itself.
  eh_only               .eh_frame (CIE/FDE) and LSDA (GCC call-site tables) parsed from the ELF; an FDE whose pc_begin
                        is the row, or an LSDA landing pad inside the row, is recorded as EH evidence only.
  untranslated_words    words classified as valid PPC instructions vs data (zero words, nop padding, ASCII, float or
                        pointer tables). Proven data rows -> "not_code". Valid-looking words are listed for review.
  other                 recorded with the map's own reason; no strategy applies.

Rows under a standing "hold:" decision recorded in the map are diagnosed and analysed, but their status is never
changed (the decision belongs to the map owner).
"""
import bisect
import collections
import hashlib
import json
import os
import struct

from . import elfio, jump_tables as JT, outputs, ppcbits as B

STATUSES = ("green", "guarded", "not_code", "interior_label", "yellow", "red")
DIAGNOSES = ("interior_label", "unbounded_jump_table", "unknown_callers", "eh_only", "untranslated_words", "other")
NOP = 0x60000000


def H(a):
    return "0x%08X" % a


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


# ------------------------------------------------------------------------------ map loading (pass10r / Proofline)
def load_rows(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    rows = d.get("rows") if isinstance(d, dict) else d
    if isinstance(rows, dict):
        rows = list(rows.values())
    out = []
    for r in rows:
        if not isinstance(r, dict) or "addr" not in r:
            continue
        a = outputs.hx(r["addr"])
        sz = int(r.get("size") or 0)
        e = outputs.hx(r["end"]) if r.get("end") else a + sz
        if e <= a:
            e = a + 4
        out.append({"addr": a, "end": e, "state": r.get("state") or r.get("status") or "", "why": str(r.get("why") or ""),
                    "evidence": r.get("evidence") if isinstance(r.get("evidence"), str) else json.dumps(r.get("evidence") or ""),
                    "name": r.get("name") or "", "raw": r})
    out.sort(key=lambda x: x["addr"])
    return d, out


# ------------------------------------------------------------------------------ ELF sections / EH parsing
def sections(elf):
    b = elf.b
    shoff = struct.unpack(">Q", b[0x28:0x30])[0]
    shn = struct.unpack(">H", b[0x3C:0x3E])[0]
    out = []
    if shoff and shoff + 64 * shn <= len(b):
        for i in range(shn):
            nm, ty, fl, ad, off, sz = struct.unpack(">IIQQQQ", b[shoff + 64 * i: shoff + 64 * i + 40])
            out.append((i, ty, fl, ad, off, sz))
    return out


class _Rd:
    def __init__(self, elf):
        self.elf = elf

    def u8(self, va):
        r = self.elf.read(va, 1)
        if r is None:
            raise ValueError("unmapped 0x%X" % va)
        return r[0]

    def u16(self, va):
        return struct.unpack(">H", self.elf.read(va, 2))[0]

    def u32(self, va):
        return struct.unpack(">I", self.elf.read(va, 4))[0]

    def u64(self, va):
        return struct.unpack(">Q", self.elf.read(va, 8))[0]

    def uleb(self, va):
        r = s = 0
        while True:
            b = self.u8(va); va += 1; r |= (b & 0x7F) << s; s += 7
            if not b & 0x80:
                return r, va

    def sleb(self, va):
        r = s = 0
        while True:
            b = self.u8(va); va += 1; r |= (b & 0x7F) << s; s += 7
            if not b & 0x80:
                if b & 0x40:
                    r -= 1 << s
                return r, va

    def enc(self, e, va):
        if e == 0xFF:
            return None, va
        fmt, app, at = e & 0x0F, e & 0x70, va
        if fmt in (0x00, 0x04):
            v = self.u64(va); va += 8
        elif fmt == 0x01:
            v, va = self.uleb(va)
        elif fmt == 0x02:
            v = self.u16(va); va += 2
        elif fmt == 0x03:
            v = self.u32(va); va += 4
        elif fmt == 0x09:
            v, va = self.sleb(va)
        elif fmt == 0x0A:
            v = struct.unpack(">h", self.elf.read(va, 2))[0]; va += 2
        elif fmt == 0x0B:
            v = struct.unpack(">i", self.elf.read(va, 4))[0]; va += 4
        elif fmt == 0x0C:
            v = struct.unpack(">q", self.elf.read(va, 8))[0]; va += 8
        else:
            raise ValueError("DW_EH_PE format 0x%02X" % e)
        if app == 0x10:
            if v != 0:
                v = (v + at) & 0xFFFFFFFF
        elif app != 0x00:
            raise ValueError("DW_EH_PE application 0x%02X" % app)
        return v & 0xFFFFFFFF, va


def parse_eh(elf):
    """Find .eh_frame by its first CIE record and parse CIE/FDE + every LSDA. Returns dict (present=False if none)."""
    b = elf.b
    rd = _Rd(elf)
    found = None
    for i, ty, fl, ad, off, sz in sections(elf):
        if ty != 1 or sz < 16 or not ad or elf.read(ad, 16) is None:
            continue
        L, cid = struct.unpack(">II", b[off:off + 8])
        if 8 <= L < sz and cid == 0 and b[off + 8] in (1, 3) and b[off + 9:off + 10] == b"z":
            found = (i, ad, sz)
            break
    res = {"present": bool(found), "eh_frame": None, "cies": 0, "fdes": 0, "lsdas": 0, "landing_pads": 0, "problems": []}
    fde_by_pc, pads = {}, collections.defaultdict(list)
    if not found:
        res["_fde_by_pc"], res["_pads"] = fde_by_pc, pads
        return res
    si, base, size = found
    res["eh_frame"] = H(base)
    cies, fdes = {}, []
    va = base
    try:
        while va < base + size:
            L = rd.u32(va)
            if L == 0:
                break
            if L == 0xFFFFFFFF:
                res["problems"].append("64-bit DWARF length at %s" % H(va)); break
            body = va + 4; nxt = body + L; cid = rd.u32(body)
            if cid == 0:
                p = body + 4; ver = rd.u8(p); p += 1
                aug = b""
                while rd.u8(p):
                    aug += bytes([rd.u8(p)]); p += 1
                p += 1
                _, p = rd.uleb(p); _, p = rd.sleb(p)
                if ver == 1:
                    p += 1
                else:
                    _, p = rd.uleb(p)
                info = {"aug": aug.decode("latin1"), "lsda_enc": 0xFF, "fde_enc": 0x00, "personality": None}
                if aug.startswith(b"z"):
                    _, p = rd.uleb(p); q = p
                    for ch in aug[1:]:
                        if ch == ord("P"):
                            pe = rd.u8(q); q += 1
                            pv, q = rd.enc(pe & 0x7F, q)
                            info["personality"] = rd.u32(pv) if (pe & 0x80 and pv) else pv
                        elif ch == ord("L"):
                            info["lsda_enc"] = rd.u8(q); q += 1
                        elif ch == ord("R"):
                            info["fde_enc"] = rd.u8(q); q += 1
                cies[va] = info
            else:
                c = cies.get(body - cid)
                if c is None:
                    res["problems"].append("FDE %s unknown CIE" % H(va)); va = nxt; continue
                p = body + 4
                pc, p = rd.enc(c["fde_enc"], p)
                rng, p = rd.enc(c["fde_enc"] & 0x0F, p)
                lsda = None
                if c["aug"].startswith("z"):
                    _, p = rd.uleb(p)
                    if c["lsda_enc"] != 0xFF:
                        lsda, _ = rd.enc(c["lsda_enc"], p)
                fdes.append({"at": va, "pc": pc, "end": pc + rng, "lsda": lsda or None, "personality": c["personality"]})
            va = nxt
    except Exception as ex:  # report, never hide
        res["problems"].append("eh_frame parse stopped: %s" % ex)
    lsdas = {}
    for f in fdes:
        fde_by_pc.setdefault(f["pc"], f)
        if not f["lsda"] or f["lsda"] in lsdas:
            continue
        try:
            lsdas[f["lsda"]] = parse_lsda(rd, f["lsda"])
        except Exception as ex:
            res["problems"].append("LSDA %s: %s" % (H(f["lsda"]), ex))
    npad = 0
    for f in fdes:
        L = lsdas.get(f["lsda"]) if f["lsda"] else None
        if not L:
            continue
        lpstart = L["lpstart"] if L["lpstart"] is not None else f["pc"]
        for s in L["sites"]:
            if s["lp"]:
                pads[(lpstart + s["lp"]) & 0xFFFFFFFF].append({"fde": H(f["at"]), "fde_pc": H(f["pc"]), "fde_end": H(f["end"]),
                                                               "lsda": H(f["lsda"]), "site_start": H((lpstart + s["start"]) & 0xFFFFFFFF)})
                npad += 1
    res.update(cies=len(cies), fdes=len(fdes), lsdas=len(lsdas), landing_pads=npad,
               personalities=sorted({H(c["personality"]) for c in cies.values() if c["personality"]}))
    res["_fde_by_pc"], res["_pads"] = fde_by_pc, pads
    return res


def parse_lsda(rd, a):
    p = a
    lpstart_enc = rd.u8(p); p += 1
    lpstart = None
    if lpstart_enc != 0xFF:
        lpstart, p = rd.enc(lpstart_enc, p)
    tt = rd.u8(p); p += 1
    if tt != 0xFF:
        _, p = rd.uleb(p)
    cs_enc = rd.u8(p); p += 1
    cs_len, p = rd.uleb(p); cs_end = p + cs_len
    sites = []
    while p < cs_end:
        st, p = rd.enc(cs_enc, p); ln, p = rd.enc(cs_enc, p); lp, p = rd.enc(cs_enc, p); act, p = rd.uleb(p)
        sites.append({"start": st, "len": ln, "lp": lp, "action": act})
    return {"lpstart": lpstart, "sites": sites}


# ------------------------------------------------------------------------------ whole-image indexes
class Image:
    def __init__(self, elf, rows, toc=None):
        self.elf = elf
        self.rows = rows
        self.by_addr = {r["addr"]: r for r in rows}
        self.starts = [r["addr"] for r in rows]
        self.toc = toc if toc is not None else JT._default_toc(elf)
        self.exec_ranges = [(lo, hi) for lo, hi, _o, fl in elf.segs if fl & 1]
        self.data_ranges = [(lo, hi) for lo, hi, _o, fl in elf.segs if not fl & 1]
        self._branches()
        self._pointers()
        self.eh = parse_eh(elf)
        self._tables()

    def containing(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        while i >= 0:
            r = self.rows[i]
            if r["addr"] <= a < r["end"]:
                return r
            if r["end"] <= a and i < len(self.rows) - 1 and self.rows[i + 1]["addr"] > a:
                return None
            i -= 1
        return None

    def word(self, a):
        return self.elf.u32(a)

    def _branches(self):
        """target -> [(pc, link, conditional)] for every b / bc word in executable segments (not inside not_code rows)."""
        self.btargets = collections.defaultdict(list)
        nc = [(r["addr"], r["end"]) for r in self.rows if r["state"] == "not_code"]
        nc.sort()
        nc_starts = [x[0] for x in nc]

        def in_notcode(pc):
            i = bisect.bisect_right(nc_starts, pc) - 1
            return i >= 0 and nc[i][0] <= pc < nc[i][1]
        for lo, hi, _o, fl in self.elf.segs:
            if not fl & 1:
                continue
            ws = self.elf.words(lo, (hi - lo) // 4) or []
            for k, w in enumerate(ws):
                op = B.OP(w)
                if op not in (16, 18):
                    continue
                pc = lo + 4 * k
                br = B.branch(w, pc)
                if br is None or in_notcode(pc):
                    continue
                self.btargets[br[1]].append((pc, br[2], br[3]))

    def _pointers(self):
        """aligned data words -> locations; OPD descriptors (code, toc) in non-executable segments."""
        self.data_words = collections.defaultdict(list)
        self.opd = collections.defaultdict(list)
        for lo, hi, _o, fl in self.elf.segs:
            if fl & 1:
                continue
            ws = self.elf.words(lo, (hi - lo) // 4) or []
            for k, w in enumerate(ws):
                self.data_words[w].append(lo + 4 * k)
            for k in range(0, len(ws) - 1, 2):
                c, t = ws[k], ws[k + 1]
                if (c & 3) == 0 and self.elf.is_exec(c) and t and not self.elf.is_exec(t) and self.elf.seg_of(t):
                    self.opd[c].append(lo + 4 * k)
        # lis / addis rD,0,hi ... addi/ori rT,rD,lo  (within 8 words) materialising a constant
        self.built = collections.defaultdict(list)
        for lo, hi, _o, fl in self.elf.segs:
            if not fl & 1:
                continue
            ws = self.elf.words(lo, (hi - lo) // 4) or []
            for k, w in enumerate(ws):
                if B.OP(w) != 15 or B.RA(w) not in (0, 2):
                    continue
                hi16 = B.s16(w & 0xFFFF) << 16
                if B.RA(w) == 2:
                    if self.toc is None:
                        continue
                    hi16 = self.toc + hi16
                rd = B.RT(w)
                for j in range(k + 1, min(len(ws), k + 9)):
                    w2 = ws[j]
                    op2 = B.OP(w2)
                    if op2 == 14 and B.RA(w2) == rd:
                        v = (hi16 + B.s16(w2 & 0xFFFF)) & 0xFFFFFFFF
                        self.built[v].append({"pc": H(lo + 4 * j), "kind": "lis+addi", "reg": B.RT(w2)})
                        break
                    if op2 == 24 and B.RT(w2) == rd:
                        v = ((hi16 & 0xFFFFFFFF) | (w2 & 0xFFFF)) & 0xFFFFFFFF
                        self.built[v].append({"pc": H(lo + 4 * j), "kind": "lis+ori", "reg": B.RA(w2)})
                        break
                    if op2 == 15 and B.RT(w2) == rd:
                        break
                    wr = B.writes(w2)
                    if wr is None or rd in wr:
                        break

    def _tables(self):
        """jump-table targets across the image (from forge.jump_tables) -> target -> [bctr pc]."""
        self.jt_targets = collections.defaultdict(list)
        self.tables_by_func = collections.defaultdict(list)
        ranges_rows = [r for r in self.rows if r["state"] != "not_code"]
        for r in ranges_rows:
            n = (r["end"] - r["addr"]) // 4
            if n <= 0 or n > 200000:
                continue
            ws = self.elf.words(r["addr"], n)
            if not ws or not any(JT._is_bctr(w) for w in ws):
                continue
            insns = [(r["addr"] + 4 * i, w) for i, w in enumerate(ws)]
            for idx, (_pc, w) in enumerate(insns):
                if not JT._is_bctr(w):
                    continue
                try:
                    t = JT._analyze_bctr(self.elf, insns, idx, (r["addr"], r["end"], r["name"], r["state"]), self.toc)
                except Exception:
                    t = None
                if t:
                    t["_idx"] = idx
                    self.tables_by_func[r["addr"]].append(t)
                    for e in t["entries"]:
                        self.jt_targets[int(e["target"], 16)].append(int(t["bctr_pc"], 16))


# ------------------------------------------------------------------------------ instruction classification
_D_OK = set(range(7, 16)) | set(range(32, 56)) | {2, 3, 10, 11}
_X31 = {0, 4, 8, 10, 11, 19, 20, 21, 23, 24, 26, 27, 28, 32, 40, 53, 54, 55, 58, 60, 83, 87, 104, 119, 124, 136, 138,
        144, 146, 150, 151, 183, 202, 210, 215, 232, 233, 234, 235, 247, 266, 278, 279, 284, 311, 316, 339, 341, 343,
        373, 375, 407, 412, 439, 444, 457, 459, 476, 489, 491, 512, 533, 534, 535, 536, 539, 566, 567, 595, 597, 598,
        599, 631, 662, 663, 695, 725, 727, 759, 790, 792, 794, 824, 854, 918, 922, 954, 982, 983, 986, 1014}
_X19 = {0, 16, 33, 129, 150, 193, 225, 257, 289, 449, 528}
_FP = set(range(48, 56))


def classify_word(w, pc, elf):
    """-> 'zero' | 'nop' | 'ascii' | 'insn' | 'pointer' | 'unknown'"""
    if w == 0:
        return "zero"
    if w == NOP:
        return "nop"
    op = B.OP(w)
    valid = False
    if op in _D_OK or op in (16, 18) or op in (20, 21, 23) or op in (24, 25, 26, 27, 28, 29) or op in (30, 58, 62):
        valid = True
    elif op == 19 and B.XO10(w) in _X19:
        valid = True
    elif op == 31 and B.XO10(w) in _X31:
        valid = True
    elif op in (59, 63):
        valid = True
    elif op in (17,) and (w & 3) == 2:
        valid = True
    bb = w.to_bytes(4, "big")
    is_ascii = all(32 <= c < 127 or c == 0 for c in bb) and sum(1 for c in bb if 32 <= c < 127) >= 3
    if is_ascii and (not valid or b"\0" in bb):
        return "ascii"      # printable text; a NUL byte inside the word marks a terminated string
    if valid:
        return "insn"
    if (w & 3) == 0 and elf.seg_of(w) is not None:
        return "pointer"
    return "unknown"


# ------------------------------------------------------------------------------ jump-table bounds (dominance)
def _is_term(w):
    br = B.branch(w, 0)
    if br and not br[2] and not br[3]:
        return True
    return False


def build_cfg(insns, jt_targets_of):
    idx = {pc: i for i, (pc, _) in enumerate(insns)}
    succ = collections.defaultdict(set)
    for i, (pc, w) in enumerate(insns):
        op = B.OP(w)
        nxt = i + 1 if i + 1 < len(insns) else None
        br = B.branch(w, pc)
        if br and br[0] == "b" and not br[2]:
            if br[3]:
                if nxt is not None:
                    succ[i].add(nxt)
                if br[1] in idx:
                    succ[i].add(idx[br[1]])
            else:
                if br[1] in idx:
                    succ[i].add(idx[br[1]])
            continue
        if br and br[0] in ("blr", "bctr") and not br[2]:
            if br[3]:
                if nxt is not None:
                    succ[i].add(nxt)
            elif br[0] == "bctr":
                for t in jt_targets_of.get(pc, []):
                    if t in idx:
                        succ[i].add(idx[t])
            continue
        if op == 17 or (op == 3) or w == 0x7FE00008:
            continue
        if nxt is not None:
            succ[i].add(nxt)
    return succ


def dominators(n, succ, entry=0):
    preds = collections.defaultdict(set)
    for u, vs in succ.items():
        for v in vs:
            preds[v].add(u)
    reach = set()
    st = [entry]
    while st:
        u = st.pop()
        if u in reach:
            continue
        reach.add(u)
        st.extend(succ.get(u, ()))
    dom = {i: set(reach) for i in reach}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for i in reach:
            if i == entry:
                continue
            ps = [p for p in preds[i] if p in reach]
            new = set(reach)
            for p in ps:
                new &= dom[p]
            new.add(i)
            if new != dom[i]:
                dom[i] = new
                changed = True
    return dom, reach


def _cmp_info(w):
    op = B.OP(w)
    if op in (10, 11):
        L = B.fld(w, 10, 10)
        return {"crf": B.fld(w, 6, 8), "reg": B.RA(w), "imm": (w & 0xFFFF) if op == 10 else B.s16(w & 0xFFFF),
                "unsigned": op == 10, "bits": 64 if L else 32, "form": ("cmpl" if op == 10 else "cmp") + ("di" if L else "wi")}
    if op == 31 and B.XO10(w) in (0, 32):
        L = B.fld(w, 10, 10)
        return {"crf": B.fld(w, 6, 8), "reg": B.RA(w), "rb": B.RB(w), "imm": None, "unsigned": B.XO10(w) == 32,
                "bits": 64 if L else 32, "form": ("cmpl" if B.XO10(w) == 32 else "cmp") + ("d" if L else "w")}
    return None


def _writes_reg(w, r):
    wr = B.writes(w)
    return wr is None or r in wr


def index_reg_of_table(insns, load_hint_bctr_idx):
    """Trace the index register feeding the table load of the bctr at index load_hint_bctr_idx."""
    ctr = None
    j = None
    for k in range(load_hint_bctr_idx - 1, max(-1, load_hint_bctr_idx - 20), -1):
        s = JT._mtctr_src(insns[k][1])
        if s is not None:
            ctr, j = s, k
            break
    if ctr is None:
        return None, None
    cur = ctr
    for k in range(j - 1, max(-1, j - 24), -1):
        pc, w = insns[k]
        op = B.OP(w)
        xo = B.XO10(w) if op == 31 else -1
        if op == 31 and xo == 266 and B.RT(w) == cur:        # add cur, base, offset
            return None, k  # offset unknown yet; continue on both? handled below
        if op == 21 and B.RA(w) == cur:
            cur = B.RT(w); continue
        if op == 31 and xo in (986, 922, 954) and B.RA(w) == cur:
            cur = B.RT(w); continue
        if op == 31 and xo in (23, 341, 343, 279, 87) and B.RT(w) == cur:
            ra, rb = B.RA(w), B.RB(w)
            return (rb, ra), k
    return None, None


def find_bounds_check(insns, bctr_idx, table, dom, idx_of):
    """Search backwards from the bctr for a compare+conditional branch on the table index that dominates the bctr."""
    bctr_pc = insns[bctr_idx][0]
    pair, load_k = index_reg_of_table(insns, bctr_idx)
    idx_regs = set(pair) if pair else set()
    doms = dom.get(bctr_idx, set())
    notes = []
    for k in range(bctr_idx - 1, max(-1, bctr_idx - 64), -1):
        pc, w = insns[k]
        if B.OP(w) != 16:
            continue
        bo, bi = B.fld(w, 6, 10), B.fld(w, 11, 15)
        if (bo & 0x14) == 0x14 or not (bo & 0x04):
            continue
        crf, cc = bi >> 2, bi & 3
        # compare feeding this branch on the same CR field, not overwritten in between
        cmp_k = None
        for m in range(k - 1, max(-1, k - 16), -1):
            ci = _cmp_info(insns[m][1])
            if ci and ci["crf"] == crf:
                cmp_k = m
                break
        if cmp_k is None:
            continue
        ci = _cmp_info(insns[cmp_k][1])
        if k not in doms:
            notes.append("branch at %s does not dominate bctr %s" % (H(pc), H(bctr_pc)))
            continue
        if idx_regs and ci["reg"] not in idx_regs and ci.get("rb") not in idx_regs:
            notes.append("compare at %s tests r%d, not the table index %s" % (H(insns[cmp_k][0]), ci["reg"], sorted(idx_regs)))
            continue
        if not ci["unsigned"]:
            notes.append("compare at %s is signed; unsigned bound not established" % H(insns[cmp_k][0]))
            continue
        # index register must not be rewritten between the compare and the table load
        changed = any(_writes_reg(insns[t][1], ci["reg"]) for t in range(cmp_k + 1, bctr_idx))
        if changed:
            notes.append("index r%d rewritten between compare %s and bctr" % (ci["reg"], H(insns[cmp_k][0])))
            continue
        bound = None
        if ci["imm"] is not None:
            true_taken = bool(bo & 0x08)
            tgt = B.branch(w, pc)[1]
            n = table.get("entry_count")
            if cc == 1:          # GT
                bound = ci["imm"] + 1 if true_taken else None
                if not true_taken:
                    bound = ci["imm"] + 1   # ble: in-range path is the target; checked below
            elif cc == 0:        # LT
                bound = ci["imm"]
            elif cc == 2:        # EQ
                notes.append("equality branch at %s is not a range check" % H(pc))
                continue
            # the out-of-range successor must not reach the bctr: verified by dominance already for the
            # common 'bgt default' form (default lies outside the fall-through path). Check the in-range edge:
            in_range_next = None
            if cc == 1 and true_taken:
                in_range_next = k + 1          # fall-through is r <= imm
            elif cc == 1 and not true_taken:
                in_range_next = idx_of.get(tgt)  # ble target is r <= imm
            elif cc == 0 and not true_taken:
                in_range_next = k + 1          # bge fall-through? unsigned: bge = not LT -> r >= imm : not an upper bound
                notes.append("bge at %s is a lower-bound test, not an upper bound" % H(pc))
                continue
            elif cc == 0 and true_taken:
                in_range_next = idx_of.get(tgt)  # blt target: r < imm
            if in_range_next is None:
                notes.append("in-range edge of %s leaves the function" % H(pc))
                continue
            if in_range_next != k + 1 and bctr_idx not in _reach_from(in_range_next, insns):
                notes.append("in-range target of %s does not reach the bctr" % H(pc))
                continue
            if bound is None:
                continue
            return {"cmp_pc": H(insns[cmp_k][0]), "compare": "%s cr%d,r%d,%d" % (ci["form"], crf, ci["reg"], ci["imm"]),
                    "branch_pc": H(pc), "branch_target": H(tgt), "index_register": "r%d" % ci["reg"], "bound": bound,
                    "dominates_bctr": True, "table_entries": n}, notes
        else:
            notes.append("register-register compare at %s: bound is not a constant" % H(insns[cmp_k][0]))
    return None, notes


def _reach_from(start, insns):
    return set(range(start, len(insns)))  # conservative forward window (targets checked separately)


def _reach(succ, start):
    seen, st = set(), [start]
    while st:
        u = st.pop()
        if u in seen:
            continue
        seen.add(u)
        st.extend(succ.get(u, ()))
    return seen


def _mr_sources(insns, k, reg):
    """registers that flow into reg at insns[k] through mr copies (bounded)."""
    srcs = {reg}
    cur = reg
    for j in range(k - 1, max(-1, k - 24), -1):
        w = insns[j][1]
        if B.OP(w) == 31 and B.XO10(w) == 444 and B.RA(w) == cur and B.RT(w) == B.RB(w):
            cur = B.RT(w)
            srcs.add(cur)
            continue
        if _writes_reg(w, cur):
            break
    return srcs


def _shift_source(insns, k, reg):
    """If reg is produced by slwi/rlwinm (or ext..) shortly before insns[k], return the sources of the shift input."""
    for j in range(k - 1, max(-1, k - 12), -1):
        w = insns[j][1]
        op = B.OP(w)
        xo = B.XO10(w) if op == 31 else -1
        if op == 21 and B.RA(w) == reg:
            return _mr_sources(insns, j, B.RT(w))
        if op == 31 and xo in (986, 922, 954, 24, 536) and B.RA(w) == reg:
            return _mr_sources(insns, j, B.RT(w))
        if op == 31 and xo == 444 and B.RA(w) == reg and B.RT(w) == B.RB(w):
            reg = B.RT(w)
            continue
        if _writes_reg(w, reg):
            return None
    return None


def index_sources(insns, bctr_idx):
    """Set of registers that may hold the table index for the bctr at bctr_idx (traced back through the load/shift)."""
    j = None
    ctr = None
    for k in range(bctr_idx - 1, max(-1, bctr_idx - 20), -1):
        s = JT._mtctr_src(insns[k][1])
        if s is not None:
            ctr, j = s, k
            break
    if ctr is None:
        return set(), None
    cur = ctr
    load_k = None
    for k in range(j - 1, max(-1, j - 24), -1):
        w = insns[k][1]
        op = B.OP(w)
        xo = B.XO10(w) if op == 31 else -1
        if op == 31 and xo == 444 and B.RA(w) == cur and B.RT(w) == B.RB(w):
            cur = B.RT(w); continue
        if op == 31 and xo == 266 and B.RT(w) == cur:          # add cur, base, offset -> follow the offset
            cur = B.RB(w); continue
        if op == 21 and B.RA(w) == cur:
            cur = B.RT(w); continue
        if op in (20, 23) and B.RA(w) == cur:                    # rlwimi / rlwnm
            cur = B.RT(w); continue
        if op == 31 and xo in (986, 922, 954, 24, 536) and B.RA(w) == cur:
            cur = B.RT(w); continue
        if op == 31 and xo in (23, 341, 343, 279, 87) and B.RT(w) == cur:
            load_k = k
            ra, rb = B.RA(w), B.RB(w)
            out = set()
            for r in (ra, rb):
                if not r:
                    continue
                src = _shift_source(insns, k, r)
                if src is None:
                    out |= _mr_sources(insns, k, r)      # unscaled operand (could be the index itself)
                else:
                    out |= src                          # scaled index
            return out, load_k
        if op in (32, 40, 34, 42) and B.RT(w) == cur:          # lwz/lhz/lbz/lha d(rA) : index folded into displacement
            return set(), k
        wr = B.writes(w)
        if wr is None or cur in wr:
            return {cur}, k
    return {cur}, load_k


def find_bounds_check(insns, bctr_idx, table, succ, dom):
    """Backwards search for cmplwi/cmplw/cmpli/cmpwi + conditional branch on the index that dominates the bctr.
    Returns (proof or None, notes)."""
    bctr_pc = insns[bctr_idx][0]
    idx_of = {pc: i for i, (pc, _) in enumerate(insns)}
    srcs, load_k = index_sources(insns, bctr_idx)
    doms = dom.get(bctr_idx, set())
    notes = []
    n_entries = table.get("entry_count")
    for k in range(bctr_idx - 1, max(-1, bctr_idx - 96), -1):
        pc, w = insns[k]
        if B.OP(w) != 16:
            continue
        bo, bi = B.fld(w, 6, 10), B.fld(w, 11, 15)
        if (bo & 0x14) == 0x14 or not (bo & 0x04):
            continue
        crf, cc = bi >> 2, bi & 3
        cmp_k = None
        for m in range(k - 1, max(-1, k - 16), -1):
            ci = _cmp_info(insns[m][1])
            if ci and ci["crf"] == crf:
                cmp_k = m
                break
            if B.OP(insns[m][1]) in (10, 11, 31) and False:
                break
        if cmp_k is None:
            continue
        ci = _cmp_info(insns[cmp_k][1])
        tgt = B.branch(w, pc)[1]
        true_taken = bool(bo & 0x08)
        if k not in doms or cmp_k not in doms:
            notes.append("check at %s/%s does not dominate bctr %s" % (H(insns[cmp_k][0]), H(pc), H(bctr_pc)))
            continue
        regs = {ci["reg"]} | ({ci["rb"]} if ci.get("rb") is not None else set())
        if not srcs or not (regs & srcs):
            notes.append("compare at %s tests r%d, not the table index (index sources %s)" % (
                H(insns[cmp_k][0]), ci["reg"], sorted("r%d" % r for r in srcs)))
            continue
        if not ci["unsigned"]:
            notes.append("compare at %s is signed; an unsigned upper bound is not established" % H(insns[cmp_k][0]))
            continue
        if ci["imm"] is None:
            notes.append("register compare at %s: the bound is not a constant" % H(insns[cmp_k][0]))
            continue
        if any(_writes_reg(insns[t][1], ci["reg"]) for t in range(cmp_k + 1, (load_k if load_k is not None else bctr_idx))):
            notes.append("compared register r%d is rewritten between %s and the table load" % (ci["reg"], H(insns[cmp_k][0])))
            continue
        # in-range / out-of-range successor
        if cc == 1 and true_taken:            # bgt -> default ; fall-through: index <= imm
            in_s, out_s, bound, kind = k + 1, idx_of.get(tgt), ci["imm"] + 1, "bgt default"
        elif cc == 1 and not true_taken:      # ble -> body ; target: index <= imm
            in_s, out_s, bound, kind = idx_of.get(tgt), k + 1, ci["imm"] + 1, "ble body"
        elif cc == 0 and true_taken:          # blt -> body ; target: index < imm
            in_s, out_s, bound, kind = idx_of.get(tgt), k + 1, ci["imm"], "blt body"
        else:
            notes.append("branch at %s (cc=%d) is not an upper-bound test" % (H(pc), cc))
            continue
        if in_s is None or in_s >= len(insns):
            notes.append("in-range edge of %s leaves the function" % H(pc))
            continue
        if bctr_idx not in _reach(succ, in_s):
            notes.append("in-range edge of %s does not reach bctr %s" % (H(pc), H(bctr_pc)))
            continue
        if out_s is not None and bctr_idx in _reach(succ, out_s):
            notes.append("out-of-range edge of %s still reaches bctr %s" % (H(pc), H(bctr_pc)))
            continue
        if n_entries is not None and bound < n_entries and table.get("bound_source") == "cmp_branch":
            notes.append("bound %d smaller than recovered entries %d" % (bound, n_entries))
        return {"rule": "RY-JT1 dominating unsigned bounds check", "cmp_pc": H(insns[cmp_k][0]),
                "compare": "%s cr%d,r%d,%d" % (ci["form"], crf, ci["reg"], ci["imm"]), "branch_pc": H(pc),
                "branch_kind": kind, "branch_target": H(tgt), "index_register": "r%d" % ci["reg"],
                "max_index_exclusive": bound, "bctr_pc": H(bctr_pc), "dominates_bctr": True,
                "out_of_range_edge_reaches_bctr": False, "table_va": table.get("table_va"),
                "recovered_entries": n_entries}, notes
    return None, notes


# ------------------------------------------------------------------------------ row helpers
def _row_words(elf, r):
    n = (r["end"] - r["addr"]) // 4
    if n <= 0:
        return []
    return elf.words(r["addr"], n) or []


def _is_hold(r):
    return r["why"].lower().startswith("hold:")


def enclosing_rows(img, r):
    """all other non-not_code rows P with P.addr < r.addr < P.end."""
    out = []
    i = bisect.bisect_right(img.starts, r["addr"]) - 1
    while i >= 0:
        p = img.rows[i]
        if p["addr"] < r["addr"]:
            if r["addr"] - p["addr"] > 0x40000:
                break
            if p["state"] != "not_code" and p["addr"] < r["addr"] < p["end"]:
                out.append(p)
        i -= 1
    return out


def parent_of(img, r):
    """Outermost enclosing row (the function that owns the label); a GREEN enclosing row wins over yellow ones."""
    enc = enclosing_rows(img, r)
    if not enc:
        return None
    greens = [p for p in enc if p["state"] == "green"]
    pool = greens or enc
    return min(pool, key=lambda p: (p["addr"], -p["end"]))


def _prev_word(img, a):
    return img.elf.u32(a - 4)


def interior_check(img, r, parent):
    X, ps, pe = r["addr"], parent["addr"], parent["end"]
    checks, fails = {}, []
    checks["enclosed"] = r["end"] <= pe
    if not checks["enclosed"]:
        fails.append("row end %s exceeds parent end %s" % (H(r["end"]), H(pe)))
    opd = img.opd.get(X, [])
    checks["opd_descriptors"] = [H(x) for x in opd]
    if opd:
        fails.append("OPD descriptor names %s" % H(X))
    ext, internal, ext_calls = [], [], []
    for pc, link, cond in img.btargets.get(X, []):
        if ps <= pc < pe:
            internal.append(pc)
        else:
            (ext_calls if link else ext).append(pc)
    checks["internal_branches"] = [H(x) for x in internal]
    checks["external_branches"] = [H(x) for x in ext]
    checks["external_calls_bl"] = [H(x) for x in ext_calls]
    if ext or ext_calls:
        fails.append("external b/bc/bl target %s" % ", ".join(H(x) for x in (ext + ext_calls)[:6]))
    pw = _prev_word(img, X)
    ft = False
    if pw is not None and X - 4 >= ps:
        ft = not _is_term(pw) and not (B.branch(pw, X - 4) and B.branch(pw, X - 4)[0] == "blr" and not B.branch(pw, X - 4)[2])
    elif pw is not None:
        ft = not _is_term(pw)
        if ft:
            fails.append("falls through from %s outside the parent" % H(X - 4))
    checks["fallthrough_from_prev_word"] = ft
    pads = img.eh["_pads"].get(X)
    checks["eh_landing_pad"] = bool(pads)
    if pads:
        fails.append("%s is an EH landing pad (entered by the unwinder)" % H(X))
    dptr = [x for x in img.data_words.get(X, []) if not (ps <= x < pe)]
    checks["data_pointers_outside_parent"] = [H(x) for x in dptr[:8]]
    if dptr:
        fails.append("aligned data word(s) equal to %s at %s" % (H(X), ", ".join(H(x) for x in dptr[:4])))
    bl = [b for b in img.built.get(X, []) if not (ps <= int(b["pc"], 16) < pe)]
    checks["materialisations_outside_parent"] = bl[:8]
    if bl:
        fails.append("lis+addi/ori builds %s outside the parent (%s)" % (H(X), bl[0]["pc"]))
    jt = [p for p in img.jt_targets.get(X, []) if not (ps <= p < pe)]
    checks["jump_table_targets_outside_parent"] = [H(x) for x in jt]
    if jt:
        fails.append("jump table at bctr %s targets %s from outside the parent" % (H(jt[0]), H(X)))
    if not internal and not ft:
        fails.append("no internal branch or fall-through from the parent reaches %s" % H(X))
    return (not fails), checks, fails


def caller_provenance(img, r):
    X = r["addr"]
    prov = {"opd_descriptors": [H(x) for x in img.opd.get(X, [])], "data_pointers_to_code": [],
            "data_pointers_to_opd": {}, "materialisations": [], "stores_of_materialised_value": []}
    opd_slots = set(img.opd.get(X, []))
    for x in img.data_words.get(X, []):
        if x not in opd_slots:
            prov["data_pointers_to_code"].append(H(x))
    for o in opd_slots:
        refs = [H(x) for x in img.data_words.get(o, [])]
        mats = img.built.get(o, [])
        if refs or mats:
            prov["data_pointers_to_opd"][H(o)] = {"data_words": refs[:8], "materialisations": mats[:8]}
    prov["materialisations"] = img.built.get(X, [])[:8]
    stores = []
    for m in img.built.get(X, []) + [mm for o in opd_slots for mm in img.built.get(o, [])]:
        pc = int(m["pc"], 16)
        reg = m["reg"]
        for j in range(1, 9):
            w = img.elf.u32(pc + 4 * j)
            if w is None:
                break
            op = B.OP(w)
            if op in (36, 62) and B.RT(w) == reg:       # stw / std rS
                stores.append({"store_pc": H(pc + 4 * j), "kind": "stw" if op == 36 else "std", "value_built_at": m["pc"]})
                break
            if op == 31 and B.XO10(w) in (151, 149) and B.RT(w) == reg:
                stores.append({"store_pc": H(pc + 4 * j), "kind": "stwx" if B.XO10(w) == 151 else "stdx", "value_built_at": m["pc"]})
                break
            if _writes_reg(w, reg):
                break
    prov["stores_of_materialised_value"] = stores[:8]
    direct = [(H(pc), "bl" if link else "b") for pc, link, cond in img.btargets.get(X, [])]
    prov["direct_b_bl"] = direct[:12]
    prov["found"] = bool(prov["opd_descriptors"] or prov["data_pointers_to_code"] or prov["data_pointers_to_opd"]
                         or prov["materialisations"] or direct)
    return prov


def eh_evidence(img, r):
    ev = {}
    f = img.eh["_fde_by_pc"].get(r["addr"])
    if f:
        ev["fde_starts_here"] = {"fde": H(f["at"]), "pc": H(f["pc"]), "end": H(f["end"]),
                                 "lsda": H(f["lsda"]) if f["lsda"] else None}
    pads = []
    for a, lst in img.eh["_pads"].items():
        if r["addr"] <= a < r["end"]:
            pads.append({"landing_pad": H(a), "from": lst[:3]})
    if pads:
        ev["landing_pads_in_row"] = sorted(pads, key=lambda x: x["landing_pad"])
    covering = [f for f in img.eh["_fde_by_pc"].values() if f["pc"] < r["addr"] < f["end"]]
    if covering:
        ev["inside_fde_of"] = [H(f["pc"]) for f in covering[:4]]
    return ev


def words_evidence(img, r):
    ws = _row_words(img.elf, r)
    cls = collections.Counter()
    kinds = []
    for i, w in enumerate(ws):
        c = classify_word(w, r["addr"] + 4 * i, img.elf)
        cls[c] += 1
        kinds.append(c)
    return ws, cls, kinds

# ------------------------------------------------------------------------------ diagnosis + strategies
def _refs_to(img, X):
    refs = {"direct_b_bc_bl": [H(pc) for pc, _l, _c in img.btargets.get(X, [])],
            "opd_descriptors": [H(x) for x in img.opd.get(X, [])],
            "aligned_data_words": [H(x) for x in img.data_words.get(X, [])],
            "lis_addi_materialisations": [m["pc"] for m in img.built.get(X, [])],
            "jump_table_targets": [H(p) for p in img.jt_targets.get(X, [])],
            "eh_landing_pad": bool(img.eh["_pads"].get(X))}
    refs["any"] = bool(refs["direct_b_bc_bl"] or refs["opd_descriptors"] or refs["aligned_data_words"]
                       or refs["lis_addi_materialisations"] or refs["jump_table_targets"] or refs["eh_landing_pad"])
    return refs


def padding_check(img, r):
    """Pure alignment padding: every word 0x60000000 (nop) or 0x00000000 (zero), no reference to any word of the row."""
    ws, cls, kinds = words_evidence(img, r)
    if not ws:
        return False, "row has no readable words"
    if not all(w in (NOP, 0) for w in ws):
        return False, "not pure padding"
    refs = _refs_to(img, r["addr"])
    inner = [H(a) for a in range(r["addr"] + 4, r["end"], 4) if _refs_to(img, a)["any"]]
    if refs["any"] or inner:
        return False, {"reason": "padding words but referenced", "refs": refs, "referenced_inner_words": inner}
    pw = _prev_word(img, r["addr"])
    return True, {"rule": "RY-PAD1 pure alignment padding, unreferenced",
                  "words": ["0x%08X" % w for w in ws], "word_count": len(ws),
                  "word_kinds": sorted({"nop 0x60000000" if w == NOP else "zero 0x00000000" for w in ws}),
                  "references": refs, "previous_word": ("0x%08X" % pw) if pw is not None else None,
                  "note": "every word is nop/zero padding and no branch, OPD descriptor, data word, lis+addi or jump table names any word of the row"}


def data_check(img, r):
    ws, cls, kinds = words_evidence(img, r)
    if not ws:
        return False, "row has no readable words", cls
    data_like = sum(cls[k] for k in ("zero", "nop", "ascii", "pointer", "unknown"))
    blob = b"".join(w.to_bytes(4, "big") for w in ws)
    text = blob.rstrip(b"\0")
    ascii_row = bool(ws) and len(text) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in text) \
        and sum(1 for c in text if 65 <= c < 123) * 2 >= len(text)
    refs = _refs_to(img, r["addr"])
    called = bool(refs["direct_b_bc_bl"] or refs["opd_descriptors"])
    info = {"word_classes": dict(cls), "references": refs, "ascii_text_row": ascii_row}
    if (data_like == len(ws) or ascii_row) and not called and not refs["any"]:
        info["rule"] = "RY-DATA1 every word is data-like (zero / nop / ASCII / pointer / invalid) and no b/bl/OPD names the row"
        return True, info, cls
    return False, info, cls


def _why_text(r):
    return (r["why"] + " " + r["evidence"]).lower()


def diagnose(img, r):
    reasons = []
    parent = parent_of(img, r)
    ws, cls, kinds = words_evidence(img, r)
    illegal = r["state"] == "red" or "illegal" in r["why"].lower() or cls["zero"] > 0
    pad_ok, _ = padding_check(img, r)
    tables = img.tables_by_func.get(r["addr"], [])
    why = _why_text(r)
    eh = eh_evidence(img, r)
    jt_reason = bool(tables) and ("computed_jump" in why or "jump table" in why or "not confirmed" in why
                                  or any(t.get("bound_source") != "cmp_branch" for t in tables))
    if pad_ok:
        reasons.append("pure alignment padding")
    if parent is not None:
        reasons.append("starts inside row %s" % H(parent["addr"]))
    if illegal:
        reasons.append("illegal / zero word in body")
    if jt_reason:
        reasons.append("jump table")
    blob = b"".join(w.to_bytes(4, "big") for w in ws)
    text = blob.rstrip(b"\0")
    ascii_row = bool(ws) and len(text) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in text) \
        and sum(1 for c in text if 65 <= c < 123) * 2 >= len(text)
    data_like = bool(ws) and not pad_ok and (all(k != "insn" for k in kinds) or ascii_row)
    if pad_ok or data_like:
        d = "untranslated_words"
        if data_like:
            reasons.append("no word of the row decodes as a valid PPC instruction")
    elif parent is not None:
        d = "interior_label"
    elif illegal:
        d = "untranslated_words"
    elif jt_reason:
        d = "unbounded_jump_table"
    elif eh.get("landing_pads_in_row") or "unwind" in why:
        d = "eh_only"
    else:
        prov = caller_provenance(img, r)
        if "start_check" in why or "no direct b/bl" in why or not prov["direct_b_bl"]:
            d = "unknown_callers"
        elif eh.get("fde_starts_here") and "callee not proven" not in why:
            d = "eh_only"
        else:
            d = "other"
    return d, reasons, parent, tables


def resolve_row(img, r):
    before = r["state"]
    d, reasons, parent, tables = diagnose(img, r)
    ent = {"addr": H(r["addr"]), "end": H(r["end"]), "before_status": before, "diagnosis": d,
           "diagnosis_notes": reasons, "map_reason": r["why"][:300], "strategy_tried": [], "after_status": before,
           "proof": None, "reason": None, "evidence": {}}
    hold = _is_hold(r)
    if hold:
        ent["standing_hold"] = True

    def finish(status, proof, reason):
        if hold and status != before:
            ent["after_status"] = before
            ent["proposed_status_blocked_by_hold"] = status
            ent["proof"] = proof
            ent["reason"] = "standing hold recorded in the map: status unchanged; " + (reason or "")
            return ent
        ent["after_status"] = status
        ent["proof"] = proof
        ent["reason"] = reason
        return ent

    ent["strategy_tried"].append("padding_check")
    pad_ok, pad = padding_check(img, r)
    if pad_ok:
        ent["diagnosis"] = "untranslated_words"
        return finish("not_code", pad, None)
    if isinstance(pad, dict):
        ent["evidence"]["padding"] = pad

    if d == "interior_label":
        ent["strategy_tried"].append("interior_label")
        ok, checks, fails = interior_check(img, r, parent)
        ent["evidence"]["interior"] = checks
        ent["parent"] = H(parent["addr"])
        ent["parent_status"] = parent["state"]
        if ok:
            proof = {"rule": "RY-INT1 interior label reached only from inside its parent", "parent": H(parent["addr"]),
                     "parent_end": H(parent["end"]), "parent_status": parent["state"], "checks": checks}
            if parent["state"] == "green":
                return finish("green", proof, None)
            return finish("interior_label", proof,
                          "merged into parent %s whose status is %s (not green)" % (H(parent["addr"]), parent["state"]))
        ent["reason"] = "; ".join(fails)
        ev = eh_evidence(img, r)
        if ev:
            ent["evidence"]["eh"] = ev
        return ent

    if d == "unbounded_jump_table":
        ent["strategy_tried"].append("jump_table_bounds")
        ws = _row_words(img.elf, r)
        insns = [(r["addr"] + 4 * i, w) for i, w in enumerate(ws)]
        results, guard_needed = [], []
        jt_t = {int(tt["bctr_pc"], 16): [int(e["target"], 16) for e in tt["entries"]] for tt in tables}
        succ = build_cfg(insns, jt_t)
        dom, _rs = dominators(len(insns), succ, 0)
        for t in tables:
            bpc = int(t["bctr_pc"], 16)
            bidx = next((i for i, (pc, _) in enumerate(insns) if pc == bpc), None)
            if bidx is None:
                continue
            proof, notes = find_bounds_check(insns, bidx, t, succ, dom)
            results.append({"bctr_pc": t["bctr_pc"], "table_va": t.get("table_va"), "entries": t.get("entry_count"),
                            "bound_source": t.get("bound_source"), "bounds_proof": proof, "notes": notes[:6]})
            if proof is None:
                guard_needed.append(t)
        ent["evidence"]["jump_tables"] = results
        if results and not guard_needed:
            proof = {"rule": "RY-JT1 every jump table of the row has a dominating unsigned bounds check",
                     "tables": [x["bounds_proof"] for x in results]}
            why = _why_text(r)
            only_bound = ("computed_jump" in why or "not confirmed" in why) and "callee not proven" not in why
            if only_bound:
                return finish("green", proof, None)
            ent["proof"] = proof
            ent["reason"] = "bounds check proven, but the row is yellow for another reason (%s); stays yellow" % r["why"][:120]
            return ent
        if guard_needed:
            ent["guards"] = [{"bctr_pc": t["bctr_pc"], "index_limit_exclusive": t.get("entry_count"),
                              "table_va": t.get("table_va")} for t in guard_needed]
            return finish("guarded", None, "no dominating bounds check verified; C bounds guard emitted (guarded, not proven)")
        ent["reason"] = "no jump table recovered for the bctr site(s)"
        return ent

    if d == "untranslated_words":
        ent["strategy_tried"].append("untranslated_words")
        ok, info, cls = data_check(img, r)
        ws = _row_words(img.elf, r)
        if isinstance(info, dict):
            info["non_instruction_words"] = [{"pc": H(r["addr"] + 4 * i), "word": "0x%08X" % w} for i, w in enumerate(ws)
                                            if classify_word(w, 0, img.elf) != "insn"][:16]
            info["valid_looking_words_for_lifter_review"] = [{"pc": H(r["addr"] + 4 * i), "word": "0x%08X" % w}
                                                            for i, w in enumerate(ws) if classify_word(w, 0, img.elf) == "insn"][:16]
        ent["evidence"]["words"] = info
        if ok:
            return finish("not_code", info, None)
        ent["reason"] = "row contains code or is referenced as code; not proven data"
        return ent

    if d == "eh_only":
        ent["strategy_tried"].append("eh_tables")
        ev = eh_evidence(img, r)
        ent["evidence"]["eh"] = ev
        ent["reason"] = ("EH evidence recorded (reachability only; EH evidence never makes a row green)" if ev
                         else "no FDE / LSDA entry names this row")
        return ent

    if d == "unknown_callers":
        ent["strategy_tried"].append("caller_provenance")
        prov = caller_provenance(img, r)
        ent["evidence"]["callers"] = prov
        ev = eh_evidence(img, r)
        if ev:
            ent["evidence"]["eh"] = ev
        ent["reason"] = ("caller provenance found (reachability evidence only; the row stays %s until its own proof)" % before
                         if prov["found"] else "no static reference (b/bl, OPD, data pointer, lis+addi) names this row")
        return ent

    ent["strategy_tried"].append("none")
    ent["evidence"]["callers"] = caller_provenance(img, r)
    ent["reason"] = "no strategy applies: " + (r["why"][:160] or "no reason recorded in the map")
    return ent


def guard_header(entries, title):
    L = ["/* guarded_snippets.h - generated by saud_ps3_forge resolve-yellow (%s)." % title,
         " * Each macro guards one jump table whose bounds check could not be proven.",
         " * A guarded row is NOT green: it is safe at runtime only because the guard logs and traps",
         " * when the index is out of range. Compatible with saud_mem_guard.h (define SAUD_RY_USE_MEM_GUARD",
         " * before including this file to make the guard available next to the memory guard).",
         " * Clean-room code. */",
         "#ifndef SAUD_GUARDED_SNIPPETS_H",
         "#define SAUD_GUARDED_SNIPPETS_H",
         "",
         "#include <stdint.h>",
         "#include <stdio.h>",
         "#include <stdlib.h>",
         "",
         "#ifdef SAUD_RY_USE_MEM_GUARD",
         "#include \"saud_mem_guard.h\"",
         "#endif",
         "",
         "static inline void saud_ry_bounds_fail(uint32_t bctr_pc, uint64_t index, uint64_t limit) {",
         "    fprintf(stderr, \"[saud resolve-yellow guard] bctr 0x%08X index %llu >= limit %llu\\n\",",
         "            bctr_pc, (unsigned long long)index, (unsigned long long)limit);",
         "    abort();",
         "}",
         "",
         "/* SAUD_RY_GUARD_JT(bctr_pc, index, limit): place before the computed jump of the table. */",
         "#define SAUD_RY_GUARD_JT(bctr_pc, index, limit) \\",
         "    do { if ((uint64_t)(index) >= (uint64_t)(limit)) saud_ry_bounds_fail((bctr_pc), (uint64_t)(index), (uint64_t)(limit)); } while (0)",
         ""]
    for e in entries:
        for g in e.get("guards", []):
            b = g["index_limit_exclusive"] or 0
            L.append("/* row %s, bctr %s, table %s: guarded with recovered entry count %s */" % (
                e["addr"], g["bctr_pc"], g["table_va"], b))
            L.append("#define SAUD_RY_GUARD_%s_%s(index) SAUD_RY_GUARD_JT(%su, (index), %su)" % (
                e["addr"][2:], g["bctr_pc"][2:], g["bctr_pc"], b))
    L += ["", "#endif /* SAUD_GUARDED_SNIPPETS_H */", ""]
    return "\n".join(L)


def counts(rows, override=None):
    c = {s: 0 for s in STATUSES}
    for r in rows:
        s = override.get(r["addr"], r["state"]) if override else r["state"]
        c[s] = c.get(s, 0) + 1
    return c


def analyze(elf_path, funcmap_path, toc=None, include_red=True):
    sha = {"elf": _sha(elf_path), "funcmap": _sha(funcmap_path)}
    elf = elfio.Elf(elf_path)
    raw, rows = load_rows(funcmap_path)
    img = Image(elf, rows, toc)
    todo = [r for r in rows if r["state"] == "yellow" or (include_red and r["state"] == "red")]
    entries = [resolve_row(img, r) for r in todo]
    after = {}
    for r, e in zip(todo, entries):
        if e["after_status"] == "green" and not e.get("proof"):
            e["after_status"] = r["state"]
            e["reason"] = "promotion withdrawn: no proof record"
        if e["after_status"] != r["state"]:
            after[r["addr"]] = e["after_status"]
    before_c, after_c = counts(rows), counts(rows, after)
    strat = collections.defaultdict(collections.Counter)
    diag = collections.Counter(e["diagnosis"] for e in entries)
    for e in entries:
        strat[e["diagnosis"]]["%s->%s" % (e["before_status"], e["after_status"])] += 1
    eh = {k: v for k, v in img.eh.items() if not k.startswith("_")}
    return raw, rows, entries, {"before": before_c, "after": after_c, "diagnosis_counts": dict(diag),
                                "strategy_transitions": {k: dict(v) for k, v in strat.items()}, "eh_frame": eh,
                                "rows_examined": len(entries), "sha_before": sha}


def render_md(rep):
    L = ["# resolve-yellow report: %s" % rep.get("label", ""), "",
         "Inputs (read-only): %s, %s" % (rep["inputs"]["elf"], rep["inputs"]["funcmap"]), "",
         "originals_unchanged: %s" % str(rep["originals_unchanged"]).lower(), "",
         "## Status counts (before vs after)", "", "| Status | Before | After |", "|---|---:|---:|"]
    for s in sorted(set(rep["before"]) | set(rep["after"])):
        L.append("| %s | %d | %d |" % (s, rep["before"].get(s, 0), rep["after"].get(s, 0)))
    L += ["", "guarded, not_code and interior_label are separate buckets and are never counted as green. "
          "Function-status counts are not the share of the game that is playable.", "",
          "## Diagnosis of examined rows", "", "| Diagnosis | Rows |", "|---|---:|"]
    for k, v in sorted(rep["diagnosis_counts"].items()):
        L.append("| %s | %d |" % (k, v))
    L += ["", "## Strategy outcomes", "", "| Diagnosis | Transitions |", "|---|---|"]
    for k, v in sorted(rep["strategy_transitions"].items()):
        L.append("| %s | %s |" % (k, ", ".join("%s: %d" % (a, b) for a, b in sorted(v.items()))))
    eh = rep["eh_frame"]
    L += ["", "## EH tables", "", "present: %s, CIEs: %s, FDEs: %s, LSDAs: %s, landing pads: %s" % (
        eh.get("present"), eh.get("cies"), eh.get("fdes"), eh.get("lsdas"), eh.get("landing_pads")), ""]
    L += ["## Rows", "", "| Addr | Before | Diagnosis | Strategy | After | Proof / reason |", "|---|---|---|---|---|---|"]
    for e in rep["rows"]:
        pr = e["proof"]["rule"] if isinstance(e.get("proof"), dict) and e["proof"].get("rule") else (e.get("reason") or "")
        if e.get("proposed_status_blocked_by_hold"):
            pr = "HOLD (proposed %s); %s" % (e["proposed_status_blocked_by_hold"], pr)
        pr = str(pr).replace("|", "/")
        L.append("| %s | %s | %s | %s | %s | %s |" % (e["addr"], e["before_status"], e["diagnosis"],
                                                     ", ".join(e["strategy_tried"]), e["after_status"], pr))
    return "\n".join(L) + "\n"


def run(elf_path, funcmap_path, out=None, toc=None, label=None, config_path=None):
    if not elf_path or not funcmap_path:
        raise ValueError("resolve-yellow needs --elf and --funcmap (directly or from --config)")
    inputs = [elf_path, funcmap_path] + ([config_path] if config_path else [])
    d = outputs.out_dir(out, "resolve_yellow", inputs)
    w = outputs.Writer(d, inputs)
    with outputs.guard([elf_path, funcmap_path]) as g:
        raw, rows, entries, summ = analyze(elf_path, funcmap_path, toc)
    sha_after = {"elf": _sha(elf_path), "funcmap": _sha(funcmap_path)}
    unchanged = (not g.changed) and sha_after == summ["sha_before"]
    rep = {"tool": "resolve-yellow", "label": label or os.path.basename(funcmap_path),
           "inputs": {"elf": os.path.basename(elf_path), "funcmap": os.path.basename(funcmap_path)},
           "sha256_before": summ["sha_before"], "sha256_after": sha_after, "originals_unchanged": unchanged,
           "rows_total": len(rows), "rows_examined": summ["rows_examined"], "before": summ["before"], "after": summ["after"],
           "diagnosis_counts": summ["diagnosis_counts"], "strategy_transitions": summ["strategy_transitions"],
           "eh_frame": summ["eh_frame"], "rows": entries}
    rep["green_without_proof"] = [e["addr"] for e in entries if e["after_status"] == "green"
                                 and e["before_status"] != "green" and not e.get("proof")]
    w.json("resolve_yellow.json", rep)
    w.text("resolve_yellow.md", render_md(rep))
    if isinstance(raw, dict) and isinstance(raw.get("rows"), list):
        side = json.loads(json.dumps(raw))
        st = {e["addr"]: e for e in entries}
        for rr in side["rows"]:
            a = H(outputs.hx(rr["addr"]))
            if a in st and st[a]["after_status"] != st[a]["before_status"]:
                rr["state"] = st[a]["after_status"]
                rr["resolve_yellow"] = {"strategy": st[a]["strategy_tried"],
                                        "proof_rule": st[a]["proof"].get("rule") if isinstance(st[a]["proof"], dict) else None}
        w.json("resolve_yellow_map.json", side)
    guarded = [e for e in entries if e["after_status"] == "guarded"]
    if guarded:
        w.text("guarded_snippets.h", guard_header(guarded, rep["label"]))
    return {"out_dir": d, "rows_examined": summ["rows_examined"], "before": summ["before"], "after": summ["after"],
            "diagnosis_counts": summ["diagnosis_counts"], "strategy_transitions": summ["strategy_transitions"],
            "guarded_snippets": bool(guarded), "green_without_proof": rep["green_without_proof"],
            "originals_unchanged": unchanged}
