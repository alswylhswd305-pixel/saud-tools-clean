# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD P10 proof rules - Claude side pass 7, 2026-12-13 (Asia/Kuwait). Original code, layered on Saud's analyser and
# cfg_p4 .. cfg_p9 (side copies, unchanged). NEW rules: need Saud's review before any merge.
"""Pass-7 rules.

P10_IMPORT  (env P10_IMPORT, default 1) a firmware import stub row that Saud's NID method leaves yellow only because no
            known name hashes to its NID. The row is accepted as "the import stub of (library, NID)" when ALL hold:
              - its words are EXACTLY the import stub
                    li r12,0 ; oris r12,r12,HI ; lwz r12,LO(r12) ; std r2,40(r1) ; lwz r0,0(r12) ; lwz r2,4(r12) ;
                    mtctr r0 ; bctr                  (or the 7-word form with lis r12,HI for the first two words)
                and the row ends right after the bctr (no other word in the row);
              - the slot S = (HI << 16) + s16(LO) lies in the function-stub table of exactly one sceLibStub record of
                the image (own reader over the second ELF reader's segments: 0x2C-byte record; nfunc u16 at +6;
                library name at +0x10; NID table at +0x14; stub table at +0x18), so (library, NID) is read from the ELF;
              - that NID equals the NID Saud's pipeline (the first reader) wrote in the row's M2 check for slot S;
              - the lifted body is exactly the two lines PPU_MM_SNAP and ps3_hle_call(0xNIDu, ctx); return;
              - Saud's row checks M1..M5 are all ok.
            Path facts of those 8 words: no LR write; no r1 write; std r2,40(r1) writes the caller's TOC save slot
            (ABI); the bctr leaves to the firmware function with the original LR and an unchanged stack (a tail jump
            out). No callee inside the image. The firmware function is assumed to follow the ABI, exactly as for the
            named imports. An unknown name also means an unknown no-return status: the stub is NOT added to the
            no-return set, so callers keep analysing the words after the call (conservative: more code to prove).
            Rows carry p10_import_unnamed_review (Saud's NID method requires a name for an import).
"""
import os
import re
import struct

ALLOW_IMPORT = os.environ.get("P10_IMPORT", "1") == "1"
STATS = {"import_ok": 0, "import_fail": {}}

_HLE = re.compile(r"^ps3_hle_call\(0x([0-9A-F]{8})u, ctx\); return;(\s*/\* import stub \*/)?$")
_M2 = re.compile(r"slot 0x([0-9A-F]{8}) = NID 0x([0-9A-F]{8}) \(equal\)")
TAIL = (0xF8410028, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420)   # std r2,40(r1); lwz r0,0(r12); lwz r2,4(r12); mtctr r0; bctr


def _s16(v):
    return v - 0x10000 if v & 0x8000 else v


def _bump(why):
    k = why.split(" 0x")[0]
    STATS["import_fail"][k] = STATS["import_fail"].get(k, 0) + 1
    return why


def stub_slot(ws):
    """slot of an exact 8-word / 7-word import stub, else None."""
    if len(ws) == 8 and ws[0] == 0x39800000 and (ws[1] >> 16) == 0x658C and (ws[2] >> 16) == 0x818C and tuple(ws[3:]) == TAIL:
        return (((ws[1] & 0xFFFF) << 16) + _s16(ws[2] & 0xFFFF)) & 0xFFFFFFFF
    if len(ws) == 7 and (ws[0] >> 16) == 0x3D80 and (ws[1] >> 16) == 0x818C and tuple(ws[2:]) == TAIL:
        return (((ws[0] & 0xFFFF) << 16) + _s16(ws[1] & 0xFFFF)) & 0xFFFFFFFF
    return None


class LibStubs:
    """sceLibStub records found in the segments: list of (record, library, nid table, stub table, nfunc)."""

    def __init__(self, segs):
        """segs: list of (vaddr, bytes) of every loadable segment (file part)."""
        self.segs = segs
        self.recs = []
        for v, b in segs:
            for o in range(0, len(b) - 0x2C, 4):
                if b[o] != 0x2C:
                    continue
                nf = struct.unpack_from(">H", b, o + 6)[0]
                ln, nt, ft = struct.unpack_from(">III", b, o + 0x10)
                if 0 < nf < 4096 and self.u32(ln) is not None and self.u32(nt) is not None and self.u32(ft) is not None:
                    self.recs.append((v + o, self.cstr(ln), nt, ft, nf))

    def u32(self, a):
        for v, b in self.segs:
            if v <= a and a + 4 <= v + len(b):
                return struct.unpack_from(">I", b, a - v)[0]
        return None

    def cstr(self, a):
        for v, b in self.segs:
            if v <= a < v + len(b):
                e = b.find(b"\0", a - v, a - v + 128)
                if e < 0:
                    return None
                return b[a - v:e].decode("ascii", "replace")
        return None

    def of_slot(self, s):
        hit = [(r, lib, self.u32(nt + (s - ft))) for (r, lib, nt, ft, nf) in self.recs if ft <= s < ft + 4 * nf and (s - ft) % 4 == 0]
        return hit


def import_stub(a, end, ws, row, body, libs):
    """Returns (dict, None) when row a is a proven import stub, else (None, why)."""
    if not ALLOW_IMPORT:
        return None, "P10_IMPORT off"
    s = stub_slot(ws)
    if s is None or end != a + 4 * len(ws):
        return None, _bump("not an exact import stub row")
    if not all(c.get("ok") for c in row.get("checks", [])) or len(row.get("checks", [])) != 5:
        return None, _bump("row checks M1-M5 not all ok")
    hit = libs.of_slot(s)
    if len(hit) != 1 or hit[0][1] is None or hit[0][2] is None:
        return None, _bump("slot 0x%08X is not in exactly one sceLibStub stub table (%d)" % (s, len(hit)))
    rec, lib, nid = hit[0]
    m2 = [c for c in row["checks"] if c.get("id") == "M2 count"]
    mm = _M2.search(m2[0].get("detail", "")) if m2 else None
    if not mm or int(mm.group(1), 16) != s or int(mm.group(2), 16) != nid:
        return None, _bump("first reader's M2 slot / NID differ from 0x%08X / 0x%08X" % (s, nid))
    if body is None:
        return None, _bump("lifted body not found")
    lines = [x.strip() for x in body[1:] if x.strip()]
    m = _HLE.match(lines[1]) if len(lines) == 2 and lines[0] == "PPU_MM_SNAP" else None
    if not m or int(m.group(1), 16) != nid:
        return None, _bump("lifted body is not exactly PPU_MM_SNAP + ps3_hle_call(0x%08Xu, ctx); return;" % nid)
    STATS["import_ok"] += 1
    return dict(slot=s, lib=lib, nid=nid, record=rec, words=len(ws)), None
