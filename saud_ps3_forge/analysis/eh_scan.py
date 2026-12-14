# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only: parse the EBOOT's .eh_frame (DWARF CFI, found by its CIE bytes) and every LSDA it points to.
# Question answered: can any frame make the C++ personality routine report a handler (catch / exception spec)?
# Usage: py -3.12 -I eh_scan.py <EBOOT.elf> [out.json]     (writes only the optional out.json, refuses to overwrite)
import json, os, struct, sys

ELF = sys.argv[1]
d = open(ELF, "rb").read()
assert d[:4] == b"\x7fELF" and d[4] == 2 and d[5] == 2, "need ELF64 big-endian"
shoff, = struct.unpack(">Q", d[0x28:0x30]); shnum, = struct.unpack(">H", d[0x3C:0x3E])
SECS = []
for i in range(shnum):
    nm, ty, fl, ad, of, sz = struct.unpack(">IIQQQQ", d[shoff + i * 64: shoff + i * 64 + 40])
    SECS.append((i, ty, fl, ad, of, sz))


def va2off(va):
    for i, ty, fl, ad, of, sz in SECS:
        if ty == 1 and ad and ad <= va < ad + sz:
            return of + (va - ad)
    raise ValueError("va 0x%X not in a PROGBITS section" % va)


def sec_of(va):
    for i, ty, fl, ad, of, sz in SECS:
        if ad and ad <= va < ad + sz:
            return i
    return None


def u8(va): return d[va2off(va)]
def u16(va): return struct.unpack(">H", d[va2off(va):va2off(va) + 2])[0]
def u32(va): return struct.unpack(">I", d[va2off(va):va2off(va) + 4])[0]
def u64(va): return struct.unpack(">Q", d[va2off(va):va2off(va) + 8])[0]


def uleb(va):
    r = s = 0
    while True:
        b = u8(va); va += 1; r |= (b & 0x7F) << s; s += 7
        if not b & 0x80:
            return r, va


def sleb(va):
    r = s = 0
    while True:
        b = u8(va); va += 1; r |= (b & 0x7F) << s; s += 7
        if not b & 0x80:
            if b & 0x40:
                r -= 1 << s
            return r, va


def enc_ptr(enc, va):
    """read a DW_EH_PE encoded value at va; returns (value, next_va); value None for DW_EH_PE_omit."""
    if enc == 0xFF:
        return None, va
    fmt = enc & 0x0F; app = enc & 0x70; at = va
    if fmt == 0x00: v = u64(va); va += 8            # absptr (64-bit target)
    elif fmt == 0x01: v, va = uleb(va)
    elif fmt == 0x02: v = u16(va); va += 2
    elif fmt == 0x03: v = u32(va); va += 4
    elif fmt == 0x04: v = u64(va); va += 8
    elif fmt == 0x09: v, va = sleb(va)
    elif fmt == 0x0A: v = struct.unpack(">h", d[va2off(va):va2off(va) + 2])[0]; va += 2
    elif fmt == 0x0B: v = struct.unpack(">i", d[va2off(va):va2off(va) + 4])[0]; va += 4
    elif fmt == 0x0C: v = struct.unpack(">q", d[va2off(va):va2off(va) + 8])[0]; va += 8
    else: raise ValueError("encoding 0x%02X at 0x%X" % (enc, at))
    if app == 0x10 and v != 0:                     # libgcc read_encoded_value: a raw 0 stays 0 (= none), else add the base
        v = (v + at) & 0xFFFFFFFFFFFFFFFF
    elif app not in (0x00, 0x10):
        raise ValueError("application 0x%02X at 0x%X" % (app, at))
    return v, va


def find_eh_frame():
    """the first PROGBITS section whose first record is a CIE (id 0, version 1 or 3, augmentation starts with 'z')."""
    for i, ty, fl, ad, of, sz in SECS:
        if ty != 1 or sz < 16 or not ad:
            continue
        L, cid = struct.unpack(">II", d[of:of + 8])
        if 8 <= L < sz and cid == 0 and d[of + 8] in (1, 3) and d[of + 9:of + 10] == b"z":
            return i, ad, sz
    raise SystemExit("no .eh_frame-like section")


si, base, size = find_eh_frame()
cies, fdes, problems = {}, [], []
va = base
while va < base + size:
    L = u32(va)
    if L == 0:
        break                                         # terminator
    if L == 0xFFFFFFFF:
        raise SystemExit("64-bit DWARF length not supported at 0x%X" % va)
    body = va + 4; nxt = body + L; cid = u32(body)
    if cid == 0:                                      # CIE
        p = body + 4; ver = u8(p); p += 1
        aug = b""
        while u8(p):
            aug += bytes([u8(p)]); p += 1
        p += 1
        caf, p = uleb(p); daf, p = sleb(p)
        ra = u8(p) if ver == 1 else None
        if ver == 1: p += 1
        else: ra, p = uleb(p)
        info = dict(at=va, aug=aug.decode(), ra=ra, personality=None, pers_enc=None, lsda_enc=0xFF, fde_enc=0x00)
        if aug.startswith(b"z"):
            alen, p = uleb(p); q = p
            for ch in aug[1:]:
                if ch == ord("P"):
                    pe = u8(q); q += 1; pv, q = enc_ptr(pe & 0x7F, q)
                    info["pers_enc"] = pe
                    info["personality_ptr"] = pv
                    info["personality"] = u32(pv) if pe & 0x80 else pv     # 0x80 = indirect; PS3 PPU pointers are 32-bit
                    if info["personality"]:
                        info["personality_code"] = u32(info["personality"])  # OPD descriptor -> code address
                elif ch == ord("L"):
                    info["lsda_enc"] = u8(q); q += 1
                elif ch == ord("R"):
                    info["fde_enc"] = u8(q); q += 1
                else:
                    problems.append("CIE 0x%X unknown augmentation %r" % (va, chr(ch)))
        cies[va] = info
    else:                                             # FDE
        cie_va = body - cid
        c = cies.get(cie_va)
        if c is None:
            problems.append("FDE 0x%X points to unknown CIE 0x%X" % (va, cie_va)); va = nxt; continue
        p = body + 4
        pc, p = enc_ptr(c["fde_enc"], p); rng, p = enc_ptr(c["fde_enc"] & 0x0F, p)
        lsda = None
        if c["aug"].startswith("z"):
            alen, p = uleb(p)
            if c["lsda_enc"] != 0xFF:
                lsda, _ = enc_ptr(c["lsda_enc"], p)
        fdes.append(dict(at=va, cie=cie_va, pc=pc, end=pc + rng, lsda=lsda or None))
    va = nxt


def parse_lsda(a):
    """GCC LSDA: header, call-site table, action table, type table. Returns call sites with their first action records."""
    p = a
    lpstart_enc = u8(p); p += 1
    lpstart, p = enc_ptr(lpstart_enc, p) if lpstart_enc != 0xFF else (None, p)
    ttype_enc = u8(p); p += 1
    ttype_base = None
    if ttype_enc != 0xFF:
        off, p = uleb(p); ttype_base = p + off
    cs_enc = u8(p); p += 1
    cs_len, p = uleb(p); cs_end = p + cs_len
    sites = []
    while p < cs_end:
        st, p = enc_ptr(cs_enc, p); ln, p = enc_ptr(cs_enc, p); lp, p = enc_ptr(cs_enc, p); act, p = uleb(p)
        sites.append(dict(start=st, len=ln, lp=lp, action=act))
    act_base = cs_end
    for s in sites:
        s["filters"] = []
        if s["action"]:
            q = act_base + s["action"] - 1
            for _ in range(64):
                f, q2 = sleb(q); nx, _ = sleb(q2)
                s["filters"].append(f)
                if nx == 0:
                    break
                q = q2 + nx
    return dict(at=a, lpstart_enc=lpstart_enc, ttype_enc=ttype_enc, ttype_base=ttype_base, cs_enc=cs_enc, sites=sites)


lsdas = {}
for f in fdes:
    if f["lsda"] and f["lsda"] not in lsdas:
        try:
            lsdas[f["lsda"]] = parse_lsda(f["lsda"])
        except Exception as e:                      # report, never hide
            problems.append("LSDA 0x%X: %s" % (f["lsda"], e))
pers = sorted({c["personality"] for c in cies.values() if c["personality"]})
handler_sites = [(hex(a), s) for a, L in lsdas.items() for s in L["sites"] if any(x != 0 for x in s["filters"])]
cleanup_sites = [(hex(a), s) for a, L in lsdas.items() for s in L["sites"] if s["lp"] and not s["filters"]]
out = dict(
    elf=ELF, eh_frame_section=si, eh_frame=hex(base), eh_frame_size=hex(size),
    cies=[dict(at=hex(k), aug=v["aug"], personality=hex(v["personality"]) if v["personality"] else None,
               personality_ptr=hex(v["personality_ptr"]) if v.get("personality_ptr") else None,
               pers_enc=hex(v["pers_enc"]) if v["pers_enc"] is not None else None, lsda_enc=hex(v["lsda_enc"]), fde_enc=hex(v["fde_enc"])) for k, v in cies.items()],
    fde_count=len(fdes), fdes_with_personality_cie=sum(1 for f in fdes if cies[f["cie"]]["personality"]),
    fdes_with_lsda=sum(1 for f in fdes if f["lsda"]),
    fde_pc_range=[hex(min(f["pc"] for f in fdes)), hex(max(f["end"] for f in fdes))] if fdes else None,
    personalities=[hex(x) for x in pers], personality_code=sorted({hex(c["personality_code"]) for c in cies.values() if c.get("personality_code")}),
    lsda_count=len(lsdas), lsda_sections=sorted({sec_of(a) for a in lsdas}),
    call_sites=sum(len(L["sites"]) for L in lsdas.values()),
    sites_with_landing_pad=sum(1 for L in lsdas.values() for s in L["sites"] if s["lp"]),
    handler_sites=len(handler_sites), cleanup_only_sites=len(cleanup_sites),
    handler_examples=[dict(lsda=a, start=hex(s["start"]), len=hex(s["len"]), lp=hex(s["lp"]) if s["lp"] else None, filters=s["filters"]) for a, s in handler_sites[:40]],
    fdes=[dict(fde=hex(f["at"]), pc=hex(f["pc"]), end=hex(f["end"]), personality=bool(cies[f["cie"]]["personality"]), lsda=hex(f["lsda"]) if f["lsda"] else None) for f in fdes],
    handler_sites_all=[dict(lsda=a, start=hex(s["start"]), len=hex(s["len"]), lp=hex(s["lp"]) if s["lp"] else None, filters=s["filters"]) for a, s in handler_sites],
    fdes_with_lsda_list=[dict(fde=hex(f["at"]), pc=hex(f["pc"]), end=hex(f["end"]), lsda=hex(f["lsda"])) for f in fdes if f["lsda"]],
    problems=problems)
print(json.dumps({k: v for k, v in out.items() if k not in ("fdes_with_lsda_list", "fdes", "handler_sites_all")}, indent=1))
if len(sys.argv) > 2:
    if os.path.exists(sys.argv[2]):
        raise SystemExit("refusing to overwrite " + sys.argv[2])
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
