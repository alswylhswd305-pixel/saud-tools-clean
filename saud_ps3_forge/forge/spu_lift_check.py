# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge spu-lift-check: static SPU instruction coverage check (clean room, pure Python, read-only).

Reads big-endian SPU ELF32 images (e_machine 23 = EM_SPU), raw SPU local-store images, or a PS3 PPU ELF64 that
embeds SPU ELF32 images, decodes every 32-bit SPU word of the executable parts with an opcode table written from
the public "Synergistic Processor Unit Instruction Set Architecture" (Version 1.2, 2007) instruction encodings
(RR, RRR, RI7, RI8, RI10, RI16, RI18 forms), and compares the decoded mnemonics with the set of instructions an SPU
lifter supports:

  * --supported FILE   JSON list of mnemonics, JSON object {mnemonic: ...}, JSON {"supported": [...]},
                       or a text file with one mnemonic per line (# comments allowed);
  * --lifted PATH      lifted SPU C/C++ file or folder: mnemonics are read from /* spu: MNEMONIC */ or
                       // spu MNEMONIC comments and from spu_MNEMONIC( helper calls;
  * neither            the built-in default set DEFAULT_SUPPORTED (a documented baseline, see below).

Every decoded instruction is classified as:
  supported      mnemonic is in the supported set;
  unsupported    valid SPU instruction whose mnemonic is not in the supported set (the lifter must handle it);
  unknown        word that matches no SPU opcode (data inside the scanned range, or an invalid instruction).
Optional --functions FILE (JSON list of addresses, {"functions": [...]}, or one hex address per line) limits the
scan to linear sweeps that start at those addresses and stop at the first unknown word.

This is an instruction-coverage check, not a proof that the lifted code is correct and not a playability measure.
"""
import json
import os
import re
import struct

from . import outputs

EM_SPU = 23
EM_PPC64 = 21

# (opcode bits, opcode value, mnemonic), MSB-first opcode field of the instruction word.
# Opcode lengths follow the format: RRR 4, RI18 7, RI10 8, RI16 9, RI8 10, RR / RI7 11.
OPCODES = (
    (4, 0x008, "selb"), (4, 0x00B, "shufb"), (4, 0x00C, "mpya"), (4, 0x00D, "fnms"), (4, 0x00E, "fma"), (4, 0x00F, "fms"),
    (7, 0x008, "hbra"), (7, 0x009, "hbrr"), (7, 0x021, "ila"), (8, 0x004, "ori"), (8, 0x005, "orhi"), (8, 0x006, "orbi"),
    (8, 0x00C, "sfi"), (8, 0x00D, "sfhi"), (8, 0x014, "andi"), (8, 0x015, "andhi"), (8, 0x016, "andbi"), (8, 0x01C, "ai"),
    (8, 0x01D, "ahi"), (8, 0x024, "stqd"), (8, 0x034, "lqd"), (8, 0x044, "xori"), (8, 0x045, "xorhi"), (8, 0x046, "xorbi"),
    (8, 0x04C, "cgti"), (8, 0x04D, "cgthi"), (8, 0x04E, "cgtbi"), (8, 0x04F, "hgti"), (8, 0x05C, "clgti"), (8, 0x05D, "clgthi"),
    (8, 0x05E, "clgtbi"), (8, 0x05F, "hlgti"), (8, 0x074, "mpyi"), (8, 0x075, "mpyui"), (8, 0x07C, "ceqi"), (8, 0x07D, "ceqhi"),
    (8, 0x07E, "ceqbi"), (8, 0x07F, "heqi"), (9, 0x040, "brz"), (9, 0x041, "stqa"), (9, 0x042, "brnz"), (9, 0x044, "brhz"),
    (9, 0x046, "brhnz"), (9, 0x047, "stqr"), (9, 0x060, "bra"), (9, 0x061, "lqa"), (9, 0x062, "brasl"), (9, 0x064, "br"),
    (9, 0x065, "fsmbi"), (9, 0x066, "brsl"), (9, 0x067, "lqr"), (9, 0x081, "il"), (9, 0x082, "ilhu"), (9, 0x083, "ilh"),
    (9, 0x0C1, "iohl"), (10, 0x1D8, "cflts"), (10, 0x1D9, "cfltu"), (10, 0x1DA, "csflt"), (10, 0x1DB, "cuflt"), (11, 0x000, "stop"),
    (11, 0x001, "lnop"), (11, 0x002, "sync"), (11, 0x003, "dsync"), (11, 0x00C, "mfspr"), (11, 0x00D, "rdch"), (11, 0x00F, "rchcnt"),
    (11, 0x040, "sf"), (11, 0x041, "or"), (11, 0x042, "bg"), (11, 0x048, "sfh"), (11, 0x049, "nor"), (11, 0x053, "absdb"),
    (11, 0x058, "rot"), (11, 0x059, "rotm"), (11, 0x05A, "rotma"), (11, 0x05B, "shl"), (11, 0x05C, "roth"), (11, 0x05D, "rothm"),
    (11, 0x05E, "rotmah"), (11, 0x05F, "shlh"), (11, 0x078, "roti"), (11, 0x079, "rotmi"), (11, 0x07A, "rotmai"), (11, 0x07B, "shli"),
    (11, 0x07C, "rothi"), (11, 0x07D, "rothmi"), (11, 0x07E, "rotmahi"), (11, 0x07F, "shlhi"), (11, 0x0C0, "a"), (11, 0x0C1, "and"),
    (11, 0x0C2, "cg"), (11, 0x0C8, "ah"), (11, 0x0C9, "nand"), (11, 0x0D3, "avgb"), (11, 0x10C, "mtspr"), (11, 0x10D, "wrch"),
    (11, 0x128, "biz"), (11, 0x129, "binz"), (11, 0x12A, "bihz"), (11, 0x12B, "bihnz"), (11, 0x140, "stopd"), (11, 0x144, "stqx"),
    (11, 0x1A8, "bi"), (11, 0x1A9, "bisl"), (11, 0x1AA, "iret"), (11, 0x1AB, "bisled"), (11, 0x1AC, "hbr"), (11, 0x1B0, "gb"),
    (11, 0x1B1, "gbh"), (11, 0x1B2, "gbb"), (11, 0x1B4, "fsm"), (11, 0x1B5, "fsmh"), (11, 0x1B6, "fsmb"), (11, 0x1B8, "frest"),
    (11, 0x1B9, "frsqest"), (11, 0x1C4, "lqx"), (11, 0x1CC, "rotqbybi"), (11, 0x1CD, "rotqmbybi"), (11, 0x1CF, "shlqbybi"), (11, 0x1D4, "cbx"),
    (11, 0x1D5, "chx"), (11, 0x1D6, "cwx"), (11, 0x1D7, "cdx"), (11, 0x1D8, "rotqbi"), (11, 0x1D9, "rotqmbi"), (11, 0x1DB, "shlqbi"),
    (11, 0x1DC, "rotqby"), (11, 0x1DD, "rotqmby"), (11, 0x1DF, "shlqby"), (11, 0x1F0, "orx"), (11, 0x1F4, "cbd"), (11, 0x1F5, "chd"),
    (11, 0x1F6, "cwd"), (11, 0x1F7, "cdd"), (11, 0x1F8, "rotqbii"), (11, 0x1F9, "rotqmbii"), (11, 0x1FB, "shlqbii"), (11, 0x1FC, "rotqbyi"),
    (11, 0x1FD, "rotqmbyi"), (11, 0x1FF, "shlqbyi"), (11, 0x201, "nop"), (11, 0x240, "cgt"), (11, 0x241, "xor"), (11, 0x248, "cgth"),
    (11, 0x249, "eqv"), (11, 0x250, "cgtb"), (11, 0x253, "sumb"), (11, 0x258, "hgt"), (11, 0x2A5, "clz"), (11, 0x2A6, "xswd"),
    (11, 0x2AE, "xshw"), (11, 0x2B4, "cntb"), (11, 0x2B6, "xsbh"), (11, 0x2C0, "clgt"), (11, 0x2C1, "andc"), (11, 0x2C2, "fcgt"),
    (11, 0x2C3, "dfcgt"), (11, 0x2C4, "fa"), (11, 0x2C5, "fs"), (11, 0x2C6, "fm"), (11, 0x2C8, "clgth"), (11, 0x2C9, "orc"),
    (11, 0x2CA, "fcmgt"), (11, 0x2CB, "dfcmgt"), (11, 0x2CC, "dfa"), (11, 0x2CD, "dfs"), (11, 0x2CE, "dfm"), (11, 0x2D0, "clgtb"),
    (11, 0x2D8, "hlgt"), (11, 0x340, "addx"), (11, 0x341, "sfx"), (11, 0x342, "cgx"), (11, 0x343, "bgx"), (11, 0x346, "mpyhha"),
    (11, 0x34E, "mpyhhau"), (11, 0x35C, "dfma"), (11, 0x35D, "dfms"), (11, 0x35E, "dfnms"), (11, 0x35F, "dfnma"), (11, 0x398, "fscrrd"),
    (11, 0x3B8, "fesd"), (11, 0x3B9, "frds"), (11, 0x3BA, "fscrwr"), (11, 0x3BF, "dftsv"), (11, 0x3C0, "ceq"), (11, 0x3C2, "fceq"),
    (11, 0x3C3, "dfceq"), (11, 0x3C4, "mpy"), (11, 0x3C5, "mpyh"), (11, 0x3C6, "mpyhh"), (11, 0x3C7, "mpys"), (11, 0x3C8, "ceqh"),
    (11, 0x3CA, "fcmeq"), (11, 0x3CB, "dfcmeq"), (11, 0x3CC, "mpyu"), (11, 0x3CE, "mpyhhu"), (11, 0x3D0, "ceqb"), (11, 0x3D4, "fi"),
    (11, 0x3D8, "heq"), (11, 0x3D9, "hgt_placeholder"),
)
OPCODES = tuple(t for t in OPCODES if t[2] != "hgt_placeholder")

FORMAT_BY_BITS = {4: "RRR", 7: "RI18", 8: "RI10", 9: "RI16", 10: "RI8", 11: "RR"}
RI7_MNEMONICS = frozenset("roti rotmi rotmai shli rothi rothmi rotmahi shlhi rotqbii rotqmbii shlqbii rotqbyi rotqmbyi "
                          "shlqbyi cbd chd cwd cdd".split())
_BY_LEN = {}
for _bits, _val, _mn in OPCODES:
    _BY_LEN.setdefault(_bits, {})[_val] = _mn
ALL_MNEMONICS = frozenset(mn for _, _, mn in OPCODES)

# Built-in baseline of commonly lifted SPU instructions (integer / logical / shift / permute / load / store /
# branch / channel / control and single-precision float). It is only a default: pass --supported or --lifted to
# check against a real lifter. Double-precision, estimate and special-purpose instructions are left out on purpose.
DEFAULT_SUPPORTED = frozenset("""
    a ah ai ahi sf sfh sfi sfhi cg bg addx sfx cgx bgx mpy mpyu mpyi mpyui mpyh mpyhh mpyhhu mpya mpys mpyhha mpyhhau
    clz cntb xsbh xshw xswd gb gbb gbh fsm fsmh fsmb fsmbi clgt clgth clgtb clgti clgthi clgtbi cgt cgth cgtb cgti cgthi
    cgtbi ceq ceqh ceqb ceqi ceqhi ceqbi and andc andi andhi andbi or orc orx ori orhi orbi xor xori xorhi xorbi nand nor
    eqv selb shlh shlhi shl rot roti rotm rotmi rotma rotmai roth rothi rothm rothmi rotmah rotmahi
    shlqbi shlqbii shlqby shlqbyi shlqbybi rotqby rotqbyi rotqbybi rotqbii rotqbi rotqmby rotqmbyi rotqmbybi rotqmbii rotqmbi
    shufb cbd cbx chd chx cwd cwx cdd cdx il ilh ilhu ila iohl
    lqd lqx lqa lqr stqd stqx stqa stqr
    br bra brsl brasl bi bisl biz binz bihz bihnz brz brnz brhz brhnz bisled iret hbr hbra hbrr
    fa fs fm fma fms fnms fceq fcgt fcmeq fcmgt fi cflts cfltu csflt cuflt
    rdch wrch rchcnt stop stopd nop lnop sync dsync
""".split())

FAMILIES = {
    "channel": frozenset("rdch wrch rchcnt".split()),
    "branch": frozenset("br bra brsl brasl bi bisl biz binz bihz bihnz brz brnz brhz brhnz bisled iret hbr hbra hbrr".split()),
    "load_store": frozenset("lqd lqx lqa lqr stqd stqx stqa stqr".split()),
    "floating_point": frozenset("fa fs fm fma fms fnms fceq fcgt fcmeq fcmgt fi cflts cfltu csflt cuflt fesd frds frest "
                                "frsqest fscrrd fscrwr dfa dfs dfm dfma dfms dfnma dfnms dfceq dfcgt dfcmeq dfcmgt dftsv".split()),
    "control": frozenset("stop stopd nop lnop sync dsync mtspr mfspr heq heqi hgt hgti hlgt hlgti".split()),
}


def family_of(mn):
    for k, v in FAMILIES.items():
        if mn in v:
            return k
    return "integer_vector"


def decode(w):
    """-> (mnemonic, format) or (None, None) for a word that matches no SPU opcode."""
    for bits in (4, 7, 8, 9, 10, 11):
        mn = _BY_LEN.get(bits, {}).get(w >> (32 - bits))
        if mn is not None:
            fmt = FORMAT_BY_BITS[bits]
            if bits == 11 and mn in RI7_MNEMONICS:
                fmt = "RI7"
            return mn, fmt
    return None, None


def fields(w):
    """Register / immediate fields (raw, not sign-extended) for information."""
    return {"rt": w & 0x7F, "ra": (w >> 7) & 0x7F, "rb": (w >> 14) & 0x7F, "rc": (w >> 21) & 0x7F,
            "i7": (w >> 14) & 0x7F, "i10": (w >> 14) & 0x3FF, "i16": (w >> 7) & 0xFFFF, "i18": (w >> 7) & 0x3FFFF}


# ------------------------------------------------------------------------------ image loading
class ImageError(ValueError):
    pass


def _spu_elf_segments(b, off=0):
    """Executable PT_LOAD / SHT_PROGBITS+EXEC segments of the big-endian ELF32 SPU image at offset off."""
    if off + 52 > len(b):
        raise ImageError("truncated ELF32 header")
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
     e_shnum, e_shstrndx) = struct.unpack(">HHIIIIIHHHHHH", b[off + 16:off + 52])
    segs = []
    if e_phoff and e_phnum:
        for k in range(e_phnum):
            o = off + e_phoff + k * (e_phentsize or 32)
            if o + 32 > len(b):
                break
            t, p_off, va, pa, fs, ms, fl, al = struct.unpack(">IIIIIIII", b[o:o + 32])
            if t == 1 and fs and (fl & 1) and off + p_off + fs <= len(b):
                segs.append((va, b[off + p_off:off + p_off + fs]))
    if not segs and e_shoff and e_shnum:
        for k in range(e_shnum):
            o = off + e_shoff + k * (e_shentsize or 40)
            if o + 40 > len(b):
                break
            nm, ty, fl, ad, s_off, sz = struct.unpack(">IIIIII", b[o:o + 24])
            if ty == 1 and sz and (fl & 4) and off + s_off + sz <= len(b):
                segs.append((ad, b[off + s_off:off + s_off + sz]))
    return e_machine, e_entry, segs


def _embedded_spu(b, base_name):
    out, i = [], 0
    while True:
        i = b.find(b"\x7fELF\x01\x02", i)
        if i < 0:
            return out
        if i + 20 <= len(b) and struct.unpack(">H", b[i + 18:i + 20])[0] == EM_SPU:
            _, entry, segs = _spu_elf_segments(b, i)
            if segs:
                out.append({"name": "%s+0x%X" % (base_name, i), "kind": "embedded SPU ELF32", "entry": entry, "segments": segs})
        i += 4


def load_images(path, raw=False, base=0, embedded=True):
    with open(path, "rb") as f:
        b = f.read()
    name = os.path.basename(path)
    if raw:
        return [{"name": name, "kind": "raw SPU image", "entry": base, "segments": [(base, b)]}]
    if b[:4] != b"\x7fELF":
        return [{"name": name, "kind": "raw SPU image (no ELF header)", "entry": base, "segments": [(base, b)]}]
    if b[4] == 1 and b[5] == 2:
        m, entry, segs = _spu_elf_segments(b)
        if m != EM_SPU:
            raise ImageError("%s: ELF32 e_machine %d is not EM_SPU (23)" % (name, m))
        if not segs:
            raise ImageError("%s: no executable segment found" % name)
        return [{"name": name, "kind": "SPU ELF32", "entry": entry, "segments": segs}]
    if b[4] == 2 and b[5] == 2:
        if not embedded:
            raise ImageError("%s: ELF64 input; embedded SPU scan disabled (--no-embedded)" % name)
        imgs = _embedded_spu(b, name)
        if not imgs:
            raise ImageError("%s: ELF64 input with no embedded SPU ELF32 image" % name)
        return imgs
    raise ImageError("%s: not a big-endian ELF" % name)


# ------------------------------------------------------------------------------ supported set
def load_supported_file(path):
    with open(path, encoding="utf-8") as f:
        txt = f.read()
    try:
        d = json.loads(txt)
    except ValueError:
        items = []
        for ln in txt.splitlines():
            ln = ln.split("#")[0].strip()
            if ln:
                items.append(ln.split()[0])
    else:
        if isinstance(d, dict):
            if isinstance(d.get("supported"), list):
                items = d["supported"]
            else:
                items = [k for k, v in d.items() if v not in (False, None, 0)]
        elif isinstance(d, list):
            items = d
        else:
            raise ValueError("supported list: expected a JSON list, object or text lines")
        items = [x.get("mnemonic", "") if isinstance(x, dict) else x for x in items]
    return {str(x).strip().lower() for x in items if str(x).strip()}


_C_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".inl")
_MARK = re.compile(r"/\*\s*spu:\s*([a-z][a-z0-9]*)|//\s*spu\s+([a-z][a-z0-9]*)\b|\bspu_([a-z][a-z0-9]*)\s*\(")


def load_lifted(path):
    files = [path] if os.path.isfile(path) else [
        os.path.join(dp, f) for dp, dn, fs in os.walk(path) for f in sorted(fs) if f.lower().endswith(_C_EXT)]
    found = set()
    for p in files:
        with open(p, encoding="utf-8", errors="replace") as f:
            for m in _MARK.finditer(f.read()):
                mn = next(g for g in m.groups() if g)
                if mn in ALL_MNEMONICS:
                    found.add(mn)
    return found, files


def load_functions(path):
    with open(path, encoding="utf-8") as f:
        txt = f.read()
    try:
        d = json.loads(txt)
        d = d.get("functions", d) if isinstance(d, dict) else d
        vals = [x.get("start", x.get("addr")) if isinstance(x, dict) else x for x in d]
    except ValueError:
        vals = [ln.split("#")[0].split()[0] for ln in txt.splitlines() if ln.split("#")[0].strip()]
    return sorted({int(str(v), 0) if not isinstance(v, int) else v for v in vals if v is not None})


# ------------------------------------------------------------------------------ analysis
def scan_image(img, supported, starts=None, max_sites=20):
    counts = {}
    words = unknown = 0
    sites = {"unsupported": [], "unknown": []}
    ranges = []
    for va, data in img["segments"]:
        n = len(data) // 4
        ws = struct.unpack(">%dI" % n, data[:4 * n])
        idx = range(n)
        if starts is not None:
            idx = []
            for s in starts:
                if va <= s < va + 4 * n and (s - va) % 4 == 0:
                    k = (s - va) // 4
                    while k < n and decode(ws[k])[0] is not None:
                        idx.append(k)
                        k += 1
            idx = sorted(set(idx))
        ranges.append({"vaddr": "0x%05X" % va, "bytes": 4 * n, "words_scanned": len(idx)})
        for k in idx:
            w = ws[k]
            words += 1
            mn, fmt = decode(w)
            addr = va + 4 * k
            if mn is None:
                unknown += 1
                if len(sites["unknown"]) < max_sites:
                    sites["unknown"].append({"address": "0x%05X" % addr, "word": "0x%08X" % w})
                continue
            c = counts.setdefault(mn, {"mnemonic": mn, "format": fmt, "family": family_of(mn), "count": 0,
                                      "supported": mn in supported, "addresses": []})
            c["count"] += 1
            if mn not in supported and len(c["addresses"]) < max_sites:
                c["addresses"].append("0x%05X" % addr)
    mns = sorted(counts.values(), key=lambda c: (-c["count"], c["mnemonic"]))
    sup = sum(c["count"] for c in mns if c["supported"])
    uns = sum(c["count"] for c in mns if not c["supported"])
    for c in mns:
        if c["supported"]:
            c.pop("addresses")
    return {"image": img["name"], "kind": img["kind"], "entry": "0x%05X" % img["entry"], "ranges": ranges,
            "words_scanned": words, "decoded": sup + uns, "supported": sup, "unsupported": uns, "unknown_words": unknown,
            "supported_pct_of_decoded": round(100.0 * sup / (sup + uns), 3) if sup + uns else None,
            "unsupported_mnemonics": [c for c in mns if not c["supported"]],
            "mnemonic_counts": {c["mnemonic"]: c["count"] for c in mns},
            "unknown_word_sites": sites["unknown"]}


def render_text(rep):
    L = ["spu-lift-check: %s" % ", ".join(i["file"] for i in rep["inputs"]),
         "supported set: %s (%d mnemonics)" % (rep["supported_set"]["source"], rep["supported_set"]["count"]), ""]
    hdr = "%-34s %8s %8s %10s %12s %8s %10s" % ("image", "words", "decoded", "supported", "unsupported", "unknown", "supp. %")
    L += [hdr, "-" * len(hdr)]
    for im in rep["images"]:
        L.append("%-34s %8d %8d %10d %12d %8d %10s" % (
            im["image"][:34], im["words_scanned"], im["decoded"], im["supported"], im["unsupported"], im["unknown_words"],
            "-" if im["supported_pct_of_decoded"] is None else "%.3f" % im["supported_pct_of_decoded"]))
    t = rep["totals"]
    L.append("%-34s %8d %8d %10d %12d %8d %10s" % (
        "TOTAL", t["words_scanned"], t["decoded"], t["supported"], t["unsupported"], t["unknown_words"],
        "-" if t["supported_pct_of_decoded"] is None else "%.3f" % t["supported_pct_of_decoded"]))
    if rep["unsupported_mnemonics"]:
        L += ["", "unsupported / unhandled SPU instructions:",
              "%-12s %-6s %-15s %7s  %s" % ("mnemonic", "format", "family", "count", "first addresses")]
        for c in rep["unsupported_mnemonics"]:
            L.append("%-12s %-6s %-15s %7d  %s" % (c["mnemonic"], c["format"], c["family"], c["count"],
                                                 " ".join(c["addresses"][:8])))
    else:
        L += ["", "unsupported / unhandled SPU instructions: none"]
    L += ["", "note: instruction coverage only; it is not a correctness proof and not a playable percentage.",
          "report: %s" % rep.get("report_json", "")]
    return "\n".join(L) + "\n"


def run(inputs, supported_path=None, lifted=None, functions=None, out=None, raw=False, base=0, embedded=True,
        as_json=False, max_sites=20):
    if isinstance(inputs, str):
        inputs = [inputs]
    if supported_path and lifted:
        raise SystemExit("spu-lift-check: give --supported or --lifted, not both")
    extra = [p for p in (supported_path, functions) if p]
    lifted_files = []
    if supported_path:
        supported, src = load_supported_file(supported_path), "--supported %s" % os.path.basename(supported_path)
    elif lifted:
        supported, lifted_files = load_lifted(lifted)
        src = "--lifted %s" % os.path.basename(os.path.normpath(lifted))
    else:
        supported, src = set(DEFAULT_SUPPORTED), "built-in default"
    starts = load_functions(functions) if functions else None
    guarded = list(inputs) + extra + lifted_files
    d = outputs.out_dir(out, "spu_lift_check", guarded)
    w = outputs.Writer(d, guarded)
    images, inps = [], []
    with outputs.guard(guarded) as g:
        for p in inputs:
            ims = load_images(p, raw, base, embedded)
            inps.append({"file": os.path.basename(p), "images": len(ims)})
            for im in ims:
                images.append(scan_image(im, supported, starts, max_sites))
    tot = {k: sum(im[k] for im in images) for k in ("words_scanned", "decoded", "supported", "unsupported", "unknown_words")}
    tot["supported_pct_of_decoded"] = round(100.0 * tot["supported"] / tot["decoded"], 3) if tot["decoded"] else None
    agg = {}
    for im in images:
        for c in im["unsupported_mnemonics"]:
            a = agg.setdefault(c["mnemonic"], dict(c, count=0, addresses=[]))
            a["count"] += c["count"]
            a["addresses"] = (a["addresses"] + ["%s:%s" % (im["image"], x) for x in c["addresses"]])[:max_sites]
    rep = {"tool": "spu-lift-check", "inputs": inps,
           "supported_set": {"source": src, "count": len(supported),
                             "unknown_names": sorted(supported - ALL_MNEMONICS)},
           "scan_mode": "function starts (linear sweep)" if starts is not None else "whole executable segments",
           "images": images, "totals": tot,
           "unsupported_mnemonics": sorted(agg.values(), key=lambda c: (-c["count"], c["mnemonic"])),
           "originals_unchanged": not g.changed}
    p = w.json("spu_lift_check.json", rep)
    rep["out_dir"], rep["report_json"] = d, p
    w.text("spu_lift_check.txt", render_text(rep))
    rep["_text"] = None if as_json else render_text(rep)
    return rep
