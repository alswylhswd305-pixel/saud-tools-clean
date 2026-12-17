# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge rsx-inventory: read-only static RSX inventory of a PPU ELF (no emulator, no GPU).

Finds, with ELF virtual and file addresses:
  * GCM command-buffer method words (NV4097 3D class): header = (count << 18) | (subchannel << 13) | method, followed
    by count argument words. Two sources:
      - data segments: static command lists (header + arguments stored as words);  confidence "high" when the
        argument decodes to a known format value;
      - code: a header constant built with lis/ori (or lis/addi) and argument constants built right after it in other
        registers (li / lis+ori), confidence "medium".
  * render-target formats (NV4097_SET_SURFACE_FORMAT 0x0208: color, depth, type, antialias) and texture formats
    (NV4097_SET_TEXTURE_FORMAT 0x1A04 + 0x20*unit, or the second argument of SET_TEXTURE_OFFSET 0x1A00 count >= 2);
  * cellGcm* calls through functions with a PROVEN (green) funcmap name, when a funcmap is given;
  * embedded Cg binary shader programs (CgBinaryProgram header: profile 7003 = sce_vp_rsx vertex, 7004 = sce_fp_rsx
    fragment; ucode size, instruction count = ucode bytes / 16).
Then compares the discovered formats with a backend support list (JSON or TOML; bundled example:
forge/data/rsx_backend_supported.example.toml) and reports every exact unsupported gap with its addresses.

Register numbers and format codes are public hardware facts (NV40 / RSX documentation and the open nouveau register
database); no code was copied from any project.
"""
import json, os, struct

from . import outputs

METHODS = {0x0200: "SET_SURFACE_CLIP_HORIZONTAL", 0x0208: "SET_SURFACE_FORMAT", 0x020C: "SET_SURFACE_PITCH_A",
           0x0210: "SET_SURFACE_COLOR_AOFFSET", 0x0220: "SET_SURFACE_COLOR_TARGET", 0x08E4: "SET_SHADER_PROGRAM",
           0x0B80: "SET_TRANSFORM_PROGRAM", 0x1808: "SET_BEGIN_END", 0x1940: "SET_VERTEX_DATA_ARRAY_FORMAT",
           0x1D94: "CLEAR_SURFACE", 0x1E9C: "SET_TRANSFORM_PROGRAM_LOAD", 0x1EA0: "SET_TRANSFORM_PROGRAM_START"}
for _u in range(16):
    METHODS[0x1A00 + 0x20 * _u] = "SET_TEXTURE_OFFSET(%d)" % _u
    METHODS[0x1A04 + 0x20 * _u] = "SET_TEXTURE_FORMAT(%d)" % _u
    METHODS[0x1A0C + 0x20 * _u] = "SET_TEXTURE_CONTROL0(%d)" % _u
for _u in range(16):
    METHODS.setdefault(0x1940 + 4 * _u, "SET_VERTEX_DATA_ARRAY_FORMAT(%d)" % _u)

TEXTURE_FORMATS = {0x81: "B8", 0x82: "A1R5G5B5", 0x83: "A4R4G4B4", 0x84: "R5G6B5", 0x85: "A8R8G8B8",
                   0x86: "COMPRESSED_DXT1", 0x87: "COMPRESSED_DXT23", 0x88: "COMPRESSED_DXT45", 0x8B: "G8B8",
                   0x8F: "R6G5B5", 0x90: "DEPTH24_D8", 0x91: "DEPTH24_D8_FLOAT", 0x92: "DEPTH16", 0x93: "DEPTH16_FLOAT",
                   0x94: "X16", 0x95: "Y16_X16", 0x97: "R5G5B5A1", 0x98: "COMPRESSED_HILO8", 0x99: "COMPRESSED_HILO_S8",
                   0x9A: "W16_Z16_Y16_X16_FLOAT", 0x9B: "W32_Z32_Y32_X32_FLOAT", 0x9C: "X32_FLOAT", 0x9D: "D1R5G5B5",
                   0x9E: "D8R8G8B8", 0x9F: "Y16_X16_FLOAT", 0xAD: "COMPRESSED_B8R8_G8R8", 0xAE: "COMPRESSED_R8B8_R8G8"}
SURFACE_COLOR = {1: "X1R5G5B5_Z1R5G5B5", 2: "X1R5G5B5_O1R5G5B5", 3: "R5G6B5", 4: "X8R8G8B8_Z8R8G8B8",
                 5: "X8R8G8B8_O8R8G8B8", 8: "A8R8G8B8", 9: "B8", 10: "G8B8", 11: "F_W16Z16Y16X16", 12: "F_W32Z32Y32X32",
                 13: "F_X32", 14: "X8B8G8R8_Z8B8G8R8", 15: "X8B8G8R8_O8B8G8R8", 16: "A8B8G8R8"}
SURFACE_DEPTH = {1: "Z16", 2: "Z24S8"}
SURFACE_TYPE = {1: "PITCH", 2: "SWIZZLE"}
CG_PROFILES = {7003: ("vertex", "sce_vp_rsx"), 7004: ("fragment", "sce_fp_rsx")}
DEFAULT_SUPPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "rsx_backend_supported.example.toml")


def decode_header(w):
    """-> (method, count, subchannel) for an increasing-method NV header, else None."""
    if w & 0xE0000003:
        return None
    count, sub, m = (w >> 18) & 0x7FF, (w >> 13) & 7, w & 0x1FFC
    if not 1 <= count <= 16 or m not in METHODS:
        return None
    return m, count, sub


def texture_format(v):
    f = (v >> 8) & 0xFF
    base = f & ~0x60 & 0xFF
    if base not in TEXTURE_FORMATS:
        return None
    return {"format": TEXTURE_FORMATS[base], "code": "0x%02X" % base, "linear": bool(f & 0x20), "unnormalized": bool(f & 0x40),
            "dimension": (v >> 4) & 0xF, "location": v & 3, "cubemap": bool(v & 4), "mipmaps": (v >> 16) & 0xFFFF}


def surface_format(v):
    c, d, t = v & 0x1F, (v >> 5) & 7, (v >> 8) & 0xF
    if c not in SURFACE_COLOR or d not in SURFACE_DEPTH or t not in SURFACE_TYPE:
        return None
    return {"color": SURFACE_COLOR[c], "depth": SURFACE_DEPTH[d], "type": SURFACE_TYPE[t], "antialias": (v >> 12) & 0xF,
            "width_log2": (v >> 16) & 0xFF, "height_log2": (v >> 24) & 0xFF}


def _formats_of(m, args):
    """-> list of ('texture'|'surface', decoded) for a method + its args."""
    out = []
    for k, v in enumerate(args):
        mk = m + 4 * k
        if mk == 0x0208:
            s = surface_format(v)
            if s:
                out.append(("surface", s))
        elif 0x1A04 <= mk < 0x1A04 + 0x20 * 16 and (mk - 0x1A04) % 0x20 == 0:
            t = texture_format(v)
            if t:
                out.append(("texture", dict(t, unit=(mk - 0x1A04) // 0x20)))
    return out


def _seg_file_off(elf, a):
    s = elf.seg_of(a)
    return s[2] + a - s[0] if s else None


def scan_data(elf):
    sites = []
    for va, ve, off, fl in elf.segs:
        if fl & 1:
            continue
        p = va
        while p + 8 <= ve:
            w = elf.u32(p)
            h = decode_header(w) if w else None
            if h and p + 4 * (h[1] + 1) <= ve:
                m, n, sub = h
                args = [elf.u32(p + 4 + 4 * k) for k in range(n)]
                fm = _formats_of(m, args)
                needs_fmt = any(m + 4 * k == 0x0208 or (0x1A04 <= m + 4 * k < 0x1C04 and (m + 4 * k - 0x1A04) % 0x20 == 0) for k in range(n))
                if fm or not needs_fmt and n <= 4 and m in (0x08E4, 0x1EA0, 0x1E9C, 0x1808):
                    sites.append({"source": "data", "vaddr": "0x%08X" % p, "file_offset": "0x%X" % _seg_file_off(elf, p),
                                  "method": "0x%04X" % m, "name": METHODS[m], "count": n, "subchannel": sub,
                                  "args": ["0x%08X" % a for a in args], "formats": fm, "confidence": "high" if fm else "medium"})
                    p += 4 * (n + 1)
                    continue
            p += 4
    return sites


def _const_at(elf, p, end):
    """Constant built at p: lis rX,hi ; (ori|addi) rX,rX,lo   or   li rX,v.  -> (reg, value, words) or None"""
    w = elf.u32(p)
    if w is None:
        return None
    op, rt, ra, imm = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
    if op == 15 and ra == 0:
        for q in (p + 4, p + 8):
            if q >= end:
                break
            x = elf.u32(q)
            if x is None:
                break
            xo, xrt, xra, xi = x >> 26, (x >> 21) & 31, (x >> 16) & 31, x & 0xFFFF
            if xo == 24 and xrt == rt and xra == rt:                 # ori rt,rt,lo
                return rt, ((imm << 16) | xi) & 0xFFFFFFFF, (q - p) // 4 + 1
            if xo == 14 and xrt == rt and xra == rt:                 # addi rt,rt,lo
                return rt, ((imm << 16) + (xi - 0x10000 if xi & 0x8000 else xi)) & 0xFFFFFFFF, (q - p) // 4 + 1
        return rt, (imm << 16) & 0xFFFFFFFF, 1
    if op == 14 and ra == 0:
        return rt, (imm - 0x10000 if imm & 0x8000 else imm) & 0xFFFFFFFF, 1
    return None


def scan_code(elf):
    sites = []
    for va, ve, off, fl in elf.segs:
        if not fl & 1:
            continue
        for p in range(va, ve - 3, 4):
            c = _const_at(elf, p, ve)
            if not c or c[2] == 1 and (elf.u32(p) >> 26) == 14:
                continue
            reg, val, nw = c
            h = decode_header(val)
            if not h:
                continue
            m, n, sub = h
            args, q = [], p + 4 * nw
            while q < min(ve, p + 4 * (nw + 12)) and len(args) < n:
                d = _const_at(elf, q, ve)
                if d and d[0] != reg:
                    args.append(d[1]); q += 4 * d[2]
                else:
                    q += 4
            fm = _formats_of(m, args)
            sites.append({"source": "code", "vaddr": "0x%08X" % p, "file_offset": "0x%X" % _seg_file_off(elf, p),
                          "method": "0x%04X" % m, "name": METHODS[m], "count": n, "subchannel": sub,
                          "args": ["0x%08X" % a for a in args], "formats": fm, "confidence": "medium"})
    return sites


def scan_shaders(elf):
    out = []
    for va, ve, off, fl in elf.segs:
        for p in range(va, ve - 36, 4):
            prof = elf.u32(p)
            if prof not in CG_PROFILES:
                continue
            rev, total, pc, pa, prog, psz, usz, uoff = (elf.u32(p + 4 * k) for k in range(1, 9))
            if not (1 <= rev <= 0x40 and 36 <= total <= 0x100000 and p + total <= ve and 0 < usz <= total
                    and usz % 16 == 0 and 36 <= uoff and uoff + usz <= total and pc <= 4096):
                continue
            kind, name = CG_PROFILES[prof]
            out.append({"kind": kind, "profile": name, "vaddr": "0x%08X" % p, "file_offset": "0x%X" % _seg_file_off(elf, p),
                        "total_size": total, "parameter_count": pc, "ucode_vaddr": "0x%08X" % (p + uoff),
                        "ucode_size": usz, "instructions": usz // 16, "revision": rev})
    return out


def gcm_calls(elf, rows):
    from .wait_graph import norm_name
    names = {outputs.hx(r["addr"]): norm_name(r.get("name")) for r in rows
             if r.get("state") == "green" and norm_name(r.get("name")).startswith("cellGcm")}
    calls = {}
    for va, ve, off, fl in elf.segs:
        if not fl & 1:
            continue
        for p in range(va, ve - 3, 4):
            w = elf.u32(p)
            if (w >> 26) == 18 and (w & 3) == 1:
                d = w & 0x03FFFFFC
                d = d - 0x04000000 if d & 0x02000000 else d
                t = (p + d) & 0xFFFFFFFF
                if t in names:
                    calls.setdefault(names[t], []).append("0x%08X" % p)
    return calls


def load_support(path):
    path = path or DEFAULT_SUPPORT
    with open(path, "rb") as f:
        b = f.read()
    if path.lower().endswith(".toml"):
        import tomllib
        d = tomllib.loads(b.decode("utf-8"))
    else:
        d = json.loads(b.decode("utf-8"))
    sup = d.get("supported", d)
    return {k: set(sup.get(k, [])) for k in ("texture_formats", "surface_color_formats", "surface_depth_formats", "shader_profiles")}, path


def inventory(elf, rows=None, support=None):
    sites = scan_data(elf) + scan_code(elf)
    shaders = scan_shaders(elf)
    found = {"texture_formats": {}, "surface_color_formats": {}, "surface_depth_formats": {}, "shader_profiles": {}}
    for s in sites:
        for kind, f in s["formats"]:
            if kind == "texture":
                found["texture_formats"].setdefault(f["format"], []).append(s["vaddr"])
            else:
                found["surface_color_formats"].setdefault(f["color"], []).append(s["vaddr"])
                found["surface_depth_formats"].setdefault(f["depth"], []).append(s["vaddr"])
    for sh in shaders:
        found["shader_profiles"].setdefault(sh["profile"], []).append(sh["vaddr"])
    res = {"methods": sites, "shaders": shaders, "formats_found": {k: {f: sorted(set(v)) for f, v in sorted(d.items())} for k, d in found.items()},
           "gcm_calls": gcm_calls(elf, rows) if rows else {}}
    if support is not None:
        gaps = []
        for k, d in found.items():
            for f, where in sorted(d.items()):
                if f not in support[k]:
                    gaps.append({"category": k, "format": f, "sites": sorted(set(where)),
                                 "reason": "%s %s is used by the ELF but not in the backend support list" % (k[:-1].replace("_", " "), f)})
        res["unsupported_gaps"] = gaps
    res["counts"] = {"method_sites": len(sites), "format_sites": sum(1 for s in sites if s["formats"]),
                     "texture_formats": len(found["texture_formats"]), "surface_color_formats": len(found["surface_color_formats"]),
                     "surface_depth_formats": len(found["surface_depth_formats"]), "vertex_programs": sum(1 for s in shaders if s["kind"] == "vertex"),
                     "fragment_programs": sum(1 for s in shaders if s["kind"] == "fragment"),
                     "gcm_call_sites": sum(len(v) for v in res["gcm_calls"].values()),
                     "unsupported_gaps": len(res.get("unsupported_gaps", []))}
    return res


def render(res, support_path):
    c = res["counts"]
    L = ["# rsx-inventory report", "", "Static scan of ELF bytes (no emulator). Support list: %s" % os.path.basename(support_path or "-"), "",
         "| Count | Value |", "|---|---|"] + ["| %s | %d |" % (k, v) for k, v in c.items()] + ["", "## Unsupported gaps", ""]
    L += ["- %s %s at %s" % (g["category"], g["format"], ", ".join(g["sites"][:8])) for g in res.get("unsupported_gaps", [])] or ["none"]
    L += ["", "## Formats found", ""]
    for k, d in res["formats_found"].items():
        for f, w in d.items():
            L.append("- %s: %s (%d sites)" % (k, f, len(w)))
    L += ["", "## Shader programs", ""]
    L += ["- %s %s at %s (file 0x%s), %d instructions" % (s["kind"], s["profile"], s["vaddr"], s["file_offset"][2:], s["instructions"])
          for s in res["shaders"]] or ["none"]
    return "\n".join(L) + "\n"


def run(elf_path, support_path=None, funcmap_path=None, out=None):
    from .elfio import Elf
    sp = support_path or DEFAULT_SUPPORT
    ins = [x for x in (elf_path, support_path, funcmap_path) if x]
    with outputs.guard(ins) as g:
        elf = Elf(elf_path)
        rows = None
        if funcmap_path:
            with open(funcmap_path, encoding="utf-8") as f:
                d = json.load(f)
            rows = d["rows"] if isinstance(d, dict) else d
        sup, sp = load_support(sp)
        res = inventory(elf, rows, sup)
        res["support_list"] = os.path.basename(sp)
        dd = outputs.out_dir(out, "rsx_inventory", ins)
        w = outputs.Writer(dd, ins)
        w.json("rsx_inventory.json", res)
        w.text("rsx_inventory.md", render(res, sp))
    return dict(res["counts"], out_dir=dd, originals_unchanged=not g.changed)
