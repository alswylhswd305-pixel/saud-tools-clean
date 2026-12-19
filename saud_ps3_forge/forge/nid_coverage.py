# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge nid-coverage: firmware import (NID) coverage of a PS3 executable BEFORE lifting (read-only).

Imports are read from the executable itself:
  * big-endian ELF64 (EM_PPC64 = 21): the PT_PROC_PARAM program header (0x60000002) points to the
    sys_process_prx_param structure (magic 0x1B434CEC); its libstubstart / libstubend range holds one stub record
    per imported library (record size 0x2C): library name pointer, function NID table, function stub table,
    counts of function / variable imports. If the program header is missing, the magic is searched in the
    loadable segments.
  * big-endian PRX ELF32 (ET 0xFFA4 or a .sys_proc_prx_param segment): the module-info structure gives the
    library stub table range (libstubstart / libstubend), whose records map each library to its NID array and
    stub array.
  * --imports-json FILE: fallback list, either [{"module": name, "nid": "0x..."}, ...] or {module: [nid, ...]}.
Handlers are collected from any of:
  * --handlers FILE   JSON list / dict keys / one NID per text line (same formats as audit-lifted --hle-handlers);
  * --hle-source PATH C/C++ file or folder of the runtime / HLE tables: REGISTER_NID(0x..), ps3_hle_register(0x..),
                      REG_FNID(lib, 0x..), HLE_HANDLER(0x..), NID_0x........ symbols and {0x........, fn} tables.

Report: per module and total imported / handled / missing, coverage %, and every missing NID with its module.
Coverage of NIDs is not a playable percentage.
"""
import json
import os
import re
import struct

from . import outputs

PT_LOAD = 1
PT_PROC_PARAM = 0x60000002
PRX_PARAM_MAGIC = 0x1B434CEC
STUB_RECORD_SIZE = 0x2C


class ImageError(ValueError):
    pass


class Image:
    """Minimal read-only reader for big-endian ELF64 and PRX ELF32 images."""

    def __init__(self, path=None, data=None):
        if data is None:
            with open(path, "rb") as f:
                data = f.read()
        b = self.b = bytes(data)
        if len(b) < 52 or b[:4] != b"\x7fELF":
            raise ImageError("not an ELF file")
        if b[5] != 2:
            raise ImageError("not a big-endian ELF")
        self.cls = b[4]
        self.segs, self.ph = [], []
        if self.cls == 2:
            self.machine = struct.unpack(">H", b[18:20])[0]
            self.type = struct.unpack(">H", b[16:18])[0]
            phoff = struct.unpack(">Q", b[32:40])[0]
            phentsize, phnum = struct.unpack(">HH", b[54:58])
            for i in range(phnum):
                o = phoff + i * (phentsize or 56)
                if o + 56 > len(b):
                    break
                t, fl, off, va, pa, fs, ms, al = struct.unpack(">IIQQQQQQ", b[o:o + 56])
                self.ph.append((t, va, fs, off, fl))
        elif self.cls == 1:
            self.type, self.machine = struct.unpack(">HH", b[16:20])
            phoff = struct.unpack(">I", b[28:32])[0]
            phentsize, phnum = struct.unpack(">HH", b[42:46])
            for i in range(phnum):
                o = phoff + i * (phentsize or 32)
                if o + 32 > len(b):
                    break
                t, off, va, pa, fs, ms, fl, al = struct.unpack(">IIIIIIII", b[o:o + 32])
                self.ph.append((t, va, fs, off, fl))
        else:
            raise ImageError("unknown ELF class")
        for t, va, fs, off, fl in self.ph:
            if fs and off + fs <= len(b) and t in (PT_LOAD, PT_PROC_PARAM, 0x60000001):
                self.segs.append((va, va + fs, off))

    def read(self, a, n):
        for s, e, off in self.segs:
            if s <= a and a + n <= e:
                return self.b[off + a - s:off + a - s + n]
        return None

    def u32(self, a):
        r = self.read(a, 4)
        return struct.unpack(">I", r)[0] if r else None

    def u16(self, a):
        r = self.read(a, 2)
        return struct.unpack(">H", r)[0] if r else None

    def u8(self, a):
        r = self.read(a, 1)
        return r[0] if r else None

    def cstr(self, a, n=128):
        out = bytearray()
        for i in range(n):
            c = self.read(a + i, 1)
            if not c or c == b"\0":
                break
            out += c
        return out.decode("latin1")


def _stub_records(img, start, end, ptr_size):
    """Walk library stub records in [start, end). ptr_size 4 (both PPU ELF64 records and PRX records store 32-bit
    addresses in the stub records used by PS3 firmware modules)."""
    mods = []
    a = start
    guard = 0
    while start and end and a < end and guard < 4096:
        guard += 1
        sz = img.u8(a)
        if not sz or sz < STUB_RECORD_SIZE or a + sz > end + 0x100:
            break
        n_func = img.u16(a + 6) or 0
        n_var = img.u16(a + 8) or 0
        name_p = img.u32(a + 0x10)
        nid_p = img.u32(a + 0x14)
        stub_p = img.u32(a + 0x18)
        vnid_p = img.u32(a + 0x1C)
        vstub_p = img.u32(a + 0x20)
        name = img.cstr(name_p) if name_p else ""
        funcs = []
        for i in range(min(n_func, 8192)):
            nid = img.u32(nid_p + 4 * i) if nid_p else None
            if nid is None:
                break
            funcs.append({"nid": nid, "stub": (stub_p + 4 * i) if stub_p else None, "kind": "function"})
        for i in range(min(n_var, 8192)):
            nid = img.u32(vnid_p + 4 * i) if vnid_p else None
            if nid is None:
                break
            funcs.append({"nid": nid, "stub": (vstub_p + 4 * i) if vstub_p else None, "kind": "variable"})
        mods.append({"module": name or "(unnamed)", "record": a, "imports": funcs})
        a += sz
    return mods


def read_imports(path):
    img = Image(path)
    notes = []
    if img.cls == 2:
        if img.machine != 21:
            notes.append("ELF64 e_machine %d is not EM_PPC64 (21)" % img.machine)
        prx = next((va for t, va, fs, off, fl in img.ph if t == PT_PROC_PARAM and fs >= 32), None)
        source = "PT_PROC_PARAM"
        if prx is None:
            for s, e, off in img.segs:
                blob = img.b[off:off + (e - s)]
                k = blob.find(struct.pack(">I", PRX_PARAM_MAGIC))
                while k >= 0:
                    if k >= 4:
                        prx = s + k - 4
                        source = "magic scan"
                        break
                    k = blob.find(struct.pack(">I", PRX_PARAM_MAGIC), k + 1)
                if prx is not None:
                    break
        if prx is None:
            return {"format": "ELF64", "source": None, "modules": [],
                    "notes": notes + ["no sys_process_prx_param found (no PT_PROC_PARAM, magic not found)"]}
        magic = img.u32(prx + 4)
        if magic != PRX_PARAM_MAGIC:
            notes.append("process parameter magic 0x%08X differs from 0x1B434CEC" % (magic or 0))
        st, en = img.u32(prx + 24), img.u32(prx + 28)
        mods = _stub_records(img, st or 0, en or 0, 4)
        return {"format": "ELF64", "source": source, "param": "0x%08X" % prx, "modules": mods, "notes": notes}
    # ELF32 PRX: module info. Layout (public PRX module format): +0 attributes u16, +2 version u16, +4 name[28],
    # +0x20 toc, +0x24 exports start/end, +0x2C imports (libstub) start/end.
    cands = [(t, va, fs) for t, va, fs, off, fl in img.ph if t == 0x60000001 or t == PT_PROC_PARAM]
    mi = None
    for t, va, fs in cands:
        if fs >= 0x34:
            mi = va
            break
    if mi is None:
        return {"format": "ELF32", "source": None, "modules": [], "notes": ["no PRX module-info segment found"]}
    st, en = img.u32(mi + 0x2C), img.u32(mi + 0x30)
    mods = _stub_records(img, st or 0, en or 0, 4)
    return {"format": "ELF32 PRX", "source": "module info 0x%08X" % mi, "modules": mods, "notes": notes}


def load_imports_json(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    mods = {}
    if isinstance(d, dict):
        d = d.get("imports", d)
    if isinstance(d, dict):
        for mod, nids in d.items():
            for n in nids:
                nid = n.get("nid") if isinstance(n, dict) else n
                mods.setdefault(mod, []).append({"nid": int(str(nid), 0) & 0xFFFFFFFF, "stub": None, "kind": "function"})
    elif isinstance(d, list):
        for x in d:
            mod = x.get("module") or x.get("library") or "(unnamed)"
            mods.setdefault(mod, []).append({"nid": int(str(x["nid"]), 0) & 0xFFFFFFFF, "stub": None,
                                             "kind": x.get("kind", "function")})
    return {"format": "JSON import list", "source": os.path.basename(path),
            "modules": [{"module": m, "record": None, "imports": v} for m, v in mods.items()], "notes": []}


# ------------------------------------------------------------------------------ handlers
def load_handler_file(path):
    with open(path, encoding="utf-8") as f:
        txt = f.read()
    try:
        d = json.loads(txt)
    except ValueError:
        out = set()
        for ln in txt.splitlines():
            ln = ln.split("#")[0].strip()
            if ln:
                out.add(int(ln.split()[0], 0) & 0xFFFFFFFF)
        return out
    if isinstance(d, dict):
        for k in ("handlers", "nids"):
            if isinstance(d.get(k), (list, dict)):
                d = d[k]
                break
    items = d.keys() if isinstance(d, dict) else d
    out = set()
    for k in items:
        if isinstance(k, dict):
            k = k.get("nid")
        try:
            out.add(int(str(k), 0) & 0xFFFFFFFF)
        except ValueError:
            m = re.search(r"0x([0-9A-Fa-f]{1,8})", str(k))
            if m:
                out.add(int(m.group(1), 16))
    return out


_C_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".inl", ".inc")
_HLE = [
    re.compile(r"\bREGISTER_NID\s*\(\s*0x([0-9A-Fa-f]{1,8})"),
    re.compile(r"\bps3_hle_register\s*\(\s*0x([0-9A-Fa-f]{1,8})"),
    re.compile(r"\bREG_FNID\s*\(\s*\w+\s*,\s*0x([0-9A-Fa-f]{1,8})"),
    re.compile(r"\bHLE_HANDLER\s*\(\s*0x([0-9A-Fa-f]{1,8})"),
    re.compile(r"\bNID_0x([0-9A-Fa-f]{8})(?![0-9A-Fa-f])"),
    re.compile(r"\{\s*0x([0-9A-Fa-f]{8})u?\s*,\s*&?[A-Za-z_]\w*\s*[,}]"),
]


def load_hle_source(path):
    files = [path] if os.path.isfile(path) else sorted(
        os.path.join(dp, f) for dp, dn, fs in os.walk(path) for f in fs if f.lower().endswith(_C_EXT))
    out = set()
    for p in files:
        with open(p, encoding="utf-8", errors="replace") as f:
            src = f.read()
        src = re.sub(r"//[^\n]*", "", src)
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        for rx in _HLE:
            for m in rx.finditer(src):
                out.add(int(m.group(1), 16))
    return out, files


# ------------------------------------------------------------------------------ report
def coverage(imports, handlers):
    mods, missing = [], []
    tot = {"imported": 0, "handled": 0, "missing": 0}
    seen_total = set()
    for m in imports["modules"]:
        uniq = {}
        for x in m["imports"]:
            uniq.setdefault(x["nid"], x)
        h = [n for n in uniq if n in handlers]
        mi = [n for n in uniq if n not in handlers]
        mods.append({"module": m["module"], "imported": len(uniq), "handled": len(h), "missing": len(mi),
                     "coverage_pct": round(100.0 * len(h) / len(uniq), 3) if uniq else None,
                     "missing_nids": ["0x%08X" % n for n in sorted(mi)]})
        for n in sorted(mi):
            missing.append({"module": m["module"], "nid": "0x%08X" % n, "kind": uniq[n]["kind"],
                            "stub": ("0x%08X" % uniq[n]["stub"]) if uniq[n]["stub"] is not None else None})
        for n in uniq:
            seen_total.add(n)
    tot["imported"] = len(seen_total)
    tot["handled"] = sum(1 for n in seen_total if n in handlers)
    tot["missing"] = tot["imported"] - tot["handled"]
    tot["coverage_pct"] = round(100.0 * tot["handled"] / tot["imported"], 3) if tot["imported"] else None
    tot["imported_including_duplicates_across_modules"] = sum(x["imported"] for x in mods)
    return mods, missing, tot


def render_md(rep):
    L = ["# nid-coverage: %s" % rep["input"], "",
         "Import source: %s (%s). Handlers: %d (%s)." % (rep["import_source"], rep["format"], rep["handlers"],
                                                       ", ".join(rep["handler_sources"]) or "none"), "",
         "| Module | Imported | Handled | Missing | Coverage % |", "|---|---:|---:|---:|---:|"]
    for m in rep["modules"]:
        L.append("| %s | %d | %d | %d | %s |" % (m["module"], m["imported"], m["handled"], m["missing"],
                                              "-" if m["coverage_pct"] is None else "%.3f" % m["coverage_pct"]))
    t = rep["totals"]
    L.append("| **Total (unique NIDs)** | %d | %d | %d | %s |" % (t["imported"], t["handled"], t["missing"],
                                                              "-" if t["coverage_pct"] is None else "%.3f" % t["coverage_pct"]))
    L += ["", "## Missing NIDs (%d)" % len(rep["missing"]), ""]
    if rep["missing"]:
        L += ["| Module | NID | Kind | Stub slot |", "|---|---|---|---|"]
        for x in rep["missing"]:
            L.append("| %s | %s | %s | %s |" % (x["module"], x["nid"], x["kind"], x["stub"] or "-"))
    else:
        L.append("none")
    for n in rep["notes"]:
        L.append("")
        L.append("note: " + n)
    L += ["", "Note: NID coverage is not a playable percentage.", ""]
    return "\n".join(L)


def render_text(rep):
    L = ["nid-coverage: %s" % rep["input"],
         "import source: %s (%s); handlers: %d from %s" % (rep["import_source"], rep["format"], rep["handlers"],
                                                          ", ".join(rep["handler_sources"]) or "none"), ""]
    hdr = "%-28s %9s %8s %8s %11s" % ("module", "imported", "handled", "missing", "coverage %")
    L += [hdr, "-" * len(hdr)]
    for m in rep["modules"]:
        L.append("%-28s %9d %8d %8d %11s" % (m["module"][:28], m["imported"], m["handled"], m["missing"],
                                          "-" if m["coverage_pct"] is None else "%.3f" % m["coverage_pct"]))
    t = rep["totals"]
    L.append("%-28s %9d %8d %8d %11s" % ("TOTAL (unique NIDs)", t["imported"], t["handled"], t["missing"],
                                      "-" if t["coverage_pct"] is None else "%.3f" % t["coverage_pct"]))
    L += ["", "missing NIDs (%d):" % len(rep["missing"])]
    for x in rep["missing"]:
        L.append("  %-24s %s  %s" % (x["module"], x["nid"], "" if x["kind"] == "function" else "(%s)" % x["kind"]))
    for n in rep["notes"]:
        L.append("note: " + n)
    L += ["", "note: NID coverage is not a playable percentage.", "report: %s" % rep.get("report_json", "")]
    return "\n".join(L) + "\n"


def run(elf=None, imports_json=None, handlers=None, hle_source=None, out=None, as_json=False):
    if not elf and not imports_json:
        raise SystemExit("nid-coverage: give an ELF (--elf) or --imports-json")
    hfiles = list(handlers or [])
    src_files = []
    hs, sources = set(), []
    for h in hfiles:
        hs |= load_handler_file(h)
        sources.append(os.path.basename(h))
    if hle_source:
        s, src_files = load_hle_source(hle_source)
        hs |= s
        sources.append("HLE source %s (%d files)" % (os.path.basename(os.path.normpath(hle_source)), len(src_files)))
    guarded = [p for p in [elf, imports_json] + hfiles + src_files if p]
    with outputs.guard(guarded) as g:
        if elf:
            imp = read_imports(elf)
            if imports_json and not imp["modules"]:
                imp = load_imports_json(imports_json)
                imp["notes"].append("ELF had no readable import table; used --imports-json")
        else:
            imp = load_imports_json(imports_json)
        mods, missing, tot = coverage(imp, hs)
    d = outputs.out_dir(out, "nid_coverage", guarded)
    w = outputs.Writer(d, guarded)
    rep = {"tool": "nid-coverage", "input": os.path.basename(elf or imports_json), "format": imp["format"],
           "import_source": imp.get("source"), "handlers": len(hs), "handler_sources": sources,
           "modules": mods, "totals": tot, "missing": missing, "notes": imp.get("notes", []),
           "originals_unchanged": not g.changed}
    if not sources:
        rep["notes"] = list(rep["notes"]) + ["no handler list given: every imported NID is reported as missing"]
    p = w.json("nid_coverage.json", rep)
    w.text("nid_coverage.md", render_md(rep))
    rep["out_dir"], rep["report_json"] = d, p
    rep["_text"] = None if as_json else render_text(rep)
    return rep
