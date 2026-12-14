"""SAUD Code Alignment & Link Verifier.

Compares the ORIGINAL decrypted PS3 ELF (real addresses, segments, OPD
descriptors, firmware import stubs, embedded SPU images) against the
RECOMPILED & LINKED PC project (analysis JSON, generated PPU/SPU sources,
function table and the linker .map) and grades every item:

    GREEN   exact match: original address / order / link is preserved.
    YELLOW  close or partial: present or mapped, but with a minor offset,
            wrapper, fallback or incomplete link that deserves review.
    RED     far / mismatched / missing: unmapped, out-of-order, missing
            import or misaligned.

Nothing is guessed: every verdict is derived from bytes in the ELF or from
facts parsed out of the generated project files.  The tool is strictly
read-only; it never writes anywhere except the optional --json / --html
output paths you pass.

Usage:
    python -m saud.link_verifier <work_game_dir> [--json out.json] [--html out.html]
    python -m saud.link_verifier <work_game_dir> --gui
"""
from __future__ import annotations

import argparse
import bisect
import glob
import hashlib
import html
import json
import mmap
import os
import re
import struct
import sys
import time
from collections import Counter, OrderedDict

GREEN, YELLOW, RED = "GREEN", "YELLOW", "RED"
STATUSES = (GREEN, YELLOW, RED)
COLORS = {GREEN: "#1e9e4a", YELLOW: "#e0a800", RED: "#d63031"}

PT_LOAD = 1
PF_X = 1

CAT_SEGMENTS = "Original ELF segments"
CAT_ENTRY = "Entry point and TOC"
CAT_FUNCS = "PPU function addresses"
CAT_ORDER = "Function order and link layout"
CAT_EXTRA = "Extra lifted functions"
CAT_IMPORTS = "Firmware imports (NIDs)"
CAT_SPU = "SPU programs"
CAT_SPU_OVL = "SPU overlays and modules"
CATEGORY_ORDER = (CAT_SEGMENTS, CAT_ENTRY, CAT_FUNCS, CAT_ORDER, CAT_EXTRA,
                  CAT_IMPORTS, CAT_SPU, CAT_SPU_OVL)


# --------------------------------------------------------------------------
# Result model
# --------------------------------------------------------------------------
class Item(object):
    __slots__ = ("category", "name", "status", "detail")

    def __init__(self, category, name, status, detail=""):
        self.category = category
        self.name = name
        self.status = status
        self.detail = detail

    def as_dict(self):
        return {"category": self.category, "item": self.name,
                "status": self.status, "detail": self.detail}


class Report(object):
    def __init__(self, game_dir):
        self.game_dir = game_dir
        self.items = []
        self.notes = []
        self.sources = OrderedDict()
        self.started = time.time()
        self.seconds = 0.0

    def add(self, category, name, status, detail=""):
        self.items.append(Item(category, name, status, detail))

    def note(self, text):
        self.notes.append(text)

    def counts(self, category=None):
        c = {GREEN: 0, YELLOW: 0, RED: 0}
        for it in self.items:
            if category is None or it.category == category:
                c[it.status] += 1
        return c

    def categories(self):
        seen = [c for c in CATEGORY_ORDER if any(i.category == c for i in self.items)]
        for it in self.items:
            if it.category not in seen:
                seen.append(it.category)
        return seen

    def summary_rows(self):
        rows = []
        for cat in self.categories() + [None]:
            c = self.counts(cat)
            total = sum(c.values())
            rows.append({
                "category": cat if cat else "TOTAL",
                "total": total,
                GREEN: c[GREEN], YELLOW: c[YELLOW], RED: c[RED],
                "green_pct": pct(c[GREEN], total),
                "yellow_pct": pct(c[YELLOW], total),
                "red_pct": pct(c[RED], total),
                "verdict": verdict(c),
            })
        return rows

    def to_dict(self, include_green_items=True):
        items = [i.as_dict() for i in self.items
                 if include_green_items or i.status != GREEN]
        return OrderedDict([
            ("tool", "SAUD Code Alignment & Link Verifier"),
            ("game_dir", self.game_dir),
            ("seconds", round(self.seconds, 2)),
            ("sources", self.sources),
            ("notes", self.notes),
            ("summary", self.summary_rows()),
            ("items", items),
        ])


def pct(n, total):
    return round(100.0 * n / total, 2) if total else 0.0


def verdict(counts):
    if counts[RED]:
        return RED
    if counts[YELLOW]:
        return YELLOW
    return GREEN if sum(counts.values()) else "N/A"


# --------------------------------------------------------------------------
# Pure classification rules (unit-tested)
# --------------------------------------------------------------------------
def classify_segment(elf_seg, img_seg):
    """Compare one ELF PT_LOAD with the segment recorded by the analyzer.

    Both are dicts with vaddr, filesz, memsz, flags and (optionally) offset.
    Only the low three permission bits (R/W/X) of flags are compared; the
    analyzer keeps SELF-specific high bits in the same field."""
    if img_seg is None:
        return RED, "segment not recorded in the converted project"
    problems, minor = [], []
    for key in ("vaddr", "filesz", "memsz"):
        if elf_seg[key] != img_seg.get(key):
            problems.append("%s ELF=0x%X project=%s" % (
                key, elf_seg[key], _hex(img_seg.get(key))))
    if problems:
        return RED, "; ".join(problems)
    if (elf_seg["flags"] & 7) != (img_seg.get("flags", 0) & 7):
        minor.append("permissions ELF=%d project=%d" % (
            elf_seg["flags"] & 7, img_seg.get("flags", 0) & 7))
    if img_seg.get("offset") is not None and elf_seg.get("offset") != img_seg["offset"]:
        minor.append("file offset ELF=0x%X project=%s" % (
            elf_seg["offset"], _hex(img_seg["offset"])))
    if minor:
        return YELLOW, "; ".join(minor)
    return GREEN, "vaddr, size and permissions identical"


def classify_function(in_code, aligned, opd_state, in_table, name_ok, linked):
    """Grade one original function.

    in_code    start/end lie inside an executable ELF segment
    aligned    start is 4-byte aligned
    opd_state  True (ELF descriptor matches), False (mismatch), None (unreadable)
    in_table   address present in the recompiled function table
    name_ok    table symbol is func_<ADDRESS> for the same address
    linked     True/False if a .map exists, None if no .map was found
    """
    if not in_code or not aligned:
        return RED, "address is outside the ELF code or misaligned"
    if opd_state is False:
        return RED, "ELF function descriptor (OPD) points to a different address"
    if not in_table:
        return RED, "missing from the recompiled function table"
    if not name_ok:
        return YELLOW, "table entry exists but its symbol name does not match the address"
    if linked is False:
        return YELLOW, "in function table but no linked symbol in the .map"
    if opd_state is None:
        return YELLOW, "matches table; ELF descriptor not readable to confirm"
    if linked is None:
        return YELLOW, "matches ELF and table; no .map available to confirm linking"
    return GREEN, "address, descriptor, table entry and linked symbol all match"


def classify_extra(in_code, aligned, inside_known, name_ok, linked, duplicate):
    if duplicate:
        return RED, "duplicate function table address"
    if not in_code or not aligned:
        return RED, "outside the ELF code or misaligned"
    if not name_ok:
        return YELLOW, "symbol name does not match its address"
    if linked is False:
        return YELLOW, "no linked symbol in the .map"
    if not inside_known:
        return YELLOW, "valid code address but not inside any original function range"
    return GREEN, "inside an original function range, linked at its original address"


STUB_TAG = "[saud-stub]"


def classify_import(stub_in_elf, registered, handler_linked, ext_registered=False, is_stub=False):
    """Grade one firmware import (NID).

    `registered` is a generated or runtime registration (ppu_hle_nids.cpp,
    ppu_sysprx, ppu_fs, sceNpScore, spu_raw, or a movie-pack table).
    `ext_registered` is a project-local extension (.inc).  Either source is
    a real registration: if the handler is also linked, the item is GREEN.
    """
    if not stub_in_elf:
        return RED, "import stub address is not inside the original ELF"
    found = registered or ext_registered
    if found:
        if is_stub and handler_linked is not False:
            # A registration explicitly tagged "[saud-stub]" is linked but is NOT a real
            # implementation: never GREEN, so stubs cannot inflate the linked count.
            return YELLOW, "registered as a marked STUB (linked, not a real implementation)"
        if handler_linked is True:
            if ext_registered and not registered:
                return GREEN, "NID registered by a project/runtime extension and its handler is linked"
            return GREEN, "NID registered and its handler is linked"
        if handler_linked is None:
            return YELLOW, "NID registered; no .map available to confirm the handler"
        return YELLOW, "NID registered but its handler symbol is not in the .map"
    return RED, "no handler registered for this NID (unresolved firmware import)"


def classify_spu_program(source_ok, status, linked_funcs, expected_funcs, covered_by_overlay):
    """Grade one SPU program found in the original ELF / dumps."""
    if source_ok is False:
        return RED, "bytes at the recorded original offset do not match the program hash"
    if status == "registered":
        if expected_funcs and linked_funcs is not None:
            if linked_funcs >= expected_funcs:
                return GREEN, "lifted, registered, %d/%d functions linked" % (linked_funcs, expected_funcs)
            if linked_funcs > 0:
                return YELLOW, "lifted and registered, only %d/%d functions linked" % (linked_funcs, expected_funcs)
            return RED, "registered but none of its %d functions are linked" % expected_funcs
        if linked_funcs is None:
            return YELLOW, "lifted and registered; no .map to confirm linking"
        return GREEN, "lifted and registered"
    if covered_by_overlay:
        return GREEN, "standalone lift failed; covered by a complete overlay/module lift"
    return RED, "not lifted"


def classify_spu_capture(exact_entry, image_lifted):
    """Grade one runtime-captured SPU program counter.

    Only an exact lifted function entry is GREEN. A missed PC on an image
    that was otherwise lifted stays RED (the finder skipped that address).
    """
    if exact_entry:
        return GREEN, "runtime capture PC is an exact lifted function entry"
    if image_lifted:
        return RED, "runtime-captured SPU PC is not a lifted function entry (image was lifted, this PC was missed)"
    return RED, "runtime-captured SPU code with no lift for its image"


def classify_overlay_part(ok, rc, unsupported, size, verified):
    if not ok or rc not in (0, None) or unsupported:
        return RED, "lift failed (rc=%s, unsupported=%s)" % (rc, unsupported)
    if size and verified is not None and verified < size:
        return YELLOW, "verified %d of %d bytes" % (verified, size)
    return GREEN, "lifted and fully verified"


def increasing_members(values):
    """Return a set of indices that form a longest strictly increasing
    subsequence of `values` (the elements that keep their relative order)."""
    tails, tails_idx = [], []
    prev = [-1] * len(values)
    for i, v in enumerate(values):
        pos = bisect.bisect_left(tails, v)
        if pos == len(tails):
            tails.append(v)
            tails_idx.append(i)
        else:
            tails[pos] = v
            tails_idx[pos] = i
        prev[i] = tails_idx[pos - 1] if pos else -1
    keep = set()
    k = tails_idx[-1] if tails_idx else -1
    while k != -1:
        keep.add(k)
        k = prev[k]
    return keep


def classify_order(in_table_order, in_link_order, present, icf_folded=False):
    if not present:
        return RED, "function missing, order cannot be verified"
    if not in_table_order:
        return RED, "function table order differs from original address order"
    if icf_folded:
        return GREEN, "folded via ICF, linked accurately"
    if not in_link_order:
        return YELLOW, "table order is correct, linker placed it out of address order"
    return GREEN, "table order and link order follow original addresses"


def _hex(v):
    return "0x%X" % v if isinstance(v, int) else str(v)


def _to_int(v):
    if isinstance(v, int):
        return v
    if v is None:
        return None
    return int(str(v), 16) if str(v).lower().startswith("0x") else int(str(v))


# --------------------------------------------------------------------------
# Readers for the original ELF and the project artifacts
# --------------------------------------------------------------------------
class Elf(object):
    def __init__(self, path):
        with open(path, "rb") as fh:
            self.data = fh.read()
        d = self.data
        if d[:4] != b"\x7fELF":
            raise ValueError("not an ELF file: %s" % path)
        self.is64 = d[4] == 2
        self.e = ">" if d[5] == 2 else "<"
        self.sha256 = hashlib.sha256(d).hexdigest()
        e = self.e
        if self.is64:
            self.entry = struct.unpack_from(e + "Q", d, 24)[0]
            phoff = struct.unpack_from(e + "Q", d, 32)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", d, 54)
        else:
            self.entry = struct.unpack_from(e + "I", d, 24)[0]
            phoff = struct.unpack_from(e + "I", d, 28)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", d, 42)
        self.segments = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if self.is64:
                t, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from(e + "IIQQQQQQ", d, o)
            else:
                t, off, va, _pa, fsz, msz, fl, _al = struct.unpack_from(e + "IIIIIIII", d, o)
            self.segments.append({"type": t, "flags": fl, "offset": off,
                                  "vaddr": va, "filesz": fsz, "memsz": msz})

    def loads(self):
        return [s for s in self.segments if s["type"] == PT_LOAD and s["memsz"] > 0]

    def exec_ranges(self):
        return [(s["vaddr"], s["vaddr"] + s["memsz"]) for s in self.loads() if s["flags"] & PF_X]

    def in_exec(self, start, end):
        for lo, hi in self.exec_ranges():
            if lo <= start and end <= hi:
                return True
        return False

    def in_image(self, addr, size=1):
        for s in self.loads():
            if s["vaddr"] <= addr and addr + size <= s["vaddr"] + s["memsz"]:
                return True
        return False

    def read(self, vaddr, size):
        """Read bytes at a virtual address from file-backed data; None if the
        range is not file-backed (BSS) or outside the image."""
        for s in self.loads():
            if s["vaddr"] <= vaddr and vaddr + size <= s["vaddr"] + s["filesz"]:
                o = s["offset"] + (vaddr - s["vaddr"])
                return self.data[o:o + size]
        return None

    def u32(self, vaddr):
        b = self.read(vaddr, 4)
        return struct.unpack(self.e + "I", b)[0] if b is not None else None


def _load_json(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _first(*patterns):
    for p in patterns:
        hits = sorted(glob.glob(p))
        if hits:
            return hits[0]
    return None


RE_TABLE = re.compile(rb'\{\s*0x([0-9A-Fa-f]+)ULL\s*,\s*(\w+)\s*,\s*"(\w+)"\s*\}')


def read_function_table(recompiled_dir):
    """Return (list of (address, symbol, label), source_path) from the
    generated `function_table[]` array, or (None, None)."""
    files = sorted(glob.glob(os.path.join(recompiled_dir, "ppu_recomp_*.cpp")), reverse=True)
    files += sorted(glob.glob(os.path.join(recompiled_dir, "*.c*")))
    seen = set()
    for f in files:
        if f in seen or os.path.getsize(f) == 0:
            continue
        seen.add(f)
        with open(f, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                i = mm.rfind(b"function_table[]")
                if i < 0:
                    continue
                j = mm.find(b"};", i)
                body = mm[i:j if j > 0 else len(mm)]
            finally:
                mm.close()
        entries = [(int(a, 16), sym.decode(), lab.decode())
                   for a, sym, lab in RE_TABLE.findall(body)]
        if entries:
            return entries, f
    return None, None


RE_MAP_LINE = re.compile(r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{8,16})\b")
RE_PPU_SYM = re.compile(r"^\?func_([0-9A-Fa-f]{8})@@YAXPEAUppu_context@@@Z$")
RE_SPU_SYM = re.compile(r"^(spu_[0-9a-f]{64})_spu_func_([0-9A-Fa-f]+)$")


def read_map(path):
    """Parse an MSVC-style linker map. Returns dict with:
       names  - set of all symbol names (plain and demangled-lite)
       ppu    - {guest address: link address}
       spu    - {program name: set(guest function addresses)}"""
    names, ppu, spu = set(), {}, {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = RE_MAP_LINE.match(line)
            if not m:
                continue
            sym, addr = m.group(1), int(m.group(2), 16)
            names.add(sym)
            if sym.startswith("?"):
                names.add(sym[1:].split("@", 1)[0])
                p = RE_PPU_SYM.match(sym)
                if p:
                    ppu.setdefault(int(p.group(1), 16), addr)
                continue
            s = RE_SPU_SYM.match(sym)
            if s:
                spu.setdefault(s.group(1), set()).add(int(s.group(2), 16))
    return {"names": names, "ppu": ppu, "spu": spu}


# PS3 FNID: first 4 bytes of SHA-1(name + suffix), little-endian.
NID_SUFFIX = bytes.fromhex("6759659904250490566427499489741A")


def compute_nid(name):
    """Official PS3 NID of a firmware/export symbol name."""
    digest = hashlib.sha1(name.encode("ascii") + NID_SUFFIX).digest()
    return struct.unpack("<I", digest[:4])[0]


# C or C++ qualified handler: foo, ns::foo, ns::inner::foo
RE_CXX_IDENT = r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*"

RE_REG = re.compile(
    r'ps3_hle_register(?:_ctx)?\(\s*(0x[0-9A-Fa-f]+)u?\s*,\s*"([^"]*)"\s*,\s*(?:\(void\s*\*\)\s*)?&?\s*(' + RE_CXX_IDENT + r')')
RE_COMPUTE_NID = re.compile(
    r'ps3_hle_register(?:_ctx|_fast)?\(\s*ps3_compute_nid\(\s*"([^"]+)"\s*\)\s*,'
    r'\s*(?:"([^"]*)"\s*,\s*)?(?:\(void\s*\*\)\s*)?&?\s*(' + RE_CXX_IDENT + r')')
# Movie / pack tables: {0x15BAE46Bu, "_cellGcmInitBody", hle_cellGcmInitBody}
# also {0xNIDu, "name", ns::fn}
RE_NID_TABLE = re.compile(
    r'\{\s*(0x[0-9A-Fa-f]+)u\s*,\s*"([^"]*)"\s*,\s*&?\s*(' + RE_CXX_IDENT + r')\s*\}')


def _add_reg(out, nid, name, handler, source=None, sources=None):
    out.setdefault(nid, []).append((name, handler))
    if sources is not None:
        sources.setdefault(nid, set()).add(source or name)


def parse_registrations_text(text, source=""):
    """Parse every supported registration form in one source file."""
    out, sources = {}, {}
    for nid, name, handler in RE_REG.findall(text):
        _add_reg(out, int(nid, 16), name, handler, source, sources)
    for nid_name, name, handler in RE_COMPUTE_NID.findall(text):
        _add_reg(out, compute_nid(nid_name), name or nid_name, handler, source, sources)
    for nid, name, handler in RE_NID_TABLE.findall(text):
        _add_reg(out, int(nid, 16), name, handler, source, sources)
    return out, sources


def read_registrations(path):
    """{nid: [(name, handler symbol), ...]} from a C/C++ registration file."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    out, _sources = parse_registrations_text(text, path)
    return out


def _project_source_files(project_dir, generated):
    generated = os.path.abspath(generated) if generated else None
    files = []
    for ext in ("*.inc", "*.cpp", "*.c", "*.h", "*.hpp"):
        for f in glob.glob(os.path.join(project_dir, ext)):
            if generated and os.path.abspath(f) == generated:
                continue
            files.append(f)
        for f in glob.glob(os.path.join(project_dir, "*", ext)):
            if generated and os.path.abspath(f) == generated:
                continue
            files.append(f)
    return files


def discover_runtime_source_files(game_dir, project_dir):
    """Locate already-linked runtime HLE sources (ppu_sysprx, ppu_fs, sceNpScore, spu_raw)."""
    trees = []
    tool_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for c in (
        os.path.join(os.path.dirname(tool_root), "ps3recomp"),
        os.path.join(tool_root, "..", "ps3recomp"),
        os.path.join(os.path.dirname(os.path.abspath(game_dir)), "ps3recomp-v020-test", "ps3recomp"),
    ):
        c = os.path.abspath(c)
        if c not in trees and (os.path.isdir(os.path.join(c, "runtime")) or os.path.isdir(os.path.join(c, "libs"))):
            trees.append(c)
    # Paths mentioned by the project cmake / toolchain (read-only).
    hints = []
    for pat in (
        os.path.join(project_dir, "*.cmake"),
        os.path.join(project_dir, "CMakeLists.txt"),
        os.path.join(game_dir, "toolchain.json"),
        os.path.join(game_dir, "build", "CMakeCache.txt"),
    ):
        for f in glob.glob(pat):
            try:
                text = open(f, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for m in re.finditer(r"([A-Za-z]:[\\/][^\s\"']+ps3recomp)", text):
                hints.append(m.group(1).replace("\\", os.sep))
            for m in re.finditer(r"(/(?:[^\s\"']+)/ps3recomp)", text):
                hints.append(m.group(1))
    for h in hints:
        # climb to the ps3recomp root if the match is a file path
        cur = os.path.abspath(h)
        for _ in range(6):
            if os.path.basename(cur) == "ps3recomp" and os.path.isdir(cur):
                if cur not in trees:
                    trees.append(cur)
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

    wanted = (
        os.path.join("runtime", "ppu", "ppu_sysprx.cpp"),
        os.path.join("runtime", "ppu", "ppu_fs.cpp"),
        os.path.join("runtime", "spu", "spu_raw.c"),
        os.path.join("libs", "network", "sceNpScore.c"),
    )
    files = []
    seen = set()
    for tree in trees:
        for rel in wanted:
            f = os.path.join(tree, rel)
            if os.path.isfile(f) and f not in seen:
                files.append(f)
                seen.add(f)
    return files


def read_extension_registrations(project_dir, generated):
    """NIDs registered by hand-written project files, excluding ppu_hle_nids.cpp."""
    out = {}
    for f in _project_source_files(project_dir, generated):
        try:
            for nid, h in read_registrations(f).items():
                out.setdefault(nid, []).extend(h)
        except OSError:
            pass
    return out


def handler_is_linked(handlers, names):
    """True/False if a .map was parsed, or None if no map is available.

    MSVC maps store C++ handlers as ?fn@ns@@YAX...; read_map also keeps the
    demangled-lite name `fn`. A registration written as `ns::fn` therefore
    matches the already-linked symbol (exact name, trailing ident, or the
    demangled-lite / mangled map spelling).
    """
    if names is None:
        return None
    for _name, handler in handlers or ():
        if not handler:
            continue
        if handler in names:
            return True
        bare = handler.split("::")[-1]
        if bare in names:
            return True
        for n in names:
            if n.startswith("?") and n[1:].split("@", 1)[0] == bare:
                return True
    return False


def parse_function_starts(data):
    """Collect function entry addresses from a lift/report/functions JSON value."""
    funcs = data.get("functions") if isinstance(data, dict) else data
    starts = set()
    if not isinstance(funcs, list):
        return starts
    for f in funcs:
        a = None
        if isinstance(f, dict):
            a = f.get("start") if f.get("start") is not None else (
                f.get("addr") if f.get("addr") is not None else (
                    f.get("pc") if f.get("pc") is not None else f.get("entry")))
        elif isinstance(f, (list, tuple)) and f:
            a = f[0]
        if a is None:
            continue
        if isinstance(a, str):
            a = int(a, 16) if a.lower().startswith("0x") else int(a)
        starts.add(int(a))
    return starts


def load_lifted_spu_entries(spu_dir):
    """image_id -> set of exact lifted function entry PCs, from mod_* and ovl_*."""
    entries = {}
    if not os.path.isdir(spu_dir):
        return entries

    def absorb(image_id, starts):
        if image_id is None or not starts:
            return
        entries.setdefault(int(image_id), set()).update(starts)

    for d in glob.glob(os.path.join(spu_dir, "mod_*")):
        mm = re.match(r"mod_(\d+)_", os.path.basename(d))
        if not mm:
            continue
        img = int(mm.group(1))
        for pat in ("functions.json", "lift.json", "*report.json",
                    os.path.join("*", "functions.json"),
                    os.path.join("*", "lift.json")):
            for f in glob.glob(os.path.join(d, pat)):
                try:
                    absorb(img, parse_function_starts(_load_json(f)))
                except (ValueError, OSError):
                    continue
    for d in glob.glob(os.path.join(spu_dir, "ovl_*")):
        # reports next to the overlay, or in *_views
        for f in glob.glob(os.path.join(d, "*report.json")) + glob.glob(os.path.join(d, "lift.json")) + glob.glob(os.path.join(d, "functions.json")):
            try:
                data = _load_json(f)
            except (ValueError, OSError):
                continue
            img = data.get("image_id") if isinstance(data, dict) else None
            starts = parse_function_starts(data)
            if img is not None:
                absorb(img, starts)
        # associate views reports: ovl_NAME_views/ovl_NAME_main_report.json
    for f in glob.glob(os.path.join(spu_dir, "ovl_*_views", "*_report.json")) + glob.glob(os.path.join(spu_dir, "ovl_*_views", "*report.json")):
        try:
            data = _load_json(f)
        except (ValueError, OSError):
            continue
        starts = parse_function_starts(data)
        # image id from sibling manifest parts by name
        base = os.path.basename(f)
        m = re.match(r"(ovl_[^_]+(?:_[0-9A-Fa-f]+)?)_(main|ov\d+)_report\\.json$", base)
        # fall through: we'll attach via manifests below if needed
        # stash under a synthetic key? better: parse manifest now
        entries.setdefault("_files", {})
        entries["_files"][os.path.splitext(base)[0]] = starts
        # also try image_id in the JSON
        if isinstance(data, dict) and data.get("image_id") is not None:
            absorb(data["image_id"], starts)

    # bind overlay manifest part names / image_ids to any report we loaded
    file_map = entries.pop("_files", {})
    for mf in glob.glob(os.path.join(spu_dir, "*manifest.json")):
        try:
            man = _load_json(mf)
        except (ValueError, OSError):
            continue
        if not isinstance(man, dict):
            continue  # job-module manifests are lists without overlay parts
        for part in man.get("parts", []):
            img = part.get("image_id")
            name = part.get("name") or ""
            starts = set()
            for key, val in file_map.items():
                if name and (key == name or key.endswith("_" + name) or name in key):
                    starts |= val
            # conventional: ovl_FINGERPRINT_main_report
            for key, val in file_map.items():
                if name and name in key:
                    starts |= val
            absorb(img, starts)
    return entries


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------
def verify(game_dir, progress=None, map_path=None, ext_dirs=None):
    """map_path: grade against this linker .map instead of build/*.map (side builds).
    ext_dirs: extra folders with hand-written registration sources (.inc/.cpp/.c) that
    the graded build compiles in addition to project/ (side builds)."""
    game_dir = os.path.abspath(game_dir)
    rep = Report(game_dir)

    def say(msg):
        if progress:
            progress(msg)

    out_dir = os.path.join(game_dir, "out")
    proj = os.path.join(game_dir, "project")
    rec_dir = os.path.join(proj, "recompiled")
    spu_dir = os.path.join(proj, "spu")

    elf_path = _first(os.path.join(game_dir, "elf", "EBOOT.elf"),
                      os.path.join(game_dir, "elf", "*.elf"),
                      os.path.join(game_dir, "rpcs3_decrypt", "EBOOT.elf"),
                      os.path.join(game_dir, "EBOOT.elf"))
    if not elf_path:
        raise FileNotFoundError("original decrypted ELF (elf/EBOOT.elf) not found in " + game_dir)
    say("Reading original ELF: " + elf_path)
    elf = Elf(elf_path)
    rep.sources["original_elf"] = {"path": elf_path, "bytes": len(elf.data), "sha256": elf.sha256}

    image_path = _first(os.path.join(out_dir, "*.image.json"))
    funcs_path = _first(os.path.join(out_dir, "*.functions.json"))
    imports_path = _first(os.path.join(out_dir, "*.imports.json"))
    loader_path = _first(os.path.join(out_dir, "*.loader.json"))
    analysis_path = os.path.join(game_dir, "analysis.json")
    map_path = os.path.abspath(map_path) if map_path else _first(os.path.join(game_dir, "build", "*.map"))
    inv_path = os.path.join(spu_dir, "inventory.json")
    for key, p in (("image_json", image_path), ("functions_json", funcs_path),
                   ("imports_json", imports_path), ("loader_json", loader_path),
                   ("analysis_json", analysis_path if os.path.exists(analysis_path) else None),
                   ("linker_map", map_path),
                   ("spu_inventory", inv_path if os.path.exists(inv_path) else None)):
        rep.sources[key] = p or "NOT FOUND"

    _check_segments(rep, elf, image_path, analysis_path)
    loader = _load_json(loader_path) if loader_path else None

    say("Reading function table")
    table, table_path = read_function_table(rec_dir) if os.path.isdir(rec_dir) else (None, None)
    rep.sources["function_table"] = ("%s (%d entries)" % (table_path, len(table))) if table else "NOT FOUND"

    link = None
    if map_path:
        say("Parsing linker map")
        link = read_map(map_path)
        rep.sources["linker_map"] = "%s (%d PPU function symbols, %d SPU function symbols)" % (
            map_path, len(link["ppu"]), sum(len(v) for v in link["spu"].values()))
    else:
        rep.note("No linker .map found: link checks are limited to the generated sources "
                 "(linked items can reach at most YELLOW).")

    funcs = _load_json(funcs_path) if funcs_path else []
    say("Comparing PPU functions")
    ordered = _check_functions(rep, elf, funcs, table, link)
    _check_extras(rep, elf, funcs, table, link, ordered)
    _check_entry(rep, elf, loader, table)

    say("Checking firmware imports")
    imports = _load_json(imports_path) if imports_path else []
    _check_imports(rep, elf, imports, proj, rec_dir, link, game_dir, ext_dirs=ext_dirs)

    say("Checking SPU programs")
    _check_spu(rep, elf, spu_dir, inv_path, link, game_dir)

    rep.seconds = time.time() - rep.started
    return rep


def _check_segments(rep, elf, image_path, analysis_path):
    img = {}
    if image_path:
        for s in _load_json(image_path):
            v = _to_int(s.get("vaddr"))
            img[v] = {"vaddr": v, "filesz": _to_int(s.get("filesz")),
                      "memsz": _to_int(s.get("memsz")), "flags": _to_int(s.get("flags")) or 0,
                      "offset": _to_int(s.get("file_offset"))}
    else:
        rep.note("No *.image.json in out/: every original segment is RED.")
    for s in elf.loads():
        st, why = classify_segment(s, img.get(s["vaddr"]))
        rep.add(CAT_SEGMENTS, "PT_LOAD 0x%X..0x%X (%s)" % (
            s["vaddr"], s["vaddr"] + s["memsz"], "code" if s["flags"] & PF_X else "data"), st, why)
    known = set(s["vaddr"] for s in elf.loads())
    for v in sorted(img):
        if v not in known:
            rep.add(CAT_SEGMENTS, "Project segment 0x%X" % v, RED,
                    "project segment does not exist in the original ELF")
    # the SELF header the analyzer decoded must agree with the ELF it produced
    if os.path.exists(analysis_path):
        try:
            an = _load_json(analysis_path)
            segs = [s for s in an.get("eboot", {}).get("segments", [])
                    if s.get("type") == 1 and s.get("memsz")]
            by = dict((s["vaddr"], s) for s in elf.loads())
            for s in segs:
                e = by.get(s["vaddr"])
                if e and e["filesz"] == s["filesz"] and e["memsz"] == s["memsz"]:
                    rep.add(CAT_SEGMENTS, "SELF header segment 0x%X" % s["vaddr"], GREEN,
                            "encrypted SELF header matches the decrypted ELF")
                else:
                    rep.add(CAT_SEGMENTS, "SELF header segment 0x%X" % s["vaddr"], RED,
                            "SELF header size/address differs from the decrypted ELF")
        except (ValueError, OSError):
            pass


def _check_entry(rep, elf, loader, table):
    if not loader:
        rep.add(CAT_ENTRY, "loader metadata", RED, "no *.loader.json in out/")
        return
    entry_opd = _to_int(loader.get("entry_opd"))
    entry_code = _to_int(loader.get("entry_code"))
    toc = _to_int(loader.get("module_toc"))
    addrs = set(a for a, _s, _l in table) if table else set()
    code = elf.u32(entry_opd) if entry_opd is not None else None
    if code is None:
        rep.add(CAT_ENTRY, "entry descriptor 0x%X" % (entry_opd or 0), YELLOW,
                "descriptor not readable in the ELF")
    elif code != entry_code:
        rep.add(CAT_ENTRY, "entry descriptor 0x%X" % entry_opd, RED,
                "ELF descriptor code=0x%X but project entry=0x%X" % (code, entry_code or 0))
    else:
        rep.add(CAT_ENTRY, "entry descriptor 0x%X" % entry_opd, GREEN,
                "ELF descriptor points to entry 0x%X" % code)
    t = elf.u32(entry_opd + 4) if entry_opd is not None else None
    if t is None or toc is None:
        rep.add(CAT_ENTRY, "module TOC", YELLOW, "TOC not readable in the ELF")
    elif t != toc:
        rep.add(CAT_ENTRY, "module TOC", RED, "ELF TOC=0x%X but project TOC=0x%X" % (t, toc))
    elif not elf.in_image(toc):
        rep.add(CAT_ENTRY, "module TOC", RED, "TOC 0x%X is outside the original image" % toc)
    else:
        rep.add(CAT_ENTRY, "module TOC", GREEN, "TOC 0x%X matches ELF and lies inside the image" % toc)
    if entry_code is not None:
        if not table:
            rep.add(CAT_ENTRY, "entry function 0x%X" % entry_code, RED, "no function table")
        elif entry_code in addrs:
            rep.add(CAT_ENTRY, "entry function 0x%X" % entry_code, GREEN,
                    "present in the recompiled function table")
        else:
            rep.add(CAT_ENTRY, "entry function 0x%X" % entry_code, RED,
                    "entry function missing from the recompiled function table")


def _check_functions(rep, elf, funcs, table, link):
    """Grade every original function; return sorted original list for later use."""
    originals = sorted(((_to_int(f["start"]), _to_int(f["end"]), _to_int(f.get("toc")),
                         _to_int(f.get("opd"))) for f in funcs), key=lambda t: t[0])
    tbl = {}
    tbl_index = {}
    if table:
        for i, (a, sym, lab) in enumerate(table):
            tbl.setdefault(a, (sym, lab))
            tbl_index.setdefault(a, i)
    ppu_link = link["ppu"] if link else None

    # order data (original address order is the reference)
    table_pos, link_pos = [], []
    present = []
    for start, end, toc, opd in originals:
        in_code = elf.in_exec(start, end)
        aligned = start % 4 == 0
        opd_state = None
        if opd is not None:
            code = elf.u32(opd)
            tc = elf.u32(opd + 4)
            if code is not None:
                opd_state = (code == start) and (toc is None or tc == toc)
        entry = tbl.get(start)
        name_ok = bool(entry) and entry[0] == "func_%08X" % start and entry[1] == entry[0]
        linked = None if ppu_link is None else (start in ppu_link)
        st, why = classify_function(in_code, aligned, opd_state, entry is not None, name_ok, linked)
        rep.add(CAT_FUNCS, "func_%08X" % start, st, why)
        present.append(entry is not None and (linked is not False))
        table_pos.append(tbl_index.get(start, -1))
        link_pos.append(ppu_link.get(start, -1) if ppu_link is not None else -1)

    # order: only functions that exist in the table can be placed
    idx_t = [i for i, p in enumerate(table_pos) if p >= 0]
    keep_t = increasing_members([table_pos[i] for i in idx_t])
    ok_table = set(idx_t[k] for k in keep_t)
    ok_link = set()
    if ppu_link is not None:
        idx_l = [i for i, p in enumerate(link_pos) if p >= 0]
        keep_l = increasing_members([link_pos[i] for i in idx_l])
        ok_link = set(idx_l[k] for k in keep_l)
        # ICF: two or more original functions share the exact same host address.
        fold_count = Counter(link_pos[i] for i in idx_l)
        folded_addrs = set(a for a, n in fold_count.items() if n > 1)
        if folded_addrs:
            n_folded = sum(1 for i in idx_l if link_pos[i] in folded_addrs)
            rep.note("%d original functions share a folded ICF host address "
                     "(%d unique addresses; linked accurately)."
                     % (n_folded, len(folded_addrs)))
    else:
        folded_addrs = set()
    for i, (start, _e, _t, _o) in enumerate(originals):
        if ppu_link is None:
            if table_pos[i] < 0:
                st, why = RED, "function missing, order cannot be verified"
            elif i not in ok_table:
                st, why = RED, "function table order differs from original address order"
            else:
                st, why = YELLOW, "table order correct; no .map to confirm link order"
        else:
            icf = link_pos[i] >= 0 and link_pos[i] in folded_addrs
            st, why = classify_order(i in ok_table, i in ok_link,
                                     table_pos[i] >= 0 and link_pos[i] >= 0, icf)
        rep.add(CAT_ORDER, "func_%08X" % start, st, why)
    return originals


def _check_extras(rep, elf, funcs, table, link, originals):
    if not table:
        rep.note("No generated function_table found: PPU function checks are RED.")
        return
    known = set(o[0] for o in originals)
    starts = [o[0] for o in originals]
    ends = [o[1] for o in originals]
    ppu_link = link["ppu"] if link else None
    seen = set()
    for addr, sym, lab in table:
        if addr in known:
            seen.add(addr)
            continue
        dup = addr in seen
        seen.add(addr)
        k = bisect.bisect_right(starts, addr) - 1
        inside = k >= 0 and addr < ends[k]
        in_code = elf.in_exec(addr, addr + 4)
        name_ok = sym == "func_%08X" % addr and lab == sym
        linked = None if ppu_link is None else (addr in ppu_link)
        st, why = classify_extra(in_code, addr % 4 == 0, inside, name_ok, linked, dup)
        if st == GREEN:
            why = "inside func_%08X, linked at its original address" % starts[k]
        rep.add(CAT_EXTRA, "func_%08X" % addr, st, why)


def _check_imports(rep, elf, imports, proj, rec_dir, link, game_dir=None, ext_dirs=None):
    nids_path = os.path.join(rec_dir, "ppu_hle_nids.cpp")
    reg = read_registrations(nids_path) if os.path.exists(nids_path) else {}
    ext = read_extension_registrations(proj, nids_path)
    for d in ext_dirs or ():
        rep.sources.setdefault("extension_dirs", []).append(os.path.abspath(d))
        for nid, h in read_extension_registrations(d, nids_path).items():
            ext.setdefault(nid, []).extend(h)
    # Runtime HLE (ppu_sysprx / ppu_fs / sceNpScore / spu_raw) and any
    # additional project files already merged into `ext`.  Merge runtime
    # into `reg` so a linked runtime handler is GREEN, not a false Red.
    runtime_nids = set()
    if game_dir:
        for f in discover_runtime_source_files(game_dir, proj):
            try:
                extra = read_registrations(f)
            except OSError:
                continue
            if extra:
                runtime_nids.update(extra)
                for nid, h in extra.items():
                    reg.setdefault(nid, []).extend(h)
                rep.sources.setdefault("runtime_hle", [])
                if isinstance(rep.sources.get("runtime_hle"), list):
                    rep.sources["runtime_hle"].append(f)
    if not reg and not ext:
        rep.note("No NID registrations found in ppu_hle_nids.cpp, project extensions, or runtime.")
    names = link["names"] if link else None
    for imp in imports:
        nid = _to_int(imp["nid"])
        stub = _to_int(imp.get("stub"))
        stub_ok = stub is not None and elf.read(stub, 4) is not None
        handlers = list(reg.get(nid) or []) + list(ext.get(nid) or [])
        # Prefer generated/runtime handlers to decide the "registered" flag
        in_reg = nid in reg
        in_ext = nid in ext
        if handlers:
            hl = handler_is_linked(handlers, names)
        else:
            hl = False if names is not None else None
        label = "%s 0x%08X" % (imp.get("library", "?"), nid)
        shown = handlers[0][0] if handlers else ""
        if shown:
            # drop pack suffixes like [sfm] / [saud] for the label
            label += " " + shown.split("[", 1)[0].strip()
        is_stub = bool(handlers) and all(STUB_TAG in (h[0] or "") for h in handlers)
        st, why = classify_import(stub_ok, in_reg, hl, in_ext and not in_reg, is_stub)
        rep.add(CAT_IMPORTS, label, st, why + " (stub 0x%X)" % (stub or 0))


def _check_spu(rep, elf, spu_dir, inv_path, link, game_dir):
    if not os.path.exists(inv_path):
        rep.note("No project/spu/inventory.json: SPU programs not checked.")
        return
    inv = _load_json(inv_path)
    programs = inv.get("programs", [])
    cache = {}

    def blob(path):
        if path not in cache:
            try:
                with open(path, "rb") as fh:
                    cache[path] = fh.read()
            except OSError:
                cache[path] = None
        return cache[path]

    # overlay / module lifts present in the project, keyed by program sha
    ovl_for = {}
    ovl_images = set()
    manifests = sorted(glob.glob(os.path.join(spu_dir, "*manifest.json")))
    for mf in manifests:
        try:
            m = _load_json(mf)
        except (ValueError, OSError):
            continue
        # Overlay manifests are dicts; job-module manifests (jobmods_manifest.json)
        # are a list of module records. Accept both shapes.
        for m in (m if isinstance(m, list) else [m]):
            if not isinstance(m, dict):
                continue
            for h in re.findall(r"spu_([0-9a-f]{64})", str(m.get("elf", ""))):
                ovl_for[h] = m
            if m.get("ok"):
                for part in m.get("parts", []):
                    if part.get("image_id") is not None and part.get("rc") in (0, None) and not part.get("unsupported"):
                        ovl_images.add(int(part["image_id"]))
    mod_images = set()
    for d in glob.glob(os.path.join(spu_dir, "mod_*")):
        mm = re.match(r"mod_(\d+)_", os.path.basename(d))
        if mm and (os.path.exists(os.path.join(d, "spu_recomp.c"))
                   or glob.glob(os.path.join(d, "*", "spu_recomp.c"))):
            mod_images.add(int(mm.group(1)))
    lifted_entries = load_lifted_spu_entries(spu_dir)
    lifted_images = set(mod_images) | set(ovl_images) | set(i for i in lifted_entries if isinstance(i, int))

    for p in programs:
        sha = p.get("sha256", "")
        size = p.get("size", 0)
        source_ok = None
        for occ in p.get("occurrences", []):
            opath = occ.get("path", "")
            if os.path.basename(opath).lower() == os.path.basename(rep.sources["original_elf"]["path"]).lower():
                data = elf.data
            else:
                data = blob(opath) or blob(os.path.join(game_dir, "spu_dumps", os.path.basename(opath)))
            if data is None:
                continue
            off = occ.get("offset", 0)
            ok = hashlib.sha256(data[off:off + size]).hexdigest() == sha
            source_ok = ok if source_ok is None else (source_ok and ok)
        expected = linked = None
        diag = p.get("diagnostics") or {}
        if diag.get("functions"):
            expected = len(set(f[0] for f in diag["functions"]))
        if link is not None:
            linked = len(link["spu"].get(p.get("name", ""), set()))
        img = p.get("image_id")
        covered = bool(
            (sha in ovl_for and ovl_for[sha].get("ok"))
            or (img in mod_images)
            or (img in ovl_images)
        )
        st, why = classify_spu_program(source_ok, p.get("status"), linked, expected, covered)
        if p.get("status") != "registered" and p.get("reason"):
            why += " [%s]" % p["reason"]
        rep.add(CAT_SPU, "SPU %s (%d bytes, image %s)" % (sha[:12], size, img), st, why)

    for mf in manifests:
        try:
            m = _load_json(mf)
        except (ValueError, OSError):
            continue
        if not isinstance(m, dict):
            # job-module manifest (list): not an overlay; counted nowhere here
            rep.note("%s: %d SPU job modules listed (not graded by this verifier)."
                     % (os.path.basename(mf), len(m) if isinstance(m, list) else 0))
            continue
        for part in m.get("parts", []):
            st, why = classify_overlay_part(m.get("ok"), part.get("rc"), part.get("unsupported"),
                                            part.get("size"), part.get("verified_bytes"))
            rep.add(CAT_SPU_OVL, part.get("name", "?"), st, why)
    # runtime-captured SPU PCs: GREEN only when that exact entry was lifted
    for txt in sorted(glob.glob(os.path.join(game_dir, "spu_unlifted", "ls_img*_pc*.txt"))):
        mm = re.match(r"ls_img(\d+)_pc([0-9A-Fa-f]+)\.txt$", os.path.basename(txt))
        if not mm:
            continue
        img = int(mm.group(1))
        pc = int(mm.group(2), 16)
        exact = pc in lifted_entries.get(img, set())
        st, why = classify_spu_capture(exact, img in lifted_images)
        rep.add(CAT_SPU_OVL, "unlifted capture img %d pc 0x%X" % (img, pc), st, why)

    if not inv.get("complete", True):
        rep.note("SPU inventory reports complete=false (not every SPU program is lifted).")


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def render_text(rep):
    lines = ["SAUD Code Alignment & Link Verifier", "Project: " + rep.game_dir, ""]
    hdr = "%-34s %8s %8s %8s %8s   %s" % ("Category", "Total", "GREEN", "YELLOW", "RED", "Verdict")
    lines += [hdr, "-" * len(hdr)]
    for r in rep.summary_rows():
        lines.append("%-34s %8d %8d %8d %8d   %s" % (
            r["category"], r["total"], r[GREEN], r[YELLOW], r[RED], r["verdict"]))
        lines.append("%-34s %8s %7.2f%% %7.2f%% %7.2f%%" % (
            "", "", r["green_pct"], r["yellow_pct"], r["red_pct"]))
    if rep.notes:
        lines += ["", "Notes:"] + ["  - " + n for n in rep.notes]
    lines += ["", "Analysis time: %.1f s" % rep.seconds]
    return "\n".join(lines)


def render_html(rep, max_listed=5000):
    esc = html.escape
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           "<title>SAUD Code Alignment &amp; Link Verifier</title><style>"
           "body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f5f6f8;color:#222}"
           "table{border-collapse:collapse;background:#fff;margin-bottom:24px}"
           "th,td{border:1px solid #d5d8dc;padding:6px 12px;text-align:right}"
           "td:first-child,th:first-child{text-align:left}"
           ".b{display:inline-block;min-width:70px;text-align:center;color:#fff;font-weight:600;"
           "border-radius:4px;padding:2px 8px}"
           ".GREEN{background:%s}.YELLOW{background:%s;color:#222}.RED{background:%s}"
           "td.d{text-align:left}</style></head><body>" % (COLORS[GREEN], COLORS[YELLOW], COLORS[RED]),
           "<h1>SAUD Code Alignment &amp; Link Verifier</h1>",
           "<p>Project: <code>%s</code></p>" % esc(rep.game_dir),
           "<table><tr><th>Category</th><th>Total</th><th>GREEN</th><th>YELLOW</th><th>RED</th>"
           "<th>GREEN %</th><th>YELLOW %</th><th>RED %</th><th>Verdict</th></tr>"]
    for r in rep.summary_rows():
        v = r["verdict"]
        out.append("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%.2f</td>"
                   "<td>%.2f</td><td>%.2f</td><td><span class='b %s'>%s</span></td></tr>" % (
                       esc(r["category"]), r["total"], r[GREEN], r[YELLOW], r[RED],
                       r["green_pct"], r["yellow_pct"], r["red_pct"], v, v))
    out.append("</table>")
    if rep.notes:
        out.append("<ul>" + "".join("<li>%s</li>" % esc(n) for n in rep.notes) + "</ul>")
    for status in (RED, YELLOW):
        rows = [i for i in rep.items if i.status == status]
        out.append("<h2>%s items (%d)</h2>" % (status, len(rows)))
        out.append("<table><tr><th>Status</th><th>Category</th><th>Item</th><th>Detail</th></tr>")
        for it in rows[:max_listed]:
            out.append("<tr><td><span class='b %s'>%s</span></td><td>%s</td><td>%s</td>"
                       "<td class='d'>%s</td></tr>" % (status, status, esc(it.category),
                                                       esc(it.name), esc(it.detail)))
        if len(rows) > max_listed:
            out.append("<tr><td colspan='4'>... %d more %s items (see the JSON report for all)</td></tr>"
                       % (len(rows) - max_listed, status))
        out.append("</table>")
    out.append("<p>GREEN items are counted in the summary and listed in the JSON report. "
               "Analysis time: %.1f s.</p></body></html>" % rep.seconds)
    return "".join(out)


# --------------------------------------------------------------------------
# Tkinter window
# --------------------------------------------------------------------------
def run_gui(game_dir=None):
    import threading
    import tkinter as tk
    from tkinter import ttk, filedialog

    root = tk.Tk()
    root.title("SAUD Code Alignment & Link Verifier")
    root.geometry("1180x760")
    state = {"report": None}

    top = ttk.Frame(root, padding=8)
    top.pack(fill="x")
    path_var = tk.StringVar(value=game_dir or "")
    ttk.Label(top, text="Converted game folder:").pack(side="left")
    ttk.Entry(top, textvariable=path_var, width=80).pack(side="left", padx=6)
    status_var = tk.StringVar(value="Ready.")

    def browse():
        d = filedialog.askdirectory(title="Choose the converted game work folder")
        if d:
            path_var.set(d)

    ttk.Button(top, text="Browse...", command=browse).pack(side="left")
    run_btn = ttk.Button(top, text="Verify")
    run_btn.pack(side="left", padx=6)

    summary = ttk.Frame(root, padding=(8, 0))
    summary.pack(fill="x")
    badges = tk.Frame(root, padx=8, pady=6)
    badges.pack(fill="x")
    badge_labels = {}
    for st in STATUSES:
        lb = tk.Label(badges, text="%s: -" % st, bg=COLORS[st],
                      fg="black" if st == YELLOW else "white",
                      font=("Segoe UI", 14, "bold"), padx=18, pady=6)
        lb.pack(side="left", padx=6)
        badge_labels[st] = lb

    cols = ("category", "total", GREEN, YELLOW, RED, "g%", "y%", "r%", "verdict")
    stree = ttk.Treeview(summary, columns=cols, show="headings", height=10)
    heads = ("Category", "Total", "GREEN", "YELLOW", "RED", "GREEN %", "YELLOW %", "RED %", "Verdict")
    for c, h in zip(cols, heads):
        stree.heading(c, text=h)
        stree.column(c, width=300 if c == "category" else 90, anchor="w" if c == "category" else "e")
    for st in STATUSES:
        stree.tag_configure(st, background={"GREEN": "#d6f5e0", "YELLOW": "#fff3c4", "RED": "#fbd5d5"}[st])
    stree.pack(fill="x")

    flt = ttk.Frame(root, padding=8)
    flt.pack(fill="x")
    ttk.Label(flt, text="Show:").pack(side="left")
    status_filter = tk.StringVar(value="RED + YELLOW")
    ttk.Combobox(flt, textvariable=status_filter, state="readonly", width=14,
                 values=("RED + YELLOW", "ALL", GREEN, YELLOW, RED)).pack(side="left", padx=6)
    ttk.Label(flt, text="Category:").pack(side="left")
    cat_filter = tk.StringVar(value="All categories")
    cat_box = ttk.Combobox(flt, textvariable=cat_filter, state="readonly", width=34,
                           values=("All categories",))
    cat_box.pack(side="left", padx=6)
    ttk.Label(flt, text="Search:").pack(side="left")
    search_var = tk.StringVar()
    ttk.Entry(flt, textvariable=search_var, width=24).pack(side="left", padx=6)
    count_var = tk.StringVar()
    ttk.Label(flt, textvariable=count_var).pack(side="right")

    frame = ttk.Frame(root, padding=(8, 0))
    frame.pack(fill="both", expand=True)
    itree = ttk.Treeview(frame, columns=("status", "category", "item", "detail"), show="headings")
    for c, h, w in (("status", "Status", 80), ("category", "Category", 230),
                    ("item", "Item", 300), ("detail", "Detail", 520)):
        itree.heading(c, text=h)
        itree.column(c, width=w, anchor="w")
    sb = ttk.Scrollbar(frame, orient="vertical", command=itree.yview)
    itree.configure(yscrollcommand=sb.set)
    itree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    for st in STATUSES:
        itree.tag_configure(st, background={"GREEN": "#d6f5e0", "YELLOW": "#fff3c4", "RED": "#fbd5d5"}[st])
    ttk.Label(root, textvariable=status_var, padding=8).pack(fill="x")

    def refill(*_):
        rep = state["report"]
        itree.delete(*itree.get_children())
        if not rep:
            return
        want = status_filter.get()
        cat = cat_filter.get()
        needle = search_var.get().strip().lower()
        shown = total = 0
        for it in rep.items:
            if want == "RED + YELLOW" and it.status == GREEN:
                continue
            if want in STATUSES and it.status != want:
                continue
            if cat != "All categories" and it.category != cat:
                continue
            if needle and needle not in (it.name + " " + it.detail).lower():
                continue
            total += 1
            if shown < 20000:
                itree.insert("", "end", values=(it.status, it.category, it.name, it.detail), tags=(it.status,))
                shown += 1
        count_var.set("Showing %d of %d matching items%s" % (
            shown, total, " (first 20,000)" if total > shown else ""))

    def show(rep):
        state["report"] = rep
        c = rep.counts()
        for st in STATUSES:
            badge_labels[st].config(text="%s: %d (%.2f%%)" % (st, c[st], pct(c[st], sum(c.values()))))
        stree.delete(*stree.get_children())
        for r in rep.summary_rows():
            stree.insert("", "end", tags=(r["verdict"],) if r["verdict"] in STATUSES else (), values=(
                r["category"], r["total"], r[GREEN], r[YELLOW], r[RED],
                "%.2f" % r["green_pct"], "%.2f" % r["yellow_pct"], "%.2f" % r["red_pct"], r["verdict"]))
        cat_box.configure(values=("All categories",) + tuple(rep.categories()))
        status_var.set("Done in %.1f s. %s" % (rep.seconds, " ".join(rep.notes)))
        refill()
        run_btn.config(state="normal")

    def work(path):
        try:
            rep = verify(path, progress=lambda m: root.after(0, status_var.set, m))
        except Exception as exc:  # shown to the user, never silent
            root.after(0, status_var.set, "Error: %s" % exc)
            root.after(0, lambda: run_btn.config(state="normal"))
            return
        root.after(0, show, rep)

    def start():
        run_btn.config(state="disabled")
        status_var.set("Analyzing...")
        threading.Thread(target=work, args=(path_var.get(),), daemon=True).start()

    run_btn.config(command=start)
    for v in (status_filter, cat_filter, search_var):
        v.trace_add("write", refill)
    if game_dir:
        root.after(200, start)
    root.mainloop()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="python -m saud.link_verifier",
        description="Compare the original decrypted PS3 ELF with the recompiled and linked "
                    "PC project and grade every item GREEN / YELLOW / RED.")
    ap.add_argument("game_dir", nargs="?", help="converted game work folder (contains elf/, out/, project/, build/)")
    ap.add_argument("--json", metavar="FILE", help="write the full report (every item) as JSON")
    ap.add_argument("--html", metavar="FILE", help="write an HTML report")
    ap.add_argument("--gui", action="store_true", help="open the Tkinter window")
    ap.add_argument("--map", metavar="FILE", help="linker .map to grade (default: build/*.map); for side builds")
    ap.add_argument("--ext-dir", metavar="DIR", action="append", default=[],
                    help="extra folder of registration sources compiled into the graded build (repeatable)")
    args = ap.parse_args(argv)
    if args.gui:
        run_gui(args.game_dir)
        return 0
    if not args.game_dir:
        ap.error("game_dir is required (or use --gui)")
    try:
        rep = verify(args.game_dir, progress=lambda m: print("[..] " + m, file=sys.stderr),
                     map_path=args.map, ext_dirs=args.ext_dir)
    except (OSError, ValueError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    print(render_text(rep))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep.to_dict(), fh, indent=1)
        print("JSON report: " + args.json)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(rep))
        print("HTML report: " + args.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
