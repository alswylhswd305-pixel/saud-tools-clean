# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for nid-coverage on invented PS3 ELF images (clean room: no game, firmware or SDK data; NIDs invented)."""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE_ROOT = os.path.dirname(HERE)
sys.path.insert(0, FORGE_ROOT)

from forge import nid_coverage as N  # noqa: E402

BASE = 0x10000
LIBS = [("cellPad", [0x11110001, 0x11110002, 0x11110003]),
        ("cellGcmSys", [0x22220001, 0x22220002]),
        ("sysPrxForUser", [0x33330001])]


def build_elf64(libs=LIBS, with_param_ph=True, magic=0x1B434CEC):
    """Layout (offsets from BASE): param at 0x400; stub records at 0x440; then names, NID arrays, stub arrays."""
    img = bytearray(0x1000)

    def put32(off, *vals):
        for i, v in enumerate(vals):
            struct.pack_into(">I", img, off + 4 * i, v)

    rec_off = 0x440
    cur = rec_off + 0x2C * len(libs)
    recs = []
    for name, nids in libs:
        name_off = cur
        img[cur:cur + len(name) + 1] = name.encode() + b"\0"
        cur += (len(name) + 4) & ~3
        nid_off = cur
        put32(cur, *nids)
        cur += 4 * len(nids)
        stub_off = cur
        cur += 4 * len(nids)
        recs.append((name_off, nid_off, stub_off, len(nids)))
    for i, (name_off, nid_off, stub_off, nf) in enumerate(recs):
        o = rec_off + 0x2C * i
        img[o] = 0x2C
        struct.pack_into(">H", img, o + 6, nf)
        put32(o + 0x10, BASE + name_off, BASE + nid_off, BASE + stub_off, 0, 0)
    put32(0x400, 0x40, magic, 0x00010000, 0, 0, 0, BASE + rec_off, BASE + rec_off + 0x2C * len(libs))
    hdr = bytearray(64)
    hdr[:7] = b"\x7fELF\x02\x02\x01"
    struct.pack_into(">H", hdr, 16, 2)
    struct.pack_into(">H", hdr, 18, 21)
    struct.pack_into(">Q", hdr, 32, 64)
    nph = 2 if with_param_ph else 1
    struct.pack_into(">HH", hdr, 54, 56, nph)
    ph = struct.pack(">IIQQQQQQ", 1, 5, 0x1000, BASE, BASE, len(img), len(img), 0x10000)
    if with_param_ph:
        ph += struct.pack(">IIQQQQQQ", 0x60000002, 4, 0x1000 + 0x400, BASE + 0x400, BASE + 0x400, 0x40, 0x40, 4)
    b = bytes(hdr) + ph
    return b + b"\0" * (0x1000 - len(b)) + bytes(img)


def build_prx32(libs=LIBS):
    """Big-endian PRX ELF32 with a module-info segment (type 0x60000001)."""
    MI = 0x30000
    img = bytearray(0x800)

    def put32(off, *vals):
        for i, v in enumerate(vals):
            struct.pack_into(">I", img, off + 4 * i, v)

    rec_off = 0x80
    cur = rec_off + 0x2C * len(libs)
    for i, (name, nids) in enumerate(libs):
        name_off = cur
        img[cur:cur + len(name) + 1] = name.encode() + b"\0"
        cur += (len(name) + 4) & ~3
        nid_off = cur
        put32(cur, *nids)
        cur += 4 * len(nids)
        stub_off = cur
        cur += 4 * len(nids)
        o = rec_off + 0x2C * i
        img[o] = 0x2C
        struct.pack_into(">H", img, o + 6, len(nids))
        put32(o + 0x10, MI + name_off, MI + nid_off, MI + stub_off, 0, 0)
    # module info: +0x2C libstub start, +0x30 libstub end
    put32(0x2C, MI + rec_off, MI + rec_off + 0x2C * len(libs))
    hdr = bytearray(52)
    hdr[:7] = b"\x7fELF\x01\x02\x01"
    struct.pack_into(">HH", hdr, 16, 0xFFA4, 21)
    struct.pack_into(">I", hdr, 28, 52)
    struct.pack_into(">HH", hdr, 42, 32, 1)
    ph = struct.pack(">IIIIIIII", 0x60000001, 0x1000, MI, MI, len(img), len(img), 4, 4)
    b = bytes(hdr) + ph
    return b + b"\0" * (0x1000 - len(b)) + bytes(img)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, data):
        p = os.path.join(self.d, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(p, mode) as f:
            f.write(data)
        return p


class T1Parse(Base):
    def test_elf64_imports(self):
        p = self.put("EBOOT.elf", build_elf64())
        imp = N.read_imports(p)
        self.assertEqual(imp["format"], "ELF64")
        self.assertEqual(imp["source"], "PT_PROC_PARAM")
        self.assertEqual([(m["module"], [x["nid"] for x in m["imports"]]) for m in imp["modules"]], LIBS)
        name_off = 0x440 + 0x2C * 3
        nid_off = name_off + ((len("cellPad") + 4) & ~3)
        self.assertEqual(imp["modules"][0]["imports"][0]["stub"], BASE + nid_off + 12)

    def test_elf64_magic_scan_without_program_header(self):
        p = self.put("EBOOT.elf", build_elf64(with_param_ph=False))
        imp = N.read_imports(p)
        self.assertEqual(imp["source"], "magic scan")
        self.assertEqual(sum(len(m["imports"]) for m in imp["modules"]), 6)

    def test_prx_elf32(self):
        p = self.put("mod.prx", build_prx32())
        imp = N.read_imports(p)
        self.assertEqual(imp["format"], "ELF32 PRX")
        self.assertEqual([(m["module"], [x["nid"] for x in m["imports"]]) for m in imp["modules"]], LIBS)

    def test_not_elf(self):
        p = self.put("x.bin", b"hello world" * 10)
        with self.assertRaises(N.ImageError):
            N.read_imports(p)


class T2Coverage(Base):
    def test_handler_file_and_missing_list(self):
        p = self.put("EBOOT.elf", build_elf64())
        h = self.put("handlers.txt", "# handled\n0x11110001\n0x11110002\n0x22220001\n")
        rep = N.run(elf=p, handlers=[h], out=os.path.join(self.d, "o1"))
        mods = {m["module"]: m for m in rep["modules"]}
        self.assertEqual((mods["cellPad"]["imported"], mods["cellPad"]["handled"], mods["cellPad"]["missing"]), (3, 2, 1))
        self.assertEqual(mods["cellPad"]["coverage_pct"], 66.667)
        self.assertEqual(mods["sysPrxForUser"]["missing_nids"], ["0x33330001"])
        t = rep["totals"]
        self.assertEqual((t["imported"], t["handled"], t["missing"], t["coverage_pct"]), (6, 3, 3, 50.0))
        self.assertEqual([(x["module"], x["nid"]) for x in rep["missing"]],
                         [("cellPad", "0x11110003"), ("cellGcmSys", "0x22220002"), ("sysPrxForUser", "0x33330001")])
        self.assertTrue(rep["originals_unchanged"])
        self.assertTrue(os.path.isfile(os.path.join(self.d, "o1", "nid_coverage.md")))
        self.assertIn("0x33330001", rep["_text"])

    def test_hle_source_registrations(self):
        p = self.put("EBOOT.elf", build_elf64())
        src = os.path.join(self.d, "hle")
        os.makedirs(src)
        self.put("hle/a.cpp", "REGISTER_NID(0x11110001, cellPadInit);\nvoid NID_0x11110002_impl();\n"
                              "// REGISTER_NID(0x11110003, commented_out);\nps3_hle_register(0x22220001, x);\n")
        self.put("hle/b.h", "REG_FNID(sysPrxForUser, 0x33330001, f);\nstatic t tbl[] = { {0x22220002, fn} };\n")
        rep = N.run(elf=p, hle_source=src, out=os.path.join(self.d, "o2"))
        self.assertEqual(rep["handlers"], 5)
        self.assertEqual([x["nid"] for x in rep["missing"]], ["0x11110003"])

    def test_json_handlers_and_json_imports_fallback(self):
        h = self.put("h.json", json.dumps(["0x11110001", {"nid": "0x22220002"}]))
        ij = self.put("imports.json", json.dumps({"cellPad": ["0x11110001", "0x11110002"],
                                                "cellGcmSys": ["0x22220002"]}))
        rep = N.run(imports_json=ij, handlers=[h], out=os.path.join(self.d, "o3"), as_json=True)
        self.assertEqual(rep["format"], "JSON import list")
        self.assertEqual((rep["totals"]["imported"], rep["totals"]["handled"]), (3, 2))
        self.assertIsNone(rep["_text"])

    def test_no_handlers_reports_all_missing(self):
        p = self.put("EBOOT.elf", build_elf64())
        rep = N.run(elf=p, out=os.path.join(self.d, "o4"))
        self.assertEqual(rep["totals"]["missing"], 6)
        self.assertTrue(any("no handler list" in n for n in rep["notes"]))


class T3Cli(Base):
    def test_cli(self):
        p = self.put("EBOOT.elf", build_elf64())
        h = self.put("handlers.txt", "0x11110001\n")
        r = subprocess.run([sys.executable, "-m", "forge", "nid-coverage", "--elf", p, "--handlers", h,
                            "--out", os.path.join(self.d, "a")], cwd=FORGE_ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nid-coverage:", r.stdout)
        self.assertIn("cellGcmSys", r.stdout)
        r = subprocess.run([sys.executable, "-m", "forge", "nid-coverage", "--elf", p, "--handlers", h, "--json",
                            "--out", os.path.join(self.d, "b")], cwd=FORGE_ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["totals"]["handled"], 1)


if __name__ == "__main__":
    unittest.main()
