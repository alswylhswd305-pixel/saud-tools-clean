# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for spu-lift-check on invented SPU images (clean room: no game, firmware or SDK data).
Encodings follow the public SPU ISA (MSB-first opcode field)."""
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

from forge import spu_lift_check as S  # noqa: E402


def rr(op11, rt=0, ra=0, rb=0):
    return (op11 << 21) | (rb << 14) | (ra << 7) | rt


def rrr(op4, rt=0, ra=0, rb=0, rc=0):
    return (op4 << 28) | (rt << 21) | (rb << 14) | (ra << 7) | rc


def ri10(op8, rt=0, ra=0, i10=0):
    return (op8 << 24) | ((i10 & 0x3FF) << 14) | (ra << 7) | rt


def ri16(op9, rt=0, i16=0):
    return (op9 << 23) | ((i16 & 0xFFFF) << 7) | rt


def ri18(op7, rt=0, i18=0):
    return (op7 << 25) | ((i18 & 0x3FFFF) << 7) | rt


def ri8(op10, rt=0, ra=0, i8=0):
    return (op10 << 22) | ((i8 & 0xFF) << 14) | (ra << 7) | rt


# mnemonic -> word, one per format family
WORDS = {
    "stop": rr(0x000), "lnop": rr(0x001), "sync": rr(0x002), "dsync": rr(0x003),
    "rdch": rr(0x00D, rt=3, rb=29), "rchcnt": rr(0x00F, rt=3, rb=29), "wrch": rr(0x10D, rt=3, rb=28),
    "a": rr(0x0C0, 3, 4, 5), "sf": rr(0x040, 3, 4, 5), "mpy": rr(0x3C4, 3, 4, 5),
    "rotqby": rr(0x1DC, 3, 4, 5), "fa": rr(0x2C4, 3, 4, 5), "fs": rr(0x2C5, 3, 4, 5), "fm": rr(0x2C6, 3, 4, 5),
    "bi": rr(0x1A8, ra=0), "bisl": rr(0x1A9, rt=0, ra=5), "hbr": rr(0x1AC), "stopd": rr(0x140),
    "lqx": rr(0x1C4, 3, 4, 5), "stqx": rr(0x144, 3, 4, 5), "nop": rr(0x201),
    "ai": ri10(0x1C, 3, 4, 1), "lqd": ri10(0x34, 3, 1, 4), "stqd": ri10(0x24, 3, 1, 4),
    "br": ri16(0x064, i16=4), "brsl": ri16(0x066, i16=4), "brz": ri16(0x040, rt=3, i16=4),
    "brnz": ri16(0x042, rt=3, i16=4), "lqa": ri16(0x061, 3), "lqr": ri16(0x067, 3), "stqa": ri16(0x041, 3),
    "stqr": ri16(0x047, 3),
    "ila": ri18(0x21, 3, 0x1234),
    "shufb": rrr(0xB, 3, 4, 5, 6), "selb": rrr(0x8, 3, 4, 5, 6), "fma": rrr(0xE, 3, 4, 5, 6),
    "fms": rrr(0xF, 3, 4, 5, 6),
    "cflts": ri8(0x1D8, 3, 4, 173), "csflt": ri8(0x1DA, 3, 4, 173),
    "roti": rr(0x078, 3, 4, 2),
}
UNKNOWN = 0x90000000          # top bits 1001: no SPU opcode (RRR uses 1000, 1011-1111; all others start with 0)


def spu_elf(words, base=0x100, machine=23):
    code = b"".join(struct.pack(">I", w) for w in words)
    ehsize, phentsize = 52, 32
    hdr = b"\x7fELF\x01\x02\x01" + b"\0" * 9
    hdr += struct.pack(">HHIIIIIHHHHHH", 2, machine, 1, base, ehsize, 0, 0, ehsize, phentsize, 1, 40, 0, 0)
    ph = struct.pack(">IIIIIIII", 1, ehsize + phentsize, base, base, len(code), len(code), 5, 16)
    return hdr + ph + code


def ppu_elf_with_spu(spu):
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x02"
    struct.pack_into(">H", hdr, 18, 21)
    struct.pack_into(">Q", hdr, 32, 64)
    struct.pack_into(">HH", hdr, 54, 56, 1)
    body_off = 64 + 56
    ph = struct.pack(">IIQQQQQQ", 1, 5, body_off, 0x10000, 0x10000, 0x100 + len(spu), 0x100 + len(spu), 0x10000)
    return bytes(hdr) + ph + b"\0" * 0x100 + spu


class T1Decode(unittest.TestCase):
    def test_every_sample_decodes_to_its_mnemonic(self):
        for mn, w in WORDS.items():
            self.assertEqual(S.decode(w)[0], mn, "%s 0x%08X -> %r" % (mn, w, S.decode(w)))

    def test_formats(self):
        self.assertEqual(S.decode(WORDS["shufb"])[1], "RRR")
        self.assertEqual(S.decode(WORDS["ila"])[1], "RI18")
        self.assertEqual(S.decode(WORDS["ai"])[1], "RI10")
        self.assertEqual(S.decode(WORDS["br"])[1], "RI16")
        self.assertEqual(S.decode(WORDS["cflts"])[1], "RI8")
        self.assertEqual(S.decode(WORDS["roti"])[1], "RI7")
        self.assertEqual(S.decode(WORDS["a"])[1], "RR")

    def test_table_is_consistent(self):
        self.assertEqual(len(S.OPCODES), len(S.ALL_MNEMONICS))
        self.assertGreaterEqual(len(S.ALL_MNEMONICS), 190)
        self.assertFalse(S.DEFAULT_SUPPORTED - S.ALL_MNEMONICS)

    def test_unknown_word(self):
        self.assertEqual(S.decode(UNKNOWN), (None, None))

    def test_rdch_matches_wait_graph_opcode(self):
        self.assertEqual(WORDS["rdch"] >> 21, 0x00D)


class T2Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.order = sorted(WORDS)
        self.words = [WORDS[m] for m in self.order] + [UNKNOWN, WORDS["a"]]

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_spu_elf_default_set(self):
        p = self.put("prog.elf", spu_elf(self.words))
        rep = S.run([p], out=os.path.join(self.d, "o1"))
        im = rep["images"][0]
        self.assertEqual(im["kind"], "SPU ELF32")
        self.assertEqual(im["words_scanned"], len(self.words))
        self.assertEqual(im["unknown_words"], 1)
        self.assertEqual(im["decoded"], len(self.words) - 1)
        self.assertEqual(im["unsupported"], 0)
        self.assertEqual(im["ranges"][0]["vaddr"], "0x00100")
        self.assertTrue(rep["originals_unchanged"])

    def test_supported_list_marks_unsupported_with_addresses(self):
        p = self.put("prog.elf", spu_elf(self.words))
        sup = os.path.join(self.d, "supported.txt")
        with open(sup, "w") as f:
            f.write("# lifter table\n" + "\n".join(m for m in self.order if m not in ("shufb", "rdch")) + "\n")
        rep = S.run([p], supported_path=sup, out=os.path.join(self.d, "o2"))
        uns = {c["mnemonic"]: c for c in rep["unsupported_mnemonics"]}
        self.assertEqual(sorted(uns), ["rdch", "shufb"])
        self.assertEqual(uns["rdch"]["family"], "channel")
        k = self.order.index("shufb")
        self.assertEqual(uns["shufb"]["addresses"], ["prog.elf:0x%05X" % (0x100 + 4 * k)])
        self.assertEqual(rep["totals"]["unsupported"], 2)
        self.assertIn("shufb", rep["_text"])

    def test_supported_json_object(self):
        p = self.put("prog.elf", spu_elf([WORDS["a"], rr(0x2CC, 3, 4, 5)]))
        sup = os.path.join(self.d, "sup.json")
        with open(sup, "w") as f:
            json.dump({"a": True, "dfa": False}, f)
        rep = S.run([p], supported_path=sup, out=os.path.join(self.d, "o3"), as_json=True)
        self.assertEqual([c["mnemonic"] for c in rep["unsupported_mnemonics"]], ["dfa"])
        self.assertEqual(rep["images"][0]["unsupported_mnemonics"][0]["addresses"], ["0x00104"])
        self.assertIsNone(rep["_text"])

    def test_lifted_sources(self):
        p = self.put("prog.elf", spu_elf([WORDS["a"], WORDS["shufb"], WORDS["br"]]))
        src = os.path.join(self.d, "lifted")
        os.makedirs(src)
        with open(os.path.join(src, "spu_0.c"), "w") as f:
            f.write("/* spu: a */ x;\n// spu br\nspu_ai(ctx);\n")
        rep = S.run([p], lifted=src, out=os.path.join(self.d, "o4"))
        self.assertEqual([c["mnemonic"] for c in rep["unsupported_mnemonics"]], ["shufb"])

    def test_raw_image_and_base(self):
        p = self.put("prog.bin", b"".join(struct.pack(">I", w) for w in [WORDS["lqd"], WORDS["stop"]]))
        rep = S.run([p], raw=True, base=0x400, out=os.path.join(self.d, "o5"))
        im = rep["images"][0]
        self.assertEqual(im["kind"], "raw SPU image")
        self.assertEqual(im["ranges"][0]["vaddr"], "0x00400")
        self.assertEqual(im["decoded"], 2)

    def test_embedded_spu_in_ppu_elf(self):
        p = self.put("eboot.elf", ppu_elf_with_spu(spu_elf([WORDS["wrch"], WORDS["bi"], UNKNOWN])))
        rep = S.run([p], out=os.path.join(self.d, "o6"))
        self.assertEqual(len(rep["images"]), 1)
        self.assertEqual(rep["images"][0]["kind"], "embedded SPU ELF32")
        self.assertEqual(rep["totals"]["decoded"], 2)
        self.assertEqual(rep["totals"]["unknown_words"], 1)

    def test_function_starts_limit_scan(self):
        # data (unknown) between two functions is skipped when scanning from function starts
        words = [WORDS["a"], WORDS["bi"], UNKNOWN, UNKNOWN, WORDS["sf"], WORDS["bi"]]
        p = self.put("prog.elf", spu_elf(words))
        fn = os.path.join(self.d, "funcs.json")
        with open(fn, "w") as f:
            json.dump(["0x100", "0x110"], f)
        full = S.run([p], out=os.path.join(self.d, "o7"))["totals"]
        lim = S.run([p], functions=fn, out=os.path.join(self.d, "o8"))["totals"]
        self.assertEqual(full["unknown_words"], 2)
        self.assertEqual((lim["words_scanned"], lim["unknown_words"], lim["decoded"]), (4, 0, 4))

    def test_wrong_machine_rejected(self):
        p = self.put("ppc32.elf", spu_elf([WORDS["a"]], machine=20))
        with self.assertRaises(S.ImageError):
            S.run([p], out=os.path.join(self.d, "o9"))


class T3Cli(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "prog.elf")
            with open(p, "wb") as f:
                f.write(spu_elf([WORDS["a"], WORDS["rdch"], UNKNOWN]))
            r = subprocess.run([sys.executable, "-m", "forge", "spu-lift-check", p, "--out", os.path.join(d, "a")],
                               cwd=FORGE_ROOT, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("spu-lift-check:", r.stdout)
            r = subprocess.run([sys.executable, "-m", "forge", "spu-lift-check", p, "--json",
                                "--out", os.path.join(d, "b")], cwd=FORGE_ROOT, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            j = json.loads(r.stdout)
            self.assertEqual(j["totals"]["decoded"], 2)
            self.assertTrue(os.path.isfile(os.path.join(d, "b", "spu_lift_check.json")))


if __name__ == "__main__":
    unittest.main()
