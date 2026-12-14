# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Tests for cfg_p10 (Claude, pass 7, 2026-12-13). Synthetic images only; every refusal asserts its exact text.
#   py -3.12 -B -m unittest test_cfg_p10 -v
import struct
import sys
import unittest

sys.dont_write_bytecode = True
import cfg_p10 as P10  # noqa: E402

TEXT, DATA = 0x10000, 0x20000
STUB8 = [0x39800000, 0x658C0002, 0x818C0308, 0xF8410028, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420]
STUB7 = [0x3D800002, 0x818C0308, 0xF8410028, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420]
NIDS = [0x11111111, 0x22222222, 0x33333333, 0x44444444]


def data_seg(records=((0x000, 0x300),)):
    """records: (record offset, stub-table offset) pairs; each names cellTest, 4 functions, the same NID table."""
    b = bytearray(0x400)
    for ro, so in records:
        b[ro] = 0x2C
        struct.pack_into(">H", b, ro + 6, 4)
        struct.pack_into(">III", b, ro + 0x10, DATA + 0x100, DATA + 0x200, DATA + so)
    b[0x100:0x109] = b"cellTest\0"
    for k, n in enumerate(NIDS):
        struct.pack_into(">I", b, 0x200 + 4 * k, n)
    return bytes(b)


def libs(records=((0x000, 0x300),)):
    return P10.LibStubs([(TEXT, b"\0" * 0x100), (DATA, data_seg(records))])


def row(slot=0x00020308, nid=0x33333333, bad=None):
    ch = [{"id": "M1 bytes", "ok": True}, {"id": "M2 count", "ok": True,
          "detail": "import stub: C is 1 ps3_hle_call(0x%08X) line; the stub bytes load slot 0x%08X = NID 0x%08X (equal)" % (nid, slot, nid)},
          {"id": "M3 calls", "ok": True}, {"id": "M4 branches", "ok": True}, {"id": "M5 linked", "ok": True}]
    if bad:
        ch[bad]["ok"] = False
    return {"checks": ch}


def body(nid=0x33333333, extra=None):
    b = ["void func_00010000(ppu_context* ctx) {", "    PPU_MM_SNAP",
         "        ps3_hle_call(0x%08Xu, ctx); return;  /* import stub */" % nid]
    if extra:
        b.append(extra)
    return b


class TestImport(unittest.TestCase):
    def setUp(self):
        P10.ALLOW_IMPORT = True

    def run_(self, ws=STUB8, end=None, r=None, b="default", lb=None):
        return P10.import_stub(TEXT, TEXT + 4 * len(ws) if end is None else end, ws, r or row(), body() if b == "default" else b, lb or libs())

    def test_positive_8(self):
        res, why = self.run_()
        self.assertIsNone(why)
        self.assertEqual(res, dict(slot=0x00020308, lib="cellTest", nid=0x33333333, record=DATA, words=8))

    def test_positive_7(self):
        res, why = self.run_(ws=STUB7)
        self.assertIsNone(why)
        self.assertEqual((res["nid"], res["words"]), (0x33333333, 7))

    def test_off(self):
        P10.ALLOW_IMPORT = False
        self.assertEqual(self.run_(), (None, "P10_IMPORT off"))

    def test_row_longer_than_stub(self):
        self.assertEqual(self.run_(end=TEXT + 36), (None, "not an exact import stub row"))

    def test_changed_word(self):
        ws = list(STUB8); ws[5] = 0x804C0008                      # lwz r2,8(r12)
        self.assertEqual(self.run_(ws=ws), (None, "not an exact import stub row"))

    def test_bctrl_not_bctr(self):
        ws = list(STUB8); ws[7] = 0x4E800421
        self.assertEqual(self.run_(ws=ws), (None, "not an exact import stub row"))

    def test_slot_outside_tables(self):
        ws = list(STUB8); ws[2] = 0x818C0388                      # slot 0x20388: no record covers it
        self.assertEqual(self.run_(ws=ws, r=row(slot=0x20388)), (None, "slot 0x00020388 is not in exactly one sceLibStub stub table (0)"))

    def test_two_records_cover_slot(self):
        self.assertEqual(self.run_(lb=libs(((0x000, 0x300), (0x040, 0x300)))),
                         (None, "slot 0x00020308 is not in exactly one sceLibStub stub table (2)"))

    def test_first_reader_nid_differs(self):
        self.assertEqual(self.run_(r=row(nid=0x22222222)), (None, "first reader's M2 slot / NID differ from 0x00020308 / 0x33333333"))

    def test_first_reader_slot_differs(self):
        self.assertEqual(self.run_(r=row(slot=0x00020304)), (None, "first reader's M2 slot / NID differ from 0x00020308 / 0x33333333"))

    def test_row_check_not_ok(self):
        self.assertEqual(self.run_(r=row(bad=3)), (None, "row checks M1-M5 not all ok"))

    def test_lifted_other_nid(self):
        self.assertEqual(self.run_(b=body(nid=0x22222222)),
                         (None, "lifted body is not exactly PPU_MM_SNAP + ps3_hle_call(0x33333333u, ctx); return;"))

    def test_lifted_extra_line(self):
        self.assertEqual(self.run_(b=body(extra="        func_00010020(ctx);")),
                         (None, "lifted body is not exactly PPU_MM_SNAP + ps3_hle_call(0x33333333u, ctx); return;"))

    def test_lifted_missing(self):
        self.assertEqual(self.run_(b=None), (None, "lifted body not found"))


class TestSlot(unittest.TestCase):
    def test_negative_low_half(self):
        ws = list(STUB8); ws[1] = 0x658C0003; ws[2] = 0x818CFFFC      # 0x30000 - 4
        self.assertEqual(P10.stub_slot(ws), 0x0002FFFC)

    def test_seven_word_needs_r12(self):
        ws = list(STUB7); ws[0] = 0x3D600002                          # lis r11
        self.assertIsNone(P10.stub_slot(ws))


if __name__ == "__main__":
    unittest.main()
