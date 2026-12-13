import unittest
from _ctx import ctx
from forge import veneer, elfio


class TestVeneer(unittest.TestCase):
    def test_all_1495_classified(self):
        out, c = veneer.scan(ctx().elf, ctx().fm.yellow())
        self.assertEqual(sum(c.values()), 1495)
        self.assertEqual(c.get("unknown", 0) + c.get("unreadable", 0) + c.get("other_branch", 0), 0)
        self.assertEqual(c["ctr_dispatch"], 1459)

    def test_synthetic(self):
        hdr = bytearray(0x40 + 56)
        hdr[:6] = b"\x7fELF\x02\x02"
        import struct
        struct.pack_into(">Q", hdr, 0x20, 0x40)
        struct.pack_into(">H", hdr, 0x38, 1)
        code = struct.pack(">IIIIII", 0x7D6903A6, 0x4E800420, 0x48000010, 0x60000000, 0x60000000, 0x60000000)
        struct.pack_into(">IIQQQQQQ", hdr, 0x40, 1, 5, 0x78, 0x1000, 0x1000, len(code), len(code), 4)
        e = elfio.Elf(data=bytes(hdr) + code)
        self.assertEqual(veneer.classify(e, 0x1000)["kind"], "ctr_dispatch")
        self.assertEqual(veneer.classify(e, 0x1008)["kind"], "tail_branch")
        self.assertEqual(veneer.classify(e, 0x1010)["kind"], "padding")
