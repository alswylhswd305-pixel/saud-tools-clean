import unittest
from _ctx import ctx


class TestReaders(unittest.TestCase):
    def test_elf(self):
        e = ctx().elf
        self.assertEqual(e.machine, 21)          # EM_PPC64
        self.assertEqual(len(e.segs) >= 2, True)
        self.assertEqual(e.u32(0x10200) is not None, True)

    def test_funcmap_exact(self):
        fm = ctx().fm
        self.assertEqual(len(fm.rows), 31976)
        self.assertEqual(fm.counts(), {"green": 18471, "yellow": 13504, "not_code": 1})
        self.assertEqual(fm.schema_errors, 0)

    def test_cellscope_exact(self):
        cs = ctx().load_cellscope()
        self.assertEqual(len(cs["functions"]), 25078)
        self.assertEqual(cs["toc_base"], "008400E8")
        self.assertEqual(len(cs["imports"]), 128)
        fm = set(ctx().fm.by_addr)
        csf = set(int(k, 16) for k in cs["functions"])
        self.assertEqual(len(csf & fm), 25062)
        self.assertTrue(all(ctx().fm.containing(a) for a in csf - fm))   # 0 new gray regions

    def test_sample_matches_t263(self):
        s = ctx().sample_yellow(50, 20261211)
        self.assertEqual(s[0]["addr"], "0x00504E14")
        self.assertEqual(ctx().toc_for(0x00504E14), 0x84DA0C)
