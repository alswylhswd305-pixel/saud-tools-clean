import unittest
from _ctx import ctx
from forge import enrich


class TestEnrich(unittest.TestCase):
    def test_proven_names_only(self):
        c = ctx()
        c.load_cellscope()
        green = next(r for r in c.fm.rows if r["state"] == "green" and r["name"])
        yel = next(r for r in c.fm.rows if r["state"] == "yellow" and r["size"] > 40)
        ga, ya = int(green["addr"], 16), int(yel["addr"], 16)
        src = "void FUN_%08x(void){ _opd_FUN_%08x(); FUN_%08x(); }" % (ya, ga, ya + 0)
        out, st, ex = enrich.enrich_c(c, ya, src)
        self.assertIn(green["name"], out)                 # green name injected
        self.assertIn("FUN_%08x" % ya, out)               # yellow (self) stays generic: no auto-green
        self.assertEqual(st["fun_named"], 1)

    def test_string_dat(self):
        c = ctx()
        c.load_cellscope()
        sa = next(int(k, 16) for k, t in c.cs["strings"].items() if len(t) > 6 and t.isprintable())
        out, st, ex = enrich.enrich_c(c, 0x10200, "x = DAT_%08x;" % sa)
        self.assertEqual(st["dat_named"], 1)
        self.assertIn("str_", out)
