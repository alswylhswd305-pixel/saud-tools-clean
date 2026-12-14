# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only tests (Claude, 2026-12-14, pass 10) of run_p13.ill0_leaf on real rows of the pass-9 run-3 map copy in this
# folder. Writes nothing (map SHA checked). Same env flags as the run, P13_ILL0=1:  py -3.12 -B test_run_p13_leaf.py
import hashlib, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p13 as R                     # noqa: E402  (main() not run)
C5, OG, R5, R11 = R.C5, R.OG, R.R5, R.R11
SH0 = hashlib.sha256(open(R.SIDE, "rb").read()).hexdigest()
CX = OG.Ctx(R.KEY)
R.build_globals(CX)
R11.install9(CX)
GEO = R5.Geo(CX)
C5._P12_GREEN_LIM.update({g: int(CX.R[g].get("end_original") or CX.R[g]["end"], 16) for g in CX.green if g in CX.R})


class Leaf(unittest.TestCase):
    def tearDown(self):
        C5._P13_ILL0_ON[0] = True

    def test_zero_word_leaf_accepted(self):
        ok, fail = R5.check_all(CX, [0x005B0BD8], GEO)
        self.assertEqual(fail.get(0x005B0BD8), ("policy", "plain straight leaf (hub domain)"))   # every earlier check passed
        q, why = R.ill0_leaf(CX, 0x005B0BD8, GEO)
        self.assertIsNone(why)
        self.assertEqual(q["p13_ill0"], ["0x005B0BDC"])
        self.assertEqual(q["p13_leaf"]["name"], "leaf_w3_st0_005B0BD8")
        self.assertEqual((q["out"], q["backedges"], q["cases"], q["end"]), ([], 0, 0, 0x005B0BE4))

    def test_off_refused(self):
        C5._P13_ILL0_ON[0] = False
        q, why = R.ill0_leaf(CX, 0x005B0BD8, GEO)
        self.assertIsNone(q)
        self.assertEqual(why, "re-analysis failed: unreadable/zero word at 0x005B0BDC")
        ok, fail = R5.check_all(CX, [0x005B0BD8], GEO)
        self.assertEqual(fail.get(0x005B0BD8), ("cfg_reader1", "unreadable/zero word at 0x005B0BDC"))

    def test_plain_leaf_without_zero_stays_hub_domain(self):       # sync ; nop ; blr (green by Saud's plainleaf)
        q, why = R.ill0_leaf(CX, 0x005B0BE4, GEO)
        self.assertIsNone(q)
        self.assertEqual(why, "no P13_ILL0 word on its paths (both readers): stays in the hub domain")

    def test_non_leaf_refused(self):
        q, why = R.ill0_leaf(CX, 0x005B1754, GEO)
        self.assertIsNone(q)
        self.assertIn(why, ("no P13_ILL0 word on its paths (both readers): stays in the hub domain", "not a plain straight leaf"))

    def test_map_unchanged(self):
        self.assertEqual(hashlib.sha256(open(R.SIDE, "rb").read()).hexdigest(), SH0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
