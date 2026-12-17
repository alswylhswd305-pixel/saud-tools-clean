# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for python -m forge export-functions (synthetic fixtures only)."""
import json, os, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import export_functions  # noqa: E402


def _fm(rows):
    return {"summary": {"total": len(rows)}, "rows": rows}


class TestExportFunctions(unittest.TestCase):
    def test_exports_only_proven_green_and_matches_ppu_lifter_format(self):
        rows = [
            {"addr": "0x00010000", "end": "0x00010040", "size": 0x40, "state": "green", "why": "", "name": "fn_ok",
             "rule": "P4_JTLAND", "evidence": {"reachable_end": 0x10040}},
            {"addr": "0x00010040", "end": "0x00010080", "size": 0x40, "state": "green", "why": "", "name": "fn_no_ev",
             "rule": "", "evidence": {}},                                  # green without proof -> yellow!
            {"addr": "0x00010080", "end": "0x000100C0", "size": 0x40, "state": "yellow", "why": "bctr with no table",
             "name": "", "rule": "", "evidence": {}},
            {"addr": "0x000100C0", "end": "0x00010100", "size": 0x40, "state": "not_code", "why": "data",
             "name": "", "rule": "", "evidence": {}},
        ]
        recs = [
            {"pass": "p9", "rule": "P9_IDX", "addr": "0x00010080", "end": "0x000100C0", "state": "green",
             "rules_fired": ["P9_IDX"], "evidence": {"reachable_end": 0x100C0}, "reason": None},
            {"pass": "p9", "rule": "NOT_PROMOTED", "addr": "0x00010100", "end": "0x00010120", "state": "yellow",
             "rules_fired": [], "evidence": {}, "reason": "indirect call target unknown"},
        ]
        with tempfile.TemporaryDirectory() as td:
            fmp = os.path.join(td, "fm.json")
            rp = os.path.join(td, "recs.json")
            out = os.path.join(td, "out")
            open(fmp, "w").write(json.dumps(_fm(rows)))
            open(rp, "w").write(json.dumps(recs))
            p = subprocess.run([sys.executable, "-B", "-m", "forge", "export-functions",
                                "--funcmap", fmp, "--proof-records", rp, "--out", out],
                               cwd=FORGE, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            summary = json.loads(p.stdout)
            self.assertEqual(summary["exported_green"], 2)
            self.assertEqual(summary["yellow_not_exported"], 2)
            self.assertEqual(summary["not_code_excluded"], 1)
            self.assertTrue(summary["originals_unchanged"])
            # Check exact ppu_lifter.py line 5143 parse: [(int(str(e["start"]), 0), int(str(e["end"]), 0)) for e in fl]
            fl = json.load(open(os.path.join(out, "functions.json")))
            bounds = [(int(str(e["start"]), 0), int(str(e["end"]), 0)) for e in fl]
            self.assertEqual(bounds, [(0x10000, 0x10040), (0x10080, 0x100C0)])
            # Sidecar proof matches 1:1
            side = json.load(open(os.path.join(out, "functions_proof.json")))
            self.assertEqual(len(side["functions"]), 2)
            self.assertEqual([x["rule"] for x in side["functions"]], ["P4_JTLAND", "P9_IDX"])
            # Yellow list has explicit reasons
            yel = json.load(open(os.path.join(out, "functions_yellow.json")))
            self.assertEqual([x["start"] for x in yel], ["0x00010040", "0x00010100"])
            self.assertTrue(all(x["reason"] for x in yel))
            # Names file matches ppu_lifter --names
            nm = json.load(open(os.path.join(out, "names.json")))
            self.assertEqual(nm, {"0x00010000": {"label": "fn_ok"}})

    def test_rejects_overlap_and_misaligned_into_yellow(self):
        rows = [
            {"addr": "0x00010000", "end": "0x00010030", "size": 0x30, "state": "green", "rule": "R", "evidence": {"ok": 1}},
            {"addr": "0x00010020", "end": "0x00010050", "size": 0x30, "state": "green", "rule": "R", "evidence": {"ok": 1}},
            {"addr": "0x00010052", "end": "0x00010060", "size": 0x0E, "state": "green", "rule": "R", "evidence": {"ok": 1}},
        ]
        g, y, _ = export_functions.collect(rows)
        self.assertEqual(g, {})
        self.assertEqual(len(y), 3)
        self.assertTrue(all("overlap" in v["reason"] or "aligned" in v["reason"] for v in y.values()))


if __name__ == "__main__":
    unittest.main()
