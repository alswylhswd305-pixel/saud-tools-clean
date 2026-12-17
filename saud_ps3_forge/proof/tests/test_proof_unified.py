# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unified proof engine: regression (identical results to the old passes on every bundled synthetic fixture) and interface."""
import json, os, subprocess, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE = os.path.dirname(os.path.dirname(HERE))


def _py(code_or_args, script=False):
    args = [sys.executable, "-B"] + (code_or_args if script else ["-c", code_or_args])
    p = subprocess.run(args, cwd=FORGE, capture_output=True, text=True, timeout=600)
    return p


class TestRegressionIdentical(unittest.TestCase):
    """For each pass, the OLD test file runs unchanged; every old call is replayed through proof.pN."""

    def _level(self, n):
        p = _py([os.path.join(HERE, "_replay.py"), str(n)], script=True)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        st = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertEqual(st["failures"], 0, st.get("fail_text"))
        self.assertGreater(st["calls"] + st["union_calls"] + st["import_calls"], 0, st)
        self.assertEqual(st["mismatches"], [], st["mismatches"][:3])
        return st

    def test_p4(self): st = self._level(4); self.assertGreater(st["green"], 0); self.assertGreater(st["yellow"], 0)
    def test_p5(self): st = self._level(5); self.assertGreater(st["union_calls"], 0)
    def test_p6(self): self._level(6)
    def test_p7(self): self._level(7)
    def test_p8(self): self._level(8)
    def test_p9(self): self._level(9)
    def test_p10(self): st = self._level(10); self.assertGreater(st["import_calls"], 0)


class TestInterface(unittest.TestCase):
    def test_green_record_has_proof_and_yellow_has_reason(self):
        code = r'''
import json, sys
sys.path.insert(0, ".")
from proof import load_pass, ProofState, ProofContext, FunctionInput, records_to_json
P = load_pass(4)
import overnight_cfg5 as C5, cfg_p4 as P4
P4.GBR.clear(); P4.ROW_STARTS.clear(); P4.ROW_STARTS.add(0x10000); P4.OPD_STARTS.clear(); C5.NORET.clear()
mem = {0x10000: 0x38600001, 0x10004: 0x4E800020, 0x20000: 0x7C6903A6, 0x20004: 0x4E800420}   # li r3,1; blr  |  mtctr r3; bctr (no table)
st = ProofState([FunctionInput(0x10000, 0x10008), FunctionInput(0x20000, 0x20008)])
recs = P.run_pass(st, ProofContext(mem.get, 0x28000))
print(json.dumps(records_to_json(recs)))
'''
        p = _py(code)
        self.assertEqual(p.returncode, 0, p.stderr[-1500:])
        recs = json.loads(p.stdout.strip().splitlines()[-1])
        g = [r for r in recs if r["state"] == "green"]
        for r in recs:
            self.assertEqual(r["pass"], "p4")
            if r["state"] == "green":
                self.assertTrue(r["rule"]); self.assertIsNone(r["reason"]); self.assertIn("reachable_end", r["evidence"])
            else:
                self.assertEqual(r["rule"], "NOT_PROMOTED"); self.assertTrue(r["reason"])
        self.assertEqual(len(g), 1, recs)

    def test_chain_level_guard(self):
        code = r'''
import sys
sys.path.insert(0, ".")
from proof import load_pass, ChainLevelError
load_pass(9)
try:
    load_pass(4)
except ChainLevelError as e:
    print("refused")
'''
        p = _py(code)
        self.assertIn("refused", p.stdout, p.stderr[-1500:])

    def test_registry(self):
        p = _py("import sys; sys.path.insert(0,'.'); from proof import PASS_IDS; print(','.join(PASS_IDS))")
        self.assertEqual(p.stdout.strip(), "p4,p5,p6,p7,p8,p9,p10", p.stderr)


if __name__ == "__main__":
    unittest.main()
