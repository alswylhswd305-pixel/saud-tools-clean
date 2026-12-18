# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for forge.dep_tree (reverse-dependency and impact-tree tracker)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import dep_tree, synth as S  # noqa: E402


class TestDepTree(unittest.TestCase):
    def test_explicit_callees_cascade_and_multi_blocker(self):
        # Graph:
        #   rootA (yellow) <- mid1 (yellow, dep-only) <- top1 (yellow, dep-only)
        #   rootA (yellow) <- shared (yellow, dep-only) -> ALSO calls rootB (red)
        #   green_leaf (green) <- mid1
        fm = {
            "summary": {"mode": "proofline"},
            "rows": [
                {"addr": "0x00100000", "end": "0x00100010", "size": 16, "state": "green", "name": "green_leaf", "rule": "proofline_code", "why": "proven"},
                {"addr": "0x00100100", "end": "0x00100120", "size": 32, "state": "yellow", "name": "rootA", "rule": "proofline_gate", "why": "open LR gate", "callees": []},
                {"addr": "0x00100200", "end": "0x00100220", "size": 32, "state": "red", "name": "rootB", "rule": "proofline_bad", "why": "invalid insn", "callees": []},
                {"addr": "0x00100300", "end": "0x00100320", "size": 32, "state": "yellow", "name": "mid1", "rule": "proofline_dependency", "why": "callee not proven", "callees": ["0x00100100", "0x00100000"]},
                {"addr": "0x00100400", "end": "0x00100420", "size": 32, "state": "yellow", "name": "top1", "rule": "proofline_dependency", "why": "callee not proven", "callees": ["0x00100300"]},
                {"addr": "0x00100500", "end": "0x00100520", "size": 32, "state": "yellow", "name": "shared", "rule": "proofline_dependency", "why": "callee not proven", "callees": ["0x00100100", "0x00100200"]},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            fm_p = os.path.join(td, "proofline_map.json")
            out_d = os.path.join(td, "out")
            with open(fm_p, "w", encoding="utf-8") as f:
                json.dump(fm, f)
            res = dep_tree.run(fm_p, out=out_d)
            self.assertTrue(res["originals_unchanged"])
            self.assertEqual(res["top_blocker"], "0x00100100")
            # rootA unlocks mid1 and top1 (2), NOT shared (still blocked by rootB)
            self.assertEqual(res["top_sole_blocker_unlocks"], 2)
            self.assertEqual(res["top_transitive_dependents"], 3)
            with open(os.path.join(out_d, "dep_tree.json"), encoding="utf-8") as f:
                full = json.load(f)
            r0 = full["roots"][0]
            self.assertEqual(r0["direct_dependents"], 2)
            self.assertEqual(r0["dependency_only_unlocks"], 2)
            self.assertIn("*UNLOCK*", r0["ascii_tree"])

    def test_elf_callgraph_and_cli_root_mode(self):
        a = S.Asm(0x10000)
        # 0x10000: blocker_leaf (yellow)
        a.emit(S.li(3, 0), S.BLR)
        # 0x10010: caller_one (yellow) -> bl 0x10000
        a.pad_to(0x10010)
        a.call(0x10000); a.emit(S.BLR)
        # 0x10020: caller_two (yellow) -> bl 0x10010
        a.pad_to(0x10020)
        a.call(0x10010); a.emit(S.BLR)

        elf_bytes = S.ppu_elf([(0x10000, a.bytes(), 5)], entry=0x10000)
        fm = {
            "summary": {},
            "rows": [
                {"addr": "0x00010000", "end": "0x00010008", "size": 8, "state": "yellow", "name": "blocker_leaf", "why": "unresolved"},
                {"addr": "0x00010010", "end": "0x00010018", "size": 8, "state": "yellow", "name": "caller_one", "why": "callee not proven"},
                {"addr": "0x00010020", "end": "0x00010028", "size": 8, "state": "yellow", "name": "caller_two", "why": "callee not proven"},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            elf_p = os.path.join(td, "g.elf")
            fm_p = os.path.join(td, "fm.json")
            out_d = os.path.join(td, "out")
            with open(elf_p, "wb") as f:
                f.write(elf_bytes)
            with open(fm_p, "w", encoding="utf-8") as f:
                json.dump(fm, f)
            p = subprocess.run(
                [sys.executable, "-B", "-m", "forge", "dep-tree", "--funcmap", fm_p, "--elf", elf_p,
                 "--root", "0x00010000", "--out", out_d],
                cwd=FORGE, capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            r = json.loads(p.stdout)
            self.assertTrue(r["originals_unchanged"])
            self.assertEqual(r["call_edges"], 2)
            self.assertEqual(r["top_sole_blocker_unlocks"], 2)
            self.assertTrue(os.path.isfile(os.path.join(out_d, "dep_tree.md")))


if __name__ == "__main__":
    unittest.main()
