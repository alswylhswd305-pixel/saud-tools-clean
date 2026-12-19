# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for proof-stats. All inputs are invented (clean room: no game data)."""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE_ROOT = os.path.dirname(HERE)
sys.path.insert(0, FORGE_ROOT)

from forge import proof_stats as PS  # noqa: E402


def row(addr, state, **kw):
    r = {"addr": "0x%08X" % addr, "end": "0x%08X" % (addr + 8), "size": 8, "state": state, "why": "", "name": "",
         "job": "", "rule": "", "evidence": "", "hint": "", "file": "", "line": 0, "strings": [], "checks": []}
    r.update(kw)
    return r


def write_map(path, rows, summary=None, gz=False):
    d = {"summary": summary or {"rows": len(rows)}, "rows": rows}
    if gz:
        with gzip.open(path, "wt", encoding="utf-8") as f:
            json.dump(d, f)
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(d, f)


def sample_rows():
    return [
        row(0x10000, "green", rule="exact"),
        row(0x10008, "green", side_method="p4_cascade"),
        row(0x10010, "green", rule="manual_review"),
        row(0x10018, "green", manual=True, rule="exact"),
        row(0x10020, "green", origin="human"),
        row(0x10028, "green"),                                   # green, nothing recorded
        row(0x10030, "green", rule="tolua_bind", name="tolua_open_manual_00010030"),  # name contains manual
        row(0x10038, "yellow"),
        row(0x10040, "yellow"),
        row(0x10048, "guarded"),
        row(0x10050, "not_code"),
        row(0x10058, "red"),
        row(0x10060, "interior_label"),
    ]


class T1Provenance(unittest.TestCase):
    def test_markers(self):
        self.assertEqual(PS.provenance(row(0, "green", rule="exact")), "auto")
        self.assertEqual(PS.provenance(row(0, "green", manual=True)), "manual")
        self.assertEqual(PS.provenance(row(0, "green", origin="manual")), "manual")
        self.assertEqual(PS.provenance(row(0, "green", resolver="human")), "manual")
        self.assertEqual(PS.provenance(row(0, "green", method="by_hand")), "manual")
        self.assertEqual(PS.provenance(row(0, "green", source="automatic")), "auto")
        self.assertEqual(PS.provenance(row(0, "green")), "unrecorded")
        self.assertEqual(PS.provenance(row(0, "green", name="open_manual")), "unrecorded")
        self.assertEqual(PS.provenance(row(0, "green", rule="manual_review")), "manual")
        self.assertEqual(PS.provenance(row(0, "green", **{"pass": "p9", "rule": "BASE_CFG"})), "auto")


class T2Stats(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_funcmap_counts_states_separately(self):
        p = os.path.join(self.d, "funcmap_result.json")
        write_map(p, sample_rows(), {"title_id": "TEST00001"})
        rep = PS.run([p], out=os.path.join(self.d, "o1"))
        g = rep["games"][0]
        self.assertEqual(g["game"], "TEST00001")
        self.assertEqual(g["states"], {"green": 7, "yellow": 2, "guarded": 1, "not_code": 1, "interior_label": 1,
                                      "red": 1, "other": 0})
        self.assertEqual((g["auto_resolved"], g["manual_resolved"], g["green_provenance_unrecorded"]), (3, 3, 1))
        self.assertEqual(g["auto_resolved"] + g["manual_resolved"] + g["green_provenance_unrecorded"], g["resolved_green"])
        self.assertEqual(g["remaining_yellow"], 2)
        self.assertEqual(g["manual_addresses"], ["0x00010010", "0x00010018", "0x00010020"])
        self.assertTrue(rep["originals_unchanged"])
        self.assertTrue(os.path.isfile(os.path.join(self.d, "o1", "proof_stats.json")))
        self.assertIn("auto", rep["_text"])

    def test_gz_and_proof_records_overlay(self):
        p = os.path.join(self.d, "funcmap.json.gz")
        write_map(p, [row(0x20000, "green"), row(0x20008, "yellow")], {"title_id": "TEST00002"}, gz=True)
        pr = os.path.join(self.d, "proof_records.json")
        with open(pr, "w", encoding="utf-8") as f:
            json.dump([{"pass": "p9", "rule": "BASE_CFG", "addr": "0x00020000", "end": "0x00020008", "state": "green"},
                       {"pass": "p9", "rule": "NOT_PROMOTED", "addr": "0x00020008", "end": "0x00020010",
                        "state": "yellow"}], f)
        rep = PS.run([p, pr], game="TEST00002", out=os.path.join(self.d, "o2"), as_json=True)
        self.assertEqual(len(rep["games"]), 1)
        g = rep["games"][0]
        self.assertEqual(g["state_source"], "funcmap")
        self.assertEqual(g["rows_total"], 2)            # no double counting
        self.assertEqual(g["auto_resolved"], 1)         # provenance taken from the proof record
        self.assertIsNone(rep["_text"])

    def test_proof_records_only(self):
        pr = os.path.join(self.d, "proof_records.json")
        with open(pr, "w", encoding="utf-8") as f:
            json.dump({"records": [
                {"pass": "p9", "rule": "BASE_CFG", "addr": "0x00030000", "end": "0x00030008", "state": "green"},
                {"pass": "manual", "rule": "manual", "addr": "0x00030008", "end": "0x00030010", "state": "green"},
                {"pass": "p9", "rule": "NOT_PROMOTED", "addr": "0x00030010", "end": "0x00030018", "state": "yellow"}]},
                f)
        rep = PS.run([pr], out=os.path.join(self.d, "o3"))
        g = rep["games"][0]
        self.assertEqual(g["state_source"], "proof_records")
        self.assertEqual((g["auto_resolved"], g["manual_resolved"], g["remaining_yellow"]), (1, 1, 1))

    def test_resolve_yellow_output(self):
        p = os.path.join(self.d, "resolve_yellow.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"tool": "resolve-yellow", "label": "TEST00003", "rows": [
                {"addr": "0x00040000", "after_status": "green", "strategy_tried": ["interior_label"],
                 "proof": {"rule": "RY-INT1"}},
                {"addr": "0x00040008", "after_status": "guarded"},
                {"addr": "0x00040010", "after_status": "yellow"},
                {"addr": "0x00040018", "after_status": "not_code"}]},
                f)
        rep = PS.run([p], out=os.path.join(self.d, "o4"))
        g = rep["games"][0]
        self.assertEqual(g["state_source"], "resolve_yellow")
        self.assertEqual(g["game"], "TEST00003")
        self.assertEqual((g["auto_resolved"], g["states"]["guarded"], g["states"]["not_code"], g["remaining_yellow"]),
                         (1, 1, 1, 1))

    def test_status_folder_multiple_games_and_skipped(self):
        root = os.path.join(self.d, "status")
        for gid, n in (("TEST00010", 3), ("TEST00011", 5)):
            os.makedirs(os.path.join(root, gid))
            write_map(os.path.join(root, gid, "funcmap_result.json"),
                      [row(0x50000 + 8 * i, "green", rule="exact") for i in range(n)] + [row(0x60000, "yellow")])
        with open(os.path.join(root, "notes.json"), "w", encoding="utf-8") as f:
            json.dump({"hello": 1}, f)
        rep = PS.run([root], out=os.path.join(self.d, "o5"))
        self.assertEqual([g["game"] for g in rep["games"]], ["TEST00010", "TEST00011"])
        self.assertEqual(rep["totals"]["auto_resolved"], 8)
        self.assertEqual(rep["totals"]["remaining_yellow"], 2)
        self.assertEqual(rep["skipped_files"], ["notes.json"])
        self.assertIn("TOTAL", rep["_text"])

    def test_newest_map_wins_unless_all_maps(self):
        a = os.path.join(self.d, "funcmap_old.json")
        b = os.path.join(self.d, "funcmap_new.json")
        write_map(a, [row(0x70000, "yellow")], {"title_id": "TEST00020"})
        write_map(b, [row(0x70000, "green", rule="exact")], {"title_id": "TEST00020"})
        os.utime(a, (1000, 1000))
        os.utime(b, (2000, 2000))
        g = PS.run([a, b], out=os.path.join(self.d, "o6"))["games"][0]
        self.assertEqual((g["states"]["green"], g["states"]["yellow"]), (1, 0))


class T3Cli(unittest.TestCase):
    def test_cli_table_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "funcmap_result.json")
            write_map(p, sample_rows(), {"title_id": "TEST00001"})
            base = [sys.executable, "-m", "forge", "proof-stats", p]
            r = subprocess.run(base + ["--out", os.path.join(d, "a")], cwd=FORGE_ROOT, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("proof-stats:", r.stdout)
            self.assertIn("TEST00001", r.stdout)
            r = subprocess.run(base + ["--json", "--out", os.path.join(d, "b")], cwd=FORGE_ROOT,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            j = json.loads(r.stdout)
            self.assertEqual(j["games"][0]["manual_resolved"], 3)
            self.assertNotIn("_text", j)


if __name__ == "__main__":
    unittest.main()
