# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""resolve-yellow: every strategy with positive and negative invented fixtures, SHA-256 guard, padding -> not_code,
guarded never green, CLI and game-report wiring."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from forge import resolve_yellow as RY  # noqa: E402
import ry_fixture  # noqa: E402


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ry_")
        cls.elf, cls.fm = ry_fixture.build(os.path.join(cls.tmp, "in"))
        cls.h0 = (sha(cls.elf), sha(cls.fm))
        cls.res = RY.run(cls.elf, cls.fm, os.path.join(cls.tmp, "out"), label="synthetic")
        with open(os.path.join(cls.tmp, "out", "resolve_yellow.json"), encoding="utf-8") as f:
            cls.rep = json.load(f)
        cls.rows = {e["addr"]: e for e in cls.rep["rows"]}

    @classmethod
    def tearDownClass(cls):
        pass   # temporary fixture folder is left in place (no deletions)


class TestInterior(Base):
    def test_positive_interior_of_green_parent_becomes_green_with_proof(self):
        e = self.rows["0x0001000C"]
        self.assertEqual(e["diagnosis"], "interior_label")
        self.assertEqual(e["after_status"], "green")
        self.assertEqual(e["proof"]["parent"], "0x00010000")
        self.assertEqual(e["proof"]["checks"]["internal_branches"], ["0x00010004"])

    def test_negative_external_bl_caller_stays_yellow(self):
        e = self.rows["0x0001004C"]
        self.assertEqual(e["diagnosis"], "interior_label")
        self.assertEqual(e["after_status"], "yellow")
        self.assertIn("external", e["reason"])


class TestJumpTable(Base):
    def test_positive_dominating_bounds_check_recorded(self):
        e = self.rows["0x00010200"]
        self.assertEqual(e["diagnosis"], "unbounded_jump_table")
        self.assertEqual(e["after_status"], "green")
        p = e["proof"]["tables"][0]
        self.assertEqual(p["index_register"], "r3")
        self.assertEqual(p["max_index_exclusive"], 4)
        self.assertTrue(p["dominates_bctr"])

    def test_negative_no_bounds_check_is_guarded_not_green(self):
        e = self.rows["0x00010300"]
        self.assertEqual(e["diagnosis"], "unbounded_jump_table")
        self.assertEqual(e["after_status"], "guarded")
        self.assertIsNone(e["proof"])
        h = os.path.join(self.tmp, "out", "guarded_snippets.h")
        self.assertTrue(os.path.exists(h))
        with open(h, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("SAUD_RY_GUARD_00010300", txt)
        cc = next((x for x in ("cc", "gcc", "clang") if shutil.which(x)), None)
        if cc is None:
            self.skipTest("no C compiler on PATH")
        c = subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c", h],
                           capture_output=True, text=True)
        self.assertEqual(c.returncode, 0, c.stderr)


class TestCallers(Base):
    def test_positive_opd_provenance_found_but_not_green(self):
        e = self.rows["0x00010400"]
        self.assertEqual(e["diagnosis"], "unknown_callers")
        self.assertEqual(e["after_status"], "yellow")
        self.assertEqual(e["evidence"]["callers"]["opd_descriptors"], ["0x00020080"])
        self.assertIn("0x00020080", e["evidence"]["callers"]["data_pointers_to_opd"])

    def test_negative_no_reference_stays_yellow(self):
        e = self.rows["0x00010420"]
        self.assertEqual(e["diagnosis"], "unknown_callers")
        self.assertEqual(e["after_status"], "yellow")
        self.assertFalse(e["evidence"]["callers"]["found"])


class TestEH(Base):
    def test_positive_fde_parsed_and_recorded_never_green(self):
        self.assertTrue(self.rep["eh_frame"]["present"])
        self.assertEqual(self.rep["eh_frame"]["landing_pads"], 1)
        e = self.rows["0x00010500"]
        self.assertEqual(e["diagnosis"], "eh_only")
        self.assertEqual(e["after_status"], "yellow")
        self.assertEqual(e["evidence"]["eh"]["fde_starts_here"]["pc"], "0x00010500")

    def test_negative_landing_pad_is_not_merged_as_plain_interior(self):
        e = self.rows["0x00010510"]
        self.assertNotEqual(e["after_status"], "green")
        self.assertTrue(e["evidence"]["interior"]["eh_landing_pad"])
        self.assertIn("landing pad", e["reason"])


class TestUntranslatedAndPadding(Base):
    def test_positive_nop_padding_is_not_code(self):
        e = self.rows["0x00010600"]
        self.assertEqual(e["after_status"], "not_code")
        self.assertEqual(e["proof"]["rule"], "RY-PAD1 pure alignment padding, unreferenced")
        self.assertEqual(e["proof"]["word_kinds"], ["nop 0x60000000"])

    def test_positive_zero_padding_is_not_code(self):
        e = self.rows["0x00010610"]
        self.assertEqual(e["after_status"], "not_code")
        self.assertEqual(e["proof"]["word_kinds"], ["zero 0x00000000"])

    def test_negative_referenced_nop_row_stays_yellow(self):
        e = self.rows["0x00010620"]
        self.assertEqual(e["after_status"], "yellow")
        self.assertTrue(e["evidence"]["padding"]["refs"]["any"])

    def test_positive_ascii_data_row_is_not_code(self):
        e = self.rows["0x00010740"]
        self.assertEqual(e["diagnosis"], "untranslated_words")
        self.assertEqual(e["after_status"], "not_code")

    def test_negative_red_called_row_with_zero_word_stays_red(self):
        e = self.rows["0x00010700"]
        self.assertEqual(e["before_status"], "red")
        self.assertEqual(e["after_status"], "red")


class TestInvariants(Base):
    def test_sha256_guard_originals_unchanged(self):
        self.assertEqual((sha(self.elf), sha(self.fm)), self.h0)
        self.assertTrue(self.rep["originals_unchanged"])
        self.assertTrue(self.res["originals_unchanged"])

    def test_no_green_without_proof_and_buckets_separate(self):
        self.assertEqual(self.rep["green_without_proof"], [])
        for e in self.rep["rows"]:
            if e["after_status"] == "green" and e["before_status"] != "green":
                self.assertTrue(e["proof"])
        a = self.rep["after"]
        self.assertEqual(a["guarded"], 1)
        self.assertEqual(a["not_code"], 3)
        self.assertEqual(a["green"], 6)
        self.assertEqual(sum(a.values()), self.rep["rows_total"])

    def test_side_map_written(self):
        with open(os.path.join(self.tmp, "out", "resolve_yellow_map.json"), encoding="utf-8") as f:
            m = json.load(f)
        st = {r["addr"]: r["state"] for r in m["rows"]}
        self.assertEqual(st["0x00010300"], "guarded")
        self.assertEqual(st["0x00010600"], "not_code")

    def test_cli_direct_and_refuse_overwrite(self):
        out = os.path.join(self.tmp, "cli")
        p = subprocess.run([sys.executable, "-B", "-m", "forge", "resolve-yellow", "--elf", self.elf, "--funcmap", self.fm,
                            "--out", out], cwd=FORGE, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["originals_unchanged"])
        p2 = subprocess.run([sys.executable, "-B", "-m", "forge", "resolve-yellow", "--elf", self.elf, "--funcmap", self.fm,
                             "--out", out], cwd=FORGE, capture_output=True, text=True)
        self.assertNotEqual(p2.returncode, 0)       # never overwrites an existing output

    def test_cli_from_config(self):
        cfg = os.path.join(self.tmp, "game_config.toml")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write("[game]\ntitle_id = 'TEST00002'\ntitle = 'Synthetic'\nkey = 'TEST00002_000000'\n"
                    "[paths]\nelf = 'in/synth.elf'\nfuncmap = 'in/funcmap_synth.json'\n[funcmaps]\n[classify]\n"
                    "[classification.keywords]\n")
        out = os.path.join(self.tmp, "cfgout")
        p = subprocess.run([sys.executable, "-B", "-m", "forge", "resolve-yellow", "--config", cfg, "--out", out],
                           cwd=FORGE, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["after"], self.rep["after"])


class TestHold(unittest.TestCase):
    def test_standing_hold_never_changes_status(self):
        with tempfile.TemporaryDirectory() as td:
            elf, fm = ry_fixture.build(td)
            with open(fm, encoding="utf-8") as f:
                d = json.load(f)
            for r in d["rows"]:
                if r["addr"] == "0x00010300":
                    r["why"] = "hold: owner decision: stays yellow (computed_jump guard not confirmed)"
            with open(fm, "w", encoding="utf-8") as f:
                json.dump(d, f)
            RY.run(elf, fm, os.path.join(td, "out"))
            with open(os.path.join(td, "out", "resolve_yellow.json"), encoding="utf-8") as f:
                rep = json.load(f)
            e = {x["addr"]: x for x in rep["rows"]}["0x00010300"]
            self.assertEqual(e["after_status"], "yellow")
            self.assertEqual(e["proposed_status_blocked_by_hold"], "guarded")


class TestHygiene(unittest.TestCase):
    def test_no_hardcoded_paths(self):
        for f in ("resolve_yellow.py",):
            txt = open(os.path.join(FORGE, "forge", f), encoding="utf-8").read()
            self.assertIsNone(re.search(r"BCES00301|NPUA80480|ratchet|" + "sou" + "ds" + r"|C:\\" + "Us" + "ers", txt, re.I))
        txt = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ry_fixture.py"), encoding="utf-8").read()
        self.assertIsNone(re.search("sou" + "ds" + r"|C:\\" + "Us" + "ers", txt, re.I))


if __name__ == "__main__":
    unittest.main()
