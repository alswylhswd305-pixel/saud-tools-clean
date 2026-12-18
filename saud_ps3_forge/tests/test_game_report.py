# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""game-report: verify all 4 shipped game_config.toml files (BCES00301, BLUS30471, BLJM60313, NPUA80480), dry-run,
synthetic end-to-end run, real-config mode over an invented game folder, zero hardcoded Ratchet paths, no percent."""
import json, os, re, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAMES = os.path.join(FORGE, "portable_template", "games")
TITLES = ("BCES00301", "BLUS30471", "BLJM60313", "NPUA80480")
sys.path.insert(0, FORGE)
from forge import game_report as GR  # noqa: E402


class TestAllFourConfigs(unittest.TestCase):
    def test_dry_run_all_four(self):
        for tid in TITLES:
            cfg = os.path.join(GAMES, tid, "game_config.toml")
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, "dry")
                p = subprocess.run([sys.executable, "-B", "-m", "forge", "game-report", "--config", cfg, "--dry-run", "--out", out],
                                   cwd=FORGE, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, (tid, p.stderr))
                r = json.loads(p.stdout)
                self.assertEqual(r["title_id"], tid)
                self.assertEqual(set(r["plan"]), set(GR.TOOLS))
                self.assertIsNone(r["counts"])
                self.assertTrue(os.path.exists(os.path.join(out, "game_report.md")))

    def test_synthetic_end_to_end_all_four(self):
        for tid in TITLES:
            cfg = os.path.join(GAMES, tid, "game_config.toml")
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, "syn")
                p = subprocess.run([sys.executable, "-B", "-m", "forge", "game-report", "--config", cfg,
                                    "--synthetic", "--backend", "eval", "--out", out],
                                   cwd=FORGE, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, (tid, p.stderr))
                r = json.loads(p.stdout)
                self.assertEqual(r["title_id"], tid)
                self.assertTrue(all(v["status"] == "ran" for v in r["tools"].values()), r["tools"])
                c = r["counts"]
                self.assertEqual(c["proven_functions"], 6)
                self.assertEqual(c["rejected_with_reason_functions"], 4)
                self.assertEqual(c["unresolved_yellow_functions"], 0)
                self.assertEqual(c["audit_findings"], 2)
                self.assertEqual(c["wait_graph_cycles"], 1)
                self.assertEqual(c["wait_graph_unmatched_waits"], 1)
                self.assertEqual(c["rsx_unsupported_gaps"], 1)
                self.assertEqual(c["lift_check_mismatches"], 1)
                with open(os.path.join(out, "game_report.md"), encoding="utf-8") as f:
                    md = f.read()
                self.assertNotIn("%", md)                              # never a single percent-complete headline

    def test_real_mode_from_portable_config(self):
        with tempfile.TemporaryDirectory() as td:
            sp = GR.build_synthetic(os.path.join(td, "data"), "TEST00001")
            cfg = os.path.join(td, "game_config.toml")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("[game]\ntitle_id = 'TEST00001'\ntitle = 'Synthetic Game'\nkey = 'TEST00001_000000'\n"
                        "[paths]\nelf = 'data/SYNTH_TEST00001.elf'\nfuncmap = 'data/funcmap_synth.json'\n"
                        "recompiled_cpp_dir = 'data/lifted'\n[funcmaps]\n[classify]\n"
                        "[static_tools]\nhle_handlers = 'data/hle_handlers.txt'\nlift_snippets = 'data/lift_snippets.c'\n"
                        "[classification.keywords]\n")
            out = os.path.join(td, "out")
            r = GR.run(cfg, out, backend="eval")
            self.assertEqual(r["mode"], "real")
            self.assertEqual(r["counts"]["proven_functions"], 6)
            self.assertEqual(r["counts"]["rsx_unsupported_gaps"], 1)
            self.assertEqual(r["counts"]["wait_graph_cycles"], 1)
            self.assertEqual(r["counts"]["lift_check_mismatches"], 1)

    def test_no_hardcoded_ratchet_or_personal_paths_in_v1_modules(self):
        mods = [os.path.join(FORGE, "forge", f) for f in
                ("outputs.py", "export_functions.py", "audit_lifted.py", "wait_graph.py", "rsx_inventory.py",
                 "ppu_ref.py", "cexpr.py", "lift_check.py", "game_report.py", "cli_v1.py", "jump_tables.py", "dep_tree.py", "mem_guard.py", "resolve_yellow.py")] + \
               [os.path.join(FORGE, "proof", "runner.py")]
        for p in mods:
            with open(p, encoding="utf-8") as f:
                txt = f.read()
            self.assertIsNone(re.search(r"BCES00301|ratchet|" + "sou" + "ds" + r"|C:\\" + "Us" + "ers", txt, re.I), p)


if __name__ == "__main__":
    unittest.main()
