# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""test_hub_audit.py -- known cases for hub_audit.py: invented test files with KNOWN outcomes (no game, temp folder).
python test_hub_audit.py   or   python -m unittest test_hub_audit"""
# hub_audit: reviewed-safe: the risky lines are TEXT written into invented test files in a temp folder; those files are only screened, never run (Claude 2026-12-08)
import json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_audit as A  # noqa: E402

CASES = {
    "test_good.py": "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\nif __name__ == '__main__': unittest.main()\n",
    "test_script_ok.py": "print('OK   one check'); print('OK   two checks'); print('ALL OK')\n",
    "test_falsepass.py": "print('FAIL  the answer was wrong'); print('done')\n",              # exit 0 but a failed check
    "test_traceback_exit0.py": "import traceback\ntry:\n    1/0\nexcept Exception:\n    traceback.print_exc()\n",
    "test_weak.py": "x = 1 + 1\n",                                                            # exit 0, proves nothing
    "test_bad.py": "import sys\nprint('FAILED'); sys.exit(1)\n",
    "test_flaky.py": "import os, sys\np = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'flag.txt')\n"
                     "first = not os.path.exists(p)\nopen(p, 'a').write('x')\nprint('ALL OK' if first else 'FAILED')\nsys.exit(0 if first else 1)\n",
    "test_nondet.py": "import random\nprint('OK   value', random.choice(['alpha', 'beta', 'gamma', 'delta', 'eps', 'zeta', 'eta', 'theta'] * 1)); print('ALL OK')\n",
    "test_slow.py": "import time\ntime.sleep(5)\nprint('ALL OK')\n",
    "test_kills.py": "import subprocess\nsubprocess.run(['taskkill', '/IM', 'x.exe'])\n",
    "test_deletes.py": "import shutil\nshutil.rmtree(r'C:\\\\Users\\\\someone\\\\Documents\\\\keep')\n",
    "test_game.py": "import subprocess\nsubprocess.Popen([r'C:\\\\x\\\\SAUD_PS3_BCES00301_cl1l.exe'])\n",
    "test_lock.py": "open(r'C:\\\\a\\\\SAUD_Universal_Recomp\\\\GAME_LOCK.txt', 'w').write('x')\n",
    "test_tempdel.py": "import tempfile, shutil, os\nd = tempfile.mkdtemp(); shutil.rmtree(d)\nprint('ALL OK')\n",
    # v2 known cases (2026-12-08, from the first real audit): each one was a WRONG audit verdict before the fix
    "test_logged_tb.py": "import unittest, traceback, sys\nclass T(unittest.TestCase):\n    def test_refuses(self):\n"
                         "        try:\n            raise ValueError('bad name')\n        except ValueError:\n"
                         "            sys.stderr.write('10:01:10 GET error /x?f=..\\n'); traceback.print_exc()\n"
                         "        self.assertTrue(True)\nif __name__ == '__main__': unittest.main()\n",
    "test_stampdir.py": "import os, time, datetime\nd = 'C:\\\\Users\\\\x\\\\Documents\\\\proj\\\\test_out\\\\draw_wire_%s_%d' % (datetime.datetime.now().strftime('%Y%m%d_%H%M%S'), os.getpid())\n"
                        "time.sleep(1.1); print('wrote', d + '\\\\wire.png (830x406, 2 rows)'); print('ALL OK')\n",
    "test_cwddep.py": "import sys\ntry:\n    open('data_for_cwddep.txt').read()\nexcept OSError:\n    print('FAILED: no data file'); sys.exit(1)\nprint('ALL OK')\n",
    "data_for_cwddep.txt": "x\n",
    "test_needs_args.py": "import sys\nsess = sys.argv[1]\nprint(sess)\n",
    # v5 (2026-12-08 10:23): passes, but writes into its OWN folder even when started elsewhere (like the old
    # cl1 test_draw_wire / test_vtx_format_tester, which left test_out\ folders in the source tree)
    "test_litter.py": "import os\nd = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'litter_out', 'run_%d' % os.getpid())\n"
                      "os.makedirs(d)\nprint('ALL OK')\n",
}


class TestHubAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.mkdtemp(prefix="hub_audit_test_")
        cls.src = os.path.join(cls.td, "tools"); os.makedirs(cls.src)
        for n, body in CASES.items():
            with open(os.path.join(cls.src, n), "w", encoding="utf-8") as f:
                f.write(body)
        cls.log = os.path.join(cls.td, "runs.jsonl")
        paths = A.discover([cls.src])
        cls.res = A.run_all(paths, workers=4, repeat=2, timeout=3, log=lambda e: A.log_run(e, cls.log))
        cls.by = {os.path.basename(r["test"]): r for r in cls.res["rows"]}

    def v(self, name):
        return self.by[name]["verdict"]

    def test_scratch_is_outside_the_projects(self):
        # run 20261208_100734: scratch under sfauto made the AutoConverter's protected-folder guard fire -> 4 false failures
        self.assertFalse(os.path.normcase(A.SCRATCH_ROOT).startswith(os.path.normcase(A.SUITE)))
        self.assertTrue(os.path.normcase(self.res["scratch"]).startswith(os.path.normcase(A.SCRATCH_ROOT)))

    def test_discovery(self):
        self.assertEqual(sorted(self.by), sorted(n for n in CASES if n.startswith("test_")))

    def test_v2_cases(self):
        self.assertEqual(self.v("test_logged_tb.py"), "pass")                  # was FALSE PASS (handled error logged)
        self.assertIn("logged by the code under test", self.by["test_logged_tb.py"]["runs"][0].get("note", ""))
        self.assertEqual(self.v("test_stampdir.py"), "pass")
        self.assertTrue(self.by["test_stampdir.py"]["deterministic"])          # was "not deterministic" (stamp_pid folder)
        self.assertEqual(self.v("test_cwddep.py"), "NOT HERMETIC")             # fails in an empty folder, passes in its own
        self.assertEqual(self.by["test_cwddep.py"]["in_place"]["verdict"], "pass")
        self.assertEqual(self.v("test_needs_args.py"), "NOT A TEST")
        self.assertNotIn("in_place", self.by["test_needs_args.py"])
        self.assertNotIn("in_place", self.by["test_good.py"])                  # a passing test is not run a third time

    def test_leak_check_names_the_test(self):
        r = self.by["test_litter.py"]
        self.assertEqual(r["verdict"], "LEAVES FILES"); self.assertEqual(r["verdict_before_leak_check"], "pass")
        self.assertTrue(any(x.startswith("litter_out") for x in r["left_files"]), r["left_files"])
        self.assertIn("flag.txt", self.by["test_flaky.py"].get("left_files", []))      # appends to a file next to itself
        for n in ("test_good.py", "test_script_ok.py", "test_tempdel.py", "test_cwddep.py"):
            self.assertNotIn("left_files", self.by[n], n)                               # no false accusation
        st = self.res["source_tree"]
        self.assertEqual(st["folders_changed"], 1); self.assertEqual(st["tests_named"], 2); self.assertEqual(st["unexplained"], {})
        md = A.table_md(self.res, [])
        self.assertIn("leaves 1 file(s) in its folder: litter_out", md); self.assertIn("tests named by the one-at-a-time re-run: 2", md)

    def test_changes(self):
        b = {"D": {"a.txt": (1, 5), "sub": None, "same.txt": (3, 3)}}
        a = {"D": {"a.txt": (2, 5), "sub": None, "same.txt": (3, 3), "new": None}, "E": {}}
        self.assertEqual(A.changes(b, a), {"D": ["a.txt", "new"]})

    def test_copy_of_passing_test(self):
        rows = [{"test": os.path.join(self.src, "test_good.py"), "verdict": "pass"},
                {"test": os.path.join(self.td, "bundle", "test_good.py"), "verdict": "fail"},
                {"test": os.path.join(self.td, "bundle", "test_script_ok.py"), "verdict": "fail"}]
        os.makedirs(os.path.join(self.td, "bundle"), exist_ok=True)
        for p, body in ((rows[1]["test"], CASES["test_good.py"]),                          # byte-identical copy
                        (rows[2]["test"], "print('older')\n")):                            # same name as nothing passing here
            with open(p, "w", encoding="utf-8") as f:
                f.write(body)
        A.mark_copies(rows)
        self.assertEqual(rows[1]["verdict"], "COPY (canonical passes)"); self.assertEqual(rows[1]["verdict_before_copy_check"], "fail")
        self.assertEqual(rows[2]["verdict"], "fail")                                       # no passing test of that name in rows

    def test_pass_cases(self):
        self.assertEqual(self.v("test_good.py"), "pass")
        self.assertIn("unittest: 1 tests OK", self.by["test_good.py"]["runs"][0]["proof"])
        self.assertEqual(self.v("test_script_ok.py"), "pass"); self.assertEqual(self.by["test_script_ok.py"]["runs"][0]["checks"], 2)
        self.assertTrue(self.by["test_good.py"]["deterministic"])
        self.assertEqual(self.v("test_tempdel.py"), "pass")                 # deleting its own temp folder is allowed

    def test_false_results_are_caught(self):
        self.assertEqual(self.v("test_falsepass.py"), "FALSE PASS")          # false positive of a naive "exit 0 = ok"
        self.assertEqual(self.v("test_traceback_exit0.py"), "FALSE PASS")
        self.assertEqual(self.v("test_weak.py"), "WEAK")
        self.assertEqual(self.v("test_bad.py"), "fail")
        self.assertEqual(self.v("test_slow.py"), "timeout")
        self.assertTrue(self.v("test_flaky.py").startswith("FLAKY") or self.v("test_flaky.py") == "pass")

    def test_each_run_has_its_own_scratch(self):
        # the flaky case writes a file next to ITSELF (the tools folder), so run 2 sees run 1's file -> FLAKY
        self.assertTrue(self.v("test_flaky.py").startswith("FLAKY"), self.v("test_flaky.py"))

    def test_unsafe_tests_are_not_run(self):
        for n in ("test_kills.py", "test_deletes.py", "test_game.py", "test_lock.py"):
            self.assertEqual(self.v(n), "NOT RUN", n); self.assertTrue(self.by[n]["not_run_because"], n); self.assertEqual(self.by[n]["runs"], [])

    def test_log_and_numbers(self):
        with open(self.log, encoding="utf-8") as f:
            lines = [json.loads(l) for l in f]
        ran = [r for r in self.res["rows"] if r["verdict"] != "NOT RUN"]
        self.assertEqual(len([l for l in lines if l["run"] in (1, 2)]), 2 * len(ran))      # one line per run
        self.assertEqual(len([l for l in lines if l["run"] == "in_place"]), len([r for r in ran if "in_place" in r]))
        self.assertTrue(all({"time", "test", "cmd", "exit", "secs", "verdict"} <= set(l) for l in lines))
        self.assertGreater(self.res["wall_s"], 0); self.assertGreaterEqual(self.res["sum_of_test_s"], self.res["wall_s"] * 0.5)
        self.assertEqual(sum(self.res["verdicts"].values()), len([n for n in CASES if n.startswith("test_")]))

    def test_normalize_masks_times(self):
        a = A.normalize("Ran 3 tests in 1.234s\nC:\\Users\\x\\AppData\\Local\\Temp\\abc123\\f.txt at 09:41:02")
        b = A.normalize("Ran 3 tests in 9.876s\nC:\\Users\\x\\AppData\\Local\\Temp\\zzz999\\f.txt at 10:00:59")
        self.assertEqual(a, b)

    def test_tool_rows_and_table(self):
        inv = os.path.join(self.td, "inv.json")
        tools = [{"path": os.path.join(self.src, "good.py"), "verification": {"level": "help-ran"}, "area": "x", "kind": "py"},
                 {"path": os.path.join(self.src, "falsepass.py"), "verification": {"level": "syntax-only"}},
                 {"path": os.path.join(self.src, "lonely.py"), "verification": {"level": "help-ran"}}]
        with open(inv, "w", encoding="utf-8") as f:
            json.dump({"tools": tools}, f)
        rows = {os.path.basename(r["tool"]): r for r in A.tool_rows(self.res, inv)}
        self.assertTrue(rows["good.py"]["works"].startswith("yes"))
        self.assertIn("prints failures", rows["falsepass.py"]["problem"])
        self.assertEqual(rows["lonely.py"]["works"], "starts (--help only)"); self.assertIn("no self-test", rows["lonely.py"]["problem"])
        # a package module whose test lives in <parent>\tests\ (like saud\autoconv.py -> tests\test_autoconv.py)
        pk = os.path.join(self.td, "pkgroot"); os.makedirs(os.path.join(pk, "saud"), exist_ok=True); os.makedirs(os.path.join(pk, "tests"), exist_ok=True)
        fake = {"made": "x", "rows": [{"test": os.path.join(pk, "tests", "test_autoconv.py"), "verdict": "pass", "deterministic": True}]}
        with open(inv, "w", encoding="utf-8") as f:
            json.dump({"tools": [{"path": os.path.join(pk, "saud", "autoconv.py"), "verification": {"level": "syntax-only"}}]}, f)
        self.assertTrue(A.tool_rows(fake, inv)[0]["works"].startswith("yes"))
        md = A.table_md(self.res, list(rows.values()))
        self.assertIn("| tool | works | test | problem | fix |", md); self.assertIn("FALSE PASS", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
