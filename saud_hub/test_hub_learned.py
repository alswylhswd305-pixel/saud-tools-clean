# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""test_hub_learned.py -- known cases for hub_learned.py: invented fix memory, invented sources and invented exe-like files in
a temp folder (nothing is run, no game, nothing outside the temp folder is written).
python test_hub_learned.py   or   python -m unittest test_hub_learned"""
import hashlib, json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_learned as L  # noqa: E402


def _e(text, f, line, kind="fix", head="h", games=()):
    return {"symptoms": ["SPU / SPURS / jobs"], "kind": kind, "text": text, "heading": head, "file": f, "line": line, "games": list(games)}


FM = {"ver": "fixmem-1", "built": "2000-01-01 00:00", "sources": ["a.md", "b.md", "c.md"], "entries": [
    _e("[saud-foo] SPURS job .bss overlap wiped the input; fix moves buffers. Kill switch SAUD_FOO_OFF=1", r"C:\x\a.md", 10, head="s1", games=["ABCD12345"]),
    _e("[saud-foo] root cause: bss overlap again on another job", r"C:\x\b.md", 20, kind="cause", head="s2"),
    _e("[saud-foo] failed approach: raising the stack did not help", r"C:\x\c.md", 30, kind="failed", head="s3"),
    _e("[saud-foo] listed in the tool catalog (not work)", r"C:\x\TOOLS_INDEX.md", 5, kind="fix", head="cat"),
    _e("[saud-bar] the demo exe was older than the fix (stale build)", r"C:\x\a.md", 40, head="s4"),
    _e("note about frame pacing and fps", r"C:\x\a.md", 50, kind="note", head="s5"),
]}


def _rb(p):
    with open(p, "rb") as f:
        return f.read()


def _exe(path, markers, mtime, pad=b"\0" * 64):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"MZ" + pad + b"\0".join(m.encode() for m in markers) + pad)
    os.utime(path, (mtime, mtime))


class T(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.d = self.td.name
        self.fm = os.path.join(self.d, "fix_memory.json")
        with open(self.fm, "w", encoding="utf-8") as fh:
            json.dump(FM, fh)
        root = os.path.join(self.d, "games")
        _exe(os.path.join(root, "ABCD12345", "build", "game_ABCD12345.exe"), ["SAUD_FOO_OFF", "SAUD_BAR_OFF"], 2000000000)
        _exe(os.path.join(root, "ABCD12345", "demo", "game_ABCD12345.exe"), ["SAUD_BAR_OFF"], 1900000000)
        _exe(os.path.join(root, "ABCD12345", "build_kept", "game_ABCD12345_before_1.exe"), ["SAUD_BAR_OFF"], 1800000000)
        _exe(os.path.join(root, "WXYZ54321", "build", "game_WXYZ54321.exe"), ["SAUD_BAR_OFF"], 2000000000)
        src = os.path.join(self.d, "src")
        os.makedirs(src)
        with open(os.path.join(src, "fix.c"), "w") as fh:
            fh.write('int off(void){ return getenv("SAUD_FOO_OFF") != 0; }\n'
                     'int off2(void){ return getenv("SAUD_BAR_OFF") != 0; }\n')
        os.utime(os.path.join(src, "fix.c"), (1950000000, 1950000000))
        self.root, self.src = root, src

    def tearDown(self):
        self.td.cleanup()

    def test_patterns_counts(self):
        a = L.run_patterns(self.fm, os.path.join(self.d, "out"))
        p = {x["id"]: x for x in a["problems"]}
        self.assertEqual(p["[saud-foo]"]["entries"], 4)
        self.assertEqual(p["[saud-foo]"]["worked_times"], 3)            # the TOOLS_INDEX row does not count as work
        self.assertTrue(p["[saud-foo]"]["status"].startswith("worked 3+"))
        self.assertEqual(p["[saud-bar]"]["worked_times"], 1)
        self.assertIn("[saud-foo]", a["recurring_problems"]); self.assertNotIn("[saud-bar]", a["recurring_problems"])
        f = {x["id"]: x for x in a["patterns"]}
        self.assertEqual(f["spurs_job_bss_overlap"]["worked_times"], 2)
        self.assertEqual(f["stale_exe_build"]["worked_times"], 1)
        self.assertEqual(f["frame_pacing"]["work_entries"], 0)          # a note is not work
        self.assertTrue(os.path.exists(os.path.join(self.d, "out", "KNOWN_PATTERNS.md")))

    def test_match_third_time_rule(self):
        r = L.match("SPURS job input wiped again, [saud-foo] suspect", self.fm)
        self.assertTrue(r["verdict"].startswith("ALREADY WORKED 2+ TIMES"), r["verdict"])
        self.assertIn("[saud-foo]", r["verdict"])
        r3 = L.match("the SPURS job input got wiped by an overlap", self.fm)    # no tag named: found by its words
        self.assertTrue(r3["verdict"].startswith("ALREADY WORKED 2+ TIMES"), r3["verdict"])
        self.assertEqual(r3["problems"][0]["id"], "[saud-foo]")
        r2 = L.match("completely unrelated purple elephant", self.fm)
        self.assertTrue(r2["verdict"].startswith("NEW"), r2["verdict"])

    def test_stale_detector(self):
        mk = L.harvest_markers([self.src], fixlib_switches={})
        self.assertEqual(sorted(mk), ["SAUD_BAR_OFF", "SAUD_FOO_OFF"])
        s = L.stale([self.root], 0, mk, os.path.join(self.d, "out"), fm=L.load_fixmem(self.fm))
        self.assertEqual(s["exes_scanned"], 4)
        self.assertEqual(L.known_fix_switches(mk, L.load_fixmem(self.fm)), ["SAUD_FOO_OFF"])   # only FOO has a fix note
        miss = [f for f in s["findings"] if f["kind"] == "missing_fix"]
        self.assertEqual(len(miss), 1)
        self.assertTrue(miss[0]["exe"].endswith(os.path.join("demo", "game_ABCD12345.exe")))
        self.assertEqual(miss[0]["missing"], ["SAUD_FOO_OFF"])
        self.assertEqual(miss[0]["built_before_fix_source"], ["SAUD_FOO_OFF"])
        self.assertEqual(miss[0]["missing_known_fixes"], ["SAUD_FOO_OFF"])   # exe 1.9e9 < source 1.95e9
        self.assertFalse(any("build_kept" in f["exe"] for f in s["findings"]))    # kept backups are never flagged
        self.assertEqual(s["summary"]["newest_lacks"], 0)
        p = L.abplan(mk, s, L.load_fixmem(self.fm), os.path.join(self.d, "out"))
        sw = {x["switch"]: x for x in p["plan"]}
        self.assertTrue(sw["SAUD_FOO_OFF"]["testable"]); self.assertEqual(sw["SAUD_FOO_OFF"]["exes_with_fix"], 1)
        self.assertEqual(sw["SAUD_BAR_OFF"]["exes_with_fix"], 3)

    def test_repeatable(self):
        """two runs on the same inputs give byte-identical outputs (scan cache on the second run)"""
        mk = L.harvest_markers([self.src], fixlib_switches={})
        digests = []
        for i in range(2):
            o = os.path.join(self.d, "out")
            L.run_patterns(self.fm, o); s = L.stale([self.root], 0, mk, o, fm=L.load_fixmem(self.fm)); L.abplan(mk, s, L.load_fixmem(self.fm), o)
            digests.append({n: hashlib.sha256(_rb(os.path.join(o, n))).hexdigest()
                            for n in ("known_patterns.json", "KNOWN_PATTERNS.md", "stale_builds.json", "STALE_BUILDS.md", "fix_ab_plan.json")})
        self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
