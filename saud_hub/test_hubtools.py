# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the Tools side of SAUD Hub: permission levels, manifest auto-discovery, refusals, pipeline guard, manifest writer, fix memory.
Run: python test_hubtools.py   (uses temp folders only; starts no game, touches no real tool)"""
import json, os, sys, tempfile, types, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_levels as HL  # noqa: E402
import hub_memory as MEM  # noqa: E402
import hub_pipeline as PIPE  # noqa: E402
import hub_toolbox as TB  # noqa: E402
import hub_toolmanifest as TM  # noqa: E402


def mk(tmp, name, **kw):
    """a tool file + its manifest in tmp"""
    open(os.path.join(tmp, name + ".py"), "w").write("print('x')\n")
    man = {"schema": "saud_tool/1", "name": name, "area": "Diagnose", "purpose": "reads logs and reports", "file": name + ".py", "games": ["*"],
           "starts_game": False, "verified": True, "level": "help-ran", "verification": {"date": "2026-12-08"}}
    man.update(kw)
    json.dump(man, open(os.path.join(tmp, name + ".saud_tool.json"), "w"))
    return man


class Env(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        t = self.td.name
        self.R, self.UR, self.CODEX = t, os.path.join(t, "UR"), os.path.join(t, "codex")
        for d in (self.UR, self.CODEX, os.path.join(t, "cache")):
            os.makedirs(d)
        self.hc = types.SimpleNamespace(R=t, UR=self.UR, CODEX=self.CODEX)
        self.c = {"cache": os.path.join(t, "cache")}
        self.rl = [(t, 3)]

    def tearDown(self):
        self.td.cleanup()


class T1Levels(unittest.TestCase):
    def test_table(self):
        t = HL.levels_table()
        self.assertEqual([x["state"] for x in t], ["allowed", "allowed", "later", "later", "locked"])
        self.assertEqual(HL.ALLOWED_MAX, 2)
        self.assertTrue(all("needs Saud's explicit approval" in x["word"] for x in t if x["level"] == 5))

    def test_declared_and_floors(self):
        self.assertTrue(HL.check({"name": "a", "perm_level": 1})["ok"])
        self.assertTrue(HL.check({"name": "a", "perm_level": 2})["ok"])
        for lv, st in ((3, "later"), (4, "later"), (5, "locked")):
            r = HL.check({"name": "a", "perm_level": lv})
            self.assertFalse(r["ok"]); self.assertEqual(r["state"], st); self.assertIn("REFUSED", r["reason"])
        r = HL.check({"name": "a", "perm_level": 1, "starts_game": True})      # an author cannot declare a game launcher as level 1
        self.assertEqual(r["level"], 3); self.assertFalse(r["ok"])
        r = HL.check({"name": "apply_fix_to_exe", "perm_level": 2})
        self.assertEqual(r["level"], 5)

    def test_inferred(self):
        self.assertEqual(HL.level_of({"name": "scan_games", "area": "Diagnose", "purpose": "list games"})["level"], 1)
        self.assertEqual(HL.level_of({"name": "x", "area": "Diagnose", "purpose": "read log"})["level"], 2)
        self.assertEqual(HL.level_of({"name": "sf_sampler", "area": "Diagnose", "purpose": "no-install sampling CPU profiler"})["level"], 2)
        self.assertEqual(HL.level_of({"name": "annotate", "area": "Compare", "purpose": "Red-box annotation (no installs)."})["level"], 2)
        self.assertEqual(HL.level_of({"name": "toolchain", "area": "Diagnose", "purpose": "toolchain detection (restore / reproducibility check)"})["level"], 2)
        self.assertEqual(HL.level_of({"name": "run_x", "area": "Auto Test", "starts_game": True})["level"], 4)
        self.assertEqual(HL.level_of({"name": "x", "area": "Build"})["level"], 3)
        self.assertEqual(HL.level_of({"name": "restore_build", "area": "Recovery"})["level"], 5)
        self.assertEqual(HL.level_of({"name": "x", "perm_level": 5, "perm_level_by": "inferred", "area": "Diagnose"})["by"], "inferred")

    def test_overrides_only_raise(self):
        old_p = HL.OVERRIDES_PATH
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "hub_level_overrides.json")
            try:
                HL.OVERRIDES_PATH = p
                HL._OV.clear()
                json.dump({"zz_tool": {"level": 3, "reason": "t"}, "zz_low": {"level": 1, "reason": "t"}}, open(p, "w"))
                self.assertEqual(HL.check({"name": "zz_tool", "perm_level": 2})["level"], 3)
                self.assertEqual(HL.check({"name": "zz_low", "perm_level": 4})["level"], 4)       # never lowers
            finally:
                HL.OVERRIDES_PATH = old_p
                HL._OV.clear()

    def test_no_switch(self):
        os.environ["SAUD_HUB_ALLOW_LEVEL"] = "5"
        self.assertEqual(HL.ALLOWED_MAX, 2)
        self.assertFalse(HL.check({"name": "a", "perm_level": 5})["ok"])
        del os.environ["SAUD_HUB_ALLOW_LEVEL"]

    def test_attach(self):
        hc = types.SimpleNamespace()
        HL.attach(hc)
        self.assertFalse(hc.check_tool_level({"name": "a", "perm_level": 3})["ok"])
        with self.assertRaises(hc.LevelRefused):
            hc.require_tool_level({"name": "a", "perm_level": 3})
        self.assertEqual(len(hc.PERMISSION_LEVELS()), 5)


class T2Toolbox(Env):
    def test_autodiscovery_and_levels(self):
        mk(self.R, "t_one", perm_level=2)
        d = TB.discover(self.c, self.hc, True, self.rl)
        self.assertEqual([t["name"] for t in d["tools"]], ["t_one"])
        sub = os.path.join(self.R, "newtool"); os.makedirs(sub)
        mk(sub, "t_new", perm_level=1, area="Memory")                          # a new manifest appears without any edit
        d = TB.discover(self.c, self.hc, True, self.rl)
        self.assertEqual(sorted(t["name"] for t in d["tools"]), ["t_new", "t_one"])
        self.assertTrue(all(t["exists"] for t in d["tools"]))
        tb = TB.toolbox_for({"title_id": "X"}, self.c, self.hc, False, self.rl)
        self.assertEqual(tb["allowed_max"], 2); self.assertEqual(len(tb["levels"]), 5)
        mem = [a for a in tb["areas"] if a["area"] == "Memory"][0]
        self.assertEqual(mem["count"], 1); self.assertTrue(mem["tools"][0]["perm"]["ok"])
        self.assertTrue([a for a in tb["areas"] if a["area"] == "Recovery"][0]["missing"])    # an area with no tool says so

    def test_per_game_filter(self):
        mk(self.R, "only_rc", games=["BCES00301"])
        mk(self.R, "any", games=["*"])
        tb = TB.toolbox_for({"title_id": "BLUS30471"}, self.c, self.hc, True, self.rl)
        self.assertEqual(tb["total"], 1)

    def test_function_intelligence_style_manifest(self):
        """another worker's module only drops its manifest: it is registered, its own level is respected, its files are not touched"""
        sub = os.path.join(self.R, "func_intel"); os.makedirs(sub)
        mk(sub, "function_intelligence", perm_level=2, perm_level_by="author", area="Diagnose", generated_by="its-author")
        before = os.path.getmtime(os.path.join(sub, "function_intelligence.py"))
        d = TB.discover(self.c, self.hc, True, self.rl)
        self.assertEqual(d["tools"][0]["perm"]["by"], "author"); self.assertTrue(d["tools"][0]["perm"]["ok"])
        self.assertEqual(before, os.path.getmtime(os.path.join(sub, "function_intelligence.py")))

    def test_launch_refused_above_level(self):
        started = []
        mk(self.R, "mon", perm_level=2); mk(self.R, "backup_hub", perm_level=5)
        TB.LAUNCHABLE["mon"] = "test"; TB.LAUNCHABLE["backup_hub"] = "test"
        try:
            ids = {t["name"]: t["id"] for t in TB.discover(self.c, self.hc, True, self.rl)["tools"]}
            TB.launch(ids["mon"], self.c, self.hc, popen=lambda *a, **k: started.append(a), root_list=self.rl)
            self.assertEqual(len(started), 1)
            with self.assertRaises(HL.LevelRefused):
                TB.launch(ids["backup_hub"], self.c, self.hc, popen=lambda *a, **k: started.append(a), root_list=self.rl)
            self.assertEqual(len(started), 1)                                  # nothing was started for the refused tool
        finally:
            TB.LAUNCHABLE.pop("mon", None); TB.LAUNCHABLE.pop("backup_hub", None)

    def test_game_starter_never_launched(self):
        mk(self.R, "play", starts_game=True, perm_level=2)                       # not on the GUI allow-list, and above level 2 by the floor
        tid = TB.discover(self.c, self.hc, True, self.rl)["tools"][0]["id"]
        with self.assertRaises(HL.LevelRefused):
            TB.launch(tid, self.c, self.hc, popen=lambda *a, **k: self.fail("started"), root_list=self.rl)


class T3Pipeline(Env):
    def _run(self, tool_level):
        mk(self.R, "sbr_find_missing", perm_level=tool_level)
        open(os.path.join(self.R, "sbr_find_missing.py"), "w").write(
            "import sys,json\nopen(sys.argv[sys.argv.index('--json')+1],'w').write('{}')\nprint('missing pieces reported: 0')\n")
        boot = os.path.join(self.R, "boot.log"); open(boot, "w").write("x\n")
        return PIPE.diagnose(self.c, self.hc, [boot], "", "", "", "", "T", "tag", out_root=os.path.join(self.R, "diag"), root_list=self.rl)

    def test_level2_tool_runs(self):
        rep = self._run(2)
        st = {s["step"]: s["status"] for s in rep["steps"]}
        self.assertEqual(st["3 missing pieces"], "ok")
        self.assertTrue(os.path.isfile(rep["report_md"])); self.assertTrue(rep["read_only"])

    def test_level3_tool_refused_not_run(self):
        rep = self._run(3)
        s = [x for x in rep["steps"] if x["step"] == "3 missing pieces"]
        self.assertEqual(len(s), 1); self.assertEqual(s[0]["status"], "refused"); self.assertIn("LATER", s[0]["summary"])
        self.assertFalse(os.path.isfile(os.path.join(os.path.dirname(rep["report_md"]), "sbr_find_missing.json")))   # the tool never ran

    def test_level4_tool_refused_not_run(self):
        rep = self._run(4)
        s = [x for x in rep["steps"] if x["step"] == "3 missing pieces"]
        self.assertEqual(len(s), 1); self.assertEqual(s[0]["status"], "refused"); self.assertIn("LATER", s[0]["summary"])
        self.assertFalse(os.path.isfile(os.path.join(os.path.dirname(rep["report_md"]), "sbr_find_missing.json")))   # the tool never ran


class T4Manifest(Env):
    def _row(self, name):
        p = os.path.join(self.R, name + ".py")
        open(p, "w").write("print(1)\n")
        return {"rel": name + ".py", "path": p}

    def test_writer_keeps_author_manifest(self):
        row = self._row("mytool")
        man = {"name": "mytool", "perm_level": 2, "generated_by": "hub_toolmanifest"}
        self.assertEqual(TM.write_manifest(row, man), "written")
        out = os.path.join(self.R, "mytool.saud_tool.json")
        j = json.load(open(out)); j["perm_level_by"] = "author"; j["schema"] = "saud_tool/1"; json.dump(j, open(out, "w"))
        self.assertIn("kept", TM.write_manifest(row, dict(man, perm_level=5)))
        self.assertEqual(json.load(open(out))["perm_level"], 2)

    def test_writer_keeps_foreign_manifest(self):
        row = self._row("other")
        json.dump({"schema": "saud_tool/1", "name": "other", "generated_by": "function-intelligence"}, open(os.path.join(self.R, "other.saud_tool.json"), "w"))
        self.assertIn("kept", TM.write_manifest(row, {"name": "other"}))
        json.dump({"schema": "something/else"}, open(os.path.join(self.R, "other.saud_tool.json"), "w"))
        self.assertIn("kept", TM.write_manifest(row, {"name": "other"}))

    def test_manifest_has_level(self):
        row = {"rel": "scan_x.py", "path": "x", "section": "Diagnose", "purpose": "list things", "run": "python scan_x.py", "inputs": "-", "games": "", "author": ""}
        cls = {"area": "Diagnose", "games": ["*"], "starts_game": False, "ext": "py"}
        m = TM.manifest_for(row, cls, {"verified": True, "level": "help-ran", "how": "h", "detail": "", "usage": ""}, self.R)
        self.assertEqual(m["perm_level"], 1); self.assertEqual(m["perm_level_by"], "inferred"); self.assertEqual(m["generated_by"], "hub_toolmanifest")


class T5Memory(Env):
    def test_ask(self):
        os.makedirs(os.path.join(self.UR, "docs"))
        open(os.path.join(self.UR, "docs", "LESSONS.md"), "w", encoding="utf-8").write(
            "# Lessons\n\n- Fix: the freeze came from a condition variable hand-off; switching it off removed the hang (BCES00301).\n- Audio crackle came from the mixer rate.\n")
        MEM.build(self.hc, self.c["cache"], log=lambda *a: None)
        r = MEM.ask("game freezes", self.hc, self.c["cache"], "BCES00301", 3)
        self.assertGreaterEqual(r["matches"], 1)
        self.assertIn("freeze", r["results"][0]["text"].lower())
        self.assertIn("LESSONS.md", r["results"][0]["source"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
