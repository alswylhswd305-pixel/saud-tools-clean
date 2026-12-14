# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the [generic] game registry (hub_core): registry vs legacy keys give the same games, title overrides,
xgame reference, default game, Add PS3 game (folder / PARAM.SFO / PKG / converter output), profile templates, and
funcmap's auto-detected PLAY bat. Invented data in a temp folder only; no game, nothing outside the temp folder."""
import json, os, shutil, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_core as HC  # noqa: E402

TMP = tempfile.mkdtemp(prefix="saud_registry_test_")


def sfo(tid, title, cat="DG"):
    keys = [("CATEGORY", cat), ("TITLE", title), ("TITLE_ID", tid)]
    kt = b""; dt = b""; idx = b""
    for k, v in keys:
        vb = v.encode() + b"\0"
        idx += struct.pack("<HHIII", len(kt), 0x0204, len(vb), len(vb), len(dt))
        kt += k.encode() + b"\0"; dt += vb
    kto = 20 + len(idx); dto = kto + len(kt)
    return b"\x00PSF" + struct.pack("<IIII", 0x101, kto, dto, len(keys)) + idx + kt + dt


def ws(root, tid, layout="project"):
    os.makedirs(os.path.join(root, "out"), exist_ok=True)
    os.makedirs(os.path.join(root, layout, "recompiled"), exist_ok=True)
    with open(os.path.join(root, "out", "EBOOT.functions.json"), "w") as f:
        json.dump([], f)
    with open(os.path.join(root, "analysis.json"), "w") as f:
        json.dump({"title_id": tid, "title": "Game " + tid}, f)


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sf = os.path.join(TMP, "sf"); os.makedirs(os.path.join(cls.sf, "port", "recompiled"))
        cls.work = os.path.join(TMP, "work")
        ws(os.path.join(TMP, "work", "TEST00001"), "TEST00001")
        ws(os.path.join(TMP, "work", "par", "BCES00301"), "BCES00301")
        cls.base = {"strikeforce_root": cls.sf, "strikeforce_elf": "", "workspace_roots": [cls.work], "codex": TMP,
                    "cache": os.path.join(TMP, "cache"), "games_file": os.path.join(TMP, "games.json"),
                    "partswitch_dir": os.path.join(TMP, "ps"), "preflight_dir": os.path.join(TMP, "pf"),
                    "hidden_objects_dir": os.path.join(TMP, "ho")}
        for d in ("ps", "pf", "ho"):
            os.makedirs(os.path.join(TMP, d), exist_ok=True)
        with open(os.path.join(TMP, "pf", "TEST00001.json"), "w") as f:
            json.dump({"title_id": "TEST00001"}, f)

    def cfg(self, registry=None):
        c = dict(HC.cfg_paths()); c.update(self.base); c["registry_file"] = ""
        if registry is not None:
            p = os.path.join(TMP, "reg_%d.json" % id(registry)); c["registry_file"] = p
            with open(p, "w", encoding="utf-8") as f:
                json.dump(registry, f)
        return c

    def test_legacy_and_registry_same(self):
        c0 = self.cfg()
        legacy = HC.discover(c0)
        reg = HC._legacy_registry(c0)          # the same data written as a registry file
        c1 = self.cfg(reg)
        self.assertEqual(HC.load_registry(c1)["_source"], c1["registry_file"])
        self.assertEqual(legacy, HC.discover(c1))
        keys = [g["key"] for g in legacy]
        self.assertEqual(keys[0], "BLUS30471")
        sf = legacy[0]
        self.assertEqual(sf["sources"], os.path.join(self.sf, "port", "recompiled"))
        self.assertEqual(sf["evidence"], "fcg_default"); self.assertEqual(sf["xgame_ref"], "BLJM60313")

    def test_title_override_and_xgame(self):
        gs = HC.discover(self.cfg())
        r = next(g for g in gs if g["title_id"] == "BCES00301")
        self.assertEqual(r["run_dirs"][0], os.path.join(os.path.dirname(r["root"]), "cl1", "runs"))
        self.assertEqual(r["docs"], [os.path.join(TMP, "RATCHET_PROGRESS.md")])
        self.assertTrue(r["notes"]); self.assertEqual(r["xgame_ref"], "BLUS30471")
        t = next(g for g in gs if g["title_id"] == "TEST00001")
        self.assertEqual(t["xgame_ref"], "BLUS30471"); self.assertNotIn("evidence", t)

    def test_no_strikeforce_when_folder_missing(self):
        reg = HC._legacy_registry(self.cfg()); reg["games"][0]["root"] = os.path.join(TMP, "nosf")
        self.assertNotIn("BLUS30471", [g["key"] for g in HC.discover(self.cfg(reg))])

    def test_default_game(self):
        c = self.cfg(); gs = HC.discover(c)
        self.assertEqual(HC.default_game_key(c, gs), gs[0]["key"])
        HC.wj(os.path.join(c["cache"], "hub_state.json"), {"game": gs[1]["key"]})
        self.assertEqual(HC.default_game_key(c, gs), gs[1]["key"])
        HC.wj(os.path.join(c["cache"], "hub_state.json"), {"game": "GONE00000_abc"})
        self.assertEqual(HC.default_game_key(c, gs), gs[0]["key"])

    def test_evidence_per_game(self):
        c = self.cfg(); gs = HC.discover(c)
        for g in gs:
            cfg = HC.rj(HC.fcg_config(g, c))
            self.assertEqual("autolink_reports" in cfg, g.get("evidence") != "fcg_default", g["key"])

    def test_add_ps3_game_original_folder_sfo_pkg(self):
        reg = HC._legacy_registry(self.cfg()); c = self.cfg(reg)
        d = os.path.join(TMP, "orig", "MYGAME", "PS3_GAME"); os.makedirs(d)
        with open(os.path.join(d, "PARAM.SFO"), "wb") as f:
            f.write(sfo("BLUS99999", "My Test Game"))
        r = HC.add_ps3_game(os.path.dirname(d), c)
        self.assertEqual((r["status"], r["title_id"], r["title"], r["has_map"]), ("original", "BLUS99999", "My Test Game", False))
        HC.add_ps3_game(os.path.dirname(d), c)                      # twice -> recorded once
        o = HC.load_registry(c)["originals"]
        self.assertEqual(len([x for x in o if x["title_id"] == "BLUS99999"]), 1)
        self.assertEqual(HC.autoconverter_game_path({"title_id": "BLUS99999", "source_path": ""}, c), os.path.dirname(d))
        pkg = os.path.join(TMP, "orig", "game.pkg")
        with open(pkg, "wb") as f:
            f.write(b"\x7fPKG" + b"\0" * 0x2C + b"UP0001-NPUB77777_00-0000000000000000" + b"\0" * 0x40)
        r = HC.add_ps3_game(pkg, c)
        self.assertEqual((r["title_id"], r["kind"]), ("NPUB77777", "pkg"))
        with self.assertRaises(ValueError):
            HC.add_ps3_game(os.path.join(TMP, "orig"), c)            # no PARAM.SFO there
        self.assertTrue(os.path.exists(c["registry_file"]))

    def test_add_ps3_game_converter_output(self):
        reg = HC._legacy_registry(self.cfg()); c = self.cfg(reg)
        p = os.path.join(TMP, "elsewhere", "NEWG00001"); ws(p, "NEWG00001")
        r = HC.add_ps3_game(p, c)
        self.assertEqual((r["status"], r["has_map"]), ("converted", True))
        self.assertIn("NEWG00001", [g["title_id"] for g in HC.discover(c)])
        self.assertFalse(os.path.exists(c["games_file"]))          # registered in the registry, not the old list

    def test_profile_status_templates(self):
        c = self.cfg(); g = next(x for x in HC.discover(c) if x["title_id"] == "TEST00001")
        st = HC.profile_status(g, c)
        self.assertEqual(st["preflight"]["status"], "configured")
        self.assertEqual(st["partswitch"]["status"], "not configured")
        t = st["partswitch"]["template"]
        self.assertTrue(t.startswith(c["cache"]) and os.path.isfile(t))
        self.assertFalse(os.listdir(os.path.join(TMP, "ps")))      # nothing written into the profile folders
        with open(t, "w") as f:
            f.write("{\"mine\": 1}")
        HC.profile_status(g, c)
        self.assertEqual(HC.rj(t), {"mine": 1})                      # an existing template is never overwritten

    def test_funcmap_auto_bat(self):
        import hub_funcmap as FM
        root = os.path.join(TMP, "botw"); os.makedirs(root)
        exe = os.path.join(root, "SAUD_PS3_AUTO00001.exe"); open(exe, "wb").close()
        with open(os.path.join(root, "PLAY_AUTO00001_Live.bat"), "w") as f:
            f.write('"%~dp0SAUD_PS3_AUTO00001.exe" "%~dp0elf\\EBOOT.elf"\n')
        g = {"key": "AUTO00001", "title_id": "AUTO00001", "root": root}
        self.assertEqual(FM.stable_bat(g), "")
        self.assertEqual(os.path.basename(FM.auto_bat(g)), "PLAY_AUTO00001_Live.bat")
        self.assertEqual(os.path.basename(FM.parse_bat(FM.auto_bat(g))["exe"]), "SAUD_PS3_AUTO00001.exe")


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
