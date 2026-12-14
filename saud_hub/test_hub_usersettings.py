# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for hub_usersettings (settings_clean side copy). Temp dirs and fake files only; never real game files."""
import hashlib, json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_usersettings as US  # noqa: E402


def _tree_hash(root):
    h = hashlib.sha256()
    if os.path.isfile(root):
        with open(root, "rb") as fh:
            h.update(fh.read()); return h.hexdigest()
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for f in sorted(fn):
            p = os.path.join(dp, f)
            h.update(os.path.relpath(p, root).encode())
            with open(p, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="us_test_")
        self.cfg = os.path.join(self.t, "hub_user_settings.json")

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def test_defaults(self):
        d = US.load(self.cfg)
        self.assertTrue(d["backup_before_convert"])
        self.assertEqual(d["game_folder"], "")
        self.assertEqual(d["recent"], [])

    def test_persist_backup_toggle_and_folder(self):
        out = os.path.join(self.t, "out"); os.makedirs(out)
        US.update(backup_before_convert=False, game_folder=out, path=self.cfg)
        with open(self.cfg, encoding="utf-8") as fh: d = json.load(fh)
        self.assertFalse(d["backup_before_convert"]); self.assertEqual(d["game_folder"], os.path.normpath(out))
        US.update(backup_before_convert=True, path=self.cfg)
        self.assertEqual(US.load(self.cfg)["game_folder"], os.path.normpath(out))
        with self.assertRaises(ValueError):
            US.update(game_folder=os.path.join(self.t, "missing"), path=self.cfg)
        US.update(game_folder="", path=self.cfg)
        self.assertEqual(US.load(self.cfg)["game_folder"], "")

    def test_recent_max5_newest_first_dedup(self):
        for i in range(7):
            US.remember("G%d" % i, "Game %d" % i, "G%d" % i, path=self.cfg)
        r = [x["id"] for x in US.load(self.cfg)["recent"]]
        self.assertEqual(r, ["G6", "G5", "G4", "G3", "G2"])
        US.remember("g4", "Game 4", "G4", path=self.cfg)
        r = [x["id"].upper() for x in US.load(self.cfg)["recent"]]
        self.assertEqual(r, ["G4", "G6", "G5", "G3", "G2"])

    def _fake_game(self):
        g = os.path.join(self.t, "FAKEGAME", "PS3_GAME")
        os.makedirs(os.path.join(g, "USRDIR"))
        open(os.path.join(g, "PARAM.SFO"), "wb").write(b"\x00PSF fake")
        open(os.path.join(g, "USRDIR", "EBOOT.BIN"), "wb").write(b"fake eboot" * 100)
        return os.path.join(self.t, "FAKEGAME")

    def test_backup_folder_copies_and_keeps_original(self):
        src = self._fake_game(); before = _tree_hash(src)
        br = os.path.join(self.t, "hub_backups")
        dst = US.backup_source(src, "TEST00001", br)
        self.assertTrue(os.path.isdir(dst)); self.assertTrue(os.path.basename(dst).startswith("TEST00001_"))
        self.assertEqual(_tree_hash(dst), before)
        self.assertEqual(_tree_hash(src), before)
        self.assertTrue(os.path.isdir(src))
        dst2 = US.backup_source(src, "TEST00001", br)
        self.assertNotEqual(dst, dst2)

    def test_backup_file_iso(self):
        iso = os.path.join(self.t, "fake.iso"); open(iso, "wb").write(b"fake iso" * 50)
        before = _tree_hash(iso)
        dst = US.backup_source(iso, "TEST00002", os.path.join(self.t, "bk"))
        self.assertEqual(_tree_hash(os.path.join(dst, "fake.iso")), before)
        self.assertEqual(_tree_hash(iso), before)

    def test_before_convert_on_off_and_folder_env(self):
        import hub_core as HC
        src = self._fake_game(); before = _tree_hash(src)
        br = os.path.join(self.t, "hub_backups")
        out = os.path.join(self.t, "converted"); os.makedirs(out)
        game = {"key": "TEST00003", "title_id": "TEST00003", "title": "Fake", "source_path": src}
        seen = {}
        def fake_launch(g, hc):
            seen["env"] = os.environ.get("SAUD_HUB_GAME_FOLDER")
            return {"ok": True, "tip": "fake"}
        orig = HC.autoconverter_game_path
        HC.autoconverter_game_path = lambda g, c=None: (g or {}).get("source_path", "")
        try:
            US.update(game_folder=out, path=self.cfg)
            r = US.before_convert(game, {}, fake_launch, path=self.cfg, backup_root=br)
            self.assertTrue(r["backup"] and os.path.isdir(r["backup"]))
            self.assertEqual(seen["env"], os.path.normpath(out))
            self.assertIsNone(os.environ.get("SAUD_HUB_GAME_FOLDER"))
            US.update(backup_before_convert=False, path=self.cfg)
            n = len(os.listdir(br))
            r = US.before_convert(game, {}, fake_launch, path=self.cfg, backup_root=br)
            self.assertEqual(r["backup"], ""); self.assertEqual(len(os.listdir(br)), n)
            self.assertEqual(_tree_hash(src), before)
            self.assertEqual(US.load(self.cfg)["recent"][0]["id"], "TEST00003")
        finally:
            HC.autoconverter_game_path = orig


if __name__ == "__main__":
    unittest.main()
