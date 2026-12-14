# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the SAUD Hub game picker: game_scanner.py (PARAM.SFO + ISO reading, depth limit, cache, merge with converter
data) and the picker endpoints of fcg_app.pyw. Invented games in a temp folder; no real game file is read or written.
python -m unittest test_gamescanner -v"""
import json, os, shutil, struct, sys, tempfile, threading, time, unittest, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import game_scanner as GS  # noqa: E402

TMP = None
ENV_OLD = None


def sfo(tid, title, cat="DG"):
    pairs = [(b"CATEGORY\0", cat.encode() + b"\0")] + ([(b"TITLE\0", title.encode("utf-8") + b"\0")] if title is not None else []) + \
            ([(b"TITLE_ID\0", tid.encode() + b"\0")] if tid else [])
    n = len(pairs); kt = 20 + 16 * n; ktab = b"".join(k for k, _ in pairs); dt = kt + len(ktab); dt += (4 - dt % 4) % 4
    hdr = b"\x00PSF" + struct.pack("<IIII", 0x101, kt, dt, n)
    ents, ko, do, data = b"", 0, 0, b""
    for k, v in pairs:
        ents += struct.pack("<HHIII", ko, 0x0204, len(v), 64, do); ko += len(k); data += v.ljust(64, b"\0"); do += 64
    b = hdr + ents + ktab
    return b + b"\0" * (dt - len(b)) + data


def put(path, data=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return path


def make_iso(path, sfo_bytes):
    """Tiny ISO9660: root dir -> PS3_GAME dir -> PARAM.SFO (sector size 2048)."""
    def rec(name, lba, ln, isdir):
        nm = name.encode(); r = 33 + len(nm); r += r % 2
        b = bytearray(r); b[0] = r; struct.pack_into("<I", b, 2, lba); struct.pack_into(">I", b, 6, lba)
        struct.pack_into("<I", b, 10, ln); struct.pack_into(">I", b, 14, ln); b[25] = 2 if isdir else 0; b[32] = len(nm); b[33:33 + len(nm)] = nm
        return bytes(b)
    img = bytearray(2048 * 24)
    pvd = bytearray(2048); pvd[0] = 1; pvd[1:6] = b"CD001"; pvd[156:156 + 34] = rec("\0", 20, 2048, True)[:34]
    img[0x8000:0x8000 + 2048] = pvd
    img[20 * 2048:20 * 2048 + 2048] = rec("PS3_GAME", 21, 2048, True).ljust(2048, b"\0")
    img[21 * 2048:21 * 2048 + 2048] = rec("PARAM.SFO;1", 22, len(sfo_bytes), False).ljust(2048, b"\0")
    img[22 * 2048:22 * 2048 + len(sfo_bytes)] = sfo_bytes
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(bytes(img))


def make_ws(root, tid, title):
    CPP = "void func_00010000(ppu_context* ctx) {\n    return;\n}\n"
    os.makedirs(os.path.join(root, "out")); os.makedirs(os.path.join(root, "project", "recompiled"))
    json.dump([{"start": "0x10000", "end": "0x10040"}], open(os.path.join(root, "out", "EBOOT.functions.json"), "w"))
    json.dump([], open(os.path.join(root, "out", "EBOOT.imports.json"), "w"))
    open(os.path.join(root, "project", "recompiled", "ppu_recomp_000.cpp"), "w").write(CPP)
    json.dump({"title": title, "title_id": tid}, open(os.path.join(root, "analysis.json"), "w"))


def setUpModule():
    global TMP, ENV_OLD
    TMP = tempfile.mkdtemp(prefix="saud_scan_test_")
    G = os.path.join(TMP, "games")
    put(os.path.join(G, "Alpha", "PS3_GAME", "PARAM.SFO"), sfo("TEST00001", "Alpha Game"))              # has converter data below
    put(os.path.join(G, "Beta", "PS3_GAME", "PARAM.SFO"), sfo("TEST00003", "Beta Files Only"))          # game files only
    put(os.path.join(G, "Beta copy", "PS3_GAME", "PARAM.SFO"), sfo("TEST00003", "Beta Files Only"))     # same game twice: one row
    put(os.path.join(G, "Alpha", "saves", "SAVE_1", "PARAM.SFO"), sfo(None, "Alpha save", "SD"))          # save data: not a game
    put(os.path.join(G, "Gamma", "sandbox", "PS3_GAME", "PARAM.SFO"), sfo("TEST00009", "In skipped folder"))
    put(os.path.join(G, "d1", "d2", "d3", "d4", "d5", "PS3_GAME", "PARAM.SFO"), sfo("TEST00008", "Too deep"))
    put(os.path.join(G, "Junk", "PARAM.SFO"), b"not an sfo at all")
    put(os.path.join(G, "Bad", "PARAM.SFO"), sfo("not-a-title-id", "Bad id"))
    put(os.path.join(G, "ja", "PS3_GAME", "PARAM.SFO"), sfo("TEST00004", "戦国無双３ Z"))
    make_iso(os.path.join(G, "disc", "Delta.iso"), sfo("TEST00005", "Delta From Iso"))
    open(os.path.join(G, "disc", "NotAnIso.iso"), "wb").write(b"\0" * 100000)
    make_ws(os.path.join(TMP, "work", "TEST00001"), "TEST00001", "Alpha Game")
    make_ws(os.path.join(TMP, "work", "TEST00002"), "TEST00002", "Converter Only Game")                  # map but no game files scanned
    os.makedirs(os.path.join(TMP, "codex")); os.makedirs(os.path.join(TMP, "ps"))
    json.dump({"strikeforce_root": os.path.join(TMP, "nosf"), "workspace_roots": [os.path.join(TMP, "work")],
               "autoconverter_dir": os.path.join(TMP, "ac"), "find_functions": os.path.join(TMP, "ff.py"), "tools_index": "",
               "codex": os.path.join(TMP, "codex"), "cache": os.path.join(TMP, "cache"), "games_file": os.path.join(TMP, "games.json"),
               "partswitch_dir": os.path.join(TMP, "ps"), "scan_roots": [[G, 4]]}, open(os.path.join(TMP, "hub_config.json"), "w"))
    ENV_OLD = os.environ.get("SAUD_HUB_CONFIG")
    os.environ["SAUD_HUB_CONFIG"] = os.path.join(TMP, "hub_config.json")      # restored in tearDownModule (test_hub sets its own)


def tearDownModule():
    if ENV_OLD is None:
        os.environ.pop("SAUD_HUB_CONFIG", None)
    else:
        os.environ["SAUD_HUB_CONFIG"] = ENV_OLD
    shutil.rmtree(TMP, ignore_errors=True)


def roots():
    return [(os.path.join(TMP, "games"), 4)]


class T1Scan(unittest.TestCase):
    def test_finds_names_from_sfo(self):
        r = GS.scan(roots()); ids = {g["title_id"]: g for g in r["found"]}
        self.assertEqual(sorted(ids), ["TEST00001", "TEST00003", "TEST00004", "TEST00005"])
        self.assertEqual(ids["TEST00001"]["title"], "Alpha Game")
        self.assertEqual(ids["TEST00004"]["title"], "戦国無双３ Z")
        self.assertEqual(ids["TEST00005"]["title"], "Delta From Iso")            # read from inside an .iso
        self.assertTrue(r["complete"])

    def test_skips(self):
        ids = {g["title_id"] for g in GS.scan(roots())["found"]}
        for bad in ("TEST00008", "TEST00009"):                                    # too deep / inside sandbox
            self.assertNotIn(bad, ids)
        self.assertNotIn(None, ids)                                               # save data (SD)

    def test_same_game_twice_is_one_row(self):
        g = [g for g in GS.scan(roots())["found"] if g["title_id"] == "TEST00003"]
        self.assertEqual(len(g), 1); self.assertEqual(len(g[0]["where"]), 2)

    def test_missing_root_ok(self):
        self.assertEqual(GS.scan([(os.path.join(TMP, "nope"), 3)])["found"], [])

    def test_time_budget(self):
        r = GS.scan(roots(), budget=-1)
        self.assertFalse(r["complete"])

    def test_default_roots_listed(self):
        rs = [r for r, d in GS.default_roots("D:\\Profiles\\x")]
        self.assertTrue(any(r.endswith("ps3recomp-v020-test") for r in rs)); self.assertTrue(any("PS3 Games" in r for r in rs))
        self.assertTrue(any(r.endswith("Desktop") for r in rs)); self.assertTrue(any("dev_hdd0" in r for r in rs))


class T2Cache(unittest.TestCase):
    def test_cache_and_refresh(self):
        cd = os.path.join(TMP, "cache_t2")
        a = GS.cached_scan(cd, roots(), refresh=True); self.assertFalse(a["cached"])
        put(os.path.join(TMP, "games", "late", "PS3_GAME", "PARAM.SFO"), sfo("TEST00006", "Added Later"))
        try:
            b = GS.cached_scan(cd, roots()); self.assertTrue(b["cached"])
            self.assertNotIn("TEST00006", [g["title_id"] for g in b["found"]])      # still the cached answer
            c = GS.cached_scan(cd, roots(), refresh=True); self.assertIn("TEST00006", [g["title_id"] for g in c["found"]])
            self.assertFalse(GS.cached_scan(cd, roots(), now=time.time() + 3600)["cached"])   # older than 10 minutes: rescanned
        finally:
            shutil.rmtree(os.path.join(TMP, "games", "late"))

    def test_merge_with_converter_data(self):
        hub = [{"key": "TEST00001", "title_id": "TEST00001", "title": "Alpha Game"},
               {"key": "TEST00002", "title_id": "TEST00002", "title": "Converter Only Game"}]
        r = GS.list_games(hub, os.path.join(TMP, "cache_t2b"), roots(), refresh=True)
        by = {g["title_id"]: g for g in r["games"]}
        self.assertTrue(by["TEST00001"]["has_map"]); self.assertEqual(by["TEST00001"]["key"], "TEST00001")
        self.assertFalse(by["TEST00003"]["has_map"]); self.assertEqual(by["TEST00003"]["label"], "Beta Files Only (TEST00003)")
        self.assertTrue(by["TEST00002"]["has_map"]); self.assertFalse(by["TEST00002"]["files"])
        self.assertTrue(all(g["has_map"] for g in r["games"][:2]))                  # map games first
        self.assertIn("no converter data", GS.no_map_message(by["TEST00003"]))


class T3Server(unittest.TestCase):
    def test_endpoints(self):
        import importlib.machinery
        A = importlib.machinery.SourceFileLoader("fcg_app_picker", os.path.join(HERE, "fcg_app.pyw")).load_module()
        app = A.App(game="TEST00001")
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), A.make_handler(app)); threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        def call(path, body=None):
            h = {"X-FCG-Token": app.token}
            if body is not None:
                h["Content-Type"] = "application/json"
            req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers=h,
                                         method="POST" if body is not None else "GET")
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())

        def ready():
            for _ in range(300):
                if call("/api/status")[1].get("ready"):
                    return
                time.sleep(0.1)
            self.fail("not ready")
        try:
            app.build_async(); ready()
            s, j = call("/api/hub/games"); self.assertEqual(s, 200); self.assertEqual(j["current"], "TEST00001")
            by = {g["title_id"]: g for g in j["games"]}
            self.assertTrue(by["TEST00001"]["has_map"]); self.assertFalse(by["TEST00003"]["has_map"])
            s, j = call("/api/hub/select_title", {"title_id": "TEST00003"})          # game files only: clear message, no crash, no switch
            self.assertEqual(s, 400); self.assertIn("no converter data", j["error"]); self.assertIn("Beta Files Only (TEST00003)", j["error"])
            self.assertEqual(call("/api/hub/info")[1]["game"]["title_id"], "TEST00001")
            s, j = call("/api/hub/select_title", {"title_id": "NOPE12345"}); self.assertEqual(s, 400)
            s, j = call("/api/hub/select_title", {"title_id": "TEST00002"}); self.assertEqual(s, 200); ready()
            self.assertEqual(call("/api/hub/info")[1]["game"]["title_id"], "TEST00002")
            self.assertEqual(call("/api/hub/games")[1]["current"], "TEST00002")
        finally:
            srv.shutdown(); srv.server_close()

    def test_window_helpers(self):
        import importlib.machinery
        A = importlib.machinery.SourceFileLoader("fcg_app_picker2", os.path.join(HERE, "fcg_app.pyw")).load_module()
        w = A.work_area_dips()
        if os.name == "nt":
            self.assertTrue(w and w[0] >= 640 and w[1] >= 480)
        else:
            self.assertIsNone(w)


if __name__ == "__main__":
    unittest.main(verbosity=2)
