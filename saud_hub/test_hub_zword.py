# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the Zword integration (hub_zword.py + the /api/zword/* routes). A fake zword command line and invented games in a
temp folder: no real Zword, no game, nothing written outside the temp folder.   python -m unittest test_hub_zword -v"""
import hashlib, importlib.machinery, importlib.util, json, os, shutil, sqlite3, sys, tempfile, threading, unittest, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_hub as TH  # noqa: E402  (sets SAUD_HUB_CONFIG to its own temp folder; we reuse its invented games)
import hub_core as HC  # noqa: E402
import hub_zword as HZ  # noqa: E402

FAKE = os.path.join(HERE, "fake_zword.py")
ZROOT = None
LOG = None
HZ.PAGE = 2                                  # force paging in the pipeline (the fake returns 4 functions)
_loader = importlib.machinery.SourceFileLoader("fcg_app", os.path.join(HERE, "fcg_app.pyw"))
A = importlib.util.module_from_spec(importlib.util.spec_from_loader("fcg_app", _loader)); _loader.exec_module(A)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def setUpModule():
    global ZROOT, LOG
    TH.setUpModule()
    ZROOT = os.path.join(TH.TMP, "zroot"); os.makedirs(ZROOT)
    LOG = os.path.join(TH.TMP, "fake_zword.log"); os.environ["FAKE_ZWORD_LOG"] = LOG
    cfg = json.load(open(TH.CFG)); cfg.update(zword_cmd=[sys.executable, FAKE], zword_root=ZROOT)
    json.dump(cfg, open(TH.CFG, "w"))


def tearDownModule():
    TH.tearDownModule()


def hub_db(tmp, addrs=(0x10000, 0x10100, 0x10200, 0x10300, 0x10500)):
    p = os.path.join(tmp, "index.db"); c = sqlite3.connect(p)
    c.execute("create table funcs(addr int primary key, file text, line int, nlines int)")
    c.executemany("insert into funcs values(?,?,?,?)", [(a, "x.cpp", 1, 1) for a in addrs]); c.commit(); c.close()
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zw_unit_", dir=TH.TMP)
        self.gdir = os.path.join(self.tmp, "game"); os.makedirs(os.path.join(self.gdir, "elf"))
        self.elf = os.path.join(self.gdir, "elf", "EBOOT.elf"); self._w(self.elf, b"\x7fELF" + os.urandom(64))
        self.game = {"key": "UNIT_%s" % os.path.basename(self.tmp), "title_id": "UNIT00001", "root": self.gdir, "elf": self.elf}
        self.hc = {"zword_cmd": [sys.executable, FAKE], "zword_root": os.path.join(self.tmp, "zroot")}
        self.cache = os.path.join(self.tmp, "cache"); os.makedirs(self.cache)
        self.db = hub_db(self.tmp)
        if os.path.exists(LOG):
            os.remove(LOG)

    @staticmethod
    def _w(p, b):
        with open(p, "wb") as f:
            f.write(b)

    def run_job(self, **kw):
        return HZ.start(self.game, self.hc, self.db, self.cache, wait=True, **kw)


class T1Pipeline(Base):
    def test_run_imports_and_measures(self):
        before = sha(self.elf)
        st = self.run_job()
        self.assertEqual(st["state"], "done", st["error"])
        self.assertEqual(sha(self.elf), before)                               # the game's ELF is untouched
        p = HZ.paths(self.game, self.hc, self.cache)
        self.assertEqual(sha(p["sample"]), before)                            # Zword only saw the copy
        self.assertFalse(HZ._inside(p["sample"], self.gdir)); self.assertFalse(HZ._inside(p["store"], self.gdir))
        m = HZ.measure(self.db)                                                # numbers from SQL
        self.assertEqual((m["hub_functions"], m["zword_functions"], m["start_address_matches"], m["zword_only"], m["hub_only"]), (5, 4, 3, 1, 2))
        self.assertEqual(m["graph_status"], {"complete": 2, "partial": 2})
        self.assertEqual(m["edges"], 3)                                        # the edge without function_address is not stored
        self.assertEqual(st["result"]["zword_functions"], 4)
        self.assertTrue(os.path.isfile(st["result"]["snapshot"]))
        self.assertEqual(json.load(open(st["result"]["snapshot"]))["run"]["edges_without_function"], 1)

    def test_func_info_callers_callees(self):
        self.run_job()
        f = HZ.func_info(self.db, 0x10200)
        self.assertTrue(f["found"]); self.assertEqual(f["graph_status"], "complete")
        self.assertEqual([(c["a"], c["kind"]) for c in f["callers"]], [(0x10000, "call"), (0x10100, "tail_jump")])
        self.assertEqual(f["callees"], [])
        g = HZ.func_info(self.db, 0x10000)
        self.assertEqual([c["a"] for c in g["callees"]], [0x10100, 0x10200])
        n = HZ.func_info(self.db, 0x10300)                                     # a Hub function Zword did not find
        self.assertFalse(n["found"]); self.assertTrue(n["in_hub"]); self.assertIn("did not list", n["note"])

    def test_overlay(self):
        self.assertFalse(HZ.overlay(self.db)["available"])
        self.run_job()
        o = HZ.overlay(self.db)
        self.assertEqual(o["addr"], [0x10000, 0x10100, 0x10200, 0x99990]); self.assertEqual(o["gs"], [0, 1, 0, 1])
        self.assertFalse(HZ.overlay(self.db, since=o["mtime"] + 1)["changed"])

    def test_second_run_keeps_history_and_replaces_current(self):
        self.run_job(); self.run_job()
        c = sqlite3.connect(self.db)
        self.assertEqual(c.execute("select count(*) from zword_runs").fetchone()[0], 2)
        self.assertEqual(c.execute("select count(*) from zword_funcs").fetchone()[0], 4)
        self.assertEqual(c.execute("select count(*) from zword_calls").fetchone()[0], 3); c.close()

    def test_store_flag_after_subcommand_and_paths(self):
        self.run_job()
        calls = [json.loads(l) for l in open(LOG)]
        self.assertEqual([c[0] for c in calls if c[0] != "xref-to"], ["import", "sweep-prepare", "sweep-run", "xref-build", "functions", "functions"])
        for c in calls:
            self.assertIn("--store", c); self.assertGreater(c.index("--store"), 0)
            for a in c:
                self.assertFalse(isinstance(a, str) and os.path.isabs(a) and HZ._inside(a, self.gdir), a)   # never a game path
        self.assertIn("--all", [c for c in calls if c[0] == "sweep-run"][0])

    def test_functions_are_paged(self):
        self.run_job()                                             # PAGE=2 and the fake lists 4 functions: two `functions` calls, offsets 0 and 2
        fc = [json.loads(l) for l in open(LOG)]; fc = [c for c in fc if c[0] == "functions"]
        self.assertEqual([c[c.index("--offset") + 1] for c in fc], ["0", "2"])


class T2Errors(Base):
    def test_no_elf(self):
        os.remove(self.elf); st = self.run_job()
        self.assertEqual(st["state"], "error"); self.assertIn("no ELF", st["error"])

    def test_not_installed(self):
        self.hc = {"zword_root": os.path.join(self.tmp, "zroot"), "zword_exe": os.path.join(self.tmp, "nope.exe")}
        st = self.run_job(); self.assertEqual(st["state"], "error"); self.assertIn("not installed", st["error"])

    def test_store_inside_game_refused(self):
        self.hc["zword_root"] = self.gdir
        st = self.run_job(); self.assertEqual(st["state"], "error"); self.assertIn("inside the game folder", st["error"])
        self.assertFalse(os.path.exists(os.path.join(self.gdir, "samples")))             # nothing was written there

    def test_zword_failure_reported(self):
        self.hc["zword_cmd"] = [sys.executable, FAKE, "bogus"]                            # fake exits 3 (no --store at argv[0]) / 2
        st = self.run_job(); self.assertEqual(st["state"], "error"); self.assertIn("failed", st["error"])

    def test_no_result_info(self):
        self.assertFalse(HZ.has_data(self.db)); self.assertFalse(HZ.func_info(self.db, 0x10000)["available"])
        self.assertIsNone(HZ.last_run(self.db))

    def test_info(self):
        i = HZ.info(self.game, self.hc, self.db, self.cache)
        self.assertTrue(i["installed"]); self.assertIn("0.2.0", i["version"]); self.assertTrue(i["elf"]); self.assertFalse(i["has_result"])
        self.run_job(); self.assertEqual(HZ.info(self.game, self.hc, self.db, self.cache)["measure"]["zword_functions"], 4)

    def test_colours_untouched(self):
        self.run_job()                                                                    # Zword tables only; the Hub's own tables are unchanged
        c = sqlite3.connect(self.db)
        self.assertEqual(c.execute("select count(*) from funcs").fetchone()[0], 5)
        names = {r[0] for r in c.execute("select name from sqlite_master where type='table'")}; c.close()
        self.assertEqual(names, {"funcs", "zword_funcs", "zword_calls", "zword_meta", "zword_runs", "sqlite_sequence"})


class T3Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = A.App(game="TEST00001"); cls.app.fm.build()
        from http.server import ThreadingHTTPServer
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), A.make_handler(cls.app)); threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def call(self, path, body=None, tok=True):
        h = {"X-FCG-Token": self.app.token} if tok else {}
        r = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=60) as x:
                return x.status, json.load(x)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_routes(self):
        self.assertEqual(self.call("/api/zword/info", tok=False)[0], 403)                   # token required
        c, i = self.call("/api/zword/info"); self.assertEqual(c, 200); self.assertTrue(i["installed"]); self.assertFalse(i["has_result"])
        self.assertEqual(self.call("/api/zword/overlay")[1]["available"], False)
        self.assertEqual(self.call("/api/zword/run", {})[0], 400)                           # needs confirm
        self.assertEqual(self.call("/api/zword/run", {"confirm": True})[1]["state"], "running")
        j = HZ.job_for(self.app.game["key"]); j.thread.join(60)
        c, s = self.call("/api/zword/status"); self.assertEqual(s["state"], "done", s["error"])
        o = self.call("/api/zword/overlay")[1]; self.assertTrue(o["available"]); self.assertEqual(o["summary"]["zword_functions"], 4)
        f = self.call("/api/zword/func?a=%d" % 0x10100)[1]; self.assertTrue(f["found"]); self.assertEqual([x["a"] for x in f["callers"]], [0x10000])
        self.assertEqual(self.call("/api/zword/run", {"confirm": True})[0], 200)            # a second run is allowed once the first finished
        HZ.job_for(self.app.game["key"]).thread.join(60)
        # the map's own data and colours are untouched by Zword
        d = self.call("/api/func?a=%d" % 0x10100)[1]; self.assertIn(d["status"], ("green", "yellow", "red", "data"))

    def test_db_guard(self):
        self.app.fm.cfg["index_db"], keep = os.path.join(tempfile.gettempdir(), "elsewhere_index.db"), self.app.fm.cfg["index_db"]
        try:
            c, r = self.call("/api/zword/overlay"); self.assertIn(c, (400, 500)); self.assertIn("refused", r["error"])
        finally:
            self.app.fm.cfg["index_db"] = keep


if __name__ == "__main__":
    unittest.main(verbosity=2)
