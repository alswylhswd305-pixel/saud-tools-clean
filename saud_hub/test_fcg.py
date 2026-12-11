# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for the First Connection Game (synthetic data only; no game files needed).

  python -m unittest test_fcg -v        (or RUN_TESTS.bat)
"""
import http.client, importlib.machinery, importlib.util, json, os, sqlite3, sys, tempfile, threading, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fcg_engine as F  # noqa: E402
import make_demo  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("fcg_app", os.path.join(HERE, "fcg_app.pyw"))
fcg_app = importlib.util.module_from_spec(importlib.util.spec_from_loader("fcg_app", _loader)); _loader.exec_module(fcg_app)

SNIPPET = """void func_00010000(ppu_context* ctx) {
    PPU_MM_SNAP
    ctx->gpr[3] = vm_read32(ctx->gpr[1] + 8);
loc_00010008:
    ctx->lr = 0x00010010; func_00020000(ctx); DRAIN_TRAMPOLINE(ctx);
    ctx->gpr[11] = (int64_t)(int32_t)(43);
    lv2_syscall(ctx);
    ctx->fpr[1] = ctx->fpr[2] * ctx->fpr[3];
    ctx->vr[1] = vmx_vaddfp(ctx->vr[2], ctx->vr[3]);
    /* TODO: vmulesh v1,v2,v3 */;
    ctx->ctr = vm_read32(ctx->gpr[11]); ctx->lr = 0x00010030; ps3_indirect_call(ctx); DRAIN_TRAMPOLINE(ctx);
    loc_00010034: ; /* branch into undecoded region */
    if ((int32_t)ctx->gpr[9] < 0) goto loc_00010008;
    { g_trampoline_fn = (void(*)(void*))func_00030000; return; }
}

void func_00020000(ppu_context* ctx) {
    PPU_MM_SNAP
    ctx->gpr[3] = (int64_t)(int32_t)(-1);
    return;
}

void func_00030000(ppu_context* ctx) {
    PPU_MM_SNAP
    return;
}

void func_005CB000(ppu_context* ctx) {
    PPU_MM_SNAP
    ps3_hle_call(0x718BF5F8u, ctx); return;  /* import stub */
}
"""


class TestScan(unittest.TestCase):
    def test_features(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            p = os.path.join(d, "ppu_recomp_000.cpp")
            with open(p, "w", encoding="latin1") as f: f.write(SNIPPET)
            r = {a: (f, l, n, ft) for a, f, l, n, ft in F.scan_file(p)}
        self.assertEqual(sorted(r), [0x10000, 0x20000, 0x30000, 0x5CB000])
        ft = r[0x10000][3]
        self.assertEqual(ft["calls"], [0x20000])
        self.assertEqual(ft["tails"], [0x30000])
        self.assertEqual(ft["sc"], [43])
        self.assertEqual(ft["ntodo"], 1); self.assertEqual(ft["todo"], ["vmulesh v1,v2,v3"])
        self.assertEqual(ft["undecoded"], 1)
        self.assertEqual(ft["loops"], 1)
        self.assertEqual((ft["fp"] >= 3, ft["vec"] >= 3, ft["indirect"]), (True, True, 1))
        self.assertEqual(r[0x20000][3]["const_ret"], -1)
        self.assertTrue(r[0x30000][3]["empty"])
        self.assertEqual(r[0x5CB000][3]["hle"], 0x718BF5F8)
        self.assertEqual(r[0x10000][1], 1)                 # line numbers are 1-based like sf_explorer
        self.assertEqual(r[0x20000][1], SNIPPET.split("\n").index("void func_00020000(ppu_context* ctx) {") + 1)

    def test_matches_sf_explorer_scan(self):
        """The map is built on sf_explorer: same functions and direct calls as its own scanner."""
        if F.E is None:
            self.skipTest("sf_explorer.py not next to this folder")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            make_demo.make(d)
            for p in sorted(os.listdir(os.path.join(d, "recompiled"))):
                path = os.path.join(d, "recompiled", p)
                funcs, calls, _ = F.E.scan(path)
                ours = F.scan_file(path)
                self.assertEqual(sorted(f[0] for f in funcs), sorted(o[0] for o in ours))
                self.assertEqual(sorted((a, b) for a, b, _ in calls), sorted((o[0], t) for o in ours for t in o[4]["calls"]))

    def test_hilbert_unique(self):
        pts = {F.hilbert_d2xy(64, d) for d in range(64 * 64)}
        self.assertEqual(len(pts), 64 * 64)


class TestDemoMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.info = make_demo.make(cls.tmp.name)
        cls.cfgp = os.path.join(cls.tmp.name, "fcg_config.json")
        cls.fm = F.FunctionMap(F.load_config(cls.cfgp), log=lambda *a: None).build()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def d(self, addr):
        return self.fm.detail(self.fm.find(addr))

    def test_counts(self):
        c = self.fm.counts()
        self.assertEqual(c["total"], self.info["functions"])
        self.assertEqual(c["imports"], len(make_demo.FIRMWARE))
        self.assertEqual(c["green"] + c["yellow"] + c["red"], c["total"])
        self.assertGreater(c["links"], 1000)
        self.assertEqual(self.fm.warnings, [])

    def test_hang_spin_is_red(self):
        d = self.d(self.info["spin"])
        self.assertEqual(d["status"], "red")
        self.assertIn("SPINNING", d["reasons"][0]); self.assertIn("hang_demo_20261201.txt:4", d["reasons"][0])
        self.assertTrue(d["name"].startswith("thread_yield_"))         # area + verb from the syscall
        self.assertEqual(d["syscalls"], ["sys_ppu_thread_yield"])
        self.assertIsNotNone(d["seen"])                                # in the sampler profile

    def test_blocked_is_suspect_not_red(self):
        d = self.d(self.info["mods"]["movie"][3])
        self.assertEqual(d["status"], "yellow"); self.assertTrue(d["suspect"])

    def test_fixed_hang_line_is_not_red(self):
        d = self.d(self.info["mods"]["game"][7])
        self.assertNotEqual(d["status"], "red")
        self.assertTrue(any("fixed" in e["text"] for e in d["evidence"]))

    def test_tags_and_names(self):
        d = self.d(self.info["frame"])
        self.assertEqual((d["name"], d["status"]), ("game_frame_update", "green"))
        d = self.d(self.info["mods"]["ui"][4])
        self.assertEqual((d["name"], d["status"]), ("ui_title_cursor", "yellow"))
        d = self.d(self.info["mods"]["gfx"][3])
        self.assertEqual(d["status"], "red"); self.assertIn("[BROKEN]", d["reasons"][0])
        d = self.d(self.info["mods"]["save"][0])                       # VERIFIED note "name: save_list_builder"
        self.assertEqual((d["name"], d["status"]), ("save_list_builder", "green"))

    def test_imports(self):
        so = self.info["stub_of"]
        for name, want in [("cellFsOpen", "green"), ("cellKbRead", "red"), ("cellSailDescriptorOpen", "red"),
                           ("cellSailPlayerInitialize2", "red")]:
            d = self.d(so[name])
            self.assertEqual((d["name"], d["status"]), (name, want), d["reasons"])
            self.assertIn(d["import"]["nid"], d["name_src"])
        self.assertTrue(self.d(self.info["wrap"])["name"].startswith("wrap_cellFsOpen_"))

    def test_lifter_problems_are_red(self):
        d = self.d(self.info["mods"]["math"][7])
        self.assertEqual(d["status"], "red"); self.assertIn("TODO: vmulesh", d["reasons"][0])
        d = self.d(self.info["mods"]["game"][100])
        self.assertEqual(d["status"], "red"); self.assertIn("could not decode", d["reasons"][0])

    def test_region_area_and_explanation(self):
        d = self.d(self.info["mods"]["save"][3])
        self.assertEqual(d["area"], "save"); self.assertIn("address range", d["area_src"])
        for i in range(0, len(self.fm.addrs), 37):
            ex = self.fm.explanation(i)
            self.assertTrue(ex and len(ex) < 900, ex)

    def test_tail_calls_are_links(self):
        tails = [(i, j) for i, d in enumerate(self.fm.callees) for j, how in d.items() if how == "tail"]
        self.assertTrue(tails)
        i, j = tails[0]
        self.assertIn(i, self.fm.callers[j])

    def test_map_json_shape(self):
        m = self.fm.map_json()
        self.assertEqual(len(m["nodes"]), self.fm.counts()["total"])
        self.assertEqual(len(m["edges"]) % 2, 0)
        self.assertEqual(len(m["nodes"][0]), 9)
        json.dumps(m)


class TestEdits(unittest.TestCase):
    def test_save_persist_and_notes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            info = make_demo.make(d); cfgp = os.path.join(d, "fcg_config.json")
            fm = F.FunctionMap(F.load_config(cfgp), log=lambda *a: None).build()
            i = fm.find(info["waiter"])
            g0 = fm.counts()["green"]
            fm.save_user(i, name="main_wait_for_jobs", note="waits for the job slot", verified=True)
            self.assertEqual((fm.name[i], fm.status[i]), ("main_wait_for_jobs", F.GREEN))
            self.assertEqual(fm.counts()["green"], g0 + 1)
            fm.save_user(fm.find(info["mods"]["game"][9]), status="red")
            with self.assertRaises(ValueError):
                fm.save_user(i, name="bad name!")
            with self.assertRaises(ValueError):
                fm.save_user(i, status="purple")
            # a new map (next app start) sees the same edits; the note is in sf_explorer's own table
            fm2 = F.FunctionMap(F.load_config(cfgp), log=lambda *a: None).build()
            self.assertEqual(fm2.name[fm2.find(info["waiter"])], "main_wait_for_jobs")
            self.assertEqual(fm2.status[fm2.find(info["mods"]["game"][9])], F.RED)
            self.assertIn("set by you", fm2.reasons[fm2.find(info["mods"]["game"][9])][0])
            c = sqlite3.connect(os.path.join(d, "index.db"))
            self.assertEqual(c.execute("select text, verified from notes where addr=?", (info["waiter"],)).fetchone(),
                             ("waits for the job slot", 1))
            c.close()
            # clearing an edit goes back to the automatic name / colour
            fm2.save_user(fm2.find(info["mods"]["game"][9]), status="auto")
            self.assertNotEqual(fm2.status[fm2.find(info["mods"]["game"][9])], F.RED)

    def test_scan_cache_and_db_only(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            make_demo.make(d); cfgp = os.path.join(d, "fcg_config.json")
            logs = []
            F.FunctionMap(F.load_config(cfgp), log=logs.append).build()
            self.assertTrue(any(l.startswith("scanning 7 of 7") for l in logs), logs)
            logs.clear()
            src = os.path.join(d, "recompiled", "ppu_recomp_002.cpp")
            with open(src, "a") as f:
                f.write("\n")
            os.utime(src, (time.time() + 5, time.time() + 5))
            F.FunctionMap(F.load_config(cfgp), log=logs.append).build()
            self.assertTrue(any(l.startswith("scanning 1 of 7") for l in logs), logs)
            # without sources the map still works from sf_explorer's funcs/calls (filled on the first build)
            cfg = F.load_config(cfgp); cfg["sources"] = os.path.join(d, "missing")
            fm = F.FunctionMap(cfg, log=lambda *a: None).build()
            self.assertGreater(len(fm.addrs), 500)
            self.assertTrue(fm.warnings and "no lifted sources" in fm.warnings[0])


class TestServer(unittest.TestCase):
    def test_api(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            info = make_demo.make(d)
            app = fcg_app.App(os.path.join(d, "fcg_config.json"))
            app.fm.build()
            srv = fcg_app.ThreadingHTTPServer(("127.0.0.1", 0), fcg_app.make_handler(app))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def req(method, path, body=None, token=app.token):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    h = {"X-FCG-Token": token} if token else {}
                    if body is not None:
                        h["Content-Type"] = "application/json"
                    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
                    r = c.getresponse(); data = r.read(); c.close()
                    return r.status, data
                self.assertEqual(req("GET", "/", token=None)[0], 403)
                self.assertEqual(req("GET", "/api/map", token="wrong")[0], 403)
                st, html = req("GET", "/?t=" + app.token, token=None)
                self.assertEqual(st, 200); self.assertIn(b"window.FCG_TOKEN=", html)
                st, m = req("GET", "/api/map"); m = json.loads(m)
                self.assertEqual(len(m["nodes"]), info["functions"])
                st, dd = req("GET", "/api/func?a=%d" % info["spin"]); self.assertEqual(json.loads(dd)["status"], "red")
                st, code = req("GET", "/api/code?a=%d" % info["spin"])
                self.assertIn("void func_%08X(ppu_context* ctx)" % info["spin"], json.loads(code)["code"])
                st, s = req("GET", "/api/search?q=voice.bin"); self.assertTrue(json.loads(s))
                st, r = req("POST", "/api/func", {"a": info["spin"], "name": "job_slot_spin", "status": "red"})
                r = json.loads(r); self.assertEqual(st, 200); self.assertEqual(r["detail"]["name"], "job_slot_spin")
                st, r = req("POST", "/api/func", {"a": info["spin"], "name": "no spaces allowed"}); self.assertEqual(st, 400)
                st, r = req("POST", "/api/layout", {"hash": "other", "xy": [1, 2]}); self.assertEqual(st, 409)
                # [hub gap 6] "no Ollama: clean error" must not depend on this PC. A real Ollama on port 11434 used to
                # answer and break the test, so the app is pointed at a local port that nothing listens on.
                import socket
                with socket.socket() as s_:
                    s_.bind(("127.0.0.1", 0)); free_port = s_.getsockname()[1]
                app.fm.cfg["ollama"] = dict(app.fm.cfg.get("ollama") or {}, enabled=True, host="http://127.0.0.1:%d" % free_port)
                st, r = req("POST", "/api/ai", {"a": info["spin"]}); self.assertEqual(st, 400)   # no Ollama there: clean error
                self.assertIn("not running at http://127.0.0.1:%d" % free_port, r.decode("utf-8", "replace"))
            finally:
                srv.shutdown(); srv.server_close()

    def test_static_snapshot_has_no_code_by_default(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            make_demo.make(d)
            app = fcg_app.App(os.path.join(d, "fcg_config.json")); app.fm.build()
            out = os.path.join(d, "snap.html"); app.export_static(out)
            html = F.read_text(out)
            self.assertIn("window.FCG_STATIC=", html); self.assertNotIn("PPU_MM_SNAP", html)
            app.export_static(out, with_code=True)
            self.assertIn("PPU_MM_SNAP", F.read_text(out))


if __name__ == "__main__":
    unittest.main()
