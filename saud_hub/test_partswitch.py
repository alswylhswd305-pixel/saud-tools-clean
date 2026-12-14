# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for Part Switch (fcg_partswitch.py) with invented pictures and a fake harness: no game is launched.

  python test_partswitch.py          prints ALL OK at the end
"""
import http.client, importlib.machinery, importlib.util, json, os, subprocess, sys, tempfile, threading, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fcg_partswitch as PS  # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402

FAKE_HARNESS = r'''
import json, os, sys
from PIL import Image, ImageDraw
tag, secs = sys.argv[1], int(sys.argv[2]); extra = dict(a.split("=", 1) for a in sys.argv[3:])
root = os.environ["FAKE_ROOT"]; d = os.path.join(root, tag + "_shots"); os.makedirs(d, exist_ok=True)
shots = []
for t in (96, 104):
    im = Image.new("RGB", (400, 225), (40, 60, 90)); dr = ImageDraw.Draw(im)
    dr.rectangle([20, 120, 380, 200], fill=(200, 200, 210))
    if extra.get("FAKE_A_OFF") == "1":
        dr.rectangle([200, 20, 380, 110], fill=(250, 30, 30))
    p = os.path.join(d, "%s_%03ds_client.png" % (tag, t)); im.save(p); shots.append({"t": t, "path": p})
json.dump({"tag": tag, "exe": "fake.exe", "extra_env": extra, "seconds": secs, "shots": shots}, open(os.path.join(root, "result_%s.json" % tag), "w"))
'''


def scene(variant="base", fps="26"):
    im = Image.new("RGB", (400, 225), (40, 60, 90)); dr = ImageDraw.Draw(im)
    dr.rectangle([20, 120, 380, 200], fill=(200, 200, 210))           # floor
    dr.polygon([(60, 110), (120, 30), (180, 110)], fill=(90, 160, 90))  # a hill
    if variant == "stretched":
        dr.polygon([(150, 100), (400, 0), (400, 60)], fill=(240, 240, 255))   # stretched plane
    if variant == "intro":
        im = Image.new("RGB", (400, 225), (5, 5, 5)); dr = ImageDraw.Draw(im); dr.text((150, 100), "LOADING", fill=(255, 255, 255))
    dr.rectangle([2, 2, 50, 14], fill=(0, 0, 0)); dr.text((4, 3), "FPS:" + fps, fill=(255, 200, 0))   # overlay (masked)
    return im


def make_world(d, lock_text="free 2026-12-07 22:06 (test)"):
    root = os.path.join(d, "ab"); os.makedirs(root)
    def run(tag, frames):
        sd = os.path.join(root, tag + "_shots"); os.makedirs(sd)
        shots = []
        for t, im in frames:
            p = os.path.join(sd, "%s_%03ds_client.png" % (tag, t)); im.save(p); shots.append({"t": t, "path": p})
        json.dump({"tag": tag, "exe": "x\\SAUD_PS3_T_cl1j.exe", "extra_env": {}, "seconds": 105, "shots": shots},
                  open(os.path.join(root, "result_%s.json" % tag), "w"))
    run("base1", [(96, scene("stretched")), (104, scene("stretched", "30"))])
    run("a_off", [(104, scene("base", "29"))])                         # switching A off removes the stretched plane
    run("b_off", [(104, scene("stretched", "12"))])                    # B off: only the FPS overlay differs
    run("slow_off", [(104, scene("intro")), (200, scene("base", "2"))])  # slow run reaches the level later
    ref = os.path.join(d, "ref"); os.makedirs(ref)
    scene("base").save(os.path.join(ref, "f1.png")); scene("intro").save(os.path.join(ref, "f2.png"))
    lock = os.path.join(d, "GAME_LOCK.txt"); open(lock, "w").write(lock_text + "\n")
    chat = os.path.join(d, "CHAT.md"); open(chat, "w").write("# chat\n")
    harness = os.path.join(d, "fake_run_cl.py"); open(harness, "w").write(FAKE_HARNESS)
    exe = os.path.join(d, "fake.exe"); open(exe, "w").write("x")
    prof = {"title_id": "TEST00001", "game": "test", "harness": {"script": harness, "python": sys.executable, "secs": 5, "exe": exe,
            "env": {"FAKE_ROOT": root}}, "results_root": root, "results_dir": os.path.join(d, "results"), "lock_file": lock,
            "chat_file": chat, "process_prefix": "SAUD_PS3_", "shot_at_s": 104, "masks": [[0, 0, 0.14, 0.08]],
            "reference_dir": ref,
            "parts": [{"id": "A", "name": "part A", "name_ar": "Part A", "env": {"FAKE_A_OFF": "1"}},
                      {"id": "B", "name": "part B", "name_ar": "Part B", "env": {"FAKE_B_OFF": "1"}}],
            "known_runs": {"baseline": {"tag": "base1"}, "A": {"tag": "a_off"}}}
    pp = os.path.join(d, "profile.json"); json.dump(prof, open(pp, "w", encoding="utf-8"), ensure_ascii=False)
    return pp


class TestArabic(unittest.TestCase):
    def test_shape(self):
        self.assertEqual(PS.shape_arabic("\u0633\u0627\u0644\u0645"), "\uFEE2\uFEDF\uFE8E\uFEB3")
        self.assertEqual(PS.shape_arabic("\u0644\u0627"), "\uFEFB")
        self.assertEqual(PS.shape_arabic("abc"), "abc")
        self.assertIn("19", PS.shape_arabic("\u0627\u0644\u0648\u062D\u062F\u0629 19"))


class TestPartSwitch(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.d = self.td.name
        self.pp = make_world(self.d); self.p = PS.load_profile(self.pp)

    def tearDown(self):
        self.td.cleanup()

    def test_plan_is_dry(self):
        pl = PS.plan(self.p, ["A", "B"], prefix="pst")
        self.assertEqual([r["tag"] for r in pl["runs"]], ["pst_base", "pst_base2", "pst_a", "pst_b"])
        self.assertEqual(pl["runs"][2]["cmd"][-1], "FAKE_A_OFF=1")
        self.assertFalse(os.path.exists(os.path.join(self.p["results_root"], "result_pst_base.json")))
        self.assertRaises(KeyError, PS.plan, self.p, ["NOPE"])

    def test_safety(self):
        self.assertTrue(PS.safety(self.p, procs=["explorer.exe"])["ok"])
        s = PS.safety(self.p, procs=["SAUD_PS3_BCES00301_cl1j.exe"]); self.assertFalse(s["ok"]); self.assertIn("game process", s["reasons"][0])
        open(self.p["lock_file"], "w").write("Claude 2026-12-07 22:13 busy\n")
        s = PS.safety(self.p, procs=[]); self.assertFalse(s["ok"]); self.assertIn("taken", s["reasons"][0])
        self.assertRaises(RuntimeError, PS.run_bisect, self.p, ["A"], procs=[])

    def test_no_harness_profile(self):                   # hub gap 3: switch list only (e.g. Strikeforce) -> plan ok, live refused
        p = dict(self.p, harness={"script": "", "exe": "", "why": "no TAG/SECS harness"})
        pl = PS.plan(p, ["A"], prefix="nh")
        self.assertIn("no harness script", pl["warnings"][0])
        s = PS.safety(p, procs=[]); self.assertFalse(s["ok"])
        self.assertTrue(any("no harness script" in x and "no TAG/SECS harness" in x for x in s["reasons"]))
        called = []
        self.assertRaises(RuntimeError, PS.run_bisect, p, ["A"], procs=[], popen=lambda *a, **k: called.append(a))
        self.assertEqual(called, [])
        self.assertTrue(open(p["lock_file"]).read().lower().startswith("free") or not open(p["lock_file"]).read().strip())
        sfp = os.path.join(HERE, "partswitch_profiles", "BLUS30471.json")
        if not os.path.isfile(sfp):                        # optional per-game profile, not shipped in the public repo
            return
        sf = PS.load_profile(sfp)
        self.assertEqual(sf["title_id"], "BLUS30471"); self.assertFalse(sf["harness"]["script"])
        self.assertGreaterEqual(len(sf["parts"]), 10)
        self.assertFalse(PS.safety(sf, procs=[])["ok"])
        for x in sf["parts"]:                             # every listed switch is really read by the runtime source it names
            fn, ln = x["source"].split(":")[0], int(x["source"].split(":")[1].split()[0])
            src = os.path.join(HERE, "..", "..", "..", "SAUD_Universal_Recomp", fn)
            if os.path.isfile(src):
                line = open(src, encoding="utf-8", errors="replace").read().splitlines()[ln - 1]
                self.assertIn('getenv("%s")' % list(x["env"])[0], line)

    def test_diff_and_mask(self):
        b = os.path.join(self.p["results_root"], "base1_shots", "base1_104s_client.png")
        a = os.path.join(self.p["results_root"], "a_off_shots", "a_off_104s_client.png")
        bb = os.path.join(self.p["results_root"], "b_off_shots", "b_off_104s_client.png")
        da = PS.image_diff(b, a, masks=self.p["masks"]); db = PS.image_diff(b, bb, masks=self.p["masks"])
        self.assertGreater(da["changed_pct"], 5); self.assertEqual(db["changed_pct"], 0.0)
        self.assertTrue(da["boxes"]); x0, y0, x1, y1 = da["boxes"][0]["box"]
        self.assertGreater(x1, 0.6); self.assertLess(y0, 0.3)            # the stretched plane is top right
        self.assertGreater(PS.image_diff(b, bb)["changed_pct"], 0)       # without the mask the overlay shows

    def test_analyse_existing(self):
        r = PS.analyse(self.p, "base1", {"A": "a_off", "B": "b_off", "SLOW": "slow_off", "GONE": "nothere"}, log=lambda *a: None)
        self.assertEqual(r["ranking"][0], "A")
        rows = {x["part"]: x for x in r["parts"]}
        self.assertEqual(rows["B"]["verdict"]["change"], "no visible change")
        self.assertEqual(rows["SLOW"]["t"], 200); self.assertEqual(rows["SLOW"]["matched_from"], 104)
        self.assertIn("error", rows["GONE"])
        self.assertTrue(r["reference"]["shot"].endswith("f1.png"))
        self.assertGreater(rows["A"]["verdict"]["closer_to_reference_by"], 0)
        for f in ("results.json", "annotations.txt", rows["A"]["annotated"], rows["A"]["thumb"], "thumb_baseline.png"):
            self.assertTrue(os.path.isfile(os.path.join(r["out_dir"], f)), f)
        self.assertEqual(json.load(open(os.path.join(r["out_dir"], "results.json"), encoding="utf-8"))["ranking"][0], "A")
        r3 = PS.analyse(self.p, "base1", {"A": "a_off", "B": "b_off"}, baseline_repeat="b_off", log=lambda *a: None)
        self.assertEqual(r3["noise"]["vs_baseline"]["changed_pct"], 0.0)
        rr = {x["part"]: x for x in r3["parts"]}
        self.assertEqual(rr["B"]["verdict"]["change"], "within run-to-run noise"); self.assertGreater(rr["A"]["verdict"]["above_noise"], 5)
        r2 = PS.analyse(self.p, "base1", {"A": "a_off"}, area=[0.5, 0.0, 1.0, 0.5], log=lambda *a: None)
        self.assertGreater(r2["parts"][0]["vs_baseline"]["area_changed_pct"], r2["parts"][0]["vs_baseline"]["changed_pct"])

    def test_live_with_fake_harness(self):
        lock0 = open(self.p["lock_file"]).read()
        seen = []
        def popen(cmd, **kw):
            seen.append(open(self.p["lock_file"]).read())           # the lock is ours while a run goes
            return subprocess.run(cmd, **kw)
        r = PS.run_bisect(self.p, ["A", "B"], secs=5, log=lambda *a: None, procs=[], popen=popen)
        self.assertEqual(len(seen), 4); self.assertTrue(all(s.startswith("Salem ") for s in seen))
        self.assertTrue(open(self.p["lock_file"]).read().startswith("free "))
        self.assertEqual(r["ranking"][0], "A")
        rows = {x["part"]: x for x in r["parts"]}
        self.assertGreater(rows["A"]["vs_baseline"]["changed_pct"], 5); self.assertEqual(rows["B"]["vs_baseline"]["changed_pct"], 0.0)
        self.assertIn("Part Switch bisect", open(self.p["chat_file"], encoding="utf-8").read())
        baks = [f for f in os.listdir(self.d) if f.startswith("GAME_LOCK.txt.bak_")]
        self.assertEqual(len(baks), 2)
        self.assertIsNotNone(r["noise"]); self.assertEqual(r["noise"]["vs_baseline"]["changed_pct"], 0.0); self.assertTrue(any(open(os.path.join(self.d, f)).read() == lock0 for f in baks))
        self.assertTrue(any(f.startswith("CHAT.md.bak_") for f in os.listdir(self.d)))
        # same tags again: refused, earlier results are never overwritten
        tags = [x["tag"] for x in r["live_runs"]]; prefix = tags[0].rsplit("_", 1)[0]
        orig = PS.plan
        try:
            PS.plan = lambda *a, **k: orig(a[0], a[1], a[2], a[3], prefix=prefix)
            self.assertRaises(RuntimeError, PS.run_bisect, self.p, ["A", "B"], 5, None, lambda *a: None, [])
        finally:
            PS.plan = orig

    def test_api(self):
        loader = importlib.machinery.SourceFileLoader("fcg_app", os.path.join(HERE, "fcg_app.pyw"))
        app_mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("fcg_app", loader)); loader.exec_module(app_mod)
        import make_demo
        dd = os.path.join(self.d, "demo"); make_demo.make(dd)
        cp = os.path.join(dd, "fcg_config.json"); c = json.load(open(cp)); c["partswitch_profile"] = self.pp; json.dump(c, open(cp, "w"))
        app = app_mod.App(cp)
        self.assertEqual(app.ps.profile_path, self.pp)
        srv = app_mod.ThreadingHTTPServer(("127.0.0.1", 0), app_mod.make_handler(app)); port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        def req(method, path, body=None):
            cn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            h = {"X-FCG-Token": app.token}
            if body is not None: h["Content-Type"] = "application/json"
            cn.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
            rr = cn.getresponse(); data = rr.read(); cn.close(); return rr.status, data
        try:
            st, html = req("GET", "/?t=" + app.token); self.assertIn(b'id="btnPS"', html)
            st, i = req("GET", "/api/ps/info"); i = json.loads(i); self.assertEqual(st, 200)
            self.assertEqual([x["id"] for x in i["profile"]["parts"]], ["A", "B"]); self.assertTrue(i["known_runs"]["A"]["meta"]["found"])
            st, pl = req("POST", "/api/ps/plan", {"parts": ["A"]}); self.assertEqual(len(json.loads(pl)["runs"]), 3)
            self.assertEqual(req("POST", "/api/ps/run", {"parts": ["A"]})[0], 400)            # no confirm
            open(self.p["lock_file"], "w").write("Claude busy\n")
            self.assertEqual(req("POST", "/api/ps/run", {"parts": ["A"], "confirm": True})[0], 409)
            st, _ = req("POST", "/api/ps/analyse", {"baseline": "base1", "runs": {"A": "a_off"}}); self.assertEqual(st, 200)
            for _ in range(100):
                j = json.loads(req("GET", "/api/ps/status")[1])
                if j["state"] != "running": break
                time.sleep(0.1)
            self.assertEqual(j["state"], "done", j)
            rn = os.path.basename(j["result"]["out_dir"])
            st, png = req("GET", "/api/ps/img?r=%s&f=%s" % (rn, j["result"]["parts"][0]["annotated"]))
            self.assertEqual(st, 200); self.assertTrue(png.startswith(b"\x89PNG"))
            self.assertNotEqual(req("GET", "/api/ps/img?r=..&f=profile.json")[0], 200)
            self.assertNotEqual(req("GET", "/api/ps/img?r=%s&f=..%%2F..%%2Fprofile.png" % rn)[0], 200)
            st, rr = req("GET", "/api/ps/result?r=" + rn); self.assertEqual(json.loads(rr)["ranking"], ["A"])
        finally:
            srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2).result
    ok = res.wasSuccessful()
    print("ALL OK" if ok else "FAILED")
    sys.exit(0 if ok else 1)
