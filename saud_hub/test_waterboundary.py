# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Test of the Water Boundary Mode of Part Switch (fcg_waterboundary.py). No game, no real process: an invented
guest memory, an invented harness and invented screenshots.

  python test_waterboundary.py          prints ALL OK at the end
  python -m unittest test_waterboundary   the same checks as ONE unittest (RUN_HUB_TESTS.bat)
"""
import json, os, struct, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import numpy as np                      # noqa: E402
from PIL import Image                   # noqa: E402
import fcg_partswitch as PS             # noqa: E402
import fcg_waterboundary as WB          # noqa: E402

ok = True


def check(name, cond, extra=""):
    global ok
    print(("OK   " if cond else "FAIL ") + name + (" " + str(extra) if extra and not cond else ""))
    ok = ok and bool(cond)


POS, FLAG, NOISE, HP = 0x1000, 0x1040, 0x2000, 0x1044
SIZE = 0x4000


def world(t):
    """Invented guest memory at time t (seconds of the scaled test clock): the player stands, walks, falls in at 7."""
    m = bytearray(SIZE)
    if t < 2:
        p = (10.25, 5.5, 3.0)
    elif t < 7:
        p = (10.25 + 1.5 * (t - 2), 5.5 + 0.8 * (t - 2), 3.0)
    elif t < 9:
        p = (17.75, 9.5, -2.0 - (t - 7))
    else:
        p = (10.25, 5.5, 3.0)                                  # respawn at the start
    m[POS:POS + 12] = struct.pack(">3f", *p)
    m[POS + 0x100:POS + 0x10C] = struct.pack(">3f", *p)        # a copy (camera target)
    m[FLAG:FLAG + 4] = struct.pack(">I", 1 if 7 <= t < 9 else 0)
    m[HP:HP + 4] = struct.pack(">I", 0 if 7.5 <= t < 9 else 10)
    m[NOISE:NOISE + 4] = struct.pack(">I", int(t * 1000) & 0xFFFFFFFF)   # changes all the time: must be thrown out
    m[0x3000:0x3004] = struct.pack(">I", 5 if t < 9 else 6)   # changes once and stays: not a state flag
    return bytes(m)


class FakeMem:
    scale = 10.0                                                # 1 test-clock second = 0.1 s of real time
    t0 = None

    def __init__(self, pid):
        self.vb = 0x10000000
        if FakeMem.t0 is None:
            FakeMem.t0 = time.time()

    def now(self):
        return (time.time() - (FakeMem.t0 or time.time())) * FakeMem.scale

    def layout(self, lo, hi):
        return [(0, SIZE)]

    def snapshot(self, layout):
        return [np.frombuffer(world(self.now()), np.uint8).copy()]

    def read(self, ga, n):
        return world(self.now())[ga:ga + n]

    def close(self):
        pass


def shot(path, water):
    im = Image.new("RGB", (320, 180), (40, 30, 20))
    if water:
        for y in range(100, 180):
            for x in range(0, 320):
                im.putpixel((x, y), (190, 215, 245))
    im.save(path)


def put(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def get(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def make_profile(d, lock_text="free 2026-12-08 00:11 (test)"):
    root = os.path.join(d, "results_root"); os.makedirs(root)
    lock = put(os.path.join(d, "GAME_LOCK.txt"), lock_text + "\n")
    chat = put(os.path.join(d, "CHAT.md"), "# chat\n")
    harness = put(os.path.join(d, "fake_harness.py"), "# fake\n")
    exe = put(os.path.join(d, "SAUD_PS3_TEST.exe"), "x")
    prof = {"title_id": "TEST00000", "game": "test", "harness": {"script": harness, "python": "python", "secs": 1, "exe": exe, "env": {"EXE_TAG": "t"}},
            "results_root": root, "results_dir": os.path.join(d, "out"), "lock_file": lock, "chat_file": chat, "process_prefix": "SAUD_PS3_",
            "parts": [],
            "water_boundary": {
                "exe_image": "SAUD_PS3_TEST.exe", "harness_env": {"CL_SHOT_S": "2"}, "secs": 1,
                "learn": {"secs": 1, "lo": "0x0", "hi": "0x4000", "still": [0.32, 0.40], "moving": [0.58, 0.68, 0.78, 0.88],
                          "dry": [], "window": [0.95, 1.25, 0.03], "post": [1.32, 1.40], "end": 1.45, "min_move": 0.5,
                          "dense_span": 64, "dense_period": 0.01, "dense_groups": 2},
                "cells": [{"name": "pos", "addr": "0x1000", "type": "f32x3"}, {"name": "in_water", "addr": "0x1040", "type": "u32"},
                          {"name": "hp", "addr": "0x1044", "type": "u32"}],
                "trace": {"from": 0.31, "to": 1.45, "period": 0.01},
                "flag": {"cell": "in_water", "dry": [0]},
                "rule": {"luma_min": 150, "blue_minus_red_min": 20}, "visible_pct": 20,
                "spots": [{"id": "inside", "expect": "dry", "window": [0.32, 0.45], "near": [10.25, 5.5, 3.0], "tol": 1.0, "box": [0.0, 0.5, 1.0, 1.0]},
                          {"id": "outside", "expect": "wet", "when": [{"cell": "pos_z", "op": "<", "value": 0.0}], "hold": 0.05, "box": [0.0, 0.5, 1.0, 1.0]}],
                "switches": [{"id": "SW1", "name": "test switch", "env": {"TEST_SW": "1"}, "source": "none"}]}}
    pp = put(os.path.join(d, "profile.json"), json.dumps(prof))
    return PS.load_profile(pp)


class P:
    returncode = 0


def fake_harness(inside_water_when):
    """popen stand-in: sleeps like a 1.5 s run and writes the result file + one screenshot per spot."""
    def popen(cmd, cwd=None, env=None, **kw):
        tag = cmd[2]; sw = any(a.startswith("TEST_SW=") for a in cmd[4:])
        FakeMem.t0 = time.time()
        time.sleep(1.5)
        root = os.path.join(os.path.dirname(cmd[1]), "results_root"); sd = os.path.join(root, tag + "_shots"); os.makedirs(sd)
        shots = []
        for t, water in ((0.4, inside_water_when(sw)), (1.1, True)):
            p = os.path.join(sd, "%s_%03ds_client.png" % (tag, int(t * 100))); shot(p, water); shots.append({"t": t, "path": p})
        put(os.path.join(root, "result_%s.json" % tag), json.dumps({"shots": shots, "alive_at_end": True}))
        return P()
    return popen


def main():
    d = tempfile.mkdtemp(prefix="waterboundary_test_")
    prof = make_profile(d)
    w = WB.water_cfg(prof)

    # ---- position finder and flag finder on invented snapshots
    lay = [(0, SIZE)]
    snaps = [[np.frombuffer(world(t), np.uint8).copy()] for t in (1.0, 1.5, 2.6, 3.8, 5.0, 6.2)]
    pc = WB.pos_candidates(lay, snaps, [0, 1], [1, 2, 3, 4, 5], min_move=0.5)
    check("position: the invented triple and its copy are found as one group",
          any(sorted(g["addrs"]) == [POS, POS + 0x100] for g in pc["groups"]), pc)
    ff = WB.FlagFinder(lay)
    for t in (1.0, 3.0, 5.0, 6.5):
        ff.add_dry(t, [np.frombuffer(world(t), np.uint8).copy()])
    for t in (6.8, 7.2, 7.8, 8.4):
        ff.add_window(t, [np.frombuffer(world(t), np.uint8).copy()])
    for t in (9.5, 10.5):
        ff.add_dry(t, [np.frombuffer(world(t), np.uint8).copy()])
    fr = ff.finish()
    addrs = [x["addr"] for x in fr["words"]]
    check("flag finder: the in-water flag and the health cell are candidates", FLAG in addrs and HP in addrs, addrs)
    check("flag finder: the always-changing cell and the changes-once cell are thrown out", NOISE not in addrs and 0x3000 not in addrs, addrs)
    fl = next(x for x in fr["words"] if x["addr"] == FLAG)
    check("flag finder: time series of the flag (dry 0, wet 1 from the 2nd window sample)", fl["dry"] == 0 and fl["series"] == [None, 1, 1, 1], fl)
    check("flag finder: the flag changes before the health cell", fl["first_change_s"] < next(x for x in fr["words"] if x["addr"] == HP)["first_change_s"])

    # ---- water measure
    a = os.path.join(d, "wet.png"); b = os.path.join(d, "dry.png"); shot(a, True); shot(b, False)
    ma = WB.water_measure(a, [0, 0.5, 1, 1], w["rule"]); mb = WB.water_measure(b, [0, 0.5, 1, 1], w["rule"])
    check("water measure: bright blue floor = water, dark floor = none", ma["water_pct"] > 80 and mb["water_pct"] == 0, (ma, mb))

    # ---- plan
    pl = WB.plan(prof, "SW1", prefix="wbt")
    check("plan: A1, B (with the switch), A2", [r["run"] for r in pl["runs"]] == ["A1", "B", "A2"] and pl["runs"][1]["env"] == {"TEST_SW": "1"}
          and pl["runs"][0]["env"] == {} and "TEST_SW=1" in pl["runs"][1]["cmd"])

    # ---- learn run (fake harness, fake memory)
    logs = []
    r = WB.learn(prof, tag="wbt_learn", log=logs.append, popen=fake_harness(lambda sw: True), mem_factory=FakeMem, pid_finder=lambda n: 4242, procs=[])
    lj = json.loads(get(os.path.join(r["out_dir"], "water_learn.json")))
    check("learn: no sampler error", r["sampler_error"] is None, r["sampler_error"])
    check("learn: position group found", any(POS in g["addrs"] for g in lj.get("position", {}).get("groups", [])), lj.get("position"))
    check("learn: flag candidate found", FLAG in [x["addr"] for x in lj["flags"]["words"]], [hex(x["addr"]) for x in lj["flags"]["words"]][:10])
    check("learn: dense trace written", os.path.isfile(os.path.join(r["out_dir"], "dense_trace.npz")) and lj["dense"]["samples"] > 5)
    check("learn: lock released", get(prof["lock_file"]).startswith("free"))
    try:
        WB.learn(prof, tag="wbt_learn", log=logs.append, popen=fake_harness(lambda sw: True), mem_factory=FakeMem, pid_finder=lambda n: 4242, procs=[])
        check("learn: an existing tag is refused", False)
    except RuntimeError as e:
        check("learn: an existing tag is refused", "refusing to overwrite" in str(e))

    # ---- A -> B -> A: water visible inside in the baselines, gone with the switch; the game says dry inside
    res = WB.run_aba(prof, "SW1", log=logs.append, popen=fake_harness(lambda sw: not sw), mem_factory=FakeMem, pid_finder=lambda n: 4242,
                     procs=[], prefix="wbt1")
    s = res["spots"]
    check("aba: all spots reached", all(s[r_][k]["reached"] for r_ in ("A1", "B", "A2") for k in ("inside", "outside")), json.dumps(s)[:600])
    check("aba: inside A1 = rendering (visible, game says dry)", s["A1"]["inside"]["verdict"].startswith("rendering") and not s["A1"]["inside"]["game_in_water"])
    check("aba: inside B = ok", s["B"]["inside"]["verdict"].startswith("ok"))
    check("aba: outside wet in all three runs", all(s[r_]["outside"]["game_in_water"] and s[r_]["outside"]["water_visible"] for r_ in ("A1", "B", "A2")))
    check("aba: verdict = the switch removes the water inside", res["verdict"].startswith("the switch removes"), res["verdict"])
    check("aba: picture + results + traces written", all(os.path.isfile(os.path.join(res["out_dir"], f)) for f in
                                                          ("results.json", "water_aba_SW1.png", "trace_A1.csv", "trace_B.csv", "trace_A2.csv")))
    check("aba: report text", "verdict: the switch removes" in WB.report(res["out_dir"]))

    # ---- A -> B -> A where the switch changes nothing
    res2 = WB.run_aba(prof, "SW1", log=logs.append, popen=fake_harness(lambda sw: True), mem_factory=FakeMem, pid_finder=lambda n: 4242,
                      procs=[], prefix="wbt2")
    check("aba: a switch that changes nothing -> no change", res2["verdict"].startswith("no change"), res2["verdict"])

    # ---- verdict rules
    ins = lambda vis, wet: {"reached": True, "water_visible": vis, "game_in_water": wet}
    out_ok = ins(True, True)
    check("verdict: outside dry with the switch is not acceptable",
          WB.aba_verdict({"A1": {"inside": ins(True, False), "outside": out_ok}, "B": {"inside": ins(False, False), "outside": ins(False, False)},
                          "A2": {"inside": ins(True, False), "outside": out_ok}}).startswith("not acceptable"))
    check("verdict: baselines that disagree -> unknown",
          WB.aba_verdict({"A1": {"inside": ins(True, False), "outside": out_ok}, "B": {"inside": ins(False, False), "outside": out_ok},
                          "A2": {"inside": ins(False, False), "outside": out_ok}}).startswith("unknown"))

    # ---- safety: a taken lock refuses a live run
    put(prof["lock_file"], "Salem 2026-12-08 00:00 something\n")
    try:
        WB.run_aba(prof, "SW1", log=logs.append, popen=fake_harness(lambda sw: True), mem_factory=FakeMem, pid_finder=lambda n: 4242, procs=[], prefix="wbt3")
        check("safety: taken lock refuses", False)
    except RuntimeError as e:
        check("safety: taken lock refuses", "GAME_LOCK is taken" in str(e))

    # ---- proxy flag (height below the water): a respawn reads pos_y = 0.0, which is not a height (run wb12080939_a2)
    pw = json.loads(json.dumps(prof)); w = pw["water_boundary"]
    w["flag"] = {"cell": "pos_y", "wet_below": 40.4, "valid_above": 30.0}
    w["spots"] = [{"id": "inside", "expect": "dry", "window": [0.0, 1.0], "box": [0.0, 0.5, 1.0, 1.0]}]
    rows = [{"t": 0.1, "pos_x": 1.0, "pos_y": 41.0, "pos_z": 1.0}, {"t": 0.5, "pos_x": 1.0, "pos_y": 0.0, "pos_z": 1.0},
            {"t": 0.9, "pos_x": 1.0, "pos_y": 41.04, "pos_z": 1.0}]
    ev = WB.evaluate_run(pw, "noshots", rows, log=lambda *a: None)["inside"]
    check("proxy: respawn pos_y 0.0 is ignored (dry)", ev["game_in_water"] is False and "ignored" in ev.get("flag_ignored", ""))
    rows[1]["pos_y"] = 39.0
    ev = WB.evaluate_run(pw, "noshots", rows, log=lambda *a: None)["inside"]
    check("proxy: a real height below the water counts (wet)", ev["game_in_water"] is True and "flag_ignored" not in ev)
    del w["flag"]["valid_above"]; rows[1]["pos_y"] = 0.0
    ev = WB.evaluate_run(pw, "noshots", rows, log=lambda *a: None)["inside"]
    check("proxy: without valid_above the old rule stays", ev["game_in_water"] is True)

    # ---- picture measure: median of the window's pictures, not the one in the middle (run wb12080939_a1: death frame)
    sd = os.path.join(pw["results_root"], "med_shots"); os.makedirs(sd, exist_ok=True); sl = []
    for i, (t, water) in enumerate(((0.1, True), (0.3, True), (0.5, False), (0.7, True), (0.9, True))):
        p = os.path.join(sd, "med_%03ds_client.png" % i); shot(p, water); sl.append({"t": t, "path": p})
    put(os.path.join(pw["results_root"], "result_med.json"), json.dumps({"shots": sl}))
    ev = WB.evaluate_run(pw, "med", rows, log=lambda *a: None)["inside"]
    check("picture: one middle picture (death frame) says no water", ev.get("water_pct_one_shot", 100) < 20)
    check("picture: the median of 5 pictures says water visible", ev["water_visible"] is True and "median of 5" in ev.get("water_pct_how", ""))
    check("picture: every picture value is reported", len(ev.get("water_pct_each", [])) == 5)
    print("test folder left in place (nothing deleted): " + d)
    print("ALL OK" if ok else "FAILED")
    return 0 if ok else 1


class TestWaterBoundary(unittest.TestCase):
    def test_all_checks(self):
        self.assertEqual(main(), 0, "a check failed: see the FAIL lines above")


if __name__ == "__main__":
    sys.exit(main())
