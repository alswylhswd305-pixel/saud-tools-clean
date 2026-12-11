# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Test of the SAUD Physics Inspector (physics_inspector.py). No game is started.
  1. synthetic: invented PC / RPCS3 traces with one planted fault each (gravity, floor penetration, render-only, not
     repeatable, own-simulation judge) -> the rule must give the planted class;
  2. recorded: the REAL Ratchet Water Boundary run 20261208_135539_water_aba_DECKSKIP2 (copied into fixtures\\, the
     original folder is untouched) -> fixed expected numbers;
  3. live-memory layer: locate_base on an invented process image, ELF signature of an invented ELF, and on Windows a
     real read-only ReadProcessMemory of THIS python process;
  4. determinism: everything is run twice and the two JSON outputs must be byte-identical.
  python test_physics_inspector.py        prints ALL OK at the end
  python -m unittest test_physics_inspector
"""
import copy, csv, hashlib, json, math, os, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import physics_inspector as P            # noqa: E402

ok = True
FIX = os.path.join(HERE, "fixtures", "ratchet_wb12081355_deckskip2")


def check(name, cond, extra=""):
    global ok
    print(("OK   " if cond else "FAIL ") + name + ("  " + str(extra) if extra and not cond else ""))
    ok = ok and bool(cond)


PROF = {"title_id": "TEST00000", "up_axis": "y", "valid": {"up_above": 1.0}, "move_min": 0.2,
        "arcs": {"min_samples": 5, "max_rms": 0.3, "min_rise": 0.5, "max_s": 3.0},
        "tolerances": {"jump_rise": 0.05, "jump_airtime": 0.10, "gravity_fit": 0.10},
        "water": {"proxy_surface_y": 4.0, "proxy_margin": 0.0, "visible_pct": 20},
        "states": {"deck": {"expect": "dry", "window": [0, 20]}, "sea": {"expect": "wet", "window": [0, 20]}},
        "subsystems": {"gravity": {"subsystem": "jump", "suspect_functions": ["func_jump"]},
                       "collision": {"subsystem": "floor", "suspect_functions": ["func_floor"]}},
        "known_issues": [{"id": "T-1", "title": "test", "kinds": ["gravity"]}]}


def world(g=9.8, floor=5.0, sink=0.0, dt=0.1, secs=20, y0=None):
    """Player walks on a floor at height `floor`, jumps at 5 s and 12 s (v0 = 6 u/s, gravity g), sinks `sink` units
    into the floor from 15 s (a collision fault when > 0)."""
    rows, t = [], 0.0
    while t <= secs + 1e-9:
        y = floor if y0 is None else y0
        for tj in (5.0, 12.0):
            tau = t - tj
            if 0 <= tau <= 2 * 6.0 / g:
                y = floor + 6.0 * tau - 0.5 * g * tau * tau
        if t >= 15:
            y = floor - sink
        rows.append({"t": round(t, 3), "pos_x": round(1.5 * t, 4), "pos_y": round(y, 4), "pos_z": 3.0})
        t += dt
    return rows


def write_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    return path


def cls_of(fs, metric):
    return [f["class"] for f in fs if f["metric"] == metric]


def run_all(tmp):
    res = {}
    pc = P.metrics(world(), PROF)
    check("synthetic: 2 jump arcs found", len(pc.get("_arcs", [])) == 2, pc.get("_arcs"))
    check("synthetic: gravity fit = 9.8 +- 0.05", abs(pc["gravity_fit"][1] - 9.8) < 0.05, pc.get("gravity_fit"))
    check("synthetic: speed 1.5 u/s", abs(pc["speed"][1] - 1.5) < 0.01, pc.get("speed"))
    # 1 identical -> no fault
    fs = P.classify(PROF, "deck", pc, P.metrics(world(), PROF))
    check("same sim as reference -> 0 faults", not [f for f in fs if f["class"] in ("render", "physics", "collision")])
    res["same"] = P.summarize(fs)
    # 2 gravity differs -> physics
    fs = P.classify(PROF, "deck", pc, P.metrics(world(g=12.0), PROF))
    check("gravity 9.8 vs 12.0 -> physics", "physics" in cls_of(fs, "gravity_fit"), cls_of(fs, "gravity_fit"))
    check("airtime differs -> physics (timing)", "physics" in cls_of(fs, "jump_airtime"))
    gf = [f for f in fs if f["metric"] == "gravity_fit"][0]
    check("finding has the shared schema", all(k in gf for k in P.SCHEMA), [k for k in P.SCHEMA if k not in gf])
    check("suspect functions come from the profile", gf["suspect_functions"] == ["func_jump"])
    check("known issue linked", gf["known_issue"] == "T-1")
    check("rpcs3_value + relative delta for an rpcs3 reference", gf["rpcs3_value"] == 12.0 and gf["delta"] == round((gf["pc_value"] - 12.0) / 12.0, 4), gf)
    res["gravity"] = P.summarize(fs)
    # 3 floor penetration -> collision
    fs = P.classify(PROF, "deck", P.metrics(world(sink=0.8), PROF), P.metrics(world(), PROF))
    check("sinks 0.8 into the floor -> collision", "collision" in cls_of(fs, "min_height"), cls_of(fs, "min_height"))
    res["collision"] = P.summarize(fs)
    # 4 sim equal, image differs -> render (R2)
    img = {"kind": "image_water", "metric": "water_pct", "pc": 70.0, "ref": 5.0, "reference": "rpcs3"}
    fs = P.classify(PROF, "deck", pc, P.metrics(world(), PROF), None, img)
    check("sim equal + image differs -> render (R2)", "render" in cls_of(fs, "water_pct"), cls_of(fs, "water_pct"))
    check("R2 finding is not physics", not [f for f in fs if f["class"] in ("physics", "collision")])
    res["render"] = P.summarize(fs)
    # 5 image equal, sim differs -> physics, not render
    img2 = dict(img, pc=6.0)
    fs = P.classify(PROF, "deck", pc, P.metrics(world(g=12.0), PROF), None, img2)
    check("sim differs + image same -> physics only", "render" not in [f["class"] for f in fs] and "physics" in [f["class"] for f in fs])
    # 6 R0 not repeatable
    fs = P.classify(PROF, "deck", pc, None, P.metrics(world(g=12.0), PROF))
    check("two PC baselines disagree -> unknown (R0)", "unknown" in cls_of(fs, "gravity_fit:repeatability"))
    # 7 R3 own-simulation judge
    imv = {"kind": "image_water", "metric": "water_pct", "pc": 60.0, "ref": None, "effect_visible": True}
    fs = P.classify(PROF, "deck", pc, None, None, imv)
    check("dry spot, water visible, sim dry -> render (R3, low)", cls_of(fs, "verdict") == ["render"])
    fs = P.classify(PROF, "deck", P.metrics(world(floor=3.0), PROF), None, None, imv)
    check("dry spot, sim in water -> physics (R3)", cls_of(fs, "verdict") == ["physics"])
    fs = P.classify(PROF, "sea", P.metrics(world(floor=3.0), PROF), None, None, imv)
    check("wet spot, sim in water, visible -> ok", cls_of(fs, "verdict") == ["ok"])
    # 8 CLI inspect end to end (writes findings.json, refuses to overwrite)
    a, b = write_csv(os.path.join(tmp, "pc.csv"), world()), write_csv(os.path.join(tmp, "ref.csv"), world(g=12.0))
    prof_dir = os.path.join(tmp, "profiles"); os.makedirs(prof_dir, exist_ok=True)
    with open(os.path.join(prof_dir, "TEST00000.json"), "w") as fh:
        json.dump(PROF, fh)
    old = P.PROFILES; P.PROFILES = prof_dir
    try:
        out = os.path.join(tmp, "out1")
        rc = P.main(["inspect", "--game", "TEST00000", "--state", "deck", "--pc", a, "--ref", b, "--out", out])
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            fj = json.load(fh)
        check("CLI inspect writes findings.json", rc == 0 and fj["summary"]["physics"] >= 2, fj["summary"])
        try:
            P.main(["inspect", "--game", "TEST00000", "--state", "deck", "--pc", a, "--ref", b, "--out", out]); refused = False
        except RuntimeError:
            refused = True
        check("CLI refuses to overwrite an earlier result", refused)
        res["cli"] = {k: v for k, v in fj.items() if k not in ("made",)}
        for f in res["cli"]["findings"]:
            f["evidence_paths"] = [os.path.basename(x) for x in f["evidence_paths"]]
    finally:
        P.PROFILES = old
    # 9 recorded real run (Ratchet DECKSKIP2)
    prof = P.load_profile("BCES00301")
    r, fs, per_run = P.from_water_dir(prof, FIX)
    wf, wm = P.whole_run_physics(prof, per_run); fs += wf
    v = [f for f in fs if f["state_id"] == "inside" and f["metric"] == "verdict"]
    check("recorded: inside verdict = render (R3, low confidence)", [f["class"] for f in v] == ["render"], v)
    a1m = P.metrics(P.window(per_run["A1"]["rows"], [114, 126]), prof)
    check("recorded: inside A1 median pos_y 41.044 (= results.json pos_y 41.044)", abs(a1m["pos_y"][1] - 41.044) < 0.002, a1m.get("pos_y"))
    check("recorded: inside A1 simulation says dry (0 wet samples)", a1m["in_water"][1] == 0 and a1m["_water"]["wet_samples"] == 0, a1m.get("_water"))
    check("recorded: verdict cites the reviewed pictures", "REVIEWED" in v[0]["note"], v[0]["note"])
    py = [f for f in fs if f["metric"] == "pos_y:switch_B"]
    check("recorded: switch B does not move the player height (|d| <= 0.25)", py and py[0]["class"] == "ok", py)
    pi = [f for f in fs if f["metric"] == "water_pct:repeatability"]
    check("recorded: picture measure A1 73.19 vs A2 19.58 -> not repeatable", pi and pi[0]["class"] == "unknown" and pi[0]["pc_value"] == 73.19 and pi[0]["reference_value"] == 19.58, pi)
    jr = {run: m["jump_rise"][1] for run, m in wm.items()}
    check("recorded: jump arcs in A1 and B (rise 2.221 both), none in A2", jr == {"A1": 2.221, "B": 2.221}, jr)
    out_ = [f for f in fs if f["state_id"] == "outside"]
    check("recorded: outside spot not reached -> unknown", out_ and out_[0]["class"] == "unknown", out_)
    check("recorded: no physics/collision fault claimed", not [f for f in fs if f["class"] in ("physics", "collision")])
    res["recorded"] = {"summary": P.summarize(fs), "findings": [dict(f, evidence_paths=[os.path.basename(x) for x in f["evidence_paths"]]) for f in fs]}
    # 10 live-memory layer
    img = bytearray(0x10000); sig1 = bytes(range(64)); sig2 = bytes(range(64, 128))
    img[0x1000:0x1040] = sig1; img[0x3000:0x3040] = sig2; img[0x8000:0x8040] = sig1   # a decoy copy of sig1 only
    HOST = 0x7000000
    rd = lambda h, n: bytes(img[h - HOST:h - HOST + n]) if 0 <= h - HOST and h - HOST + n <= len(img) else None
    base, chk = P.locate_base(rd, [(HOST, len(img))], (0x10000, sig1, 0x12000, sig2))
    check("locate_base: guest base from a 2-part signature", base == HOST + 0x1000 - 0x10000, hex(base or 0))
    elf = bytearray(0x3000); elf[:4] = b"\x7fELF"; struct.pack_into(">Q", elf, 0x20, 0x40); struct.pack_into(">HH", elf, 0x36, 56, 1)
    struct.pack_into(">IIQQQQ", elf, 0x40, 1, 5, 0x100, 0x10000, 0x10000, 0x2500); elf[0x100:0x140] = sig1
    ep = os.path.join(tmp, "t.elf")
    with open(ep, "wb") as fh:
        fh.write(bytes(elf))
    s = P.elf_signature(ep)
    check("elf_signature: first PT_LOAD at 0x10000", s[0] == 0x10000 and s[1] == sig1 and s[2] == 0x12000, s[:1])
    gm = bytearray(0x200); struct.pack_into(">3f", gm, 0x40, 32.25, 41.04, 43.25); struct.pack_into(">3f", gm, 0x100, 32.25, 99.0, 43.25)
    hits = P.find_f32x3(lambda a, n: bytes(gm[a:a + n]), [(0, len(gm))], (32.2, 41.0, 43.3), 0.2)
    check("find_f32x3: one candidate at 0x40", [h["addr"] for h in hits] == ["0x00000040"], hits)
    if os.name == "nt":
        import ctypes
        buf = ctypes.create_string_buffer(bytes(sig1) + b"\0" * 0x1FC0 + bytes(sig2), 0x2100)
        m = P.ProcMem(os.getpid())
        try:
            got = m.read(ctypes.addressof(buf), 64)
            check("Windows: ReadProcessMemory of this process (read-only handle)", got == sig1)
        finally:
            m.close()
    return res


class T(unittest.TestCase):
    def test_all(self):
        global ok
        ok = True
        outs = []
        for i in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                outs.append(json.dumps(run_all(tmp), sort_keys=True, ensure_ascii=False))
        h = [hashlib.sha256(o.encode("utf-8")).hexdigest()[:16] for o in outs]
        check("deterministic: run 1 and run 2 give identical JSON (%s)" % h[0], outs[0] == outs[1], h)
        self.assertTrue(ok)


if __name__ == "__main__":
    r = unittest.main(exit=False, verbosity=0)
    print("ALL OK" if ok and r.result.wasSuccessful() else "FAILED")
    sys.exit(0 if ok and r.result.wasSuccessful() else 1)
