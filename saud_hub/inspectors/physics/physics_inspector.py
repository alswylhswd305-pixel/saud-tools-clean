# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""physics_inspector.py -- SAUD Physics Inspector (SAUD Hub, Diagnose). DIAGNOSIS ONLY: it never writes into a game,
never starts a game, never changes a build.

Question it answers: at ONE game state, does the game's SIMULATION on our PC build (guest memory: positions, heights,
water state, jump arcs) match the reference (RPCS3, or a second PC baseline), and is a visible fault a RENDER fault or a
PHYSICS / COLLISION fault?

  python physics_inspector.py known   --game BCES00301                 known physics issues of a game (regression cases,
                                                                       each with its source file:line; read this FIRST)
  python physics_inspector.py inspect --game G --state S --pc PC.csv [--ref RPCS3.csv] [--pc2 PC_AGAIN.csv]
                                      [--image-pc SHOT.png --image-ref SHOT.png | --imgdiff report.json] [--out DIR]
  python physics_inspector.py water   --game G --dir partswitch_results\\<stamp>_water_aba_<SW> [--out DIR] [--annotate]
                                      reads a finished Water Boundary A -> B -> A (fcg_waterboundary.py, unchanged)
  python physics_inspector.py sample  --game G --target pc|rpcs3 --secs N --out T.csv [--period 0.1]
                                      read-only trace of the profile cells from an ALREADY RUNNING game (attaches only)
  python physics_inspector.py locate-base --image rpcs3.exe --elf EBOOT.elf      guest base of any process by ELF signature
  python physics_inspector.py find-cell --target rpcs3 --game G --near X,Y,Z [--tol 0.5]   f32x3 candidates in guest RAM
  python physics_inspector.py schema                                   the shared finding schema (same as Geometry Inspector)

Finding (JSON, shared schema): {game, state_id, kind, class (render|physics|collision|unknown), metric, pc_value,
rpcs3_value, delta, suspect_functions[], evidence_paths[]} + extras (rule, reference, tolerance, confidence,
known_issue, known_notes, note).

RENDER vs PHYSICS RULE (explicit, numbers only; classify() below):
  R0  A metric that differs between two PC baselines (A1 vs A2) by more than its tolerance is NOT REPEATABLE -> class
      "unknown" for that metric; nothing is concluded from it.
  R1  A simulation metric (guest memory) differs from the reference by more than its tolerance -> "physics"
      ("collision" when the metric is a collision kind: floor penetration, blocked/through movement).
  R2  All simulation metrics of the state match the reference within tolerance, but the image metric differs -> "render".
  R3  No reference for the simulation: the game's own simulation is used as the judge. Image shows the effect (e.g. water
      visible) but the simulation says the opposite (player height above the measured water surface, flag dry) ->
      "render" with confidence "low (no RPCS3 sim reference)". Simulation says the effect (in water at a dry spot) ->
      "physics" (low). Neither -> "unknown".
  Tolerances come from the per-game profile (physics_profiles\\<TITLE>.json) and are never fitted to make a run pass.
Nothing here lowers water, removes geometry or uses coordinates as a fix: profile coordinates are MEASURED REFERENCE
values with their source, used only to compare.
Own code (Salem, 2026-12-08). Uses (unchanged, imported): ..\\..\\fcg_waterboundary.py (GuestMem, water_measure),
..\\..\\..\\sf_devmem.py; calls annotate_shot.ps1 (unchanged) for the red-box pictures.
"""
import argparse, csv, datetime, json, math, os, re, statistics, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
HUB = os.path.abspath(os.path.join(HERE, "..", ".."))                 # sfauto\tools\saud_hub
TOOLS = os.path.dirname(HUB)                                           # sfauto\tools
SUITE = os.path.abspath(os.path.join(TOOLS, "..", ".."))               # ps3recomp-v020-test
PROFILES = os.path.join(HERE, "physics_profiles")
RESULTS = os.path.join(HERE, "results")
VERSION = "physinsp-1"
SCHEMA = ["game", "state_id", "kind", "class", "metric", "pc_value", "rpcs3_value", "delta", "suspect_functions",
          "evidence_paths"]
CLASSES = ("render", "physics", "collision", "unknown")
COLLISION_KINDS = {"collision"}
SIM_KINDS = {"object_position", "ground_height", "movement", "gravity", "physics_timing", "water_level", "buoyancy",
             "collision", "water_state"}
IMAGE_KINDS = {"image_water", "image_diff"}
DEFAULT_TOL = {"object_position": 1.0, "ground_height": 0.25, "movement": 0.15, "gravity": 0.15, "physics_timing": 0.10,
               "water_level": 0.10, "buoyancy": 0.25, "collision": 0.25, "water_state": 0, "image_water": 15.0,
               "image_diff": 0.05}
REL_KINDS = {"movement", "gravity", "physics_timing"}                  # tolerance is relative (fraction) for these


def now_s():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


# ------------------------------------------------------------------------------------------------ profiles + knowledge
def profile_path(game):
    g = re.sub(r"[^A-Za-z0-9]", "", game.split("_")[0]).upper()
    return os.path.join(PROFILES, g + ".json")


def load_profile(game):
    p = profile_path(game)
    with open(p, encoding="utf-8-sig") as f:
        prof = json.load(f)
    prof["_path"] = p
    return prof


def tol_of(profile, kind, metric=""):
    t = dict(DEFAULT_TOL); t.update(profile.get("tolerances", {}))
    return float(t.get(metric, t.get(kind, 0.0)))


def fix_memory_notes(words, game="", limit=3, path=None):
    """Old knowledge first: the best matching notes of hub_cache\\fix_memory.json (read-only) as 'file:line: text'."""
    path = path or os.path.join(HUB, "hub_cache", "fix_memory.json")
    try:
        with open(path, encoding="utf-8") as f:
            ents = json.load(f).get("entries", [])
    except (OSError, ValueError):
        return []
    ws = [w.lower() for w in words if w]
    scored = []
    for e in ents:
        t = ((e.get("heading") or "") + " " + (e.get("text") or "")).lower()
        s = sum(t.count(w) for w in ws)
        if s and (not game or not e.get("games") or game in e.get("games", [])):
            scored.append((-s, e.get("file", ""), e.get("line", 0), e))
    scored.sort(key=lambda x: x[:3])
    out = []
    for _, f, ln, e in scored[:limit]:
        out.append("%s:%s: %s" % (os.path.basename(str(f).replace("\\", "/")), ln, re.sub(r"\s+", " ", e.get("text", ""))[:160]))
    return out


def suspects_for(profile, kind):
    sub = profile.get("subsystems", {}).get(kind, {})
    return list(sub.get("suspect_functions", [])), sub.get("subsystem", "")


def known_for(profile, kind, state_id):
    for k in profile.get("known_issues", []):
        if kind in k.get("kinds", []) and (not k.get("states") or state_id in k["states"]):
            return k
    return None


# ------------------------------------------------------------------------------------------------ traces
def read_trace(path):
    """CSV with column t (s) and the cells (the Water Boundary trace format: pos_x,pos_y,pos_z,<u32 cells>)."""
    rows = []
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            row = {}
            for k, v in r.items():
                try:
                    row[k] = float(v) if v not in ("", None) else None
                except ValueError:
                    row[k] = None
            rows.append(row)
    return rows


def window(rows, w):
    if not w:
        return list(rows)
    return [r for r in rows if r.get("t") is not None and w[0] <= r["t"] <= w[1]]


def valid(rows, profile):
    """Drops samples that are not a real state (e.g. pos_y = 0.0 during death/respawn, measured in run wb12080939_a2)."""
    v = profile.get("valid", {}); up = "pos_" + profile.get("up_axis", "y")
    lo = v.get("up_above"); hi = v.get("up_below")
    out, bad = [], 0
    for r in rows:
        y = r.get(up)
        if y is None or (lo is not None and y <= lo) or (hi is not None and y >= hi):
            bad += 1; continue
        out.append(r)
    return out, bad


def _med(v):
    return statistics.median(v) if v else None


def m_position(rows):
    p = {a: _med([r["pos_" + a] for r in rows if r.get("pos_" + a) is not None]) for a in "xyz"}
    return p if all(v is not None for v in p.values()) else None


def m_speed(rows, profile):
    """Median horizontal speed (units/s) over samples that moved (> move_min units/s)."""
    up = profile.get("up_axis", "y"); hz = [a for a in "xyz" if a != up]; mn = profile.get("move_min", 0.2)
    sp = []
    for a, b in zip(rows, rows[1:]):
        dt = b["t"] - a["t"]
        if dt <= 0 or any(r.get("pos_" + c) is None for r in (a, b) for c in hz):
            continue
        v = math.hypot(*[(b["pos_" + c] - a["pos_" + c]) for c in hz]) / dt
        if v > mn:
            sp.append(v)
    return {"median": round(_med(sp), 3), "samples": len(sp)} if sp else None


def arcs(rows, profile):
    """Free-flight arcs (jumps / falls) in the up axis: runs of samples whose height fits a parabola with a < 0. Gravity
    g = -2a (units/s^2) per arc; arc time = time between leaving and getting back to the start height. Plateaus (stairs,
    upper deck) do not fit a parabola and are dropped by the residual limit."""
    up = "pos_" + profile.get("up_axis", "y"); P = profile.get("arcs", {})
    min_n, max_rms, min_rise = int(P.get("min_samples", 5)), float(P.get("max_rms", 0.3)), float(P.get("min_rise", 0.5))
    pts = [(r["t"], r[up]) for r in rows if r.get(up) is not None]
    out, i = [], 0
    while i < len(pts) - min_n:
        if pts[i + 1][1] - pts[i][1] < 0.05:                            # an arc starts with a rise
            i += 1; continue
        j = i + 1
        while j < len(pts) - 1 and not (pts[j + 1][1] <= pts[i][1] + 0.05 and pts[j][1] > pts[j + 1][1]):
            j += 1
            if pts[j][0] - pts[i][0] > float(P.get("max_s", 3.0)):
                break
        seg = pts[i:j + 1]                                              # take-off .. last sample in the air
        if len(seg) >= min_n and max(y for _, y in seg) - seg[0][1] >= min_rise:
            fit = _parabola(seg)
            if fit and fit[0] < 0 and fit[3] <= max_rms:
                out.append({"t0": round(seg[0][0], 2), "t1": round(seg[-1][0], 2), "n": len(seg),
                            "g": round(-2 * fit[0], 2), "rise": round(max(y for _, y in seg) - seg[0][1], 3),
                            "airtime": round(seg[-1][0] - seg[0][0], 3), "rms": round(fit[3], 4)})
        i = j + 1
    return out


def arc_metrics(a):
    """Jump/fall arc numbers: rise (apex - take-off height), airtime (s) and the parabola-fit acceleration. The fit is
    NOT pure gravity when the game glides or hovers (Ratchet's helicopter): compare it only with the same move on the
    reference, never as an absolute value."""
    return {"jump_rise": ("gravity", round(_med([x["rise"] for x in a]), 3)),
            "jump_airtime": ("physics_timing", round(_med([x["airtime"] for x in a]), 3)),
            "gravity_fit": ("gravity", round(_med([x["g"] for x in a]), 2)), "_arcs": a}


def _parabola(seg):
    t0 = seg[0][0]; xs = [t - t0 for t, _ in seg]; ys = [y for _, y in seg]; n = len(xs)
    S = [sum(x ** k for x in xs) for k in range(5)]; T = [sum((x ** k) * y for x, y in zip(xs, ys)) for k in range(3)]
    M = [[S[4], S[3], S[2], T[2]], [S[3], S[2], S[1], T[1]], [S[2], S[1], S[0], T[0]]]
    for c in range(3):                                                  # Gauss-Jordan, 3x3
        p = max(range(c, 3), key=lambda r: abs(M[r][c]))
        if abs(M[p][c]) < 1e-12:
            return None
        M[c], M[p] = M[p], M[c]
        for r in range(3):
            if r != c:
                f = M[r][c] / M[c][c]
                M[r] = [a - f * b for a, b in zip(M[r], M[c])]
    a, b, c = (M[k][3] / M[k][k] for k in range(3))
    rms = math.sqrt(sum((a * x * x + b * x + c - y) ** 2 for x, y in zip(xs, ys)) / n)
    return a, b, c, rms


def water_state(rows, profile):
    """In water? Game flag cell if the profile has one, else the height proxy (profile water.proxy). Also the simulated
    water surface height when the profile names a cell for it."""
    W = profile.get("water", {}); up = "pos_" + profile.get("up_axis", "y")
    if not W:
        return None
    if W.get("flag_cell"):
        vals = [r.get(W["flag_cell"]) for r in rows if r.get(W["flag_cell"]) is not None]
        wet = [v for v in vals if v in W.get("wet_values", [1])]
        kind = "game flag " + W["flag_cell"]
    else:
        surf = W.get("surface_cell")
        wet, vals = [], []
        for r in rows:
            y = r.get(up); s = r.get(surf) if surf else W.get("proxy_surface_y")
            if y is None or s is None:
                continue
            vals.append(y); wet.append(y) if y < s - W.get("proxy_margin", 0.0) else None
        kind = "proxy: %s below %s - %s" % (up, "cell " + surf if surf else "measured surface %s" % W.get("proxy_surface_y"),
                                            W.get("proxy_margin", 0.0))
    res = {"in_water": bool(wet), "wet_samples": len(wet), "samples": len(vals), "kind": kind}
    if W.get("surface_cell"):
        sv = [r.get(W["surface_cell"]) for r in rows if r.get(W["surface_cell"]) is not None]
        res["surface"] = round(_med(sv), 4) if sv else None
    if wet and not W.get("flag_cell") and res.get("surface") is not None:
        res["buoyancy_depth"] = round(_med([res["surface"] - y for y in wet]), 4)
    return res


def metrics(rows, profile):
    """All simulation metrics of one trace window -> {metric: (kind, value)}."""
    rows, bad = valid(rows, profile)
    out = {"_samples": len(rows), "_ignored": bad}
    p = m_position(rows)
    if p:
        out["pos_x"] = ("object_position", round(p["x"], 3)); out["pos_y"] = ("ground_height", round(p["y"], 3))
        out["pos_z"] = ("object_position", round(p["z"], 3))
        ups = [r["pos_" + profile.get("up_axis", "y")] for r in rows if r.get("pos_" + profile.get("up_axis", "y")) is not None]
        out["min_height"] = ("collision", round(min(ups), 3))
    s = m_speed(rows, profile)
    if s:
        out["speed"] = ("movement", s["median"])
    a = arcs(rows, profile)
    if a:
        out.update(arc_metrics(a))
    w = water_state(rows, profile)
    if w:
        out["in_water"] = ("water_state", 1 if w["in_water"] else 0); out["_water"] = w
        if w.get("surface") is not None:
            out["water_surface"] = ("water_level", w["surface"])
        if w.get("buoyancy_depth") is not None:
            out["buoyancy_depth"] = ("buoyancy", w["buoyancy_depth"])
    return out


def image_water_pct(path, box, profile):
    """Share of 'water-looking' pixels in box -- fcg_waterboundary.water_measure (unchanged), profile water.image_rule."""
    sys.path.insert(0, HUB)
    import fcg_waterboundary as WB
    return WB.water_measure(path, box, profile.get("water", {}).get("image_rule", {"luma_min": 120, "blue_minus_red_min": 8}))["water_pct"]


# ------------------------------------------------------------------------------------------------ comparison + rule
def _delta(kind, metric, a, b):
    if a is None or b is None:
        return None
    if kind in REL_KINDS:
        return round((a - b) / b, 4) if b else None
    return round(a - b, 4)


def finding(profile, state_id, kind, metric, pc, ref, reference, evidence, cls=None, rule="", confidence="", note=""):
    sf, subsys = suspects_for(profile, kind)
    k = known_for(profile, kind, state_id)
    f = {"game": profile.get("title_id"), "state_id": state_id, "kind": kind, "class": cls or "unknown", "metric": metric,
         "pc_value": pc, "rpcs3_value": ref if reference == "rpcs3" else None, "delta": _delta(kind, metric, pc, ref),
         "suspect_functions": sf, "evidence_paths": list(evidence), "reference": reference,
         "reference_value": ref, "tolerance": tol_of(profile, kind, metric),
         "tolerance_kind": "relative" if kind in REL_KINDS else "absolute", "rule": rule, "confidence": confidence,
         "subsystem": subsys, "known_issue": k.get("id") if k else None, "note": note}
    return f


def mismatch(f):
    d = f.get("delta")
    return d is not None and abs(d) > f["tolerance"]


def classify(profile, state_id, pc_m, ref_m=None, pc2_m=None, image=None, evidence=(), reference="rpcs3"):
    """The render vs physics rule (R0-R3 in the module text). pc_m/ref_m/pc2_m = metrics(); image = {"metric", "kind",
    "pc", "ref", "effect_visible": bool|None}. Returns the findings list (one per compared metric + one verdict)."""
    out = []
    names = [m for m in pc_m if not m.startswith("_")]
    unrepeatable = set()
    if pc2_m:                                                           # R0
        for m in names:
            if m in pc2_m and not m.startswith("_"):
                kind = pc_m[m][0]
                f = finding(profile, state_id, kind, m, pc_m[m][1], pc2_m[m][1], "pc-baseline", evidence,
                            rule="R0 repeatability: PC run vs PC run again")
                if mismatch(f):
                    f["class"] = "unknown"; f["note"] = "not repeatable between two PC baselines; nothing concluded"
                    f["metric"] = m + ":repeatability"; unrepeatable.add(m); out.append(f)
    sim_bad, sim_ok, sim_cmp = [], [], 0
    if ref_m:                                                           # R1
        for m in names:
            if m in ref_m and not m.startswith("_") and m not in unrepeatable:
                kind = pc_m[m][0]; sim_cmp += 1
                f = finding(profile, state_id, kind, m, pc_m[m][1], ref_m[m][1], reference, evidence,
                            rule="R1 simulation vs reference", confidence="measured")
                if mismatch(f):
                    f["class"] = "collision" if kind in COLLISION_KINDS else "physics"; sim_bad.append(f)
                else:
                    f["class"] = "ok"; sim_ok.append(f)
        out += sim_bad + sim_ok
    img_bad = None
    if image and image.get("pc") is not None and image.get("ref") is not None:
        fi = finding(profile, state_id, image.get("kind", "image_diff"), image.get("metric", "image"), image["pc"], image["ref"],
                     image.get("reference", reference), list(evidence) + image.get("evidence", []), rule="image metric")
        img_bad = mismatch(fi); fi["class"] = "ok" if not img_bad else "unknown"; out.append(fi)
        if img_bad and ref_m and not sim_bad and sim_cmp:              # R2
            fi["class"] = "render"; fi["rule"] = "R2 simulation matches the reference (%d metrics), image differs" % sim_cmp
            fi["confidence"] = "measured"
    if not ref_m:                                                       # R3: the game's own simulation is the judge
        vis = image.get("effect_visible") if image else None
        ws = pc_m.get("in_water", (None, None))[1]
        expect = profile.get("states", {}).get(state_id, {}).get("expect")
        if vis is not None and ws is not None and expect in ("dry", "wet"):
            sim_effect = bool(ws)
            if expect == "dry" and vis and not sim_effect:
                cls, why = "render", "water visible in the picture, the simulation says dry (%s)" % pc_m["_water"]["kind"]
            elif expect == "dry" and sim_effect:
                cls, why = "physics", "the simulation says IN WATER at a spot that must be dry"
            elif expect == "wet" and not sim_effect:
                cls, why = "physics", "the simulation says dry at a spot that must be wet"
            elif expect == "wet" and not vis:
                cls, why = "render", "the simulation says in water, no water visible"
            else:
                cls, why = "ok", "picture and simulation agree with the expected state"
            if "in_water" in unrepeatable:
                cls, why = "unknown", "in_water not repeatable between baselines"
            f = finding(profile, state_id, "water_state", "verdict", 1 if vis else 0, 1 if sim_effect else 0, "own-simulation",
                        evidence, cls=cls, rule="R3 no RPCS3 sim reference: picture vs the game's own simulation",
                        confidence="low (no RPCS3 sim reference)", note=why)
            f["delta"] = None; out.append(f)
    return out


def summarize(findings):
    c = {k: 0 for k in CLASSES + ("ok",)}
    for f in findings:
        c[f["class"]] = c.get(f["class"], 0) + 1
    return c


def write_findings(out_dir, payload):
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, "findings.json")
    if os.path.exists(p):
        raise RuntimeError("refusing to overwrite " + p)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=1, ensure_ascii=False)
    return p


# ------------------------------------------------------------------------------------------------ water A->B->A input
def from_water_dir(profile, d, path_map=None):
    """A finished Water Boundary A -> B -> A (results.json + trace_*.csv). Per spot: the metrics of A1, B, A2; R0 between
    A1 and A2; R3 with the picture measure already stored in results.json (water_pct, median of the window pictures)."""
    with open(os.path.join(d, "results.json"), encoding="utf-8") as f:
        res = json.load(f)
    findings, per_run = [], {}
    for run in ("A1", "B", "A2"):
        tp = os.path.join(d, "trace_%s.csv" % run)
        if not os.path.isfile(tp):
            continue
        rows = read_trace(tp)
        per_run[run] = {"trace": tp, "rows": rows, "spots": res.get("spots", {}).get(run, {})}
    for sid, st in profile.get("states", {}).items():
        if st.get("source") != "water_spot":
            continue
        spot = st.get("spot", sid)
        mets = {}
        for run, pr in per_run.items():
            sp = pr["spots"].get(spot, {})
            if not sp.get("reached"):
                continue
            w = st.get("window") or sp.get("t")
            mets[run] = metrics(window(pr["rows"], w), profile)
            mets[run]["_spot"] = sp
        if "A1" not in mets:
            findings.append(finding(profile, sid, "water_state", "reached", None, None, "none", [d], cls="unknown",
                                    rule="state not reached in the baseline run", note="spot %s not reached" % spot))
            continue
        a1 = mets["A1"]; sp = a1["_spot"]
        ev = [per_run["A1"]["trace"], os.path.join(d, "results.json")] + ([sp["shot"]] if sp.get("shot") else [])
        vis_thr = profile.get("water", {}).get("visible_pct", 20)
        img = {"kind": "image_water", "metric": "water_pct", "pc": sp.get("water_pct"),
               "ref": mets["A2"]["_spot"].get("water_pct") if "A2" in mets else None, "reference": "pc-baseline",
               "effect_visible": (sp.get("water_pct") or 0) >= vis_thr if sp.get("water_pct") is not None else None}
        rv = st.get("reviewed_visible")                                 # a person looked at the pictures (old knowledge)
        if rv is not None:
            img["effect_visible"] = bool(rv["value"]); img["reviewed"] = rv
        fs = classify(profile, sid, a1, None, mets.get("A2"), img, ev, reference="pc-baseline")
        for f in fs:                                                    # the picture measure: A1 vs A2 baseline only
            if f["kind"] == "image_water":
                f["rule"] = "R0 repeatability of the picture measure (A1 vs A2)"
                f["metric"] = "water_pct:repeatability"
                f["class"] = "unknown" if mismatch(f) else "ok"
                if mismatch(f):
                    f["note"] = "picture measure not repeatable (A1 %s %% vs A2 %s %%): the pictures stay the evidence" % (f["pc_value"], f["reference_value"])
            if f["metric"] == "verdict":
                each = sp.get("water_pct_each") or []
                f["note"] += "; picture spread in A1 window: %s" % ([p for _, p in each] if each else "one picture")
                if img.get("reviewed"):
                    f["note"] += "; 'visible' taken from the REVIEWED pictures (%s), not from the colour measure (%s %%)" % (
                        img["reviewed"].get("source"), sp.get("water_pct"))
                    f["evidence_paths"] = f["evidence_paths"] + list(img["reviewed"].get("pictures", []))
        if "B" in mets:                                                 # the switch: what changed in the simulation
            for m in ("pos_y", "in_water", "jump_rise", "speed"):
                if m in mets["B"] and m in a1 and not m.startswith("_"):
                    f = finding(profile, sid, a1[m][0], m + ":switch_B", mets["B"][m][1], a1[m][1], "pc-baseline", ev,
                                rule="switch B vs baseline A1 (one change)")
                    f["class"] = "ok" if not mismatch(f) else "unknown"
                    f["note"] = "switch %s" % res.get("switch", {}).get("id")
                    fs.append(f)
        for run, m in mets.items():                                     # the measured physics numbers of each run
            if "_arcs" in m:
                fs.append(finding(profile, sid, "gravity", "jump_rise:%s" % run, m["jump_rise"][1], None, "none",
                                  [per_run[run]["trace"]], cls="unknown", rule="measured only (no reference)",
                                  note="%d arcs: %s" % (len(m["_arcs"]), [(a["t0"], a["g"], a["rise"]) for a in m["_arcs"]][:6])))
        findings += fs
    return res, findings, per_run


def whole_run_physics(profile, per_run):
    """Gravity / arc timing over the whole trace of each run (all states), and A1 vs A2 repeatability of them."""
    out, mets = [], {}
    for run, pr in per_run.items():
        rows, _ = valid(pr["rows"], profile)
        a = arcs(rows, profile)
        if a:
            mets[run] = arc_metrics(a)
    for m in ("jump_rise", "jump_airtime", "gravity_fit"):
        if "A1" in mets and "A2" in mets:
            f = finding(profile, "whole_trace", mets["A1"][m][0], m + ":repeatability", mets["A1"][m][1], mets["A2"][m][1],
                        "pc-baseline", [per_run["A1"]["trace"], per_run["A2"]["trace"]], rule="R0 repeatability (whole trace)",
                        note="arcs A1 %d, A2 %d" % (len(mets["A1"]["_arcs"]), len(mets["A2"]["_arcs"])))
            f["class"] = "unknown" if mismatch(f) else "ok"; out.append(f)
    return out, mets


# ------------------------------------------------------------------------------------------------ pictures
def annotate(findings, shot, box_frac, out_png, annotations_file, caption_en, caption_ar, runner=subprocess.run):
    """Red boxes with English labels (title + detail) through annotate_shot.ps1 (unchanged). Returns the spec path."""
    from PIL import Image
    W, H = Image.open(shot).size
    x0, y0, x1, y1 = box_frac
    bad = [f for f in findings if f["class"] in ("render", "physics", "collision")]
    boxes = []
    for f in bad[:4] or findings[:1]:
        lab = {"render": ("RENDER fault: ", "Render fault: "), "physics": ("PHYSICS fault: ", "Physics fault: "),
               "collision": ("COLLISION fault: ", "Collision fault: ")}.get(f["class"], ("", ""))
        boxes.append({"x": int(x0 * W), "y": int(y0 * H), "w": int((x1 - x0) * W), "h": int((y1 - y0) * H),
                      "en": "%s%s %s" % (lab[0], f["kind"], f["metric"]), "ar": lab[1] + AR_KIND.get(f["kind"], f["kind"])})
    spec = {"in": shot, "out": out_png, "annotations_file": annotations_file, "caption_en": caption_en,
            "caption_ar": caption_ar, "boxes": boxes}
    sp = os.path.splitext(out_png)[0] + "_spec.json"
    with open(sp, "w", encoding="utf-8") as f:
        json.dump(spec, f, ensure_ascii=False, indent=1)
    ps = annotate_script()
    r = runner(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps, "-Spec", sp],
               capture_output=True, text=True, timeout=120)
    return sp, getattr(r, "returncode", None), (getattr(r, "stderr", "") or "")[-400:]


AR_KIND = {"water_state": "water visible while the game says dry", "gravity": "gravity", "ground_height": "ground height",
           "object_position": "object position", "movement": "movement", "physics_timing": "physics timing",
           "water_level": "water level", "buoyancy": "buoyancy", "collision": "collision"}


def annotate_script():
    for p in (os.path.join(SUITE, "SAUD_Universal_Recomp", "BCES00301", "cl1", "tools", "annotate_shot.ps1"),
              os.path.join(TOOLS, "annotate_shot.ps1")):
        if os.path.isfile(p):
            return p
    raise FileNotFoundError("annotate_shot.ps1 not found")


# ------------------------------------------------------------------------------------------------ live (read-only)
def elf_signature(elf_path, n=64, second=0x2000):
    """(guest address, bytes, guest address 2, bytes 2) of the first PT_LOAD segment of a big-endian ELF64 (EBOOT.elf)."""
    with open(elf_path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF":
        raise ValueError("not an ELF: " + elf_path)
    phoff, = struct.unpack(">Q", d[0x20:0x28]); phentsize, phnum = struct.unpack(">HH", d[0x36:0x3A])
    for i in range(phnum):
        o = phoff + i * phentsize
        ptype, = struct.unpack(">I", d[o:o + 4])
        if ptype == 1:
            off, vaddr, _, filesz = struct.unpack(">QQQQ", d[o + 8:o + 40])
            s2 = second if filesz > second + n else 0
            return vaddr, d[off:off + n], vaddr + s2, d[off + s2:off + s2 + n]
    raise ValueError("no PT_LOAD segment")


def locate_base(read, regions, sig):
    """Host address of guest 0 in ANY process (our port or RPCS3): find sig bytes, check the second sig at its offset.
    read(host, n) -> bytes|None; regions = [(host base, size)] committed readable. Returns (base, hits checked)."""
    ga1, b1, ga2, b2 = sig; checked = 0
    for base, size in regions:
        off = 0
        while off < size:
            n = min(32 << 20, size - off)
            buf = read(base + off, n + len(b1))
            if buf is None:
                buf = read(base + off, n)
            if buf:
                i = buf.find(b1)
                while i >= 0:
                    checked += 1
                    gb = base + off + i - ga1
                    if read(gb + ga2, len(b2)) == b2:
                        return gb, checked
                    i = buf.find(b1, i + 1)
            off += n
    return None, checked


class ProcMem:
    """Read-only process memory (QUERY_INFORMATION | VM_READ). guest base: our port = sf_devmem.find_vm, else ELF signature."""

    def __init__(self, pid):
        import ctypes, ctypes.wintypes as W
        self.ct = ctypes; self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.OpenProcess.restype = W.HANDLE
        self.k.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        self.h = self.k.OpenProcess(0x0400 | 0x0010, False, pid)
        if not self.h:
            raise OSError("OpenProcess failed for pid %d" % pid)
        self.base = None

    def regions(self):
        sys.path.insert(0, TOOLS)
        import sf_devmem as DM
        return [(b, s) for b, ab, s, st, pr in DM.regions(self.h) if st == 0x1000 and not (pr & 0x101) and pr not in (0x01,)]

    def read(self, host, n):
        buf = self.ct.create_string_buffer(n); got = self.ct.c_size_t(0)
        ok = self.k.ReadProcessMemory(self.h, self.ct.c_void_p(host), buf, n, self.ct.byref(got))
        return buf.raw[:got.value] if ok and got.value == n else None

    def gread(self, ga, n):
        return self.read(self.base + ga, n)

    def close(self):
        if self.h:
            self.k.CloseHandle(self.h); self.h = None


def find_pid(image):
    sys.path.insert(0, HUB)
    import fcg_waterboundary as WB
    return WB.find_pid(image)


def attach(profile, target, elf=None, log=print):
    T = profile.get("targets", {}).get(target, {})
    image = T.get("image")
    pid = find_pid(image) if image else None
    if pid is None:
        raise RuntimeError("%s is not running (this tool never starts a game)" % image)
    m = ProcMem(pid)
    if T.get("base") == "saud_vm":
        sys.path.insert(0, TOOLS)
        import sf_devmem as DM
        m.base = DM.find_vm(m.h)
    else:
        sig = elf_signature(elf or os.path.join(SUITE, T.get("elf", "")) if not os.path.isabs(str(elf or T.get("elf", ""))) else (elf or T["elf"]))
        m.base, chk = locate_base(m.read, m.regions(), sig); log("signature hits checked: %d" % chk)
    if m.base is None:
        m.close(); raise RuntimeError("guest base not found in %s (pid %d)" % (image, pid))
    log("%s pid %d guest base 0x%X" % (image, pid, m.base))
    return m


def sample(profile, target, secs, out_csv, period=0.1, elf=None, log=print, mem=None):
    cells = [c for c in profile.get("cells", []) if c.get("addr", {}).get(target)]
    if not cells:
        raise RuntimeError("no cell address learned for target %r in %s (use find-cell first)" % (target, profile["_path"]))
    m = mem or attach(profile, target, elf, log)
    rows = []; t0 = time.time(); size = {"f32x3": 12, "f32": 4, "u32": 4, "u16": 2, "u8": 1}
    try:
        while time.time() - t0 < secs:
            row = {"t": round(time.time() - t0, 3)}
            for c in cells:
                b = m.gread(int(str(c["addr"][target]), 0), size[c["type"]])
                if b is None:
                    continue
                if c["type"] == "f32x3":
                    for a, v in zip("xyz", struct.unpack(">3f", b)):
                        row["%s_%s" % (c["name"], a)] = round(v, 4)
                elif c["type"] == "f32":
                    row[c["name"]] = round(struct.unpack(">f", b)[0], 4)
                else:
                    row[c["name"]] = int.from_bytes(b, "big")
            rows.append(row); time.sleep(period)
    finally:
        if mem is None:
            m.close()
    keys = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(out_csv, "x", encoding="utf-8", newline="") as f:          # "x": never overwrites
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    return {"samples": len(rows), "out": out_csv}


def find_f32x3(read_guest, ranges, near, tol=0.5, limit=50):
    """Guest addresses (4-aligned) whose three big-endian floats are within tol of near=(x,y,z) (numpy, read-only)."""
    import numpy as np
    out = []
    for lo, hi in ranges:
        a = lo
        while a < hi and len(out) < limit:
            n = min(16 << 20, hi - a) // 4 * 4; buf = read_guest(a, n)
            if buf and len(buf) >= 12:
                f = np.frombuffer(buf[:len(buf) // 4 * 4], ">f4").astype(np.float64)
                with np.errstate(invalid="ignore"):
                    ok = np.abs(f[:-2] - near[0]) <= tol
                    ok &= np.abs(f[1:-1] - near[1]) <= tol
                    ok &= np.abs(f[2:] - near[2]) <= tol
                for k in np.flatnonzero(ok)[:limit - len(out)]:
                    out.append({"addr": "0x%08X" % (a + 4 * int(k)), "values": [round(float(x), 4) for x in f[k:k + 3]]})
            a += max(n, 4)
    return out


# ------------------------------------------------------------------------------------------------ CLI
def _lock_text():
    try:
        return open(os.path.join(SUITE, "SAUD_Universal_Recomp", "GAME_LOCK.txt"), encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("known"); p.add_argument("--game", required=True); p.add_argument("--json", action="store_true")
    p = sp.add_parser("schema")
    p = sp.add_parser("inspect"); p.add_argument("--game", required=True); p.add_argument("--state", required=True)
    p.add_argument("--pc", required=True); p.add_argument("--ref"); p.add_argument("--pc2"); p.add_argument("--window")
    p.add_argument("--image-pc"); p.add_argument("--image-ref"); p.add_argument("--imgdiff"); p.add_argument("--out")
    p = sp.add_parser("water"); p.add_argument("--game", required=True); p.add_argument("--dir", required=True)
    p.add_argument("--out"); p.add_argument("--annotate", action="store_true")
    p = sp.add_parser("sample"); p.add_argument("--game", required=True); p.add_argument("--target", required=True)
    p.add_argument("--secs", type=float, required=True); p.add_argument("--out", required=True)
    p.add_argument("--period", type=float, default=0.1); p.add_argument("--elf")
    p = sp.add_parser("locate-base"); p.add_argument("--image", required=True); p.add_argument("--elf", required=True)
    p = sp.add_parser("find-cell"); p.add_argument("--game", required=True); p.add_argument("--target", required=True)
    p.add_argument("--near", required=True); p.add_argument("--tol", type=float, default=0.5); p.add_argument("--elf")
    a = ap.parse_args(argv)
    if a.cmd == "schema":
        print(json.dumps({"fields": SCHEMA, "classes": CLASSES, "version": VERSION}, indent=1)); return 0
    if a.cmd == "known":
        prof = load_profile(a.game); ks = prof.get("known_issues", [])
        if a.json:
            print(json.dumps(ks, indent=1, ensure_ascii=False)); return 0
        for k in ks:
            print("%s [%s] worked %dx%s: %s" % (k["id"], k.get("status"), k.get("times_worked", 0),
                                               " DO NOT RE-INVESTIGATE FROM SCRATCH" if k.get("times_worked", 0) >= 2 else "", k["title"]))
            for s in k.get("sources", []):
                print("     source: " + s)
        return 0
    if a.cmd == "inspect":
        prof = load_profile(a.game); st = prof.get("states", {}).get(a.state, {})
        w = [float(x) for x in a.window.split(",")] if a.window else st.get("window")
        pc = metrics(window(read_trace(a.pc), w), prof)
        ref = metrics(window(read_trace(a.ref), st.get("window_rpcs3", w)), prof) if a.ref else None
        pc2 = metrics(window(read_trace(a.pc2), w), prof) if a.pc2 else None
        img = None
        if a.imgdiff:
            r = json.load(open(a.imgdiff, encoding="utf-8"))
            img = {"kind": "image_diff", "metric": "mean_abs_diff", "pc": r.get("mean_abs_diff"), "ref": 0.0,
                   "reference": "rpcs3", "evidence": [a.imgdiff]}
        elif a.image_pc and a.image_ref and st.get("box"):
            img = {"kind": "image_water", "metric": "water_pct", "pc": image_water_pct(a.image_pc, st["box"], prof),
                   "ref": image_water_pct(a.image_ref, st["box"], prof), "reference": "rpcs3", "evidence": [a.image_pc, a.image_ref]}
        elif a.image_pc and st.get("box"):
            v = image_water_pct(a.image_pc, st["box"], prof)
            img = {"kind": "image_water", "metric": "water_pct", "pc": v, "ref": None,
                   "effect_visible": v >= prof.get("water", {}).get("visible_pct", 20), "evidence": [a.image_pc]}
        fs = classify(prof, a.state, pc, ref, pc2, img, [x for x in (a.pc, a.ref, a.pc2) if x])
        out = a.out or os.path.join(RESULTS, "%s_%s_%s" % (now_s(), prof["title_id"], a.state))
        p = write_findings(out, {"tool": VERSION, "made": now_s(), "game": prof["title_id"], "state": a.state,
                                 "summary": summarize(fs), "findings": fs,
                                 "known_notes": fix_memory_notes(prof.get("memory_words", []), prof["title_id"])})
        print(json.dumps(summarize(fs))); print(p); return 0
    if a.cmd == "water":
        prof = load_profile(a.game)
        res, fs, per_run = from_water_dir(prof, a.dir)
        wf, _ = whole_run_physics(prof, per_run); fs += wf
        out = a.out or os.path.join(RESULTS, "%s_%s_water_%s" % (now_s(), prof["title_id"], os.path.basename(a.dir.rstrip("\\/"))))
        payload = {"tool": VERSION, "made": now_s(), "game": prof["title_id"], "source_dir": a.dir,
                   "switch": res.get("switch", {}).get("id"), "summary": summarize(fs), "findings": fs,
                   "known_notes": fix_memory_notes(prof.get("memory_words", []), prof["title_id"])}
        p = write_findings(out, payload)
        if a.annotate:
            sp_ = res.get("spots", {}).get("A1", {})
            for sid, st in prof.get("states", {}).items():
                s = sp_.get(st.get("spot", sid), {})
                if s.get("shot") and os.path.isfile(s["shot"]):
                    mine = [f for f in fs if f["state_id"] == sid]
                    r = annotate(mine, s["shot"], s.get("box", st.get("box")), os.path.join(out, "%s_A1_annotated.png" % sid),
                                 os.path.join(out, "annotations.json"),
                                 "Physics Inspector %s %s: %s" % (prof["title_id"], sid, summarize(mine)),
                                 "Physics Inspector: %s" % st.get("label_ar", sid))
                    print("annotate:", r[1], r[2])
        print(json.dumps(payload["summary"])); print(p); return 0
    if a.cmd == "sample":
        prof = load_profile(a.game)
        print("GAME_LOCK: " + _lock_text())
        print(json.dumps(sample(prof, a.target, a.secs, a.out, a.period, a.elf))); return 0
    if a.cmd == "locate-base":
        pid = find_pid(a.image)
        if pid is None:
            raise SystemExit("%s is not running (this tool never starts a game)" % a.image)
        m = ProcMem(pid)
        try:
            b, chk = locate_base(m.read, m.regions(), elf_signature(a.elf))
        finally:
            m.close()
        print(json.dumps({"image": a.image, "pid": pid, "guest_base": "0x%X" % b if b is not None else None, "checked": chk})); return 0
    if a.cmd == "find-cell":
        prof = load_profile(a.game); m = attach(prof, a.target, a.elf)
        try:
            near = [float(x) for x in a.near.split(",")]
            rng = [(int(str(x[0]), 0), int(str(x[1]), 0)) for x in prof.get("targets", {}).get(a.target, {}).get("scan", [["0x10000", "0xC0000000"]])]
            print(json.dumps(find_f32x3(m.gread, rng, near, a.tol), indent=1))
        finally:
            m.close()
        return 0


if __name__ == "__main__":
    sys.exit(main())
