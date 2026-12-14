# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# UNIVERSAL TEMPLATE VERSION of pass3\engine\run_p6.py (Claude's Pass 3 runner, sha256 A050D0D591E1A6CB3CE1AE3663C1A3D01CB1AD33AE84AD5DE7AF3B04218EA421): only the config block (top), the path
# asserts/PASS2, the side-map seeding, the report counters (no hardcoded map sizes) and the env of the overnight_green subprocesses were
# changed; every proof/engine line is unchanged.
# Usage: python -B run_p6.py --config games\<TITLE_ID>\game_config.toml [--no-og] [--check]
#   --check = read-only dry run; writes and runs nothing. Side map = work\<TITLE_ID>\p6_og (a COPY of p6.pass2_map, default = the P5 side map).
# SAUD P6 side runner (pass 3) - Claude 2026-12-13 (Asia/Kuwait). Same flow as run_p5 (pass 2), run on a COPY of the
# pass-2 side map inside the p6 data_dir. Adds cfg_p6: P6_SCFLOW (sc r11 must-constant data flow) and P6_JTSYM
# (symbolic jump-table bound). Writes ONLY under the configured p6 data_dir / out_dir (the side map copy, out\).
import collections, json, os, re, subprocess, sys, time

sys.dont_write_bytecode = True
T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC             # noqa: E402  (universal template: every per-game path/key comes from --config)
CFG, ARGS = GC.load_from_cli("SAUD P6 (pass 3) exact-CFG runner (config-driven). Runs on the P5 side map copy.", "p6", ("--no-og",))
import run_p5 as R5                  # noqa: E402  (its OGD/DATA/SIDE/OUT are the p6 ones: the config stays active with stage p6)
import cfg_p6 as P6                  # noqa: E402  (after cfg_p5: wraps its jump_table and Saud's core analyse)
from run_p5 import R4, P5, C5, P4, OG, H, KEY, OGD, SIDE, OUT, P3MAP, ORIG, RC1, PASS1  # noqa: E402
from run_p4 import build_globals, gfp, sha, DATA  # noqa: E402

assert os.path.dirname(os.path.abspath(R5.__file__)) == HERE and OGD == CFG.p6.og_dir and GC.active_stage() == "p6", (R5.__file__, OGD)
assert os.path.dirname(os.path.abspath(C5.__file__)) == OGD
PASS2 = CFG.p6.pass2_map      # read-only (default = the P5 side map)
assert os.path.abspath(SIDE).startswith(os.path.abspath(DATA)), SIDE
FLAGS = [x for x in sys.argv[1:] if x.startswith("--")]
MAXR = 40
stamp = time.strftime("%Y%m%d_%H%M%S")
att = None


def log(**k):
    if att is None:
        return
    k["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    att.write(json.dumps(k) + "\n")


def feats_of(a, res):
    f = []
    if res.get("jt_gen"): f.append("jtgen")
    if res.get("tocswaps"): f.append("tocswap")
    if res.get("sc"): f.append("sc")
    if a in R4.trailing: f.append("cpptrail")
    if res.get("noret_calls"): f.append("noret")
    if res.get("fallnoret"): f.append("fallnoret")
    if res.get("tocswaps2"): f.append("p3tocswap2")
    if any(j.get("ng_land") and j.get("p4") != "jtland" for j in res["jts"]): f.append("p3jtng")
    if any(j.get("wide") for j in res["jts"]): f.append("p3wide")
    for x in res.get("p4", []):
        f.append("p4" + x)
    if res.get("p4_body_end"): f.append("p4gapext")
    if res.get("p5_union"): f.append("p5union")
    if any(j.get("p6") == "jtsym" for j in res["jts"]): f.append("p6jtsym")
    if any(j.get("p6_toc2") for j in res["jts"]): f.append("p6toc2")
    if res.get("p6_scflow"): f.append("p6scflow")
    return f


def main():
    global att
    GC.seed_side(CFG, "p6", PASS2)          # working COPY of the pass-2 map (never overwrites an existing side map)
    SH0 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "pass2_map": sha(PASS2)}
    att = open(os.path.join(OUT, "p6_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")
    log(pass_="p6_patch", result="info", scflow_patch=P6.PATCH_TEXT, flags=FLAGS)
    base = json.load(open(PASS2, encoding="utf-8"))
    base_green = {int(r["addr"], 16): json.dumps(r, sort_keys=True) for r in base["rows"] if r["state"] == "green"}
    base_cnt = collections.Counter(r["state"] for r in base["rows"])
    p3 = json.load(open(P3MAP, encoding="utf-8"))
    Y0 = [int(r["addr"], 16) for r in p3["rows"] if r["state"] == "yellow"]          # the 1872 of Push 3
    del base, p3
    Ypass2 = [a for a in Y0 if a not in base_green]                                  # still yellow after pass 2
    side0 = json.load(open(SIDE, encoding="utf-8"))
    assert sha(SIDE) == SH0["pass2_map"], "pass3 side map is not the pass-2 copy"
    del side0
    env = dict(os.environ); env["OG_ORIG"] = ORIG; env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SAUD_GAME_CONFIG"] = CFG.path; env["SAUD_OG_DATA"] = DATA     # the overnight_green.py subprocesses read the same config + side map
    rounds, zero, promoted, lastfail = [], 0, {}, {}
    stop = "2 consecutive rounds with 0 new greens"
    for rnd in range(1, MAXR):
        if time.time() - T0 > 2400:
            stop = "40 minute limit"; break
        cx = OG.Ctx(KEY)
        build_globals(cx)
        geo = R5.Geo(cx)
        Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
        N, via, nven = R5.noret_fixpoint(cx, geo)
        print("round", rnd, "noreturn", len(N), via, "veneers", nven, "yellow", len(Y), flush=True)
        log(pass_="noreturn_fixpoint", round=rnd, result="info", noreturn_entries=len(N), via=via, veneers_decoded=nven)
        ok, fail = R5.check_all(cx, Y, geo)
        S = gfp(cx, ok)
        for a in set(ok) - S:
            ngl = [t for t in ok[a]["out"] if t not in cx.green and t not in S]
            fail[a] = ("dependency", "waits on %d unproven target(s): %s" % (len(ngl), ", ".join("0x%08X" % t for t in ngl[:8])))
        lastfail = fail
        G = set(cx.green); rem = set(S)
        while True:
            nw = {a for a in rem if all(t in G or t == a for t in ok[a]["out"])}
            if not nw:
                break
            G |= nw; rem -= nw
        ts = time.strftime("%Y-%m-%d %H:%M:%S"); byr = collections.Counter(); nchunk = 0
        for a in sorted(S):
            res = ok[a]; feats = feats_of(a, res)
            newf = [f for f in feats if f.startswith("p6")]
            rule = ("p6_" + "_".join(feats)) if newf else (("p6c_" + "_".join(feats)) if feats else ("p6_scc" if a in rem else "p6_cascade"))
            byr[rule] += 1
            promoted[a] = dict(rule=rule, feats=feats, out=[t for t in res["out"] if t != a], round=rnd,
                               scflow=res.get("p6_scflow"), jtsym=[dict(bctr="0x%08X" % j["bctr"], n=j["n"], segs=[["0x%08X" % s, "0x%08X" % e] for s, e in j["p6_segs"]],
                                                                       toc2=j["p6_toc2"], base="0x%08X" % j["base"]) for j in res["jts"] if j.get("p6")])
            nm = "p6_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)
            extra = ""
            if res.get("p5_union"):
                extra = "; body = union with fall-through chunk(s) %s up to 0x%08X (each chunk entered only from this body; lifted hand-over checked)" % (
                    ", ".join("0x%08X" % c for c in res["p5_union"]), res["p5_body_end"])
            elif res.get("p4_body_end"):
                extra = "; body extended over unowned gap to 0x%08X (lifted C++ already holds it)" % res["p4_body_end"]
            if res.get("p6_scflow"):
                extra += "; sc numbers by r11 data flow: %s" % ", ".join("%s=0x%X" % kv for kv in sorted(res["p6_scflow"].items()))
            upd = dict(state="green", rule=rule, name=nm,
                       job="exact CFG (overnight_cfg5 + cfg_p4 + cfg_p5 + cfg_p6): %d reachable words, %d direct callees/tails, %d bctrl, %d sc, %d jump tables (%d cases), %d back edges" % (
                           res["words"], len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), len(res["jts"]), res["cases"], res["backedges"]),
                       evidence="two ELF readers agree (tables too); LR/stack on all %d path states; padding-only tail; lifted call sites == ELF bytes 1:1; lifted ctr switches == ELF table targets%s; %s" % (
                           res["states"], extra, "in recursive group (greatest fixpoint)" if a in rem else "acyclic"),
                       why="SIDE GREEN 2026-12-13 Claude P6 pass 3 (%s) - needs Saud review before merge" % rule,
                       side_p6=True, side_method=rule, side_ts=ts)
            if res.get("p5_union"):
                upd["p5_body_end"] = "0x%08X" % res["p5_body_end"]
                upd["p5_union_chunks"] = ["0x%08X" % c for c in res["p5_union"]]
                upd["p5_boundary_review"] = True
            if res.get("p4_body_end"):
                upd["p4_body_end"] = "0x%08X" % res["p4_body_end"]
                upd["p4_boundary_review"] = True
            if any(j.get("p6_toc2") for j in res["jts"]):
                upd["p6_toc2_review"] = True
            cx.R[a].update(upd)
            log(addr="0x%08X" % a, round=rnd, pass_="p6_gfp", result="promoted", rule=rule, feats=feats,
                union=["0x%08X" % c for c in res.get("p5_union", [])], scflow=res.get("p6_scflow"), jtsym=promoted[a]["jtsym"])
            for c in res.get("p5_union", []):
                if cx.R[c]["state"] == "yellow" and c not in S:
                    nchunk += 1; byr["p6_chunk"] += 1
                    promoted[c] = dict(rule="p6_chunk", feats=["p5chunk"], out=[a], round=rnd)
                    cx.R[c].update(dict(state="green", rule="p6_chunk", name="p6_chunk_of_%08X_%08X" % (a, c),
                                        job="fall-through chunk of 0x%08X (not a function entry)" % a,
                                        evidence="proven as part of the union body of 0x%08X (see that row); every direct branch into this row comes from that body; no OPD entry" % a,
                                        why="SIDE GREEN 2026-12-13 Claude P6 pass 3 (chunk) - row boundary should be merged into 0x%08X; needs Saud review" % a,
                                        side_p6=True, side_method="p6_chunk", side_ts=ts, p5_chunk_of="0x%08X" % a, p5_boundary_review=True))
                    log(addr="0x%08X" % c, round=rnd, pass_="p6_chunk", result="promoted", rule="p6_chunk", parent="0x%08X" % a)
        tmp = SIDE + ".tmp"
        json.dump(cx.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, SIDE)
        gained = len(S) + nchunk; cas = collections.Counter()
        if "--no-og" not in FLAGS:
            for m in ("cfg", "wrap", "reach", "veneer", "nid", "libsig"):
                p = subprocess.run([sys.executable, "-B", os.path.join(OGD, "overnight_green.py"), KEY, m, "p6r%d_%s" % (rnd, m)],
                                   cwd=OGD, env=env, capture_output=True, text=True)
                try:
                    rec = json.loads(p.stdout.strip().splitlines()[-1]); cas[m] += rec["gained"]; gained += rec["gained"]
                except Exception:
                    cas[m + "_error"] += 1
                    log(pass_="og_" + m, result="error", stderr=p.stderr[-800:])
        rounds.append(dict(round=rnd, p6_promoted=len(S), chunks=nchunk, p6_by_rule=dict(byr), og_cascade={k: v for k, v in cas.items() if v},
                           gained=gained, secs=round(time.time() - T0), noreturn=len(N), noreturn_via=via,
                           p6_stats=json.loads(json.dumps(P6.STATS)), p5_stats=json.loads(json.dumps(P5.STATS))))
        print(rounds[-1], flush=True)
        zero = zero + 1 if gained == 0 else 0
        if zero >= 2:
            break
    for a, (st, why) in lastfail.items():
        log(addr="0x%08X" % a, pass_="final_state", result="still_yellow", stage=st, reason=why)
    d2 = json.load(open(SIDE, encoding="utf-8"))
    R2 = {int(r["addr"], 16): r for r in d2["rows"]}
    cnt = collections.Counter(r["state"] for r in d2["rows"])
    regress = [a for a, j in base_green.items() if R2[a]["state"] != "green" or json.dumps(R2[a], sort_keys=True) != j]
    newg = [a for a in Ypass2 if R2[a]["state"] == "green"]
    for a in newg:
        if a not in promoted:
            promoted[a] = dict(rule="og_" + str(R2[a].get("rule")), feats=[], out=[], round=None)
    stuck = collections.Counter(); det = collections.Counter(); ex = collections.defaultdict(list)
    for a in Ypass2:
        if R2[a]["state"] == "green":
            continue
        st, why = lastfail.get(a, ("?", "?"))
        k = st + ": " + re.sub(r"0x[0-9A-F]{8}", "ADDR", re.sub(r"\d+", "N", why))[:110]
        stuck[st] += 1; det[k] += 1
        if len(ex[k]) < 4:
            ex[k].append("0x%08X" % a)
    SH1 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "pass2_map": sha(PASS2)}
    summ = dict(completed=time.strftime("%Y-%m-%d %H:%M:%S") + " (Asia/Kuwait UTC+3)", secs=round(time.time() - T0), stop_reason=stop,
                start=dict(green=base_cnt["green"], yellow=base_cnt["yellow"], not_code=base_cnt.get("not_code", 0)),
                final=dict(green=cnt["green"], yellow=cnt["yellow"], red=cnt.get("red", 0), not_code=cnt.get("not_code", 0),
                           total=cnt["green"] + cnt["yellow"] + cnt.get("red", 0), green_pct=round(100.0 * cnt["green"] / max(1, cnt["green"] + cnt["yellow"] + cnt.get("red", 0)), 4)),
                delta_green=len(newg), new_green=["0x%08X" % a for a in sorted(newg)], rounds=rounds,
                by_final_rule=dict(collections.Counter(p["rule"] for a, p in promoted.items() if a in set(newg))),
                promoted={("0x%08X" % a): p for a, p in sorted(promoted.items())},
                regressions=len(regress), regressed=["0x%08X" % a for a in regress[:50]], stuck_by_stage=dict(stuck),
                stuck_by_reason={k: dict(count=v, examples=ex[k]) for k, v in det.most_common()},
                p4_stats=P4.STATS, p5_stats=P5.STATS, p6_stats=P6.STATS, sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS)
    att.close()
    json.dump(summ, open(os.path.join(OUT, "P6_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)
    print(json.dumps({k: summ[k] for k in ("completed", "secs", "stop_reason", "start", "final", "delta_green", "by_final_rule", "regressions", "stuck_by_stage", "untouched")}, default=str))


if __name__ == "__main__":
    main()
