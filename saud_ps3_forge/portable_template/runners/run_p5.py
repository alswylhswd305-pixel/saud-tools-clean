# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# UNIVERSAL TEMPLATE VERSION of pass2\engine\run_p5.py: only the config block (top), the path lines (assert, PASS1), the side-map seeding,
# the report counters (no hardcoded map sizes) and the env of the overnight_green subprocesses were changed; every proof/engine line is unchanged.
# Usage: python -B run_p5.py --config games\<TITLE_ID>\game_config.toml [--no-og] [--check]
#   --check = read-only dry run; writes and runs nothing. Side map = work\<TITLE_ID>\p5_og (a COPY of p5.pass1_map, default = the P4 side map).
# SAUD P5 side runner (pass 2) - Claude 2026-12-13 (Asia/Kuwait). Same flow as run_p4 / Saud's run_push3, run on a
# COPY of the pass-1 (P4) side map inside pass2\engine\og\. Adds cfg_p5: veneer no-return, union of fall-through
# chunks (+ chunk rows), trampoline form of the lifted fall-through. Writes ONLY under pass2\engine\.
import collections, json, os, re, subprocess, sys, time

sys.dont_write_bytecode = True
T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC             # noqa: E402  (portable template: every per-game path/key comes from --config)
CFG, ARGS = GC.get_active("p5", "SAUD P5 (pass 2) exact-CFG runner (config-driven). Runs on the P4 side map copy.", ("--no-og",))   # run_p6.py imports this module and keeps stage p6
import run_p4 as R4                  # noqa: E402  (pass-2 copy: its OGD/SIDE/OUT are pass2\engine\...)
import cfg_p5 as P5                  # noqa: E402
from run_p4 import C5, P4, OG, H, KEY, OGD, DATA, SIDE, OUT, P3MAP, ORIG, RC1, PADW  # noqa: E402
from run_p4 import cpp_body, cpp_calls_ranged, cpp_switches, byte_calls, build_globals, gfp, sha  # noqa: E402

assert os.path.dirname(os.path.abspath(R4.__file__)) == HERE and OGD == CFG.stage(GC.active_stage()).og_dir, (R4.__file__, OGD)
# P5_SJLJ: Saud's sjlj_test\saud_guest_sjlj.h (lines 92-109; the SAUD guest setjmp/longjmp header of the game that needed it) wraps 4 lifted call sites as
#   ctx->lr = 0x...; SAUD_GUEST_LONGJMP(ctx, func_X(ctx); DRAIN_TRAMPOLINE(ctx););   (and SAUD_GUEST_SETJMP)
# and both macros execute CALL - the original lifted call text - unchanged. Accept that form as the same call site.
# (cpp_calls_ranged in run_p4 reads the module global CALLRE at call time.)
R4.CALLRE = re.compile(r"ctx->lr = 0x([0-9A-Fa-f]+); (?:SAUD_GUEST_(?:LONGJMP|SETJMP)\(ctx, )?"
                       r"(?:func_([0-9A-Fa-f]{8})|(ps3_indirect_call))\(ctx\)")
PASS1 = CFG.p5.pass1_map
FLAGS = [x for x in sys.argv[1:] if x.startswith("--")]
MAXR = 40
stamp = time.strftime("%Y%m%d_%H%M%S")
att = None


def log(**k):
    if att is None:
        return
    k["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    att.write(json.dumps(k) + "\n")


def tramp_or_call(body_text, f):
    """lifted hand-over to func_f: a call 'func_f(ctx)' or the lifter's trampoline '(void(*)(void*))func_f;'."""
    return ("func_%08X(ctx)" % f) in body_text or ("(void(*)(void*))func_%08X;" % f) in body_text


class Geo:
    """row geometry of the current map: starts, ends, rows following an address."""
    def __init__(self, cx):
        self.ends = {int(r["addr"], 16): int(r["end"], 16) for r in cx.d["rows"]}
        self.starts = sorted(self.ends)

    def after(self, lim, n=P5.MAX_ROWS):
        import bisect
        i = bisect.bisect_left(self.starts, lim)
        return [(s, self.ends[s]) for s in self.starts[i:i + n]]


def analyse5(a, r32, lim, toc, geo, allow_gap=True, e=None, chunky=None):
    """P4 analysis (+ P4 cjt gap), then P5 union on a leave/jump-out error. Returns (res, lim_used, gap_ext, union).
    chunky(f): True when row f is an unreferenced yellow row; a body that falls into such a no-return row is
    analysed as a union with it (the chunk's code becomes part of the body instead of an unprovable 'callee')."""
    res = P4.analyse(a, r32, lim, toc)
    if chunky and "error" not in res and any(chunky(f) for f in res.get("fallnoret", [])):
        f = res["fallnoret"][0]
        ru, ch = P5.analyse_union(a, r32, lim, toc, geo.after(lim), "path leaves the map body at 0x%08X" % f)
        if ru is not None:
            return ru, ru["p5_body_end"], None, ch
    ext = None
    if allow_gap and "error" in res and "outside the body" in res["error"] and "jump-table target" in res["error"]:
        nx = R4.next_row_start(geo.starts, a)
        if nx and e is not None and nx > e and nx - e <= 0x400:
            rx = P4.analyse(a, r32, nx, toc)
            if "error" not in rx and "cjt" in rx.get("p4", []):
                return rx, nx, nx, None
    if "error" in res:
        ru, ch = P5.analyse_union(a, r32, lim, toc, geo.after(lim), res["error"])
        if ru is not None:
            return ru, ru["p5_body_end"], None, ch
    return res, lim, ext, None


def noret_fixpoint(cx, geo):
    N = {a for a in cx.A if cx.R[a]["state"] == "green" and cx.R[a]["rule"] == "import" and cx.R[a]["name"].startswith("sys_process_exit")}

    def _r32(p):
        x = cx.el.words(p, 1)
        return x[0] if x else None
    vt = {}
    for a in cx.A:
        if cx.R[a]["state"] == "green":
            e = int(cx.R[a]["end"], 16)
            t1, t2 = P5.veneer_target(_r32, a, e), P5.veneer_target(cx.vel.u32, a, e)
            if t1 is not None and t1 == t2:
                vt[a] = t1
    via = {"saud": 0, "union": 0, "veneer": 0}
    for it in range(40):
        C5.NORET.clear(); C5.NORET.update(N); add = {}
        for a in cx.A:
            if a in N or cx.R[a]["state"] not in ("green", "yellow"):
                continue
            if a in vt:
                if vt[a] in N:
                    add[a] = "veneer"
                continue
            r_ = cx.R[a]; lim = int(r_.get("end_original", r_["end"]), 16); toc = H.toc_of(cx.inp, a)
            q, l1, _, ch = analyse5(a, _r32, lim, toc, geo, allow_gap=False)
            if "error" in q or q["nblr"] or q["cases"] or not set(q["tails"]) <= N or not (q["noret_calls"] or q["fallnoret"] or q["tails"]):
                continue
            q2, l2, _, ch2 = analyse5(a, cx.vel.u32, lim, toc, geo, allow_gap=False)
            if "error" in q2 or q2["out"] != q["out"] or q2["nblr"] or l2 != l1:
                continue
            add[a] = "union" if ch else "saud"
        if not add:
            break
        for a, k in add.items():
            via[k] += 1
        N |= set(add)
    C5.NORET.clear(); C5.NORET.update(N)
    return N, via, len(vt)


def cpp_extra(cx, bodies, res):
    """fall-into-no-return hand-over (P5_TRAMP) + lv2_syscall count, over all lifted bodies of the (union) body."""
    txt = "\n".join("\n".join(b) for b in bodies)
    for f in res.get("fallnoret", []):
        if not tramp_or_call("\n".join(bodies[-1]), f):
            return "lifted C++ has no fall-through hand-over to no-return 0x%08X" % f
    if not res.get("sc"):
        return None
    n = txt.count("lv2_syscall(")
    a, e = res["_a"], res["_e"]
    nb = sum(1 for p in range(a, e, 4) if cx.vel.u32(p) == 0x44000002)
    if n != nb or nb != len(res["sc"]):
        return "lv2_syscall count C++ %d != sc words %d (reachable %d)" % (n, nb, len(res["sc"]))
    return None


def switch_check5(rows, res):
    if not res["jts"]:
        return None
    sw = []
    for r in rows:
        s = cpp_switches(r)
        if s is None:
            return "lifted body not found"
        if isinstance(s, str):
            return s
        sw += s
    jts = sorted(res["jts"], key=lambda j: j["bctr"])
    if len(sw) != len(jts):
        return "lifted C++ has %d ctr switches, ELF has %d tables" % (len(sw), len(jts))
    for k, j in enumerate(jts):
        if sw[k] != set(j["targets"]):
            return "lifted switch %d cases %d != ELF table targets %d (bctr 0x%08X)" % (k, len(sw[k]), len(set(j["targets"])), j["bctr"])
    return None


def check_all(cx, Y, geo):
    def r32(p):
        x = cx.el.words(p, 1)
        return x[0] if x else None
    r32b = cx.vel.u32
    ok, fail = {}, {}

    def chunky(f):
        return f in cx.R and cx.R[f]["state"] == "yellow" and cx.brefs.get(f, 0) + cx.opd.get(f, 0) == 0
    for a in Y:
        r_ = cx.R[a]
        e = int(r_["end"], 16)
        lim = int(r_.get("end_original", r_["end"]), 16)
        toc = H.toc_of(cx.inp, a)
        if cx.brefs.get(a, 0) + cx.opd.get(a, 0) == 0:
            fail[a] = ("start_check", "no direct b/bl or OPD reference"); continue
        if not all(c.get("ok") for c in r_.get("checks", [])):
            fail[a] = ("row_checks", "M1-M5 not all ok"); continue
        res, lim1, ext, union = analyse5(a, r32, lim, toc, geo, e=e, chunky=chunky)
        if "error" in res:
            fail[a] = ("cfg_reader1", res["error"]); continue
        if ext or union:
            e = lim1
        res2, lim2, ext2, union2 = analyse5(a, r32b, lim, toc, geo, e=int(r_["end"], 16), chunky=chunky)
        if "error" in res2 or lim2 != lim1 or union2 != union or (res2["out"], res2["end"], res2["words"], len(res2.get("icalls", []))) != \
                (res["out"], res["end"], res["words"], len(res.get("icalls", []))) or \
                [sorted(j["targets"]) for j in res2["jts"]] != [sorted(j["targets"]) for j in res["jts"]]:
            fail[a] = ("cfg_reader2", "second ELF reader disagrees"); continue
        dz = set(res.get("dead", []))
        tail = [p for p in range(res["end"], e, 4) if r32b(p) not in PADW and p not in dz]
        if tail:
            fail[a] = ("boundary", "%d non-padding words after reachable end 0x%08X (row end 0x%08X)" % (len(tail), res["end"], e)); continue
        # lifted C++: own body, plus every chunk body for a union
        pieces = [(a, union[0] if union else e)] + ([(c, (union[k + 1] if k + 1 < len(union) else e)) for k, c in enumerate(union)] if union else [])
        rows, bodies, cc, bad = [], [], set(), None
        for (s, pe) in pieces:
            rr = cx.R.get(s)
            b = cpp_body(rr) if rr else None
            c_ = cpp_calls_ranged(rr, pe) if rr else None
            if b is None or c_ is None:
                bad = "lifted body of 0x%08X not found or interleaved calls" % s; break
            rows.append(rr); bodies.append(b); cc |= c_
        if bad:
            fail[a] = ("lifted_cpp", bad); continue
        bc = byte_calls(r32b, a, e)
        if cc != bc:
            fail[a] = ("lifted_cpp", "call sites C++ %d != bytes %d" % (len(cc), len(bc))); continue
        if union:
            seen_txt = "\n".join(bodies[0])
            for k, c in enumerate(union):
                if not tramp_or_call(seen_txt, c):
                    bad = "no lifted hand-over to chunk 0x%08X" % c; break
                seen_txt += "\n" + "\n".join(bodies[k + 1])
            if bad:
                fail[a] = ("lifted_cpp_union", bad); continue
        res["_a"], res["_e"] = a, e
        w = cpp_extra(cx, bodies, res)
        if w:
            fail[a] = ("lifted_cpp_extra", w); continue
        w = switch_check5(rows, res)
        if w:
            fail[a] = ("lifted_cpp_switch", w); continue
        if not res["out"] and not res.get("icalls") and not res["backedges"] and not res["cases"] and not res.get("sc"):
            fail[a] = ("policy", "plain straight leaf (hub domain)"); continue
        if ext:
            res["p4_body_end"] = ext
        ok[a] = res
    return ok, fail


def main():
    global att
    GC.seed_side(CFG, "p5", PASS1)          # working COPY of the pass-1 map (never overwrites an existing side map)
    SH0 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1)}
    att = open(os.path.join(OUT, "p5_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")
    base = json.load(open(PASS1, encoding="utf-8"))
    base_green = {int(r["addr"], 16): json.dumps(r, sort_keys=True) for r in base["rows"] if r["state"] == "green"}
    base_cnt = collections.Counter(r["state"] for r in base["rows"])
    p3 = json.load(open(P3MAP, encoding="utf-8"))
    Y0 = [int(r["addr"], 16) for r in p3["rows"] if r["state"] == "yellow"]          # the yellow rows of the starting map
    del base, p3
    Ypass1 = [a for a in Y0 if a not in base_green]                                  # still yellow after pass 1
    env = dict(os.environ); env["OG_ORIG"] = ORIG; env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SAUD_GAME_CONFIG"] = CFG.path; env["SAUD_OG_DATA"] = DATA     # the overnight_green.py subprocesses read the same config + side map
    rounds, zero, promoted, lastfail = [], 0, {}, {}
    stop = "2 consecutive rounds with 0 new greens"
    for rnd in range(1, MAXR):
        if time.time() - T0 > 2400:
            stop = "40 minute limit"; break
        cx = OG.Ctx(KEY)
        ng, no = build_globals(cx)
        geo = Geo(cx)
        Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
        N, via, nven = noret_fixpoint(cx, geo)
        print("round", rnd, "noreturn", len(N), via, "veneers", nven, "yellow", len(Y), flush=True)
        log(pass_="noreturn_fixpoint", round=rnd, result="info", noreturn_entries=len(N), via=via, veneers_decoded=nven)
        ok, fail = check_all(cx, Y, geo)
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
            res = ok[a]; feats = []
            if res.get("jt_gen"): feats.append("jtgen")
            if res.get("tocswaps"): feats.append("tocswap")
            if res.get("sc"): feats.append("sc")
            if a in R4.trailing: feats.append("cpptrail")
            if res.get("noret_calls"): feats.append("noret")
            if res.get("fallnoret"): feats.append("fallnoret")
            if res.get("tocswaps2"): feats.append("p3tocswap2")
            if any(j.get("ng_land") and j.get("p4") != "jtland" for j in res["jts"]): feats.append("p3jtng")
            if any(j.get("wide") for j in res["jts"]): feats.append("p3wide")
            for f in res.get("p4", []):
                feats.append("p4" + f)
            if res.get("p4_body_end"): feats.append("p4gapext")
            if res.get("p5_union"): feats.append("p5union")
            newf = [f for f in feats if f.startswith("p5") or f.startswith("p4")]
            rule = ("p5_" + "_".join(feats)) if newf else (("p5c_" + "_".join(feats)) if feats else ("p5_scc" if a in rem else "p5_cascade"))
            byr[rule] += 1
            promoted[a] = dict(rule=rule, feats=feats, out=[t for t in res["out"] if t != a], round=rnd)
            nm = "p5_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)
            extra = ""
            if res.get("p5_union"):
                extra = "; body = union with fall-through chunk(s) %s up to 0x%08X (each chunk entered only from this body; lifted hand-over checked)" % (
                    ", ".join("0x%08X" % c for c in res["p5_union"]), res["p5_body_end"])
            elif res.get("p4_body_end"):
                extra = "; body extended over unowned gap to 0x%08X (lifted C++ already holds it)" % res["p4_body_end"]
            upd = dict(state="green", rule=rule, name=nm,
                       job="exact CFG (overnight_cfg5 + cfg_p4 + cfg_p5): %d reachable words, %d direct callees/tails, %d bctrl, %d sc, %d jump tables (%d cases), %d back edges" % (
                           res["words"], len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), len(res["jts"]), res["cases"], res["backedges"]),
                       evidence="two ELF readers agree (tables too); LR/stack on all %d path states; padding-only tail; lifted call sites == ELF bytes 1:1; lifted ctr switches == ELF table targets%s; %s" % (
                           res["states"], extra, "in recursive group (greatest fixpoint)" if a in rem else "acyclic"),
                       why="SIDE GREEN 2026-12-13 Claude P5 pass 2 (%s) - needs Saud review before merge" % rule,
                       side_p5=True, side_method=rule, side_ts=ts)
            if res.get("p5_union"):
                upd["p5_body_end"] = "0x%08X" % res["p5_body_end"]
                upd["p5_union_chunks"] = ["0x%08X" % c for c in res["p5_union"]]
                upd["p5_boundary_review"] = True
            if res.get("p4_body_end"):
                upd["p4_body_end"] = "0x%08X" % res["p4_body_end"]
                upd["p4_boundary_review"] = True
            cx.R[a].update(upd)
            log(addr="0x%08X" % a, round=rnd, pass_="p5_gfp", result="promoted", rule=rule, feats=feats,
                union=["0x%08X" % c for c in res.get("p5_union", [])])
            for c in res.get("p5_union", []):          # yellow chunk rows: pieces of a now-proven body
                if cx.R[c]["state"] == "yellow" and c not in S:   # a chunk proven on its own keeps its own rule
                    nchunk += 1; byr["p5_chunk"] += 1
                    promoted[c] = dict(rule="p5_chunk", feats=["p5chunk"], out=[a], round=rnd)
                    cx.R[c].update(dict(state="green", rule="p5_chunk", name="p5_chunk_of_%08X_%08X" % (a, c),
                                        job="fall-through chunk of 0x%08X (not a function entry)" % a,
                                        evidence="proven as part of the union body of 0x%08X (see that row); every direct branch into this row comes from that body; no OPD entry" % a,
                                        why="SIDE GREEN 2026-12-13 Claude P5 pass 2 (p5_chunk) - row boundary should be merged into 0x%08X; needs Saud review" % a,
                                        side_p5=True, side_method="p5_chunk", side_ts=ts, p5_chunk_of="0x%08X" % a, p5_boundary_review=True))
                    log(addr="0x%08X" % c, round=rnd, pass_="p5_chunk", result="promoted", rule="p5_chunk", parent="0x%08X" % a)
        tmp = SIDE + ".tmp"
        json.dump(cx.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, SIDE)
        gained = len(S) + nchunk; cas = collections.Counter()
        if "--no-og" not in FLAGS:
            for m in ("cfg", "wrap", "reach", "veneer", "nid", "libsig"):
                p = subprocess.run([sys.executable, "-B", os.path.join(OGD, "overnight_green.py"), KEY, m, "p5r%d_%s" % (rnd, m)],
                                   cwd=OGD, env=env, capture_output=True, text=True)
                try:
                    rec = json.loads(p.stdout.strip().splitlines()[-1]); cas[m] += rec["gained"]; gained += rec["gained"]
                except Exception:
                    cas[m + "_error"] += 1
                    log(pass_="og_" + m, result="error", stderr=p.stderr[-800:])
        rounds.append(dict(round=rnd, p5_promoted=len(S), chunks=nchunk, p5_by_rule=dict(byr), og_cascade={k: v for k, v in cas.items() if v},
                           gained=gained, secs=round(time.time() - T0), noreturn=len(N), noreturn_via=via, p5_stats=dict(P5.STATS)))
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
    newg = [a for a in Ypass1 if R2[a]["state"] == "green"]
    for a in newg:
        if a not in promoted:
            promoted[a] = dict(rule="og_" + str(R2[a].get("rule")), feats=[], out=[], round=None)
    stuck = collections.Counter(); det = collections.Counter(); ex = collections.defaultdict(list)
    for a in Ypass1:
        if R2[a]["state"] == "green":
            continue
        st, why = lastfail.get(a, ("?", "?"))
        k = st + ": " + re.sub(r"0x[0-9A-F]{8}", "ADDR", re.sub(r"\d+", "N", why))[:110]
        stuck[st] += 1; det[k] += 1
        if len(ex[k]) < 4:
            ex[k].append("0x%08X" % a)
    SH1 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1)}
    summ = dict(completed=time.strftime("%Y-%m-%d %H:%M:%S") + " (Asia/Kuwait UTC+3)", secs=round(time.time() - T0), stop_reason=stop,
                start=dict(green=base_cnt["green"], yellow=base_cnt["yellow"], not_code=base_cnt.get("not_code", 0)),
                final=dict(green=cnt["green"], yellow=cnt["yellow"], red=cnt.get("red", 0), not_code=cnt.get("not_code", 0),
                           total=cnt["green"] + cnt["yellow"] + cnt.get("red", 0), green_pct=round(100.0 * cnt["green"] / max(1, cnt["green"] + cnt["yellow"] + cnt.get("red", 0)), 4)),
                delta_green=len(newg), new_green=["0x%08X" % a for a in sorted(newg)], rounds=rounds,
                by_final_rule=dict(collections.Counter(p["rule"] for a, p in promoted.items() if a in set(newg))),
                promoted={("0x%08X" % a): p for a, p in sorted(promoted.items())},
                regressions=len(regress), regressed=["0x%08X" % a for a in regress[:50]], stuck_by_stage=dict(stuck),
                stuck_by_reason={k: dict(count=v, examples=ex[k]) for k, v in det.most_common()},
                p4_stats=P4.STATS, p5_stats=P5.STATS, sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS)
    att.close()
    json.dump(summ, open(os.path.join(OUT, "P5_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)
    print(json.dumps({k: summ[k] for k in ("completed", "secs", "stop_reason", "start", "final", "delta_green", "by_final_rule", "regressions", "stuck_by_stage", "untouched")}, default=str))


if __name__ == "__main__":
    main()
