# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# UNIVERSAL TEMPLATE VERSION of engine\run_p4.py: only the path/key block at the top, the side-map seeding, the report counters
# (no hardcoded map sizes) and the env of the overnight_green subprocesses were changed; every proof/engine line is unchanged.
# Usage: python -B run_p4.py --config games\<TITLE_ID>\game_config.toml [--no-og] [--check]
#   --check = read-only dry run (config, paths, ELF, code files, imports, planned outputs); writes and runs nothing.
#   Code folder = runners\og_portable (or p4.og_dir if set); side map + logs = work\<TITLE_ID>\p4_og; results = work\<TITLE_ID>\p4_out.
#   Starting map = funcmaps.push3_map, else funcmaps.original_map, else paths.funcmap (copied, never modified).
# SAUD P4 side runner - Claude 2026-12-13 (Asia/Kuwait). Same flow as Saud's push3 run_push3.py (read, not changed),
# run on a COPY of the push3 map inside this side folder. Adds P4_JTLAND, P4_CJT (+ unowned-gap body extension for
# P4_CJT only) and a lifted-C++ switch == ELF table check for every table of every candidate.
# Writes ONLY under the configured p4 data_dir / out_dir. Originals are hashed before and after.
import collections, hashlib, json, os, re, subprocess, sys, time

sys.dont_write_bytecode = True
T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC             # noqa: E402  (portable template: every per-game path/key comes from --config)
# stage "p4" when run directly; "p5" when imported by run_p5.py (its OGD/SIDE/OUT are the pass-2 ones, as in the original pass-2 copy)
CFG, ARGS = GC.get_active("p4", "SAUD P4 exact-CFG runner (config-driven). Runs the proof on the game's own side map copy.", ("--no-og",))
STAGE = GC.active_stage()
OGD = CFG.stage(STAGE).og_dir          # code folder (overnight_cfg5.py, overnight_green.py, og_paths.py)
DATA = CFG.stage(STAGE).data_dir       # side map + logs folder: <DATA>\<key>\funcmap_result_SIDE.json
KEY = CFG.game.key
for p in (HERE, GC.CORE_DIR, OGD):
    if p not in sys.path:
        sys.path.insert(0, p)
import overnight_cfg5 as C5          # noqa: E402  (side copy, unchanged)
import cfg_p4 as P4                  # noqa: E402
import overnight_green as OG         # noqa: E402  (side copy, unchanged)
import hub_funcmap as H              # noqa: E402  (read-only hub import)
assert os.path.dirname(os.path.abspath(C5.__file__)) == OGD, C5.__file__
assert os.path.dirname(os.path.abspath(OG.__file__)) == OGD, OG.__file__

CPPD = CFG.paths.recompiled_cpp_dir
P3MAP = CFG.funcmaps.push3_map
ORIG = CFG.funcmaps.original_map
RC1 = CFG.paths.rc_exe
SIDE = os.path.join(DATA, KEY, "funcmap_result_SIDE.json")
OUT = CFG.stage(STAGE).out_dir
os.makedirs(OUT, exist_ok=True)
PADW = (0x60000000, 0)
FLAGS = [x for x in sys.argv[1:] if x.startswith("--")]
MAXR = 40


def sha(p):
    if not p:
        return ""                      # optional input not configured (e.g. no rc exe yet)
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()


SH0 = None
stamp = time.strftime("%Y%m%d_%H%M%S")
att = None          # opened in main() only (importing this module from a probe writes nothing)


def log(**k):
    if att is None:
        return
    k["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    att.write(json.dumps(k) + "\n")


# ---------------- lifted C++ helpers (same parsing as Saud's p3lib.py; own copy so the push3 folder is not imported)
CPP = {}


def cpp_body(r):
    fn, ln = r.get("file"), r.get("line")
    if not fn or not ln:
        return None
    if fn not in CPP:
        CPP[fn] = open(os.path.join(CPPD, fn), encoding="utf-8", errors="replace").read().split("\n")
    L = CPP[fn]
    i = ln - 1
    if not L[i].startswith("void func_%08X(" % int(r["addr"], 16)):
        return None
    j = i + 1
    while j < len(L) and not L[j].startswith("void func_") and L[j] != "}":
        j += 1
    return L[i:j]


CALLRE = re.compile(r"ctx->lr = 0x([0-9A-Fa-f]+); (?:func_([0-9A-Fa-f]{8})|(ps3_indirect_call))\(ctx\)")
SWRE = re.compile(r"switch \(\(uint32_t\)ctx->ctr\) \{(.*?)default:")
CASERE = re.compile(r"case 0x([0-9A-Fa-f]{8})u: goto loc_([0-9A-Fa-f]{8});")
trailing = set()


def cpp_calls_ranged(r, e):
    b = cpp_body(r)
    if b is None:
        return None
    a = int(r["addr"], 16)
    s, full = set(), set()
    for l in b:
        for m in CALLRE.finditer(l):
            x = (int(m.group(1), 16), int(m.group(2), 16) if m.group(2) else "ind")
            full.add(x)
            if a < x[0] <= e:
                s.add(x)
    if s != full:
        if min(x[0] for x in full - s) <= e:
            return None
        trailing.add(a)
    return s


def cpp_switches(r):
    b = cpp_body(r)
    if b is None:
        return None
    out = []
    for l in b:
        for m in SWRE.finditer(l):
            cs = CASERE.findall(m.group(1))
            if any(c.upper() != g.upper() for c, g in cs):
                return "case value != goto label"
            out.append({int(c, 16) for c, _ in cs})
    return out


def byte_calls(r32b, a, e):
    s = set()
    for p in range(a, e, 4):
        w = r32b(p)
        op = w >> 26
        if w == 0x4E800421:
            s.add((p + 4, "ind"))
        elif op == 18 and (w & 1):
            li = w & 0x03FFFFFC
            if li & 0x02000000:
                li -= 0x04000000
            s.add((p + 4, (li if w & 2 else p + li) & 0xFFFFFFFF))
        elif op == 16 and (w & 1):
            bd = w & 0xFFFC
            bd = bd - 0x10000 if bd & 0x8000 else bd
            t = (bd if w & 2 else p + bd) & 0xFFFFFFFF
            if t != p + 4:
                s.add((p + 4, t))
    return s


def sc_check(cx, a, res, e):
    if res.get("fallnoret"):
        b = "\n".join(cpp_body(cx.R[a]))
        for f in res["fallnoret"]:
            if "func_%08X(ctx)" % f not in b:
                return "lifted C++ has no fall-through call to no-return 0x%08X" % f
    if not res.get("sc"):
        return None
    b = cpp_body(cx.R[a])
    n = sum(l.count("lv2_syscall(") for l in b)
    nb = sum(1 for p in range(a, e, 4) if cx.vel.u32(p) == 0x44000002)
    if n != nb or nb != len(res["sc"]):
        return "lv2_syscall count C++ %d != sc words %d (reachable %d)" % (n, nb, len(res["sc"]))
    return None


def switch_check(cx, a, res):
    if not res["jts"]:
        return None
    sw = cpp_switches(cx.R[a])
    if sw is None:
        return "lifted body not found"
    if isinstance(sw, str):
        return sw
    jts = sorted(res["jts"], key=lambda j: j["bctr"])
    if len(sw) != len(jts):
        return "lifted C++ has %d ctr switches, ELF has %d tables" % (len(sw), len(jts))
    for k, j in enumerate(jts):
        if sw[k] != set(j["targets"]):
            return "lifted switch %d cases %d != ELF table targets %d (bctr 0x%08X)" % (k, len(sw[k]), len(set(j["targets"])), j["bctr"])
    return None


# ---------------- whole-executable facts for P4
def build_globals(cx):
    gbr = collections.defaultdict(set)
    opd = set()
    exe = [(v, fs, off) for (v, fs, ms, off, fl) in cx.vel.segs if fl & 1]
    for (v, fs, ms, off, fl) in cx.vel.segs:
        n = fs // 4
        import struct
        ws = struct.unpack(">%dI" % n, cx.vel.b[off:off + 4 * n])
        if fl & 1:
            for j, w in enumerate(ws):
                if (w >> 26) in (16, 18):
                    br = C5.branch(w, v + 4 * j)
                    if br and br[1] is not None:
                        gbr[br[1]].add(v + 4 * j)
        else:
            for j in range(0, n - 1):
                if ws[j + 1] in cx.tocset and any(s <= ws[j] < s + f for s, f, _ in exe):
                    opd.add(ws[j])
    P4.GBR.clear(); P4.GBR.update(gbr)
    P4.OPD_STARTS.clear(); P4.OPD_STARTS.update(opd)
    P4.ROW_STARTS.clear(); P4.ROW_STARTS.update(int(r["addr"], 16) for r in cx.d["rows"])
    return len(gbr), len(opd)


def next_row_start(allstarts, a):
    import bisect
    i = bisect.bisect_right(allstarts, a)
    return allstarts[i] if i < len(allstarts) else None


def check_all(cx, Y, allstarts):
    def r32(p):
        x = cx.el.words(p, 1)
        return x[0] if x else None
    r32b = cx.vel.u32
    ok, fail = {}, {}
    for a in Y:
        r_ = cx.R[a]
        e = int(r_["end"], 16)
        lim = int(r_.get("end_original", r_["end"]), 16)
        toc = H.toc_of(cx.inp, a)
        if cx.brefs.get(a, 0) + cx.opd.get(a, 0) == 0:
            fail[a] = ("start_check", "no direct b/bl or OPD reference"); continue
        if not all(c.get("ok") for c in r_.get("checks", [])):
            fail[a] = ("row_checks", "M1-M5 not all ok"); continue
        res = P4.analyse(a, r32, lim, toc)
        ext = None
        if "error" in res and "outside the body" in res["error"] and "jump-table target" in res["error"]:
            nx = next_row_start(allstarts, a)
            if nx and nx > e and nx - e <= 0x400:
                rx = P4.analyse(a, r32, nx, toc)
                if "error" not in rx and "cjt" in rx.get("p4", []):
                    res, ext, e, lim = rx, nx, nx, nx
        if "error" in res:
            fail[a] = ("cfg_reader1", res["error"]); continue
        res2 = P4.analyse(a, r32b, lim, toc)
        if "error" in res2 or (res2["out"], res2["end"], res2["words"], len(res2.get("icalls", []))) != \
                (res["out"], res["end"], res["words"], len(res.get("icalls", []))) or \
                [sorted(j["targets"]) for j in res2["jts"]] != [sorted(j["targets"]) for j in res["jts"]]:
            fail[a] = ("cfg_reader2", "second ELF reader disagrees"); continue
        dz = set(res.get("dead", []))
        tail = [p for p in range(res["end"], e, 4) if r32b(p) not in PADW and p not in dz]
        if tail:
            fail[a] = ("boundary", "%d non-padding words after reachable end 0x%08X (row end 0x%08X)" % (len(tail), res["end"], e)); continue
        cc = cpp_calls_ranged(r_, e)
        bc = byte_calls(r32b, a, e)
        if cc is None:
            fail[a] = ("lifted_cpp", "lifted header not found or interleaved calls"); continue
        if cc != bc:
            fail[a] = ("lifted_cpp", "call sites C++ %d != bytes %d" % (len(cc), len(bc))); continue
        w = sc_check(cx, a, res, e)
        if w:
            fail[a] = ("lifted_cpp_extra", w); continue
        w = switch_check(cx, a, res)
        if w:
            fail[a] = ("lifted_cpp_switch", w); continue
        if not res["out"] and not res.get("icalls") and not res["backedges"] and not res["cases"] and not res.get("sc"):
            fail[a] = ("policy", "plain straight leaf (hub domain)"); continue
        if ext:
            res["p4_body_end"] = ext
        ok[a] = res
    return ok, fail


def gfp(cx, ok):
    S = set(ok)
    while True:
        rm = {a for a in S if any(t not in cx.green and t not in S for t in ok[a]["out"])}
        if not rm:
            return S
        S -= rm


def main():
    global att, SH0
    if STAGE == "p4":
        GC.seed_side(CFG, "p4", P3MAP)     # working COPY of the starting map (never overwrites an existing side map)
    SH0 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1)}
    att = open(os.path.join(OUT, "p4_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")
    cx0 = OG.Ctx(KEY)
    base = json.load(open(P3MAP, encoding="utf-8"))
    base_green = {int(r["addr"], 16): json.dumps(r, sort_keys=True) for r in base["rows"] if r["state"] == "green"}
    Y0 = [int(r["addr"], 16) for r in base["rows"] if r["state"] == "yellow"]
    base_cnt = collections.Counter(r["state"] for r in base["rows"])
    del base, cx0
    env = dict(os.environ); env["OG_ORIG"] = ORIG; env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SAUD_GAME_CONFIG"] = CFG.path; env["SAUD_OG_DATA"] = DATA     # the overnight_green.py subprocesses read the same config + side map
    rounds, zero, promoted, lastfail = [], 0, {}, {}
    stop = "2 consecutive rounds with 0 new greens"
    for rnd in range(1, MAXR):
        if time.time() - T0 > 2400:
            stop = "40 minute limit"; break
        cx = OG.Ctx(KEY)
        ng, no = build_globals(cx)
        allstarts = sorted(int(r["addr"], 16) for r in cx.d["rows"])
        Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
        N = {a for a in cx.A if cx.R[a]["state"] == "green" and cx.R[a]["rule"] == "import" and cx.R[a]["name"].startswith("sys_process_exit")}

        def _r32(p):
            x = cx.el.words(p, 1)
            return x[0] if x else None
        for it in range(8):
            C5.NORET.clear(); C5.NORET.update(N); add = set()
            for a in cx.A:
                if a in N or cx.R[a]["state"] not in ("green", "yellow"):
                    continue
                r_ = cx.R[a]; lim = int(r_.get("end_original", r_["end"]), 16); toc = H.toc_of(cx.inp, a)
                q = C5.analyse(a, _r32, lim, toc)
                if "error" in q or q["nblr"] or q["cases"] or not set(q["tails"]) <= N or not (q["noret_calls"] or q["fallnoret"] or q["tails"]):
                    continue
                q2 = C5.analyse(a, cx.vel.u32, lim, toc)
                if "error" in q2 or q2["out"] != q["out"] or q2["nblr"]:
                    continue
                add.add(a)
            if not add:
                break
            N |= add
        C5.NORET.clear(); C5.NORET.update(N)
        print("round", rnd, "noreturn", len(N), "gbr", ng, "opd", no, "yellow", len(Y), flush=True)
        ok, fail = check_all(cx, Y, allstarts)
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
        ts = time.strftime("%Y-%m-%d %H:%M:%S"); byr = collections.Counter()
        for a in sorted(S):
            res = ok[a]; feats = []
            if res.get("jt_gen"): feats.append("jtgen")
            if res.get("tocswaps"): feats.append("tocswap")
            if res.get("sc"): feats.append("sc")
            if a in trailing: feats.append("cpptrail")
            if res.get("noret_calls"): feats.append("noret")
            if res.get("fallnoret"): feats.append("fallnoret")
            if res.get("tocswaps2"): feats.append("p3tocswap2")
            if any(j.get("ng_land") and j.get("p4") != "jtland" for j in res["jts"]): feats.append("p3jtng")
            if any(j.get("wide") for j in res["jts"]): feats.append("p3wide")
            for f in res.get("p4", []):
                feats.append("p4" + f)
            if res.get("p4_body_end"): feats.append("p4gapext")
            p4f = [f for f in feats if f.startswith("p4")]
            rule = ("p4_" + "_".join(feats)) if p4f else (("p4c_" + "_".join(feats)) if feats else ("p4_scc" if a in rem else "p4_cascade"))
            byr[rule] += 1
            promoted[a] = dict(rule=rule, feats=feats, out=[t for t in res["out"] if t != a], round=rnd)
            nm = "p4_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)
            upd = dict(state="green", rule=rule, name=nm,
                       job="exact CFG (overnight_cfg5 + cfg_p4): %d reachable words, %d direct callees/tails, %d bctrl, %d sc, %d jump tables (%d cases; P4: %s), %d back edges" % (
                           res["words"], len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), len(res["jts"]), res["cases"],
                           ",".join(res.get("p4", [])) or "none", res["backedges"]),
                       evidence="two ELF readers agree (tables too); LR/stack on all %d path states; padding-only tail; lifted %s call sites == ELF bytes 1:1; lifted ctr switches == ELF table targets%s; %s" % (
                           res["states"], cx.R[a]["file"], "; body extended over unowned gap to 0x%08X (lifted C++ already holds it)" % res["p4_body_end"] if res.get("p4_body_end") else "",
                           "in recursive group (greatest fixpoint)" if a in rem else "acyclic"),
                       why="SIDE GREEN 2026-12-13 Claude P4 (%s) - needs Saud review before merge" % rule,
                       side_p4=True, side_method=rule, side_ts=ts)
            if res.get("p4_body_end"):
                upd["p4_body_end"] = "0x%08X" % res["p4_body_end"]
                upd["p4_boundary_review"] = True
            cx.R[a].update(upd)
            log(addr="0x%08X" % a, round=rnd, pass_="p4_gfp", result="promoted", rule=rule, feats=feats,
                tables=[{"bctr": "0x%08X" % j["bctr"], "n": j["n"], "distinct": len(set(j["targets"])), "p4": j.get("p4")} for j in res["jts"]])
        tmp = SIDE + ".tmp"
        json.dump(cx.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, SIDE)
        gained = len(S); cas = collections.Counter()
        if "--no-og" not in FLAGS:
            for m in ("cfg", "wrap", "reach", "veneer", "nid", "libsig"):
                p = subprocess.run([sys.executable, "-B", os.path.join(OGD, "overnight_green.py"), KEY, m, "p4r%d_%s" % (rnd, m)],
                                   cwd=OGD, env=env, capture_output=True, text=True)
                try:
                    rec = json.loads(p.stdout.strip().splitlines()[-1]); cas[m] += rec["gained"]; gained += rec["gained"]
                except Exception:
                    cas[m + "_error"] += 1
                    log(pass_="og_" + m, result="error", stderr=p.stderr[-800:])
        rounds.append(dict(round=rnd, p4_promoted=len(S), p4_by_rule=dict(byr), og_cascade={k: v for k, v in cas.items() if v},
                           gained=gained, secs=round(time.time() - T0), p4_stats={"land_ok": P4.STATS["land_ok"], "cjt_ok": P4.STATS["cjt_ok"]}))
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
    newg = [a for a in Y0 if R2[a]["state"] == "green"]
    for a in newg:
        if a not in promoted:
            promoted[a] = dict(rule="og_" + str(R2[a].get("rule")), feats=[], out=[], round=None)
    stuck = collections.Counter(); det = collections.Counter(); ex = collections.defaultdict(list)
    for a in Y0:
        if R2[a]["state"] == "green":
            continue
        st, why = lastfail.get(a, ("?", "?"))
        k = st + ": " + re.sub(r"0x[0-9A-F]{8}", "ADDR", re.sub(r"\d+", "N", why))[:110]
        stuck[st] += 1; det[k] += 1
        if len(ex[k]) < 4:
            ex[k].append("0x%08X" % a)
    SH1 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1)}
    summ = dict(completed=time.strftime("%Y-%m-%d %H:%M:%S") + " (Asia/Kuwait UTC+3)", secs=round(time.time() - T0), stop_reason=stop,
                start=dict(green=base_cnt["green"], yellow=base_cnt["yellow"], red=base_cnt.get("red", 0)),
                final=dict(green=cnt["green"], yellow=cnt["yellow"], red=cnt.get("red", 0), not_code=cnt.get("not_code", 0),
                           total=cnt["green"] + cnt["yellow"] + cnt.get("red", 0), green_pct=round(100.0 * cnt["green"] / max(1, cnt["green"] + cnt["yellow"] + cnt.get("red", 0)), 4)),
                delta_green=len(newg), new_green=["0x%08X" % a for a in sorted(newg)], rounds=rounds,
                by_final_rule=dict(collections.Counter(p["rule"] for p in promoted.values())),
                promoted={("0x%08X" % a): p for a, p in sorted(promoted.items())},
                regressions=len(regress), stuck_by_stage=dict(stuck),
                stuck_by_reason={k: dict(count=v, examples=ex[k]) for k, v in det.most_common()},
                p4_stats=P4.STATS, sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS)
    att.close()
    json.dump(summ, open(os.path.join(OUT, "P4_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)
    print(json.dumps({k: summ[k] for k in ("completed", "secs", "stop_reason", "final", "delta_green", "by_final_rule", "regressions", "stuck_by_stage", "untouched")}, default=str))


if __name__ == "__main__":
    main()
