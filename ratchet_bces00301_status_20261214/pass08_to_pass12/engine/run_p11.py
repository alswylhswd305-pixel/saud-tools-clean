# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD pass-8 runner (run_p11) - Claude 2026-12-14. Saud chose option (a): a LABELLED EH tier. Copy of the what-if W4 runner
# (run_w4) with base = the PASS-7 side map (read-only), run on a fresh copy of it in <this engine folder>\og\.
# Rules = all pass-7 rules + the EH-dead tier (P7_EHDEAD=1 P7_ALLOCA=1). No whatif_run tag. Every new green row carries
# side_p11=True, eh_tier=True and eh_tier_via (ehdead_edge / callee / og_cascade): it rests on the eh_reach3 model
# (A1-A4, R1-R3) and is counted APART from standard GREEN. Needs Saud review before merge. Writes ONLY under this engine folder.
# (history: what-if W4 runner run_w4, a copy of the pass-7 runner run_p10:)
# SAUD pass-7 runner (run_p10) - Claude 2026-12-13. Copy of the pass-6 runner: base = the pass-6 side map (read-only),
# rules = Saud's analyser + P4 + P5 + P6 + P7_ALLOCA + P8 + P9 + P10 (cfg_p10: P10_IMPORT). P7_EHDEAD must be 0.
# Rows that turn green carry side_p10=True and "pass 7 ... needs Saud review before merge". Writes ONLY under this engine folder.
# (history: pass-6 runner run_p9, which was a copy of the pass-5 runner run_p8 ...)
# SAUD P7 what-if runner - Claude 2026-12-13 (Asia/Kuwait). Same flow as run_p6 (pass 3), run on a COPY of the
# pass-3 side map inside <this engine folder>\og\. Adds cfg_p7: P7_EHDEAD (what-if EH-dead tier) and/or P7_ALLOCA.
# Mode (env): W1 = P7_EHDEAD=1 P7_ALLOCA=0 ; W2 = P7_EHDEAD=0 P7_ALLOCA=1 ; W3 = both. Writes ONLY under this engine folder.
# Every row that turns green here is tagged whatif_run=<mode>; W1/W3 rows are NOT standard GREEN (do not merge).
import collections, json, os, re, subprocess, sys, time

sys.dont_write_bytecode = True
T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import run_p6 as R6                  # noqa: E402  (imports run_p5, cfg_p6; main() is not run)
import cfg_p7 as P7                  # noqa: E402  (after cfg_p6: re-patches Saud's core in memory)
import cfg_p8 as P8                  # noqa: E402  (after cfg_p7: wraps the table reader and the pass-2 entry)
import cfg_p9 as P9                  # noqa: E402  (after cfg_p8: wraps the table reader and the pass-2 entry again)
import cfg_p10 as P10                # noqa: E402  (pass 7: import stubs with an unnamed NID; no patch of Saud's core)
import struct                        # noqa: E402
from run_p5 import R4, P5, C5, P4, OG, H, KEY, OGD, SIDE, OUT, P3MAP, ORIG, RC1, PASS1  # noqa: E402
from run_p4 import build_globals, gfp, sha  # noqa: E402
R5, P6 = R6.R5, R6.P6

assert os.path.dirname(os.path.abspath(R5.__file__)) == HERE and OGD == os.path.join(HERE, "og"), (R5.__file__, OGD)
SIDEF = os.path.dirname(os.path.dirname(HERE))
PASS2 = os.path.join(SIDEF, "pass2", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only
PASS3 = os.path.join(SIDEF, "pass3", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only
PASS4 = os.path.join(SIDEF, "pass4", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only
PASS5 = os.path.join(SIDEF, "pass5", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only
PASS6 = os.path.join(SIDEF, "pass6", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only
PASS7 = os.path.join(SIDEF, "pass7", "engine", "og", KEY, "funcmap_result_SIDE.json")      # read-only (the base)
W4MAP = os.path.join(SIDEF, "whatif_ehdead_p7", "engine", "og", KEY, "funcmap_result_SIDE.json")  # read-only (what-if W4)
assert os.path.abspath(SIDE).startswith(os.path.abspath(HERE)) and os.path.abspath(SIDE) not in tuple(os.path.abspath(x) for x in (PASS3, PASS4, PASS5, PASS6, PASS7, W4MAP)), SIDE
assert P9.ALLOW_IDX and P9.ALLOW_ARGZX and P9.ALLOW_OPDREF, "pass 8 keeps the pass-6 rules (P9_IDX=1 P9_ARGZX=1 P9_OPDREF=1)"
assert P7.ALLOW_ALLOCA and P7.ALLOW_EHDEAD, "pass 8 = P7_EHDEAD=1 P7_ALLOCA=1 (labelled EH tier on the pass-7 map)"
assert P10.ALLOW_IMPORT, "pass 8 keeps the pass-7 rule (P10_IMPORT=1)"
assert P8.ALLOW_JTNV and P8.ALLOW_JTMULTI, "pass 8 keeps the pass-5 rules (P8_JTNV=1 P8_JTMULTI=1)"
MODE = "PASS8"
EH_MODEL = ("eh_reach3 (pass 3, re-checked 2026-12-14 on the pass-7 map: same no-return set of 92): 0 install events under "
            "A1 libgcc unwinder semantics, A2 0x0070FCA0 = __gxx_personality_v0, A3 unresolved indirect calls may throw, "
            "A4 the 4 handler-pointer calls resolved by data; R1 OPD targets, R2 induction on the first install, "
            "R3 no-return set (incl. 0x00705B60, 0x00717050)")
WTAG = dict(eh_tier=True, eh_tier_model=EH_MODEL)          # pass 8: labelled tier, no what-if tag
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
    f = R6.feats_of(a, res)
    if res.get("p7_ehdead"): f.append("p7ehdead")
    if res.get("p7_alloca"): f.append("p7alloca")
    for k in sorted({x for j in res["jts"] for x in str(j.get("p8") or "").split("+") if x}):
        f.append("p8" + k)
    for k in sorted({j["p9"] for j in res["jts"] if j.get("p9")}):
        f.append("p9" + k)
    if res.get("p9_argzx"):
        f.append("p9argzx")
    return f


def import_check(cx, fail, ok, libs):
    """P10_IMPORT on rows that failed the per-row check: exact stub words read by BOTH ELF readers (they must agree)."""
    for a in sorted(fail):
        r_ = cx.R[a]
        e = int(r_.get("end_original", r_["end"]), 16)
        n = (e - a) // 4
        if n not in (7, 8):
            continue
        ws1 = list(cx.el.words(a, n) or [])
        ws2 = [cx.vel.u32(a + 4 * k) for k in range(n)]
        if P10.stub_slot(ws2) is None:
            continue
        if ws1 != ws2:
            fail[a] = (fail[a][0], fail[a][1] + " | p10_import: the two ELF readers differ on the stub words")
            continue
        res, why = P10.import_stub(a, e, ws2, r_, R5.cpp_body(r_), libs)
        if res is None:
            fail[a] = (fail[a][0], fail[a][1] + " | p10_import: " + why)
            continue
        ok[a] = dict(out=[], words=n, states=1, jts=[], cases=0, backedges=0, icalls=[], sc=[], p10_import=res)
        del fail[a]


def install9(cx):
    """P9 globals from the second ELF reader's segments: every map row (start, lim, toc lazily, state); every row start
    named by an aligned image word and, per start, whether every naming word is an OPD head (next word = a TOC value);
    OPD heads named by an aligned word; TOC values; immediates of lis / addis r2 / addi / ori / lwz / ld code words."""
    rows = [(int(r["addr"], 16), int(r.get("end_original", r["end"]), 16), None, r["state"]) for r in cx.d["rows"]]
    starts = {r[0] for r in rows}
    tocs = set(cx.tocset)
    pos = collections.defaultdict(list)
    segw = []
    for (v, fs, ms, off, fl) in cx.vel.segs:
        n = fs // 4
        ws = struct.unpack(">%dI" % n, cx.vel.b[off:off + 4 * n])
        segw.append((fl, ws))
        for j, w in enumerate(ws):
            if w in starts:
                pos[w].append((v + 4 * j, ws[j + 1] if j + 1 < n else None))
    heads = {a: ([p for p, nx in L] if all(nx in tocs for p, nx in L) else None) for a, L in pos.items()}
    D = {p for L in heads.values() if L for p in L}
    dnamed, lis, lis_r2, addis2, addis22, lo, lo_nb2 = set(), set(), set(), set(), set(), set(), set()
    for fl, ws in segw:
        dnamed |= D.intersection(ws)
        if fl & 1:
            for j, w in enumerate(ws):
                op = w >> 26
                if op == 15:
                    ra = (w >> 16) & 31
                    if ra == 0:
                        (lis_r2 if ((w >> 21) & 31) == 2 else lis).add(w & 0xFFFF)
                    elif ra == 2 and ((w >> 21) & 31) != 2:
                        addis2.add(w & 0xFFFF)
                    elif ra == 2:                                  # addis r2,r2,H: lone unless addi r2,r2,K makes a TOC
                        nx = ws[j + 1] if j + 1 < len(ws) else None
                        hk = ((w & 0xFFFF) ^ 0x8000) - 0x8000
                        kk = (((nx & 0xFFFF) ^ 0x8000) - 0x8000) if nx is not None and (nx >> 16) == 0x3842 else None
                        if kk is None or not any(((T + (hk << 16) + kk) & 0xFFFFFFFF) in tocs for T in tocs):
                            addis22.add(w & 0xFFFF)
                elif op in (14, 24, 32, 58):
                    v = (w & 0xFFFC) if op == 58 else (w & 0xFFFF)
                    base = ((w >> 21) & 31) if op == 24 else ((w >> 16) & 31)       # ori: rA = rS | UI
                    lo.add(v)
                    if base != 2:
                        lo_nb2.add(v)
    P9.install(rows, set(pos), heads=heads, dnamed=dnamed, tocs=tocs, lis=lis, addis2=addis2, lo=lo, addis22=addis22, lo_nb2=lo_nb2, lis_r2=lis_r2)
    P9.TOC_OF[0] = lambda a: H.toc_of(cx.inp, a)
    return dict(rows=len(rows), named_starts=len(pos), opd_only=sum(1 for v in heads.values() if v), heads=len(D),
                heads_named=len(dnamed), tocs=len(tocs), lis=len(lis), lis_r2=len(lis_r2), addis2=len(addis2), addis22=len(addis22), lo=len(lo), lo_nb2=len(lo_nb2))


def why_of(rule):
    if MODE == "PASS8":
        return ("SIDE GREEN EH-TIER 2026-12-14 Claude pass 8 (%s; pass-7 rules + EH-dead tier: the 4 libgcc unwinder install edges "
                "treated as never taken, model eh_reach3 A1-A4 + R1-R3) - counted APART from standard GREEN - needs Saud review before merge") % rule
    if MODE == "PASS7":
        return "SIDE GREEN 2026-12-13 Claude pass 7 (%s; standard rules + P7_ALLOCA + P8 + P9 + P10 unnamed import stubs) - needs Saud review before merge" % rule
    if MODE == "W2":
        return "SIDE GREEN candidate 2026-12-13 Claude P7 what-if W2 (%s; standard rules + P7_ALLOCA) - needs Saud review before merge" % rule
    return "WHAT-IF %s 2026-12-14 Claude (%s; pass-7 map + EH-dead tier + alloca) - EH-dead tier (model-based), NOT standard GREEN - do not merge" % (MODE, rule)


def main():
    global att
    assert MODE, "set P7_EHDEAD and/or P7_ALLOCA to 1"
    SH0 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "pass2_map": sha(PASS2), "pass3_map": sha(PASS3),
           "pass4_map": sha(PASS4), "pass5_map": sha(PASS5), "pass6_map": sha(PASS6), "pass7_map": sha(PASS7), "w4_map": sha(W4MAP)}
    assert sha(SIDE) == SH0["pass7_map"], "side map is not the pass-7 copy"
    att = open(os.path.join(OUT, "p11_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")
    log(pass_="p7_patch", result="info", mode=MODE, patch=P7.PATCH_TEXT, ehdead={"0x%08X" % k: dict(v, dead=["0x%08X->0x%08X" % e for e in v["dead"]],
        add=["0x%08X" % x for x in v["add"]]) for k, v in P7.EHDEAD.items()} if P7.ALLOW_EHDEAD else None, flags=FLAGS)
    base = json.load(open(PASS7, encoding="utf-8"))
    base_green = {int(r["addr"], 16): json.dumps(r, sort_keys=True) for r in base["rows"] if r["state"] == "green"}
    base_cnt = collections.Counter(r["state"] for r in base["rows"])
    p3 = json.load(open(P3MAP, encoding="utf-8"))
    Y0 = [int(r["addr"], 16) for r in p3["rows"] if r["state"] == "yellow"]          # the 1872 of Push 3
    del base, p3
    Ybase = [a for a in Y0 if a not in base_green]                                   # still yellow after pass 7
    env = dict(os.environ); env["OG_ORIG"] = ORIG; env["PYTHONDONTWRITEBYTECODE"] = "1"
    rounds, zero, promoted, lastfail = [], 0, {}, {}
    libs = None
    stop = "2 consecutive rounds with 0 new greens"
    for rnd in range(1, MAXR):
        if time.time() - T0 > 2400:
            stop = "40 minute limit"; break
        cx = OG.Ctx(KEY)
        build_globals(cx)
        i9 = install9(cx)
        geo = R5.Geo(cx)
        Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
        N, via, nven = R5.noret_fixpoint(cx, geo)
        print("round", rnd, MODE, "noreturn", len(N), via, "veneers", nven, "yellow", len(Y), flush=True)
        log(pass_="noreturn_fixpoint", round=rnd, result="info", noreturn_entries=len(N), via=via, veneers_decoded=nven, p9_install=i9)
        ok, fail = R5.check_all(cx, Y, geo)
        if libs is None:
            libs = P10.LibStubs([(v, cx.vel.b[off:off + fs]) for (v, fs, ms, off, fl) in cx.vel.segs])
            log(pass_="p10_libstubs", result="info", records=["0x%08X %s" % (r[0], r[1]) for r in libs.recs])
        import_check(cx, fail, ok, libs)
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
            res = ok[a]
            if res.get("p10_import"):
                im = res["p10_import"]; rule = "p10_import"; byr[rule] += 1
                promoted[a] = dict(rule=rule, feats=["p10import"], out=[], round=rnd, lib=im["lib"], nid="0x%08X" % im["nid"])
                cx.R[a].update(dict(
                    state="green", rule=rule, name="import_%08X" % im["nid"],
                    job="firmware import stub of %s: NID 0x%08X (no known name hashes to this NID)" % (im["lib"], im["nid"]),
                    evidence=("P10_IMPORT: exact %d-word import stub (both ELF readers agree on the words); slot 0x%08X lies in the stub table of "
                              "sceLibStub record 0x%08X (library %s), NID 0x%08X by the own libstub reader == the slot / NID of Saud's M2 check; "
                              "lifted body == PPU_MM_SNAP + ps3_hle_call(0x%08Xu, ctx); return; row checks M1-M5 ok; no LR / r1 write, "
                              "std r2,40(r1) = caller's TOC save slot, bctr = tail jump out to the firmware function; not added to the no-return set") % (
                                 im["words"], im["slot"], im["record"], im["lib"], im["nid"], im["nid"]),
                    why=why_of(rule), side_p11=True, side_method=rule, side_ts=ts, p10_import_unnamed_review=True, **WTAG))
                log(addr="0x%08X" % a, round=rnd, pass_="p10_import", result="promoted", rule=rule, lib=im["lib"], nid="0x%08X" % im["nid"], slot="0x%08X" % im["slot"])
                continue
            feats = feats_of(a, res)
            newf = [f for f in feats if f.startswith("p7")]
            rule = ("p7_" + "_".join(feats)) if newf else (("p7c_" + "_".join(feats)) if feats else ("p7_scc" if a in rem else "p7_cascade"))
            byr[rule] += 1
            promoted[a] = dict(rule=rule, feats=feats, out=[t for t in res["out"] if t != a], round=rnd,
                               ehdead=res.get("p7_ehdead"), alloca=res.get("p7_alloca"))
            nm = "p9_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)
            extra = ""
            if res.get("p5_union"):
                extra = "; body = union with fall-through chunk(s) %s up to 0x%08X" % (", ".join("0x%08X" % c for c in res["p5_union"]), res["p5_body_end"])
            elif res.get("p4_body_end"):
                extra = "; body extended over unowned gap to 0x%08X (lifted C++ already holds it)" % res["p4_body_end"]
            if res.get("p6_scflow"):
                extra += "; sc numbers by r11 data flow: %s" % ", ".join("%s=0x%X" % kv for kv in sorted(res["p6_scflow"].items()))
            if res.get("p7_ehdead"):
                e = res["p7_ehdead"]
                extra += "; EH-DEAD TIER: edge(s) %s treated as never taken (%s); %d words only behind them; r1 add accepted with %s" % (
                    ", ".join(e["dead_edges"]), e["why"], e["dead_only_words"], ", ".join("%s %s" % kv for kv in sorted(e["r1_add_zero"].items())) or "no live r1 add")
            if res.get("p7_alloca"):
                extra += "; alloca stdu (back-chain copy) at %s" % ", ".join(res["p7_alloca"])
            for j in res["jts"]:
                if j.get("p8"):
                    extra += "; P8 %s table at bctr 0x%08X (base 0x%08X, n=%d, entry paths %d, bounds %s, seeds proven by flow %s)" % (
                        j["p8"], j["bctr"], j["base"], j["n"], len(j["p8_paths"]), j["p8_bounds"], json.dumps(j["p8_seeds"]) if j["p8_seeds"] else "none")
                if j.get("p9"):
                    extra += "; P9 %s: index facts at the read path start proven by the width / equality flow %s" % (j["p9"], json.dumps(j["p9_facts"]))
            if res.get("p9_argzx"):
                extra += "; P9_ARGZX: %s zero-extended at every direct branch to this function (proven on each caller's own CFG; no fall-in; address not buildable by code; %s)" % (
                    ", ".join(res["p9_argzx"]), ("only data reference = OPD descriptor(s) %s that nothing can reach (P9_OPDREF)" % ", ".join(res["p9_opd_unreached"]))
                    if res.get("p9_opd_unreached") else "no data reference")
            upd = dict(state="green", rule=rule, name=nm,
                       job="exact CFG (overnight_cfg5 + cfg_p4 + cfg_p5 + cfg_p6 + cfg_p7 alloca + cfg_p8 + cfg_p9 %s): %d reachable words, %d direct callees/tails, %d bctrl, %d sc, %d jump tables (%d cases), %d back edges" % (
                           MODE, res["words"], len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), len(res["jts"]), res["cases"], res["backedges"]),
                       evidence="two ELF readers agree (tables too); LR/stack on all %d path states; padding-only tail; lifted call sites == ELF bytes 1:1; lifted ctr switches == ELF table targets%s; %s" % (
                           res["states"], extra, "in recursive group (greatest fixpoint)" if a in rem else "acyclic"),
                       why=why_of(rule), side_p11=True, side_method=rule, side_ts=ts, **WTAG)
            if res.get("p5_union"):
                upd["p5_body_end"] = "0x%08X" % res["p5_body_end"]
                upd["p5_union_chunks"] = ["0x%08X" % c for c in res["p5_union"]]
                upd["p5_boundary_review"] = True
            if res.get("p4_body_end"):
                upd["p4_body_end"] = "0x%08X" % res["p4_body_end"]
                upd["p4_boundary_review"] = True
            if any(j.get("p6_toc2") for j in res["jts"]):
                upd["p6_toc2_review"] = True
            if res.get("p9_argzx"):
                upd["p9_argzx_review"] = True
            if res.get("p9_opd_unreached"):
                upd["p9_opd_review"] = True
            if res.get("p7_ehdead"):
                upd["p7_ehdead"] = res["p7_ehdead"]
            cx.R[a].update(upd)
            log(addr="0x%08X" % a, round=rnd, pass_="p7_gfp", result="promoted", rule=rule, feats=feats, ehdead=res.get("p7_ehdead"), alloca=res.get("p7_alloca"))
            for c in res.get("p5_union", []):
                if cx.R[c]["state"] == "yellow" and c not in S:
                    nchunk += 1; byr["p7_chunk"] += 1
                    promoted[c] = dict(rule="p7_chunk", feats=["p5chunk"], out=[a], round=rnd)
                    cx.R[c].update(dict(state="green", rule="p7_chunk", name="p7_chunk_of_%08X_%08X" % (a, c),
                                        job="fall-through chunk of 0x%08X (not a function entry)" % a,
                                        evidence="proven as part of the union body of 0x%08X (see that row)" % a,
                                        why=why_of("p7_chunk") + "; row boundary should be merged into 0x%08X" % a,
                                        side_p11=True, side_method="p7_chunk", side_ts=ts, p5_chunk_of="0x%08X" % a, p5_boundary_review=True, **WTAG))
                    log(addr="0x%08X" % c, round=rnd, pass_="p7_chunk", result="promoted", rule="p7_chunk", parent="0x%08X" % a)
        tmp = SIDE + ".tmp"
        json.dump(cx.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, SIDE)
        gained = len(S) + nchunk; cas = collections.Counter()
        if "--no-og" not in FLAGS:
            for m in ("cfg", "wrap", "reach", "veneer", "nid", "libsig"):
                p = subprocess.run([sys.executable, "-B", os.path.join(OGD, "overnight_green.py"), KEY, m, "p11r%d_%s" % (rnd, m)],
                                   cwd=OGD, env=env, capture_output=True, text=True)
                try:
                    rec = json.loads(p.stdout.strip().splitlines()[-1]); cas[m] += rec["gained"]; gained += rec["gained"]
                except Exception:
                    cas[m + "_error"] += 1
                    log(pass_="og_" + m, result="error", stderr=p.stderr[-800:])
        rounds.append(dict(round=rnd, p7_promoted=len(S), chunks=nchunk, p7_by_rule=dict(byr), og_cascade={k: v for k, v in cas.items() if v},
                           gained=gained, secs=round(time.time() - T0), noreturn=len(N), noreturn_via=via,
                           p7_stats=json.loads(json.dumps(P7.STATS)), p8_stats=json.loads(json.dumps(P8.STATS)), p9_stats=json.loads(json.dumps(P9.STATS)), p10_stats=json.loads(json.dumps(P10.STATS)), p6_stats=json.loads(json.dumps(P6.STATS))))
        print(rounds[-1], flush=True)
        zero = zero + 1 if gained == 0 else 0
        if zero >= 2:
            break
    for a, (st, why) in lastfail.items():
        log(addr="0x%08X" % a, pass_="final_state", result="still_yellow", stage=st, reason=why)
    # pass 8: every row that is green now and was not green in the pass-7 map gets the EH-tier label (also Saud's og cascade rows)
    d2 = json.load(open(SIDE, encoding="utf-8"))
    R2 = {int(r["addr"], 16): r for r in d2["rows"]}
    newall = sorted(a for a, r in R2.items() if r["state"] == "green" and a not in base_green)
    for a in newall:
        if a not in promoted:
            promoted[a] = dict(rule="og_" + str(R2[a].get("rule")), feats=[], out=[], round=None)
    # EH-dependence: rows proven with p7ehdead, and every promoted row with such a row among its callees (transitive)
    E = {a for a, p in promoted.items() if "p7ehdead" in p["feats"]}
    A_ = {a for a, p in promoted.items() if any(f.startswith("p10") for f in p["feats"])}  # pass 7: P10 rows
    dep_e, dep_a = set(E), set(A_)
    ch = True
    while ch:
        ch = False
        for a, p in promoted.items():
            if a not in dep_e and any(t in dep_e for t in p["out"]):
                dep_e.add(a); ch = True
            if a not in dep_a and any(t in dep_a for t in p["out"]):
                dep_a.add(a); ch = True
    og_rows = [a for a, p in promoted.items() if p["rule"].startswith("og_")]
    og_set = set(og_rows)
    tagged, via_cnt = 0, collections.Counter()
    for a in newall:
        r = R2[a]
        via = "ehdead_edge" if a in E else "callee" if a in dep_e else "og_cascade" if a in og_set else "none"
        if not r.get("side_p11"):                       # Saud's og cascade rows: label them too
            r["why"] = why_of(str(r.get("rule"))) + " | " + str(r.get("why"))
            r.update(side_p11=True, **WTAG)
            tagged += 1
        r["eh_tier_via"] = via
        via_cnt[via] += 1
    tmp = SIDE + ".tmp"
    json.dump(d2, open(tmp, "w", encoding="utf-8"))
    os.replace(tmp, SIDE)
    cnt = collections.Counter(r["state"] for r in d2["rows"])
    regress = [a for a, j in base_green.items() if R2[a]["state"] != "green" or json.dumps(R2[a], sort_keys=True) != j]
    newg = [a for a in Ybase if R2[a]["state"] == "green"]
    stuck = collections.Counter(); det = collections.Counter(); ex = collections.defaultdict(list)
    for a in Ybase:
        if R2[a]["state"] == "green":
            continue
        st, why = lastfail.get(a, ("?", "?"))
        k = st + ": " + re.sub(r"0x[0-9A-F]{8}", "ADDR", re.sub(r"\d+", "N", why))[:110]
        stuck[st] += 1; det[k] += 1
        if len(ex[k]) < 4:
            ex[k].append("0x%08X" % a)
    SH1 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "pass2_map": sha(PASS2), "pass3_map": sha(PASS3),
           "pass4_map": sha(PASS4), "pass5_map": sha(PASS5), "pass6_map": sha(PASS6), "pass7_map": sha(PASS7), "w4_map": sha(W4MAP)}
    summ = dict(mode=MODE, completed=time.strftime("%Y-%m-%d %H:%M:%S") + " (Asia/Kuwait UTC+3)", secs=round(time.time() - T0), stop_reason=stop,
                start=dict(green=base_cnt["green"], yellow=base_cnt["yellow"], not_code=base_cnt.get("not_code", 0)),
                final=dict(green=cnt["green"], yellow=cnt["yellow"], red=cnt.get("red", 0), not_code=cnt.get("not_code", 0),
                           total=cnt["green"] + cnt["yellow"] + cnt.get("red", 0), green_pct=round(100.0 * cnt["green"] / 26964, 4)),
                delta_green=len(newall), delta_green_split_yellows=len(newg), new_green=["0x%08X" % a for a in newall], rounds=rounds,
                by_final_rule=dict(collections.Counter(promoted[a]["rule"] for a in newall)),
                ehdead_rows=["0x%08X" % a for a in sorted(E)], p10_rows=["0x%08X" % a for a in sorted(A_)],
                depends_on_ehdead=len(dep_e & set(newall)), depends_on_p10=len(dep_a & set(newall)),
                depends_on_both=len(dep_e & dep_a & set(newall)), og_cascade_rows_dependence_checked_after_run=["0x%08X" % a for a in sorted(og_rows)],
                eh_tier_via=dict(via_cnt), new_rows_not_eh_dependent=["0x%08X" % a for a in newall if a not in dep_e and a not in og_set],
                eh_tier_model=EH_MODEL, tagged_og_eh_tier=tagged, promoted={("0x%08X" % a): p for a, p in sorted(promoted.items())},
                regressions=len(regress), regressed=["0x%08X" % a for a in regress[:50]], stuck_by_stage=dict(stuck),
                stuck_by_reason={k: dict(count=v, examples=ex[k]) for k, v in det.most_common()},
                p7_stats=P7.STATS, p8_stats=P8.STATS, p9_stats=P9.STATS, p10_stats=P10.STATS, p6_stats=P6.STATS, sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS)
    att.close()
    json.dump(summ, open(os.path.join(OUT, "P11_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)
    print(json.dumps({k: summ[k] for k in ("mode", "completed", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows",
                                           "by_final_rule", "ehdead_rows", "p10_rows", "depends_on_ehdead", "depends_on_p10", "depends_on_both",
                                           "eh_tier_via", "new_rows_not_eh_dependent", "tagged_og_eh_tier", "regressions", "stuck_by_stage", "untouched")}, default=str))


if __name__ == "__main__":
    main()
