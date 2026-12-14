# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# SAUD pass-10 runner (run_p13) - Claude 2026-12-14 (Asia/Kuwait). = run_p12 (pass 9, run 3) + cfg_p13 P13_ILL0, base = the
# pass-9 run-3 side map (read-only snapshot before the interior labels; regressions = any of its green rows changed).
# Owner request (2026-12-14): attempt the 3 last yellow rows, proven methods only, no EH-dead tier for them. Run-3 header:
# SAUD pass-9 runner (run_p12) - Claude 2026-12-14 (Asia/Kuwait). RUN 3 version: + P12_MRCOPY, P12_LEAFKEEP, the alloca
# pointer-store fix, and an audit of every pass 4..8 side green with / without the run-3 changes (summary "audit_r3"). Goal: Ratchet at 0 yellow, proven methods only. Copy of the pass-8 runner flow (run_p11) with base = the PASS-8 side map (read-only), run on a
# fresh copy of it in <this engine folder>\og\. Rules = all pass-8 rules (incl. the labelled EH tier) + cfg_p12:
#   P12_TRAP     tw 31,r0,r0 ends a path; bodies that end only in traps / no-return calls join the no-return set
#   P12_TS3      TOC switch std r2,40(r1) .. lwz r2,4(rX) ; bctrl ; ld r2,40(r1) with up to 16 checked words between
#   P12_VALLOCA  gcc variable alloca stdux rS,r1,rB with the exact size idiom (block size >= 0)
#   P12_UNREF    start of a row with NO reference at all, proven not enterable except as its own entry (dead function)
#   P12_UNTR     an original green that Saud's name verifier rejects (only its NAME is wrong) is re-proven with the same
#                exact-CFG checks and then counts as a proven callee (its row is not changed)
# New green rows carry side_p12=True and the rule; rows that rest on an EH-tier row (callee, transitive) carry the EH-tier
# label (eh_tier=True, eh_tier_via="callee") and are counted APART. Needs Saud review before merge. Writes ONLY under
# this engine folder.
import bisect, collections, json, os, re, subprocess, sys, time

sys.dont_write_bytecode = True
T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import run_p6 as R6                  # noqa: E402  (imports run_p5, cfg_p6; main() is not run)
import cfg_p7 as P7                  # noqa: E402
import cfg_p8 as P8                  # noqa: E402
import cfg_p9 as P9                  # noqa: E402
import cfg_p10 as P10                # noqa: E402
import cfg_p12 as P12                # noqa: E402  (after cfg_p10: re-patches Saud's core in memory, wraps pass 2 again)
import cfg_p13 as P13                # noqa: E402  (after cfg_p12: P13_ILL0, one more in-memory patch + pass-2 wrapper)
import run_p11 as R11                # noqa: E402  (install9, import_check, feats_of; main() is not run)
import struct                        # noqa: E402
from run_p5 import R4, P5, C5, P4, OG, H, KEY, OGD, SIDE, OUT, P3MAP, ORIG, RC1, PASS1  # noqa: E402
from run_p4 import build_globals, gfp, sha  # noqa: E402
R5, P6 = R6.R5, R6.P6

assert os.path.dirname(os.path.abspath(R5.__file__)) == HERE and OGD == os.path.join(HERE, "og"), (R5.__file__, OGD)
SIDEF = os.path.dirname(os.path.dirname(HERE))
PASS = {k: os.path.join(SIDEF, k, "engine", "og", KEY, "funcmap_result_SIDE.json") for k in
        ("pass2", "pass3", "pass4", "pass5", "pass6", "pass7", "pass8")}                 # all read-only
PASS["w4"] = os.path.join(SIDEF, "whatif_ehdead_p7", "engine", "og", KEY, "funcmap_result_SIDE.json")
PASS8 = PASS["pass8"]                                                                   # pass 8 (read-only)
PASS["pass9r3"] = os.path.join(SIDEF, "pass9", "engine_r3", "og", KEY, "snapshots", "before_interior9_20261214_153103.json")
BASE9 = PASS["pass9r3"]                                                                 # the base: pass-9 run-3 map
PASS["pass9"] = os.path.join(SIDEF, "pass9", "engine_r3", "og", KEY, "funcmap_result_SIDE.json")   # final pass-9 map, read-only
LPADS = os.path.join(SIDEF, "pass9", "probe", "lpads9_out.json")                       # read-only (pass-9 probe)
assert os.path.abspath(SIDE).startswith(os.path.abspath(HERE)) and os.path.abspath(SIDE) not in tuple(os.path.abspath(x) for x in PASS.values()), SIDE
assert P9.ALLOW_IDX and P9.ALLOW_ARGZX and P9.ALLOW_OPDREF and P8.ALLOW_JTNV and P8.ALLOW_JTMULTI and P10.ALLOW_IMPORT
assert P7.ALLOW_ALLOCA and P7.ALLOW_EHDEAD, "pass 9 keeps the pass-8 rules (P7_EHDEAD=1 P7_ALLOCA=1)"
assert P12.ALLOW_TRAP and P12.ALLOW_TS3 and P12.ALLOW_VALLOCA, "pass 9 = P12_TRAP=1 P12_TS3=1 P12_VALLOCA=1"
assert P12.ALLOW_MRCOPY and P12.ALLOW_LEAFKEEP, "pass 9 run 3 = P12_MRCOPY=1 P12_LEAFKEEP=1"
assert P13.ALLOW_ILL0, "pass 10 = P13_ILL0=1"
MODE = "PASS10"
FLAGS = [x for x in sys.argv[1:] if x.startswith("--")]
MAXR = 40
stamp = time.strftime("%Y%m%d_%H%M%S")
att = None


def log(**k):
    if att is None:
        return
    k["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    att.write(json.dumps(k) + "\n")


def feats_of(a, res, UT):
    f = R11.feats_of(a, res)
    if res.get("p12_traps"): f.append("p12trap")
    if res.get("p12_ts3"): f.append("p12ts3")
    if res.get("p12_valloca"): f.append("p12valloca")
    if res.get("p12_unref"): f.append("p12unref")
    if res.get("p12_mrcopy"): f.append("p12mrcopy")
    if res.get("p12_leafkeep"): f.append("p12leafkeep")
    if res.get("p13_ill0"): f.append("p13ill0")
    if any(t in UT for t in res["out"]): f.append("p12untr")
    return f


def why_of(rule, eh=False):
    s = ("SIDE GREEN 2026-12-14 Claude pass 10 (%s; pass-9 rules: pass-8 rules + P12_TRAP / P12_TS3 / P12_VALLOCA / P12_UNREF / P12_UNTR / P12_MRCOPY / P12_LEAFKEEP; + P13_ILL0) "
         "- needs Saud review before merge") % rule
    if eh:
        s += " | EH-TIER: rests on a pass-8 EH-tier row (callee) - counted APART from standard GREEN"
    return s


def noret_fixpoint12(cx, geo):
    """R5.noret_fixpoint + P12_TRAP: a body whose paths all end in traps (no blr, no case, tails no-return) is no-return."""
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
    via = {"saud": 0, "union": 0, "veneer": 0, "p12_trap": 0}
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
            q, l1, _, ch = R5.analyse5(a, _r32, lim, toc, geo, allow_gap=False)
            if "error" in q or q["nblr"] or q["cases"] or not set(q["tails"]) <= N or \
                    not (q["noret_calls"] or q["fallnoret"] or q["tails"] or q.get("p12_traps")):
                continue
            q2, l2, _, ch2 = R5.analyse5(a, cx.vel.u32, lim, toc, geo, allow_gap=False)
            if "error" in q2 or q2["out"] != q["out"] or q2["nblr"] or l2 != l1 or q2.get("p12_traps") != q.get("p12_traps"):
                continue
            only_trap = q.get("p12_traps") and not (q["noret_calls"] or q["fallnoret"] or q["tails"])
            add[a] = "union" if ch else ("p12_trap" if only_trap else "saud")
        if not add:
            break
        for a, k in add.items():
            via[k] += 1
        N |= set(add)
    C5.NORET.clear(); C5.NORET.update(N)
    return N, via, len(vt)


class Img:
    """every aligned word of the second ELF reader's segments; exec-section map of direct branches (own section reader)."""
    def __init__(self, cx):
        self.secs = P12.sections(cx.vel.b)
        self.named = collections.Counter()
        starts = set(cx.A)
        for (v, fs, ms, off, fl) in cx.vel.segs:
            n = fs // 4
            for w in struct.unpack(">%dI" % n, cx.vel.b[off:off + 4 * n]):
                if w in starts:
                    self.named[w] += 1
        # every SHF_ALLOC section must lie inside one segment, exec sections inside exec segments
        bad = []
        for s, e, sfl, typ, i in self.secs:
            seg = [fl for (v, fs, ms, off, fl) in cx.vel.segs if v <= s and e <= v + ms]
            if not seg or (sfl & 4 and not seg[0] & 1):
                bad.append(i)
        self.bad_sections = bad

    def exec_srcs(self, X):
        return sorted(g for g in P4.GBR.get(X, ()) if P12.exec_section_of(self.secs, g))

    def data_srcs(self, X):
        return sorted(g for g in P4.GBR.get(X, ()) if not P12.exec_section_of(self.secs, g))


def audit_p13(cx, geo):
    """Every side green (pass 4..9) re-analysed (Saud's analyser + all side rules, ELF reader cx.vel) twice: A = P13_ILL0
    OFF, B = P13_ILL0 ON. A side green whose analysis changes between A and B is listed, never hidden."""
    sw = (C5._P13_ILL0_ON,)
    keep = [x[0] for x in sw]
    rows = sorted(a for a in cx.A if cx.R[a]["state"] == "green" and any(k.startswith("side_p") for k in cx.R[a]))
    res = {}
    try:
        for cfg in ("A", "B"):
            for x in sw:
                x[0] = cfg == "B"
            for a in rows:
                r_ = cx.R[a]
                lim = int(r_.get("end_original") or r_["end"], 16)
                try:
                    q = R5.analyse5(a, cx.vel.u32, lim, H.toc_of(cx.inp, a), geo, allow_gap=False)[0]
                    res.setdefault(a, {})[cfg] = q.get("error") or json.dumps({k: v for k, v in q.items() if k != "p13_ill0"}, sort_keys=True, default=str)
                    res[a][cfg + "_ill0"] = q.get("p13_ill0")
                except Exception as e:                     # recorded, never hidden
                    res.setdefault(a, {})[cfg] = "exception: %r" % (e,)
    finally:
        for x, v in zip(sw, keep):
            x[0] = v
    ch = {"0x%08X" % a: [v["A"][:160], v["B"][:160]] for a, v in res.items() if v["A"] != v["B"]}
    hit = ["0x%08X" % a for a, v in res.items() if v.get("B_ill0")]
    return dict(compared=len(rows), identical=len(rows) - len(ch), changed=len(ch), changed_rows=ch, rows_using_ill0=hit,
                note="A and B compare the whole analysis result (or the error text) of each side green; P13_ILL0 must change none")


def audit_r3(cx, geo):
    """Every pass 4..8 side green re-analysed (Saud's analyser + all side rules, ELF reader cx.vel) twice: A = run-2 rules
    (P12_MRCOPY, P12_LEAFKEEP and the alloca pointer-store check OFF), B = run-3 rules (all ON). A side green whose
    analysis passes under A and fails under B would have rested on the gap the run-3 fix closes: listed, never hidden."""
    sw = (C5._P12_MRCOPY_ON, C5._P12_LEAFKEEP_ON, C5._P12_PTRCHK_ON)
    keep = [x[0] for x in sw]
    rows = sorted(a for a in cx.A if cx.R[a]["state"] == "green" and any(k.startswith("side_p") for k in cx.R[a]))
    res = {}
    try:
        for cfg in ("A", "B"):
            for x in sw:
                x[0] = cfg == "B"
            for a in rows:
                r_ = cx.R[a]
                lim = int(r_.get("end_original") or r_["end"], 16)
                try:
                    q = R5.analyse5(a, cx.vel.u32, lim, H.toc_of(cx.inp, a), geo, allow_gap=False)[0]
                    res.setdefault(a, {})[cfg] = q.get("error")
                except Exception as e:                     # recorded, never hidden
                    res.setdefault(a, {})[cfg] = "exception: %r" % (e,)
    finally:
        for x, v in zip(sw, keep):
            x[0] = v
    o2e = {"0x%08X" % a: v["B"] for a, v in res.items() if v["A"] is None and v["B"] is not None}
    e2o = {"0x%08X" % a: v["A"] for a, v in res.items() if v["A"] is not None and v["B"] is None}
    return dict(compared=len(rows), same=sum(1 for v in res.values() if (v["A"] is None) == (v["B"] is None)),
                both_ok=sum(1 for v in res.values() if v["A"] is None and v["B"] is None),
                both_error=sum(1 for v in res.values() if v["A"] is not None and v["B"] is not None),
                changed_ok_to_error=len(o2e), changed_error_to_ok=len(e2o), ok_to_error=o2e, error_to_ok=e2o,
                note="rows that are 'both_error' were proven with more than this single-body re-analysis (P5 union / P4 gap / "
                     "EH-dead tier); only a change between A and B matters for the run-3 fix")


def ill0_leaf(cx, a, geo):
    """P13_ILL0 plain leaf (pass 10). check_all refused row a ONLY at its last step, the policy 'plain straight leaf (hub
    domain)', so every earlier check passed (start reference, M1-M5, reader 1, reader-2 agreement, padding-only tail,
    lifted call sites, lifted extras, switches). Saud's rule for such rows is plainleaf (overnight_green with OG_PLAINLEAF=1,
    verified by overnight_verify_ext); its analyser refuses a zero word, so it cannot decide a row whose path reaches one.
    This takes such a row ONLY when its analysis used P13_ILL0 (both readers), and re-checks overnight_verify_ext's
    plainleaf criteria: 0 calls/jumps out, 0 back edges, 0 table cases, reachable end == row end; the name is Saud's
    format leaf_w<words>_st<stores>_<addr> (stores counted with overnight_verify_ext.is_store_nonstack). A plain leaf
    without a P13 word stays in the hub domain."""
    import overnight_verify_ext as VX
    r_ = cx.R[a]
    e = int(r_["end"], 16)
    lim = int(r_.get("end_original", r_["end"]), 16)
    toc = H.toc_of(cx.inp, a)

    def r32(p):
        x = cx.el.words(p, 1)
        return x[0] if x else None
    qs = []
    for rd in (r32, cx.vel.u32):
        q, l_, ext, un = R5.analyse5(a, rd, lim, toc, geo, allow_gap=False, e=e)
        if "error" in q:
            return None, "re-analysis failed: " + q["error"]
        if ext or un:
            return None, "body extension / union: not a plain leaf row"
        qs.append(q)
    q1, q2 = qs
    if not q1.get("p13_ill0") or q1.get("p13_ill0") != q2.get("p13_ill0"):
        return None, "no P13_ILL0 word on its paths (both readers): stays in the hub domain"
    for k in ("out", "end", "words", "backedges", "cases"):
        if q1[k] != q2[k]:
            return None, "the two readers disagree on " + k
    if q1["out"] or q1.get("icalls") or q1.get("sc") or q1["backedges"] or q1["cases"]:
        return None, "not a plain straight leaf"
    if q1["end"] != e:
        return None, "row end 0x%08X != reachable end 0x%08X" % (e, q1["end"])
    st = sum(1 for p in range(a, q1["end"], 4) if VX.is_store_nonstack(cx.vel.u32(p)))
    q1["p13_leaf"] = dict(name="leaf_w%d_st%d_%08X" % (q1["words"], st, a), words=q1["words"], stores=st,
                          criteria="overnight_verify_ext plainleaf: 0 calls/jumps out, 0 back edges, 0 table cases, "
                                   "reachable end == row end; words / stores / address in the name")
    return q1, None


def unref_check(cx, X, img, pads, green):
    """-> (proof dict, None) or (None, reason): X has no reference of any kind and cannot be entered by fall-through."""
    if img.bad_sections:
        return None, "section table not consistent with the segments"
    es = img.exec_srcs(X)
    if es:
        return None, "direct branch from code at 0x%08X" % es[0]
    if img.named[X]:
        return None, "named by %d aligned image word(s)" % img.named[X]
    why = P9.built_by_code(X)
    if why:
        return None, "address " + why
    if X in pads:
        return None, "C++ landing pad"
    i = bisect.bisect_left(green, X) - 1
    while i >= 0 and X - green[i] <= 0x40000:
        P = green[i]
        if P < X < int(cx.R[P].get("end_original", cx.R[P]["end"]), 16):
            return None, "inside green row 0x%08X" % P
        i -= 1
    p = X - 4
    while cx.vel.u32(p) in P6.PADW:
        p -= 4
    w = cx.vel.u32(p)
    if w is None or not P4._uncond_end(w, p):
        return None, "the word before (0x%08X) can fall into it" % p
    push = [X + 4 * k for k in range(4) if (cx.vel.u32(X + 4 * k) & 0xFFFF0003) == 0xF8210001 and (cx.vel.u32(X + 4 * k) & 0x8000)]
    if not push:
        return None, "no stdu r1,-N(r1) frame push in the first 4 words"
    return dict(prev_end="0x%08X %08X" % (p, w), frame_push="0x%08X" % push[0], data_branch_words=["0x%08X" % g for g in img.data_srcs(X)]), None


def main():
    global att
    SH0 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "lpads9": sha(LPADS)}
    SH0.update({k + "_map": sha(v) for k, v in PASS.items()})
    assert sha(SIDE) == SH0["pass9r3_map"], "side map is not the pass-9 run-3 copy"
    att = open(os.path.join(OUT, "p13_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")
    log(pass_="p12_patch", result="info", mode=MODE, patch=P12.PATCH_TEXT, flags=FLAGS)
    log(pass_="p13_patch", result="info", mode=MODE, patch=P13.PATCH_TEXT)
    base = json.load(open(BASE9, encoding="utf-8"))
    base_green = {int(r["addr"], 16): json.dumps(r, sort_keys=True) for r in base["rows"] if r["state"] == "green"}
    base_eh = {int(r["addr"], 16) for r in base["rows"] if r["state"] == "green" and r.get("eh_tier")}
    base_cnt = collections.Counter(r["state"] for r in base["rows"])
    p3 = json.load(open(P3MAP, encoding="utf-8"))
    Y0 = [int(r["addr"], 16) for r in p3["rows"] if r["state"] == "yellow"]          # the 1872 of Push 3
    del base, p3
    Ybase = [a for a in Y0 if a not in base_green]                                   # still yellow after pass-9 run 3
    pads = {int(p["lp"], 16) for p in json.load(open(LPADS, encoding="utf-8"))["list"]}
    env = dict(os.environ); env["OG_ORIG"] = ORIG; env["PYTHONDONTWRITEBYTECODE"] = "1"
    rounds, zero, promoted, lastfail = [], 0, {}, {}
    libs = None
    img = None
    UTall = {}
    audit = None
    stop = "2 consecutive rounds with 0 new greens"
    for rnd in range(1, MAXR):
        if time.time() - T0 > 2400:
            stop = "40 minute limit"; break
        cx = OG.Ctx(KEY)
        build_globals(cx)
        i9 = R11.install9(cx)
        geo = R5.Geo(cx)
        if img is None:
            img = Img(cx)
            log(pass_="p12_sections", result="info", elf=cx.d["summary"]["inputs"]["consumed_elf"],
                sections=["%d 0x%08X-0x%08X flags 0x%X" % (i, s, e, fl) for s, e, fl, t, i in img.secs], bad_sections=img.bad_sections)
        Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
        N, via, nven = noret_fixpoint12(cx, geo)
        print("round", rnd, MODE, "noreturn", len(N), via, "veneers", nven, "yellow", len(Y), flush=True)
        log(pass_="noreturn_fixpoint", round=rnd, result="info", noreturn_entries=len(N), via=via, veneers_decoded=nven, p9_install=i9)
        # P12_UNTR: original greens with a rejected NAME, re-proven by the same exact-CFG checks (rows not changed)
        UT = {}
        for u in sorted(cx.untrusted):
            if cx.R[u]["state"] != "green":
                continue
            oku, failu = R5.check_all(cx, [u], geo)
            if u in oku and all(t in cx.green or t == u for t in oku[u]["out"]):
                UT[u] = oku[u]
                UTall["0x%08X" % u] = dict(name=cx.R[u]["name"], rule=cx.R[u]["rule"], name_verifier=cx.untrusted[u][:200],
                                           words=oku[u]["words"], out=["0x%08X" % t for t in oku[u]["out"]], sc=len(oku[u].get("sc", [])))
            log(addr="0x%08X" % u, round=rnd, pass_="p12_untr", result="reproven" if u in UT else "not_reproven",
                why=None if u in UT else (failu.get(u, ("dependency", "callee not green"))[1] if u not in oku else "callee not green"))
        cx.green |= set(UT)
        C5._P12_GREEN_LIM.clear()
        C5._P12_GREEN_LIM.update({g: int(cx.R[g].get("end_original") or cx.R[g]["end"], 16) for g in cx.green if g in cx.R})
        if audit is None:
            audit = audit_p13(cx, geo)
            print("audit_p13", {k: audit[k] for k in ("compared", "identical", "changed", "rows_using_ill0")}, flush=True)
            log(pass_="audit_p13", result="info", **audit)
        ok, fail = R5.check_all(cx, Y, geo)
        # P13_ILL0 plain leaf: rows refused only by the hub-domain policy whose paths reach a P13_ILL0 word
        for a in sorted(a for a, (st, why) in fail.items() if st == "policy" and why == "plain straight leaf (hub domain)"):
            q, why = ill0_leaf(cx, a, geo)
            log(addr="0x%08X" % a, round=rnd, pass_="p13_ill0_leaf", result="accepted" if q else "refused", why=why)
            if q is None:
                fail[a] = (fail[a][0], fail[a][1] + " | p13_ill0_leaf: " + why)
                continue
            ok[a] = q
            del fail[a]
        # P12_UNREF: rows refused only by the start check
        green = sorted(cx.green)
        for a in sorted(a for a, (st, _) in fail.items() if st == "start_check"):
            pr, why = unref_check(cx, a, img, pads, green)
            if pr is None:
                fail[a] = (fail[a][0], fail[a][1] + " | p12_unref: " + why)
                continue
            cx.brefs[a] = 1
            try:
                ok2, fail2 = R5.check_all(cx, [a], geo)
            finally:
                del cx.brefs[a]
            if a in ok2:
                ok[a] = ok2[a]; ok[a]["p12_unref"] = pr; del fail[a]
            else:
                fail[a] = (fail2[a][0], fail2[a][1] + " | p12_unref start proven, body refused")
        if libs is None:
            libs = P10.LibStubs([(v, cx.vel.b[off:off + fs]) for (v, fs, ms, off, fl) in cx.vel.segs])
        R11.import_check(cx, fail, ok, libs)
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
                    evidence="P10_IMPORT exact import stub (see pass 7); slot 0x%08X, record 0x%08X" % (im["slot"], im["record"]),
                    why=why_of(rule), side_p12=True, side_method=rule, side_ts=ts, p10_import_unnamed_review=True))
                log(addr="0x%08X" % a, round=rnd, pass_="p10_import", result="promoted", rule=rule)
                continue
            feats = feats_of(a, res, UT)
            newf = [f for f in feats if f.startswith("p12")]
            rule = ("p12_" + "_".join(feats)) if newf else (("p12c_" + "_".join(feats)) if feats else ("p12_scc" if a in rem else "p12_cascade"))
            if res.get("p13_leaf"):
                rule = "p13_ill0_plainleaf"
            elif any(f.startswith("p13") for f in feats):
                rule = "p13_" + "_".join(feats)
            elif not feats:
                rule = "p13_scc" if a in rem else "p13_cascade"
            elif not newf:
                rule = "p13c_" + "_".join(feats)
            byr[rule] += 1
            promoted[a] = dict(rule=rule, feats=feats, out=[t for t in res["out"] if t != a], round=rnd,
                               traps=res.get("p12_traps"), ts3=res.get("p12_ts3"), valloca=res.get("p12_valloca"), unref=res.get("p12_unref"),
                               mrcopy=res.get("p12_mrcopy"), leafkeep=res.get("p12_leafkeep"), ill0=res.get("p13_ill0"),
                               untrusted_callees=["0x%08X" % t for t in res["out"] if t in UT])
            nm = "p12_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)
            if res.get("p13_leaf"):
                nm = res["p13_leaf"]["name"]
            extra = ""
            if res.get("p5_union"):
                extra = "; body = union with fall-through chunk(s) %s up to 0x%08X" % (", ".join("0x%08X" % c for c in res["p5_union"]), res["p5_body_end"])
            elif res.get("p4_body_end"):
                extra = "; body extended over unowned gap to 0x%08X (lifted C++ already holds it)" % res["p4_body_end"]
            if res.get("fallnoret"):
                extra += "; falls into no-return row(s) %s (lifted hand-over checked)" % ", ".join("0x%08X" % f for f in res["fallnoret"])
            if res.get("p12_traps"):
                extra += "; P12_TRAP: tw 31,r0,r0 at %s ends its path (the lifted copy writes the trap as ignored and runs on: review)" % ", ".join(res["p12_traps"][:12])
            if res.get("p12_ts3"):
                extra += "; P12_TS3 TOC switch (std r2,40(r1) .. lwz r2,4(rX) ; bctrl ; ld r2,40(r1)) at %s" % ", ".join(res["p12_ts3"])
            if res.get("p12_valloca"):
                extra += "; P12_VALLOCA variable alloca stdux at %s (gcc size idiom proven: block size a multiple of 16, >= 0)" % ", ".join(res["p12_valloca"])
            if res.get("p12_unref"):
                u = res["p12_unref"]
                extra += ("; P12_UNREF: no direct branch from any executable section, no image word names it, no code builds it, not a landing pad, "
                          "not inside a green row, the flow before it ends at %s, frame push at %s: an unreferenced (dead) function%s") % (
                              u["prev_end"], u["frame_push"], ("; branch-shaped DATA words (non-exec sections) %s" % ", ".join(u["data_branch_words"])) if u["data_branch_words"] else "")
            if res.get("p12_mrcopy"):
                extra += "; P12_MRCOPY: copies of frame pointers (mr) tracked at %s" % ", ".join(res["p12_mrcopy"][:12])
            if res.get("p12_leafkeep"):
                extra += "; P12_LEAFKEEP: alloca size register kept across the green leaf call(s) at %s" % ", ".join(res["p12_leafkeep"])
            if res.get("p13_ill0"):
                extra += ("; P13_ILL0: the all-zero word at %s is the architecture's guaranteed-illegal instruction; analysed as "
                          "reading B (the handler resumes at the next word, as the lifted copy does), which contains every path "
                          "of reading A (the thread stops there); review: on hardware the thread stops at it") % ", ".join(res["p13_ill0"])
            if res.get("p13_leaf"):
                extra += ("; P13 plain leaf: refused by check_all only at the hub-domain policy (every earlier check passed); "
                          "Saud's plainleaf criteria re-checked with both readers: %s") % res["p13_leaf"]["criteria"]
            if promoted[a]["untrusted_callees"]:
                extra += "; callee(s) %s: original green(s) whose NAME Saud's name verifier rejects, code re-proven in pass 9 by the same exact-CFG checks" % ", ".join(promoted[a]["untrusted_callees"])
            upd = dict(state="green", rule=rule, name=nm,
                       job="exact CFG (overnight_cfg5 + cfg_p4..p10 + cfg_p12 %s): %d reachable words, %d direct callees/tails, %d bctrl, %d sc, %d jump tables (%d cases), %d back edges" % (
                           MODE, res["words"], len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), len(res["jts"]), res["cases"], res["backedges"]),
                       evidence="two ELF readers agree (tables too); LR/stack on all %d path states; padding-only tail; lifted call sites == ELF bytes 1:1; lifted ctr switches == ELF table targets%s; %s" % (
                           res["states"], extra, "in recursive group (greatest fixpoint)" if a in rem else "acyclic"),
                       why=why_of(rule), side_p12=True, side_method=rule, side_ts=ts)
            if res.get("p5_union"):
                upd.update(p5_body_end="0x%08X" % res["p5_body_end"], p5_union_chunks=["0x%08X" % c for c in res["p5_union"]], p5_boundary_review=True)
            if res.get("p4_body_end"):
                upd.update(p4_body_end="0x%08X" % res["p4_body_end"], p4_boundary_review=True)
            if any(j.get("p6_toc2") for j in res["jts"]):
                upd["p6_toc2_review"] = True
            if res.get("p9_argzx"):
                upd["p9_argzx_review"] = True
            if res.get("p9_opd_unreached"):
                upd["p9_opd_review"] = True
            if res.get("p12_traps"):
                upd.update(p12_traps=res["p12_traps"], p12_trap_review=True)
            if res.get("p12_ts3"):
                upd.update(p12_ts3=res["p12_ts3"], p12_ts3_review=True)
            if res.get("p12_valloca"):
                upd.update(p12_valloca=res["p12_valloca"], p12_valloca_review=True)
            if res.get("p12_unref"):
                upd.update(p12_unref=res["p12_unref"], p12_unref_review=True)
            if res.get("p12_mrcopy"):
                upd.update(p12_mrcopy=res["p12_mrcopy"], p12_mrcopy_review=True)
            if res.get("p12_leafkeep"):
                upd.update(p12_leafkeep=res["p12_leafkeep"], p12_leafkeep_review=True)
            if res.get("p13_ill0"):
                upd.update(p13_ill0=res["p13_ill0"], p13_ill0_review=True)
            if res.get("p13_leaf"):
                upd["p13_plainleaf"] = res["p13_leaf"]
            if promoted[a]["untrusted_callees"]:
                upd.update(p12_untrusted_callees=promoted[a]["untrusted_callees"], p12_untrusted_callee_review=True)
            cx.R[a].update(upd)
            log(addr="0x%08X" % a, round=rnd, pass_="p12_gfp", result="promoted", rule=rule, feats=feats)
            for c in res.get("p5_union", []):
                if cx.R[c]["state"] == "yellow" and c not in S:
                    nchunk += 1; byr["p12_chunk"] += 1
                    promoted[c] = dict(rule="p12_chunk", feats=["p5chunk"], out=[a], round=rnd)
                    cx.R[c].update(dict(state="green", rule="p12_chunk", name="p12_chunk_of_%08X_%08X" % (a, c),
                                        job="fall-through chunk of 0x%08X (not a function entry)" % a,
                                        evidence="proven as part of the union body of 0x%08X (see that row)" % a,
                                        why=why_of("p12_chunk") + "; row boundary should be merged into 0x%08X" % a,
                                        side_p12=True, side_method="p12_chunk", side_ts=ts, p5_chunk_of="0x%08X" % a, p5_boundary_review=True))
                    log(addr="0x%08X" % c, round=rnd, pass_="p12_chunk", result="promoted", parent="0x%08X" % a)
        tmp = SIDE + ".tmp"
        json.dump(cx.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, SIDE)
        gained = len(S) + nchunk; cas = collections.Counter()
        if "--no-og" not in FLAGS:
            for m in ("cfg", "wrap", "reach", "veneer", "nid", "libsig"):
                p = subprocess.run([sys.executable, "-B", os.path.join(OGD, "overnight_green.py"), KEY, m, "p12r%d_%s" % (rnd, m)],
                                   cwd=OGD, env=env, capture_output=True, text=True)
                try:
                    rec = json.loads(p.stdout.strip().splitlines()[-1]); cas[m] += rec["gained"]; gained += rec["gained"]
                except Exception:
                    cas[m + "_error"] += 1
                    log(pass_="og_" + m, result="error", stderr=p.stderr[-800:])
        rounds.append(dict(round=rnd, p12_promoted=len(S), chunks=nchunk, by_rule=dict(byr), og_cascade={k: v for k, v in cas.items() if v},
                           gained=gained, secs=round(time.time() - T0), noreturn=len(N), noreturn_via=via, untrusted_reproven=sorted("0x%08X" % u for u in UT),
                           p12_stats=json.loads(json.dumps(P12.STATS)), p7_stats=json.loads(json.dumps(P7.STATS)), p9_stats=json.loads(json.dumps(P9.STATS))))
        print(rounds[-1], flush=True)
        zero = zero + 1 if gained == 0 else 0
        if zero >= 2:
            break
    for a, (st, why) in lastfail.items():
        log(addr="0x%08X" % a, pass_="final_state", result="still_yellow", stage=st, reason=why)
    # labels: every row green now and not green in the pass-8 map is a pass-9 row (Saud's og cascade rows too)
    d2 = json.load(open(SIDE, encoding="utf-8"))
    R2 = {int(r["addr"], 16): r for r in d2["rows"]}
    newall = sorted(a for a, r in R2.items() if r["state"] == "green" and a not in base_green)
    for a in newall:
        if a not in promoted:                     # og cascade row: callees over-approximated by every direct b/bl target out of its body
            lim = int(R2[a].get("end_original", R2[a]["end"]), 16)
            outs = set()
            for p in range(a, lim, 4):
                br = C5.branch(cx.vel.u32(p), p)
                if br and br[1] is not None and not (a <= br[1] < lim):
                    outs.add(br[1])
            promoted[a] = dict(rule="og_" + str(R2[a].get("rule")), feats=[], out=sorted(outs), round=None, out_overapprox=True)
    dep_e, dep_u, dep_z = set(), set(), set()
    U0 = {int(u, 16) for u in UTall}
    Z0 = {a for a in newall if promoted[a].get("ill0")}
    ch = True
    while ch:
        ch = False
        for a in newall:
            p = promoted[a]
            if a not in dep_z and a not in Z0 and any(t in Z0 or t in dep_z for t in p["out"]):
                dep_z.add(a); ch = True
            if a not in dep_e and any(t in base_eh or t in dep_e for t in p["out"]):
                dep_e.add(a); ch = True
            if a not in dep_u and any(t in U0 or t in dep_u for t in p["out"]):
                dep_u.add(a); ch = True
    tagged_og = 0
    for a in newall:
        r = R2[a]
        if not r.get("side_p12"):
            r["why"] = why_of(str(r.get("rule"))) + " | " + str(r.get("why"))
            r["side_p12"] = True
            tagged_og += 1
        if a in dep_e:
            r.update(eh_tier=True, eh_tier_model=("pass-8 EH tier inherited: a callee (transitive) is an EH-tier row; model eh_reach3 A1-A4 + R1-R3"),
                     eh_tier_via="callee")
            if "EH-TIER" not in r["why"]:
                r["why"] += " | EH-TIER: rests on a pass-8 EH-tier row (callee, transitive) - counted APART from standard GREEN"
        if a in dep_u:
            r["p12_untrusted_dep_review"] = True
        if a in dep_z:
            r["p13_ill0_dep_review"] = True
            r["why"] += " | rests on a P13_ILL0 row (callee, transitive): review with that row"
        r["side_p13"] = True                   # new in pass 10 (base = pass-9 run 3)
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
    SH1 = {"push3_map": sha(P3MAP), "orig": sha(ORIG), "rc1": sha(RC1), "pass1_map": sha(PASS1), "lpads9": sha(LPADS)}
    SH1.update({k + "_map": sha(v) for k, v in PASS.items()})
    summ = dict(mode=MODE, completed=time.strftime("%Y-%m-%d %H:%M:%S") + " (Asia/Kuwait UTC+3)", secs=round(time.time() - T0), stop_reason=stop,
                start=dict(green=base_cnt["green"], yellow=base_cnt["yellow"], not_code=base_cnt.get("not_code", 0)),
                final=dict(green=cnt["green"], yellow=cnt["yellow"], red=cnt.get("red", 0), not_code=cnt.get("not_code", 0),
                           total=cnt["green"] + cnt["yellow"] + cnt.get("red", 0), green_pct=round(100.0 * cnt["green"] / 26964, 4)),
                delta_green=len(newall), delta_green_split_yellows=len(newg), new_green=["0x%08X" % a for a in newall], rounds=rounds,
                by_final_rule=dict(collections.Counter(promoted[a]["rule"] for a in newall)),
                eh_tier_inherited=["0x%08X" % a for a in sorted(dep_e)], untrusted_dependent=["0x%08X" % a for a in sorted(dep_u)],
                ill0_rows=["0x%08X" % a for a in sorted(Z0)], ill0_dependent=["0x%08X" % a for a in sorted(dep_z)],
                untrusted_reproven=UTall, tagged_og=tagged_og,
                promoted={("0x%08X" % a): p for a, p in sorted(promoted.items())},
                regressions=len(regress), regressed=["0x%08X" % a for a in regress[:50]], stuck_by_stage=dict(stuck),
                stuck_by_reason={k: dict(count=v, examples=ex[k]) for k, v in det.most_common()},
                still_yellow={("0x%08X" % a): list(lastfail.get(a, ("?", "?"))) for a in Ybase if R2[a]["state"] != "green"},
                p13_stats=P13.STATS, p12_stats=P12.STATS, p7_stats=P7.STATS, p8_stats=P8.STATS, p9_stats=P9.STATS, p10_stats=P10.STATS, p6_stats=P6.STATS,
                sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS, audit_p13=audit)
    att.close()
    json.dump(summ, open(os.path.join(OUT, "P13_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)
    print(json.dumps({k: summ[k] for k in ("mode", "completed", "secs", "stop_reason", "start", "final", "delta_green", "delta_green_split_yellows",
                                           "by_final_rule", "eh_tier_inherited", "untrusted_dependent", "ill0_rows", "ill0_dependent", "tagged_og",
                                           "regressions", "stuck_by_stage", "untouched")}, default=str))


if __name__ == "__main__":
    main()
