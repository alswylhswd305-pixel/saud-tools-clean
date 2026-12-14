# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# One-off (Claude, 2026-12-14, pass 10): adds the P13_ILL0 plain-leaf step to run_p13.py. Backs run_p13.py up first to
# run_p13.py.bak_20261214_pre_leaf (refuses to overwrite a backup), checks its SHA, every anchor must occur once.
import hashlib, os, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.join(HERE, "run_p13.py")
BK = P + ".bak_20261214_pre_leaf"
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest().upper()
assert h(P).startswith("6AFC28643741EFCF"), "run_p13.py is not the generated version"
assert not os.path.exists(BK), "backup exists"
shutil.copy2(P, BK)
assert h(BK) == h(P)
t = open(P, encoding="utf-8").read()
E = []


def rep(old, new):
    assert t.count(old) == 1, "anchor not found exactly once: %r" % old[:90]
    E.append((old, new))


rep('def unref_check(cx, X, img, pads, green):\n',
    'def ill0_leaf(cx, a, geo):\n'
    '    """P13_ILL0 plain leaf (pass 10). check_all refused row a ONLY at its last step, the policy \'plain straight leaf (hub\n'
    '    domain)\', so every earlier check passed (start reference, M1-M5, reader 1, reader-2 agreement, padding-only tail,\n'
    '    lifted call sites, lifted extras, switches). Saud\'s rule for such rows is plainleaf (overnight_green with OG_PLAINLEAF=1,\n'
    '    verified by overnight_verify_ext); its analyser refuses a zero word, so it cannot decide a row whose path reaches one.\n'
    '    This takes such a row ONLY when its analysis used P13_ILL0 (both readers), and re-checks overnight_verify_ext\'s\n'
    '    plainleaf criteria: 0 calls/jumps out, 0 back edges, 0 table cases, reachable end == row end; the name is Saud\'s\n'
    '    format leaf_w<words>_st<stores>_<addr> (stores counted with overnight_verify_ext.is_store_nonstack). A plain leaf\n'
    '    without a P13 word stays in the hub domain."""\n'
    '    import overnight_verify_ext as VX\n'
    '    r_ = cx.R[a]\n'
    '    e = int(r_["end"], 16)\n'
    '    lim = int(r_.get("end_original", r_["end"]), 16)\n'
    '    toc = H.toc_of(cx.inp, a)\n'
    '\n'
    '    def r32(p):\n'
    '        x = cx.el.words(p, 1)\n'
    '        return x[0] if x else None\n'
    '    qs = []\n'
    '    for rd in (r32, cx.vel.u32):\n'
    '        q, l_, ext, un = R5.analyse5(a, rd, lim, toc, geo, allow_gap=False, e=e)\n'
    '        if "error" in q:\n'
    '            return None, "re-analysis failed: " + q["error"]\n'
    '        if ext or un:\n'
    '            return None, "body extension / union: not a plain leaf row"\n'
    '        qs.append(q)\n'
    '    q1, q2 = qs\n'
    '    if not q1.get("p13_ill0") or q1.get("p13_ill0") != q2.get("p13_ill0"):\n'
    '        return None, "no P13_ILL0 word on its paths (both readers): stays in the hub domain"\n'
    '    for k in ("out", "end", "words", "backedges", "cases"):\n'
    '        if q1[k] != q2[k]:\n'
    '            return None, "the two readers disagree on " + k\n'
    '    if q1["out"] or q1.get("icalls") or q1.get("sc") or q1["backedges"] or q1["cases"]:\n'
    '        return None, "not a plain straight leaf"\n'
    '    if q1["end"] != e:\n'
    '        return None, "row end 0x%08X != reachable end 0x%08X" % (e, q1["end"])\n'
    '    st = sum(1 for p in range(a, q1["end"], 4) if VX.is_store_nonstack(cx.vel.u32(p)))\n'
    '    q1["p13_leaf"] = dict(name="leaf_w%d_st%d_%08X" % (q1["words"], st, a), words=q1["words"], stores=st,\n'
    '                          criteria="overnight_verify_ext plainleaf: 0 calls/jumps out, 0 back edges, 0 table cases, "\n'
    '                                   "reachable end == row end; words / stores / address in the name")\n'
    '    return q1, None\n'
    '\n'
    '\n'
    'def unref_check(cx, X, img, pads, green):\n')
rep('        ok, fail = R5.check_all(cx, Y, geo)\n',
    '        ok, fail = R5.check_all(cx, Y, geo)\n'
    '        # P13_ILL0 plain leaf: rows refused only by the hub-domain policy whose paths reach a P13_ILL0 word\n'
    '        for a in sorted(a for a, (st, why) in fail.items() if st == "policy" and why == "plain straight leaf (hub domain)"):\n'
    '            q, why = ill0_leaf(cx, a, geo)\n'
    '            log(addr="0x%08X" % a, round=rnd, pass_="p13_ill0_leaf", result="accepted" if q else "refused", why=why)\n'
    '            if q is None:\n'
    '                fail[a] = (fail[a][0], fail[a][1] + " | p13_ill0_leaf: " + why)\n'
    '                continue\n'
    '            ok[a] = q\n'
    '            del fail[a]\n')
rep('            if any(f.startswith("p13") for f in feats):\n'
    '                rule = "p13_" + "_".join(feats)\n'
    '            elif not feats:\n'
    '                rule = "p13_scc" if a in rem else "p13_cascade"\n',
    '            if res.get("p13_leaf"):\n'
    '                rule = "p13_ill0_plainleaf"\n'
    '            elif any(f.startswith("p13") for f in feats):\n'
    '                rule = "p13_" + "_".join(feats)\n'
    '            elif not feats:\n'
    '                rule = "p13_scc" if a in rem else "p13_cascade"\n'
    '            elif not newf:\n'
    '                rule = "p13c_" + "_".join(feats)\n')
rep('            nm = "p12_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)\n',
    '            nm = "p12_calls%d_ind%d_sc%d_jt%d_%08X" % (len(res["out"]), len(res.get("icalls", [])), len(res.get("sc", [])), res["cases"], a)\n'
    '            if res.get("p13_leaf"):\n'
    '                nm = res["p13_leaf"]["name"]\n')
rep('                          "of reading A (the thread stops there); review: on hardware the thread stops at it") % ", ".join(res["p13_ill0"])\n',
    '                          "of reading A (the thread stops there); review: on hardware the thread stops at it") % ", ".join(res["p13_ill0"])\n'
    '            if res.get("p13_leaf"):\n'
    '                extra += ("; P13 plain leaf: refused by check_all only at the hub-domain policy (every earlier check passed); "\n'
    '                          "Saud\'s plainleaf criteria re-checked with both readers: %s") % res["p13_leaf"]["criteria"]\n')
rep('            if res.get("p13_ill0"):\n'
    '                upd.update(p13_ill0=res["p13_ill0"], p13_ill0_review=True)\n',
    '            if res.get("p13_ill0"):\n'
    '                upd.update(p13_ill0=res["p13_ill0"], p13_ill0_review=True)\n'
    '            if res.get("p13_leaf"):\n'
    '                upd["p13_plainleaf"] = res["p13_leaf"]\n')
for o, n in E:
    t = t.replace(o, n)
with open(P, "w", encoding="utf-8") as f:
    f.write(t)
print("run_p13.py patched,", len(E), "edits; backup", os.path.basename(BK), "; new sha", h(P)[:16])
