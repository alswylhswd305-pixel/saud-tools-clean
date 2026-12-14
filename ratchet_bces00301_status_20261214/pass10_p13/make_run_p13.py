# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# One-off (Claude, 2026-12-14, pass 10): writes run_p13.py = run_p12.py (pass-9 run 3, copied unchanged into this engine,
# SHA checked) + P13_ILL0, with base = the pass-9 run-3 map (read-only snapshot taken before the interior labels were
# applied). Every anchor must occur exactly once; run_p12.py itself is not changed. Refuses to overwrite run_p13.py.
import hashlib, os

HERE = os.path.dirname(os.path.abspath(__file__))
SRC, DST = os.path.join(HERE, "run_p12.py"), os.path.join(HERE, "run_p13.py")
assert not os.path.exists(DST), "run_p13.py exists"
R3 = os.path.join(os.path.dirname(os.path.dirname(HERE)), "pass9", "engine_r3", "run_p12.py")
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
assert h(SRC) == h(R3), "run_p12.py is not the run-3 runner"
t = open(SRC, encoding="utf-8").read()
E = []


def rep(old, new):
    assert t.count(old) == 1, "anchor not found exactly once: %r" % old[:90]
    E.append((old, new))


rep("# SAUD pass-9 runner (run_p12) - Claude 2026-12-14 (Asia/Kuwait). RUN 3 version:",
    "# SAUD pass-10 runner (run_p13) - Claude 2026-12-14 (Asia/Kuwait). = run_p12 (pass 9, run 3) + cfg_p13 P13_ILL0, base = the\n"
    "# pass-9 run-3 side map (read-only snapshot before the interior labels; regressions = any of its green rows changed).\n"
    "# Owner request (2026-12-14): attempt the 3 last yellow rows, proven methods only, no EH-dead tier for them. Run-3 header:\n"
    "# SAUD pass-9 runner (run_p12) - Claude 2026-12-14 (Asia/Kuwait). RUN 3 version:")
rep("import cfg_p12 as P12                # noqa: E402  (after cfg_p10: re-patches Saud's core in memory, wraps pass 2 again)\n",
    "import cfg_p12 as P12                # noqa: E402  (after cfg_p10: re-patches Saud's core in memory, wraps pass 2 again)\n"
    "import cfg_p13 as P13                # noqa: E402  (after cfg_p12: P13_ILL0, one more in-memory patch + pass-2 wrapper)\n")
rep('PASS8 = PASS["pass8"]                                                                   # the base\n',
    'PASS8 = PASS["pass8"]                                                                   # pass 8 (read-only)\n'
    'PASS["pass9r3"] = os.path.join(SIDEF, "pass9", "engine_r3", "og", KEY, "snapshots", "before_interior9_20261214_153103.json")\n'
    'BASE9 = PASS["pass9r3"]                                                                 # the base: pass-9 run-3 map\n'
    'PASS["pass9"] = os.path.join(SIDEF, "pass9", "engine_r3", "og", KEY, "funcmap_result_SIDE.json")   # final pass-9 map, read-only\n')
rep('MODE = "PASS9_RUN3"\n',
    'assert P13.ALLOW_ILL0, "pass 10 = P13_ILL0=1"\n'
    'MODE = "PASS10"\n')
rep('    if res.get("p12_leafkeep"): f.append("p12leafkeep")\n',
    '    if res.get("p12_leafkeep"): f.append("p12leafkeep")\n'
    '    if res.get("p13_ill0"): f.append("p13ill0")\n')
rep('    s = ("SIDE GREEN 2026-12-14 Claude pass 9 (%s; pass-8 rules + P12_TRAP / P12_TS3 / P12_VALLOCA / P12_UNREF / P12_UNTR / P12_MRCOPY / P12_LEAFKEEP, run 3) "\n',
    '    s = ("SIDE GREEN 2026-12-14 Claude pass 10 (%s; pass-9 rules: pass-8 rules + P12_TRAP / P12_TS3 / P12_VALLOCA / P12_UNREF / P12_UNTR / P12_MRCOPY / P12_LEAFKEEP; + P13_ILL0) "\n')
rep('def audit_r3(cx, geo):\n',
    'def audit_p13(cx, geo):\n'
    '    """Every side green (pass 4..9) re-analysed (Saud\'s analyser + all side rules, ELF reader cx.vel) twice: A = P13_ILL0\n'
    '    OFF, B = P13_ILL0 ON. A side green whose analysis changes between A and B is listed, never hidden."""\n'
    '    sw = (C5._P13_ILL0_ON,)\n'
    '    keep = [x[0] for x in sw]\n'
    '    rows = sorted(a for a in cx.A if cx.R[a]["state"] == "green" and any(k.startswith("side_p") for k in cx.R[a]))\n'
    '    res = {}\n'
    '    try:\n'
    '        for cfg in ("A", "B"):\n'
    '            for x in sw:\n'
    '                x[0] = cfg == "B"\n'
    '            for a in rows:\n'
    '                r_ = cx.R[a]\n'
    '                lim = int(r_.get("end_original") or r_["end"], 16)\n'
    '                try:\n'
    '                    q = R5.analyse5(a, cx.vel.u32, lim, H.toc_of(cx.inp, a), geo, allow_gap=False)[0]\n'
    '                    res.setdefault(a, {})[cfg] = q.get("error") or json.dumps({k: v for k, v in q.items() if k != "p13_ill0"}, sort_keys=True, default=str)\n'
    '                    res[a][cfg + "_ill0"] = q.get("p13_ill0")\n'
    '                except Exception as e:                     # recorded, never hidden\n'
    '                    res.setdefault(a, {})[cfg] = "exception: %r" % (e,)\n'
    '    finally:\n'
    '        for x, v in zip(sw, keep):\n'
    '            x[0] = v\n'
    '    ch = {"0x%08X" % a: [v["A"][:160], v["B"][:160]] for a, v in res.items() if v["A"] != v["B"]}\n'
    '    hit = ["0x%08X" % a for a, v in res.items() if v.get("B_ill0")]\n'
    '    return dict(compared=len(rows), identical=len(rows) - len(ch), changed=len(ch), changed_rows=ch, rows_using_ill0=hit,\n'
    '                note="A and B compare the whole analysis result (or the error text) of each side green; P13_ILL0 must change none")\n'
    '\n'
    '\n'
    'def audit_r3(cx, geo):\n')
rep('    assert sha(SIDE) == SH0["pass8_map"], "side map is not the pass-8 copy"\n',
    '    assert sha(SIDE) == SH0["pass9r3_map"], "side map is not the pass-9 run-3 copy"\n')
rep('    att = open(os.path.join(OUT, "p12_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")\n'
    '    log(pass_="p12_patch", result="info", mode=MODE, patch=P12.PATCH_TEXT, flags=FLAGS)\n'
    '    base = json.load(open(PASS8, encoding="utf-8"))\n',
    '    att = open(os.path.join(OUT, "p13_attempts_%s.jsonl" % stamp), "w", encoding="utf-8")\n'
    '    log(pass_="p12_patch", result="info", mode=MODE, patch=P12.PATCH_TEXT, flags=FLAGS)\n'
    '    log(pass_="p13_patch", result="info", mode=MODE, patch=P13.PATCH_TEXT)\n'
    '    base = json.load(open(BASE9, encoding="utf-8"))\n')
rep('    Ybase = [a for a in Y0 if a not in base_green]                                   # still yellow after pass 8\n',
    '    Ybase = [a for a in Y0 if a not in base_green]                                   # still yellow after pass-9 run 3\n')
rep('        if audit is None:\n'
    '            audit = audit_r3(cx, geo)\n'
    '            print("audit_r3", {k: audit[k] for k in ("compared", "same", "changed_ok_to_error", "changed_error_to_ok")}, flush=True)\n'
    '            log(pass_="audit_r3", result="info", **audit)\n',
    '        if audit is None:\n'
    '            audit = audit_p13(cx, geo)\n'
    '            print("audit_p13", {k: audit[k] for k in ("compared", "identical", "changed", "rows_using_ill0")}, flush=True)\n'
    '            log(pass_="audit_p13", result="info", **audit)\n')
rep('            newf = [f for f in feats if f.startswith("p12")]\n'
    '            rule = ("p12_" + "_".join(feats)) if newf else (("p12c_" + "_".join(feats)) if feats else ("p12_scc" if a in rem else "p12_cascade"))\n',
    '            newf = [f for f in feats if f.startswith("p12")]\n'
    '            rule = ("p12_" + "_".join(feats)) if newf else (("p12c_" + "_".join(feats)) if feats else ("p12_scc" if a in rem else "p12_cascade"))\n'
    '            if any(f.startswith("p13") for f in feats):\n'
    '                rule = "p13_" + "_".join(feats)\n'
    '            elif not feats:\n'
    '                rule = "p13_scc" if a in rem else "p13_cascade"\n')
rep('                               mrcopy=res.get("p12_mrcopy"), leafkeep=res.get("p12_leafkeep"),\n',
    '                               mrcopy=res.get("p12_mrcopy"), leafkeep=res.get("p12_leafkeep"), ill0=res.get("p13_ill0"),\n')
rep('            if promoted[a]["untrusted_callees"]:\n'
    '                extra += "; callee(s) %s',
    '            if res.get("p13_ill0"):\n'
    '                extra += ("; P13_ILL0: the all-zero word at %s is the architecture\'s guaranteed-illegal instruction; analysed as "\n'
    '                          "reading B (the handler resumes at the next word, as the lifted copy does), which contains every path "\n'
    '                          "of reading A (the thread stops there); review: on hardware the thread stops at it") % ", ".join(res["p13_ill0"])\n'
    '            if promoted[a]["untrusted_callees"]:\n'
    '                extra += "; callee(s) %s')
rep('            if res.get("p12_leafkeep"):\n'
    '                upd.update(p12_leafkeep=res["p12_leafkeep"], p12_leafkeep_review=True)\n',
    '            if res.get("p12_leafkeep"):\n'
    '                upd.update(p12_leafkeep=res["p12_leafkeep"], p12_leafkeep_review=True)\n'
    '            if res.get("p13_ill0"):\n'
    '                upd.update(p13_ill0=res["p13_ill0"], p13_ill0_review=True)\n')
rep('    dep_e, dep_u = set(), set()\n'
    '    U0 = {int(u, 16) for u in UTall}\n'
    '    ch = True\n'
    '    while ch:\n'
    '        ch = False\n'
    '        for a in newall:\n'
    '            p = promoted[a]\n',
    '    dep_e, dep_u, dep_z = set(), set(), set()\n'
    '    U0 = {int(u, 16) for u in UTall}\n'
    '    Z0 = {a for a in newall if promoted[a].get("ill0")}\n'
    '    ch = True\n'
    '    while ch:\n'
    '        ch = False\n'
    '        for a in newall:\n'
    '            p = promoted[a]\n'
    '            if a not in dep_z and a not in Z0 and any(t in Z0 or t in dep_z for t in p["out"]):\n'
    '                dep_z.add(a); ch = True\n')
rep('        if a in dep_u:\n'
    '            r["p12_untrusted_dep_review"] = True\n',
    '        if a in dep_u:\n'
    '            r["p12_untrusted_dep_review"] = True\n'
    '        if a in dep_z:\n'
    '            r["p13_ill0_dep_review"] = True\n'
    '            r["why"] += " | rests on a P13_ILL0 row (callee, transitive): review with that row"\n'
    '        r["side_p13"] = True                   # new in pass 10 (base = pass-9 run 3)\n')
rep('                eh_tier_inherited=["0x%08X" % a for a in sorted(dep_e)], untrusted_dependent=["0x%08X" % a for a in sorted(dep_u)],\n',
    '                eh_tier_inherited=["0x%08X" % a for a in sorted(dep_e)], untrusted_dependent=["0x%08X" % a for a in sorted(dep_u)],\n'
    '                ill0_rows=["0x%08X" % a for a in sorted(Z0)], ill0_dependent=["0x%08X" % a for a in sorted(dep_z)],\n')
rep('                p12_stats=P12.STATS, p7_stats=P7.STATS,',
    '                p13_stats=P13.STATS, p12_stats=P12.STATS, p7_stats=P7.STATS,')
rep('                sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS, audit_r3=audit)\n',
    '                sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS, audit_p13=audit)\n')
rep('    json.dump(summ, open(os.path.join(OUT, "P12_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)\n',
    '    json.dump(summ, open(os.path.join(OUT, "P13_SUMMARY_%s.json" % stamp), "w"), indent=1, default=str)\n')
rep('                                           "by_final_rule", "eh_tier_inherited", "untrusted_dependent", "tagged_og", "regressions", "stuck_by_stage", "untouched")}, default=str))\n',
    '                                           "by_final_rule", "eh_tier_inherited", "untrusted_dependent", "ill0_rows", "ill0_dependent", "tagged_og",\n'
    '                                           "regressions", "stuck_by_stage", "untouched")}, default=str))\n')
for o, n in E:
    t = t.replace(o, n)
with open(DST, "x", encoding="utf-8") as f:
    f.write(t)
print("run_p13.py written,", len(E), "edits, sha", h(DST)[:16].upper())
