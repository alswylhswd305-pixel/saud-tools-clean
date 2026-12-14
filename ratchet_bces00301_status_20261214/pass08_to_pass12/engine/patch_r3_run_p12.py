# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# One-off: turns the run-2 run_p12.py of this folder into the RUN 3 runner (Claude, 2026-12-14). Refuses unless the file
# is byte-identical to pass9\engine_r2\run_p12.py; keeps that copy as run_p12.py.r2 (never overwritten).
import hashlib, os, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
p = os.path.join(HERE, "run_p12.py")
r2 = os.path.join(os.path.dirname(HERE), "engine_r2", "run_p12.py")
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest()
assert h(p) == h(r2), "run_p12.py is not the run-2 file"
bk = p + ".r2"
assert not os.path.exists(bk)
shutil.copy2(p, bk)
s = open(p, encoding="utf-8").read()
reps = [
('''# SAUD pass-9 runner (run_p12) - Claude 2026-12-14 (Asia/Kuwait).''',
 '''# SAUD pass-9 runner (run_p12) - Claude 2026-12-14 (Asia/Kuwait). RUN 3 version: + P12_MRCOPY, P12_LEAFKEEP, the alloca
# pointer-store fix, and an audit of every pass 4..8 side green with / without the run-3 changes (summary "audit_r3").'''),
('''assert P12.ALLOW_TRAP and P12.ALLOW_TS3 and P12.ALLOW_VALLOCA, "pass 9 = P12_TRAP=1 P12_TS3=1 P12_VALLOCA=1"
MODE = "PASS9"
''', '''assert P12.ALLOW_TRAP and P12.ALLOW_TS3 and P12.ALLOW_VALLOCA, "pass 9 = P12_TRAP=1 P12_TS3=1 P12_VALLOCA=1"
assert P12.ALLOW_MRCOPY and P12.ALLOW_LEAFKEEP, "pass 9 run 3 = P12_MRCOPY=1 P12_LEAFKEEP=1"
MODE = "PASS9_RUN3"
'''),
('''    if res.get("p12_unref"): f.append("p12unref")
''', '''    if res.get("p12_unref"): f.append("p12unref")
    if res.get("p12_mrcopy"): f.append("p12mrcopy")
    if res.get("p12_leafkeep"): f.append("p12leafkeep")
'''),
('''pass-8 rules + P12_TRAP / P12_TS3 / P12_VALLOCA / P12_UNREF / P12_UNTR) "''',
 '''pass-8 rules + P12_TRAP / P12_TS3 / P12_VALLOCA / P12_UNREF / P12_UNTR / P12_MRCOPY / P12_LEAFKEEP, run 3) "'''),
('''        cx.green |= set(UT)
        ok, fail = R5.check_all(cx, Y, geo)
''', '''        cx.green |= set(UT)
        C5._P12_GREEN_LIM.clear()
        C5._P12_GREEN_LIM.update({g: int(cx.R[g].get("end_original") or cx.R[g]["end"], 16) for g in cx.green if g in cx.R})
        if audit is None:
            audit = audit_r3(cx, geo)
            print("audit_r3", {k: audit[k] for k in ("compared", "same", "changed_ok_to_error", "changed_error_to_ok")}, flush=True)
            log(pass_="audit_r3", result="info", **audit)
        ok, fail = R5.check_all(cx, Y, geo)
'''),
('''    UTall = {}
    stop = "2 consecutive rounds with 0 new greens"
''', '''    UTall = {}
    audit = None
    stop = "2 consecutive rounds with 0 new greens"
'''),
('''def unref_check(cx, X, img, pads, green):''', '''def audit_r3(cx, geo):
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


def unref_check(cx, X, img, pads, green):'''),
('''                               traps=res.get("p12_traps"), ts3=res.get("p12_ts3"), valloca=res.get("p12_valloca"), unref=res.get("p12_unref"),
''', '''                               traps=res.get("p12_traps"), ts3=res.get("p12_ts3"), valloca=res.get("p12_valloca"), unref=res.get("p12_unref"),
                               mrcopy=res.get("p12_mrcopy"), leafkeep=res.get("p12_leafkeep"),
'''),
('''            if promoted[a]["untrusted_callees"]:
                extra += "; callee(s) %s''', '''            if res.get("p12_mrcopy"):
                extra += "; P12_MRCOPY: copies of frame pointers (mr) tracked at %s" % ", ".join(res["p12_mrcopy"][:12])
            if res.get("p12_leafkeep"):
                extra += "; P12_LEAFKEEP: alloca size register kept across the green leaf call(s) at %s" % ", ".join(res["p12_leafkeep"])
            if promoted[a]["untrusted_callees"]:
                extra += "; callee(s) %s'''),
('''            if res.get("p12_unref"):
                upd.update(p12_unref=res["p12_unref"], p12_unref_review=True)
''', '''            if res.get("p12_unref"):
                upd.update(p12_unref=res["p12_unref"], p12_unref_review=True)
            if res.get("p12_mrcopy"):
                upd.update(p12_mrcopy=res["p12_mrcopy"], p12_mrcopy_review=True)
            if res.get("p12_leafkeep"):
                upd.update(p12_leafkeep=res["p12_leafkeep"], p12_leafkeep_review=True)
'''),
('''                sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS)''',
 '''                sha_before=SH0, sha_after=SH1, untouched=SH0 == SH1, flags=FLAGS, audit_r3=audit)'''),
]
for o, n in reps:
    assert s.count(o) == 1, o[:80]
    s = s.replace(o, n)
open(p, "w", encoding="utf-8").write(s)
print("patched", h(bk)[:16], "->", h(p)[:16])
