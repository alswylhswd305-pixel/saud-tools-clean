# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only smoke test (Claude, 2026-12-14, pass 10): pass-10 rules (run-3 rules + P13_ILL0) on the 3 last yellow rows of
# the pass-9 run-3 map copy in this folder, with P13_ILL0 on and off. Writes nothing.
# Usage (same env flags as the run, P13_ILL0=1): py -3.12 -B smoke_p13.py
import hashlib, os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p13 as R                     # noqa: E402  (main() not run)
C5, OG, R5, R11, H = R.C5, R.OG, R.R5, R.R11, R.H
sh0 = hashlib.sha256(open(R.SIDE, "rb").read()).hexdigest()
cx = OG.Ctx(R.KEY)
R.build_globals(cx)
R11.install9(cx)
geo = R5.Geo(cx)
C5._P12_GREEN_LIM.update({g: int(cx.R[g].get("end_original") or cx.R[g]["end"], 16) for g in cx.green if g in cx.R})
rows = [0x005B0BD8, 0x005B1754, 0x0062BE94]
for on in (False, True):
    C5._P13_ILL0_ON[0] = on
    for a in rows:
        r_ = cx.R[a]
        lim = int(r_.get("end_original") or r_["end"], 16)
        q = R5.analyse5(a, cx.vel.u32, lim, H.toc_of(cx.inp, a), geo, allow_gap=False)[0]
        print("ILL0", on, "0x%08X" % a, json.dumps({k: q.get(k) for k in ("error", "p13_ill0", "nblr", "words", "cases")}, default=str)[:300])
ok, fail = R5.check_all(cx, rows, geo)
print("check_all ok", ["0x%08X" % a for a in ok], "out not green", {("0x%08X" % a): ["0x%08X" % t for t in ok[a]["out"] if t not in cx.green] for a in ok})
print("check_all fail", {("0x%08X" % a): v for a, v in fail.items()})
print("map unchanged", hashlib.sha256(open(R.SIDE, "rb").read()).hexdigest() == sh0)
