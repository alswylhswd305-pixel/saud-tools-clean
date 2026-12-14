# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only smoke test (Claude, 2026-12-14): run-3 rules on the alloca rows of the pass-8 map copy in this folder.
# Writes nothing. Usage (same env flags as the run): py -3.12 -B smoke_r3.py
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p12 as R                     # noqa: E402  (main() not run)
C5, OG, R5, R11, H = R.C5, R.OG, R.R5, R.R11, R.H
cx = OG.Ctx(R.KEY)
R.build_globals(cx)
R11.install9(cx)
geo = R5.Geo(cx)
C5._P12_GREEN_LIM.update({g: int(cx.R[g].get("end_original") or cx.R[g]["end"], 16) for g in cx.green if g in cx.R})
rows = [0x006A15E8, 0x006A9448, 0x006A9220]
for a in rows:
    r_ = cx.R[a]
    lim = int(r_.get("end_original") or r_["end"], 16)
    q = R5.analyse5(a, cx.vel.u32, lim, H.toc_of(cx.inp, a), geo, allow_gap=False)[0]
    print("0x%08X" % a, json.dumps({k: q.get(k) for k in ("error", "p12_valloca", "p12_mrcopy", "p12_leafkeep", "p7_alloca")})[:400])
ok, fail = R5.check_all(cx, rows, geo)
print("check_all ok", ["0x%08X" % a for a in ok], "out", {("0x%08X" % a): ["0x%08X" % t for t in ok[a]["out"] if t not in cx.green] for a in ok})
print("check_all fail", {("0x%08X" % a): v for a, v in fail.items()})
print("stats", json.dumps(R.P12.STATS))
