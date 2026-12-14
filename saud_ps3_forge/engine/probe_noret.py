# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 2 probe (read-only, writes nothing): rebuild Saud's no-return fixpoint exactly as run_p4 does and show
# why chosen addresses are / are not in it, plus the raw C5.analyse() verdict for each.
import sys
sys.dont_write_bytecode = True
import run_p4 as R

addrs = [int(x, 16) for x in sys.argv[1:]]
cx = R.OG.Ctx(R.KEY)
R.build_globals(cx)
C5, H = R.C5, R.H
N = {a for a in cx.A if cx.R[a]["state"] == "green" and cx.R[a]["rule"] == "import" and cx.R[a]["name"].startswith("sys_process_exit")}


def _r32(p):
    x = cx.el.words(p, 1)
    return x[0] if x else None


def lim_of(a):
    r_ = cx.R[a]
    return int(r_.get("end_original", r_["end"]), 16)


for it in range(8):
    C5.NORET.clear(); C5.NORET.update(N); add = set()
    for a in cx.A:
        if a in N or cx.R[a]["state"] not in ("green", "yellow"):
            continue
        q = C5.analyse(a, _r32, lim_of(a), H.toc_of(cx.inp, a))
        if "error" in q or q["nblr"] or q["cases"] or not set(q["tails"]) <= N or not (q["noret_calls"] or q["fallnoret"] or q["tails"]):
            continue
        q2 = C5.analyse(a, cx.vel.u32, lim_of(a), H.toc_of(cx.inp, a))
        if "error" in q2 or q2["out"] != q["out"] or q2["nblr"]:
            continue
        add.add(a)
    if not add:
        break
    N |= add
C5.NORET.clear(); C5.NORET.update(N)
print("noreturn set", len(N))
for a in addrs:
    r = cx.R.get(a, {})
    q = C5.analyse(a, _r32, lim_of(a), H.toc_of(cx.inp, a)) if a in cx.R else {"error": "no row"}
    keep = {k: (["0x%08X" % x for x in v] if isinstance(v, (list, set)) and all(isinstance(x, int) for x in v) else v)
            for k, v in q.items() if k in ("error", "nblr", "tails", "noret_calls", "fallnoret", "calls", "cases", "tocswaps", "tocswaps2")}
    print("0x%08X %-6s %-40s inN=%s %s" % (a, r.get("state"), (r.get("name") or r.get("rule") or "")[:40], a in N, keep))
