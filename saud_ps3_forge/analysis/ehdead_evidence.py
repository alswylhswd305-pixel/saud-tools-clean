# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# What-if EH-dead (2026-12-13, Claude), read-only. Evidence for the dead edges of the EH-dead tier.
# Runs pass3\eh_reach3.py in-process (no output file) with --a4 --r1 --r2 --r3 --noret=pass3\noret_set_pass3.json and
# lists, for each unwinder entry, every reference: direct b/bl/bc (also through TOC veneers of the pass-3 side map),
# data words equal to the entry (OPD / function pointer), and for each call site whether eh_reach3 counts it as
# landing-pad-only (runs only after an install) and what the eh model says of the containing body.
# Usage: py -3.12 -I ehdead_evidence.py <base dir> [out.json]   (refuses to overwrite)
import contextlib, io, json, os, sys
base = sys.argv[1]
OUTP = sys.argv[2] if len(sys.argv) > 2 else None
if OUTP and os.path.exists(OUTP):
    raise SystemExit("refusing to overwrite " + OUTP)
P3 = base + "/pass3"
src = open(P3 + "/eh_reach3.py", encoding="utf-8").read()
g = {"__name__": "eh3", "__file__": P3 + "/eh_reach3.py"}
sys.argv = ["eh_reach3.py", base, P3 + "/eh_scan_v2.json", "--a4", "--r1", "--r2", "--r3", "--noret=" + P3 + "/noret_set_pass3.json"]
with contextlib.redirect_stdout(io.StringIO()):
    exec(compile(src, "eh_reach3.py", "exec"), g)
im, VEN, LP, FDE, SITES, containing, events = g["im"], g["VEN"], g["LP_ONLY"], g["FDE"], g["SITES"], g["containing"], g["events"]
assert not events, "eh_reach3 reports events: the EH-dead premise does not hold"
T = {0x007147E0: "_Unwind_RaiseException", 0x00714C20: "_Unwind_Resume_or_Rethrow", 0x00714E60: "_Unwind_Resume",
     0x007150A8: "_Unwind_ForcedUnwind (name inferred)"}
alias = {}
for v, t in VEN.items():
    x = t
    for _ in range(4):
        if x in T:
            break
        x = VEN.get(x, x)
    if x in T:
        alias[v] = x
res = {}
for t, nm in T.items():
    targets = {t} | {v for v, x in alias.items() if x == t}
    sites, data = [], []
    for va, end, off, fl in im.segs:
        for q in range(va, end, 4):
            w = im.u32(q)
            if fl & 1:
                op = w >> 26
                if op in (16, 18) and not w & 2:
                    d = (w & 0x03FFFFFC) if op == 18 else (w & 0xFFFC)
                    if op == 18 and d & 0x02000000: d -= 0x04000000
                    if op == 16 and d & 0x8000: d -= 0x10000
                    dst = (q + d) & 0xFFFFFFFF
                    if dst in targets and not (containing(q) == t and not w & 1):     # skip jumps inside the entry itself
                        c = containing(q)
                        sites.append(dict(site="0x%08X" % q, kind=("bl" if w & 1 else "b") + ("c" if op == 16 else ""),
                                          via="direct" if dst == t else "veneer 0x%08X" % dst,
                                          body="0x%08X" % c if c is not None else None,
                                          body_has_fde=c in FDE, body_has_lsda=c in SITES, landing_pad_only=q in LP))
            elif w in targets:
                data.append("0x%08X" % q)
    res["0x%08X" % t] = dict(name=nm, veneers=["0x%08X" % v for v, x in alias.items() if x == t], call_sites=sites, data_refs=data,
                             model_may_throw_out=sorted(g["out"].get(t, ())))
out = dict(model="eh_reach3 --a4 --r1 --r2 --r3 (noret_set_pass3.json)", events=len(events), landing_pad_only_words=len(LP), entries=res)
print(json.dumps(out, indent=1))
if OUTP:
    json.dump(out, open(OUTP, "w", encoding="utf-8"), indent=1)
