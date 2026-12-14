# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# What-if EH-dead (2026-12-13, Claude), read-only. Is each given code address landing-pad-only under
# eh_reach3 --a4 --r1 --r2 --r3 (noret_set_pass3.json)? Prints the containing FDE range too.
# Usage: py -3.12 -I ehdead_lp_sites.py <base dir> 0xADDR [0xADDR ...]
import contextlib, io, sys
base = sys.argv[1]; want = [int(x, 16) for x in sys.argv[2:]]
P3 = base + "/pass3"
g = {"__name__": "eh3", "__file__": P3 + "/eh_reach3.py"}
sys.argv = ["eh_reach3.py", base, P3 + "/eh_scan_v2.json", "--a4", "--r1", "--r2", "--r3", "--noret=" + P3 + "/noret_set_pass3.json"]
with contextlib.redirect_stdout(io.StringIO()):
    exec(compile(open(P3 + "/eh_reach3.py", encoding="utf-8").read(), "eh_reach3.py", "exec"), g)
print("events", len(g["events"]))
for p in want:
    f = [a for a, x in g["FDE"].items() if a <= p < x["end"]]
    print("0x%08X" % p, "landing_pad_only", p in g["LP_ONLY"], "fde", ["0x%08X-0x%08X lsda=%s" % (a, g["FDE"][a]["end"], a in g["SITES"]) for a in f])
