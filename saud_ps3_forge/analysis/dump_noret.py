# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only except its own output: the proven no-return set of the pass-3 engine (Saud's sys_process_exit imports +
# the analyser's fixed point + P5 veneer rule) on the pass-3 side map, saved for eh_reach3 --r3.
# Usage: py -3.12 -B dump_noret.py <out.json>     (refuses to overwrite)
import json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "engine"))
import run_p6 as R6                  # noqa: E402  (imports only)

out = sys.argv[1]
if os.path.exists(out):
    raise SystemExit("refusing to overwrite " + out)
cx = R6.OG.Ctx(R6.KEY)
R6.build_globals(cx)
geo = R6.R5.Geo(cx)
N, via, nven = R6.R5.noret_fixpoint(cx, geo)
json.dump({"source_map": R6.SIDE, "source_map_sha256": R6.sha(R6.SIDE), "via": via, "count": len(N),
           "noret": ["0x%08X" % a for a in sorted(N)]}, open(out, "w", encoding="utf-8"), indent=1)
print(len(N), via)
