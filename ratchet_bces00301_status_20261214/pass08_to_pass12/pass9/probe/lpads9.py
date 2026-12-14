# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 probe (2026-12-14, Claude), read-only: every landing pad named by the EBOOT's LSDAs, matched to the map rows.
# Reuses the pass-3 .eh_frame / LSDA reader (pass3\eh_scan.py) by running it as a module with its own argv.
# Usage: py -3.12 -B -I lpads9.py <EBOOT.elf> <side map json> [<interior_labels json>]   (prints JSON, writes nothing)
import bisect, json, os, runpy, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(os.path.dirname(os.path.dirname(HERE)), "pass3", "eh_scan.py")
elf, mp = sys.argv[1], sys.argv[2]
il = set(json.load(open(sys.argv[3], encoding="utf-8"))["listed"]) if len(sys.argv) > 3 else set()
argv0 = sys.argv
sys.argv = [SCAN, elf]
import io, contextlib
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    g = runpy.run_path(SCAN, run_name="eh_scan_mod")
sys.argv = argv0
fdes, lsdas = g["fdes"], g["lsdas"]
rows = sorted((int(r["addr"], 16), int(r.get("end_original", r["end"]), 16), r["state"], r.get("rule"), r.get("eh_tier"))
              for r in json.load(open(mp, encoding="utf-8"))["rows"])
starts = [r[0] for r in rows]
pads = []
for f in fdes:
    if not f["lsda"]:
        continue
    L = lsdas[f["lsda"]]
    base = f["pc"] if L["lpstart_enc"] == 0xFF else None
    for s in L["sites"]:
        if not s["lp"]:
            continue
        lp = base + s["lp"]
        i = bisect.bisect_right(starts, lp) - 1
        own = rows[i] if i >= 0 and rows[i][0] <= lp < rows[i][1] else None
        pads.append(dict(lp="0x%08X" % lp, fde_pc="0x%08X" % f["pc"], fde_end="0x%08X" % f["end"], lsda="0x%X" % f["lsda"],
                         site="0x%08X+0x%X" % (base + s["start"], s["len"]), kind="handler" if any(x != 0 for x in s["filters"]) else "cleanup",
                         filters=s["filters"], inside_fde=f["pc"] <= lp < f["end"],
                         row="0x%08X" % own[0] if own else None, row_starts_here=bool(own and own[0] == lp),
                         row_state=own[2] if own else None, row_rule=own[3] if own else None, row_eh_tier=own[4] if own else None,
                         row_end="0x%08X" % own[1] if own else None, interior_label=("0x%08X" % own[0] in il) if own else None))
print(json.dumps(dict(lpstart_encs=sorted({L["lpstart_enc"] for L in lsdas.values()}), pads=len(pads),
                      distinct_pads=len({p["lp"] for p in pads}),
                      pads_starting_a_row=sum(p["row_starts_here"] for p in pads),
                      by_state={k: sum(1 for p in pads if p["row_starts_here"] and p["row_state"] == k) for k in ("green", "yellow", "not_code")},
                      list=pads), indent=1))
