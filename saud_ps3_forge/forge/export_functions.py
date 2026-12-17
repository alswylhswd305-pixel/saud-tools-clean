# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge export-functions: proven (green) function boundaries for ps3recomp's ppu_lifter.py --functions.

Target format (checked read-only against sp00nznet/ps3recomp tools/ppu_lifter.py, MIT, master commit e85647a,
2026-11-22): the --functions FILE is a JSON list [{"start": S, "end": E}, ...]. ppu_lifter reads each value with
int(str(v), 0), so "0x..." strings and plain integers both work, and lifts the half-open range [start, end).
Extra keys are ignored by ppu_lifter; we add only "name" (when proven) for humans. The optional --names file follows
ppu_lifter's --names format {"0xADDR": {"label": NAME}} (emitted as comments only).

Inputs (read-only, SHA-256 guarded): a SAUD funcmap (funcmap_result_*.json, rows with state/rule/evidence/why) and/or
unified proof records (proof.records_to_json output). No auto-green:
  * a funcmap row is exported only when state == "green" AND it carries a recorded rule and evidence;
  * a proof record is exported only when state == "green" (the unified engine gives green only with a recorded proof);
  * green ranges that are misaligned, empty or overlap another exported range are NOT exported; they go to the
    yellow list with the exact reason.
Outputs: functions.json (ppu_lifter format), functions_proof.json (sidecar proof per exported function),
functions_yellow.json (every non-exported function + reason), names.json, export_summary.json.
"""
import json, os

from . import outputs


def _load_funcmap(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    rows = d.get("rows") if isinstance(d, dict) else d
    if not isinstance(rows, list):
        raise ValueError("funcmap: no rows list")
    return rows


def _load_records(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return d.get("records", d) if isinstance(d, dict) else d


def _has_proof(row):
    ev = row.get("evidence")
    return bool(row.get("rule")) and bool(ev) and ev not in ("", [], {})


def collect(funcmap_rows=(), records=()):
    """-> (green: {addr: entry}, yellow: {addr: entry}, excluded_not_code: int)"""
    green, yellow, not_code = {}, {}, 0
    for r in funcmap_rows:
        a, e = outputs.hx(r["addr"]), outputs.hx(r["end"])
        st = r.get("state")
        if st == "not_code":
            not_code += 1
            continue
        if st == "green" and _has_proof(r):
            green[a] = {"start": a, "end": e, "name": r.get("name") or None, "source": "funcmap",
                        "rule": r.get("rule"), "evidence": r.get("evidence"), "checks": r.get("checks") or []}
        elif st == "green":
            yellow[a] = {"start": a, "end": e, "reason": "green in funcmap but no recorded rule/evidence: not exported (no auto-green)"}
        else:
            yellow[a] = {"start": a, "end": e, "reason": r.get("why") or "state %s with no recorded reason" % st}
    for r in records:
        a, e = outputs.hx(r["addr"]), outputs.hx(r["end"])
        if r.get("state") == "green" and r.get("rule"):
            green[a] = {"start": a, "end": e, "name": green.get(a, {}).get("name"), "source": "proof:" + str(r.get("pass")),
                        "rule": r.get("rule"), "evidence": r.get("evidence"), "rules_fired": r.get("rules_fired") or []}
            yellow.pop(a, None)
        elif a not in green:
            yellow[a] = {"start": a, "end": e, "reason": r.get("reason") or "proof record not green", "pass": r.get("pass")}
    # boundary sanity: aligned, non-empty, non-overlapping
    bad = {}
    for a, g in green.items():
        if a % 4 or g["end"] % 4 or g["end"] <= a:
            bad[a] = "boundary not 4-byte aligned or empty: [0x%08X, 0x%08X)" % (a, g["end"])
    order = sorted(x for x in green if x not in bad)
    for i in range(1, len(order)):
        p, q = order[i - 1], order[i]
        if green[p]["end"] > q:
            bad[p] = "overlaps exported range at 0x%08X" % q
            bad[q] = "overlaps exported range at 0x%08X" % p
    for a, why in bad.items():
        g = green.pop(a)
        yellow[a] = {"start": a, "end": g["end"], "reason": why}
    return green, yellow, not_code


def run(funcmap=None, records=None, out=None, names=True):
    inputs = [p for p in (funcmap, records) if p]
    if not inputs:
        raise SystemExit("export-functions: give --funcmap and/or --proof-records")
    with outputs.guard(inputs) as g:
        rows = _load_funcmap(funcmap) if funcmap else []
        recs = _load_records(records) if records else []
        green, yellow, not_code = collect(rows, recs)
        d = outputs.out_dir(out, "export_functions", inputs)
        w = outputs.Writer(d, inputs)
        fl = []
        for a in sorted(green):
            x = {"start": "0x%08X" % a, "end": "0x%08X" % green[a]["end"]}
            if green[a].get("name"):
                x["name"] = green[a]["name"]
            fl.append(x)
        w.json("functions.json", fl)
        w.json("functions_proof.json", {"format": "ps3recomp ppu_lifter --functions sidecar", "no_auto_green": True,
                                        "functions": [{"start": "0x%08X" % a, "end": "0x%08X" % green[a]["end"],
                                                       **{k: v for k, v in green[a].items() if k not in ("start", "end")}}
                                                      for a in sorted(green)]})
        w.json("functions_yellow.json", [{"start": "0x%08X" % a, "end": "0x%08X" % y["end"], "reason": y["reason"],
                                          **({"pass": y["pass"]} if y.get("pass") else {})} for a, y in sorted(yellow.items())])
        if names:
            w.json("names.json", {"0x%08X" % a: {"label": green[a]["name"]} for a in sorted(green) if green[a].get("name")})
        summary = {"exported_green": len(green), "yellow_not_exported": len(yellow), "not_code_excluded": not_code,
                   "out_dir": d, "files": [os.path.basename(p) for p in w.files],
                   "lifter_usage": "python ppu_lifter.py EBOOT.elf --functions %s" % os.path.join(d, "functions.json")}
        w.json("export_summary.json", summary)
    summary["originals_unchanged"] = not g.changed
    return summary
