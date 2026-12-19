# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge proof-stats: count auto-resolved vs manual-resolved functions per game (read-only).

Inputs (files or folders, one or more games):
  * SAUD funcmap JSON ({"summary": ..., "rows": [...]}) or .json.gz, rows with "state";
  * unified proof records (JSON list of {pass, rule, addr, end, state, ...} or {"records": [...]});
  * resolve-yellow output (resolve_yellow.json with rows[].after_status, or resolve_yellow_map.json);
  * a status folder: every *.json / *.json.gz below it that is one of the formats above is read.
When a game has both a funcmap and proof records, the funcmap gives the function states and the proof records
only add provenance for the same addresses (no double counting). Several funcmaps of one game: the newest file
(modification time) is used unless --all-maps is given.

Provenance of every RESOLVED row (state green):
  manual   an explicit marker says a person resolved it: "manual": true, or a provenance field
           (origin, source, pass, resolver, method, side_method, provenance, resolved_by, resolution, resolved,
           by, author_action, strategy) whose value is one of manual / manually / human / hand / by_hand /
           handwritten / user / analyst / reviewed_manual ... (matched as whole words);
  auto     otherwise, when a rule / pass / method is recorded (automatic rule or pass);
  unrecorded  green but no rule, pass or method is recorded (counted apart, never silently as auto).
Name and free-text fields (name, why, evidence, job) are NOT searched, because game symbol names can contain
the word "manual".

States are always reported separately: green, yellow, guarded, not_code, interior_label, red, other.
Function coverage is not a playable percentage.
"""
import gzip
import json
import os
import re

from . import outputs

STATES = ("green", "yellow", "guarded", "not_code", "interior_label", "red")
PROV_FIELDS = ("rule", "origin", "source", "pass", "resolver", "method", "side_method", "provenance", "resolved_by",
               "resolution", "resolved", "by", "author_action", "strategy", "resolve_method")
MANUAL_WORDS = re.compile(r"(?i)(?:^|[^a-z])(manual|manually|human|hand|by[-_ ]hand|handwritten|hand[-_ ]written|"
                          r"hand[-_ ]resolved|analyst|user[-_ ]manual|manual[-_ ]review)(?:$|[^a-z])")
AUTO_WORDS = re.compile(r"(?i)(?:^|[^a-z])(auto|automatic|automated|rule|pass|cascade)(?:$|[^a-z])")


def _load(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def _addr(v):
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except ValueError:
        return int(str(v), 16)


def classify_doc(d):
    """-> (kind, rows, meta) or (None, None, None)."""
    if isinstance(d, dict) and isinstance(d.get("rows"), list):
        rows = [r for r in d["rows"] if isinstance(r, dict) and "addr" in r]
        if d.get("tool") == "resolve-yellow" or (rows and "after_status" in rows[0]):
            return "resolve_yellow", rows, {"label": d.get("label")}
        if "summary" in d or (rows and "state" in rows[0]):
            s = d.get("summary") if isinstance(d.get("summary"), dict) else {}
            return "funcmap", rows, s
        return None, None, None
    recs = d.get("records") if isinstance(d, dict) else d
    if isinstance(recs, list) and recs and all(isinstance(r, dict) for r in recs[:20]) and \
            any("state" in r and "addr" in r and ("pass" in r or "rule" in r) for r in recs[:20]):
        return "proof_records", recs, {}
    return None, None, None


def _files(p):
    if os.path.isfile(p):
        return [p]
    out = []
    for dp, dn, fs in os.walk(p):
        dn.sort()
        for f in sorted(fs):
            if f.endswith(".json") or f.endswith(".json.gz"):
                out.append(os.path.join(dp, f))
    return out


def _game_of(path, kind, meta, root=None):
    for k in ("title_id", "game", "label"):
        v = meta.get(k) if isinstance(meta, dict) else None
        if isinstance(v, str) and v.strip():
            return v.strip()
    name = os.path.basename(path)
    m = re.search(r"\b([A-Z]{4}\d{5})\b", path)
    if m:
        return m.group(1)
    if root and os.path.isdir(root):
        rel = os.path.relpath(path, root)
        if os.sep in rel:
            return rel.split(os.sep)[0]
        return os.path.basename(os.path.normpath(root))
    return os.path.splitext(name.replace(".gz", ""))[0]


def provenance(r):
    """-> "manual" | "auto" | "unrecorded" for a resolved row."""
    mv = r.get("manual")
    if mv is True or (isinstance(mv, str) and mv.strip().lower() in ("true", "yes", "1", "manual")):
        return "manual"
    vals = []
    for k in PROV_FIELDS:
        v = r.get(k)
        if isinstance(v, (list, tuple)):
            vals += [str(x) for x in v]
        elif v not in (None, "", False):
            vals.append(str(v))
    ry = r.get("resolve_yellow")
    if isinstance(ry, dict):
        vals += [str(x) for x in (ry.get("strategy") or [])] + [str(ry.get("proof_rule") or "")]
    if isinstance(r.get("strategy_tried"), list):          # resolve-yellow report rows
        vals += [str(x) for x in r["strategy_tried"]]
    if isinstance(r.get("proof"), dict) and r["proof"].get("rule"):
        vals.append(str(r["proof"]["rule"]))
    if any(MANUAL_WORDS.search(v) for v in vals):
        return "manual"
    if any(v.strip() for v in vals) and not (len(vals) == 1 and vals[0].upper() == "NOT_PROMOTED"):
        return "auto"
    return "unrecorded"


def _state(r, kind):
    if kind == "resolve_yellow":
        return str(r.get("after_status") or r.get("state") or "").lower()
    return str(r.get("state") or r.get("status") or "").lower()


def stats_for(docs):
    """docs: list of (kind, rows, meta, path). -> per-game statistics."""
    base = None
    for pref in ("funcmap", "resolve_yellow", "proof_records"):
        c = [x for x in docs if x[0] == pref]
        if c:
            base = c
            break
    kind = base[0][0]
    rows = {}
    for _, rs, _, _ in base:
        for r in rs:
            rows[_addr(r["addr"])] = dict(r)
    overlay = 0
    if kind != "proof_records":
        for k2, rs, _, _ in docs:
            if k2 != "proof_records":
                continue
            for r in rs:
                a = _addr(r["addr"])
                if a in rows:
                    for f in PROV_FIELDS + ("manual",):
                        if f in r and f not in rows[a]:
                            rows[a][f] = r[f]
                            overlay += 1
    st = {s: 0 for s in STATES}
    st["other"] = 0
    prov = {"auto": 0, "manual": 0, "unrecorded": 0}
    manual_list = []
    other_states = {}
    for a in sorted(rows):
        r = rows[a]
        s = _state(r, kind)
        if s in st:
            st[s] += 1
        else:
            st["other"] += 1
            other_states[s or "(empty)"] = other_states.get(s or "(empty)", 0) + 1
        if s == "green":
            p = provenance(r)
            prov[p] += 1
            if p == "manual":
                manual_list.append("0x%08X" % a)
    funcs = len(rows) - st["not_code"]
    return {"state_source": kind, "files": sorted({os.path.basename(x[3]) for x in docs}),
            "rows_total": len(rows), "functions_excluding_not_code": funcs,
            "states": st, "other_states": other_states,
            "resolved_green": st["green"], "auto_resolved": prov["auto"], "manual_resolved": prov["manual"],
            "green_provenance_unrecorded": prov["unrecorded"], "remaining_yellow": st["yellow"],
            "green_pct_of_functions": round(100.0 * st["green"] / funcs, 3) if funcs else None,
            "manual_addresses": manual_list, "provenance_fields_added_from_proof_records": overlay}


def render_text(rep):
    cols = ("game", "source", "rows", "green", "auto", "manual", "unrec.", "yellow", "guarded", "not_code", "interior", "red")
    w = (22, 14, 7, 7, 7, 7, 7, 7, 8, 9, 9, 5)
    fmt = " ".join("%%-%ds" % w[0:1] + "%%-%ds" % w[1] if i < 0 else "" for i in ())
    def line(vals):
        return " ".join((str(v)[:w[i]].ljust(w[i]) if i < 2 else str(v).rjust(w[i])) for i, v in enumerate(vals))
    L = ["proof-stats: auto-resolved vs manual-resolved functions (states kept separate)", "", line(cols),
         "-" * (sum(w) + len(w) - 1)]
    for g in rep["games"]:
        s = g["states"]
        L.append(line((g["game"], g["state_source"], g["rows_total"], s["green"], g["auto_resolved"], g["manual_resolved"],
                       g["green_provenance_unrecorded"], s["yellow"], s["guarded"], s["not_code"], s["interior_label"],
                       s["red"])))
    if len(rep["games"]) > 1:
        t = rep["totals"]
        s = t["states"]
        L.append(line(("TOTAL", "", t["rows_total"], s["green"], t["auto_resolved"], t["manual_resolved"],
                       t["green_provenance_unrecorded"], s["yellow"], s["guarded"], s["not_code"], s["interior_label"],
                       s["red"])))
    if rep["skipped_files"]:
        L += ["", "skipped (not a funcmap / proof records / resolve-yellow file): %d" % len(rep["skipped_files"])]
    L += ["", "remaining yellow = rows still yellow. auto + manual + unrec. = green.",
          "note: function coverage is not a playable percentage.", "report: %s" % rep.get("report_json", "")]
    return "\n".join(L) + "\n"


def run(inputs, game=None, out=None, all_maps=False, as_json=False):
    if isinstance(inputs, str):
        inputs = [inputs]
    if not inputs:
        raise SystemExit("proof-stats: give at least one funcmap / proof-records file or status folder")
    files = []
    for p in inputs:
        if not os.path.exists(p):
            raise SystemExit("proof-stats: input not found: %s" % p)
        files += [(p, f) for f in _files(p)]
    groups, skipped, used = {}, [], []
    with outputs.guard([f for _, f in files]) as g:
        docs = []
        for root, f in files:
            try:
                d = _load(f)
            except (ValueError, OSError, EOFError):
                skipped.append(f)
                continue
            kind, rows, meta = classify_doc(d)
            if kind is None:
                skipped.append(f)
                continue
            docs.append((kind, rows, meta, f, root))
            used.append(f)
        for kind, rows, meta, f, root in docs:
            gname = game or _game_of(f, kind, meta, root if os.path.isdir(root) else None)
            groups.setdefault(gname, []).append((kind, rows, meta, f))
        games = []
        for gname in sorted(groups):
            ds = groups[gname]
            if not all_maps:
                fms = [x for x in ds if x[0] == "funcmap"]
                if len(fms) > 1:
                    newest = max(fms, key=lambda x: (os.path.getmtime(x[3]), x[3]))
                    ds = [x for x in ds if x[0] != "funcmap" or x is newest]
            s = stats_for(ds)
            s["game"] = gname
            games.append(s)
    tot = {"rows_total": sum(x["rows_total"] for x in games),
           "states": {k: sum(x["states"][k] for x in games) for k in list(STATES) + ["other"]}}
    for k in ("auto_resolved", "manual_resolved", "green_provenance_unrecorded", "remaining_yellow"):
        tot[k] = sum(x[k] for x in games)
    d = outputs.out_dir(out, "proof_stats", used)
    w = outputs.Writer(d, used)
    rep = {"tool": "proof-stats", "games": games, "totals": tot,
           "skipped_files": [os.path.basename(x) for x in skipped], "originals_unchanged": not g.changed}
    p = w.json("proof_stats.json", rep)
    rep["out_dir"], rep["report_json"] = d, p
    w.text("proof_stats.txt", render_text(rep))
    rep["_text"] = None if as_json else render_text(rep)
    return rep
