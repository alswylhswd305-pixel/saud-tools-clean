# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# NOTICE: this script only CALLS and READS the output of Zword v0.2.0 (https://github.com/sai2fast/zword, Apache-2.0).
#         No Zword source code is copied here; Zword stays a separate program run through its command line.
"""zword_layer.py -- turn Zword `functions` output into a read-only "update layer" file for SAUD Hub.

Zword gives, per function start address: status (complete/partial/...), graph status, decompile status, confidence
and the evidence that made it a candidate. This script:
  1. reads Zword's `functions` JSON (page files, a merged file, or pages fetched live with --fetch),
  2. compares every start address with the Hub index.db `funcs` table (opened READ-ONLY, on a copy if you like),
  3. optionally adds the Hub colour (green/yellow/red/not_code) from hub_cache\\<game>\\funcmap_result.json (read-only),
  4. writes <out>.json (layer) and <out>.tsv (one row per function) and prints a summary.

It never writes to index.db, funcmap_result.json or any game folder. Zword evidence is only a CANDIDATE signal
("a function seems to start here"); it is NOT a green. Layer rows never change a Hub colour by themselves.
Counts come from code, not from reading by eye.

Usage:
  python zword_layer.py --fetch --zword <zword.exe> --store <dir> --binary-id <id> [--sweep-id <id>] \
      --index-db index_copy.db [--funcmap funcmap_result.json] --out zword_layer_BLJM60313
  python zword_layer.py --functions pages_or_merged.json --index-db index_copy.db --out layer
"""
import argparse, collections, csv, datetime, json, os, sqlite3, subprocess, sys

SCHEMA = "saud-zword-layer/1"


def _json_objects(text):
    """Yield every top-level JSON value in text (handles one value, a list, or several values one after another)."""
    dec, i, n = json.JSONDecoder(), 0, len(text)
    while i < n:
        while i < n and text[i] in " \r\n\t\ufeff":
            i += 1
        if i >= n:
            break
        obj, j = dec.raw_decode(text, i)
        yield obj
        i = j


def read_functions(path):
    """Return (function_dicts, meta) from a Zword `functions` output: page(s) or merged file; dedupes by address."""
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    funcs, meta = {}, {}
    for obj in _json_objects(text):
        pages = obj if isinstance(obj, list) else [obj]
        for pg in pages:
            if not isinstance(pg, dict):
                continue
            for k in ("binary_id", "sweep_id", "sweep", "total"):
                if k in pg and k not in meta:
                    meta[k] = pg[k]
            rows = pg.get("functions")
            if rows is None and "address" in pg:
                rows = [pg]
            for r in rows or []:
                funcs[int(r["address"])] = r
    return [funcs[a] for a in sorted(funcs)], meta


def fetch_functions(zword, store, binary_id, sweep_id=None, page=128, limit_pages=1000):
    """Page through `zword functions` (the --store option goes AFTER the subcommand). Output: one merged dict."""
    out, off, meta = [], 0, {}
    for _ in range(limit_pages):
        cmd = [zword, "functions", binary_id, "--store", store, "--offset", str(off), "--limit", str(page)]
        if sweep_id:
            cmd += ["--sweep-id", sweep_id]
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        if p.returncode != 0:
            raise SystemExit("zword functions failed (%d): %s" % (p.returncode, (p.stdout + p.stderr)[:300]))
        pg = json.loads(p.stdout)
        for k in ("binary_id", "sweep_id", "sweep", "total"):
            if k in pg:
                meta.setdefault(k, pg[k])
        got = pg.get("functions") or []
        out.extend(got)
        if pg.get("next_offset") is None or not got:
            break
        off = pg["next_offset"]
    return out, meta


def hub_funcs(index_db):
    """Hub function start addresses, from index.db opened read-only."""
    uri = "file:%s?mode=ro" % os.path.abspath(index_db).replace("\\", "/")
    c = sqlite3.connect(uri, uri=True)
    try:
        return {a for (a,) in c.execute("select addr from funcs")}
    finally:
        c.close()


def hub_colours(funcmap_path):
    """addr -> state (green/yellow/red/not_code) from the Hub function-map result; {} when not given."""
    if not funcmap_path or not os.path.exists(funcmap_path):
        return {}
    with open(funcmap_path, encoding="utf-8") as f:
        d = json.load(f)
    return {int(r["addr"], 16): r.get("state", "") for r in d.get("rows", [])}


def build_layer(funcs, meta, hub, colours, source_note=""):
    rows, st = [], collections.Counter()
    zaddrs = set()
    for r in funcs:
        a = int(r["address"])
        zaddrs.add(a)
        ev = [e.get("kind", "") for e in (r.get("evidence") or [])]
        in_hub = a in hub
        row = {"addr": "0x%08X" % a, "zword_status": r.get("status", ""), "graph_status": r.get("graph_status", ""),
               "decompile_status": r.get("decompilation_status", ""), "confidence": r.get("confidence", ""),
               "evidence": sorted(set(ev)), "in_hub": in_hub, "hub_state": colours.get(a, "") if in_hub else ""}
        rows.append(row)
        st["zword_" + (row["zword_status"] or "unknown")] += 1
    inter = zaddrs & hub
    cstate = collections.Counter(colours.get(a, "?") for a in inter) if colours else {}
    summ = {"zword_functions": len(zaddrs), "hub_functions": len(hub), "start_address_matches": len(inter),
            "zword_only": len(zaddrs - hub), "hub_only": len(hub - zaddrs),
            "match_pct_of_zword": round(100.0 * len(inter) / len(zaddrs), 2) if zaddrs else None,
            "match_pct_of_hub": round(100.0 * len(inter) / len(hub), 2) if hub else None,
            "zword_status_counts": dict(st), "hub_state_of_matches": dict(cstate),
            "zword_sweep_status": (meta.get("sweep") or {}).get("status", ""),
            "note": "Zword evidence = candidate function starts only. Never a Hub green. Match % is not playable %."}
    return {"schema": SCHEMA, "tool": "zword_layer.py", "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "read_only": True, "zword_version": "0.2.0 (Apache-2.0, https://github.com/sai2fast/zword)",
            "binary_id": meta.get("binary_id", ""), "sweep_id": meta.get("sweep_id", ""), "source": source_note,
            "summary": summ, "rows": rows}


def write_layer(layer, out):
    with open(out + ".json", "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=1)
    with open(out + ".tsv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["addr", "zword_status", "graph_status", "decompile_status", "confidence", "evidence", "in_hub", "hub_state"])
        for r in layer["rows"]:
            w.writerow([r["addr"], r["zword_status"], r["graph_status"], r["decompile_status"], r["confidence"],
                        ",".join(r["evidence"]), int(r["in_hub"]), r["hub_state"]])

def write_docs(layer, path):
    """A plain-text 'docs' file in the format the Hub's existing `docs` hook already reads: one line per function with
    `func_XXXXXXXX` + text. It deliberately contains NO [GREEN]/[RED]/[NAME:..] tags and no hang words, so it can only
    add an evidence line to a function and can never change a colour or a name."""
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# Zword v0.2.0 candidate function starts (read-only layer, generated by zword_layer.py)\n")
        f.write("# Evidence only. Not a colour, not a name.\n")
        for r in layer["rows"]:
            a = int(r["addr"], 16)
            f.write("func_%08X zword candidate start; sweep %s, graph %s, decompile %s, evidence %s\n" % (
                a, r["zword_status"], r["graph_status"], r["decompile_status"], "+".join(r["evidence"]) or "none"))

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--functions", help="Zword `functions` JSON (pages or merged)")
    ap.add_argument("--fetch", action="store_true", help="call zword.exe functions and page through all results")
    ap.add_argument("--zword", help="path to zword.exe (with --fetch)")
    ap.add_argument("--store", help="Zword store folder (with --fetch)")
    ap.add_argument("--binary-id"); ap.add_argument("--sweep-id")
    ap.add_argument("--index-db", required=True, help="Hub index.db (opened read-only)")
    ap.add_argument("--funcmap", help="Hub funcmap_result.json (optional, read-only) for colours")
    ap.add_argument("--emit-docs", action="store_true", help="also write <out>_docs.txt for the Hub `docs` hook")
    ap.add_argument("--out", required=True, help="output prefix (writes .json and .tsv)")
    a = ap.parse_args(argv)
    if a.fetch:
        if not (a.zword and a.store and a.binary_id):
            ap.error("--fetch needs --zword, --store and --binary-id")
        funcs, meta = fetch_functions(a.zword, a.store, a.binary_id, a.sweep_id)
        meta.setdefault("binary_id", a.binary_id)
        src = "zword functions (live) store=%s" % os.path.basename(a.store.rstrip("\\/"))
    elif a.functions:
        funcs, meta = read_functions(a.functions)
        src = "file " + os.path.basename(a.functions)
    else:
        ap.error("give --functions FILE or --fetch")
    layer = build_layer(funcs, meta, hub_funcs(a.index_db), hub_colours(a.funcmap), src)
    write_layer(layer, a.out)
    if a.emit_docs:
        write_docs(layer, a.out + "_docs.txt")
    print(json.dumps(layer["summary"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())


