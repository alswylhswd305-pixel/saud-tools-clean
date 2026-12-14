#!/usr/bin/env python3
"""vtx_format_tester.py -- try every decode variant of ONE mesh's raw vertex bytes and rank them by how normal the
shape comes out.

  python vtx_format_tester.py (--data FILE | --psarc ARCHIVE --entry NAME) --offset 0x351AD0[,0x0,...]
         (--indices-json draw_EID.json | --index-data FILE --index-offset N --index-count N)
         [--types s16,f32,f16,u16] [--orders be,le] [--strides 12-64] [--index-sizes 16,32] [--index-orders be,le]
         [--prim triangles|strip] [--top 12] [--json OUT.json]

Why: when a mesh is drawn stretched, the first question is whether its bytes are READ wrongly (byte order, half
float against float, stride, start address, index size, restart index). This tool reads the raw bytes itself, in
every combination asked for, and measures each result with the same numbers the frame-capture tools use
(cl1/rdc/meshmath.py). It never needs the game running.

Variants tried = start offset x position type x byte order x stride [x index size x index byte order x restart].
  position types: s16 (4 x signed 16-bit, RSX type 5), u16, f32 (3 x float), f16 (3 x half float)
  --offset takes several start addresses: that is the "is the address wrong" test (for example the array offset
  alone against base offset + array offset).
  --prim strip: the index list is a triangle strip; with raw indices the restart index (0xFFFF / 0xFFFFFFFF) is
  tried both ways (honoured / treated as a vertex number).

Score (lower = more normal; a heuristic, so the table prints the measures it is made of):
  invalid   a NaN/Inf or |value| > 1e30, an index outside the data, or no triangle left: ranked last
  degen     share of triangles with two equal corners
  ratio     longest edge / median edge
  spread    median edge / diagonal of the bounding box (a real mesh has edges much shorter than its box;
            unrelated numbers give about 0.4-0.5)
  score = log10(ratio) + 2 x degen + 2 x spread
The tool only reads. Own code (Claude, 2026-12-07). Test: test_vtx_format_tester.py
"""
import argparse
import json
import math
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "rdc"))
sys.path.insert(0, HERE)
import meshmath  # noqa: E402

TYPES = {"s16": ("h", 2, 4), "u16": ("H", 2, 4), "f32": ("f", 4, 3), "f16": ("e", 2, 3)}   # code, bytes, components
BIG = 1e30


def decode_positions(data, offset, ptype, order, stride, count):
    """`count` positions (tuples of 3 floats) or None when the bytes are not all inside `data`."""
    code, size, comps = TYPES[ptype]
    if offset < 0 or stride < 1 or offset + (count - 1) * stride + size * comps > len(data):
        return None
    fmt = (">" if order == "be" else "<") + "%d%s" % (comps, code)
    return [tuple(float(v) for v in struct.unpack_from(fmt, data, offset + i * stride)[:3]) for i in range(count)]


def decode_indices(data, offset, count, bits, order):
    """`count` indices of 16 or 32 bits, or None when outside `data`."""
    size = bits // 8
    if offset < 0 or offset + count * size > len(data):
        return None
    return list(struct.unpack_from((">" if order == "be" else "<") + "%d%s" % (count, "H" if bits == 16 else "I"),
                                   data, offset))


def strip_to_list(indices, restart=None):
    """Triangle strip -> triangle list (flat). `restart` = index value that starts a new strip (None = no restart)."""
    out = []
    run = []
    for i in indices:
        if restart is not None and i == restart:
            run = []
            continue
        run.append(i)
        n = len(run)
        if n >= 3:
            a, b, c = run[-3], run[-2], run[-1]
            out += [a, b, c] if n % 2 else [b, a, c]
    return out


def measure(points, tri_list):
    """Measures + score of one decoded variant. points may be None (bytes outside the data)."""
    if points is None or not tri_list:
        return dict(valid=False, why="outside the data" if points is None else "no triangle", score=float("inf"))
    if max(tri_list) >= len(points):
        return dict(valid=False, why="index outside the data", score=float("inf"))
    used = sorted(set(tri_list))
    if any((not math.isfinite(v)) or abs(v) > BIG for i in used for v in points[i]):
        return dict(valid=False, why="NaN/Inf or huge value", score=float("inf"))
    e = meshmath.edge_stats(points, tri_list)
    good = e["tris"] - e["degenerate"]
    if good <= 0 or e["median_edge"] <= 0.0:
        return dict(valid=False, why="every triangle is degenerate", score=float("inf"))
    diag = math.sqrt(sum((hi - lo) ** 2 for lo, hi in e["bbox"]))
    degen = e["degenerate"] / e["tris"]
    spread = e["median_edge"] / diag if diag > 0.0 else 1.0
    score = math.log10(max(e["edge_ratio"], 1.0)) + 2.0 * degen + 2.0 * spread
    return dict(valid=True, score=score, degen=degen, ratio=e["edge_ratio"], spread=spread, tris=e["tris"],
                median_edge=e["median_edge"], max_edge=e["max_edge"], bbox=e["bbox"], v0=list(points[used[0]]))


def run_variants(data, offsets, types, orders, strides, index_sets):
    """index_sets = [(label, tri_list)]. Returns rows sorted best first."""
    rows = []
    for ilabel, tri_list in index_sets:
        count = (max(tri_list) + 1) if tri_list else 0
        for off in offsets:
            for t in types:
                for o in orders:
                    for st in strides:
                        m = measure(decode_positions(data, off, t, o, st, count) if count else None, tri_list)
                        m.update(offset=off, type=t, order=o, stride=st, indices=ilabel)
                        rows.append(m)
    rows.sort(key=lambda r: (r["score"], r["stride"], r["offset"]))
    return rows


def parse_range(text):
    lo, _, hi = text.partition("-")
    lo = int(lo, 0)
    hi = int(hi, 0) if hi else lo
    if lo < 1 or hi < lo:
        raise ValueError("bad range: %s" % text)
    return range(lo, hi + 1)


def choices(text, allowed, what):
    vals = [v.strip() for v in text.split(",") if v.strip()]
    for v in vals:
        if v not in allowed:
            raise ValueError("unknown %s %r (allowed: %s)" % (what, v, ", ".join(allowed)))
    return vals


def load_data(a):
    if a.psarc:
        import psarc_find
        with open(a.psarc, "rb") as f:
            entries, sizes, bsz = psarc_find.read_toc(f)
            names = psarc_find.names_of(f, entries, sizes, bsz)
            bare = [n.lstrip("/") for n in names]                   # a leading "/" may be left out (Git Bash rewrites it)
            if a.entry.lstrip("/") not in bare[1:]:
                raise ValueError("no entry %r in %s" % (a.entry, a.psarc))
            return psarc_find.read_entry(f, entries[bare.index(a.entry.lstrip("/"), 1)], sizes, bsz)
    with open(a.data, "rb") as f:
        return f.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description="rank decode variants of one mesh's raw vertex bytes")
    ap.add_argument("--data"); ap.add_argument("--psarc"); ap.add_argument("--entry")
    ap.add_argument("--offset", required=True, help="start of vertex 0; several values = several addresses to compare")
    ap.add_argument("--indices-json"); ap.add_argument("--index-data")
    ap.add_argument("--index-offset", default="0"); ap.add_argument("--index-count", type=int, default=0)
    ap.add_argument("--types", default="s16,f32,f16,u16"); ap.add_argument("--orders", default="be,le")
    ap.add_argument("--strides", default="12-64")
    ap.add_argument("--index-sizes", default="16,32"); ap.add_argument("--index-orders", default="be,le")
    ap.add_argument("--prim", default="triangles", choices=("triangles", "strip"))
    ap.add_argument("--top", type=int, default=12); ap.add_argument("--json")
    a = ap.parse_args(argv)
    try:
        if bool(a.data) == bool(a.psarc) or (a.psarc and not a.entry):
            raise ValueError("give --data FILE, or --psarc ARCHIVE with --entry NAME")
        if bool(a.indices_json) == bool(a.index_data):
            raise ValueError("give --indices-json FILE, or --index-data FILE with --index-count")
        offsets = [int(x, 0) for x in a.offset.split(",")]
        types = choices(a.types, list(TYPES), "type")
        orders = choices(a.orders, ["be", "le"], "byte order")
        strides = parse_range(a.strides)
        if a.json and os.path.exists(a.json):
            raise ValueError("refusing to write over an existing file: %s" % a.json)
        data = load_data(a)
        index_sets = []
        if a.indices_json:
            with open(a.indices_json, "r", encoding="utf-8") as f:
                idx = json.load(f)["indices"]
            index_sets.append(("given", strip_to_list(idx) if a.prim == "strip" else idx[:len(idx) // 3 * 3]))
        else:
            if a.index_count < 3:
                raise ValueError("--index-count must be 3 or more")
            with open(a.index_data, "rb") as f:
                idata = f.read()
            for bits in (int(x) for x in choices(a.index_sizes, ["16", "32"], "index size")):
                for o in choices(a.index_orders, ["be", "le"], "index byte order"):
                    idx = decode_indices(idata, int(a.index_offset, 0), a.index_count, bits, o)
                    if idx is None:
                        index_sets.append(("%d-bit %s (outside the data)" % (bits, o), []))
                    elif a.prim == "strip":
                        rs = 0xFFFF if bits == 16 else 0xFFFFFFFF
                        index_sets.append(("%d-bit %s strip, restart honoured" % (bits, o), strip_to_list(idx, rs)))
                        index_sets.append(("%d-bit %s strip, no restart" % (bits, o), strip_to_list(idx)))
                    else:
                        index_sets.append(("%d-bit %s" % (bits, o), idx[:len(idx) // 3 * 3]))
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        print("error:", exc)
        return 2
    rows = run_variants(data, offsets, types, orders, strides, index_sets)
    valid = [r for r in rows if r["valid"]]
    print("variants tried: %d   valid: %d   invalid: %d" % (len(rows), len(valid), len(rows) - len(valid)))
    print("rank  score  offset      type order stride  degen  ratio   spread  indices | first vertex | box size")
    for k, r in enumerate(valid[:a.top], start=1):
        box = " x ".join("%.6g" % (hi - lo) for lo, hi in r["bbox"])
        print("%4d  %5.3f  0x%-8X  %-4s %-5s %5d  %5.2f  %6.2f  %6.3f  %s | (%s) | %s" % (
            k, r["score"], r["offset"], r["type"], r["order"], r["stride"], r["degen"], r["ratio"], r["spread"],
            r["indices"], ", ".join("%.6g" % v for v in r["v0"]), box))
    if not valid:
        print("no valid variant: every combination reads outside the data, or gives NaN/Inf, or only degenerate triangles")
    elif len(valid) > 1:
        print("best against second: score %.3f against %.3f" % (valid[0]["score"], valid[1]["score"]))
    if a.json:
        keep = [dict(r, score=(r["score"] if r["valid"] else None)) for r in rows[:max(a.top, 50)]]
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(dict(tried=len(rows), valid=len(valid), rows=keep), f, indent=1, allow_nan=False)
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
