"""SAUD Engine Diagnostics: mesh stretch check (a Geometry Radar check, Python 3.10+, no third-party modules).

Run it through the radar:
  py -3 radar.py mesh-check CURRENT_SCAN.json [--reference REFERENCE_SCAN.json] [--out reports/mesh_run]

Input: "scan" files, one row per draw of one captured frame, written by
  SAUD_Universal_Recomp/BCES00301/cl1/rdc/rdc_scan_worker.py (through rdc_run.py, from a RenderDoc capture).
  {"capture": text, "draws": [ {eid, num_indices, topology, vs, target, viewport [x,y,w,h],
      v0_hash  hash of the first vertex record the draw reads,
      v0       input attribute 0 of that vertex,
      in       {median_edge, max_edge, edge_ratio, bbox, ...}      object space, before the vertex shader
      out      {visible, long_tris, long_area_px, max_edge_px, ...} screen space, after the vertex shader
    }, ...]}
Any producer that writes the same rows can be checked (an RPCS3 capture, a decoded asset file).

Two modes.

1. One capture (no --reference). A draw gets one of:
     stretched_shared_source  long triangles on screen AND its first vertex record is the same as that of many
                              draws of other meshes: the draws read their vertices from one wrong place
     shared_source            same sign, but nothing long on screen in this frame
     large_on_screen          long triangles, own vertex data (sky, water, full-screen passes): information only
     ok
   "Many draws of other meshes" = at least `share_min` draws with at least `share_sizes` different index counts.

2. Reference + current (same scene; the reference is a build or emulator known to draw it correctly).
   Draws are paired in order by their index counts.  For each pair the FIRST stage that differs is named:
     input_differs     the vertex data handed to the shader differs (first vertex, bounding box or edge sizes)
                       -> look at vertex addresses, layout, stride, index data first
     output_stretched  same input, but the current build draws far more long-triangle area
                       -> look at bone indices, weights and transform matrices
     ok                same input, no extra stretch
     unpaired          no partner in the other capture
   A different pose or camera does not change the input stage, so animation alone is not reported.
"""
import csv
import difflib
import html
import json
import math
from pathlib import Path

SHARE_MIN = 8        # draws that share one first-vertex record ...
SHARE_SIZES = 3      # ... with at least this many different index counts
REL_TOL = 1e-4       # two input numbers are "the same" within this relative difference
AREA_FACTOR = 4.0    # output_stretched: current long area > AREA_FACTOR x reference + AREA_FLOOR x viewport
AREA_FLOOR = 0.01
STATUS_ORDER = ('stretched_shared_source', 'shared_source', 'input_differs', 'output_stretched', 'large_on_screen',
                'unpaired', 'ok')
COLORS = {'stretched_shared_source': '#ef4444', 'shared_source': '#f59e0b', 'input_differs': '#ef4444',
          'output_stretched': '#f59e0b', 'large_on_screen': '#3b82f6', 'unpaired': '#8593a4', 'ok': '#22c55e'}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def validate(scan):
    require(isinstance(scan, dict) and isinstance(scan.get('draws'), list), 'Scan must be an object with a draws list')
    require(len(scan['draws']) <= 200000, 'Too many draws')
    for r in scan['draws']:
        require(isinstance(r, dict) and type(r.get('eid')) is int, 'Every draw needs an integer eid')
    return scan


def load(path):
    p = Path(path)
    require(p.stat().st_size <= 256 * 1024 * 1024, 'Scan exceeds 256 MB')
    return validate(json.loads(p.read_text(encoding='utf-8-sig')))


def _vp_area(r):
    vp = r.get('viewport') or [0, 0, 0, 0]
    return float(vp[2]) * float(vp[3])


def _long_area(r):
    return float((r.get('out') or {}).get('long_area_px') or 0.0)


def _long_tris(r):
    return int((r.get('out') or {}).get('long_tris') or 0)


def shared_groups(draws, share_min=SHARE_MIN, share_sizes=SHARE_SIZES):
    """{v0_hash: [draw, ...]} for first-vertex records read by many draws of different sizes."""
    groups = {}
    for r in draws:
        h = r.get('v0_hash')
        if h:
            groups.setdefault(h, []).append(r)
    return {h: g for h, g in groups.items()
            if len(g) >= share_min and len({r.get('num_indices') for r in g}) >= share_sizes}


def check_single(scan, share_min=SHARE_MIN, share_sizes=SHARE_SIZES):
    """Mode 1.  Returns the report dict."""
    validate(scan)
    draws = [r for r in scan['draws'] if 'error' not in r]
    groups = shared_groups(draws, share_min, share_sizes)
    rows = []
    for r in draws:
        g = groups.get(r.get('v0_hash'))
        long_t = _long_tris(r)
        if g and long_t:
            status = 'stretched_shared_source'
        elif g:
            status = 'shared_source'
        elif long_t:
            status = 'large_on_screen'
        else:
            status = 'ok'
        area = _vp_area(r)
        rows.append(dict(eid=r['eid'], status=status, num_indices=r.get('num_indices'), target=r.get('target'),
                         v0=r.get('v0'), v0_hash=r.get('v0_hash'), shared_with=len(g) if g else 0,
                         long_tris=long_t, long_area_pct=round(100.0 * _long_area(r) / area, 2) if area else 0.0,
                         max_edge_px=round(float((r.get('out') or {}).get('max_edge_px') or 0.0), 1)))
    counts = {}
    for row in rows:
        counts[row['status']] = counts.get(row['status'], 0) + 1
    bad = [row for row in rows if row['status'] == 'stretched_shared_source']
    return dict(version='1.0', mode='single', capture=scan.get('capture'), draws=len(scan['draws']),
                scan_errors=len(scan['draws']) - len(draws), counts=counts, rows=rows,
                shared_groups=[dict(v0_hash=h, draws=len(g), index_counts=len({r.get('num_indices') for r in g}),
                                    vertex_shaders=len({r.get('vs') for r in g}), v0=g[0].get('v0'))
                               for h, g in sorted(groups.items(), key=lambda kv: -len(kv[1]))],
                stretched_area_pct=round(sum(row['long_area_pct'] for row in bad), 1),
                verdict='stretched' if bad else 'suspicious' if groups else 'clean',
                notes=['A shared first vertex means draws of different meshes read their vertices from one place.',
                       'large_on_screen draws have their own vertex data (sky, water, full-screen passes).',
                       'One frame only: objects outside this frame are not checked.'])


def _close(a, b, tol=REL_TOL):
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_close(x, y, tol) for x, y in zip(a, b))
    try:
        a, b = float(a), float(b)
    except (TypeError, ValueError):
        return a == b
    if not (math.isfinite(a) and math.isfinite(b)):
        return a == b or (math.isnan(a) and math.isnan(b))
    return abs(a - b) <= tol * max(1.0, abs(a), abs(b))


def input_difference(ref, cur):
    """Name of the first input-stage field that differs between two paired draws, or None."""
    if not _close(ref.get('v0'), cur.get('v0')):
        return 'v0'
    a, b = ref.get('in') or {}, cur.get('in') or {}
    for f in ('bbox', 'median_edge', 'max_edge'):
        if not _close(a.get(f), b.get(f)):
            return 'in.' + f
    return None


def pair_draws(ref_draws, cur_draws):
    """Pairs (ref index or None, cur index or None), aligned in order by (index count, topology)."""
    key = lambda r: (r.get('num_indices'), r.get('topology'))
    sm = difflib.SequenceMatcher(None, [key(r) for r in ref_draws], [key(r) for r in cur_draws], autojunk=False)
    pairs = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == 'equal':
            pairs.extend((i1 + k, j1 + k) for k in range(i2 - i1))
        else:
            pairs.extend((i, None) for i in range(i1, i2))
            pairs.extend((None, j) for j in range(j1, j2))
    return pairs


def check_pair(reference, current):
    """Mode 2.  Returns the report dict."""
    validate(reference)
    validate(current)
    rd = [r for r in reference['draws'] if 'error' not in r]
    cd = [r for r in current['draws'] if 'error' not in r]
    rows = []
    for i, j in pair_draws(rd, cd):
        r = rd[i] if i is not None else None
        c = cd[j] if j is not None else None
        o = c or r
        row = dict(eid=c['eid'] if c else None, ref_eid=r['eid'] if r else None, num_indices=o.get('num_indices'),
                   status='unpaired', first_difference=None, expected=None, actual=None,
                   long_area_pct=0.0, ref_long_area_pct=0.0)
        if r and c:
            area = _vp_area(c) or _vp_area(r)
            row['long_area_pct'] = round(100.0 * _long_area(c) / area, 2) if area else 0.0
            row['ref_long_area_pct'] = round(100.0 * _long_area(r) / area, 2) if area else 0.0
            diff = input_difference(r, c)
            if diff:
                row['status'] = 'input_differs'
                row['first_difference'] = 'input: ' + diff
                src = (lambda d: d.get('v0')) if diff == 'v0' else (lambda d: (d.get('in') or {}).get(diff[3:]))
                row['expected'], row['actual'] = src(r), src(c)
            elif _long_area(c) > AREA_FACTOR * _long_area(r) + AREA_FLOOR * area:
                row['status'] = 'output_stretched'
                row['first_difference'] = 'vertex shader output: long-triangle area'
                row['expected'], row['actual'] = row['ref_long_area_pct'], row['long_area_pct']
            else:
                row['status'] = 'ok'
        rows.append(row)
    counts = {}
    for row in rows:
        counts[row['status']] = counts.get(row['status'], 0) + 1
    bad = counts.get('input_differs', 0) + counts.get('output_stretched', 0)
    return dict(version='1.0', mode='pair', reference=reference.get('capture'), capture=current.get('capture'),
                draws=len(current['draws']), reference_draws=len(reference['draws']), counts=counts, rows=rows,
                verdict='differs' if bad else 'same',
                notes=['Draws are paired in order by index count; unpaired draws exist in one capture only.',
                       'input_differs: look at vertex addresses, layout, stride and index data first.',
                       'output_stretched: same input, so look at bone indices, weights and matrices.',
                       'The two captures need the same scene; a different pose or camera does not change the input stage.'])


def esc(x):
    return html.escape(str(x), quote=True)


def export(report, out):
    """Write mesh_report.json, mesh_check.csv and index.html into a NEW or empty folder (never overwrites)."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    names = ('mesh_report.json', 'mesh_check.csv', 'index.html')
    require(not any((out / n).exists() for n in names), f'{out} already holds a mesh report; choose a new --out')
    (out / 'mesh_report.json').write_text(json.dumps(report, indent=1, allow_nan=True), encoding='utf-8')
    cols = (['eid', 'status', 'num_indices', 'shared_with', 'long_tris', 'long_area_pct', 'max_edge_px', 'v0_hash']
            if report['mode'] == 'single' else
            ['eid', 'ref_eid', 'status', 'num_indices', 'first_difference', 'expected', 'actual', 'long_area_pct',
             'ref_long_area_pct'])
    with (out / 'mesh_check.csv').open('x', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction='ignore')
        w.writeheader()
        w.writerows(report['rows'])
    rank = {s: k for k, s in enumerate(STATUS_ORDER)}
    worst = sorted(report['rows'], key=lambda r: (rank.get(r['status'], 99), -float(r.get('long_area_pct') or 0)))[:200]
    counts = ''.join(f'<span style="color:{COLORS.get(s, "#fff")}">&#9679;</span> {esc(s.replace("_", " "))} '
                     f'({report["counts"][s]}) &nbsp; ' for s in STATUS_ORDER if s in report['counts'])
    head = ''.join(f'<th>{esc(c)}</th>' for c in cols)
    body = ''.join('<tr>' + ''.join(
        f'<td style="color:{COLORS.get(r["status"], "#fff")}">{esc(r.get(c))}</td>' if c == 'status'
        else f'<td>{esc(r.get(c))}</td>' for c in cols) + '</tr>' for r in worst)
    groups = ''
    if report['mode'] == 'single' and report['shared_groups']:
        groups = '<section><h2>Shared vertex sources</h2><table><tr><th>first vertex hash</th><th>draws</th>' \
                 '<th>different index counts</th><th>vertex shaders</th><th>first vertex (attribute 0)</th></tr>' + \
                 ''.join(f'<tr><td>{esc(g["v0_hash"])}</td><td>{g["draws"]}</td><td>{g["index_counts"]}</td>'
                         f'<td>{g["vertex_shaders"]}</td><td>{esc(g["v0"])}</td></tr>'
                         for g in report['shared_groups'][:20]) + '</table></section>'
    doc = f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SAUD Diagnostics - mesh check</title><style>body{{margin:0;background:#0b1420;color:#e7edf5;font:15px system-ui}}main{{max-width:1100px;margin:auto;padding:24px}}header,section{{background:#162435;border:1px solid #304257;border-radius:12px;padding:20px;margin:0 0 16px}}h1,h2{{margin:0 0 12px}}small,p{{color:#adbdce}}td,th{{padding:6px 9px;text-align:left;border-bottom:1px solid #34465b;font-size:13px}}table{{width:100%;border-collapse:collapse}}a{{color:#8acfff}}</style><main><header><small>CAPTURE ANALYSIS | mesh check v1.0 | mode: {esc(report["mode"])}</small><h1>SAUD Engine Diagnostics - mesh stretch check</h1><p>Capture: {esc(report.get("capture"))}</p>{"<p>Reference: " + esc(report.get("reference")) + "</p>" if report["mode"] == "pair" else ""}<p>{report["draws"]} draws | verdict: <b>{esc(report["verdict"])}</b></p><p>{counts}</p><a href="mesh_report.json">JSON report</a> &middot; <a href="mesh_check.csv">CSV (all draws)</a></header>{groups}<section><h2>Draws (worst first, at most 200)</h2><table><tr>{head}</tr>{body}</table></section><section><h2>Evidence limits</h2>{"".join("<p>" + esc(n) + "</p>" for n in report["notes"])}</section></main></html>'''
    (out / 'index.html').write_text(doc, encoding='utf-8')


def run(current, reference=None, out='reports/mesh_check'):
    """Entry point used by radar.py mesh-check.  Returns the report."""
    cur = load(current)
    report = check_pair(load(reference), cur) if reference else check_single(cur)
    export(report, out)
    return report
