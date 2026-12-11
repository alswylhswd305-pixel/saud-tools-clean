"""Tests of mesh_check.py (the Geometry Radar mesh stretch check).  Made-up scans only; no game file is read.
The export test writes ONE new folder test_out/mesh_check_<time>_<pid>/ and leaves it there (zero-deletion rule)."""
import copy, os, subprocess, sys, time, unittest
from pathlib import Path
import mesh_check as m

ROOT = Path(__file__).parent
VP = [0, 0, 960, 704]


def draw(eid, n, v0, h, long_tris=0, long_area=0.0, bbox=None, med=10.0, mx=20.0, vs='1'):
    return dict(eid=eid, num_indices=n, topology='TriangleList', vs=vs, target='7', viewport=VP, v0_hash=h, v0=v0,
                **{'in': dict(median_edge=med, max_edge=mx, edge_ratio=mx / med, bbox=bbox or [[0, 1], [0, 1], [0, 1]]),
                   'out': dict(visible=n // 3, long_tris=long_tris, long_area_px=long_area, max_edge_px=300.0 if long_tris else 20.0)})


def good_scan():
    """12 meshes with their own vertices; one sky draw that is large on screen; one mesh drawn 9 times (instances)."""
    d = [draw(100 + i, 30 + 3 * i, [float(i), 1.0, 2.0, 1.0], 'own%02d' % i) for i in range(12)]
    d.append(draw(200, 768, [0.0, 9.0, 0.0, 1.0], 'sky', long_tris=29, long_area=0.73 * 960 * 704))
    d += [draw(300 + i, 96, [5.0, 5.0, 5.0, 1.0], 'crate') for i in range(9)]
    return dict(capture='good.rdc', draws=d)


def broken_scan():
    """The same frame when every mesh reads its vertices from one wrong place (the 0x1738 bug)."""
    s = good_scan()
    for r in s['draws']:
        if r['v0_hash'] != 'sky':
            r['v0_hash'] = 'wrong'; r['v0'] = [4.0, 8140.0, 0.0, 111.0]; r['in']['bbox'] = [[0, 17392], [0, 8140], [0, 17328]]
    for r in s['draws'][:3]:
        r['out']['long_tris'] = 4; r['out']['long_area_px'] = 0.1 * 960 * 704
    s['capture'] = 'broken.rdc'
    return s


class Tests(unittest.TestCase):
    def test_single_clean(self):
        r = m.check_single(good_scan())
        self.assertEqual(r['verdict'], 'clean')
        self.assertEqual(r['counts'], {'ok': 21, 'large_on_screen': 1})      # 9 instances of one mesh are not a group
        self.assertEqual(r['shared_groups'], [])

    def test_single_stretched(self):
        r = m.check_single(broken_scan())
        self.assertEqual(r['verdict'], 'stretched')
        self.assertEqual(r['counts'], {'stretched_shared_source': 3, 'shared_source': 18, 'large_on_screen': 1})
        self.assertEqual(len(r['shared_groups']), 1)
        g = r['shared_groups'][0]
        self.assertEqual((g['draws'], g['index_counts'], g['v0']), (21, 13, [4.0, 8140.0, 0.0, 111.0]))
        self.assertAlmostEqual(r['stretched_area_pct'], 30.0, places=3)

    def test_single_suspicious(self):
        s = broken_scan()
        for r in s['draws']:
            if r['v0_hash'] == 'wrong':
                r['out']['long_tris'] = 0; r['out']['long_area_px'] = 0.0
        self.assertEqual(m.check_single(s)['verdict'], 'suspicious')        # shared source, nothing long this frame

    def test_share_thresholds(self):
        s = dict(capture='x', draws=[draw(i, 30 + 3 * (i % 2), [1.0, 1.0, 1.0, 1.0], 'two_sizes') for i in range(20)])
        self.assertEqual(m.check_single(s)['verdict'], 'clean')             # 2 index counts < SHARE_SIZES
        s = dict(capture='x', draws=[draw(i, 30 + 3 * i, [1.0, 1.0, 1.0, 1.0], 'few') for i in range(7)])
        self.assertEqual(m.check_single(s)['verdict'], 'clean')             # 7 draws < SHARE_MIN

    def test_pair_input_differs(self):
        r = m.check_pair(good_scan(), broken_scan())
        self.assertEqual(r['verdict'], 'differs')
        self.assertEqual(r['counts'], {'input_differs': 21, 'ok': 1})       # only the sky draw has the same input
        row = r['rows'][0]
        self.assertEqual((row['first_difference'], row['expected'], row['actual']),
                         ('input: v0', [0.0, 1.0, 2.0, 1.0], [4.0, 8140.0, 0.0, 111.0]))
        self.assertEqual((row['ref_eid'], row['eid']), (100, 100))

    def test_pair_same(self):
        r = m.check_pair(good_scan(), good_scan())
        self.assertEqual((r['verdict'], r['counts']), ('same', {'ok': 22}))

    def test_pair_output_stretched(self):
        cur = good_scan()
        cur['draws'][4]['out'].update(long_tris=6, long_area_px=0.2 * 960 * 704)   # same input, stretched on screen
        r = m.check_pair(good_scan(), cur)
        self.assertEqual(r['counts'], {'ok': 21, 'output_stretched': 1})
        row = [x for x in r['rows'] if x['status'] == 'output_stretched'][0]
        self.assertEqual(row['eid'], 104)
        self.assertEqual(row['first_difference'], 'vertex shader output: long-triangle area')

    def test_pair_pose_change_is_not_a_bug(self):
        cur = good_scan()
        for d in cur['draws']:
            d['out']['max_edge_px'] = 25.0                                  # other camera/pose: output numbers move a little
        self.assertEqual(m.check_pair(good_scan(), cur)['verdict'], 'same')

    def test_pair_bbox_difference(self):
        cur = good_scan()
        cur['draws'][2]['in']['bbox'] = [[0, 1], [0, 1], [0, 400]]          # same first vertex, other vertices wrong
        row = m.check_pair(good_scan(), cur)['rows'][2]
        self.assertEqual((row['status'], row['first_difference']), ('input_differs', 'input: in.bbox'))

    def test_pair_extra_draw(self):
        cur = good_scan()
        cur['draws'].insert(5, draw(999, 7777, [9.0, 9.0, 9.0, 1.0], 'extra'))
        r = m.check_pair(good_scan(), cur)
        self.assertEqual(r['counts'], {'ok': 22, 'unpaired': 1})            # pairing recovers after the extra draw
        self.assertEqual([x['eid'] for x in r['rows'] if x['status'] == 'unpaired'], [999])

    def test_scan_errors_and_validation(self):
        s = good_scan(); s['draws'].append(dict(eid=5, error='boom'))
        self.assertEqual(m.check_single(s)['scan_errors'], 1)
        self.assertRaises(ValueError, m.validate, dict(draws='no'))
        self.assertRaises(ValueError, m.validate, dict(draws=[dict(eid='1')]))

    def test_close(self):
        self.assertTrue(m._close([1.0, 2.0], [1.0, 2.00001]))
        self.assertFalse(m._close([1.0, 2.0], [1.0, 2.1]))
        self.assertFalse(m._close([1.0], [1.0, 2.0]))
        self.assertTrue(m._close(None, None)); self.assertFalse(m._close(None, 1.0))
        self.assertTrue(m._close(float('nan'), float('nan')))

    def test_export_and_command_line(self):
        out = ROOT / 'test_out' / ('mesh_check_%s_%d' % (time.strftime('%Y%m%d_%H%M%S'), os.getpid()))
        (out / 'in').mkdir(parents=True)
        import json
        (out / 'in' / 'good.json').write_text(json.dumps(good_scan()), encoding='utf-8')
        (out / 'in' / 'broken.json').write_text(json.dumps(broken_scan()), encoding='utf-8')
        m.run(out / 'in' / 'broken.json', None, out / 'single')
        for f in ('mesh_report.json', 'mesh_check.csv', 'index.html'):
            self.assertTrue((out / 'single' / f).stat().st_size)
        page = (out / 'single' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('stretched shared source', page); self.assertIn('8140.0', page)
        self.assertRaises(ValueError, m.run, out / 'in' / 'broken.json', None, out / 'single')   # never overwrites
        # through the radar's own command line
        p = subprocess.run([sys.executable, str(ROOT / 'radar.py'), 'mesh-check', str(out / 'in' / 'broken.json'),
                            '--reference', str(out / 'in' / 'good.json'), '--out', str(out / 'pair')],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('mesh-check verdict: differs', p.stdout)
        self.assertIn('input_differs=21', p.stdout)
        rep = json.loads((out / 'pair' / 'mesh_report.json').read_text(encoding='utf-8'))
        self.assertEqual(rep['mode'], 'pair')
        p = subprocess.run([sys.executable, str(ROOT / 'radar.py'), 'mesh-check', str(out / 'in' / 'missing.json')],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)                                   # a missing file is an error, not a crash

    def test_escape(self):
        s = good_scan(); s['capture'] = '<script>bad</script>'
        out = ROOT / 'test_out' / ('mesh_escape_%s_%d' % (time.strftime('%Y%m%d_%H%M%S'), os.getpid()))
        m.export(m.check_single(s), out)
        self.assertNotIn('<script>bad</script>', (out / 'index.html').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
