import unittest, copy, tempfile, json
from pathlib import Path
from radar import *
ROOT=Path(__file__).parent
class Tests(unittest.TestCase):
 def setUp(self):
  self.r=load(ROOT/'demo/training.reference.json'); self.c=load(ROOT/'demo/training.current.json')
 def statuses(self):return {g['id']:g['status'] for g in compare(self.r,self.c)['geometry']}
 def test_green(self):self.assertEqual(self.statuses()['North wall'],'verified')
 def test_yellow(self):self.assertEqual(self.statuses()['East gate'],'collision_only')
 def test_red(self):self.assertEqual(self.statuses()['Tower'],'missing')
 def test_blue(self):self.assertEqual(self.statuses()['House A'],'no_collision')
 def test_unknown(self):self.assertEqual(self.statuses()['Decoration'],'unknown')
 def test_incomplete(self):self.c['geometry_complete']=False;self.assertEqual(self.statuses()['Tower'],'unknown')
 def test_audio_masking(self):self.assertIn('possible_masking:music',compare(self.r,self.c)['audio_flags'])
 def test_audio_priority(self):self.assertIn('priority_difference',compare(self.r,self.c)['audio_flags'])
 def test_audio_duplicate(self):self.assertIn('extra_sfx',compare(self.r,self.c)['audio_flags'])
 def test_audio_incomplete(self):self.c['audio_complete']=False;self.assertFalse(compare(self.r,self.c)['audio_flags'])
 def test_mismatch(self):self.c['scene']='wrong';self.assertRaises(ValueError,compare,self.r,self.c)
 def test_duplicate(self):self.c['geometry']+=self.c['geometry'][:1];self.assertRaises(ValueError,compare,self.r,self.c)
 def test_position(self):self.c['geometry'][0]['x']=10;self.assertEqual(self.statuses()['North wall'],'position_mismatch')
 def test_same(self):self.c=dict(copy.deepcopy(self.r),source='current');self.assertFalse(compare(self.r,self.c)['audio_flags'])
 def test_nonoverlap(self):
  self.r['audio']=[];self.c['audio']=[dict(id='a',type='voice',start=0,end=.1,db=-10),dict(id='b',type='voice',start=.1,end=.2,db=-10)];self.assertEqual(compare(self.r,self.c)['audio'][0]['current']['voice']['count'],1)
 def test_exports(self):
  with tempfile.TemporaryDirectory() as tmp:
   export(compare(self.r,self.c),tmp)
   for f in ('index.html','geometry.svg','audio.svg','report.json','geometry.csv','audio_events.csv','audio_issues.csv'): self.assertTrue(Path(tmp,f).stat().st_size)
 def test_watch(self):
  with tempfile.TemporaryDirectory() as tmp:
   i=Path(tmp,'in');i.mkdir();o=Path(tmp,'out')
   for s,d in [('reference',self.r),('current',self.c)]:Path(i,f'level.{s}.json').write_text(json.dumps(d))
   watch(i,o,once=True);self.assertTrue(Path(o,'level','report.json').exists())
 def test_escape(self):
  self.r['scene']=self.c['scene']='<script>bad</script>'
  with tempfile.TemporaryDirectory() as tmp:
   export(compare(self.r,self.c),tmp);self.assertNotIn('<script>bad</script>',Path(tmp,'index.html').read_text())
if __name__=='__main__':unittest.main()
