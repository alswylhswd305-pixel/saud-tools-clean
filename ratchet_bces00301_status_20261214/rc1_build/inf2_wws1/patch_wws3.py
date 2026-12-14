import re,sys
p=sys.argv[1]
s=open(p,encoding='utf-8').read()
fix={205:(0x0095A480,0x8270,0x3420),206:(0x0095D900,0x4DF0,0xE90),212:(0x00982B00,0x5AA8,0x1C30),214:(0x00986080,0x565C,0x1850),218:(0x0098EB00,0x596C,0x1EA0)}
helper='''
/* [salem-wws3] 2026-12-07: five job modules were registered with a span larger than the module the game
 * actually loads (lift_jobmods.py took the header footprint, not the loaded size), so the verified-region
 * byte compare also covered LS that the game fills with job DATA -> "REJECTED (bytes differ)" on every
 * load and the job ran in the SPU interpreter. Measured: the game GETs 0x0095A480 size 0x3420 (geo4 log);
 * spans below are the module sizes the game registers (0x3420/0xE90/0x1C30/0x1850/0x1EA0), cross-checked
 * against undecuple/qwarks-awakening data/titles/qfb_spu_jobs.json (data only, no code adopted).
 * SAUD_JOBMOD_SIZEFIX_OFF=1 restores the old spans (A/B on the same exe). */
static uint32_t salem_wws3_size(uint32_t old_v, uint32_t new_v)
{
    static int off = -1;
    if (off < 0) { const char* e = getenv("SAUD_JOBMOD_SIZEFIX_OFF"); off = (e && e[0] == '1') ? 1 : 0;
                   fprintf(stderr, "[salem-wws3] jobmod loaded-size fix %s (205/206/212/214/218)\\n", off ? "OFF" : "ON"); }
    return off ? old_v : new_v;
}
'''
if 'salem_wws3_size' in s: sys.exit('already patched')
s=s.replace('#include "spu_overlay_residency.h"\n','#include "spu_overlay_residency.h"\n#include <stdlib.h>\n'+helper,1)
n=0
for img,(ea,old,new) in fix.items():
    a='{ static const spu_overlay_code_segment seg = {0x4030u, sizeof code_%d, code_%d};'%(img,img)
    b='{ const spu_overlay_code_segment seg = {0x4030u, salem_wws3_size((uint32_t)sizeof code_%d, 0x%Xu - 0x30u), code_%d};'%(img,new,img)
    assert s.count(a)==1,img; s=s.replace(a,b); n+=1
    a='spu_overlay_register_verified_region(0x%08Xu, 0x4000u, 0x%Xu, %d, &seg, 1)'%(ea,old,img)
    b='spu_overlay_register_verified_region(0x%08Xu, 0x4000u, salem_wws3_size(0x%Xu, 0x%Xu), %d, &seg, 1)'%(ea,old,new,img)
    assert s.count(a)==1,(img,a); s=s.replace(a,b); n+=1
open(p,'w',encoding='utf-8',newline='\n').write(s)
print('patched',n)
