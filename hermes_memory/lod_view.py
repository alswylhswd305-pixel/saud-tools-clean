# lod_view.py: simple relevance rule. Fact is NEAR (full text) if any keyword occurs in its detail text, else FAR (code line).
import sys
from tokcount import tok
import os
M=os.environ.get('SAUD_HERMES_MEMORY') or os.path.join(os.environ.get('SAUD_WORK_DIR') or os.path.expanduser('~'), 'hermes_notes', 'memory')
kws=[k.lower() for k in sys.argv[1:]]
codes=open(M+r'\ratchet_codes.txt',encoding='utf-8').read().splitlines()
det={l.split('|',1)[0]:l for l in open(M+r'\ratchet_detail.txt',encoding='utf-8').read().splitlines()}
cb=open(M+r'\ratchet_codebook.txt',encoding='utf-8').read()
out=[];near=[]
for c in codes:
    i=c.split('|',1)[0]
    if any(k in det[i].split('|')[1].lower() for k in kws): out.append(det[i]); near.append(i)
    else: out.append(c)
view='\n'.join(out)
alld='\n'.join(det.values())
print('keywords',kws,'| NEAR ids',near)
print('tokens: ALL detailed =',tok(alld),'| LOD view (codebook+view) =',tok(cb)+tok(view),'| codes only (+codebook) =',tok(cb)+tok('\n'.join(codes)))
for i in near: print('NEAR',det[i])

