# build_memory.py - deterministic builder for Hermes external memory (own code, stdlib only).
# Reads Ratchet session content read-only, writes: ratchet_codes.txt (FAR), ratchet_detail.txt (NEAR),
# ratchet_codebook.txt (legend), ratchet_plain_index.log (plain-text indexed log, for comparison).
import json, os, re, collections, datetime
V5=os.environ.get('SAUD_TRIAL_DIR') or os.path.join(os.environ.get('SAUD_WORK_DIR') or os.path.expanduser('~'))
V5=os.path.join(V5, 'v5_hermes')
SES=V5+r'\sessions\20261209_232622_BCES00301'
OUT=os.environ.get('SAUD_HERMES_MEMORY') or os.path.join(os.environ.get('SAUD_WORK_DIR') or os.path.expanduser('~'), 'hermes_notes', 'memory')
KW=datetime.timezone(datetime.timedelta(hours=3))
facts=[]   # dict: state,result,scene,src,v,p,date,text,source
srcs={}    # evidence string -> S id
def sid(s):
    if s not in srcs: srcs[s]='S%03d'%len(srcs)
    return srcs[s]
sky=json.load(open(V5+r'\sky.json',encoding='utf-8'))
LAY={'audio-hle':11,'spu-sync':12,'audio-device':13,'cpu':14,'spu-recomp':15,'tooling':16,'spu-audio':17,'file':18,'render-fp':19,'render-vs':20,'reference':21,'render-depth':22}
STATE={'fact':1,'hypothesis':2,'fix':3}
RES={'open':0,'proven':1,'disproven':2,'dead':3,'supported':4}
PROB={'':0,'audio':1,'perf':2,'spu_wait':3,'water':4}
def kd(iso):
    d=datetime.datetime.fromisoformat(iso).astimezone(KW); return d
for k,s in sky['stars'].items():
    ev='; '.join(s.get('evidence') or []) or 'sky.json star '+k+' (no evidence recorded)'
    facts.append(dict(state=STATE[s['kind']],result=RES[s['status']],scene=LAY[s['layer']],src=sid(ev),v='',p=PROB[s['problem']],
        date=kd(s['created']),text='[%s] %s'%(k,s['text']),source='sky.json stars.%s; evidence: %s; failures=%s; fix_type=%s'%(k,ev,s.get('failures'),s.get('fix_type') or '-')))
sess_date=datetime.datetime(2026,12,9,23,26,tzinfo=KW)
j=json.load(open(SES+r'\summary.json',encoding='utf-8'))
def M(scene,name,val,unit,result=5,src='summary.json'):
    facts.append(dict(state=1,result=result,scene=scene,src=sid(src),v=val,p=0,date=sess_date,text='%s = %s %s'%(name,val,unit),source=src+' '+name))
METR=[]
def metric(scene,name,val,mult,unit):
    METR.append((scene,name,unit,mult))
    M(scene,name,int(round(val*mult)),unit if mult==1 else '(stored x%s; real=%s %s)'%(mult,val,unit))
f=j['fps']
metric(41,'fps_avg',f['avg_fps'],100,'fps'); metric(42,'fps_min',f['min_fps'],100,'fps'); metric(43,'fps_p5',f['p5_fps'],100,'fps')
metric(44,'fps_max',f['max_fps'],100,'fps'); metric(45,'avg_frame_ms',f['avg_frame_ms'],100,'ms'); metric(46,'fps_samples',f['samples'],1,'samples')
metric(47,'gpu_busy_avg_ms_per_s',j['gpu_busy_ms_per_s']['avg'],10,'ms/s'); metric(48,'wall_seconds',j['wall_s'],10,'s')
metric(49,'first_window_s',j['first_window_s'],10,'s'); metric(50,'first_frames_s',j['first_frames_s'],10,'s')
metric(51,'exit_code',j['exit_code'],1,'code'); metric(52,'log_lines',j['log_lines'],1,'lines'); metric(53,'hang_or_freeze_events',len(j['hang_or_freeze']),1,'events')
metric(54,'error_kinds',j['error_kinds'],1,'kinds'); metric(55,'flips_rendered_first',j['flips_rendered_last'][0],1,'flips'); metric(56,'configured_secs',j['secs'],1,'s')
EVK={'start':61,'tool':62,'error-line':63,'window':64,'fps':65,'close':66,'closed':67}
for i,l in enumerate(open(SES+r'\timeline.jsonl',encoding='utf-8')):
    if not l.strip(): continue
    e=json.loads(l)
    facts.append(dict(state=1,result=6,scene=EVK[e['kind']],src=sid('timeline.jsonl line %d'%(i+1)),v=int(round(e['t']*10)),p=0,date=sess_date,text='t=%s s kind=%s: %s'%(e['t'],e['kind'],e['text']),source='sessions/20261209_232622_BCES00301/timeline.jsonl line %d'%(i+1)))
pr=json.load(open(SES+r'\presses.json',encoding='utf-8'))['presses']
cnt=collections.Counter(p['button'] for p in pr)
for sc,b in ((71,'START'),(72,'CROSS')):
    ts=[p['t'] for p in pr if p['button']==b]
    facts.append(dict(state=1,result=5,scene=sc,src=sid('presses.json'),v=cnt[b],p=0,date=sess_date,text='button %s pressed %d times by the static pad file (t=%s)'%(b,cnt[b],ts),source='sessions/20261209_232622_BCES00301/presses.json'))
MK={}
for n,(name,c) in enumerate(j['log_markers_top']):
    sc=81+n; MK[sc]=name
    facts.append(dict(state=1,result=5,scene=sc,src=sid('game.log marker counts (summary.json log_markers_top)'),v=c,p=0,date=sess_date,text='game.log has %d lines tagged [%s]'%(c,name),source='sessions/20261209_232622_BCES00301/game.log (1663258 bytes, 18583 lines); count from summary.json log_markers_top'))
calls=collections.OrderedDict()
for l in open(V5+r'\hermes_tool_calls.tsv',encoding='utf-8'):
    parts=l.rstrip('\n').split('\t')
    if len(parts)<3: continue
    try: a=json.loads(parts[2])
    except Exception: a={}
    key=(parts[1],a.get('path') or a.get('pattern') or parts[2][:80])
    calls.setdefault(key,[]).append((a.get('offset'),a.get('limit')))
TC={}
for n,((tool,path),lst) in enumerate(calls.items()):
    sc=101+n; TC[sc]=(tool,path)
    offs=', '.join('%s+%s'%(o if o is not None else 0,l if l is not None else 'all') for o,l in lst)
    facts.append(dict(state=1,result=5,scene=sc,src=sid('hermes_tool_calls.tsv'),v=len(lst),p=0,date=sess_date,text='Hermes try-1 called %s on %s %d time(s) (offset+limit: %s)'%(tool,path,len(lst),offs),source='hermes_tool_calls.tsv (try 1, 66 rows)'))
facts.sort(key=lambda x:x['date'])
def clean(s): return re.sub(r'\s+',' ',str(s)).replace('|','/')
codes=[];detail=[];plain=[]
for n,f in enumerate(facts,1):
    i='%06d'%n; d=f['date'].strftime('%m%d-%H%M'); full=f['date'].strftime('%Y-%m-%d %H:%M')
    codes.append('%s|%s|%d|%d|%d|%s|%s|%d'%(i,d,f['state'],f['result'],f['scene'],f['src'],f['v'],f['p']))
    detail.append('%s|%s|%s'%(i,clean(f['text']),clean(f['source'])))
    plain.append('%s | %s | source=%s | %s'%(i,full,clean(f['source']),clean(f['text'])))
cb=['# RATCHET MEMORY CODEBOOK (legend). Codes file line: ID|date|state|result|scene|src|v|p',
'# ID=6 digits | date=MMDD-HHMM UTC+03:00 2026 | state | result | scene | src=source ref id (table below) | v=numeric value (unit by scene, empty if none) | p=problem',
'# HOW TO USE: read this codebook once, then search ratchet_codes.txt. To get the full text of a fact (NEAR), search ratchet_detail.txt for its ID at line start, e.g. pattern ^000045\\|',
'# Only expand facts that are relevant to the question; leave the rest as codes.',
'STATE: 1=fact 2=hypothesis 3=fix','RESULT: 0=open 1=proven 2=disproven 3=dead 4=supported 5=measured(value in v) 6=event(time in v, x10 s)',
'PROBLEM p: 0=none 1=audio(no sound) 2=perf 3=spu_wait 4=water']
cb.append('SCENE (layers of star facts): '+', '.join('%s=%d'%(k,v) for k,v in LAY.items()))
cb.append('SCENE (session metrics, v unit): '+', '.join('%d=%s (%s%s)'%(sc,nm,u,'' if m==1 else ' x%s'%m) for sc,nm,u,m in METR))
cb.append('SCENE (timeline events, v=t x10 s): '+', '.join('%d=%s'%(v,k) for k,v in EVK.items()))
cb.append('SCENE 71=START presses (v=count), 72=CROSS presses (v=count) by the static pad file')
cb.append('SCENE (game.log markers, v=line count): '+', '.join('%d=[%s]'%(k,v) for k,v in MK.items()))
cb.append('SCENE (Hermes try-1 tool calls, v=number of calls): '+', '.join('%d=%s %s'%(k,t,os.path.basename(str(p))) for k,(t,p) in TC.items()))
cb.append('SRC ids: '+' ; '.join('%s=%s'%(v,clean(k)) for k,v in srcs.items()))
cb.append('S000-style note: sky.json star facts carry the original star id in the detail text, e.g. [f69].')
cb.append('LOSSY: failures count, links between stars, exact wording of long texts and per-item numbers inside text are only in the detail file.')
os.makedirs(OUT,exist_ok=True)
def w(n,l): open(os.path.join(OUT,n),'w',encoding='utf-8',newline='\n').write('\n'.join(l)+'\n')
w('ratchet_codes.txt',codes); w('ratchet_detail.txt',detail); w('ratchet_codebook.txt',cb); w('ratchet_plain_index.log',plain)
srcb=sum(os.path.getsize(p) for p in [V5+r'\sky.json',SES+r'\summary.json',SES+r'\summary.md',SES+r'\timeline.jsonl',SES+r'\presses.json',V5+r'\hermes_tool_calls.tsv'])
print('facts',len(facts),'source_bytes(6 files)',srcb,'game.log',os.path.getsize(SES+r'\game.log'))
for n in ('ratchet_codes.txt','ratchet_detail.txt','ratchet_codebook.txt','ratchet_plain_index.log'): print(n,os.path.getsize(os.path.join(OUT,n)))
