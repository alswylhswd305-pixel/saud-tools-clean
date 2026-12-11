"""SAUD Engine Diagnostics: read-only capture comparison, Python 3.10+."""
import argparse, collections, csv, hashlib, html, json, math, os, re, sys, time
from pathlib import Path
from datetime import datetime, timezone

KINDS=('voice','music','sfx')
COLORS={'verified':'#22c55e','collision_only':'#eab308','missing':'#ef4444','missing_render':'#ef4444','no_collision':'#3b82f6','render_match':'#8cb4a5','unknown':'#8593a4','extra':'#b28af4','position_mismatch':'#f59e0b'}
AUDIO_COLORS=dict(zip(KINDS,('#38bdf8','#a78bfa','#f59e0b')))
ADVICE={'missing_voice':'Check voice event dispatch, lifetime and channel allocation.','extra_voice':'Check duplicate voice dispatch and stop calls.','extra_music':'Check duplicate music tracks and transitions.','extra_sfx':'Check repeated SFX dispatch and voice pool limits.','possible_masking':'Inspect mixer bus gains, voice ducking and channel routing.','priority_difference':'Compare priority mapping for matched voice events.','missing_music':'Check music event dispatch and lifetime.','missing_sfx':'Check SFX dispatch and lifetime.'}

def require(ok,msg):
    if not ok: raise ValueError(msg)
def number(v): return type(v) in (int,float) and math.isfinite(v)
def boolean(v): return v is None or type(v) is bool
def validate(d):
    require(isinstance(d,dict),'Capture must be an object')
    for k in ('scene','coordinate_space','time_origin','level_basis','priority_basis'):
        require(isinstance(d.get(k),str) and d[k].strip(),f'Missing {k}')
    require(d.get('source') in ('reference','current'),'source must be reference or current')
    require(type(d.get('demo')) is bool,'demo must be boolean')
    for k in ('geometry_complete','audio_complete'): require(type(d.get(k)) is bool,f'{k} must be boolean')
    require(number(d.get('duration')) and 0<d['duration']<=3600,'duration must be 0–3600 seconds')
    for key in ('geometry','audio'):
        arr=d.get(key); require(isinstance(arr,list) and len(arr)<=100000,f'Invalid {key} list'); seen=set()
        for o in arr:
            require(isinstance(o,dict) and isinstance(o.get('id'),str) and o['id'].strip() and o['id'] not in seen,f'Invalid/duplicate {key} ID'); seen.add(o['id'])
            if key=='geometry':
                require(all(number(o.get(k)) and abs(o[k])<=1e9 for k in ('x','z','w','d')) and o['w']>0 and o['d']>0,'Invalid world bounds')
                require(all(k in o and boolean(o[k]) for k in ('rendered','collision')),'Render/collision must be true, false or null')
            else:
                require(o.get('type') in KINDS,'Unknown audio type')
                require(all(number(o.get(k)) for k in ('start','end','db')) and 0<=o['start']<o['end']<=d['duration'] and -160<=o['db']<=24,'Invalid audio interval/level')
                require(o.get('priority') is None or number(o['priority']),'Invalid priority')
    return d

def load(p):
    p=Path(p); require(p.stat().st_size<=64*1024*1024,'Capture exceeds 64 MB'); return validate(json.loads(p.read_text(encoding='utf-8-sig')))
def compare(r,c,tolerance=.25,step=.25):
    validate(r); validate(c)
    require(r['source']=='reference' and c['source']=='current','Wrong source order')
    for k in ('scene','coordinate_space','time_origin','level_basis','priority_basis','demo'):
        require(r[k]==c[k],f'Capture mismatch: {k}')
    require(number(tolerance) and tolerance>=0,'Invalid tolerance'); require(number(step) and .05<=step<=10,'Invalid audio step')
    a={x['id']:x for x in r['geometry']}; b={x['id']:x for x in c['geometry']}; geo=[]
    for k in sorted(a.keys()|b.keys()):
        x,y=a.get(k),b.get(k); o=x or y; status='unknown'
        if x is None: status='extra' if r['geometry_complete'] else 'unknown'
        elif y is None: status='missing' if c['geometry_complete'] and (x['rendered'] is True or x['collision'] is True) else 'unknown'
        elif max(abs(x[f]-y[f]) for f in ('x','z','w','d'))>tolerance: status='position_mismatch'
        elif x['rendered'] is True:
            # [saud-renderonly] 2026-12-05 (Claude): with collision unknown (null) the original code returned 'unknown'
            # (gray) even for a confirmed render difference, which contradicts the README colour rules (red = confirmed
            # missing render; muted green = visual match without verified collision) and turns a render-only capture
            # (no collision data yet, e.g. the SW3Z cull adapter) all gray. SAUD_RADAR_STRICT_COLLISION=1 restores v1.0.
            ro=os.environ.get('SAUD_RADAR_STRICT_COLLISION','0') in ('','0')
            if y['rendered'] is False: status='collision_only' if y['collision'] is True else 'missing_render' if y['collision'] is False or (ro and y['collision'] is None) else 'unknown'
            elif y['rendered'] is True:
                if x['collision'] is True: status='verified' if y['collision'] is True else 'no_collision' if y['collision'] is False else 'render_match'
                elif x['collision'] is False and y['collision'] is False: status='render_match'
                elif ro and x['collision'] is None: status='render_match'
        geo.append(dict(id=k,**{f:o[f] for f in ('x','z','w','d')},status=status,reference=x,current=y))
    end=min(r['duration'],c['duration']); both=r['audio_complete'] and c['audio_complete']; bins=[]
    # Sweep sorted starts and ends; exact interval overlap, average power across each bin.
    events=[sorted(d['audio'],key=lambda e:e['start']) for d in (r,c)]; active=[{},{}]; pos=[0,0]
    for i in range(math.ceil(end/step)):
        t=i*step; u=min(end,t+step); row={'time':round(t,6),'end':round(u,6),'flags':[]}
        for j,name in enumerate(('reference','current')):
            aa=active[j]; ee=events[j]
            while pos[j]<len(ee) and ee[pos[j]]['start']<u:
                e=ee[pos[j]]; aa[e['id']]=e; pos[j]+=1
            for key in list(aa):
                if aa[key]['end']<=t: del aa[key]
            stats={}
            for kind in KINDS:
                es=[e for e in aa.values() if e['type']==kind]; points=[]; p=0
                for e in es:
                    lo=max(t,e['start']); hi=min(u,e['end']); points.extend(((lo,1),(hi,-1))); p+=(hi-lo)/(u-t)*10**(e['db']/10)
                n=peak=0
                for _,v in sorted(points): n+=v; peak=max(n,peak)
                stats[kind]={'count':peak,'db':round(10*math.log10(p),2) if p else None}
            row[name]=stats
        a,b=row['reference'],row['current']; flags=row['flags']
        if both:
            for k in KINDS:
                if b[k]['count']>a[k]['count']: flags.append('extra_'+k)
                if b[k]['count']<a[k]['count']: flags.append('missing_'+k)
            for k in ('music','sfx'):
                if all(q[j]['db'] is not None for q in (a,b) for j in ('voice',k)) and (b[k]['db']-b['voice']['db'])-(a[k]['db']-a['voice']['db'])>=6: flags.append('possible_masking:'+k)
            for key in active[0].keys() & active[1].keys():
                x,y=active[0][key],active[1][key]
                if x['type']==y['type']=='voice' and x.get('priority') is not None and y.get('priority') is not None and x['priority']!=y['priority'] and max(x['start'],y['start'],t)<min(x['end'],y['end'],u):
                    flags.append('priority_difference'); break
        bins.append(row)
    counts=dict(collections.Counter(x['status'] for x in geo)); issues=dict(collections.Counter(f for row in bins for f in row['flags']))
    return {'version':'1.0','scene':r['scene'],'demo':r['demo'],'duration_compared':end,'geometry_counts':counts,'audio_flags':issues,'geometry':geo,'audio':bins,'events':{'reference':r['audio'],'current':c['audio']},'notes':['Missing geometry requires complete equivalent capture coverage and stable IDs.','Audio flags are diagnostic hypotheses, not proof of missing ducking or priority code.','Audio dB is duration-weighted summed power estimate; not measured output loudness.','Only common time span compared.','Audio incomplete: flags suppressed.' if not both else 'Both captures marked audio-complete.']}

def esc(x): return html.escape(str(x),quote=True)
def svg(body,w,h): return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}"><rect width="100%" height="100%" fill="#111e2a"/>{body}</svg>'
def geo_svg(rows):
    xmin=min([0]+[o['x'] for o in rows]); zmin=min([0]+[o['z'] for o in rows]); xmax=max([xmin+1]+[o['x']+o['w'] for o in rows]); zmax=max([zmin+1]+[o['z']+o['d'] for o in rows]); scale=min(840/(xmax-xmin),460/(zmax-zmin)); parts=[]
    for i in range(0,900,30): parts.append(f'<path d="M{i} 0V520 M0 {i}H900" stroke="#263747" stroke-width=".5"/>')
    for o in rows:
        x=30+(o['x']-xmin)*scale; y=30+(o['z']-zmin)*scale; w=max(1,o['w']*scale); h=max(1,o['d']*scale); col=COLORS[o['status']]; dash=' stroke-dasharray="5 3"' if o['status'] in ('missing','missing_render') else ''
        parts.append(f'<g data-status="{o["status"]}"><rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" fill="{col}" fill-opacity=".27" stroke="{col}" stroke-width="2"{dash}><title>{esc(o["id"])} | {esc(o["status"])}</title></rect></g>')
    parts.append(f'<text x="12" y="510" fill="#c6d5e2" font-size="12">World X → / Z ↓ | {1/scale:.3g} world units per pixel | reference bounds where available</text>')
    return svg(''.join(parts),900,520)
def audio_svg(rows,duration):
    parts=[]; width=790; n=max(1,len(rows)); stride=max(1,math.ceil(n/790))
    for j,k in enumerate(KINDS):
        for l,name in enumerate(('reference','current')):
            y=27+j*100+l*42; parts.append(f'<text x="8" y="{y+15}" fill="#d6e1ea" font-size="12">{k.upper()} {name[:3].upper()}</text><path d="M100 {y+34}H890" stroke="#405267"/>')
            for i in range(0,n,stride):
                rr=rows[i:i+stride]; count=max([0]+[r[name][k]['count'] for r in rr]); db=max([-160]+[r[name][k]['db'] for r in rr if r[name][k]['db'] is not None]); h=min(34,count*4); x=100+width*i/n
                if count: parts.append(f'<rect x="{x:.2f}" y="{y+34-h}" width="{max(.5,width*len(rr)/n):.2f}" height="{h}" fill="{AUDIO_COLORS[k]}" opacity="{max(.25,min(1,(db+80)/80)):.2f}"><title>{rr[0]["time"]}s | peak {count} | max bin estimate {db} dB</title></rect>')
    for i in range(0,n,stride):
        rr=rows[i:i+stride]; flags=sorted({f for r in rr for f in r['flags']})
        if flags: parts.append(f'<rect x="{100+width*i/n:.2f}" y="330" width="{max(.5,width*len(rr)/n):.2f}" height="12" fill="#ef4444"><title>{esc(", ".join(flags))}</title></rect>')
    for i in range(6): parts.append(f'<text x="{100+width*i/5-8}" y="365" fill="#c6d5e2" font-size="12">{duration*i/5:.1f}s</text>')
    return svg(''.join(parts),900,380)
def atomic(p,content):
    p=Path(p); tmp=p.with_name(p.name+'.tmp'); tmp.write_text(content,encoding='utf-8'); os.replace(tmp,p)
def export(report,out,refresh=0):
    out=Path(out); out.mkdir(parents=True,exist_ok=True); g=geo_svg(report['geometry']); a=audio_svg(report['audio'],report['duration_compared']); atomic(out/'geometry.svg',g); atomic(out/'audio.svg',a); atomic(out/'report.json',json.dumps(report,indent=2,allow_nan=False));
    for name,rows,cols in [('geometry',report['geometry'],['id','status','x','z','w','d']),('audio_events',[dict(e,source=s) for s,es in report['events'].items() for e in es],['source','id','type','start','end','db','priority']),('audio_issues',[dict(time=r['time'],end=r['end'],flags=';'.join(r['flags'])) for r in report['audio'] if r['flags']],['time','end','flags'])]:
        p=out/(name+'.csv'); tmp=p.with_suffix('.tmp');
        with tmp.open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=cols,extrasaction='ignore'); writer.writeheader(); writer.writerows({k:("'"+v if isinstance(v,str) and v[:1] in ('=','+','-','@','\t','\r') else v) for k,v in row.items()} for row in rows)
        os.replace(tmp,p)
    legend=''.join(f'<label><input type="checkbox" checked onchange="document.querySelectorAll(\'[data-status={s}]\').forEach(e=>e.style.display=this.checked?\'\':\'none\')"><span style="color:{col}">●</span> {s.replace("_"," ")} ({report["geometry_counts"].get(s,0)})</label>' for s,col in COLORS.items()); issues=''.join(f'<tr><td>{esc(k)}</td><td>{v}</td><td>{esc(ADVICE.get(k.split(":")[0],"Inspect capture"))}</td></tr>' for k,v in report['audio_flags'].items()) or '<tr><td colspan="3">No flags in comparable captured intervals.</td></tr>'
    banner='DEMO • SYNTHETIC DATA' if report['demo'] else 'CAPTURE ANALYSIS • VERIFY COVERAGE'
    doc=f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SAUD Diagnostics</title><style>body{{margin:0;background:#0b1420;color:#e7edf5;font:15px system-ui}}main{{max-width:1100px;margin:auto;padding:24px}}header,section{{background:#162435;border:1px solid #304257;border-radius:12px;padding:20px;margin:0 0 16px}}h1,h2{{margin:0 0 12px}}small,p{{color:#adbdce}}svg{{max-width:100%;height:auto;border-radius:8px}}label{{display:inline-block;margin:5px 12px 5px 0}}a{{color:#8acfff}}td,th{{padding:9px;text-align:left;border-bottom:1px solid #34465b}}table{{width:100%;border-collapse:collapse}}button{{background:#324960;color:white;border:0;padding:8px 12px;border-radius:6px}}.hide{{display:none}}</style><main><header><small>{banner} | v1.0</small><h1>SAUD Engine Diagnostics</h1><p>Scene: {esc(report['scene'])} | {report['duration_compared']:.2f}s compared | {len(report['geometry'])} objects</p><button onclick="toggle()">F10 • Toggle panels</button> <a href="report.json">JSON report</a></header><div id="panels"><section><h2>Geometry Scanner</h2><p>Top-down world bounds. Green requires confirmed rendering and collision.</p>{legend}{g}<p><a href="geometry.svg">Map image (SVG)</a> · <a href="geometry.csv">Object CSV</a></p></section><section><h2>Audio Radar</h2><p>Peak simultaneous event count (bar height, capped visually); estimated level (opacity). REF vs CUR. Red = diagnostic flags.</p>{a}<p><a href="audio.svg">Timeline image (SVG)</a> · <a href="audio_events.csv">Event CSV</a> · <a href="audio_issues.csv">Issue CSV</a></p><table><tr><th>Flag</th><th>Bins</th><th>Investigate</th></tr>{issues}</table></section><section><h2>Evidence limits</h2>{''.join('<p>'+esc(n)+'</p>' for n in report['notes'])}</section></div></main><script>function toggle(){{document.getElementById('panels').classList.toggle('hide')}}document.addEventListener('keydown',e=>{{if(e.key==='F10'){{e.preventDefault();toggle()}}}});</script></html>'''
    if refresh: doc=doc.replace('</title>','</title><meta http-equiv="refresh" content="'+str(refresh)+'">')
    atomic(out/'index.html',doc)

def run_pair(ref,cur,out):
    report=compare(load(ref),load(cur)); export(report,out); return report

def watch(inbox,out,once=False):
    inbox=Path(inbox); out=Path(out); inbox.mkdir(parents=True,exist_ok=True); out.mkdir(parents=True,exist_ok=True); seen={}
    while True:
        for rp in sorted(inbox.glob('*.reference.json')):
            key=rp.name.removesuffix('.reference.json'); cp=inbox/(key+'.current.json')
            if not cp.is_file(): continue
            try:
                sig=(rp.stat().st_mtime_ns,rp.stat().st_size,cp.stat().st_mtime_ns,cp.stat().st_size)
                if seen.get(key)==sig: continue
                report=run_pair(rp,cp,out/key); seen[key]=sig; print(f'OK {key}: {len(report["geometry"])} objects',flush=True)
            except (ValueError,OSError,TypeError,KeyError) as e: print(f'WAIT/ERROR {key}: {e}',flush=True)
        links=''.join(f'<li><a href="{esc(p.parent.name)}/index.html">{esc(p.parent.name)}</a></li>' for p in sorted(out.glob('*/index.html')) if re.fullmatch(r'[A-Za-z0-9_.-]+',p.parent.name))
        atomic(out/'index.html',f'<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>SAUD Capture Watch</title><style>body{{background:#101c2a;color:#eee;font:18px system-ui;padding:30px}}a{{color:#8acfff}}</style><h1>SAUD Capture Watch</h1><p>Completed capture reports (refresh 5s). New captures require an engine exporter.</p><ul>{links}</ul>')
        if once: return
        time.sleep(2)

def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True); q=sub.add_parser('compare'); q.add_argument('reference'); q.add_argument('current'); q.add_argument('--out',default='reports/manual'); q=sub.add_parser('watch'); q.add_argument('--inbox',default='inbox'); q.add_argument('--out',default='reports'); q.add_argument('--once',action='store_true')
    # [saud-meshcheck] 2026-12-07 (Claude): mesh stretch check on per-draw scan files (mesh_check.py). Other commands unchanged.
    q=sub.add_parser('mesh-check',help='stretched-mesh check on a per-draw scan of one frame (see mesh_check.py)'); q.add_argument('current'); q.add_argument('--reference'); q.add_argument('--out',default='reports/mesh_check')
    a=p.parse_args()
    try:
        if a.cmd=='mesh-check':
            import mesh_check; r=mesh_check.run(a.current,a.reference,a.out); print('mesh-check verdict:',r['verdict'],'|',', '.join(f'{k}={v}' for k,v in sorted(r['counts'].items()))); print(Path(a.out,'index.html').resolve())
        elif a.cmd=='compare': run_pair(a.reference,a.current,a.out); print(Path(a.out,'index.html').resolve())
        else: watch(a.inbox,a.out,a.once)
    except (ValueError,OSError,TypeError,KeyError) as e: print('ERROR:',e,file=sys.stderr); return 1
    except KeyboardInterrupt: return 0
    return 0
if __name__=='__main__': sys.exit(main())
