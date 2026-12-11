import json,sys,collections
def an(p):
    ev=[json.loads(l) for l in open(p,encoding='utf-8') if l.strip().startswith('{')]
    calls=[e for e in ev if e['type']=='tool_use']
    res=[e for e in ev if e['type']=='result']
    cnt=collections.Counter(); rng=collections.Counter(); names=collections.Counter()
    for c in calls:
        i=c['input']; names[c['name']]+=1
        if c['name']=='read_file':
            key=(i.get('path'),i.get('offset',1),i.get('limit'))
            rng[key]+=1; cnt[i.get('path')]+=1
    reread=sum(v-1 for v in rng.values() if v>1)
    r=res[-1] if res else {}
    t0=ev[0]['timestamp'] if ev else 0; t1=ev[-1]['timestamp'] if ev else 0
    print(p, 'calls',len(calls),dict(names),'| read_file per path',{k.split('\\')[-1]:v for k,v in cnt.items()},'| identical-range re-reads',reread)
    print('  exit',r.get('exit_code'),'secs %.1f'%((t1-t0)/1000),'tokens',r.get('tokens'))
    print('  answer:',(r.get('text') or '')[:900].replace('\n',' / '))
    return calls
if __name__=='__main__':
    for p in sys.argv[1:]:
        c=an(p)
        if '-v' in sys.argv: pass
