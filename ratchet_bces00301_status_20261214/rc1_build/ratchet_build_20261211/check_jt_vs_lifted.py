import json, re, glob, os, sys
RC=r"<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\project\recompiled"
F=r"<HOME>\SAUD_Strategic_Trial\ratchet_fixall_20261211"
tabs={}
for name,p in (("jt",F+r"\jt\verified_tables.json"),("jt2",F+r"\jt2\verified_tables_v2.json")):
    d=json.load(open(p))
    if isinstance(d,dict) and "tables" in d and isinstance(d["tables"],(dict,list)): d=d["tables"]
    items=d.items() if isinstance(d,dict) else [(t.get("bctr_key") or t.get("bctr") ,t) for t in d]
    n=0
    for k,t in items:
        tabs.setdefault(str(k).upper(),{})[name]=t; n+=1
    print(name,"tables:",n)
print("union:",len(tabs))
# collect all switch statements: set of case target sets
sw_re=re.compile(r"switch \(\(uint32_t\)ctx->ctr\) \{(.*?) default:")
case_re=re.compile(r"case 0x([0-9A-F]{8})u")
switches=[]
for f in sorted(glob.glob(RC+r"\ppu_recomp_0*.cpp")):
    with open(f,encoding="utf-8",errors="replace") as fh:
        for line in fh:
            if "switch ((uint32_t)ctx->ctr)" in line:
                m=sw_re.search(line)
                if m: switches.append(frozenset(int(x,16) for x in case_re.findall(m.group(1))))
print("lifted switch dispatchers in det1b2 sources:",len(switches))
already=0; partial=0; missing=[]
for k,v in tabs.items():
    t=v.get("jt2") or v.get("jt")
    tg=set(int(x) for x in t["targets"])
    best=max((len(tg & s) for s in switches), default=0)
    if best==len(tg): already+=1
    elif best>0: partial+=1; missing.append((k,"partial",best,len(tg)))
    else: missing.append((k,"absent",0,len(tg)))
print("verified tables already a full switch in lifted C:",already)
print("partial:",partial,"absent:",len([m for m in missing if m[1]=="absent"]))
json.dump({"already":already,"partial":partial,"missing":missing,"switches":len(switches),"union":len(tabs)},open(r"<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\jt_vs_lifted.json","w"),indent=1)
for m in missing[:40]: print(m)
