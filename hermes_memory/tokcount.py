import urllib.request,json,sys
def tok(s):
    r=urllib.request.Request('http://127.0.0.1:8080/tokenize',data=json.dumps({'content':s}).encode(),headers={'Content-Type':'application/json'})
    return len(json.loads(urllib.request.urlopen(r,timeout=120).read())['tokens'])
if __name__=='__main__':
    for p in sys.argv[1:]:
        t=open(p,encoding='utf-8',errors='replace').read(); print(p.split('\\')[-1],len(t.encode('utf-8')),'bytes',tok(t),'tokens')
