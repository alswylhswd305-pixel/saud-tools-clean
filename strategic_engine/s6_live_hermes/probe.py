import json, time, requests, base64, io, sys
from PIL import Image
U="http://127.0.0.1:8080/v1/chat/completions"
sysm="You control Ratchet in a PS3 game. Reply with ONE JSON object only, e.g. {\"cmd\":\"go\",\"dir\":\"up\",\"ms\":800}."
for variant in ("plain","kwargs","nothink"):
    body={"model":"Qwen4-35B-A3B","messages":[{"role":"system","content":sysm},{"role":"user","content":("/no_think " if variant=="nothink" else "")+"Screen: tutorial level, text 'Press SQUARE to swing the wrench'. Last: go(up)->changed. Your JSON:"}],"max_tokens":400,"temperature":0}
    if variant=="kwargs": body["chat_template_kwargs"]={"enable_thinking":False}
    t=time.time(); r=requests.post(U,json=body,timeout=120); dt=time.time()-t
    j=r.json(); m=j["choices"][0]["message"]
    print(variant, round(dt,2), "s | content:", repr((m.get("content") or "")[:150]), "| reasoning len:", len(m.get("reasoning_content") or ""), "| usage:", j.get("usage"))
img=Image.open(sys.argv[1]).convert("RGB"); img=img.resize((512,int(img.height*512/img.width))); b=io.BytesIO(); img.save(b,"JPEG",quality=70)
for gpu in (0,):
    t=time.time()
    r=requests.post("http://localhost:11434/api/chat",json={"model":"qwen3.5:4b","stream":False,"think":False,"keep_alive":"10m","options":{"temperature":0,"num_predict":90,"num_ctx":4096,"num_gpu":gpu},"messages":[{"role":"user","content":"PS3 game Ratchet & Clank screen. In at most 40 English words: SCREEN type (title/menu/movie/loading/gameplay/black), any on-screen text or button prompt, is Ratchet visible, obstacles or enemies.","images":[base64.b64encode(b.getvalue()).decode()]}]},timeout=300)
    print("eyes num_gpu",gpu, round(time.time()-t,2),"s:", r.json().get("message",{}).get("content","")[:300])
    t=time.time()
    r=requests.post("http://localhost:11434/api/chat",json={"model":"qwen3.5:4b","stream":False,"think":False,"keep_alive":"10m","options":{"temperature":0,"num_predict":90,"num_ctx":4096,"num_gpu":gpu},"messages":[{"role":"user","content":"PS3 game Ratchet & Clank screen. In at most 40 English words: SCREEN type, on-screen text, is Ratchet visible.","images":[base64.b64encode(b.getvalue()).decode()]}]},timeout=300)
    print("eyes warm", round(time.time()-t,2),"s:", r.json().get("message",{}).get("content","")[:300])
