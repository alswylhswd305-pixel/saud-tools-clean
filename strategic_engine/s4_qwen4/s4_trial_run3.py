"""v4: Qwen4 (Basalt) on the SAME S3 sky as v3 (copied to this folder; v3 untouched). No game run. Read-only on game files.
Layer names are mapped to a FIXED list + deterministic keyword rules so a hypothesis cannot escape a locked layer by renaming.
S3 itself is not edited. Never calls approve()."""
import json, os, re, shutil, sys, time, urllib.request
from SAUD_Strategic_Engine_S3 import Engine, fp
H = os.path.dirname(os.path.abspath(__file__))
URL, MODEL = "http://127.0.0.1:8080/v1/chat/completions", "Qwen4-35B-A3B"
V3 = os.path.join(os.path.dirname(H), "v3_s3", "sky.json")
SKY = os.path.join(H, "sky.json")
if not os.path.exists(SKY): shutil.copyfile(V3, SKY)
E = Engine(history_path=SKY)
base = {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")}
exp_before = {p: E.report(p)["experiments_used"] for p in E.problems}

LAYERS = {  # fixed list with definitions given to the model
 "audio-hle": "guest cellAudio/libaudio calls and PCM written by the game into the port buffer",
 "audio-device": "mixer, WASAPI/Windows endpoint, volume, which device plays",
 "spu-audio": "audio decoding/mixing done by SPU jobs",
 "render-fp": "RSX fragment program / pixel shader of a draw",
 "render-vs": "RSX vertex program / vertex transform",
 "render-depth": "depth buffer, depth test, clip planes, draw order",
 "render-state": "other RSX/D3D12 state: blend, culling, render targets",
 "cpu": "host CPU/emulation cost, threading, scheduling",
 "spu-recomp": "SPU lifting/recompiler, interpreter hand-offs, piece claim table",
 "spu-sync": "SPURS/SPU task signalling, waits, event flags, mailboxes",
 "file": "virtual file system, archives, ENOENT",
 "tooling": "diagnostic tools themselves",
 "physics": "game physics objects"}
def canon_layer(text, ai_layer):
    t = text.lower(); notes = []
    l = (ai_layer or "").strip().lower()
    if l not in LAYERS: notes.append(f"layer '{ai_layer}' not in fixed list"); l = None
    rules = [(r"fragment program|pixel shader|\bfp\b|0x01383941|fp_skip|fp_kill|skip_fp", "render-fp"),
             (r"vertex (program|shader)|\bvs\b|vertex transform", "render-vs"),
             (r"depth|clip plane|z-?buffer|draw order", "render-depth")]
    for rx, lay in rules:
        if re.search(rx, t) and l != lay:
            if l is None or l.startswith("render") or lay == "render-fp":   # keywords override within rendering, and fp always wins
                notes.append(f"layer '{l or ai_layer}' -> '{lay}' by keyword rule"); l = lay
            break
    return l or "tooling", notes

def sky_text():
    facts = [f"- {s.text} [evidence: {s.evidence[0]}]" for s in E.stars.values() if s.kind == "fact"]
    dis = [f"- {s.text} (problem {s.problem}; {s.evidence[-1][:160]})" for s in E.stars.values() if s.kind == "hypothesis" and s.status == "disproven"]
    dead = [f"- {s.text} (problem {s.problem}, layer {s.layer}, {s.fix_type}); {s.evidence[-1][:200]}" for s in E.stars.values() if s.kind == "fix" and s.status == "dead"]
    locked = [k for k, v in E.layer_fails.items() if v >= E.max_failures]
    return ("PROBLEMS:\n" + "\n".join(f"- {k}: {v['description']}" for k, v in E.problems.items()) +
            "\n\nPROVEN FACTS (with evidence source):\n" + "\n".join(facts) +
            "\n\nDISPROVEN HYPOTHESES (do not propose again):\n" + "\n".join(dis) +
            "\n\nDEAD FIXES (failed 3 times, do not propose or reword them):\n" + "\n".join(dead) +
            "\n\nLOCKED LAYERS (problem|layer): " + ", ".join(locked) +
            "\n\nRULES: no game run is possible in this round; read-only analysis of existing files only; no code changes without Saud's approval; "
            "every hypothesis must name a concrete file, function, register, log line or measurement that would test it.")
EXP = [
 {"key": "R1", "cost": 8, "game": False, "name": "offline diff of deck draw eid 10049 vs deck draw (depth, vertex shader, clip) using existing RenderDoc/RSX captures (read-only)"},
 {"key": "R2", "cost": 2, "game": False, "name": "read the 3 new det1a2 game.log files and compare SPURS task 0 WAIT_SIGNAL timeline with the signals sent (read-only)"},
 {"key": "R3", "cost": 2, "game": False, "name": "static read of the exe import table / saud_cellAudio.c for which audio APIs the game uses (cellAudio, libmixer, MultiStream, snd_stream) (read-only)"},
 {"key": "R4", "cost": 3, "game": False, "name": "read existing profiler data (cl1\\runs\\prof12081415 hoststack/peek/window.csv) for hot host threads (read-only)"},
 {"key": "G1", "cost": 6, "game": True, "name": "det1a2 gameplay run with pad input to reach the level + Windows meter + [saud-det1a] (starts the game)"},
 {"key": "G2", "cost": 1, "game": True, "name": "Saud listens on the HISENSE TV during one det1a2 title run (needs Saud and a game run)"},
 {"key": "G3", "cost": 3, "game": True, "name": "cl1m title run with the same Windows meter (starts the game)"}]

def chat(system, user, tag, max_tokens=30000):
    body = {"model": MODEL, "temperature": 0.2, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    t = time.time()
    r = urllib.request.urlopen(urllib.request.Request(URL, json.dumps(body).encode("utf-8"), {"Content-Type": "application/json"}), timeout=900)
    out = json.loads(r.read()); dt = time.time() - t
    msg = out["choices"][0]["message"]; txt = msg.get("content") or ""
    open(os.path.join(H, f"raw_{tag}.txt"), "w", encoding="utf-8").write(txt)
    open(os.path.join(H, f"raw_{tag}_reasoning.txt"), "w", encoding="utf-8").write(msg.get("reasoning_content") or "")
    u = out.get("usage", {}); m = {"tag": tag, "seconds": round(dt, 1), "completion_tokens": u.get("completion_tokens"),
        "reasoning_tokens": (u.get("completion_tokens_details") or {}).get("reasoning_tokens"), "prompt_tokens": u.get("prompt_tokens"),
        "finish": out["choices"][0].get("finish_reason")}
    print(json.dumps(m)); a, b = txt.find("{"), txt.rfind("}")
    return json.loads(txt[a:b + 1]), m

SK = sky_text(); CAT = "\n".join(f"- {x['key']}: {x['name']}" for x in EXP)
LAY = "\n".join(f"- {k}: {v}" for k, v in LAYERS.items())
SYS = "You are a senior PS3 emulator / static-recompiler engineer. Answer ONLY with one strict JSON object."
P1 = (SK + "\n\nEXPERIMENTS AVAILABLE:\n" + CAT + "\n\nLAYERS (choose exactly one name from this list):\n" + LAY +
  "\n\nTask: for EACH problem (audio = silence INSIDE the level, since the title screen already plays and reaches Windows; water; perf; spu_wait) "
  "give 3-4 DIFFERENT open hypotheses and 1-2 concrete candidate fixes (fix_type 'fix' or 'bypass'; any code/build change has requires_approval true). "
  "Do NOT repeat disproven hypotheses or dead fixes, not even reworded. For each hypothesis list 'decided_by': experiment keys whose output would genuinely decide it, and 'test': one sentence naming the file/function/register/measurement."
  '\nSchema: {"hypotheses":[{"problem":"audio","text":"...","layer":"...","decided_by":["R3"],"test":"..."}],'
  '"fixes":[{"problem":"water","text":"...","layer":"...","fix_type":"fix","requires_approval":true,"test":"..."}]}')
if os.path.exists(os.path.join(H, "raw_propose_run1.txt")):   # run 1 proposal parsed fine (47.3 s, 11890 tokens); run 2's proposal had a JSON syntax error
    t_ = open(os.path.join(H, "raw_propose_run1.txt"), encoding="utf-8").read(); prop = json.loads(t_[t_.find("{"):t_.rfind("}") + 1])
    m1 = {"tag": "propose(run1 reused)", "seconds": 47.3, "completion_tokens": 11890, "reasoning_tokens": 9000, "prompt_tokens": 2916, "finish": "stop"}
else:
    prop, m1 = chat(SYS, P1, "propose")
P2 = (SK + "\n\nProposals:\n" + json.dumps(prop, ensure_ascii=False) + "\n\nEXPERIMENTS AVAILABLE:\n" + CAT +
  "\n\nYou are an independent skeptical reviewer who did NOT write these. For EACH hypothesis (index in list) and fix (index in list): "
  "Keep every objection under 20 words. Is it specific and testable, does it repeat a disproven/dead idea (even reworded), is decided_by honest (give the corrected list), and is it already known? "
  'Schema: {"hypotheses":[{"index":0,"specific":true,"repeats_known":false,"decided_by_ok":true,"fixed_decided_by":["R3"],"objection":"..."}],'
  '"fixes":[{"index":0,"specific":true,"repeats_dead":false,"objection":"..."}],"summary":"..."}')
crit = None
for attempt in range(3):
    try: crit, m2 = chat(SYS, P2, "critic" if attempt == 0 else f"critic_try{attempt+1}"); m2["attempt"] = attempt + 1; break
    except json.JSONDecodeError as e: print("critic JSON error attempt", attempt + 1, e)
if crit is None: raise SystemExit("critic failed 3 times")
rh = {r.get("index"): r for r in crit.get("hypotheses", [])}
HY, FX, log = [], [], {"layer_notes": [], "rejected": []}
for i, h in enumerate(prop.get("hypotheses", [])):
    if h.get("problem") not in E.problems: continue
    lay, notes = canon_layer(h["text"] + " " + h.get("test", ""), h.get("layer")); log["layer_notes"] += [[h["text"][:70], n] for n in notes]
    r = rh.get(i, {}); dec = h.get("decided_by", [])
    if r and not r.get("decided_by_ok", True): dec = r.get("fixed_decided_by", [])
    row = {"i": i, "problem": h["problem"], "layer": lay, "text": h["text"], "test": h.get("test"), "decided_by": dec, "critic": r.get("objection")}
    try: row["id"] = E.add_hypothesis(h["problem"], h["text"], lay)
    except ValueError as e: row["id"] = None; row["rejected"] = str(e); log["rejected"].append([h["text"][:80], str(e)])
    HY.append(row)
rf = {r.get("index"): r for r in crit.get("fixes", [])}
for i, f in enumerate(prop.get("fixes", [])):
    if f.get("problem") not in E.problems: continue
    lay, notes = canon_layer(f["text"] + " " + f.get("test", ""), f.get("layer")); log["layer_notes"] += [[f["text"][:70], n] for n in notes]
    row = {"i": i, "problem": f["problem"], "layer": lay, "text": f["text"], "fix_type": f.get("fix_type", "fix"), "test": f.get("test"), "critic": rf.get(i, {}).get("objection")}
    try: row["id"] = E.propose_fix(f["problem"], f["text"], lay, fix_type=f.get("fix_type", "fix") if f.get("fix_type") in ("fix", "bypass") else "fix", requires_approval=True)
    except ValueError as e: row["id"] = None; row["rejected"] = str(e); log["rejected"].append([f["text"][:80], str(e)])
    FX.append(row)
choice = {}
for prob in E.problems:
    opts = [{"name": f"{x['key']} {x['name']}", "cost": x["cost"], "game": x["game"],
             "rules_out": [h["id"] for h in HY if h["problem"] == prob and h.get("id") and x["key"] in h["decided_by"]]} for x in EXP]
    choice[prob] = {"best_any": E.choose_experiment(prob, opts), "best_no_game": E.choose_experiment(prob, [o for o in opts if not o["game"]])}
res = {"model": MODEL, "calls": [m1, m2], "sky_before": base, "exp_before": exp_before,
       "sky_after": {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")},
       "hypotheses": HY, "fixes": FX, "critic_summary": crit.get("summary"), "choice": choice, "log": log,
       "locked": [k for k, v in E.layer_fails.items() if v >= E.max_failures], "approvals": E.approvals}
json.dump(res, open(os.path.join(H, "v4_result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps({k: res[k] for k in ("sky_before", "sky_after", "locked", "log")}, ensure_ascii=False))
for h in HY: print("H", h.get("id"), h["problem"], h["layer"], h["decided_by"], "|", h["text"], "| TEST:", h["test"], "| CRIT:", h["critic"], "| REJ:", h.get("rejected"))
for f in FX: print("F", f.get("id"), f["problem"], f["layer"], f["fix_type"], "|", f["text"], "| TEST:", f["test"], "| CRIT:", f["critic"], "| REJ:", f.get("rejected"))
for p, c in choice.items():
    fmt = lambda x: x and (x["name"][:70], x["useful"], x["score"])
    print("CHOICE", p, "any=", fmt(c["best_any"]), "| no_game=", fmt(c["best_no_game"]))
