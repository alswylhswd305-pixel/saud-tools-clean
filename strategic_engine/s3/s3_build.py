"""v3: load REAL stars into S3, ask the local model for hypotheses + experiment mapping, let S3 choose.
Writes only in this folder (sky.json, build_result.json, raw_*.txt). Never calls approve()."""
import json, os, sys, time, urllib.request
from SAUD_Strategic_Engine_S3 import Engine
H = os.path.dirname(os.path.abspath(__file__))
MODEL, URL = sys.argv[1], sys.argv[2]
SKY = os.path.join(H, "sky.json")
if os.path.exists(SKY): raise SystemExit("sky.json exists: refusing to overwrite")
E = Engine(history_path=SKY)
GW = r"salem_side\gamewatch_sessions\20261209_030815_BCES00301"
BD = r"salem_side\detector_runs\20261209_033400_BCES00301\board.md"
CH = r"SAUD_Universal_Recomp\SALEM_CLAUDE_CHAT.md"
log = {"imported_dead": [], "imported_past_experiments": [], "lock_events": [], "ai_rejected": []}

P = {"audio": "Ratchet BCES00301 native build: Saud hears no music or sound; non-silent output never measured",
     "water": "Ratchet ship deck shows a water-look surface over the deck (BCES-W1)",
     "perf": "Ratchet in-level FPS avg 38.4, min 16 (gameplay), title 59.1",
     "spu_wait": "SPURS task 0 of taskset 0x40AAEA80 sleeps up to 16 s in WAIT_SIGNAL"}
for k, v in P.items(): E.open_problem(k, v)

F = {}
def fact(key, text, layer, ev): F[key] = E.add_fact(text, layer, ev)
# --- audio facts
fact("a_init", "cellAudio Init, PortOpen(nChannel=8,nBlock=8), PortStart(port=0) all succeed", "audio-hle", f"{GW}\\game.log:394,909,911")
fact("a_mix", "mixer ran 16874 blocks, device-full 5, device-empty 0, late 1", "audio-device", f"{GW}\\advice.md:39 (game.log:L8175)")
fact("a_nomeas", "no AUDIO_PEAK/AUDIO_RATE/[audio-ring] lines in the last run: sample level never measured", "audio-hle", f"{BD}:22 (AUDIO-NONSILENT)")
fact("a_heard", "Saud heard no music or sound in the converted build", "audio-device", f"{BD}:22")
fact("a_notify", "game imports no cellAudio notify-queue functions; 0 Notify lines in 8294 log lines", "audio-hle", f"{BD}:35 (AUDIO-NOTIFY GREEN)")
fact("a_rpcs3_enoent", "RPCS3 reference run also logs resident_dialogue.us.dat ENOENT and reaches in-game", "file", f"{CH}:1202")
fact("a_det1a2", "side build det1a2 has an always-on [saud-det1a] silence monitor (port blocks / non-silent / peak every 1024 blocks); built, never run", "audio-hle",
     r"SAUD_Universal_Recomp\BCES00301\det1\det1a2\experiment.json + src\saud_cellAudio.c:776")
# --- water facts
fact("w_ledger", "FP_SKIP_DECK on fp 0x01383941 failed 3 A-B-A runs (DECKFP, DECKSKIP, DECKSKIP2)", "render-fp", f"{GW}\\advice.md:151")
fact("w_norpcs3", "no RPCS3 reference memory/state for the deck-water scene (physics_inspector R1/R2 blocked)", "reference", f"{CH}:1468")
# --- perf facts
fact("p_bound", "gameplay avg 38.4 FPS min 16; GPU busy 6.1% of each second; game CPU 14.4% of 28 logical CPUs", "cpu", f"{BD}:23 (PERF-BOUND)")
fact("p_full", "[saud-pieces] claim table overflowed 19921 times", "spu-recomp", f"{GW}\\advice.md:48")
fact("p_handoff", "2,097,152 SPU interpreter hand-offs across 23 SMC sites", "spu-recomp", f"{GW}\\advice.md:52")
fact("p_map", "sampler skipped: no .map next to the exe", "tooling", f"{BD}:25 (MAP-LOCATION)")
# --- spu_wait facts
fact("s_wait", "16 'sleeping Ns in WAIT_SIGNAL' lines for task 0, longest 16 s; signal log stops after 24 lines by design", "spu-sync", f"{BD}:24 (SPU-WAITSIGNAL)")

E.link(F["a_init"], F["a_mix"], "precedes", "PortStart at game.log:911 then mixer blocks counted to L8175")
E.link(F["a_mix"], F["a_nomeas"], "leaves_open", "mixer counts blocks but nothing logs whether blocks hold PCM")
E.link(F["a_nomeas"], F["a_det1a2"], "measured_by", "the det1a monitor prints non-silent block count and peak")
E.link(F["a_heard"], F["a_nomeas"], "conflicts_until_measured", "heard silence vs never-measured sample level")
E.link(F["p_bound"], F["p_handoff"], "suggests", "low GPU use points at CPU/emulation work such as interpreter hand-offs")
E.link(F["p_full"], F["p_handoff"], "related", "overflowed claims are left to the interpreter")

# --- imported past experiments (real, from files; counted separately from new ones)
h = E.add_hypothesis("audio", "silence is caused by the missing resident_dialogue.us.dat file", "file")
E.record_experiment("audio", "PAST: RPCS3 reference run 2026-12-07", {h: "disproven"}, f"{CH}:1202 same ENOENT, game still has sound")
log["imported_past_experiments"].append(["audio", h, f"{CH}:1202"])
h = E.add_hypothesis("audio", "the game's audio loop is never woken because no notify event queue is registered", "audio-hle")
E.record_experiment("audio", "PAST: SAUD detector static scan 2026-12-09 03:34", {h: "disproven"}, f"{BD}:35 game imports none of these functions")
log["imported_past_experiments"].append(["audio", h, f"{BD}:35"])
# dead fix imported from the attempt ledger (3 real failed A-B-A runs; NOT re-run here)
d = E.propose_fix("water", "skip or kill deck fragment program 0x01383941 (FP_SKIP_DECK / SAUD_SKIP_FP / FP_KILL)", "render-fp", fix_type="bypass")
s = E.stars[d]; s.failures = 3; s.status = "dead"
s.evidence.append(f"imported: 3 failed A-B-A runs in the attempt ledger ({GW}\\advice.md:151): 20261208_092046 DECKFP, 093915 DECKSKIP, 135539 DECKSKIP2")
E.layer_fails["water|render-fp"] = 3; E._save()
log["imported_dead"].append(d); log["lock_events"].append(["water|render-fp", "locked=" + str(E.is_locked("water", "render-fp"))])
E.link(F["w_ledger"], d, "tried_for", "the three ledger runs")

# --- experiment catalogue (costs = minutes, set by Salem, not AI)
X = [
 {"key": "X1", "cost": 3, "name": "det1a2 normal 90 s Play&Watch session (no extra switches): read [saud-det1a] port/non-silent/peak lines", "allowed_now": True},
 {"key": "X2", "cost": 6, "name": "RPCS3 reference 200 s run of BCES00301 with its log (reference behaviour, no sample-level meter)", "allowed_now": True},
 {"key": "X3", "cost": 4, "name": "det1a2 session with AUDIO_RATE=1 AUDIO_PEAK=1 extra switches (Level 3, needs Saud's approval switch)", "allowed_now": False},
 {"key": "X4", "cost": 8, "name": "offline RSX/RenderDoc diff of deck draw eid 10049 depth and vertex shader vs deck (existing captures)", "allowed_now": False},
 {"key": "X5", "cost": 5, "name": "CPU sampler profile with the .map copied next to a side exe", "allowed_now": False},
 {"key": "X6", "cost": 2, "name": "read the full newest game.log for SPURS task 0 signal/wait ordering", "allowed_now": True},
]
CTX = json.dumps({"problems": P, "facts": {k: E.stars[v].text for k, v in F.items()},
       "disproven": ["missing resident_dialogue file causes silence", "no notify queue causes silence"],
       "dead_fix": "FP_SKIP_DECK (deck fragment program skip) - do not propose it again",
       "experiments": [{k: x[k] for k in ("key", "name")} for x in X]}, ensure_ascii=False, indent=1)
def ask(sysm, user, tag):
    body = {"model": MODEL, "stream": False, "format": "json", "think": False,
            "options": {"temperature": 0.2, "num_ctx": 16384, "num_predict": 4096},
            "messages": [{"role": "system", "content": sysm}, {"role": "user", "content": user}]}
    t = time.time()
    r = urllib.request.urlopen(urllib.request.Request(URL + "/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=900)
    out = json.loads(r.read()); txt = out["message"]["content"]
    open(os.path.join(H, f"raw_{tag}.txt"), "w", encoding="utf-8").write(txt)
    print(f"[{tag}] {time.time()-t:.1f}s eval={out.get('eval_count')}"); return json.loads(txt)
ai = ask("You are a senior PS3 emulator/recompiler engineer. Answer ONLY strict JSON.",
  CTX + "\n\nFor EACH problem (audio, water, perf, spu_wait) give 3-4 DIFFERENT open hypotheses (not the disproven ones) with a layer "
  "(one word like audio-hle, audio-device, spu-audio, render-depth, render-vs, cpu, spu-recomp, spu-sync, file), and for each hypothesis "
  "list which experiment keys (X1..X6) could rule it out or confirm it. Be strict: only list an experiment if its output would really decide it.\n"
  'Schema: {"hypotheses":[{"problem":"audio","text":"...","layer":"...","decided_by":["X1"]}]}', "hypotheses")
crit = ask("You are an independent skeptical reviewer. Answer ONLY strict JSON.",
  CTX + "\n\nHypotheses:\n" + json.dumps(ai, ensure_ascii=False) +
  '\n\nFor each hypothesis (by index from 0) say if its decided_by list is honest. Schema: {"reviews":[{"index":0,"decided_by_ok":true,"fixed_decided_by":["X1"],"objection":"..."}]}', "critic")
rev = {r.get("index"): r for r in crit.get("reviews", [])}
HY = []
for i, hh in enumerate(ai.get("hypotheses", [])):
    if hh.get("problem") not in P: continue
    dec = hh.get("decided_by", [])
    r = rev.get(i)
    if r and not r.get("decided_by_ok", True): dec = r.get("fixed_decided_by", [])     # critic correction wins
    try:
        hid = E.add_hypothesis(hh["problem"], hh["text"], hh.get("layer") or "unknown")
        HY.append({"id": hid, "problem": hh["problem"], "layer": hh.get("layer"), "text": hh["text"], "decided_by": dec,
                   "critic": (r or {}).get("objection")})
    except ValueError as e:
        log["ai_rejected"].append([hh.get("problem"), hh.get("text"), str(e)])
choice = {}
for prob in P:
    opts = [{"name": x["key"] + " " + x["name"], "cost": x["cost"], "allowed_now": x["allowed_now"],
             "rules_out": [h["id"] for h in HY if h["problem"] == prob and x["key"] in h["decided_by"]]} for x in X]
    choice[prob] = {"best_any": E.choose_experiment(prob, opts),
                    "best_allowed_now": E.choose_experiment(prob, [o for o in opts if o["allowed_now"]])}
res = {"model": MODEL, "stars": {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")},
       "links": len(E.links), "hypotheses": HY, "choice": choice, "log": log,
       "reports": {p: E.report(p) for p in P}}
json.dump(res, open(os.path.join(H, "build_result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps({"stars": res["stars"], "links": res["links"], "log": log}, ensure_ascii=False))
for h in HY: print("H", h["id"], h["problem"], h["layer"], h["decided_by"], "|", h["text"], "| critic:", h["critic"])
for p, c in choice.items():
    print("CHOICE", p, "any=", c["best_any"] and (c["best_any"]["name"][:60], c["best_any"]["useful"], c["best_any"]["score"]),
          "now=", c["best_allowed_now"] and (c["best_allowed_now"]["name"][:60], c["best_allowed_now"]["useful"], c["best_allowed_now"]["score"]))
