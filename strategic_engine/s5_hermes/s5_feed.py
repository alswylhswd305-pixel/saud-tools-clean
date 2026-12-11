"""v5: feed Hermes(+Qwen4) proposals and the 300 s pad-driven det1a2 run into the v5 S3 sky. Never calls approve()."""
import json, os, re, sys
from SAUD_Strategic_Engine_S3 import Engine
H = os.path.dirname(os.path.abspath(__file__))
LAYERS = ["audio-hle", "audio-device", "spu-audio", "render-fp", "render-vs", "render-depth", "render-state", "cpu",
          "spu-recomp", "spu-sync", "file", "tooling", "physics"]
def canon_layer(text, ai_layer):
    t = text.lower(); notes = []; l = (ai_layer or "").strip().lower()
    if l not in LAYERS: notes.append(f"layer '{ai_layer}' not in fixed list"); l = None
    for rx, lay in [(r"fragment program|pixel shader|\bfp\b|0x01383941|fp_skip|fp_kill|skip_fp", "render-fp"),
                    (r"vertex (program|shader)|\bvs\b|vertex transform", "render-vs"),
                    (r"depth|clip plane|z-?buffer|draw order", "render-depth")]:
        if re.search(rx, t) and l != lay:
            if l is None or l.startswith("render") or lay == "render-fp":
                notes.append(f"layer '{l or ai_layer}' -> '{lay}' by keyword rule"); l = lay
            break
    return l or "tooling", notes
E = Engine(history_path=os.path.join(H, "sky.json"))
res = [json.loads(x) for x in open(os.path.join(H, "hermes_stream.jsonl"), encoding="utf-8") if x.strip().startswith("{")]
txt = [r for r in res if r.get("type") == "result"][0]["text"]
P = json.loads(re.search(r"```json\s*(\{.*\})\s*```", txt, re.S).group(1))
before = {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")}
added, rejected, notes = [], [], []
for h in P["hypotheses"]:
    lay, n = canon_layer(h["text"], h["layer"]); notes += n
    try: added.append(("H", E.add_hypothesis(h["problem"], h["text"], lay), h["problem"], lay, h["text"][:90]))
    except Exception as e: rejected.append((h["text"][:90], str(e)))
for f in P["fixes"]:
    lay, n = canon_layer(f["text"], f["layer"]); notes += n
    try: added.append(("F", E.propose_fix(f["problem"], f["text"], lay, f.get("fix_type", "fix"), requires_approval=True), f["problem"], lay, f["text"][:90]))
    except Exception as e: rejected.append((f["text"][:90], str(e)))
S = r"v5_hermes\sessions\20261209_232622_BCES00301"
f1 = E.add_fact("300 s det1a2 run (pad START/CROSS to 66 s, then CROSS only) reached the tutorial level at ~75 s and stayed in it to 300 s (contact sheet 75/120/180/240/290 s)", "tooling", S + r"\contact_sheet.png")
f2 = E.add_fact("in-level 75-302 s: Windows meter 842 samples (~0.27 s apart), 0 samples <= 0.001, min peak 0.0933, max 0.4941; det1a monitor: no silent blocks after block 10240 (final 55270 non-silent of 56320 blocks, all silence in blocks 0-1024 and 9216-10240); still one PortOpen/PortStart",
                "audio-device", r"v5_hermes\meter_long.csv; " + S + r"\game.log")
f3 = E.add_fact("FPS in this run NOT comparable to v4: Basalt Qwen4 loaded (~15 GB VRAM) and Saud chatting with Hermes on it; level 75-300 s avg 27.6 min 24.63, GPU busy 141.6 ms/s", "cpu", S + r"\window.csv, summary.md")
E.link(f1, f2, "enables", "first 225 s in-level audio measurement")
def hid(prefix): return [i for i, s in E.stars.items() if s.kind == "hypothesis" and s.text.startswith(prefix)][0]
hd = hid("Short in-level audio dropouts"); hc = hid("The overflowed claim path silently drops audio")
E.record_experiment("audio", "G5 det1a2 300 s in-level + Windows meter (Hermes best experiment, run without its code changes)",
                    {hd: "disproven"}, f"{f2}: no silent sample at 0.27 s resolution in 225 s in-level (scene: start platform, CROSS jumps only)")
h_new = E.add_hypothesis("audio", "Saud's silence happens only in a later level area/scene or after a specific event not reached by standing on the first platform", "audio-hle")
nxt = {p: None for p in E.problems}
nxt["audio"] = E.choose_experiment("audio", [
    {"name": "G2 Saud listens on HISENSE during one run and says the minute/scene the sound stops (needs Saud)", "cost": 1, "rules_out": [h_new, hc]},
    {"name": "G6 claim-drop attribution counter build (needs Saud approval: code change) + long run", "cost": 8, "rules_out": [hc]}])
after = {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")}
out = {"before": before, "after": after, "added": added, "rejected": rejected, "layer_notes": notes, "hermes_best": P["best_experiment"],
       "next": nxt, "reports": {p: E.report(p) for p in E.problems}, "approvals": E.approvals}
json.dump(out, open(os.path.join(H, "v5_feed_result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1, default=str)
print(json.dumps({k: out[k] for k in ("before", "after", "added", "rejected", "layer_notes", "next")}, ensure_ascii=False, indent=1, default=str))
print({p: (r["experiments_used"], r["open_hypotheses"], r["locked_layers"]) for p, r in out["reports"].items()})
