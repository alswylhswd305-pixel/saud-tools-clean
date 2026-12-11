"""Feed the 3 real det1a2 pad-driven runs of 2026-12-09 22:25-22:31 back into v4 sky.json. Never calls approve()."""
import json, os
from SAUD_Strategic_Engine_S3 import Engine
H = os.path.dirname(os.path.abspath(__file__))
E = Engine(history_path=os.path.join(H, "sky.json"))
S = r"v4_qwen4\sessions"; r = [S + r"\20261209_222553_BCES00301", S + r"\20261209_222737_BCES00301", S + r"\20261209_222921_BCES00301"]
before = {p: E.report(p)["experiments_used"] for p in E.problems}
f1 = E.add_fact("det1a2 with scripted pad input (START, CROSS, CROSS repeating every 6 s through PAD_FILE) reached the level in 3 of 3 runs: title 0-45 s, New Game, brightness screen, cutscene ~55-70 s, tutorial level at 75 s (screenshots t=75 s in all 3 contact sheets)",
                "tooling", "; ".join(x + r"\contact_sheet.png" for x in r))
f2 = E.add_fact("in-level audio exists on port 0: [saud-det1a] non-silent 1024 of 1024 blocks per report after the ~5 s silent gap at blocks 9216-10240 (~49-55 s), peak 0.3732-0.4349, 3 of 3 runs; only ONE PortOpen(8,8) and ONE PortStart(port=0) in each game.log (no PortStop, no second port)",
                "audio-hle", "; ".join(x + r"\game.log" for x in r))
f3 = E.add_fact("Windows Core Audio meter during the same runs: game session peak 0.0-0.35 max 0.3527/0.3148/0.3021; per 10 s max 0.277 at 60 s, 0.27-0.353 at 70 s, 0.27-0.302 at 80 s; 328/328/329 samples > 0.001 of ~386; endpoint mute False, 0 error rows",
                "audio-device", r"v4_qwen4\meter_run1.csv, meter_run2.csv, meter_run3.csv")
f4 = E.add_fact("FPS (window title) det1a2: avg 49.95/50.16/50.10, min 14.78/16.73/17.0; title 60 (min 59), cutscene avg 27.6-28.7 (min 14.78-17.0), level 42.4-42.7 (min 26-27.59)",
                "cpu", "; ".join(x + r"\window.csv" for x in r))
f5 = E.add_fact("WAIT_SIGNAL lines identical across the 3 pad-driven runs (233 lines each, same taskset 0x40AAEA80 task 0 pattern) while in-level audio is non-silent", "spu-sync", "; ".join(x + r"\game.log" for x in r))
E.link(f2, f3, "flows_to", "PCM in port 0 during the level and a non-zero Windows session peak in the same minute")
E.link(f1, f2, "enables", "first measurement of in-level audio")
hy = {h.text[:40]: i for i, h in E.stars.items() if h.kind == "hypothesis"}
def hid(prefix):
    return [i for i, h in E.stars.items() if h.kind == "hypothesis" and h.text.startswith(prefix)][0]
h34 = hid("In-level music/voice is routed through a cellAudio port other than"); h35 = hid("In-level audio is produced by SPU decode"); h36 = hid("The audio decode/mix host thread is starved"); h37 = hid("The 'no sound in level' state")
E.record_experiment("audio", "G1 det1a2 90 s x3 pad-driven to the level + Windows meter",
                    {h34: "disproven", h35: "disproven", h36: "disproven", h37: "supported"},
                    f"{f2}, {f3}: in the first ~35 s of the level (blocks 10240-17408) PCM and OS-level audio are present, one port only; old runs never left the title (h37 supported)")
E.record_experiment("spu_wait", "R2 read the 3 pad-driven game.log files", {}, f5 + ": same pattern with working in-level audio; does not decide h42-h45")
n1 = E.add_hypothesis("audio", "the in-level silence Saud heard is later than the first level seconds (or a specific scene/voice line), not at level load", "audio-hle")
nxt = E.choose_experiment("audio", [
    {"name": "G1b longer pad-driven run (180-300 s) into gameplay + the same meter + det1a monitor", "cost": 7, "rules_out": [n1]},
    {"name": "G2 Saud listens on HISENSE during one run (needs Saud)", "cost": 1, "rules_out": [n1]}])
out = {"experiments_before": before, "reports_after": {p: E.report(p) for p in E.problems}, "audio_next_choice": nxt,
       "stars": {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")},
       "links": len(E.links), "approvals": E.approvals, "new_by_salem": n1}
json.dump(out, open(os.path.join(H, "feed_result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1, default=str)
print(json.dumps(out, ensure_ascii=False, indent=1, default=str)[:3500])
