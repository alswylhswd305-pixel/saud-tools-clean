"""Feed the REAL measurements of 2026-12-09 22:00 back into the S3 sky (sky.json). Never calls approve()."""
import json, os
from SAUD_Strategic_Engine_S3 import Engine
H = os.path.dirname(os.path.abspath(__file__))
E = Engine(history_path=os.path.join(H, "sky.json"))
B = json.load(open(os.path.join(H, "build_result.json"), encoding="utf-8"))
R = r"v3_s3\x1_sessions"
r1, r2, r3 = R + r"\20261209_215729_BCES00301", R + r"\20261209_220055_BCES00301", R + r"\20261209_220351_BCES00301"
before = {p: E.report(p)["experiments_used"] for p in E.problems}
# --- new facts (measured)
f1 = E.add_fact("det1a2 title screen: the game writes PCM into port 0 in 3 of 3 runs: non-silent 15305/16384, 16329/17408, 16328/17408 blocks; peak 0.1890 each run",
                "audio-hle", f"{r1}\\game.log:1749, {r2}\\game.log, {r3}\\game.log ([saud-det1a] lines)")
f2 = E.add_fact("Windows Core Audio meter: the det1a2 process has an active audio session on the default endpoint HISENSE (NVIDIA High Definition Audio); "
                "session peak max 0.1336, median 0.0459, 330 of 352 samples > 0.001; endpoint volume 1.000, mute False",
                "audio-device", r"v3_s3\meter_run3.csv (win_audio_meter.ps1, run 3)")
f3 = E.add_fact("all 3 det1a2 runs stayed on the 'Press the START button' screen (no input), 60 FPS, so gameplay audio was NOT measured",
                "audio-device", f"{r1}\\contact_sheet.png + summary.json fps 60.0")
f4 = E.add_fact("WAIT_SIGNAL pattern repeats exactly in 3 det1a2 runs: 16 sleeps, longest 16 s, 24 signal lines", "spu-sync", f"{r1}..{r3} game.log")
E.link(f1, f2, "flows_to", "PCM in the port buffer and a non-zero Windows session peak in the same build/screen")
E.link(f2, f3, "limited_by", "measured only on the title screen")
# --- record the audio experiment (X1) on the AI hypotheses
aud = [h["id"] for h in B["hypotheses"] if h["problem"] == "audio"]
E.record_experiment("audio", "X1 det1a2 90 s x3 + Windows session meter (run 3)",
                    {h: "disproven" for h in aud},
                    "title screen only: PCM present (f-star det1a monitor) and the OS session plays it (peak 0.1336); see " + f1 + ", " + f2)
# --- spu_wait: X6 read, but the AI hypotheses are too vague to decide -> no verdict, experiment still counted
E.record_experiment("spu_wait", "X6 read 3 new det1a2 logs", {}, f4 + ": repeatable pattern, does not decide the vague hypotheses")
# --- new open hypotheses from the measurement (author: Salem, not the AI)
n1 = E.add_hypothesis("audio", "Saud's silence is outside the game: he listens on a device other than the HISENSE HDMI endpoint, or the TV volume is down", "audio-device")
n2 = E.add_hypothesis("audio", "title music plays but in-level gameplay audio goes silent", "audio-hle")
n3 = E.add_hypothesis("audio", "the older cl1m build Saud played is silent while det1a2 is not (different cellAudio object)", "audio-hle")
nxt = E.choose_experiment("audio", [
    {"name": "Y1 Saud listens on the HISENSE TV during one 60 s det1a2 title run (needs Saud)", "cost": 1, "rules_out": [n1]},
    {"name": "Y2 cl1m 90 s title run + the same Windows meter", "cost": 3, "rules_out": [n3]},
    {"name": "Y3 gameplay run with pad input to the level + Windows meter + det1a monitor", "cost": 6, "rules_out": [n2, n1]},
])
after = {p: E.report(p) for p in E.problems}
out = {"experiments_before": before, "reports_after": after, "audio_next_choice": nxt,
       "new_hypotheses_by_salem": [n1, n2, n3], "facts_added": [f1, f2, f3, f4],
       "stars": {k: sum(1 for s in E.stars.values() if s.kind == k) for k in ("fact", "hypothesis", "fix")},
       "links": len(E.links), "approvals": E.approvals}
json.dump(out, open(os.path.join(H, "feed_result.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps(out, ensure_ascii=False, indent=1))
