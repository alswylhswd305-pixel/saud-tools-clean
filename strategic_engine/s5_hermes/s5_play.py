"""v5: det1a2 session (argv: run number, seconds) via Saud's hub_gamewatch.run (unchanged), plus scripted pad presses through PAD_FILE (the existing
input handshake used by saud/audio_tool.py: the runtime reads the hex button mask from the file and empties it).
No build edits. Sessions go to v4_qwen4\\sessions. argv: run number."""
import json, os, sys, threading, time
H = os.path.dirname(os.path.abspath(__file__)); N = sys.argv[1]
SS = os.path.normpath(os.environ.get('SAUD_HUB_SALEM_SIDE') or os.path.join(H, '..', '..', 'saud_hub', 'salem_side'))
sys.path.insert(0, SS); sys.dont_write_bytecode = True
import hub_gamewatch as GW
GW.SESSIONS = os.path.join(H, "sessions"); os.makedirs(GW.SESSIONS, exist_ok=True)
pad = os.path.join(H, f"pad_run{N}.txt"); open(pad, "w").close()
os.environ["PAD_FILE"] = pad
MASK = {"START": 0x0008, "CROSS": 0x4000}
# title says "Press the START button": START first, then CROSS x2, repeating every 6 s
seq = ["START", "CROSS", "CROSS"]; presses = []; stop = threading.Event()
def presser(t0):
    time.sleep(max(0, 8 - (time.time() - t0))); k = 0
    while not stop.is_set():
        if os.path.getsize(pad) == 0:           # handshake: only write when the runtime emptied the file
            b = seq[k % len(seq)] if time.time() - t0 < 66 else "CROSS"; k += 1   # in-level: CROSS only (no START = no pause menu)
            open(pad, "w").write(f"0x{MASK[b]:04X}\n"); presses.append({"t": round(time.time() - t0, 1), "button": b})
        stop.wait(6)
g = dict(GW.load_profile("BCES00301"), exe_glob="SAUD_PS3_BCES00301_det1a2.exe")
if open(GW.PF.GAME_LOCK, encoding="utf-8").read().strip() != "free": raise SystemExit("GAME_LOCK not free")
t0 = time.time(); th = threading.Thread(target=presser, args=(t0,), daemon=True); th.start()
SECS = int(sys.argv[2]) if len(sys.argv) > 2 else 90
r = GW.run(g, secs=SECS, shots=(15, 45, 75, 120, 180, 240, 290), sample=None, log=lambda s: print(s, flush=True))
stop.set(); th.join(3)
json.dump({"presses": presses, "pad_file": pad}, open(os.path.join(r.get("run_dir", H), "presses.json"), "w"), indent=1)
print(json.dumps({k: r.get(k) for k in ("ran", "refused", "run_dir", "exe_sha256", "lock_restored", "fps", "exit_code")}, default=str, indent=1))
print("presses", len(presses), presses[:4])
