"""X1: det1a2 normal Play&Watch session (no extra switches), using Saud's hub_gamewatch.run UNCHANGED.
Only two in-memory overrides: the exe glob (det1a2 exactly) and the session folder (this folder\\x1_sessions).
GAME_LOCK is taken/restored by hub_gamewatch itself. Run number given on the command line."""
import json, os, sys
H = os.path.dirname(os.path.abspath(__file__))
SS = os.path.normpath(os.environ.get('SAUD_HUB_SALEM_SIDE') or os.path.join(H, '..', '..', 'saud_hub', 'salem_side'))
sys.path.insert(0, SS)
sys.dont_write_bytecode = True
import hub_gamewatch as GW
GW.SESSIONS = os.path.join(H, "x1_sessions"); os.makedirs(GW.SESSIONS, exist_ok=True)
g = GW.load_profile("BCES00301")
g = dict(g, exe_glob="SAUD_PS3_BCES00301_det1a2.exe")
lock = open(GW.PF.GAME_LOCK, encoding="utf-8").read().strip()
if lock != "free": raise SystemExit(f"GAME_LOCK not free: {lock[:120]}")
r = GW.run(g, secs=int(sys.argv[1]) if len(sys.argv) > 1 else 90, shots=(15, 40, 75), sample=None,
           log=lambda s: print(s, flush=True))
print(json.dumps({k: r.get(k) for k in ("ran", "refused", "run_dir", "exe", "exe_sha256", "lock_restored", "fps", "exit_code")}, default=str, indent=1))
