# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""v6 LIVE HERMES (Salem, 2026-12-09). Ratchet & Clank QfB BCES00301, build det1a2 (unchanged), launched by Saud's
hub_gamewatch.run (unchanged, takes/restores GAME_LOCK). Input = the runtime's PAD_FILE channel (cellPad.c, file emptied on
admission; optional 'mask n lx ly' stick fields).
  python s6_live.py static <label> <secs>      A: fixed START/CROSS every 6 s (same as v5 s5_play.py)
  python s6_live.py live   <label> <secs>      B: live decision loop:
        eyes  = qwen3.5:4b (Ollama, Apache-2.0) on CPU (num_gpu 0, no VRAM taken from Basalt/game), 384 px JPEG of the window
        brain = Hermes' model Qwen4-35B-A3B on Basalt (http://127.0.0.1:8080, thinking off) + the newest play_plan_vN.md
        hands = deterministic translator command -> PAD_FILE line, held until the next decision
  python s6_live.py reflect                    Hermes CLI one-shot (file toolset only, <=15 turns): reads the latest 3 session
        records + current plan, returns summary + new plan -> play_plan_v{N+1}.md (old play_plan.md backed up first)
Own code only. Reused (imported, not copied): hub_gamewatch (launcher), hub_aiplayer.grab/frame_stats/hamming (window pixels),
saud.fast_bot BTN/stick_of via hub_aiplayer. No build edits, no deletions. Model outputs stored are local open-licence models only."""
import base64, glob, io, json, os, re, shutil, statistics as ST, subprocess, sys, threading, time
H = os.path.dirname(os.path.abspath(__file__)); sys.dont_write_bytecode = True
SS = os.path.normpath(os.environ.get('SAUD_HUB_SALEM_SIDE') or os.path.join(H, '..', '..', 'saud_hub', 'salem_side'))
HUB = os.path.dirname(SS)
sys.path.insert(0, SS); sys.path.insert(0, HUB)
LOGD = os.path.join(H, "sessions_log"); PLAND = os.path.join(H, "plans"); os.makedirs(LOGD, exist_ok=True); os.makedirs(PLAND, exist_ok=True)
BASALT = "http://127.0.0.1:8080/v1/chat/completions"; OLLAMA = "http://localhost:11434/api/chat"
EXE = "SAUD_PS3_BCES00301_det1a2.exe"
HERMES = os.environ.get("SAUD_HERMES_EXE") or os.path.join(os.path.expanduser("~"), "MudeerAgent", "tester-hermes-20261118-1047", "src", ".hermes", "bin", "hermes.exe")
HERMES_HOME = os.environ.get("SAUD_HERMES_HOME") or os.path.join(os.path.expanduser("~"), "MudeerAgent", "tester-hermes-20261118-1047", "home", "profiles", "agent")
POLL_HZ = 30.0      # guest pad reports per second at ~28-33 FPS (PAD_FILE n counts positive reports)

def now(): return time.strftime("%Y%m%d_%H%M%S")
def med(x): return round(ST.median(x), 2) if x else None

# ------------------------------------------------------------------ plan files
def plan_versions():
    v = []
    for p in glob.glob(os.path.join(PLAND, "play_plan_v*.md")):
        m = re.search(r"_v(\d+)\.md$", p)
        if m: v.append((int(m.group(1)), p))
    return sorted(v)

def newest_plan():
    v = plan_versions()
    return (v[-1][0], open(v[-1][1], encoding="utf-8").read()) if v else (0, "")

def install_plan(n, text):
    p = os.path.join(PLAND, f"play_plan_v{n}.md")
    if os.path.exists(p): shutil.copy2(p, p + f".bak_{now()}")
    open(p, "w", encoding="utf-8").write(text)
    cur = os.path.join(H, "play_plan.md")
    if os.path.exists(cur): shutil.copy2(cur, os.path.join(PLAND, f"play_plan.md.bak_{now()}"))
    open(cur, "w", encoding="utf-8").write(text)
    return p

# ------------------------------------------------------------------ commands (Ratchet & Clank QfB, PS3 default pad)
BTN = {"START": 0x0008, "UP": 0x0010, "RIGHT": 0x0020, "DOWN": 0x0040, "LEFT": 0x0080, "L1": 0x0400, "R1": 0x0800,
       "TRIANGLE": 0x1000, "CIRCLE": 0x2000, "CROSS": 0x4000, "SQUARE": 0x8000, "STICK": 0x10000}
STICK = {"up": (128, 0), "up_right": (218, 38), "right": (255, 128), "down_right": (218, 218), "down": (128, 255),
         "down_left": (38, 218), "left": (0, 128), "up_left": (38, 38)}
COMMANDS = {
    "menu_start": "press START (title 'Press START' screen only; in a level START opens the pause menu)",
    "menu_confirm": "press X (confirm in menus, skip/advance text and movies)",
    "menu_move": "d-pad one step in a menu: dir up/down/left/right",
    "go": "walk with the left stick: dir up(forward)/down/left/right/up_left/up_right/down_left/down_right, ms 300-4000",
    "jump": "X jump; optional dir to jump while moving",
    "attack": "wrench swing combo (Square x3)",
    "fire": "fire equipped weapon (R1)",
    "wait": "press nothing, ms 300-4000 (loading, movies)",
    "report": "note something that looks wrong (text); no input",
}

def parse(text):
    """model text -> (cmd dict, valid bool). invalid -> wait 500 (counted)."""
    t = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    obj = None
    for m in re.finditer(r"\{[^{}]*\}", t, flags=re.S):
        try: obj = json.loads(m.group(0)); break
        except ValueError: pass
    if not isinstance(obj, dict): return {"cmd": "wait", "ms": 500}, False
    c = str(obj.get("cmd") or obj.get("command") or "").strip().lower()
    if c not in COMMANDS: return {"cmd": "wait", "ms": 500}, False
    out = {"cmd": c}
    d = str(obj.get("dir") or "").strip().lower().replace("-", "_").replace(" ", "_")
    d = {"forward": "up", "back": "down", "backward": "down"}.get(d, d)
    def ms(lo, hi, dv):
        try: return max(lo, min(hi, int(float(obj.get("ms", dv)))))
        except (TypeError, ValueError): return dv
    if c == "go":
        if d not in STICK: return {"cmd": "wait", "ms": 500}, False
        out.update(dir=d, ms=ms(300, 4000, 1500))
    elif c == "menu_move":
        if d not in ("up", "down", "left", "right"): return {"cmd": "wait", "ms": 500}, False
        out["dir"] = d
    elif c == "jump":
        if d in STICK: out["dir"] = d
    elif c == "wait": out["ms"] = ms(300, 4000, 1000)
    elif c == "report": out["text"] = str(obj.get("text", ""))[:200]
    return out, True

def n_of(ms): return max(1, int(round(ms * POLL_HZ / 1000.0)))
def line(mask, n, st=None): return f"0x{mask:X} {int(n)}" + (f" {st[0]} {st[1]}" if st else "") + "\n"

def translate(c):
    k = c["cmd"]
    if k == "menu_start": return [line(BTN["START"], 6)]
    if k == "menu_confirm": return [line(BTN["CROSS"], 6)]
    if k == "menu_move": return [line(BTN[c["dir"].upper()], 6)]
    if k == "go": return [line(BTN["STICK"], n_of(c["ms"]), STICK[c["dir"]])]
    if k == "jump": return [line(BTN["CROSS"], 8, STICK.get(c.get("dir")))] + ([line(BTN["STICK"], 20, STICK[c["dir"]])] if c.get("dir") else [])
    if k == "attack": return [line(BTN["SQUARE"], 6)] * 3
    if k == "fire": return [line(BTN["R1"], 15)]
    return []

def cstr(c):
    a = [str(c[x]) for x in ("dir", "ms") if x in c]
    return c["cmd"] + ("(" + ",".join(a) + ")" if a else "")

# ------------------------------------------------------------------ models
EYES = ("This is one screen of the PS3 game Ratchet & Clank: Quest for Booty. In at most 40 English words give: "
        "SCREEN=title/menu/pause_menu/movie/loading/gameplay/black; any on-screen text or button prompt (quote it); "
        "in gameplay: where Ratchet is, what is ahead (path, wall, edge, water, enemy, crate, door).")

def see(img):
    sm = img.convert("RGB"); w = 384; sm = sm.resize((w, max(8, int(sm.height * w / sm.width))))
    b = io.BytesIO(); sm.save(b, "JPEG", quality=70)
    import requests
    t = time.time()
    r = requests.post(OLLAMA, json={"model": "qwen3.5:4b", "stream": False, "think": False, "keep_alive": "20m",
        "options": {"temperature": 0, "num_predict": 70, "num_ctx": 3072, "num_gpu": 0},
        "messages": [{"role": "user", "content": EYES, "images": [base64.b64encode(b.getvalue()).decode()]}]}, timeout=60)
    r.raise_for_status()
    return r.json().get("message", {}).get("content", "").strip(), time.time() - t, b.getvalue()

def brain_sys(plan):
    return ("You are Hermes (Saud's local agent) playing Ratchet & Clank: Quest for Booty live through a PS3 pad. "
            "A new decision is asked about every 5-10 s; your command is held until then. Goal: get from the title into the "
            "level and make real progress through it (move forward, smash crates, beat enemies, follow on-screen prompts), "
            "without opening the pause menu. Answer with ONE JSON object only. Commands:\n" +
            "\n".join(f"- {k}: {v}" for k, v in COMMANDS.items()) +
            '\nExamples: {"cmd":"menu_start"} {"cmd":"go","dir":"up","ms":3000} {"cmd":"jump","dir":"up"} {"cmd":"attack"} '
            '{"cmd":"wait","ms":1500}\n\nYOUR CURRENT PLAY PLAN (follow it):\n' + (plan[:3500] or "(none)"))

def decide(plan, desc, hist, t_s):
    import requests
    h = "; ".join(f"{x['cmd']}->{'changed' if x['changed'] else 'SAME SCREEN'}" for x in hist[-6:]) or "none yet"
    body = {"model": "Qwen4-35B-A3B", "temperature": 0, "max_tokens": 80, "chat_template_kwargs": {"enable_thinking": False},
            "messages": [{"role": "system", "content": brain_sys(plan)},
                         {"role": "user", "content": f"t={t_s:.0f}s. Screen now: {desc}\nLast commands: {h}\nYour JSON:"}]}
    t = time.time(); r = requests.post(BASALT, json=body, timeout=60); r.raise_for_status()
    return (r.json()["choices"][0]["message"].get("content") or "").strip(), time.time() - t

# ------------------------------------------------------------------ resource sampler (read-only)
def gpu_proc_mem():
    try:
        o = subprocess.run(["powershell", "-NoProfile", "-Command",
            "(Get-Counter '\\GPU Process Memory(*)\\Dedicated Usage').CounterSamples | ? {$_.CookedValue -gt 50MB} | % { $_.InstanceName + '=' + [int]($_.CookedValue/1MB) }"],
            capture_output=True, text=True, timeout=40, creationflags=0x08000000).stdout
        d = {}
        for ln in o.splitlines():
            m = re.search(r"pid_(\d+).*=(\d+)", ln)
            if m: d[int(m.group(1))] = d.get(int(m.group(1)), 0) + int(m.group(2))
        return d
    except Exception: return {}

class Res(threading.Thread):
    def __init__(s, t0):
        super().__init__(daemon=True); s.t0 = t0; s.rows = []; s.stop = threading.Event(); s.game_pid = None
    def run(s):
        import psutil
        while not s.stop.is_set():
            row = {"t": round(time.time() - s.t0, 1)}
            try:
                vm = psutil.virtual_memory(); row["sys_ram_used_gb"] = round((vm.total - vm.available) / 2**30, 2)
                bas = [p for p in psutil.process_iter(["name", "memory_info"]) if (p.info["name"] or "").lower() == "basalt.exe"]
                row["basalt_rss_mb"] = sum(int(p.info["memory_info"].rss / 2**20) for p in bas if p.info["memory_info"])
                if s.game_pid and psutil.pid_exists(s.game_pid):
                    row["game_rss_mb"] = int(psutil.Process(s.game_pid).memory_info().rss / 2**20)
                o = subprocess.run(["nvidia-smi", "--query-gpu=memory.used,memory.total", "--format=csv,noheader,nounits"],
                                   capture_output=True, text=True, timeout=15, creationflags=0x08000000).stdout.split(",")
                row["vram_used_mb"], row["vram_total_mb"] = int(o[0]), int(o[1])
                g = gpu_proc_mem()
                row["vram_basalt_mb"] = sum(v for k, v in g.items() if k in {p.pid for p in bas})
                if s.game_pid: row["vram_game_mb"] = g.get(s.game_pid)
            except Exception as e: row["err"] = str(e)[:100]
            s.rows.append(row); s.stop.wait(15)

def res_summary(rows):
    def mx(k):
        v = [r[k] for r in rows if isinstance(r.get(k), (int, float))]
        return (round(ST.mean(v), 1), max(v)) if v else (None, None)
    return {k: {"avg": mx(k)[0], "max": mx(k)[1]} for k in ("sys_ram_used_gb", "basalt_rss_mb", "game_rss_mb", "vram_used_mb",
            "vram_basalt_mb", "vram_game_mb")}

# ------------------------------------------------------------------ audio (read-only Windows meter, copied script, unchanged)
def meter_summary(path):
    import csv
    try: rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    except OSError: return {"status": "NOT_MEASURED (no meter file)"}
    def f(x):
        try: return float(x)
        except (TypeError, ValueError): return None
    out = {"samples": len(rows)}
    for lab, lo, hi in (("title_0_60s", 0, 60), ("after_75s", 75, 1e9)):
        e = [f(r["endpoint_peak"]) for r in rows if lo <= (f(r["t"]) or 0) < hi and f(r["endpoint_peak"]) is not None]
        gp = [f(r["game_peak"]) for r in rows if lo <= (f(r["t"]) or 0) < hi and f(r["game_peak"]) is not None]
        out[lab] = {"endpoint_peak_max": round(max(e), 3) if e else "NOT_MEASURED",
                    "game_peak_max": round(max(gp), 3) if gp else "NOT_MEASURED",
                    "game_audible_pct": round(100 * sum(1 for v in gp if v > 0.01) / len(gp), 1) if gp else "NOT_MEASURED"}
    return out

# ------------------------------------------------------------------ one session
def session(mode, label, secs):
    import hub_gamewatch as GW
    if open(GW.PF.GAME_LOCK, encoding="utf-8").read().strip() != "free": raise SystemExit("GAME_LOCK not free")
    stamp = now(); S = os.path.join(H, "runs", f"{stamp}_{label}"); os.makedirs(os.path.join(S, "thumbs"), exist_ok=True)
    GW.SESSIONS = os.path.join(H, "sessions"); os.makedirs(GW.SESSIONS, exist_ok=True)
    pad = os.path.join(S, "pad.txt"); open(pad, "w").close()
    os.environ["PAD_FILE"] = pad; os.environ["PAD_NO_XINPUT"] = "1"; os.environ["PAD_NO_KEYBOARD"] = "1"
    pv, plan = newest_plan() if mode == "live" else (None, "")
    meter = os.path.join(S, "meter.csv")
    mp = subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(H, "win_audio_meter.ps1"),
                           "-Secs", str(secs + 8), "-ProcName", EXE[:-4], "-Out", meter], cwd=S, creationflags=0x08000000,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time(); stop = threading.Event(); pid = {"v": None}
    res = Res(t0); res.start()
    steps, presses = [], []
    stepf = open(os.path.join(S, "steps.jsonl"), "w", encoding="utf-8")
    def logcb(s):
        print(s, flush=True)
        m = re.search(r"start: pid (\d+)", s)
        if m: pid["v"] = int(m.group(1)); res.game_pid = pid["v"]
    def write_pad(ln, timeout=3.0):
        tw = time.time()
        while os.path.getsize(pad) != 0 and time.time() - tw < timeout and not stop.is_set(): time.sleep(0.03)
        taken = os.path.getsize(pad) == 0
        open(pad, "w").write(ln); return taken
    def static_driver():
        seq = ["START", "CROSS", "CROSS"]; k = 0
        stop.wait(8)
        while not stop.is_set():
            if os.path.getsize(pad) == 0:
                b = seq[k % len(seq)] if time.time() - t0 < 66 else "CROSS"; k += 1
                open(pad, "w").write(f"0x{BTN[b]:04X}\n"); presses.append({"t": round(time.time() - t0, 1), "button": b})
            stop.wait(6)
    def live_driver():
        import hub_aiplayer as AP, faulthandler, concurrent.futures as CF
        fh = open(os.path.join(S, "hang_dump.txt"), "w"); faulthandler.dump_traceback_later(45, repeat=True, file=fh)
        pool = CF.ThreadPoolExecutor(max_workers=4)
        def bounded(fn, *a, limit=30):          # watchdog: one hung call can no longer stop the loop (B3 try 1 hung after step 2)
            return pool.submit(fn, *a).result(timeout=limit)
        AP.dpi_aware()
        while pid["v"] is None and not stop.is_set(): time.sleep(0.2)
        hwnd = None
        while hwnd is None and not stop.is_set():
            w = GW.main_window(pid["v"]); hwnd = w[0] if w else None; time.sleep(0.5)
        stop.wait(6)          # let the window come up; the boot logos need no input
        hist, prev_hash, k = [], None, 0
        while not stop.is_set():
            k += 1; ts = time.time()
            faulthandler.cancel_dump_traceback_later(); faulthandler.dump_traceback_later(45, repeat=True, file=fh)
            try: img = bounded(AP.grab, hwnd, limit=10)
            except Exception as e: img = None; err = str(e)
            if img is None: stop.wait(0.5); continue
            st = AP.frame_stats(img)
            changed = prev_hash is None or AP.hamming(st["ahash"], prev_hash) > 2; prev_hash = st["ahash"]
            if hist: hist[-1]["changed"] = changed
            desc, raw, e_s, b_s, err = "", "", None, None, ""
            try:
                desc, e_s, jpg = bounded(see, img, limit=30); open(os.path.join(S, "thumbs", f"step_{k:04d}.jpg"), "wb").write(jpg)
                raw, b_s = bounded(decide, plan, desc, hist, time.time() - t0, limit=30)
                cmd, valid = parse(raw)
            except Exception as e:
                cmd, valid, err = {"cmd": "wait", "ms": 500}, False, f"{type(e).__name__}: {str(e)[:150]}"
            lines = translate(cmd); taken = True
            for ln in lines: taken = write_pad(ln) and taken
            hold = cmd.get("ms", 300 if lines else 0)
            rec = {"step": k, "t_s": round(ts - t0, 2), "frame": {x: st[x] for x in ("luma", "std")}, "screen_changed_since_prev": changed,
                   "eyes": desc, "brain_raw": raw, "cmd": cmd, "cmd_str": cstr(cmd), "valid": valid, "pad": [l.strip() for l in lines],
                   "pad_taken": taken, "eyes_s": round(e_s, 2) if e_s else None, "brain_s": round(b_s, 2) if b_s else None,
                   "decision_s": round(time.time() - ts, 2), "error": err, "plan_version": pv}
            steps.append(rec); stepf.write(json.dumps(rec, ensure_ascii=False) + "\n"); stepf.flush()
            hist.append({"cmd": cstr(cmd), "changed": True})
            print(f"[live {rec['t_s']:6.1f}s] {rec['decision_s']:.1f}s eyes={rec['eyes_s']} brain={rec['brain_s']} -> {cstr(cmd)}"
                  f"{'' if valid else ' (INVALID)'} | {desc[:90]}", flush=True)
            if cmd["cmd"] == "wait": stop.wait(min(cmd["ms"], 2000) / 1000.0)
        faulthandler.cancel_dump_traceback_later()
    def eyes_load():   # freeze diagnostic: the same CPU eyes calls as live mode, but no input from them (static pad stays A)
        from PIL import Image
        imgs = sorted(glob.glob(os.path.join(H, "runs", "*_B1", "thumbs", "*.jpg")))
        k = 0
        while not stop.is_set() and imgs:
            try:
                _, e_s, _ = see(Image.open(imgs[k % len(imgs)])); steps_load.append(round(e_s, 2))
            except Exception: pass
            k += 1
    steps_load = []
    if mode == "staticload":
        threading.Thread(target=eyes_load, daemon=True).start()
    th = threading.Thread(target=static_driver if mode in ("static", "staticload") else live_driver, daemon=True); th.start()
    g = dict(GW.load_profile("BCES00301"), exe_glob=EXE)
    r = GW.run(g, secs=secs, shots=(15, 45, 75, 120, 180, 240), sample=None, log=logcb)
    stop.set(); th.join(10); res.stop.set(); res.join(20); stepf.close()
    try: mp.wait(30)
    except Exception: pass
    json.dump({"presses": presses, "eyes_load_calls_s": steps_load}, open(os.path.join(S, "presses.json"), "w"), indent=1)
    rec = record(mode, label, stamp, S, r, steps, presses, res.rows, meter, pv)
    fz = annotate(os.path.join(LOGD, f"{stamp}_{label}.md"), os.path.join(S, "steps.jsonl") if mode == "live" else None, r.get("run_dir", ""))
    j = os.path.join(LOGD, f"{stamp}_{label}.json"); d = json.load(open(j, encoding="utf-8")); d["render_freeze_from_s"] = fz
    json.dump(d, open(j, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    return rec

def scene(desc):
    m = re.search(r"SCREEN\s*[=:]\s*\**\s*([a-z_ ]+)", desc or "", flags=re.I)
    s = (m.group(1).strip().lower().split()[0] if m else "").strip()
    return s or "unknown"

def record(mode, label, stamp, S, r, steps, presses, rows, meter, pv):
    dec = [x["decision_s"] for x in steps]; eyes = [x["eyes_s"] for x in steps if x["eyes_s"]]; br = [x["brain_s"] for x in steps if x["brain_s"]]
    valid = sum(1 for x in steps if x["valid"]); cc = {}
    for x in steps: cc[x["cmd"]["cmd"]] = cc.get(x["cmd"]["cmd"], 0) + 1
    scenes = [(x["t_s"], scene(x["eyes"])) for x in steps]
    first_game = next((t for t, s in scenes if s == "gameplay"), None)
    pause = sum(1 for t, s in scenes if s in ("pause_menu", "pause"))
    # stuck: consecutive steps where the screen did NOT change after a pressing command (aHash 16x9, hamming <= 2)
    stuck_s, run_s, longest = 0.0, 0.0, 0.0
    for a, b in zip(steps, steps[1:]):
        pressing = a["cmd"]["cmd"] not in ("wait", "report")
        if pressing and not b["screen_changed_since_prev"]:
            run_s += b["t_s"] - a["t_s"]; stuck_s += b["t_s"] - a["t_s"]; longest = max(longest, run_s)
        else: run_s = 0.0
    gsteps = [x for x in steps if scene(x["eyes"]) == "gameplay"]
    moves = [x for x in gsteps if x["cmd"]["cmd"] in ("go", "jump")]
    moved_changed = sum(1 for a, b in zip(steps, steps[1:]) if a in moves and b["screen_changed_since_prev"])
    shots = [p for _, p in (r.get("shots") or [])]
    out = {"label": label, "mode": mode, "stamp": stamp, "plan_version": pv, "run_dir": S, "gamewatch_dir": r.get("run_dir"),
           "exe_sha256": r.get("exe_sha256"), "wall_s": r.get("wall_s"), "exit_code": r.get("exit_code"), "crashed": r.get("crashed"),
           "lock_restored": r.get("lock_restored"), "fps": r.get("fps"),
           "audio": meter_summary(meter), "resources": res_summary(rows), "resource_rows": rows,
           "commands": {"issued": len(steps) if mode == "live" else len(presses), "valid": valid if mode == "live" else len(presses),
                        "invalid": (len(steps) - valid) if mode == "live" else 0,
                        "valid_rate_pct": round(100 * valid / len(steps), 1) if steps else None, "by_type": cc,
                        "pad_not_taken": sum(1 for x in steps if not x["pad_taken"])},
           "latency_s": {"decision_median": med(dec), "decision_max": max(dec) if dec else None, "eyes_median": med(eyes),
                         "eyes_max": max(eyes) if eyes else None, "brain_median": med(br), "brain_max": max(br) if br else None},
           "progress": {"first_gameplay_t_s": first_game, "gameplay_steps": len(gsteps), "pause_menu_steps": pause,
                        "move_cmds_in_gameplay": len(moves), "move_cmds_that_changed_screen": moved_changed,
                        "scene_sequence": compress(scenes), "last_eyes": steps[-1]["eyes"] if steps else None,
                        "note": "progress is a proxy (scene labels from the eyes model + screen-change hash); no in-game position is read"},
           "stuck": {"stuck_s_total": round(stuck_s, 1), "longest_stuck_s": round(longest, 1)},
           "shots": shots, "steps_file": os.path.join(S, "steps.jsonl") if mode == "live" else None}
    base = os.path.join(LOGD, f"{stamp}_{label}")
    json.dump(out, open(base + ".json", "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    o = {k: v for k, v in out.items() if k != "resource_rows"}
    md = [f"# Session {label} ({mode}) {stamp}", f"- plan version: {pv}", f"- FPS: {o['fps']}", f"- audio: {o['audio']}",
          f"- resources: {o['resources']}", f"- commands: {o['commands']}", f"- latency s: {o['latency_s']}",
          f"- progress: first gameplay at {o['progress']['first_gameplay_t_s']} s; gameplay steps {o['progress']['gameplay_steps']}; "
          f"pause-menu steps {o['progress']['pause_menu_steps']}; move cmds in gameplay {o['progress']['move_cmds_in_gameplay']} "
          f"(changed screen {o['progress']['move_cmds_that_changed_screen']})",
          f"- scene sequence: {o['progress']['scene_sequence']}", f"- stuck: {o['stuck']}", f"- last eyes text: {o['progress']['last_eyes']}",
          f"- shots: {', '.join(shots)}", f"- steps file: {o['steps_file']}"]
    if mode == "live":
        md.append("\n## Step log (t, cmd, valid, screen changed after, eyes)")
        for a, b in zip(steps, steps[1:] + [None]):
            md.append(f"- {a['t_s']:.0f}s {a['cmd_str']}{'' if a['valid'] else ' INVALID'} -> {'?' if b is None else ('changed' if b['screen_changed_since_prev'] else 'SAME')} | {a['eyes'][:110]}")
    open(base + ".md", "w", encoding="utf-8").write("\n".join(md) + "\n")
    print(json.dumps({k: o[k] for k in ("label", "fps", "audio", "commands", "latency_s", "progress", "stuck", "lock_restored")}, indent=1, default=str))
    return out

def annotate(md_path, steps_file, gw_dir):
    """record-only extra facts for the reflection (no change to the live loop): why commands were invalid, pad not taken,
    and a render freeze seen in the gamewatch window.csv (FPS and draws in the title unchanged for >= 10 s)."""
    import csv
    L = ["", "## Extra facts (auto)"]
    try: steps = [json.loads(x) for x in open(steps_file, encoding="utf-8")]
    except (OSError, TypeError): steps = []
    for x in steps:
        if not x["valid"]:
            L.append(f"- {x['t_s']:.0f}s INVALID because the brain replied without a valid command JSON (the wait(500) is the loop's "
                     f"fallback, not the model's choice). Brain text began: {(x['brain_raw'] or x['error'] or '')[:120]!r}")
        if not x.get("pad_taken", True):
            L.append(f"- {x['t_s']:.0f}s the game did not take the previous pad input within 3 s (game not reading the pad)")
    freeze = None
    try:
        rows = list(csv.DictReader(open(os.path.join(gw_dir, "window.csv"), encoding="utf-8")))
        rows = [r for r in rows if float(r["t"]) >= 30 and r["fps"]]
        start = None
        for a, b in zip(rows, rows[1:]):
            if a["fps"] == b["fps"] and a["draws"] == b["draws"]:
                start = start if start is not None else float(a["t"])
            else: start = None
        if start is not None and float(rows[-1]["t"]) - start >= 10: freeze = start      # frozen until the end of the run
    except (OSError, KeyError, ValueError): pass
    L.append(f"- render freeze (window FPS+draws frozen >= 10 s): {'from ' + format(freeze, '.0f') + ' s to the end of the run' if freeze else 'none'}")
    try:
        g = open(os.path.join(gw_dir, "game.log"), encoding="utf-8", errors="replace").read()
        n = g.count("spu0 stopped"); L.append(f"- game.log 'spu0 stopped' lines: {n}")
    except OSError: pass
    L.append("- NOTE: the eyes model sometimes calls the intro comic/cutscene 'gameplay'; check the shots before trusting it.")
    open(md_path, "a", encoding="utf-8").write("\n".join(L) + "\n")
    return freeze

def compress(sc):
    out = []
    for t, s in sc:
        if not out or out[-1][1] != s: out.append([t, s])
    return " > ".join(f"{s}@{t:.0f}s" for t, s in out)

# ------------------------------------------------------------------ Hermes reflection
def reflect():
    pv, _ = newest_plan()
    recs = sorted(glob.glob(os.path.join(LOGD, "*_B*.md")))[-3:]
    cur = os.path.join(PLAND, f"play_plan_v{pv}.md")
    q = ("You are Hermes. Task: improve your own play plan for Ratchet & Clank: Quest for Booty (PS3 port, live pad control).\n"
         "RULES: use only read_file (and search_files if needed); do NOT write, patch or create any file; at most 12 tool calls. "
         "Read ONLY these files:\n" + "\n".join(f"- {p}" for p in recs + [cur]) +
         "\nEach session record has the commands you issued, whether each changed the screen, the scene the eyes model saw, "
         "stuck time and latency. Find what worked and what wasted time (invalid commands, repeating a command on the SAME screen, "
         "pause menu, walking into walls, waiting too long).\n"
         "Reply in English with ONE markdown code block (```markdown ... ```) and nothing else. Inside it:\n"
         f"# Play plan v{pv + 1}\n## Lessons from the records\n(4-6 short lines with numbers from the records)\n"
         "## Rules\n(rules per screen type: title, menu, movie, loading, gameplay, pause_menu, with concrete command JSON; "
         "what to do when the screen stays the SAME after 2 commands; at most 35 lines in total)\n")
    st = now(); qf = os.path.join(PLAND, f"reflect_v{pv + 1}_prompt.txt"); open(qf, "w", encoding="utf-8").write(q)
    outf = os.path.join(PLAND, f"reflect_v{pv + 1}_stream.jsonl")
    env = dict(os.environ, HERMES_HOME=HERMES_HOME, PYTHONIOENCODING="utf-8")
    t = time.time()
    p = subprocess.run([HERMES, "chat", "--query-file", qf, "--oneshot", "--format", "stream-json", "-t", "file", "--max-turns", "15"], cwd=H, env=env, capture_output=True, timeout=600, creationflags=0x08000000)
    open(outf, "wb").write(p.stdout); open(outf[:-6] + "_stderr.txt", "wb").write(p.stderr)
    dt = time.time() - t; text, calls, tok = "", [], None
    for ln in p.stdout.decode("utf-8", "replace").splitlines():
        try: e = json.loads(ln)
        except ValueError: continue
        if e.get("type") == "tool_use" or (e.get("type") == "tool_result"): calls.append((e.get("type"), e.get("name")))
        if e.get("type") == "result": text = e.get("text", ""); tok = e.get("tokens")
    plan = re.search(r"```(?:markdown|md)?\s*\n(# Play plan.*?)(?:```|$)", text, re.S) or re.search(r"(# Play plan v\d+.*)", text, re.S)
    summ = re.search(r"## Lessons[^\n]*\n(.*?)(?:\n## |$)", plan.group(1), re.S) if plan else None
    info = {"from_version": pv, "seconds": round(dt, 1), "exit": p.returncode, "tool_results": [n for k, n in calls if k == "tool_use"],
            "writes_attempted": [n for k, n in calls if n and re.search(r"write|patch|create|delete", n)], "tokens": tok,
            "summary": summ.group(1).strip() if summ else None, "got_plan": bool(plan), "records_read": recs}
    if plan:
        info["new_plan"] = install_plan(pv + 1, plan.group(1).strip() + "\n")
    json.dump(info, open(os.path.join(PLAND, f"reflect_v{pv + 1}_result.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(json.dumps(info, indent=1, ensure_ascii=False)); return info

if __name__ == "__main__":
    m = sys.argv[1]
    if m == "reflect": reflect()
    elif m == "annotate":   # argv: label stamp gamewatch_dir  (for records written before annotate existed)
        lab, stp, gw = sys.argv[2], sys.argv[3], sys.argv[4]
        md = os.path.join(LOGD, f"{stp}_{lab}.md"); shutil.copy2(md, md + f".bak_{now()}")
        sf = glob.glob(os.path.join(H, "runs", f"*_{lab}", "steps.jsonl"))
        fz = annotate(md, sf[0] if sf else None, gw)
        j = os.path.join(LOGD, f"{stp}_{lab}.json"); d = json.load(open(j, encoding="utf-8")); d["render_freeze_from_s"] = fz
        json.dump(d, open(j, "w", encoding="utf-8"), indent=1, ensure_ascii=False); print(lab, "freeze", fz)
    elif m == "parse_test":
        for s in ['{"cmd":"go","dir":"forward","ms":9000}', 'x {"cmd":"menu_start"}', '{"cmd":"fly"}', 'nonsense', '{"cmd":"jump","dir":"up"}']:
            c, v = parse(s); print(s, "->", c, v, translate(c))
    else: session(m, sys.argv[2], int(sys.argv[3]))
