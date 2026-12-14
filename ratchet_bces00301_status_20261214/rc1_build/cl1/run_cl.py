# [claude 2026-12-07] BCES00301 test harness with a freeze watch. Based on Salem's inf2\run_sjlj_x.py (same sandbox, same
# env, same pad script, same log/result names) so runs stay comparable. Added, all from OUTSIDE the game (read-only):
#   - freeze watch: when no "[sf-gputime] ... batches>0" line arrives for FREEZE_S seconds, capture every thread's host
#     stack (saud.hoststack) + guest memory of the bucketer queue (cl1\tools\guest_peek.py), twice, then end the run early.
#   - window watch: every 2 s record IsIconic / rect / foreground window; a minimized test window is restored WITHOUT
#     activating it (ShowWindow SW_SHOWNOACTIVATE) and the event is logged (who was in front).
# Usage: python run_cl.py TAG SECS [ENV=VALUE ...]     env EXE_TAG picks build\SAUD_PS3_BCES00301_<EXE_TAG>.exe (default TAG)
#        env CL_MAP = link map that matches the exe (default inf2\wws1\bld\SAUD_PS3_BCES00301.map)
#        [cl1k, both optional, default = behaviour as before]
#        env CL_PAD_SCRIPT = text file of pad lines "T_SECONDS MASK [N [LX LY]]" (see pad_scripts\move1.txt). From the
#            first T on, the built-in presses (cross, cross, start every 8 s) stop and each line is written to the pad
#            file at its time.   env CL_SHOT_S = seconds between screenshots (default 8).
# Does not edit tools, does not touch the game install. Closes only the game it started.
import os, sys, time, subprocess, re, json, ctypes, ctypes.wintypes as W
R = r"<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp"
W_ = os.path.join(R, "BCES00301", "BCES00301")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))
import guest_peek

TAG = sys.argv[1]; secs = int(sys.argv[2]); EXTRA = dict(a.split("=", 1) for a in sys.argv[3:])
exe = os.path.join(W_, "build", "SAUD_PS3_BCES00301_%s.exe" % os.environ.get("EXE_TAG", TAG))
MAP = os.environ.get("CL_MAP", os.path.join(R, "BCES00301", "inf2", "wws1", "bld", "SAUD_PS3_BCES00301.map"))
FREEZE_S = float(os.environ.get("CL_FREEZE_S", "15"))
SHOT_S = float(os.environ.get("CL_SHOT_S", "8"))
PAD_SCRIPT = []                                   # [(t, "MASK [N [LX LY]]")], sorted by t; empty = built-in presses only
if os.environ.get("CL_PAD_SCRIPT"):
    for _ln in open(os.environ["CL_PAD_SCRIPT"], encoding="utf-8"):
        _f = _ln.split("#", 1)[0].split()
        if _f:
            int(_f[1], 0)                             # a bad mask stops the run before the game starts
            PAD_SCRIPT.append((float(_f[0]), " ".join(_f[1:])))
    PAD_SCRIPT.sort()
TOC = 0x8400E8                                   # EBOOT.elf entry OPD -> rtoc (computed 2026-12-07)
sb_root = os.path.join(R, "BCES00301", "ab_E_inf3"); sb = os.path.join(sb_root, "sandbox")
out_shots = os.path.join(sb_root, TAG + "_shots"); rundir = os.path.join(HERE, "runs", TAG)
for d in (out_shots, rundir, os.path.join(sb, "cwd")):
    os.makedirs(d, exist_ok=True)
pad = os.path.join(sb, "pad_" + TAG + ".txt"); open(pad, "w").close()
rawdir = os.path.join(sb, "spu_raw_" + TAG); os.makedirs(rawdir, exist_ok=True)
logp = os.path.join(sb_root, "boot_" + TAG + ".log"); g = os.path.join(W_, "game")
env = {k: v for k, v in os.environ.items()
       if not re.match(r"(FRAMELOG|PS3_|SF_|SPU_|D3D12|VP_|SAUD_|GCM|AUDIO|PAD_|RSX|MSGDIALOG|OSK|PPU_|SPURS_)", k)}
env.update({
    "PS3_VFS_ROOT": g, "PS3_HDD0_ROOT": os.path.join(sb, "hdd0"), "PS3_HDD1_ROOT": os.path.join(sb, "hdd1"),
    "PS3_GAMEDATA_ROOT": os.path.join(sb, "gamedata"), "PS3_TITLE": "SAUD " + TAG + " - BCES00301",
    "PS3_SAVEDATA_DIR": os.path.join(sb, "saves"), "PS3_HLE_UNRESOLVED": "fail", "MSGDIALOG_ANSWER": "yes",
    "SAUD_SETTINGS_OFF": "1", "PAD_FILE": pad, "PAD_NO_XINPUT": "1", "PAD_NO_KEYBOARD": "1", "PS3_FSLOG": "1",
    "PS3_VERBOSE": "1", "SPU_RAW_DBG": "1", "SPU_RAW_DUMP_DIR": rawdir, "SPU_MFC_LOOKUP_CACHE": "1", "SAUD_WINDOWED": "1",
})
env.update(EXTRA)

u32 = ctypes.WinDLL("user32", use_last_error=True); k32 = ctypes.WinDLL("kernel32", use_last_error=True)
u32.IsIconic.argtypes = [W.HWND]; u32.GetForegroundWindow.restype = W.HWND
u32.ShowWindow.argtypes = [W.HWND, ctypes.c_int]; u32.GetWindowRect.argtypes = [W.HWND, ctypes.POINTER(W.RECT)]
u32.GetWindowThreadProcessId.argtypes = [W.HWND, ctypes.POINTER(W.DWORD)]
u32.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]; u32.IsWindowVisible.argtypes = [W.HWND]
ENUMPROC = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)


def main_window(pid):
    found = []
    def cb(h, _):
        p = W.DWORD(); u32.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid and u32.IsWindowVisible(h):
            t = ctypes.create_unicode_buffer(300); u32.GetWindowTextW(h, t, 300)
            if "BCES00301" in t.value:
                found.append(h)
        return True
    u32.EnumWindows(ENUMPROC(cb), 0)
    return found[0] if found else None


def fg_info():
    h = u32.GetForegroundWindow()
    if not h:
        return "none"
    p = W.DWORD(); u32.GetWindowThreadProcessId(h, ctypes.byref(p))
    t = ctypes.create_unicode_buffer(200); u32.GetWindowTextW(h, t, 200)
    return "pid=%d title=%s" % (p.value, t.value[:80].replace(",", " "))


lf = open(logp, "w", encoding="utf-8", errors="replace")
t_start = time.time()
p = subprocess.Popen([exe, os.path.join(g, "PS3_GAME", "USRDIR", "EBOOT.elf")], cwd=os.path.join(sb, "cwd"), env=env,
                     stdout=lf, stderr=subprocess.STDOUT, creationflags=0x00004000)
lf.write(f"[run] started pid={p.pid} exe={exe} t0={time.strftime('%H:%M:%S')} harness=cl1/run_cl.py extra={EXTRA}\n"); lf.flush()
rd = open(logp, "rb"); carry = b""
seq = [0x4000, 0x4000, 0x0008]; k = 0; nextp = 25; nexts = SHOT_S; nextw = 2; shots = []; ps_i = 0
ps1 = os.path.join(os.path.dirname(R), "sfauto", "shot.ps1")
last_gpu = None; freeze_caps = 0; next_cap = None; freeze_t = None; end_at = None
winlog = open(os.path.join(rundir, "window.csv"), "w", encoding="utf-8")
winlog.write("t,iconic,left,top,right,bottom,foreground\n"); minimized_events = []
peek = None; last_batches = None


def peek_dump(path, t, why):
    global peek
    try:
        if peek is None:
            peek = guest_peek.GuestPeek(p.pid, MAP)
        L = ["# guest peek tag=%s t=%.1fs why=%s vm_base=0x%X" % (TAG, t, why, peek.vm_base)]
        B = peek.u32(TOC + 0x3794); D = peek.u32(TOC + 0x36F8); pend = peek.u32(TOC + 0x3748); p374c = peek.u32(TOC + 0x374C)
        base = peek.u32(TOC + 0x36D4); fl = peek.u32(base + 0x100010) if base else None
        L.append("B=*(TOC+0x3794)=%s  D=*(TOC+0x36F8)=%s  pendptr=*(TOC+0x3748)=%s  p374C=%s  base36D4=%s flagptr=%s" % tuple(
            "None" if v is None else "0x%08X" % v for v in (B, D, pend, p374c, base, fl)))
        L.append("queue line 0xD48D00:"); L += peek.hexdump(0xD48D00, 128)
        if B: L.append("bucketer base B:"); L += peek.hexdump(B, 64)
        # [cl1b] the TOC-derived D was wrong in run cl1a (read 0x3F800000). The live descriptor pointer is queue line +0xC.
        Dq = peek.u32(0xD48D0C); st = peek.u32(0xD48D04)
        if Dq and 0x10000 <= Dq < 0xD0000000:
            L.append("job descriptor Dq=*(0xD48D0C)=0x%08X (160 B), type u16@+0x18=%s:" % (
                Dq, "None" if peek.u16(Dq + 0x18) is None else "0x%04X" % peek.u16(Dq + 0x18)))
            L += peek.hexdump(Dq, 160)
        if st and st >= 0x40:
            L.append("command queue around start=0x%08X (prev 2 + next 2 commands):" % st); L += peek.hexdump(st - 32, 64)
        # raw SPU local store is guest memory at 0xE0000000 + n*0x100000 (spu_raw.c: ctx->ls = vm_base + base)
        for n in (0, 1):
            ls = 0xE0000000 + n * 0x100000
            if why != "periodic" or n == 0:
                L.append("raw spu%d LS 0x13480 (tables, handler table A at 0x134AC, descriptor copy at 0x13510):" % n)
                L += peek.hexdump(ls + 0x13480, 0x140)
                L.append("raw spu%d LS 0x20440 (fetched command):" % n); L += peek.hexdump(ls + 0x20440, 32)
        for nm, v in (("*pendptr", pend), ("*p374C", p374c), ("*flagptr", fl)):
            if v: L.append("%s = %s" % (nm, "None" if peek.u32(v) is None else "0x%08X" % peek.u32(v)))
        open(path, "a", encoding="utf-8").write("\n".join(L) + "\n\n")
    except Exception as e:
        open(path, "a", encoding="utf-8").write("# peek failed at t=%.1f: %r\n" % (t, e))


while time.time() - t_start < secs and p.poll() is None:
    t = time.time() - t_start
    chunk = rd.read()
    if chunk:
        data = carry + chunk; lines = data.split(b"\n"); carry = lines.pop()
        for ln in lines:
            if ln.startswith(b"[sf-gputime]"):
                m = re.search(rb"batches=(\d+)", ln)
                if m and int(m.group(1)) > 0:
                    last_gpu = t; last_batches = int(m.group(1))
    if PAD_SCRIPT and t >= PAD_SCRIPT[0][0]:          # [cl1k] scripted pad lines replace the built-in presses
        if ps_i < len(PAD_SCRIPT) and t >= PAD_SCRIPT[ps_i][0]:
            open(pad, "w").write(PAD_SCRIPT[ps_i][1] + "\n")
            lf.write(f"[ab] pad script line {ps_i + 1} '{PAD_SCRIPT[ps_i][1]}' at {t:.0f} s\n"); lf.flush(); ps_i += 1
    elif t >= nextp:
        open(pad, "w").write(f"0x{seq[k % 3]:04X}\n"); k += 1; nextp += 8
        lf.write(f"[ab] press 0x{seq[(k-1) % 3]:04X} at {t:.0f} s\n"); lf.flush()
    if t >= nextw:
        nextw += 2
        h = main_window(p.pid)
        if h:
            ic = bool(u32.IsIconic(h)); r = W.RECT(); u32.GetWindowRect(h, ctypes.byref(r)); fg = fg_info()
            winlog.write("%.1f,%d,%d,%d,%d,%d,%s\n" % (t, ic, r.left, r.top, r.right, r.bottom, fg)); winlog.flush()
            if ic:
                minimized_events.append({"t": round(t, 1), "foreground": fg})
                lf.write(f"[cl-window] t={t:.1f}s test window found MINIMIZED (foreground: {fg}); restoring without activation\n"); lf.flush()
                u32.ShowWindow(h, 4)                     # SW_SHOWNOACTIVATE: restore, never steal focus
    if t >= nexts:
        sp = os.path.join(out_shots, f"{TAG}_{int(t):03d}s.png")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1, "-ProcId", str(p.pid),
                                "-Out", sp], capture_output=True, text=True, timeout=40)
            title = (r.stdout or "").strip()[3:][:160]
        except Exception as e:
            title = "shot failed %r" % (e,)
        cp = sp.replace(".png", "_client.png"); cp = cp if os.path.isfile(cp) else sp
        rec = {"t": int(t), "path": cp, "title": title}
        try:
            from PIL import Image, ImageStat
            im = Image.open(cp).convert("L"); s = ImageStat.Stat(im)
            rec["luma"] = round(s.mean[0], 1); rec["std"] = round(s.stddev[0], 1); rec["size"] = im.size
        except Exception as e:
            rec["err"] = str(e)[:80]
        shots.append(rec); nexts += SHOT_S
        if last_gpu is not None and freeze_t is None:
            peek_dump(os.path.join(rundir, "peek_periodic.txt"), t, "periodic")
    # ---- freeze watch
    if last_gpu is not None and freeze_caps < 2 and (t - last_gpu) > FREEZE_S and (next_cap is None or t >= next_cap):
        if freeze_t is None:
            freeze_t = last_gpu
            lf.write(f"[cl-freeze] t={t:.1f}s no rendered batch since t={last_gpu:.1f}s (last batches/s={last_batches}); capturing\n"); lf.flush()
        freeze_caps += 1
        hs = os.path.join(rundir, f"hoststack_{freeze_caps}.txt")
        try:
            subprocess.run([sys.executable, "-m", "saud.hoststack", str(p.pid), "--map", MAP, "--frames", "48", "--samples", "3",
                            "--out", hs], cwd=R, capture_output=True, text=True, timeout=120)
        except Exception as e:
            open(hs, "a").write("hoststack failed %r\n" % (e,))
        try:                                              # [cl1c] LV2 mutex/cond tables: who owns the lock the PPU waits on
            import sync_peek
            mraw, craw = sync_peek.read_tables(p.pid, MAP)
            open(os.path.join(rundir, "sync_freeze.txt"), "a", encoding="utf-8").write(
                "# sync_peek tag=%s capture %d t=%.1fs\n" % (TAG, freeze_caps, time.time() - t_start)
                + "\n".join(sync_peek.report(mraw, craw)) + "\n\n")
        except Exception as e:
            open(os.path.join(rundir, "sync_freeze.txt"), "a", encoding="utf-8").write("sync_peek failed %r\n" % (e,))
        peek_dump(os.path.join(rundir, "peek_freeze.txt"), time.time() - t_start, "freeze capture %d" % freeze_caps)
        lf.write(f"[cl-freeze] capture {freeze_caps} written: {hs}\n"); lf.flush()
        next_cap = (time.time() - t_start) + 12
        if freeze_caps == 2:
            end_at = (time.time() - t_start) + 6
    if end_at is not None and t >= end_at:
        lf.write("[cl-freeze] two captures done; ending the run early\n"); lf.flush()
        break
    time.sleep(0.4)
alive = p.poll() is None; exit_code = p.returncode; elapsed = time.time() - t_start
if alive:
    p.terminate(); lf.write("[run] harness closed its own test game\n")
lf.write(f"[run] loop end alive={alive} exit={exit_code} elapsed={elapsed:.1f}s\n"); lf.flush(); lf.close()
txt = open(logp, encoding="utf-8", errors="replace").read()
fr = re.findall(r"\[sf-frame\] flips=(\d+) rendered=(\d+) \S+ last_draws=(\d+)", txt)
res = {
    "tag": TAG, "exe": exe, "extra_env": EXTRA, "seconds": secs, "alive_at_end": alive, "exit": exit_code,
    "elapsed_s": round(elapsed, 1), "pid": p.pid,
    "flips_last": int(fr[-1][0]) if fr else 0, "rendered_last": int(fr[-1][1]) if fr else 0,
    "sf_frame": [(int(a), int(b), int(c)) for a, b, c in fr][-12:], "max_draws": max([int(c) for *_, c in fr] or [0]),
    "freeze_detected_at_s": None if freeze_t is None else round(freeze_t, 1), "freeze_captures": freeze_caps,
    "minimized_events": minimized_events,
    "null_call": len(re.findall(r"\[null-call\]", txt)), "process_exit": re.findall(r"sys_process_exit.*", txt)[-3:],
    "spu_stopped": re.findall(r"\[spu-raw\] spu\d stopped: .*", txt)[-4:],
    "igg_timeouts": len(re.findall(r"IGG::SpuBucketerDrawSort timeout", txt)),
    "waitforcleared": len(re.findall(r"WaitForClearedCommandAddr", txt)),
    "rejected": len(re.findall(r"REJECTED", txt)), "smc_last": (re.findall(r"\[spu-smc\] total hand-offs (\d+)", txt) or ["0"])[-1],
    "ch_wait_last": re.findall(r"\[ch-wait\].*", txt)[-2:], "shots": shots,
}
if PAD_SCRIPT or SHOT_S != 8:
    res["pad_script"] = [list(x) for x in PAD_SCRIPT]; res["pad_script_lines_sent"] = ps_i; res["shot_s"] = SHOT_S
json.dump(res, open(os.path.join(sb_root, "result_" + TAG + ".json"), "w"), indent=1)
print(json.dumps({k: v for k, v in res.items() if k != "shots"}, indent=1))
for s in shots:
    print(s)
