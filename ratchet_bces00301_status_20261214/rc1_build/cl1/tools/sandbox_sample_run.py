"""sandbox_sample_run -- one time-boxed boot of an AutoConverter game exe in a NEW sandbox copy + one sampler profile.

  python sandbox_sample_run.py --ws <workspace> --exe <exe> --map <exe .map> --sandbox <new folder>
                               --tag T --secs 80 --after 45 --sample 20 --out <...\\profiles\\profile_T.txt>
                               [--sandbox-from <ws>\\sandbox] [--env K=V ...] [--lock GAME_LOCK.txt]

What it does (and nothing else):
  1. takes GAME_LOCK (refuses if it is not "free ..."), refuses if any SAUD_PS3_* process is running;
  2. copies --sandbox-from (default <ws>\\sandbox) to --sandbox once (refuses an existing --sandbox that it did not make);
     the game's own saves (<ws>\\game\\saves) and the workspace sandbox are only read;
  3. starts the exe with the AutoConverter test-boot env (saud/autoconv.py _boot_env shape: VFS = <ws>\\game,
     hdd0/hdd1/gamedata/saves = the new sandbox, PS3_HLE_UNRESOLVED=fail, MSGDIALOG_ANSWER=yes, SAUD_SETTINGS_OFF=1,
     D3D12_DROP_STATS_EVERY=120) but WITHOUT the SPU dump folders, so the workspace gets no new files;
  4. after --after s runs sample_when_running.wait_and_sample (= the existing sfauto\\tools\\sf_sampler.py) for --sample s,
     saves one picture of the game window next to the profile, stops the exe at --secs, releases the lock.
Written 2026-12-08 for SAUD Hub gap 3 (sampler profiles for inFamous / SW3Z). Test: test_sandbox_sample_run.py
"""
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
import argparse, ctypes, datetime, os, shutil, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sample_when_running as SWR  # noqa: E402

MARK = "made_by_sandbox_sample_run.txt"
LOCK = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "GAME_LOCK.txt"))


def boot_env(ws, sb, title, extra=None):
    env = {"PS3_VFS_ROOT": os.path.join(ws, "game"), "PS3_HDD0_ROOT": os.path.join(sb, "hdd0"),
           "PS3_HDD1_ROOT": os.path.join(sb, "hdd1"), "PS3_GAMEDATA_ROOT": os.path.join(sb, "gamedata"),
           "PS3_SAVEDATA_DIR": os.path.join(sb, "saves"), "PS3_TITLE": "SAUD sampler test - " + title,
           "D3D12_DROP_STATS_EVERY": "120", "PS3_HLE_UNRESOLVED": "fail", "MSGDIALOG_ANSWER": "yes", "SAUD_SETTINGS_OFF": "1"}
    env.update(extra or {})
    env["PS3_HLE_UNRESOLVED"] = "fail"
    return env


def make_sandbox(src, dst):
    if os.path.exists(dst):
        if not os.path.isfile(os.path.join(dst, MARK)):
            raise FileExistsError("refusing to use %s: it exists and was not made by this tool" % dst)
        return False
    shutil.copytree(src, dst)
    for d in ("hdd0", "hdd1", "gamedata", "cwd", "saves"):
        os.makedirs(os.path.join(dst, d), exist_ok=True)
    open(os.path.join(dst, MARK), "w", encoding="utf-8").write("copy of %s made %s\n" % (src, datetime.datetime.now()))
    return True


def take_lock(path, what):
    t = open(path, encoding="utf-8", errors="replace").read().strip() if os.path.isfile(path) else ""
    if t and not t.lower().startswith("free"):
        raise RuntimeError("GAME_LOCK is taken: " + t.splitlines()[0][:200])
    mine = "Claude %s %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), what)
    open(path, "w", encoding="utf-8").write(mine + "\n")
    return mine


def release_lock(path, mine, why):
    t = open(path, encoding="utf-8", errors="replace").read().strip()
    if t != mine:
        return False
    open(path, "w", encoding="utf-8").write("free %s (released by Claude after %s)\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), why))
    return True


SHOT_PS1 = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "sfauto", "shot.ps1"))


def window_shot(pid, out, runner=subprocess.run):
    """Picture of the game window via the EXISTING sfauto\\shot.ps1 (PrintWindow, never steals focus; the same capture
    run_cl.py and the AutoConverter use). Returns the client-area picture (<out>_client.png) if it was made, else <out>,
    else ''. (Before 2026-12-08 14:15 this grabbed the screen inside GetWindowRect without DPI awareness: under display
    scaling the box missed the window -- run prof12081420_inf showed desktop icons and half the game.)"""
    if os.name != "nt" or not os.path.isfile(SHOT_PS1):
        return ""
    r = runner(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SHOT_PS1, "-ProcId", str(pid), "-Out", out],
               capture_output=True, text=True, timeout=40)
    client = out[:-4] + "_client.png" if out.lower().endswith(".png") else ""
    if client and os.path.isfile(client):
        return client
    return out if os.path.isfile(out) else ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True); ap.add_argument("--exe", required=True); ap.add_argument("--map", required=True)
    ap.add_argument("--sandbox", required=True); ap.add_argument("--sandbox-from", default="")
    ap.add_argument("--tag", required=True); ap.add_argument("--secs", type=float, default=80)
    ap.add_argument("--after", type=float, default=45); ap.add_argument("--sample", type=float, default=20)
    ap.add_argument("--out", required=True); ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--lock", default=LOCK)
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        raise FileExistsError("refusing to write over " + a.out)
    tl = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    running = [ln for ln in tl.splitlines() if ln.upper().startswith('"SAUD_PS3_')]
    if running:
        raise RuntimeError("a game process is running: " + running[0][:120])
    extra = dict(kv.split("=", 1) for kv in a.env)
    mine = take_lock(a.lock, "sampler run %s (%s, %.0f s, sandbox %s)" % (a.tag, os.path.basename(a.exe), a.secs, a.sandbox))
    print("lock taken: " + mine, flush=True)
    p = None
    try:
        made = make_sandbox(a.sandbox_from or os.path.join(a.ws, "sandbox"), a.sandbox)
        print("sandbox %s %s" % (a.sandbox, "copied" if made else "reused (made earlier by this tool)"), flush=True)
        env = dict(os.environ); env.update(boot_env(a.ws, a.sandbox, a.tag, extra))
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        log = os.path.splitext(a.out)[0] + "_game.log"
        elf = os.path.join(a.ws, "game", "PS3_GAME", "USRDIR", "EBOOT.elf")
        lf = open(log, "w", encoding="utf-8", errors="replace")
        t0 = time.time()
        p = subprocess.Popen([a.exe, elf], cwd=os.path.join(a.sandbox, "cwd"), env=env, stdout=lf, stderr=subprocess.STDOUT)
        print("started pid %d; log %s" % (p.pid, log), flush=True)
        res = {}
        th = threading.Thread(target=lambda: res.update(rc=SWR.wait_and_sample(
            os.path.basename(a.exe), a.after, a.sample, a.map, a.out, timeout=30,
            finder=lambda img: [p.pid] if p.poll() is None else [])), daemon=True)
        th.start()
        shot_t = a.after + a.sample / 2.0; shot = ""
        while time.time() - t0 < a.secs and p.poll() is None:
            if not shot and time.time() - t0 >= shot_t:
                try:
                    shot = window_shot(p.pid, os.path.splitext(a.out)[0] + "_%ds.png" % int(shot_t))
                except Exception as e:
                    print("window picture failed: %r" % (e,), flush=True); shot = "failed"
            time.sleep(0.5)
        alive = p.poll() is None
        th.join(timeout=a.sample + 30)
        print("game %s at %.0f s; sampler rc=%s; picture=%s" % ("alive" if alive else "EXITED code %s" % p.returncode,
              time.time() - t0, res.get("rc"), shot or "none"), flush=True)
    finally:
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=20)
            except Exception:
                p.kill()
        rel = release_lock(a.lock, mine, "sampler run " + a.tag)
        print("lock released" if rel else "lock was changed by someone else; left as it is", flush=True)
    return 0 if res.get("rc") == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
