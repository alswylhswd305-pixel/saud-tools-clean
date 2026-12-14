"""saud.hangdump -- automatic hang diagnosis of a running converted game (2026-12-04).

When a game stalls the engine calls diagnose(): the game's own guest-thread dump (runtime_layer/src/saud_hangdump.c,
written on demand through a trigger file) is joined with the host call stacks of every thread (saud.hoststack), giving
for every guest thread
  * whether it is BLOCKED (the same stack in every sample, inside a wait) or RUNNING / SPINNING (the stack moves but stays
    in the same guest function),
  * the guest function it is in (lifted functions are named func_<guest address> in the exe's link map),
  * what it waits for: the syscall (number from r11, named from ps3recomp's lv2_syscall_table.h) and its object id, the
    HLE function it is inside (with a file path for cellFs calls, taken from the run log's own '[fs] open' lines),
and every non-guest thread (SPU threads, the RSX drain, audio) with the lifted SPU or runtime function at the top.
Read-only: the dump is written by the game itself, the stacks are read with Suspend/GetContext/Resume.

  python -m saud.hangdump PID --map EXE.map --trigger FILE --dir DIR [--log RUNLOG] [--samples 5] [--out FILE]
"""
import argparse, os, re, sys, time
from collections import Counter

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PS3RECOMP = os.path.join(os.path.dirname(WS), "ps3recomp")
WAIT_FRAMES = re.compile(r"(WaitFor|SleepConditionVariable|NtWait|NtDelayExecution|Sleep(Ex)?\b|RtlSleep|ZwWait|"
                         r"NtRemoveIoCompletion|GetQueuedCompletionStatus|WaitOnAddress|RtlWaitOnAddress)", re.I)
GUEST_FUNC = re.compile(r"\bfunc_([0-9A-Fa-f]{8})\b")
SPU_FUNC = re.compile(r"(\w*spu_func_[0-9A-Fa-f]+)")


def syscall_names():
    """{number: 'sys_event_queue_receive', ...} from the runtime's own table header."""
    p = os.path.join(PS3RECOMP, "runtime", "syscalls", "lv2_syscall_table.h")
    out = {}
    try:
        for name, num in re.findall(r"#define\s+(SYS_\w+)\s+(\d+)\b", open(p, encoding="utf-8", errors="replace").read()):
            out.setdefault(int(num), name.lower())
    except OSError:
        pass
    return out


def fd_paths(log_text):
    """{fd: guest path} from the run log's '[fs] open '<path>' -> fd N' lines (the last open of each fd wins)."""
    out = {}
    for path, fd in re.findall(r"\[fs\] open '([^']+)' -> fd (\d+)", log_text or ""):
        out[int(fd)] = path
    return out


def parse_dump(path):
    threads = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        if ln.startswith("#") or "|" not in ln:
            continue
        d = dict(kv.split("=", 1) for kv in ln.rstrip("\n").split("|") if "=" in kv)
        for k in ("slot", "guest_tid", "host_tid", "blocked", "r11"):
            d[k] = int(d.get(k, "0"))
        threads.append(d)
    return threads


def request_dump(trigger, outdir, timeout=4.0):
    """Write the next sequence number into the trigger file and wait for guest_threads_<n>.txt. -> path or None."""
    try:
        cur = int((open(trigger).read().strip() or "0"))
    except (OSError, ValueError):
        cur = 0
    seq = cur + 1
    os.makedirs(os.path.dirname(trigger) or ".", exist_ok=True)
    open(trigger, "w").write(str(seq))
    want = os.path.join(outdir, f"guest_threads_{seq}.txt")
    end = time.time() + timeout
    while time.time() < end:
        if os.path.isfile(want):
            return want
        time.sleep(0.1)
    return None


def sample_stacks(pid, map_path, samples=5, frames=32, gap=0.3):
    """{host tid: [stack tuple per sample]} with frames named from the link map (saud.hoststack's walker)."""
    from saud import hoststack as hs
    hproc = hs.k32.OpenProcess(hs.PROCESS_ALL, False, pid)
    if not hproc:
        return {}
    hs.dbg.SymSetOptions(0x2 | 0x4)
    hs.dbg.SymInitialize(hproc, None, True)
    try:
        base = hs.exe_base(hproc)
        rvas, names = hs.load_map(map_path) if map_path and os.path.isfile(map_path) else ([], [])
        seen = {}
        for _ in range(samples):
            for tid in hs.threads_of(pid):
                pcs = hs.walk(hproc, tid, frames)
                if pcs is not None:
                    seen.setdefault(tid, []).append(tuple(hs.name_of(hproc, pc, base, rvas, names) for pc in pcs))
            time.sleep(gap)
        return seen
    finally:
        hs.dbg.SymCleanup(hproc); hs.k32.CloseHandle(hproc)


def _classify(stacks):
    """-> (state, guest function chain of the most common stack, top frame, spu function)"""
    if not stacks:
        return "no stack", [], "", ""
    c = Counter(stacks); top, k = c.most_common(1)[0]
    guest = [m.group(0) for f in top for m in [GUEST_FUNC.search(f)] if m]
    spu = next((m.group(1) for f in top for m in [SPU_FUNC.search(f)] if m), "")
    waiting = any(WAIT_FRAMES.search(f) for f in top[:6])
    if k == len(stacks):
        state = "BLOCKED (same stack in every sample, in a wait)" if waiting else "STUCK (same stack in every sample)"
    else:
        tops = {next((m.group(0) for f in s for m in [GUEST_FUNC.search(f)] if m), None) for s in stacks}
        tops.discard(None)
        state = (f"SPINNING in {next(iter(tops))} ({len(c)} different stacks, always this guest function)"
                 if len(tops) == 1 else f"RUNNING ({len(c)} different stacks)")
    return state, guest, (top[0] if top else ""), spu


def diagnose(pid, map_path, trigger, outdir, log_text="", samples=5, reason=""):
    """-> (report text, data dict). Works without the guest dump too (host stacks only) and says so."""
    dump_path = request_dump(trigger, outdir) if trigger else None
    threads = parse_dump(dump_path) if dump_path else []
    stacks = sample_stacks(pid, map_path, samples=samples)
    sysn, fds = syscall_names(), fd_paths(log_text)
    by_host = {t["host_tid"]: t for t in threads}
    L = [f"# SAUD hang diagnosis: pid {pid}" + (f" -- {reason}" if reason else ""),
         f"# guest dump: {dump_path or 'NOT AVAILABLE (game built without saud_hangdump.c, or it did not answer)'}; "
         f"host stacks: {len(stacks)} threads x {samples} samples; link map: {map_path or '-'}", ""]
    rows = []
    for t in sorted(threads, key=lambda x: x["slot"]):
        st = stacks.get(t["host_tid"], [])
        state, guest, top, _ = _classify(st)
        wait = []
        if t.get("hle", "-") != "-":
            w = f"inside HLE {t['hle']}(r3={t['r3']}, r4={t['r4']})"
            if t["hle"].startswith("cellFs"):
                try:
                    fd = int(t["r3"], 16)
                    if fd in fds:
                        w += f" file fd {fd} = '{fds[fd]}'"
                except ValueError:
                    pass
            wait.append(w)
        # r11 holds the syscall number only while the thread is in a syscall, not inside an HLE call (2026-12-04, SW3Z:
        # KslMsUpdater inside sys_lwcond_wait showed "syscall 8364184")
        if (t["blocked"] or "BLOCKED" in state) and t.get("hle", "-") == "-" and 0 < t["r11"] < 1024:
            sc = sysn.get(t["r11"])
            wait.append(f"syscall {t['r11']}" + (f" {sc}" if sc else "") + f"(r3={t['r3']}, r4={t['r4']}, r5={t['r5']})")
        if t["host_tid"] == 0 and int(t.get("cia", "0"), 16) == 0:
            wait.append("no context recorded by the runtime for this thread (host thread id 0: the primary thread "
                        "runs on the process main thread; see the other threads below)")
        rows.append(dict(t, state=state, guest_funcs=guest[:8], top=top, waits_for="; ".join(wait) or "-"))
        L.append(f"== guest thread {t['guest_tid']} '{t['name']}' ({t['state']}, host tid {t['host_tid']}): {state}")
        L.append(f"   waits for : {'; '.join(wait) or 'nothing recorded (running guest code)'}")
        L.append(f"   guest pc  : cia {t['cia']} lr {t['lr']} last call site {t['callsite']}")
        L.append(f"   guest call chain (innermost first): {' <- '.join(guest[:8]) or '(no lifted frame on the host stack)'}")
        L.append(f"   host top  : {top}")
    others = [(tid, s) for tid, s in stacks.items() if tid not in by_host]
    if others:
        L += ["", "== other threads (SPU, RSX drain, audio, runtime; a host thread running lifted PPU code that is not in "
              "the runtime's thread table is the primary guest thread)"]
    other_spin = []
    for tid, st in others:
        state, guest, top, spu = _classify(st)
        if state.startswith("SPINNING"):
            other_spin.append((tid, state.split()[2], spu))
        if spu or guest or "BLOCKED" not in state:
            L.append(f"   host tid {tid}: {state}; " + (f"SPU code {spu}; " if spu else "") +
                     (f"guest {guest[0]}; " if guest else "") + f"top {top}")
    blocked = sum(1 for r in rows if "BLOCKED" in r["state"] or r["blocked"])
    spinning = [r for r in rows if r["state"].startswith("SPINNING")]
    L += ["", f"summary: {len(rows)} guest thread(s), {blocked} blocked, {len(spinning)} spinning"
          + (": " + ", ".join(f"'{r['name']}' in {r['state'].split()[2]}" for r in spinning) if spinning else "")
          + (f"; other threads spinning: " + ", ".join(f"host tid {t} in {f}" for t, f, _ in other_spin) if other_spin else "")]
    return "\n".join(L), {"dump": dump_path, "threads": rows, "blocked": blocked, "spinning": len(spinning) + len(other_spin),
                          "host_threads": len(stacks)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="saud.hangdump")
    ap.add_argument("pid", type=int); ap.add_argument("--map"); ap.add_argument("--trigger"); ap.add_argument("--dir")
    ap.add_argument("--log"); ap.add_argument("--samples", type=int, default=5); ap.add_argument("--out")
    a = ap.parse_args(argv)
    txt = open(a.log, encoding="utf-8", errors="replace").read() if a.log and os.path.isfile(a.log) else ""
    rep, _ = diagnose(a.pid, a.map, a.trigger, a.dir or ".", txt, a.samples, "manual")
    print(rep)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(rep + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
