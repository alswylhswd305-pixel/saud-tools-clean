# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""fcg_waterboundary.py -- Water Boundary Mode of Part Switch (First Connection Game). Not a standalone tool: it is
started through Part Switch (`python saud_hub.py --game KEY --partswitch --water ...` or
`python fcg_partswitch.py --water ...`) and uses its profile, lock, harness and pictures.

Question it answers, at ONE checkpoint and TWO spots (one inside the ship = should be dry, one outside = should be wet):
  (1) is water VISIBLE at the spot (screenshot + a measured number), and
  (2) does the GAME think the player is in water there (a flag read from guest memory, from outside the process).
Run as A -> B -> A: baseline, ONE water-related switch, baseline again.
  water visible but the game says dry  = a rendering fault;   the game says "in water" = a physics boundary fault.
  The outside spot must stay wet in every run.

  python fcg_partswitch.py --water learn  [--water-tag TAG]      one run: finds the player position cell and the
                                                                 candidates for the water flag (memory compared between
                                                                 "on the deck" and "fell overboard")
  python fcg_partswitch.py --water plan   [--switch ID]          dry run: prints the three harness commands
  python fcg_partswitch.py --water run    --switch ID            live A -> B -> A (takes GAME_LOCK like a bisect)
  python fcg_partswitch.py --water report DIR                    prints the table of a finished A -> B -> A

Everything it needs is in the profile key "water_boundary" (see README_PARTSWITCH.md, "Water Boundary Mode").
Guest memory is read with ..\\sf_devmem.py (unchanged; ReadProcessMemory on the one 4 GB guest block). Read-only:
nothing is ever written into the game. Pad input goes through the harness's own pad script (CL_PAD_SCRIPT).
"""
import csv, datetime, importlib.util, io, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fcg_partswitch as PS  # noqa: E402

MEM_COMMIT = 0x1000
CHUNK = 32 << 20


def _devmem():
    """..\\sf_devmem.py, loaded as it is (not copied, not changed)."""
    p = os.path.join(HERE, "..", "sf_devmem.py")
    s = importlib.util.spec_from_file_location("sf_devmem", p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    return m


# ---------------------------------------------------------------------------------------------- guest memory (read-only)
class GuestMem:
    """Read-only view of the guest memory of a running port. Guest address = host address - block base."""

    def __init__(self, pid):
        import ctypes
        self.ct = ctypes; self.DM = _devmem()
        self.h = self.DM.k32.OpenProcess(0x0400 | 0x0010, False, pid)        # QUERY_INFORMATION | VM_READ only
        if not self.h:
            raise OSError("OpenProcess failed for pid %d" % pid)
        self.vb = self.DM.find_vm(self.h)
        if self.vb is None:
            raise OSError("guest memory block not found in pid %d" % pid)

    def layout(self, lo, hi):
        """[(guest address, size)] of committed readable guest memory in [lo, hi), in pieces of at most CHUNK bytes."""
        out = []
        for base, ab, size, st, pr in self.DM.regions(self.h):
            if ab != self.vb or st != MEM_COMMIT or (pr & 0x101):          # no-access and guard pages are skipped
                continue
            a, b = max(base - self.vb, lo), min(base - self.vb + size, hi)
            while a < b:
                n = min(CHUNK, b - a); out.append((a, n)); a += n
        return out

    def read_into(self, ga, arr):
        got = self.ct.c_size_t(0)
        ok = self.DM.k32.ReadProcessMemory(self.h, self.ct.c_void_p(self.vb + ga), arr.ctypes.data_as(self.ct.c_void_p),
                                           arr.size, self.ct.byref(got))
        return bool(ok) and got.value == arr.size

    def read(self, ga, n):
        import numpy as np
        a = np.zeros(n, np.uint8)
        return a.tobytes() if self.read_into(ga, a) else None

    def snapshot(self, layout):
        """One numpy uint8 array per layout piece (None where the read failed)."""
        import numpy as np
        out = []
        for ga, n in layout:
            a = np.empty(n, np.uint8)
            out.append(a if self.read_into(ga, a) else None)
        return out

    def close(self):
        if self.h:
            self.DM.k32.CloseHandle(self.h); self.h = None


def find_pid(image_name):
    """pid of the first process whose image name is image_name (tasklist), or None."""
    try:
        r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq " + image_name, "/FO", "CSV", "/NH"], capture_output=True,
                           text=True, timeout=20, creationflags=0x08000000 if os.name == "nt" else 0)
    except Exception:
        return None
    for ln in r.stdout.splitlines():
        f = [x.strip('"') for x in ln.split('","')]
        if len(f) > 1 and f[0].lower() == image_name.lower() and f[1].isdigit():
            return int(f[1])
    return None


# ---------------------------------------------------------------------------------------------- position finder
def pos_candidates(layout, snaps, still, moving, min_move=0.5, lim=1e5, max_groups=12, min_size=0.0):
    """Player position = three consecutive big-endian floats that are bit-identical in the `still` snapshots and move
    by at least min_move between each consecutive pair of `moving` snapshots. Same idea as ..\\sf_posfind.py, but that
    tool wants the height in the middle float (y-up); here any axis may be the height: the 3D step is used.
    Returns groups (copies with the same values together), biggest first."""
    import numpy as np
    found = []
    for ci, (ga, n) in enumerate(layout):
        arrs = [s[ci] for s in snaps]
        if any(a is None for a in arrs):
            continue
        n4 = n // 4
        if n4 < 4:
            continue
        U = [a[:n4 * 4].view(">u4") for a in arrs]
        ok = np.ones(n4, bool)
        for i, j in zip(still, still[1:]):
            ok &= (U[i] == U[j])
        if not ok.any():
            continue
        F = [u.astype("<u4").view("<f4") for u in U]
        with np.errstate(invalid="ignore", over="ignore"):
            for f in F:
                ok &= np.isfinite(f) & (np.abs(f) < lim)
            ok3 = ok[:-2] & ok[1:-1] & ok[2:]
            for i, j in zip(moving, moving[1:]):
                d = (F[j].astype(np.float64) - F[i]) ** 2
                ok3 &= (d[:-2] + d[1:-1] + d[2:]) >= min_move * min_move
            i0, i1 = moving[0], moving[-1]
            ch = (np.abs(F[i1] - F[i0]) > 0.05) & (np.abs(F[i1] - np.round(F[i1])) > 1e-4)    # moved, not an integer
            ok3 &= (ch[:-2].astype(np.int8) + ch[1:-1] + ch[2:]) >= 2
            if min_size > 0:                       # normals and matrix rows (length <= 1) are not positions
                big = np.zeros(n4, bool)
                for f in F:
                    big |= np.abs(f) > min_size
                ok3 &= big[:-2] | big[1:-1] | big[2:]
        for k in np.flatnonzero(ok3):
            found.append((ga + 4 * int(k), [tuple(float(F[s][k + c]) for c in range(3)) for s in range(len(snaps))]))
    groups = {}
    for addr, vals in found:
        groups.setdefault(tuple(round(v, 1) for v in vals[-1]), []).append((addr, vals))
    out = []
    for key, items in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[1][0][0]))[:max_groups]:
        out.append({"addrs": [a for a, _ in items[:16]], "copies": len(items),
                    "values": [[round(c, 3) for c in v] for v in items[0][1]]})
    return {"triples": len(found), "groups_total": len(groups), "groups": out}


# ---------------------------------------------------------------------------------------------- flag finder
class FlagFinder:
    """Cells that keep ONE value in every "dry" snapshot and have another value in a "window" snapshot (the seconds in
    which the player goes overboard). Works on line: it keeps the first dry snapshot, a mask of the cells still equal
    to it, and for each window snapshot only the cells that differ. No snapshot is written to disk."""

    def __init__(self, layout, max_per_sample=4_000_000):
        self.layout = layout; self.ref = None; self.stable = None; self.window = []; self.dry_t = []
        self.max_per_sample = max_per_sample

    def add_dry(self, t, snap):
        import numpy as np
        if self.ref is None:
            self.ref = snap; self.stable = [None if a is None else np.ones(a.size, bool) for a in snap]
        else:
            for i, a in enumerate(snap):
                if self.stable[i] is None:
                    continue
                if a is None:
                    self.stable[i] = None
                else:
                    self.stable[i] &= (a == self.ref[i])
        self.dry_t.append(round(t, 2))

    def add_window(self, t, snap):
        import numpy as np
        rows, total = [], 0
        for i, a in enumerate(snap):
            if a is None or self.stable[i] is None:
                continue
            idx = np.flatnonzero(self.stable[i] & (a != self.ref[i]))
            if idx.size:
                rows.append((i, idx.astype(np.uint32), a[idx].copy())); total += idx.size
            if total > self.max_per_sample:
                break
        self.window.append((round(t, 2), rows, total))
        return total

    def finish(self, max_words=20000, near=None, near_span=0x4000):
        """-> {"words": [{"addr", "dry", "series": [value or None per window sample]}], ...}. A word (4 bytes, aligned)
        is listed when at least one of its bytes is stable-dry and changed in a window sample. Words within near_span
        bytes of an address in `near` (the position candidates) are listed first (key "near")."""
        import numpy as np
        times = [t for t, _, _ in self.window]
        per = {}                                                   # piece -> [(window sample, byte offsets, values)]
        for wi, (t, rows, total) in enumerate(self.window):
            for i, idx, vals in rows:
                st = self.stable[i]
                if st is None:
                    continue
                keep = st[idx]                                     # still stable after the later dry snapshots
                if keep.any():
                    per.setdefault(i, []).append((wi, idx[keep], vals[keep]))
        fw_l, ci_l, wk_l = [], [], []
        for i, lst in per.items():
            w_all = np.concatenate([idx >> 2 for _, idx, _ in lst])
            wi_all = np.concatenate([np.full(idx.size, wi, np.int32) for wi, idx, _ in lst])
            uw, first = np.unique(w_all, return_index=True)        # first place in the list = earliest window sample
            fw_l.append(wi_all[first]); ci_l.append(np.full(uw.size, i, np.int32)); wk_l.append(uw.astype(np.int64))
        out, total_words = [], 0
        if fw_l:
            fw, ci, wk = np.concatenate(fw_l), np.concatenate(ci_l), np.concatenate(wk_l)
            total_words = int(fw.size)
            absa = np.array([self.layout[int(i)][0] for i in ci], np.int64) + wk * 4
            isnear = np.zeros(fw.size, bool)
            for a0 in (near or []):
                isnear |= np.abs(absa - int(a0)) <= near_span
            for o in np.lexsort((wk, ci, fw, ~isnear))[:max_words]:
                i = int(ci[o]); k = int(wk[o]) * 4
                refb = self.ref[i][k:k + 4].tobytes()
                series = [None] * len(times)                       # None = same as the dry value in that sample
                for wi, idx, vals in per[i]:
                    a, b = np.searchsorted(idx, k), np.searchsorted(idx, k + 4)
                    if b > a:
                        cur = bytearray(refb)
                        for p, v in zip(idx[a:b], vals[a:b]):
                            cur[int(p) - k] = int(v)
                        series[wi] = int.from_bytes(bytes(cur), "big")
                out.append({"addr": self.layout[i][0] + k, "dry": int.from_bytes(refb, "big"),
                            "first_change_s": times[int(fw[o])], "series": series, "near": bool(isnear[o])})
        return {"dry_times": self.dry_t, "window_times": times, "words_total": total_words, "words": out,
                "changed_bytes_per_sample": [total for _, _, total in self.window]}


# ---------------------------------------------------------------------------------------------- profile + harness
def water_cfg(profile):
    w = profile.get("water_boundary")
    if not w:
        raise ValueError("the profile has no \"water_boundary\" section")
    return w


def harness_cmd(profile, tag, secs, extra_env=None):
    """(cmd, env additions, result file) of one harness run for the water mode. extra_env = the switch under test."""
    h = profile["harness"]; w = water_cfg(profile)
    henv = dict(h.get("env", {})); henv.update(w.get("harness_env", {}))
    cmd = [h.get("python", "python"), h["script"], tag, str(int(secs))] + ["%s=%s" % kv for kv in (extra_env or {}).items()]
    rf = os.path.join(profile["results_root"], h.get("result_pattern", "result_{tag}.json").format(tag=tag))
    return cmd, henv, rf


def switch_by_id(profile, sid):
    for s in water_cfg(profile).get("switches", []):
        if s["id"] == sid:
            return s
    raise KeyError("no water switch %r in the profile" % sid)


def plan(profile, switch_id=None, prefix=None):
    w = water_cfg(profile); secs = int(w.get("secs", 150))
    prefix = prefix or ("wb" + datetime.datetime.now().strftime("%m%d%H%M"))
    runs = [("A1", {}), ("B", dict(switch_by_id(profile, switch_id)["env"]) if switch_id else None), ("A2", {})]
    out = []
    for name, env in runs:
        if env is None:
            continue
        tag = "%s_%s" % (prefix, name.lower() if name != "B" else "b_" + switch_id.lower())
        cmd, henv, rf = harness_cmd(profile, tag, secs, env)
        out.append({"run": name, "tag": tag, "env": env, "cmd": cmd, "harness_env": henv, "result_file": rf,
                    "exists": os.path.isfile(rf)})
    return {"secs": secs, "switch": switch_id, "runs": out, "est_minutes": round(len(out) * (secs + 25) / 60.0, 1)}


# ---------------------------------------------------------------------------------------------- samplers (threads)
class Sampler(threading.Thread):
    """Runs beside one harness run: waits for the game process, then calls body(self). t() = seconds since the game
    process was first seen (the harness clock starts a fraction of a second earlier)."""

    def __init__(self, image_name, body, log=print, mem_factory=GuestMem, pid_finder=find_pid, wait_s=90):
        super().__init__(daemon=True)
        self.image_name, self.body, self.log = image_name, body, log
        self.mem_factory, self.pid_finder, self.wait_s = mem_factory, pid_finder, wait_s
        self.stop_ev = threading.Event(); self.result = None; self.error = None; self.t0 = None; self.mem = None

    def t(self):
        return time.time() - self.t0

    def wait_until(self, t):
        while not self.stop_ev.is_set():
            d = t - self.t()
            if d <= 0:
                return True
            time.sleep(min(d, 0.05))
        return False

    def run(self):
        try:
            end = time.time() + self.wait_s; pid = None
            while pid is None and time.time() < end and not self.stop_ev.is_set():
                pid = self.pid_finder(self.image_name)
                if pid is None:
                    time.sleep(0.2)
            if pid is None:
                raise RuntimeError("game process %s not seen" % self.image_name)
            self.t0 = time.time() - 0.3
            for _ in range(100):                                    # the guest block appears a moment after the start
                try:
                    self.mem = self.mem_factory(pid); break
                except OSError:
                    time.sleep(0.3)
                    np_ = self.pid_finder(self.image_name)          # an earlier game process that was still closing
                    if np_ is not None and np_ != pid:
                        self.log("sampler: game process %s replaced by %s; clock restarted" % (pid, np_))
                        pid = np_; self.t0 = time.time() - 0.3
            if self.mem is None:
                raise RuntimeError("guest memory not readable")
            self.result = self.body(self)
        except Exception as e:                                      # the harness run goes on; the error is reported
            self.error = "%s: %s" % (e.__class__.__name__, e); self.log("sampler failed: " + self.error)
        finally:
            try:
                if self.mem is not None:
                    self.mem.close()
            except Exception:
                pass


def learn_body(w, out_dir, log=print):
    """Sampler body of `--water learn`. Schedule from the profile key water_boundary.learn."""
    L = w["learn"]; lo, hi = int(str(L.get("lo", "0x10000")), 0), int(str(L.get("hi", "0x40000000")), 0)

    def body(S):
        import numpy as np
        mem = S.mem; res = {"vm_base": "0x%X" % getattr(mem, "vb", 0)}
        S.wait_until(L["still"][0] - 1.0)
        layout = mem.layout(lo, hi); cap = int(float(L.get("max_mb", 3072)) * 2 ** 20); tot = 0; kept = []
        for ga, n in layout:                               # size guard: never more than max_mb per snapshot
            if tot + n > cap:
                res["layout_cut_at"] = "0x%X" % ga; log("learn: layout cut at 0x%X (max_mb %s)" % (ga, L.get("max_mb", 3072))); break
            kept.append((ga, n)); tot += n
        layout = kept; res["layout_pieces"] = len(layout); res["layout_bytes"] = tot
        rng = []
        for ga, n in layout:                               # merged address ranges, for the report
            if rng and rng[-1][1] == ga:
                rng[-1][1] = ga + n
            else:
                rng.append([ga, ga + n])
        res["layout_ranges"] = [["0x%X" % a, "0x%X" % b] for a, b in rng]
        log("learn: %d pieces, %.0f MB of guest memory in [0x%X, 0x%X)" % (len(layout), res["layout_bytes"] / 2 ** 20, lo, hi))
        ff = FlagFinder(layout)
        pos_snaps, pos_t = [], []
        events = sorted([(t, "still") for t in L["still"]] + [(t, "moving") for t in L["moving"]] +
                        [(t, "dry") for t in L.get("dry", [])] + [(t, "post") for t in L.get("post", [])] +
                        [(round(L["window"][0] + k * L["window"][2], 2), "window")
                         for k in range(int((L["window"][1] - L["window"][0]) / L["window"][2]) + 1)])
        dense = {"t": [], "blocks": {}, "span": int(L.get("dense_span", 0x2000))}
        dense_stop = threading.Event()

        def dense_loop(addrs):
            period = float(L.get("dense_period", 0.1)); span = dense["span"]
            for a in addrs:
                dense["blocks"][a] = []
            while not dense_stop.is_set() and not S.stop_ev.is_set():
                t = S.t(); row = []
                for a in addrs:
                    b = mem.read(max(0, a - span), 2 * span)
                    row.append(b)
                if all(b is not None for b in row):
                    dense["t"].append(round(t, 3))
                    for a, b in zip(addrs, row):
                        dense["blocks"][a].append(b)
                time.sleep(period)

        dth = None
        for t, kind in events:
            if not S.wait_until(t):
                break
            t_real = S.t(); snap = mem.snapshot(layout); dt = S.t() - t_real
            if kind in ("still", "moving"):
                pos_snaps.append(snap); pos_t.append(round(t_real, 2))
            if kind == "window":
                n = ff.add_window(t_real, snap); log("learn: t=%.1f window snapshot (%.2f s), %d changed stable bytes" % (t_real, dt, n))
            else:
                ff.add_dry(t_real, snap); log("learn: t=%.1f %s snapshot (%.2f s)" % (t_real, kind, dt))
            if kind == "moving" and t == L["moving"][-1]:
                ns = len(L["still"])
                pc = pos_candidates(layout, pos_snaps, list(range(ns)), list(range(ns - 1, len(pos_snaps))),
                                    min_move=float(L.get("min_move", 0.5)), max_groups=int(L.get("max_groups", 12)),
                                    min_size=float(L.get("min_size", 0.0)))
                pc["snapshot_times"] = pos_t; res["position"] = pc
                log("learn: position: %d triples in %d groups" % (pc["triples"], pc["groups_total"]))
                pos_snaps = [pos_snaps[0]]                             # free the memory (the first one is the dry reference)
                addrs = [g["addrs"][0] for g in pc["groups"][:int(L.get("dense_groups", 6))]]
                if addrs:
                    dth = threading.Thread(target=dense_loop, args=(addrs,), daemon=True); dth.start()
        S.wait_until(float(L.get("end", events[-1][0] + 1)))
        dense_stop.set()
        if dth is not None:
            dth.join(timeout=5)
        near = [a for g in res.get("position", {}).get("groups", []) for a in g["addrs"]]
        res["flags"] = ff.finish(max_words=int(L.get("max_words", 20000)), near=near,
                                 near_span=int(str(L.get("near_span", "0x4000")), 0))
        res["flags"]["near_words"] = sum(1 for x in res["flags"]["words"] if x.get("near"))
        log("learn: %d candidate words (stable when dry, changed in the window)" % res["flags"]["words_total"])
        if dense["t"]:
            np.savez_compressed(os.path.join(out_dir, "dense_trace.npz"), t=np.array(dense["t"]), span=dense["span"],
                                **{"a%08X" % a: np.frombuffer(b"".join(bl), np.uint8).reshape(len(bl), -1)
                                   for a, bl in dense["blocks"].items()})
            res["dense"] = {"file": "dense_trace.npz", "samples": len(dense["t"]), "span": dense["span"],
                            "addrs": ["0x%08X" % a for a in dense["blocks"]], "t_first": dense["t"][0], "t_last": dense["t"][-1]}
        with open(os.path.join(out_dir, "water_learn.json"), "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1)
        return res
    return body


def trace_body(w, out_csv, log=print):
    """Sampler body of the A -> B -> A runs: reads the cells named in water_boundary.cells at a fixed rate."""
    cells = w["cells"]; T = w.get("trace", {})
    t_from, t_to, period = float(T.get("from", 95)), float(T.get("to", 150)), float(T.get("period", 0.1))

    def body(S):
        import struct
        mem = S.mem; rows = []
        S.wait_until(t_from)
        while not S.stop_ev.is_set() and S.t() < t_to:
            t = S.t(); row = {"t": round(t, 3)}
            for c in cells:
                b = mem.read(int(str(c["addr"]), 0), {"f32x3": 12, "f32": 4, "u32": 4, "u16": 2, "u8": 1}[c["type"]])
                if b is None:
                    row[c["name"]] = ""
                elif c["type"] == "f32x3":
                    v = struct.unpack(">3f", b); row[c["name"] + "_x"], row[c["name"] + "_y"], row[c["name"] + "_z"] = ["%.4f" % x for x in v]
                elif c["type"] == "f32":
                    row[c["name"]] = "%.4f" % struct.unpack(">f", b)[0]
                else:
                    row[c["name"]] = int.from_bytes(b, "big")
            rows.append(row); time.sleep(period)
        keys = []
        for r in rows:
            for k in r:
                if k not in keys:
                    keys.append(k)
        with open(out_csv, "w", encoding="utf-8", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=keys); wr.writeheader(); wr.writerows(rows)
        return {"trace": out_csv, "samples": len(rows)}
    return body


def run_one(profile, tag, secs, extra_env, body, out_dir, log=print, popen=subprocess.run, mem_factory=GuestMem,
            pid_finder=find_pid):
    """One harness run with a sampler beside it. Refuses a tag whose result file exists (nothing is overwritten)."""
    cmd, henv, rf = harness_cmd(profile, tag, secs, extra_env)
    if os.path.isfile(rf):
        raise RuntimeError("refusing to overwrite an earlier run: " + rf)
    os.makedirs(out_dir, exist_ok=True)
    env = dict(os.environ); env.update(henv)
    image = os.path.basename(profile["harness"].get("exe", "")) if not water_cfg(profile).get("exe_image") else water_cfg(profile)["exe_image"]
    if pid_finder is find_pid:                                       # the real tasklist: let an earlier run's game close
        end = time.time() + 45                                       # (run wb12080920_a2 sampled a closing process)
        while find_pid(image) is not None and time.time() < end:
            time.sleep(0.5)
        if find_pid(image) is not None:
            raise RuntimeError("a %s process is still running 45 s after the previous run: not starting %s" % (image, tag))
    S = Sampler(image, body, log=log, mem_factory=mem_factory, pid_finder=pid_finder); S.start()
    log("run %s: %s" % (tag, " ".join(cmd[2:])))
    t0 = time.time()
    try:
        p = popen(cmd, cwd=os.path.dirname(profile["harness"]["script"]), env=env, capture_output=True, text=True,
                  encoding="utf-8", errors="replace", timeout=secs + 240)
        code = p.returncode
    finally:
        S.stop_ev.set(); S.join(timeout=60)
    return {"tag": tag, "exit": code, "elapsed_s": round(time.time() - t0, 1), "result_file": rf,
            "result_exists": os.path.isfile(rf), "sampler": S.result, "sampler_error": S.error, "env": extra_env or {}}


# ---------------------------------------------------------------------------------------------- spot evaluation
def read_trace(path):
    with open(path, encoding="utf-8", newline="") as f:
        return [{k: (float(v) if v not in ("", None) else None) for k, v in r.items()} for r in csv.DictReader(f)]


def _cond(row, c):
    v = row.get(c["cell"])
    if v is None:
        return False
    return {"<": v < c["value"], ">": v > c["value"], "==": v == c["value"], "!=": v != c["value"]}[c["op"]]


def water_measure(path, box, rule):
    """Share (percent) of the pixels inside box (x0,y0,x1,y1 as fractions) that look like water by `rule`:
    {"luma_min", "luma_max", "blue_minus_red_min"} -- a plain colour rule; the picture is still looked at by a person."""
    from PIL import Image
    im = Image.open(path).convert("RGB"); W, H = im.size
    x0, y0, x1, y1 = box
    sub = im.crop((int(x0 * W), int(y0 * H), max(int(x0 * W) + 1, int(x1 * W)), max(int(y0 * H) + 1, int(y1 * H)))).resize((160, 90))
    import numpy as np
    px = np.asarray(sub, dtype=np.float32)
    l = 0.299 * px[..., 0] + 0.587 * px[..., 1] + 0.114 * px[..., 2]
    hit = (l >= rule.get("luma_min", 0)) & (l <= rule.get("luma_max", 255)) & ((px[..., 2] - px[..., 0]) >= rule.get("blue_minus_red_min", -255))
    return {"water_pct": round(100.0 * float(hit.mean()), 2), "mean_luma": round(float(l.mean()), 1)}


def evaluate_run(profile, tag, trace_rows, log=print):
    """Per spot: when it was reached, where the player was, what the flag said, which screenshot, how much water."""
    w = water_cfg(profile); shots = PS.run_shots(profile, tag); out = {}
    flag = w["flag"]
    for sp in w["spots"]:
        r = {"id": sp["id"], "expect": sp["expect"]}
        if "window" in sp:
            rows = [x for x in trace_rows if sp["window"][0] <= x["t"] <= sp["window"][1]]
        else:
            first = next((x for x in trace_rows if x["t"] >= sp.get("after", 0) and all(_cond(x, c) for c in sp["when"])), None)
            rows = [x for x in trace_rows if first and first["t"] <= x["t"] <= first["t"] + sp.get("hold", 1.0)]
        if not rows:
            r["reached"] = False; r["verdict"] = "unknown: the spot was not reached in this run"
            out[sp["id"]] = r; continue
        r["reached"] = True; r["t"] = [rows[0]["t"], rows[-1]["t"]]
        for k in ("pos_x", "pos_y", "pos_z"):
            vals = [x[k] for x in rows if x.get(k) is not None]
            if vals:
                r[k] = round(sorted(vals)[len(vals) // 2], 3)
        if "near" in sp:                                             # the spot is a place: check that the player is there
            d = max(abs(r.get("pos_" + a, 1e9) - sp["near"][i]) for i, a in enumerate("xyz"))
            r["distance_from_spot"] = round(d, 2)
            if d > sp.get("tol", 3.0):
                r["reached"] = False; r["verdict"] = "unknown: player %.1f away from the spot" % d
                out[sp["id"]] = r; continue
        fv = [x.get(flag["cell"]) for x in rows if x.get(flag["cell"]) is not None]
        if "wet_below" in flag:                                      # PROXY, not a game flag: a height below the water
            lo = flag.get("valid_above")                             # e.g. pos_y = 0.0 during death/respawn is not a height
            bad = [v for v in fv if lo is not None and v <= lo]
            fv = [v for v in fv if lo is None or v > lo]
            wet_vals = [v for v in fv if v < flag["wet_below"]]
            r["flag_values"] = [round(min(fv), 3), round(max(fv), 3)] if fv else []
            r["flag_kind"] = "proxy: %s below %s (no game water flag found)" % (flag["cell"], flag["wet_below"])
            if bad:
                r["flag_ignored"] = "%d samples <= %s ignored (not a real height, e.g. respawn)" % (len(bad), lo)
        else:
            wet_vals = [v for v in fv if (v in flag["wet"] if "wet" in flag else v not in flag["dry"])]
            r["flag_values"] = sorted(set(int(v) for v in fv)); r["flag_kind"] = "game flag %s" % flag["cell"]
        r["game_in_water"] = bool(wet_vals)
        tm = (rows[0]["t"] + rows[-1]["t"]) / 2 + sp.get("shot_delay", 0.0)
        s = PS.nearest(shots, tm)
        rule = sp.get("rule", w.get("rule", {}))
        dl = sp.get("shot_delay", 0.0)
        inwin = [x for x in shots if rows[0]["t"] + dl <= x[0] <= rows[-1]["t"] + dl]
        if s:
            r["shot_t"], r["shot"] = s[0], s[1]
            r.update(water_measure(s[1], sp["box"], rule))
            if len(inwin) >= 3:                                        # 2026-12-08: one picture can be a death/black frame
                each = [(round(x[0], 1), water_measure(x[1], sp["box"], rule)["water_pct"]) for x in inwin]
                vals = sorted(p for _, p in each)
                r["water_pct_one_shot"] = r["water_pct"]
                r["water_pct"] = round(vals[len(vals) // 2] if len(vals) % 2 else (vals[len(vals) // 2 - 1] + vals[len(vals) // 2]) / 2, 2)
                r["water_pct_each"] = each; r["water_pct_how"] = "median of %d pictures in the window" % len(each)
            else:
                r["water_pct_how"] = "one picture (%d in the window)" % len(inwin)
            r["water_visible"] = r["water_pct"] >= sp.get("visible_pct", w.get("visible_pct", 20))
        else:
            r["water_visible"] = None
        vis, wet = r["water_visible"], r["game_in_water"]
        if sp["expect"] == "dry":
            r["verdict"] = ("physics boundary: the game says IN WATER here" if wet else
                            "rendering: water is visible, the game says dry" if vis else "ok: dry and no water visible")
        else:
            r["verdict"] = ("ok: wet (visible and the game says in water)" if wet and vis else
                            "WRONG: the outside spot is not wet (visible=%s, game_in_water=%s)" % (vis, wet))
        out[sp["id"]] = r
    return out


def aba_verdict(ev):
    """ev = {"A1": spots, "B": spots, "A2": spots} -> one line about the switch."""
    def key(s):
        return (s.get("reached"), s.get("water_visible"), s.get("game_in_water"))
    ins = {k: v["inside"] for k, v in ev.items()}; outs = {k: v["outside"] for k, v in ev.items()}
    if not all(s.get("reached") for s in list(ins.values()) + list(outs.values())):
        return "unknown: a spot was not reached in at least one run"
    if key(ins["A1"]) != key(ins["A2"]) or key(outs["A1"]) != key(outs["A2"]):
        return "unknown: the two baselines disagree"
    if not (outs["B"]["water_visible"] and outs["B"]["game_in_water"]):
        return "not acceptable: the outside spot is no longer wet with the switch"
    if key(ins["B"]) == key(ins["A1"]):
        return "no change: the switch does not change the inside spot"
    if ins["A1"]["water_visible"] and not ins["B"]["water_visible"] and not ins["B"]["game_in_water"]:
        return "the switch removes the visible water inside; the outside spot stays wet"
    return "changed: inside spot differs with the switch (look at the pictures)"


def picture(ev, out, title_en, title_ar, w=420):
    """2 rows (inside, outside) x 3 columns (A1, B, A2), each cell = the spot's screenshot with its box and numbers."""
    from PIL import Image, ImageDraw
    cols = [k for k in ("A1", "B", "A2") if k in ev]; rows = ["inside", "outside"]
    h = int(w * 9 / 16); top = 54; lab = 40
    canvas = Image.new("RGB", (len(cols) * (w + 8), top + len(rows) * (h + lab + 8)), (13, 17, 23))
    dr = ImageDraw.Draw(canvas); f1 = PS._font(16); f2 = PS._font(13)
    dr.text((6, 4), title_en, fill=(230, 237, 243), font=f1)
    sa = PS.shape_arabic(title_ar)
    dr.text((6, 28), sa, fill=(230, 237, 243), font=f1)
    for ci, c in enumerate(cols):
        for ri, rname in enumerate(rows):
            s = ev[c].get(rname, {}); x = ci * (w + 8); y = top + ri * (h + lab + 8)
            if s.get("shot") and os.path.isfile(s["shot"]):
                im = Image.open(s["shot"]).convert("RGB").resize((w, h)); canvas.paste(im, (x, y))
                b = s.get("box")
                if b:
                    dr.rectangle([x + b[0] * w, y + b[1] * h, x + b[2] * w - 1, y + b[3] * h - 1], outline=(248, 81, 73), width=3)
            line1 = "%s %s t=%s  water %s%%  visible=%s" % (c, rname, s.get("shot_t"), s.get("water_pct"), s.get("water_visible"))
            line2 = "game_in_water=%s flag=%s  %s" % (s.get("game_in_water"), s.get("flag_values"), (s.get("verdict") or "")[:44])
            dr.text((x + 4, y + h + 2), line1, fill=(201, 209, 217), font=f2)
            dr.text((x + 4, y + h + 19), line2, fill=(248, 81, 73) if "ok" not in (s.get("verdict") or "") else (63, 185, 80), font=f2)
    canvas.save(out)
    return out


# ---------------------------------------------------------------------------------------------- the modes
def _results_dir(profile, label):
    d = os.path.join(profile.get("results_dir") or PS.DEFAULT_RESULTS, PS._stamp() + "_water_" + re.sub(r"[^A-Za-z0-9_]+", "_", label)[:40])
    os.makedirs(d, exist_ok=True)
    return d


def _locked(profile, what, fn, log=print, procs=None, who="Claude"):
    sf = PS.safety(profile, procs=procs)
    held = sf["lock"] and re.match(r"^%s \d{4}-\d\d-\d\d" % re.escape(who), sf["lock"]) and "Water Boundary" in sf["lock"]
    if held and not sf["game_procs"]:
        log("lock already held for the water mode by %s: not taken again" % who)       # a session that took it by hand
        return fn()
    if not sf["ok"]:
        raise RuntimeError("live run refused: " + "; ".join(sf["reasons"]))
    mine = PS.take_lock(profile, what, who=who)
    log("lock taken: " + mine)
    try:
        return fn()
    finally:
        log("lock released" if PS.release_lock(profile, mine, "Water Boundary Mode", who=who) else "lock was changed by someone else; left as it is")


def learn(profile, tag=None, log=print, popen=subprocess.run, mem_factory=GuestMem, pid_finder=find_pid, procs=None):
    w = water_cfg(profile); tag = tag or ("wb" + datetime.datetime.now().strftime("%m%d%H%M") + "_learn")
    out_dir = _results_dir(profile, tag)
    secs = int(w["learn"].get("secs", w.get("secs", 150)))

    def go():
        return run_one(profile, tag, secs, {}, learn_body(w, out_dir, log), out_dir, log=log, popen=popen,
                       mem_factory=mem_factory, pid_finder=pid_finder)
    r = _locked(profile, "%s Water Boundary Mode: learn run %s" % (profile.get("title_id", ""), tag), go, log=log, procs=procs)
    r["out_dir"] = out_dir
    with open(os.path.join(out_dir, "learn_run.json"), "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in r.items() if k != "sampler"}, f, indent=1)
    return r


def run_aba(profile, switch_id, log=print, popen=subprocess.run, mem_factory=GuestMem, pid_finder=find_pid, procs=None,
            prefix=None):
    w = water_cfg(profile); sw = switch_by_id(profile, switch_id); pl = plan(profile, switch_id, prefix)
    for r in pl["runs"]:
        if r["exists"]:
            raise RuntimeError("refusing to overwrite an earlier run: " + r["result_file"])
    out_dir = _results_dir(profile, "aba_" + switch_id)
    res = {"tool": "fcg_partswitch water boundary", "profile": profile.get("title_id"), "switch": sw, "out_dir": out_dir,
           "made": datetime.datetime.now().isoformat(timespec="seconds"), "timezone": "Asia/Kuwait (PC clock)", "runs": {}, "spots": {}}

    def go():
        for r in pl["runs"]:
            csvp = os.path.join(out_dir, "trace_%s.csv" % r["run"])
            one = run_one(profile, r["tag"], pl["secs"], r["env"], trace_body(w, csvp, log), out_dir, log=log, popen=popen,
                          mem_factory=mem_factory, pid_finder=pid_finder)
            res["runs"][r["run"]] = {k: v for k, v in one.items() if k != "sampler"}
            if one["sampler_error"] or not os.path.isfile(csvp):
                res["spots"][r["run"]] = {sp["id"]: {"id": sp["id"], "reached": False, "verdict": "unknown: no memory trace (%s)" % one["sampler_error"]} for sp in w["spots"]}
                continue
            ev = evaluate_run(profile, r["tag"], read_trace(csvp), log)
            for sp in w["spots"]:
                ev[sp["id"]]["box"] = sp["box"]
            res["spots"][r["run"]] = ev
            for sid, s in ev.items():
                log("%s %s: reached=%s visible=%s (%s%%) game_in_water=%s -> %s" % (
                    r["run"], sid, s.get("reached"), s.get("water_visible"), s.get("water_pct"), s.get("game_in_water"), s.get("verdict")))
    _locked(profile, "%s Water Boundary Mode: A -> B -> A, switch %s" % (profile.get("title_id", ""), switch_id), go, log=log, procs=procs)
    res["verdict"] = aba_verdict(res["spots"]) if len(res["spots"]) == 3 else "unknown: not all three runs were made"
    try:
        res["picture"] = os.path.basename(picture(res["spots"], os.path.join(out_dir, "water_aba_%s.png" % switch_id),
                                                  "Water Boundary A -> B -> A, switch %s (%s)" % (switch_id, " ".join("%s=%s" % kv for kv in sw["env"].items())),
                                                  "Water boundary: baseline, then one switch, then baseline"))
    except Exception as e:
        res["picture_error"] = repr(e)
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    log("verdict: " + res["verdict"])
    return res


def report(out_dir):
    with open(os.path.join(out_dir, "results.json"), encoding="utf-8") as f:
        r = json.load(f)
    lines = ["Water Boundary A -> B -> A  switch %s  (%s)" % (r["switch"]["id"], " ".join("%s=%s" % kv for kv in r["switch"]["env"].items())),
             "run | spot    | reached | water visible (pct) | game in water (flag) | verdict"]
    for run in ("A1", "B", "A2"):
        for sid, s in r["spots"].get(run, {}).items():
            lines.append("%-3s | %-7s | %-7s | %-5s (%s) | %-5s %s | %s" % (run, sid, s.get("reached"), s.get("water_visible"), s.get("water_pct"),
                                                                       s.get("game_in_water"), s.get("flag_values"), s.get("verdict")))
    lines.append("verdict: " + r["verdict"])
    return "\n".join(lines)


def hub_cli(profile, a, log=print):
    """Called by saud_hub.py (--partswitch --water MODE): returns ONE dict for its JSON output. learn / run start the game."""
    mode = a.water
    if mode == "plan":
        return plan(profile, a.switch)
    if mode == "learn":
        r = learn(profile, tag=a.water_tag, log=log)
        return {k: r.get(k) for k in ("tag", "exit", "elapsed_s", "out_dir", "sampler_error")}
    if mode == "run":
        if not a.switch:
            raise RuntimeError("--water run needs --switch ID (see --water plan)")
        r = run_aba(profile, a.switch, log=log)
        return {"out_dir": r["out_dir"], "verdict": r["verdict"], "report": report(r["out_dir"])}
    if mode == "report":
        if not a.water_dir:
            raise RuntimeError("--water report needs --water-dir DIR")
        return {"out_dir": a.water_dir, "report": report(a.water_dir)}
    raise RuntimeError("unknown --water mode %r (learn, plan, run, report)" % mode)


def cli(profile, a, log=print):
    """Called by fcg_partswitch.main() for --water MODE."""
    mode = a.water
    if mode == "plan":
        print(json.dumps(plan(profile, a.switch), indent=1)); return 0
    if mode == "learn":
        r = learn(profile, tag=a.water_tag, log=log)
        print(json.dumps({k: r.get(k) for k in ("tag", "exit", "elapsed_s", "out_dir", "sampler_error")}, indent=1)); return 0
    if mode == "run":
        if not a.switch:
            raise SystemExit("--water run needs --switch ID (see --water plan)")
        r = run_aba(profile, a.switch, log=log)
        print(report(r["out_dir"])); return 0
    if mode == "report":
        print(report(a.water_dir or a.switch)); return 0
    raise SystemExit("unknown --water mode %r (learn, plan, run, report)" % mode)
