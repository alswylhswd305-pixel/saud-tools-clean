# Copyright (C) 2026 Saud (SAUD tools)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
# NOTICE: Zword v0.2.0 (https://github.com/sai2fast/zword, Apache-2.0) is only RUN as a separate command-line program and
#         its JSON output is read. No Zword source code is copied into this file.
"""hub_zword.py -- run Zword on the current game's ELF COPY, import the result into the Hub's data, serve it to the map.

What it does (all read-only on the game; the game folder is never written):
  1. copies <game>/elf/EBOOT.elf to <zword_root>/samples/<TITLE_ID>_EBOOT.elf (SHA-256 checked) -- Zword only sees the copy
  2. zword import / sweep-prepare / sweep-run --all / xref-build, with the store in <zword_root>/store_<title_id>
  3. zword functions (paged) + xref-to per function  ->  functions, callers, callees
  4. writes them into the Hub's own index.db copy (tables zword_funcs, zword_calls, zword_meta, zword_runs) and a
     timestamped JSON snapshot in hub_cache/<game>/zword/ (snapshots are never deleted)

Zword candidates are EVIDENCE of a function start, never a colour: nothing here changes green/yellow/red.
Zword v0.2.0 on PS3 PPU is partial: every function it finds is marked partial or complete-graph only; callers/callees come
from its reference index, which it reports as incomplete. The numbers are shown as measured, not as a % playable.

Settings (hub_config.json or environment): zword_exe / SAUD_ZWORD_EXE, zword_root / SAUD_ZWORD_ROOT,
zword_cmd (list; tests use a fake zword), zword_budget_secs.
"""
import collections, concurrent.futures as cf, datetime, hashlib, json, os, shutil, sqlite3, subprocess, sys, threading, time

import zword_layer as ZL

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DEFAULT_BUDGET = 480            # seconds for sweep-run --all
OVERALL_CAP = 600               # seconds for the whole run (about 10 minutes)
PAGE = 128                      # Zword's maximum page size for functions / xref-to
SCHEMA = """create table if not exists zword_funcs(addr int primary key, status text, graph_status text, decompile_status text,
    confidence text, evidence text, run_id int);
create table if not exists zword_calls(caller int, callee int, kind text, site int, run_id int);
create index if not exists i_zc_callee on zword_calls(callee); create index if not exists i_zc_caller on zword_calls(caller);
create table if not exists zword_meta(k text primary key, v text);
create table if not exists zword_runs(run_id integer primary key autoincrement, ts text, binary_id text, sweep_id text,
    index_id text, sha256 text, n_funcs int, n_edges int, summary text);"""


# ------------------------------------------------------------------------------------------------------ settings/paths
def settings(hc):
    hc = hc or {}
    root = hc.get("zword_root") or os.environ.get("SAUD_ZWORD_ROOT") or ""
    exe = hc.get("zword_exe") or os.environ.get("SAUD_ZWORD_EXE") or ""
    if not exe:                                        # look next to the root, then on PATH
        for base in (root,):
            if base and os.path.isdir(base):
                for dp, dn, fn in os.walk(base):
                    if "zword.exe" in fn or "zword" in fn:
                        exe = os.path.join(dp, "zword.exe" if "zword.exe" in fn else "zword"); break
                    if dp.count(os.sep) - base.count(os.sep) >= 2:
                        dn[:] = []
                if exe:
                    break
        exe = exe or shutil.which("zword") or ""
        if not root and exe:
            root = os.path.dirname(os.path.dirname(exe)) if os.path.basename(os.path.dirname(exe)).startswith("zword-") else os.path.dirname(exe)
    cmd = hc.get("zword_cmd") or ([exe] if exe else [])
    return {"exe": exe, "root": root, "cmd": list(cmd), "budget": int(hc.get("zword_budget_secs") or DEFAULT_BUDGET)}


def _inside(path, folder):
    if not path or not folder:
        return False
    a = os.path.normcase(os.path.realpath(path)); b = os.path.normcase(os.path.realpath(folder))
    return a == b or a.startswith(b.rstrip("\\/") + os.sep)


def paths(game, hc, cache_dir):
    s = settings(hc)
    tid = (game.get("title_id") or game["key"]).replace(os.sep, "_")
    root = s["root"]
    p = {"elf": game.get("elf") or "", "sample": os.path.join(root, "samples", tid + "_EBOOT.elf"),
         "store": os.path.join(root, "store_" + tid.lower()), "out": os.path.join(cache_dir, game["key"], "zword")}
    return p


def check_outside_game(game, p):
    """The sample and the store must never be in a game folder (the ELF's own folder or the game root)."""
    guard = [game.get("root") or "", os.path.dirname(game.get("elf") or "")]
    for k in ("sample", "store"):
        for g in guard:
            if _inside(p[k], g):
                raise ValueError("Zword %s path %s is inside the game folder %s: refused" % (k, p[k], g))


# ------------------------------------------------------------------------------------------------------------ database
def _db(path):
    c = sqlite3.connect(path, timeout=30)
    c.executescript(SCHEMA)
    return c


def import_results(db_path, run, funcs, edges):
    """Replace the current Zword tables in the Hub's index.db with this run (the run itself stays in zword_runs + a JSON
    snapshot, so older results are kept)."""
    c = _db(db_path)
    try:
        with c:
            cur = c.execute("insert into zword_runs(ts,binary_id,sweep_id,index_id,sha256,n_funcs,n_edges,summary) values(?,?,?,?,?,?,?,?)",
                            (run["ts"], run.get("binary_id", ""), run.get("sweep_id", ""), run.get("index_id", ""), run.get("sha256", ""),
                             len(funcs), len(edges), json.dumps(run.get("sweep") or {})))
            rid = cur.lastrowid
            c.execute("delete from zword_funcs"); c.execute("delete from zword_calls")
            c.executemany("insert or replace into zword_funcs values(?,?,?,?,?,?,?)",
                          [(int(f["address"]), f.get("status", ""), f.get("graph_status", ""), f.get("decompilation_status", ""),
                            f.get("confidence", ""), ",".join(sorted({e.get("kind", "") for e in (f.get("evidence") or [])})), rid) for f in funcs])
            c.executemany("insert into zword_calls values(?,?,?,?,?)", [(a, b, k, s, rid) for (a, b, k, s) in edges])
            run = dict(run, run_id=rid)
            c.execute("insert or replace into zword_meta values('last_run',?)", (json.dumps(run),))
        return rid
    finally:
        c.close()


def has_data(db_path):
    if not db_path or not os.path.exists(db_path):
        return False
    c = sqlite3.connect("file:%s?mode=ro" % os.path.abspath(db_path).replace("\\", "/"), uri=True, timeout=30)
    try:
        t = c.execute("select name from sqlite_master where name='zword_funcs'").fetchone()
        return bool(t and c.execute("select count(*) from zword_funcs").fetchone()[0])
    finally:
        c.close()


def _ro(db_path):
    return sqlite3.connect("file:%s?mode=ro" % os.path.abspath(db_path).replace("\\", "/"), uri=True, timeout=30)


def measure(db_path):
    """All numbers come from SQL on the Hub's index.db (funcs = the Hub's functions)."""
    c = _ro(db_path)
    try:
        q = lambda s: c.execute(s).fetchone()[0]
        hub = q("select count(*) from funcs")
        z = q("select count(*) from zword_funcs")
        m = q("select count(*) from zword_funcs z join funcs f on f.addr=z.addr")
        st = dict(c.execute("select graph_status, count(*) from zword_funcs group by 1").fetchall())
        dec = dict(c.execute("select decompile_status, count(*) from zword_funcs group by 1").fetchall())
        with_calls = q("select count(distinct callee) from zword_calls")
        return {"hub_functions": hub, "zword_functions": z, "start_address_matches": m, "zword_only": z - m, "hub_only": hub - m,
                "match_pct_of_zword": round(100.0 * m / z, 2) if z else None, "hub_covered_pct": round(100.0 * m / hub, 2) if hub else None,
                "graph_status": st, "decompile_status": dec, "edges": q("select count(*) from zword_calls"),
                "functions_with_callers": with_calls,
                "note": "Zword evidence = candidate function starts only; never a colour. hub_covered_pct is not % playable."}
    finally:
        c.close()


def last_run(db_path):
    if not has_data(db_path):
        return None
    c = _ro(db_path)
    try:
        r = c.execute("select v from zword_meta where k='last_run'").fetchone()
        return json.loads(r[0]) if r else None
    finally:
        c.close()


def overlay(db_path, since=0.0):
    """Compact list for the map: {addr:[..], gs:[0 complete graph | 1 partial graph]} (cached by file mtime)."""
    if not has_data(db_path):
        return {"available": False, "note": "no Zword result imported yet: press Zword > Run"}
    mt = os.path.getmtime(db_path)
    if since and mt <= since:
        return {"available": True, "changed": False, "mtime": mt}
    c = _ro(db_path)
    try:
        rows = c.execute("select addr, graph_status from zword_funcs order by addr").fetchall()
    finally:
        c.close()
    lr = last_run(db_path) or {}
    return {"available": True, "changed": True, "mtime": mt, "ts": lr.get("ts", ""), "addr": [r[0] for r in rows],
            "gs": [0 if r[1] == "complete" else 1 for r in rows], "summary": measure(db_path)}


def func_info(db_path, addr):
    addr = int(addr)
    if not has_data(db_path):
        return {"available": False, "found": False, "note": "no Zword result imported yet"}
    c = _ro(db_path)
    try:
        r = c.execute("select status, graph_status, decompile_status, confidence, evidence from zword_funcs where addr=?", (addr,)).fetchone()
        callers = [{"a": a, "kind": k, "site": s} for a, k, s in c.execute(
            "select caller, kind, site from zword_calls where callee=? order by caller, site", (addr,))]
        callees = [{"a": a, "kind": k, "site": s} for a, k, s in c.execute(
            "select callee, kind, site from zword_calls where caller=? order by callee, site", (addr,))]
        in_hub = c.execute("select 1 from funcs where addr=?", (addr,)).fetchone() is not None
    finally:
        c.close()
    if not r:
        return {"available": True, "found": False, "in_hub": in_hub, "callers": callers, "callees": callees,
                "note": "Zword did not list this function start (it found only the functions reachable from the entry by direct calls)."}
    return {"available": True, "found": True, "in_hub": in_hub, "status": r[0], "graph_status": r[1], "decompile_status": r[2],
            "confidence": r[3], "evidence": r[4].split(",") if r[4] else [], "callers": callers, "callees": callees,
            "note": "Callers/callees come from Zword's reference index, which Zword reports as incomplete (indirect calls, jump tables and "
                    "vtables are not covered). An empty list is not proof of no caller."}


# ---------------------------------------------------------------------------------------------------------------- job
class Job:
    def __init__(self):
        self.lock = threading.Lock(); self.stop = threading.Event(); self.thread = None
        self.state = "idle"; self.log = []; self.error = ""; self.t0 = 0.0; self.step = ""; self.result = None; self.progress = ""

    def say(self, s):
        with self.lock:
            self.log.append(time.strftime("%H:%M:%S ") + s)
            self.log = self.log[-200:]

    def status(self):
        with self.lock:
            return {"state": self.state, "step": self.step, "log": list(self.log), "error": self.error,
                    "elapsed": round(time.time() - self.t0, 1) if self.t0 and self.state == "running" else None, "result": self.result,
                    "progress": self.progress}


JOBS = {}


def job_for(key):
    return JOBS.setdefault(key, Job())


def _zrun(cmd, job, timeout=300):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                       creationflags=CREATE_NO_WINDOW)
    out = (p.stdout or "").strip()
    try:
        j = json.loads(out) if out else {}
    except ValueError:
        j = {"_raw": out[:300]}
    if p.returncode != 0:
        msg = j.get("message") if isinstance(j, dict) else None
        raise RuntimeError("zword %s failed (exit %d): %s" % (cmd[len(job.zcmd)] if hasattr(job, "zcmd") else "?", p.returncode,
                                                               (msg or out or p.stderr or "")[:300]))
    return j


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run_pipeline(game, hc, db_path, cache_dir, job, budget=None):
    s = settings(hc); p = paths(game, hc, cache_dir); z = s["cmd"]; job.zcmd = z
    t0 = time.time(); cap = OVERALL_CAP
    try:
        if not z or (not hc.get("zword_cmd") and not os.path.isfile(s["exe"])):
            raise RuntimeError("Zword is not installed: set zword_exe in hub_config.json (see hub_config.example.json)")
        if not s["root"]:
            raise RuntimeError("zword_root is not set: put the folder where Zword may keep its copy and store in hub_config.json")
        if not p["elf"] or not os.path.isfile(p["elf"]):
            raise RuntimeError("this game has no ELF to analyse (expected <game>\\elf\\EBOOT.elf)")
        check_outside_game(game, p)
        os.makedirs(os.path.dirname(p["sample"]), exist_ok=True); os.makedirs(p["store"], exist_ok=True); os.makedirs(p["out"], exist_ok=True)
        job.step = "copy"; src_sha = _sha(p["elf"])
        if not os.path.isfile(p["sample"]) or _sha(p["sample"]) != src_sha:
            shutil.copyfile(p["elf"], p["sample"])
        if _sha(p["sample"]) != src_sha:
            raise RuntimeError("the ELF copy does not match the original (SHA-256): stopped")
        job.say("ELF copy ready, SHA-256 %s... (original untouched, store %s)" % (src_sha[:12], os.path.basename(p["store"])))
        st = ["--store", p["store"]]
        job.step = "import"; imp = _zrun(z + ["import", p["sample"]] + st, job); bid = imp["binary_id"]; job.say("imported %s..." % bid[:12])
        job.step = "sweep-prepare"; pr = _zrun(z + ["sweep-prepare", bid] + st, job); sid = pr["sweep_id"]
        job.say("discovered %s candidate function(s)" % pr.get("candidate_count"))
        job.step = "sweep-run"; b = int(budget or s["budget"])
        sr = _zrun(z + ["sweep-run", bid, sid, "--all", "--time-budget", str(b)] + st, job, timeout=b + 120)
        prog = (sr.get("progress") or sr) if isinstance(sr, dict) else {}
        job.say("sweep-run: %s (partial %s, complete %s, pending %s)" % (sr.get("stop_reason", "?"), prog.get("partial"), prog.get("complete"), prog.get("pending")))
        if job.stop.is_set():
            raise RuntimeError("stopped by you")
        job.step = "xref-build"; xb = _zrun(z + ["xref-build", bid, sid] + st, job, timeout=300); iid = xb.get("index_id", "")
        job.say("reference index built (%s references)" % (xb.get("coverage") or {}).get("references"))
        job.step = "functions"; funcs = []; off = 0; meta = {}
        while True:
            pg = _zrun(z + ["functions", bid, "--sweep-id", sid, "--offset", str(off), "--limit", str(PAGE)] + st, job)
            got = pg.get("functions") or []; funcs += got; job.progress = "%d functions listed" % len(funcs)
            meta.setdefault("sweep", pg.get("sweep") or {})
            if pg.get("next_offset") is None or not got or time.time() - t0 > cap:
                break
            off = pg["next_offset"]
        job.say("%d function(s) listed" % len(funcs))
        job.step = "callers/callees"; edges = []; unmatched = [0]; partial_edges = [False]

        def refs(addr):
            out, o = [], 0
            while True:
                r = _zrun(z + ["xref-to", bid, iid, hex(addr), "--offset", str(o), "--limit", str(PAGE)] + st, job, timeout=120)
                rows = r.get("references") or []; out += [(addr, x) for x in rows]
                if r.get("next_offset") is None or not rows:
                    return out
                o = r["next_offset"]
        if iid:
            with cf.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(refs, int(f["address"])) for f in funcs]
                for k_, fu in enumerate(futs):
                    job.progress = "callers/callees %d / %d functions" % (k_, len(futs))
                    if job.stop.is_set() or time.time() - t0 > cap:
                        partial_edges[0] = True
                        for x in futs:
                            x.cancel()
                        break
                    for tgt, x in fu.result():
                        fa = x.get("function_address")
                        if fa is None:
                            unmatched[0] += 1; continue
                        edges.append((int(fa), int(tgt), x.get("kind", ""), int(x.get("source", 0))))
        job.progress = ""
        job.say("%d call edge(s)%s" % (len(edges), " (stopped early: partial)" if partial_edges[0] else ""))
        job.step = "import into Hub"
        run = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "binary_id": bid, "sweep_id": sid, "index_id": iid,
               "sha256": src_sha, "sweep": meta.get("sweep") or {}, "store": os.path.basename(p["store"]), "seconds": round(time.time() - t0, 1),
               "partial_edges": partial_edges[0], "edges_without_function": unmatched[0], "xref_coverage": xb.get("coverage") or {}}
        rid = import_results(db_path, run, funcs, edges)
        snap = os.path.join(p["out"], "zword_run_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
        with open(snap, "w", encoding="utf-8") as f:
            json.dump({"run": run, "functions": funcs, "edges": edges}, f)
        m = measure(db_path); m.update(run_id=rid, seconds=run["seconds"], snapshot=snap)
        job.result = m; job.say("imported into the Hub: %d Zword function(s), %d match the Hub's %d" % (m["zword_functions"], m["start_address_matches"], m["hub_functions"]))
        job.state = "done"
    except Exception as e:
        job.error = "%s: %s" % (e.__class__.__name__, e); job.state = "error"; job.say("ERROR " + job.error)
    finally:
        job.step = ""


def start(game, hc, db_path, cache_dir, budget=None, wait=False):
    j = job_for(game["key"])
    with j.lock:
        if j.state == "running":
            raise RuntimeError("Zword is already running for this game")
        j.state = "running"; j.error = ""; j.log = []; j.result = None; j.progress = ""; j.stop.clear(); j.t0 = time.time()
    j.say("started for %s" % game.get("title_id", game["key"]))
    j.thread = threading.Thread(target=run_pipeline, args=(game, hc, db_path, cache_dir, j, budget), daemon=True)
    j.thread.start()
    if wait:
        j.thread.join()
    return j.status()


def stop(game):
    j = job_for(game["key"]); j.stop.set(); return j.status()


def info(game, hc, db_path, cache_dir):
    s = settings(hc); p = paths(game, hc, cache_dir)
    version = ""
    if s["cmd"] and (hc.get("zword_cmd") or os.path.isfile(s["exe"])):
        try:
            r = subprocess.run(s["cmd"] + ["--version"], capture_output=True, text=True, timeout=20, creationflags=CREATE_NO_WINDOW)
            version = (r.stdout or r.stderr).strip()[:60]
        except Exception as e:
            version = "error: %s" % e
    return {"installed": bool(version) and not version.startswith("error"), "version": version, "exe": os.path.basename(s["exe"]) if s["exe"] else "",
            "configured_root": bool(s["root"]), "elf": bool(p["elf"] and os.path.isfile(p["elf"])), "sample": p["sample"], "store": p["store"],
            "has_result": has_data(db_path), "last_run": last_run(db_path), "measure": measure(db_path) if has_data(db_path) else None,
            "job": job_for(game["key"]).status(), "note": "Zword runs on a COPY of the ELF; the store is outside the game folder."}
