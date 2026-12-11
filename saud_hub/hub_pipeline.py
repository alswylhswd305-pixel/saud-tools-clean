# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_pipeline.py -- SAUD Hub chained pipeline, example 1: "the game freezes" -> diagnosis report. READ-ONLY / DIAGNOSTIC.

Chain (each step is an EXISTING standalone tool or a plain read of what a run already left behind; nothing is merged into the hub):
  1 freeze evidence   reads result_<tag>.json written by run_cl.py / run_until_freeze.py (freeze time, captures, flips, draws, SPU state)
  2 stop point        reads the host-stack captures (hoststack_*.txt) of that run: top func_XXXXXXXX frames per thread, named from
                      out\\EBOOT.functions.json
  3 sbr_find_missing  python sbr_find_missing.py boot.log --functions ... --json   (code not registered, NULL calls + their lr)
  4 smart_queue       python smart_queue.py --rpcs3 RPCS3.log --port boot.log --json  (first place the call order differs from RPCS3)
                      only when an RPCS3 reference log is given
  5 fix memory        hub_memory.ask(): what the notes already say about these symptoms (with source file:line)
  6 learned patterns  hub_learned.match(): past fixes and Saud's no-third-time check (Level 2)
  7 physics / inspect reads stored Physics Inspector findings for the game (Level 2)
  8 live replay       hub_live.replay(): scores frames CSV + log across all 11 live checks when present (Level 2)
  9 report            hub_cache\\diagnosis\\<game>_<tag>_<time>\\diagnosis.md + diagnosis.json
Steps 3-8 run in parallel (ThreadPoolExecutor) and every tool is gated by hub_levels.require (Levels 1-2 only).
It does NOT start a game (run_until_freeze.py starts one: the pipeline starts from its output), does not change any file of a build,
does not apply fixes, does not restore builds. Those steps are only DESIGNED, see PIPELINE_DESIGN.md.

  python hub_pipeline.py --game BCES00301 --tag cl1k_wb_learn2 [--rpcs3-log FILE] [--frames FILE]
  python hub_pipeline.py --boot-log FILE [--results-json FILE] [--run-dir DIR] [--functions FILE] [--rpcs3-log FILE] [--frames FILE] [--game KEY]
"""
import argparse, concurrent.futures, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_levels as HL  # noqa: E402  permission levels: every tool of the chain is checked before it runs
RX_FUNC = re.compile(r"func_([0-9A-Fa-f]{8})(?:\+0x([0-9A-Fa-f]+))?")
RX_THREAD = re.compile(r"^==\s*thread\s+(\d+)", re.I)
TOOL_NAMES = {"sbr_find_missing": "sbr_find_missing.py", "smart_queue": "smart_queue.py"}


def find_tool(name, c, hc, root_list=None):
    """The tool's file: from its manifest (auto-discovery, matching name or file stem), else None."""
    import hub_toolbox as TB
    for refresh in (False, True):                         # a stale cache may predate the manifest: look again once
        for t in TB.discover(c, hc, refresh, root_list)["tools"]:
            stem = os.path.splitext(str(t.get("file", "")))[0]
            if (t.get("name") == name or stem == name) and t.get("exists"):
                return t["abs"], t
    return None, None


def load_functions(fj):
    try:
        raw = json.load(open(fj, encoding="utf-8-sig"))
    except Exception:
        return []
    out = []
    for f in raw if isinstance(raw, list) else raw.get("functions", []):
        try:
            out.append((int(str(f["start"]), 16), int(str(f["end"]), 16)))
        except Exception:
            continue
    out.sort()
    return out


def name_of(addr, funcs):
    import bisect
    if not funcs:
        return f"0x{addr:08X}"
    i = bisect.bisect_right([s for s, e in funcs], addr) - 1
    if i >= 0 and funcs[i][0] <= addr < funcs[i][1]:
        return f"func_{funcs[i][0]:08X}+0x{addr - funcs[i][0]:X}"
    return f"0x{addr:08X} (no function in the list)"


def run_tool(argv, timeout=120):
    t0 = time.time()
    p = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"))
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), round(time.time() - t0, 1)


def step(rep, name, tool, status, summary, **kw):
    s = {"step": name, "tool": tool, "status": status, "summary": summary}
    s.update(kw)
    rep["steps"].append(s)
    return s


def _find_frames_csv(run_dir, explicit=""):
    if explicit and os.path.isfile(explicit):
        return explicit
    if run_dir and os.path.isdir(run_dir):
        for fn in sorted(os.listdir(run_dir)):
            lf = fn.lower()
            if lf == "frames.csv" or (lf.startswith("frametime") and lf.endswith(".csv")):
                return os.path.join(run_dir, fn)
    return ""


def diagnose(c, hc, boot_logs, results_json="", run_dir="", functions="", rpcs3_log="", game="", tag="", out_root="", root_list=None, frames=""):
    t_start = time.strftime("%Y%m%d_%H%M%S")
    frames_csv = _find_frames_csv(run_dir, frames)
    rep = {"game": game, "tag": tag, "started": time.strftime("%Y-%m-%d %H:%M"), "inputs": {"boot_logs": boot_logs, "results_json": results_json,
           "run_dir": run_dir, "functions": functions, "rpcs3_log": rpcs3_log, "frames": frames_csv}, "steps": [], "read_only": True,
           "levels_used": "Level 1-2 tools only (hub_levels.require is called for each tool of the chain)"}
    out_dir = os.path.join(out_root or os.path.join(c["cache"], "diagnosis"), f"{game or 'game'}_{tag or 'run'}_{t_start}")
    os.makedirs(out_dir, exist_ok=True)
    funcs = load_functions(functions) if functions else []
    symptoms = []

    # 1 freeze evidence
    r = None
    if results_json and os.path.isfile(results_json):
        try:
            r = json.load(open(results_json, encoding="utf-8-sig"))
        except Exception as e:
            step(rep, "1 freeze evidence", "result_<tag>.json", "failed", f"cannot read {results_json}: {e}")
    if r is not None:
        keys = ("freeze_detected_at_s", "freeze_captures", "flips_last", "rendered_last", "max_draws", "spu_stopped", "alive_at_end", "exit_code")
        ev = {k: r.get(k) for k in keys if k in r}
        froze = r.get("freeze_detected_at_s") is not None
        if froze:
            symptoms.append("freeze hang")
        step(rep, "1 freeze evidence", "result_<tag>.json (run_cl.py / run_until_freeze.py output)", "ok",
             ("FREEZE detected at %s s. " % r.get("freeze_detected_at_s") if froze else "No freeze was detected in this run. ") + json.dumps(ev), evidence=ev)
    elif not rep["steps"]:
        step(rep, "1 freeze evidence", "result_<tag>.json", "skipped", "no results json given (run_until_freeze.py would make one, but it starts a game: not done here)")

    # 2 stop point from host stacks
    stacks = []
    if run_dir and os.path.isdir(run_dir):
        for fn in sorted(os.listdir(run_dir)):
            if fn.lower().startswith("hoststack") and fn.lower().endswith(".txt"):
                stacks.append(os.path.join(run_dir, fn))
    if stacks:
        per = []
        for p in stacks[:6]:
            th, cur = {}, None
            for ln in open(p, encoding="utf-8", errors="replace"):
                m = RX_THREAD.match(ln.strip())
                if m:
                    cur = m.group(1); th.setdefault(cur, [])
                    continue
                for m in RX_FUNC.finditer(ln):
                    a = int(m.group(1), 16) + (int(m.group(2), 16) if m.group(2) else 0)
                    if cur is not None and len(th[cur]) < 4:
                        th[cur].append(name_of(a, funcs))
            per.append({"file": p, "threads": {k: v for k, v in th.items() if v}})
        top = sorted({v[0] for d in per for v in d["threads"].values() if v})
        step(rep, "2 stop point", "hoststack_*.txt (host stack captures)", "ok", f"{len(stacks)} capture(s); top guest function of each thread: " + (", ".join(top[:8]) or "none named"), captures=per)
    else:
        step(rep, "2 stop point", "hoststack_*.txt", "skipped", "no hoststack_*.txt in the run folder (the freeze watch writes them when a freeze is caught)")

    # Resolve manifests once before parallel fan-out
    bl = [b for b in boot_logs if os.path.isfile(b)]
    sbr, sbr_man = find_tool("sbr_find_missing", c, hc, root_list)
    sq, sq_man = find_tool("smart_queue", c, hc, root_list)
    lrn, lrn_man = find_tool("hub_learned", c, hc, root_list)
    phy, phy_man = find_tool("physics_inspector", c, hc, root_list)
    liv, liv_man = find_tool("hub_live", c, hc, root_list)

    def _s3_missing():
        if not sbr:
            return ("3 missing pieces", "sbr_find_missing", "skipped", "tool not found (no sbr_find_missing manifest)", {})
        if not bl:
            return ("3 missing pieces", "sbr_find_missing", "skipped", "no boot log given", {})
        try:
            HL.require(sbr_man)
        except HL.LevelRefused as e:
            return ("3 missing pieces", sbr, "refused", str(e), {})
        jp = os.path.join(out_dir, "sbr_find_missing.json")
        argv = [sys.executable, sbr] + bl + (["--functions", functions] if functions else []) + ["--json", jp]
        try:
            rc, so, se, dt = run_tool(argv)
            data = json.load(open(jp, encoding="utf-8")) if os.path.isfile(jp) else {}
            if rc == 2:
                return ("3 missing pieces", sbr, "failed", "bad input: " + (se or so)[-300:], {"command": argv})
            kw = {"command": argv, "exit_code": rc, "json": jp, "found": data if isinstance(data, (dict, list)) and len(json.dumps(data)) < 6000 else "see json"}
            if rc == 1:
                kw["_symptom"] = "missing code not registered null call crash"
            return ("3 missing pieces", sbr, "ok", ("something is missing" if rc == 1 else "nothing missing reported") + f" (exit {rc}, {dt} s)\n" + so.strip()[:1500], kw)
        except Exception as e:
            return ("3 missing pieces", sbr, "failed", f"{type(e).__name__}: {e}", {"command": argv})

    def _s4_smart_queue():
        if sq:
            try:
                HL.require(sq_man)
            except HL.LevelRefused as e:
                return ("4 call order vs RPCS3", sq, "refused", str(e), {})
        if not rpcs3_log:
            return ("4 call order vs RPCS3", "smart_queue", "skipped", "no RPCS3 reference log of this game given (--rpcs3-log); the order comparison needs one", {})
        if not sq or not bl:
            return ("4 call order vs RPCS3", "smart_queue", "skipped", "tool or boot log missing", {})
        jp = os.path.join(out_dir, "smart_queue.json")
        argv = [sys.executable, sq, "--rpcs3", rpcs3_log] + sum((["--port", b] for b in bl), []) + ["--json", jp]
        try:
            rc, so, se, dt = run_tool(argv, 300)
            return ("4 call order vs RPCS3", sq, "failed" if rc == 2 else "ok",
                    ("call order differs" if rc == 1 else "same order" if rc == 0 else "could not read input: " + (se or so)[-200:]) + f" (exit {rc}, {dt} s)\n" + so.strip()[:1500],
                    {"command": argv, "exit_code": rc, "json": jp})
        except Exception as e:
            return ("4 call order vs RPCS3", sq, "failed", f"{type(e).__name__}: {e}", {"command": argv})

    def _s6_learned():
        if not lrn:
            return ("6 learned patterns (no-third-time)", "hub_learned", "skipped", "hub_learned manifest not found", {})
        try:
            HL.require(lrn_man)
        except HL.LevelRefused as e:
            return ("6 learned patterns (no-third-time)", lrn, "refused", str(e), {})
        if not bl and not symptoms:
            return ("6 learned patterns (no-third-time)", lrn, "skipped", "no boot log or symptoms to match", {})
        argv = [sys.executable, lrn, "match", "--json"] + (["--file", bl[0]] if bl else [" ".join(symptoms)])
        try:
            rc, so, se, dt = run_tool(argv, 60)
            if rc != 0:
                return ("6 learned patterns (no-third-time)", lrn, "failed", (se or so)[-300:], {"command": argv})
            data = json.loads(so) if so.strip().startswith("{") else {}
            hits = data.get("worked_before") or data.get("matches") or []
            return ("6 learned patterns (no-third-time)", lrn, "ok", f"matched {len(hits)} learned pattern(s) ({dt} s)", {"command": argv, "learned": data if len(so) < 6000 else {"count": len(hits)}})
        except Exception as e:
            return ("6 learned patterns (no-third-time)", lrn, "failed", f"{type(e).__name__}: {e}", {"command": argv})

    def _s7_physics():
        if not phy:
            return ("7 physics inspector (stored)", "physics_inspector", "skipped", "physics_inspector manifest not found", {})
        try:
            HL.require(phy_man)
        except HL.LevelRefused as e:
            return ("7 physics inspector (stored)", phy, "refused", str(e), {})
        res_root = os.path.join(os.path.dirname(phy), "results")
        if not os.path.isdir(res_root):
            return ("7 physics inspector (stored)", phy, "skipped", "no stored physics inspector results folder", {})
        found_f = []
        for dn in sorted(os.listdir(res_root), reverse=True):
            fp = os.path.join(res_root, dn, "findings.json")
            if not os.path.isfile(fp):
                continue
            try:
                fd = json.load(open(fp, encoding="utf-8-sig"))
                if not game or str(fd.get("game", "")).upper() == game.upper() or game.upper() in dn.upper():
                    found_f.append({"dir": dn, "verdict": fd.get("verdict") or fd.get("summary") or "see findings.json", "file": fp})
            except Exception:
                continue
            if len(found_f) >= 3:
                break
        if not found_f:
            return ("7 physics inspector (stored)", phy, "skipped", f"no stored physics findings for {game or 'this game'}", {})
        return ("7 physics inspector (stored)", phy, "ok", f"{len(found_f)} stored finding(s): " + "; ".join(f"{x['dir']}: {x['verdict']}" for x in found_f), {"findings": found_f})

    def _s8_live_replay():
        if not frames_csv:
            return ("8 live board replay", "hub_live", "skipped", "no frames CSV in run folder (--frames not given)", {})
        if not liv:
            return ("8 live board replay", "hub_live", "skipped", "hub_live manifest not found", {})
        try:
            HL.require(liv_man)
        except HL.LevelRefused as e:
            return ("8 live board replay", liv, "refused", str(e), {})
        argv = [sys.executable, liv, "replay", "--frames", frames_csv, "--json"] + (["--log", bl[0]] if bl else []) + (["--game", game] if game else [])
        try:
            rc, so, se, dt = run_tool(argv, 120)
            if rc != 0:
                return ("8 live board replay", liv, "failed", (se or so)[-300:], {"command": argv})
            return ("8 live board replay", liv, "ok", f"live replay completed ({dt} s)\n" + so.strip()[:1200], {"command": argv})
        except Exception as e:
            return ("8 live board replay", liv, "failed", f"{type(e).__name__}: {e}", {"command": argv})

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f3, f4, f6, f7, f8 = ex.submit(_s3_missing), ex.submit(_s4_smart_queue), ex.submit(_s6_learned), ex.submit(_s7_physics), ex.submit(_s8_live_replay)
        r3, r4, r6, r7, r8 = f3.result(), f4.result(), f6.result(), f7.result(), f8.result()

    if r3[4].get("_symptom"):
        symptoms.append(r3[4].pop("_symptom"))
    step(rep, r3[0], r3[1], r3[2], r3[3], **r3[4])
    step(rep, r4[0], r4[1], r4[2], r4[3], **r4[4])

    # 5 fix memory (uses combined symptoms from steps 1 and 3)
    try:
        import hub_memory as M
        q = " ".join(symptoms) or "freeze hang null call"
        a = M.ask(q, hc, c["cache"], game, 6)
        step(rep, "5 what the notes already say", "hub_memory (fix memory index)", "ok", f"{a['matches']} matching notes for: {', '.join(a['symptoms']) or q}", notes=a["results"])
    except Exception as e:
        step(rep, "5 what the notes already say", "hub_memory", "failed", f"{type(e).__name__}: {e}")

    for rx in (r6, r7, r8):
        step(rep, rx[0], rx[1], rx[2], rx[3], **rx[4])

    rep["finished"] = time.strftime("%Y-%m-%d %H:%M")
    jp = os.path.join(out_dir, "diagnosis.json")
    json.dump(rep, open(jp, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    md = [f"# Diagnosis: {game or 'game'} / {tag or 'run'}", "", f"Generated {rep['finished']} by hub_pipeline.py. Read-only: no game started, no build file changed, no fix applied.", "Permission levels: this chain runs Level 1-2 tools only; a tool above that is refused, not run.", ""]
    for s in rep["steps"]:
        md += [f"## {s['step']} — {s['status'].upper()}", f"Tool: `{s['tool']}`", "", s["summary"], ""]
        for n in s.get("notes", []):
            md += [f"- [{n['kind']}] {n['text'][:300]}  \n  source: `{n['source']}`"]
        md.append("")
    md += ["## Next steps (suggested only, nothing was done)", "- Compare the stop point and missing pieces above with the notes in step 5.",
           "- Any fix is a side build + backup, decided by a person (see PIPELINE_DESIGN.md for the planned auto-fix / auto-restore steps)."]
    mp = os.path.join(out_dir, "diagnosis.md")
    open(mp, "w", encoding="utf-8").write("\n".join(md))
    rep["report_md"], rep["report_json"], rep["out_dir"] = mp, jp, out_dir
    return rep


def run_files_for(hc, g, tag):
    """The files a finished run of game `g` (hub game dict) left behind: (boot logs, result json, run dir, functions json)."""
    base = os.path.join(hc.UR, g.get("title_id", ""))
    sb = os.path.join(base, "ab_E_inf3")
    boot = [p for p in (os.path.join(sb, "boot_%s.log" % tag),) if os.path.isfile(p)]
    return boot, os.path.join(sb, "result_%s.json" % tag), os.path.join(base, "cl1", "runs", tag), g.get("functions_json") or "", sb


def diagnose_run(c, hc, g, tag, rpcs3_log=""):
    """Used by the Tools window: validate the tag, find the run's files, run the chain, return the report with its markdown."""
    tag = (tag or "").strip()
    if not tag or not all(ch.isalnum() or ch in "_-." for ch in tag):
        raise ValueError("give the run tag (the name after boot_ / result_ in the run files, e.g. cl1e2)")
    boot, rj, rd, fj, sb = run_files_for(hc, g, tag)
    if not boot and not os.path.isfile(rj) and not os.path.isdir(rd):
        raise ValueError("no files of run '%s' found for %s (looked in %s)" % (tag, g.get("title_id", "?"), sb))
    rep = diagnose(c, hc, boot, rj, rd, fj, rpcs3_log, g.get("title_id", ""), tag)
    rep["markdown"] = open(rep["report_md"], encoding="utf-8").read()
    return rep


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--game", default=""); ap.add_argument("--tag", default="")
    ap.add_argument("--boot-log", action="append", default=[]); ap.add_argument("--results-json", default="")
    ap.add_argument("--run-dir", default=""); ap.add_argument("--functions", default=""); ap.add_argument("--rpcs3-log", default=""); ap.add_argument("--frames", default="")
    a = ap.parse_args(argv)
    import hub_core as HC
    c = HC.cfg_paths()
    boot, rj, rd, fj = a.boot_log, a.results_json, a.run_dir, a.functions
    if a.game and a.tag:                                   # find the run's files from game + tag
        g = HC.get_game(a.game, HC.discover(c), c) if a.game else None
        base = os.path.join(HC.UR, g["title_id"]) if g else ""
        sb = os.path.join(base, "ab_E_inf3")
        boot = boot or [p for p in (os.path.join(sb, f"boot_{a.tag}.log"),) if os.path.isfile(p)]
        rj = rj or os.path.join(sb, f"result_{a.tag}.json")
        rd = rd or os.path.join(base, "cl1", "runs", a.tag)
        fj = fj or (g.get("functions_json") or "")
    rep = diagnose(c, HC, boot, rj, rd, fj, a.rpcs3_log, a.game, a.tag, frames=a.frames)
    print(open(rep["report_md"], encoding="utf-8").read())
    print("\nreport:", rep["report_md"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
