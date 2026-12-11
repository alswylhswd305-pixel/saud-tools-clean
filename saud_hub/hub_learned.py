# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_learned.py -- SAUD Hub learned checks: turns the fix memory (hub_cache\\fix_memory.json, built by hub_memory.py) and the
fix library (SAUD_Universal_Recomp\\saud\\fixlib.py) into automatic checks. Reads only; writes only into saud_hub\\learned\\.

  python hub_learned.py patterns            root-cause families + named problems ([saud-*] tags, SAUD_*_OFF switches) with
                                            entry counts and how many times each was WORKED (separate sections). Writes
                                            learned\\known_patterns.json and learned\\KNOWN_PATTERNS.md
  python hub_learned.py match "TEXT" | --file LOG [--game ID]
                                            known-issue matcher: past fixes for a symptom / log (hub_memory.ask) PLUS the
                                            recurrence rule: a problem already worked 2+ times -> build on the listed
                                            sources, never start it fresh a third time
  python hub_learned.py stale [--root DIR ...] [--min-mb 5]
                                            stale-build detector: every fix with a kill switch leaves its switch name as a
                                            string in the exe. Each game exe is scanned for those strings and compared with
                                            the newest build of the same game: a live exe that lacks a fix the newest one has
                                            is flagged. Writes learned\\stale_builds.json and learned\\STALE_BUILDS.md
  python hub_learned.py abplan              repeatable A/B/A regression plan for every kill-switch fix (source file:line,
                                            which exes carry it, the exact env for A and B). Plan only: it never starts a game.
  python hub_learned.py all                 patterns + stale + abplan

Outputs are deterministic (no wall-clock time inside), so two runs on the same inputs give byte-identical files.
A missing switch string proves the fix code is not in that exe; finding it proves the code is compiled in, not that it ran.
"""
import argparse, collections, hashlib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
R = os.path.dirname(os.path.dirname(TOOLS))
CODEX = os.path.dirname(R)
UR = os.path.join(R, "SAUD_Universal_Recomp")
OUT = os.path.join(HERE, "learned")
FIXMEM = os.path.join(HERE, "hub_cache", "fix_memory.json")
VER = "learned-1"

# ------------------------------------------------------------------------------------------- root-cause families
PATTERNS = [
    ("spurs_job_bss_overlap", "SPURS job .bss overlaps the job input buffer (zeroing wipes the input)",
     r"jobbss|job_bss|\.bss (zero|overlap)|bss overlap|SAUD_JOB_BSS"),
    ("stale_exe_build", "A test / demo exe was older than the fix (stale build, wrong exe, not rebuilt)",
     r"\bstale\b|older (exe|build)|old exe|not rebuilt|exe (was|is) older|wrong exe|built before|SAUD_KEEP_EXE"),
    ("shader_fp_lists", "Shader / fragment-program lists, skip-fp lists, shader cache",
     r"skip.?fp|skip_fp|skip list|shader (list|cache|library)|fragment program|vertex program|SAUD_SHADER"),
    ("hle_syscall_stubs", "Firmware HLE / syscall missing or faked (stub, unresolved import, fake CELL_OK)",
     r"\bhle\b|\bstubs?\b|syscall|unimplemented|unresolved (import|default)|fake cell_ok|\bnids?\b"),
    ("frame_pacing", "Frame pacing / fps / flip / interpolation",
     r"frame ?pacing|\bfps\b|vsync|\bflip\b|interpolat|hitch|stutter|SAUD_FPS"),
    ("sync_primitives", "Guest sync primitives: LFQueue, lwcond, cond handoff, event queue receive",
     r"\blfq\b|lfqueue|lwcond|cond ?handoff|condvar|lwmutex|event queue|recv_event|SAUD_LFQ|SAUD_COND|SAUD_SPU_RECV"),
    ("spu_code_coverage", "SPU code runs interpreted / not lifted (overlays, job modules, WWS, captures)",
     r"spu.?recomp|interpreted|unlifted|not lifted|spu (overlay|module|job)|\bwws\b|SAUD_SPU_RECOMP|spurecomp"),
    ("vertex_geometry_format", "Vertex base / format / packing (stretched or broken geometry)",
     r"vbase|vertex (base|format|data)|vtxpack|vtxopt|base.?offset|0x1738|stretch"),
    ("ppu_missing_code", "PPU code missing: unregistered / undecoded functions, indirect calls, pieces",
     r"not registered|missing function|undecoded|\bbctr\b|indirect call|trampoline|\[saud-pieces\]|SAUD_PIECES"),
    ("texture_format", "Texture format / swizzle / cache / display texture",
     r"textur|swizzle|\bdxt|disptex|texcache|\bmips?\b"),
    ("render_target_alias", "Render-target / depth-buffer aliasing",
     r"rtalias|rt alias|render ?target alias|surface alias|dbalias|SAUD_RT_ALIAS"),
    ("savedata_gamedata", "Save data / game data install (isNewData, autosave)",
     r"savedata|save ?data|gamedata|newdata|autosave"),
    ("streaming_lod_culling", "Streaming / LOD / culling / draw distance / placement",
     r"\blod\b|culling|streaming|draw distance|pop-?in|placement list"),
    ("audio_pacing", "Audio pacer / drift / crackle",
     r"cellaudio|audio drift|\[saud-drift\]|SAUD_AUDIO|crackl|audio (stutter|queue|pacer)"),
    ("sjlj_exceptions", "Guest setjmp/longjmp (SJLJ) handling",
     r"sjlj|setjmp|longjmp"),
    ("display_window", "Display / window / HDR / fullscreen",
     r"\bhdr\b|fullscreen|windowed|display mode|minimi[sz]|\bdpi\b|winfit"),
    ("water_physics", "Water level / buoyancy / physics",
     r"\bwater\b|buoyan|gravity|physics"),
    ("movie_playback", "Movie / video playback and skip",
     r"\bmovie|cellsail|\bbink\b|SAUD_MOVIE"),
    ("input_pad", "Pad / controller input",
     r"\bpad\b|xinput|controller|button prompt"),
]
WORK_KINDS = ("fix", "cause", "failed", "lesson", "open")
CATALOGS = ("TOOLS_INDEX.md", "TOOLBOX.md", "tools_index_notes.md")     # tool lists, not work records
RX_TAG = re.compile(r"\[saud-[a-z0-9_\-]+\]")
RX_SWITCH = re.compile(r"\bSAUD_[A-Z0-9_]+_OFF\b")
RX_TID = re.compile(r"[A-Z]{4}\d{5}")
NOT_PROBLEMS = {"SAUD_FIX_OFF"}                                  # the fix library's master switch, not one problem


def _base(p):
    return re.split(r"[\\/]", p)[-1]


def _ref(e):
    return f"{e['file']}:{e['line']}"


def load_fixmem(path=FIXMEM):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _work(e):
    return e.get("kind") in WORK_KINDS and _base(e["file"]) not in CATALOGS


def _summ(hits, family=False):
    work = [e for e in hits if _work(e)]
    secs = sorted({(_base(e["file"]), e.get("heading", "")) for e in work})
    games = sorted({g for e in hits for g in e.get("games", [])})
    refs = [_ref(e) for e in sorted(work, key=lambda e: (e["file"], e["line"]))]
    n = len(secs)
    if family:                                                # a family holds many different problems: it is a reading list
        status = f"recurring family ({n} sections): read the sources before diagnosing" if n >= 2 else \
                 "seen once" if n == 1 else "mentioned only"
    else:                                                     # a named problem: Saud's rule, never a third fresh start
        status = "worked 3+ times: never start fresh, build on the sources" if n >= 3 else \
                 "worked twice: no third fresh start, build on the sources" if n == 2 else "worked once" if n == 1 else "mentioned only"
    return {"entries": len(hits), "work_entries": len(work), "worked_times": n, "recurring": n >= 2, "status": status,
            "games": games, "sources": refs[:8]}


def analyse(fm):
    E = fm["entries"]
    pats = []
    for pid, title, rx in PATTERNS:
        c = re.compile(rx, re.I)
        d = {"id": pid, "title": title, "regex": rx}
        d.update(_summ([e for e in E if c.search(e["text"])], family=True))
        pats.append(d)
    names = collections.defaultdict(list)
    for e in E:
        for n in set(RX_TAG.findall(e["text"])) | set(RX_SWITCH.findall(e["text"])):
            names[n].append(e)
    probs = []
    for n in sorted(names):
        if n in NOT_PROBLEMS:
            continue
        d = {"id": n}
        d.update(_summ(names[n]))
        probs.append(d)
    probs.sort(key=lambda d: (-d["worked_times"], -d["entries"], d["id"]))
    pats.sort(key=lambda d: (-d["worked_times"], -d["entries"], d["id"]))
    return {"ver": VER, "fix_memory_built": fm.get("built"), "entries": len(E), "sources": len(fm.get("sources", [])),
            "rule": "worked_times = separate sections (file + heading) holding a fix / cause / failed / lesson / open entry; "
                    "tool catalogs (TOOLS_INDEX, TOOLBOX, tools_index_notes) do not count as work",
            "patterns": pats, "problems": probs,
            "recurring_patterns": [p["id"] for p in pats if p["recurring"]],
            "recurring_problems": [p["id"] for p in probs if p["recurring"]]}


def patterns_md(a):
    L = ["# KNOWN_PATTERNS -- what the SAUD team already learned (generated by hub_learned.py patterns)", "",
         f"Fix memory built {a['fix_memory_built']}: {a['entries']} entries from {a['sources']} files. {a['rule']}.", "",
         "Rule (Saud, 2026-12-08): a problem worked twice is never started fresh a third time -- read the sources below first.", "",
         "## Root-cause families", "", "| family | entries | work entries | worked (sections) | status | games | first sources |",
         "|---|---|---|---|---|---|---|"]
    for p in a["patterns"]:
        L.append(f"| `{p['id']}` {p['title']} | {p['entries']} | {p['work_entries']} | {p['worked_times']} | {p['status']} | "
                 f"{', '.join(p['games']) or '-'} | {'<br>'.join(p['sources'][:3]) or '-'} |")
    L += ["", "## Named problems (fix tags and kill switches) worked 2+ times", "",
          "| problem | entries | worked (sections) | status | games | sources |", "|---|---|---|---|---|---|"]
    for p in a["problems"]:
        if p["recurring"]:
            L.append(f"| `{p['id']}` | {p['entries']} | {p['worked_times']} | {p['status']} | {', '.join(p['games']) or '-'} | "
                     f"{'<br>'.join(p['sources'][:4])} |")
    once = [p["id"] for p in a["problems"] if not p["recurring"]]
    L += ["", f"Named problems worked once or only mentioned ({len(once)}): " + ", ".join(f"`{x}`" for x in once), ""]
    return "\n".join(L)


# ------------------------------------------------------------------------------------------------- matcher
RX_WORD = re.compile(r"[a-z0-9_]{3,}")
STOP = set("the and for with that this from was were are not but have has had into onto after before then than when what "
           "which while again still also only just does did done game games fix fixed run runs exe build test out now new old all one two "
           "see seen yes".split())


def _words(t):
    return {w for w in RX_WORD.findall(t.lower()) if w not in STOP}


def problem_hits(text, fm, analysis, top=5, min_words=3):
    """named problems whose fix-memory entries share the most informative words with TEXT (IDF-weighted)."""
    import math
    E = fm["entries"]
    df = collections.Counter()
    for e in E:
        df.update(_words(e["text"]))
    q = _words(text)
    bag = collections.defaultdict(set)
    for e in E:
        ws = _words(e["text"])
        for n in set(RX_TAG.findall(e["text"])) | set(RX_SWITCH.findall(e["text"])):
            bag[n] |= ws
    byid = {p["id"]: p for p in analysis["problems"]}
    out = []
    for n, ws in bag.items():
        if n not in byid:
            continue
        hit = sorted(q & ws)
        if len(hit) >= min_words:
            out.append((round(sum(math.log((len(E) + 1) / (df[w] + 1)) for w in hit), 3), -byid[n]["worked_times"], n, hit))
    out.sort()
    out.sort(key=lambda x: -x[0])
    best = out[0][0] if out else 0
    return [dict(byid[n], score=sc, words=hit, strong=sc >= 0.8 * best) for sc, _w, n, hit in out[:top]]


def match(text, fm_path=FIXMEM, game="", limit=6, analysis=None):
    fm = load_fixmem(fm_path)
    a = analysis or analyse(fm)
    try:
        import hub_memory as MEM
        class _H:
            pass
        _H.R, _H.UR, _H.CODEX = R, UR, CODEX
        past = MEM.ask(text, _H, os.path.dirname(fm_path), game, limit)["results"]
    except Exception as ex:                                   # the matcher still works on the learned table alone
        past = [{"error": f"hub_memory.ask failed: {ex}"}]
    named = set(RX_TAG.findall(text)) | set(RX_SWITCH.findall(text))
    byid = {p["id"]: p for p in a["problems"]}
    probs = [dict(byid[n], score=None, words=["named in the text"], strong=True) for n in sorted(named) if n in byid]
    seen = {p["id"] for p in probs}
    probs += [p for p in problem_hits(text, fm, a) if p["id"] not in seen]
    ctx = text + " " + " ".join(" ".join(p["sources"]) for p in probs)
    for p in probs:                                           # families from the text and from the matched problems' entries
        ctx += " " + " ".join(e["text"] for e in fm["entries"] if p["id"] in e["text"])
    pats = [p for p in a["patterns"] if re.search(p["regex"], ctx, re.I)]
    again = [p["id"] for p in probs if p["strong"] and p["worked_times"] >= 2]
    verdict = ("ALREADY WORKED 2+ TIMES: " + ", ".join(again) + " -- build on the listed sources, do not start fresh") if again else \
              ("KNOWN: " + ", ".join(p["id"] for p in probs if p["strong"])) if probs else \
              ("KNOWN FAMILY: " + ", ".join(p["id"] for p in pats)) if pats else \
              (f"IN THE NOTES: {len(past)} past entries match (see past_fixes); no named problem or family") \
              if past and "error" not in past[0] else "NEW: nothing in the fix memory matches"
    return {"query": text[:300], "verdict": verdict,
            "problems": [{k: p[k] for k in ("id", "strong", "worked_times", "status", "score", "words", "sources")} for p in probs],
            "families": [{k: p[k] for k in ("id", "title", "worked_times", "status", "sources")} for p in pats],
            "past_fixes": past}


# --------------------------------------------------------------------------------------------- fix markers
SRC_DIRS = [os.path.join(R, "ps3recomp", "runtime"), os.path.join(R, "ps3recomp", "libs"),
            os.path.join(UR, "runtime_layer", "src"), os.path.join(UR, "hle_pack")]
SRC_EXT = (".c", ".cpp", ".h", ".hpp", ".inc")
RX_LIT = re.compile(r'"(SAUD_[A-Z0-9_]+_OFF)"')


def harvest_markers(src_dirs=None, fixlib_switches=None):
    """{switch: {"sources": [file:line], "mtime": newest source mtime}} for every "SAUD_*_OFF" string literal in C sources."""
    out = {}
    for d in (src_dirs if src_dirs is not None else SRC_DIRS):
        for root, dirs, files in os.walk(d):
            dirs[:] = sorted(x for x in dirs if not x.startswith(".") and x not in ("__pycache__", "CMakeFiles", "build"))
            for f in sorted(files):
                if not f.lower().endswith(SRC_EXT) or ".bak" in f.lower():
                    continue
                p = os.path.join(root, f)
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().split("\n")
                except OSError:
                    continue
                for i, ln in enumerate(lines, 1):
                    for m in RX_LIT.findall(ln):
                        o = out.setdefault(m, {"sources": [], "mtime": 0})
                        o["sources"].append(f"{p}:{i}")
                        o["mtime"] = max(o["mtime"], int(os.path.getmtime(p)))
    if fixlib_switches is None:
        fixlib_switches = fixlib_kill_switches()
    for k in fixlib_switches:
        out.setdefault(k, {"sources": [], "mtime": 0})["fixlib"] = fixlib_switches[k]
    return out


def fixlib_kill_switches():
    """{switch name: fixlib entry id} from saud.fixlib.RUNTIME_FIXES (read-only import)."""
    try:
        sys.path.insert(0, UR)
        from saud import fixlib
        return {f["action"]["kill_switch"].split("=")[0]: f["id"] for f in fixlib.RUNTIME_FIXES
                if (f.get("action") or {}).get("kill_switch")}
    except Exception:
        return {}


# -------------------------------------------------------------------------------------------- stale builds
DEFAULT_ROOTS = [UR, os.path.join(CODEX, "SAUD_PS3_AutoConverter_work"), os.path.join(R, "SAUD_Strikeforce_Game"),
                 os.path.join(R, "port", "bld")]
SKIP_DIRS = {"__pycache__", ".git", "hub_cache", "audit_scratch", "node_modules", "vfs", "frames", "screens", "logs",
             "CMakeFiles", "dev_hdd0", "dev_flash", "learned"}
SKIP_EXES = {"rpcs3" + ".exe"}                                  # the reference emulator is not one of our builds
RX_KEPT = re.compile(r"build_kept|baseline_exe|[\\/]exp_|_before_|\.prev\.|stable_backups|exe_copies|[\\/]bak", re.I)


def find_exes(roots, min_mb=5, max_depth=6):
    out = []
    for r0 in roots:
        if not os.path.isdir(r0):
            continue
        base = r0.rstrip("\\/").count(os.sep)
        for root, dirs, files in os.walk(r0):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            if root.count(os.sep) - base >= max_depth:
                dirs[:] = []
            for f in sorted(files):
                if f.lower().endswith(".exe") and f.lower() not in SKIP_EXES:
                    p = os.path.join(root, f)
                    try:
                        if os.path.getsize(p) >= min_mb * 1024 * 1024:
                            out.append(p)
                    except OSError:
                        pass
    return sorted(set(out))


def game_of(path):
    m = RX_TID.findall(_base(path)) or RX_TID.findall(path)
    if m:
        return m[-1]
    if "mygamerecomp" in _base(path).lower():
        return "BLUS30471"                                    # Dynasty Warriors: Strikeforce port exe name
    return "unknown"


def scan_exe(path, markers, cache):
    st = os.stat(path)
    key = f"{os.path.normcase(path)}|{st.st_size}|{int(st.st_mtime)}"
    mk = sorted(markers)
    sig = hashlib.sha1("\n".join(mk).encode()).hexdigest()[:12]
    c = cache.get(key)
    if c and c.get("sig") == sig:
        return c["has"]
    with open(path, "rb") as f:
        data = f.read()
    has = [m for m in mk if m.encode() in data]
    cache[key] = {"sig": sig, "has": has}
    return has


def known_fix_switches(markers, fm):
    """switches backed by the learning store: a fixlib entry, or a fix / cause entry of the fix memory naming the switch."""
    named = set()
    for e in (fm or {}).get("entries", []):
        if e.get("kind") in ("fix", "cause"):
            named |= set(RX_SWITCH.findall(e["text"]))
    return sorted(m for m, v in markers.items() if v.get("fixlib") or m in named)


def stale(roots=None, min_mb=5, markers=None, out_dir=OUT, write=True, fm=None):
    markers = markers if markers is not None else harvest_markers()
    known = set(known_fix_switches(markers, fm))
    cache_p = os.path.join(out_dir, "exe_scan_cache.json")
    try:
        with open(cache_p, encoding="utf-8") as fh:
            cache = json.load(fh)
    except Exception:
        cache = {}
    rows = []
    for p in find_exes(roots or DEFAULT_ROOTS, min_mb):
        try:
            has = scan_exe(p, markers, cache)
        except OSError as ex:
            rows.append({"exe": p, "error": str(ex)}); continue
        rows.append({"exe": p, "game": game_of(p), "role": "kept" if RX_KEPT.search(p) else "live",
                     "mtime": int(os.path.getmtime(p)), "size": os.path.getsize(p), "has": has})
    groups = collections.defaultdict(list)
    for r in rows:
        if "error" not in r:
            groups[r["game"]].append(r)
    findings, per_game = [], {}
    for g in sorted(groups):
        live = [r for r in groups[g] if r["role"] == "live"]
        if not live:
            continue
        ref = max(live, key=lambda r: (r["mtime"], r["exe"]))
        per_game[g] = {"newest": ref["exe"], "newest_has": ref["has"], "exes": len(groups[g]), "live": len(live)}
        for r in sorted(live, key=lambda r: r["exe"]):
            miss = [m for m in ref["has"] if m not in r["has"]]
            extra = [m for m in r["has"] if m not in ref["has"]]
            if miss:
                findings.append({"kind": "missing_fix", "game": g, "exe": r["exe"], "missing": miss, "newest": ref["exe"],
                                 "missing_known_fixes": [m for m in miss if m in known],
                                 "built_before_fix_source": [m for m in miss if markers.get(m, {}).get("mtime", 0) > r["mtime"]]})
            if extra:
                findings.append({"kind": "newest_lacks", "game": g, "exe": r["exe"], "only_here": extra, "newest": ref["exe"],
                                 "known_fixes_only_here": [m for m in extra if m in known]})
    res = {"ver": VER, "markers": {k: {"sources": v["sources"], "fixlib": v.get("fixlib"), "known_fix": k in known}
                                   for k, v in sorted(markers.items())},
           "exes_scanned": len(rows), "games": per_game, "findings": findings,
           "summary": {"missing_fix": sum(1 for f in findings if f["kind"] == "missing_fix"),
                       "newest_lacks": sum(1 for f in findings if f["kind"] == "newest_lacks"),
                       "missing_known_fix": sum(1 for f in findings if f.get("missing_known_fixes")),
                       "newest_lacks_known_fix": sum(1 for f in findings if f.get("known_fixes_only_here"))},
           "rows": sorted(rows, key=lambda r: r["exe"])}
    if write:
        os.makedirs(out_dir, exist_ok=True)
        _wj(cache_p, dict(sorted(cache.items())))
        _wj(os.path.join(out_dir, "stale_builds.json"), res)
        _wt(os.path.join(out_dir, "STALE_BUILDS.md"), stale_md(res))
    return res


def stale_md(s):
    L = ["# STALE_BUILDS -- exes missing a fix their newest sibling has (generated by hub_learned.py stale)", "",
         f"{s['exes_scanned']} exes scanned; {len(s['markers'])} kill-switch markers; findings: {s['summary']['missing_fix']} live exes "
         f"missing a fix, {s['summary']['newest_lacks']} live exes with a fix the newest build lacks.",
         "A marker is the kill-switch name string compiled into the exe with the fix code. Kept backups (build_kept, *_before_*, "
         "baseline_exe, exp_*) are listed but never flagged.", "", "| game | newest live exe | markers in newest |", "|---|---|---|"]
    for g, d in s["games"].items():
        L.append(f"| {g} | `{d['newest']}` | {', '.join(d['newest_has']) or '-'} |")
    L += ["", f"Known fixes (fixlib entry or a fix / cause note in the fix memory): {s['summary']['missing_known_fix']} live exes miss one; "
          f"{s['summary']['newest_lacks_known_fix']} live exes carry one the newest build lacks.",
          "", "## Findings", "", "| kind | game | exe | known fixes | other switches | built before fix source changed |",
          "|---|---|---|---|---|---|"]
    for f in s["findings"]:
        allm = f.get("missing") or f.get("only_here")
        kn = f.get("missing_known_fixes", f.get("known_fixes_only_here", []))
        L.append(f"| {f['kind']} | {f['game']} | `{f['exe']}` | {', '.join(kn) or '-'} | {', '.join(m for m in allm if m not in kn) or '-'} | "
                 f"{', '.join(f.get('built_before_fix_source', [])) or '-'} |")
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------------------------------------ A/B plan
def abplan(markers=None, stale_res=None, fm=None, out_dir=OUT, write=True):
    markers = markers if markers is not None else harvest_markers()
    carriers = collections.defaultdict(list)
    for r in (stale_res or {}).get("rows", []):
        for m in r.get("has", []):
            if r.get("role") == "live":
                carriers[m].append(r["exe"])
    mentions = collections.Counter()
    if fm:
        for e in fm["entries"]:
            for m in set(RX_SWITCH.findall(e["text"])):
                mentions[m] += 1
    plan = []
    for m in sorted(markers):
        v = markers[m]
        plan.append({"switch": m, "fixlib": v.get("fixlib"), "sources": v["sources"][:4], "fix_memory_mentions": mentions.get(m, 0),
                     "exes_with_fix": len(carriers.get(m, [])), "example_exe": sorted(carriers.get(m, []))[-1:] ,
                     "steps": [f"A: run with {m} unset (fix ON) -> record the checkpoint (screenshot + log line)",
                               f"B: same exe, same save / input, {m}=1 (fix OFF) -> the old bug must come back",
                               f"A: {m} unset again -> must match the first A (proves the switch, not chance)"],
                     "testable": bool(v["sources"] and carriers.get(m))})
    res = {"ver": VER, "rule": "plan only -- running it is a game run: take SAUD_Universal_Recomp\\GAME_LOCK.txt first, one change per run",
           "switches": len(plan), "testable": sum(1 for p in plan if p["testable"]), "plan": plan}
    if write:
        os.makedirs(out_dir, exist_ok=True)
        _wj(os.path.join(out_dir, "fix_ab_plan.json"), res)
    return res


def _wj(p, d):
    with open(p + ".tmp", "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, indent=1, ensure_ascii=False, sort_keys=False)
    os.replace(p + ".tmp", p)


def _wt(p, t):
    with open(p + ".tmp", "w", encoding="utf-8", newline="\n") as f:
        f.write(t)
    os.replace(p + ".tmp", p)


def run_patterns(fm_path=FIXMEM, out_dir=OUT, write=True):
    a = analyse(load_fixmem(fm_path))
    if write:
        os.makedirs(out_dir, exist_ok=True)
        _wj(os.path.join(out_dir, "known_patterns.json"), a)
        _wt(os.path.join(out_dir, "KNOWN_PATTERNS.md"), patterns_md(a))
    return a


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["patterns", "match", "stale", "abplan", "all"])
    ap.add_argument("text", nargs="?", default=""); ap.add_argument("--file"); ap.add_argument("--game", default="")
    ap.add_argument("--root", action="append"); ap.add_argument("--min-mb", type=float, default=5)
    ap.add_argument("--fixmem", default=FIXMEM); ap.add_argument("--out", default=OUT); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd in ("patterns", "all"):
        r = run_patterns(a.fixmem, a.out)
        print(f"patterns: {r['entries']} entries; recurring families {len(r['recurring_patterns'])}/{len(r['patterns'])}; "
              f"recurring named problems {len(r['recurring_problems'])}/{len(r['problems'])}")
    if a.cmd == "match":
        t = a.text
        if a.file:
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                t = fh.read()[-20000:]
        r = match(t, a.fixmem, a.game)
        print(json.dumps(r, indent=1, ensure_ascii=False) if a.json else r["verdict"])
        if not a.json:
            for p in r["problems"] + r["families"]:
                print(f"  {p['id']}: {p['status']} | {'; '.join(p['sources'][:3])}")
    if a.cmd in ("stale", "all", "abplan"):
        mk = harvest_markers()
        fm = load_fixmem(a.fixmem)
        s = stale(a.root, a.min_mb, mk, a.out, write=a.cmd != "abplan", fm=fm)
        if a.cmd != "abplan":
            print(f"stale: {s['exes_scanned']} exes, {len(mk)} markers, missing_fix={s['summary']['missing_fix']}, "
                  f"newest_lacks={s['summary']['newest_lacks']} (with a known fix: {s['summary']['missing_known_fix']} / "
                  f"{s['summary']['newest_lacks_known_fix']})")
        if a.cmd in ("abplan", "all"):
            p = abplan(mk, s, fm, a.out)
            print(f"abplan: {p['switches']} switches, {p['testable']} testable (source + a live exe carrying it)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
