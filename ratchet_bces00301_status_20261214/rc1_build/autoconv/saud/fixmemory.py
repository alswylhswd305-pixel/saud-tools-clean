"""saud.fixmemory -- SAUD PS3 AutoConverter fix memory: symptom signature -> fix -> proven or not, per game.

  python -m saud fixmem stats | list [--status S] | show ID | seed | match LOGFILE [--stage S]

Store: db/autoconvert_memory.sqlite (next to the Fix DB, separate file so the Fix DB schema is never touched).

Tables
  entry      one known symptom: signature (regex on a log line, or an exit code), the stage it belongs to, the fix
             action (machine-applicable 'auto' action or 'manual' steps), cause/solution text, origin.
  outcome    every time the engine applied an entry's fix: game, run, stage, result proven|failed|inconclusive, evidence.
  observation every failure line the engine could not match: it becomes a 'learned' entry (status open), so the next
             game recognises it immediately and the report says where it was seen before.

Status of an entry (derived, never typed by hand):
  proven     at least one outcome 'proven' = the fix was applied, the failing stage was re-run by the engine, it passed
             and the signature was gone (a test run), OR seeded from a Strikeforce Fix DB record that is 'verified' with
             evidence (proven_on = that game only).
  candidate  fix known but never proven by a test run on any game.
  failed     every application so far failed.
  open       learned symptom with no fix yet.
Consulting order on a new failure: proven on THIS game > proven elsewhere > candidate > open; failed fixes are not retried
for the same signature in the same run.
"""
import argparse, datetime, json, os, re, sqlite3, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(WS, "db", "autoconvert_memory.sqlite")

SCHEMA = """
CREATE TABLE IF NOT EXISTS entry (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, stage TEXT NOT NULL, kind TEXT NOT NULL,
  pattern TEXT NOT NULL, action TEXT NOT NULL, auto INTEGER NOT NULL DEFAULT 0,
  cause TEXT, solution TEXT, severity TEXT, source TEXT NOT NULL, origin_game TEXT,
  fixdb_key TEXT, proven_on TEXT, created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outcome (
  n INTEGER PRIMARY KEY AUTOINCREMENT, entry_id TEXT NOT NULL, game TEXT NOT NULL, run_id TEXT, stage TEXT,
  result TEXT NOT NULL, evidence TEXT, note TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS observation (
  n INTEGER PRIMARY KEY AUTOINCREMENT, entry_id TEXT, game TEXT NOT NULL, run_id TEXT, stage TEXT,
  line TEXT, evidence TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""
KINDS = {"log_regex", "exit_code"}
STAGE_FAMILY = {"play_test": ("run_test",)}     # stage -> other stages whose entries also apply to it
RESULTS = {"proven", "failed", "inconclusive", "void"}   # void: an ENGINE bug invalidated that run's trial of the fix
#   (the outcome rows stay as history; status_of() ignores every outcome of a voided (entry, run))


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def normalise_line(line):
    """turn a concrete failure line into a reusable regex: numbers, hex and paths generalised"""
    s = line.strip()[:200]
    s = re.sub(r"[A-Za-z]:[\\/][^\s'\"]+", "<PATH>", s)
    s = re.sub(r"0x[0-9A-Fa-f]+", "<HEX>", s)
    s = re.sub(r"\b\d+\b", "<NUM>", s)
    rx = re.escape(s)
    return (rx.replace(re.escape("<PATH>"), r"\S+").replace(re.escape("<HEX>"), r"0x[0-9A-Fa-f]+")
              .replace(re.escape("<NUM>"), r"\d+"))


class FixMemory:
    def __init__(self, path=DEFAULT_DB):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.c = sqlite3.connect(path, timeout=30)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)
        cols = {r[1] for r in self.c.execute("PRAGMA table_info(entry)")}
        if "scope" not in cols:      # schema 2 (2026-12-02): generic vs game-specific fixes
            self.c.execute("ALTER TABLE entry ADD COLUMN scope TEXT NOT NULL DEFAULT 'generic'")
        if "unless_pattern" not in cols:   # schema 3 (2026-12-02): a symptom that is cured when ANOTHER line appears
            self.c.execute("ALTER TABLE entry ADD COLUMN unless_pattern TEXT")
        self.c.execute("INSERT OR REPLACE INTO meta VALUES ('schema', '3')")
        self.c.commit()

    def close(self):
        self.c.close()

    # ------------------------------------------------------------------ entries
    def put(self, e):
        """insert or update an entry (seed/learn). Keeps 'created'."""
        for f in ("id", "title", "stage", "kind", "pattern", "action", "source"):
            if not e.get(f):
                raise ValueError(f"entry field '{f}' is required")
        if e["kind"] not in KINDS:
            raise ValueError(f"kind must be one of {sorted(KINDS)}")
        if e["kind"] == "log_regex":
            re.compile(e["pattern"])
        if e.get("unless_pattern"):
            re.compile(e["unless_pattern"])
        act = e["action"] if isinstance(e["action"], str) else json.dumps(e["action"], ensure_ascii=False)
        cur = self.c.execute("SELECT created FROM entry WHERE id=?", (e["id"],)).fetchone()
        with self.c:
            self.c.execute(
                "INSERT OR REPLACE INTO entry (id,title,stage,kind,pattern,action,auto,cause,solution,severity,source,"
                "origin_game,fixdb_key,proven_on,created,updated,scope,unless_pattern) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (e["id"], e["title"], e["stage"], e["kind"], e["pattern"], act, int(bool(e.get("auto"))),
                 e.get("cause"), e.get("solution"), e.get("severity", "medium"), e["source"], e.get("origin_game"),
                 e.get("fixdb_key"), e.get("proven_on"), cur["created"] if cur else now(), now(), e.get("scope", "generic"),
                 e.get("unless_pattern")))
        return e["id"]

    def get(self, eid):
        r = self.c.execute("SELECT * FROM entry WHERE id=?", (eid,)).fetchone()
        return self._entry(r) if r else None

    def _entry(self, r):
        d = dict(r)
        d["action"] = json.loads(d["action"])
        d["outcomes"] = [dict(x) for x in self.c.execute(
            "SELECT game, run_id, stage, result, evidence, note, created FROM outcome WHERE entry_id=? ORDER BY n", (d["id"],))]
        d["status"] = self.status_of(d)
        return d

    @staticmethod
    def status_of(d):
        outs = d.get("outcomes", [])
        voided = {o["run_id"] for o in outs if o["result"] == "void"}
        res = [o["result"] for o in outs if o["result"] != "void" and o["run_id"] not in voided]
        if "proven" in res or d.get("proven_on"):
            return "proven"
        if d["action"].get("type") == "none":
            return "open"
        if res and all(r == "failed" for r in res):
            return "failed"
        return "candidate"

    def entries(self, stage=None, status=None):
        q, a = "SELECT * FROM entry", []
        if stage:
            # the play test is a longer run of the same exe: every run-time symptom applies to it too (2026-12-02: the
            # SW3Z silent-audio signatures were run_test entries and were never offered to play_test)
            fam = STAGE_FAMILY.get(stage, ())
            q += " WHERE stage IN (?, 'any'" + ", ?" * len(fam) + ")"; a.append(stage); a.extend(fam)
        out = [self._entry(r) for r in self.c.execute(q + " ORDER BY id", a)]
        return [e for e in out if not status or e["status"] == status]

    # ------------------------------------------------------------------ matching
    def match_text(self, text, stage, exit_code=None, game=None, include_builtin=False):
        """-> [(entry, example_line, rank)] best first. rank: 0 proven here, 1 proven elsewhere, 2 candidate, 3 open, 4 failed.
        Built-in fixes (saud.fixlib: compiled into every game; their pattern is an ACTIVE line, not a failure) are left out
        unless include_builtin."""
        hits = []
        lines = text.splitlines()
        for e in self.entries(stage):
            if e["action"].get("type") == "builtin" and not include_builtin:
                continue
            # generic fixes apply to every game; a game-specific fix only to its own game, until it is proven on a
            # second game (then promote() makes it generic)
            if e.get("scope", "generic") != "generic" and e["scope"] != f"game:{game}":
                continue
            if e["kind"] == "exit_code":
                if exit_code is None:
                    continue
                codes = {int(x, 0) for x in e["pattern"].split("|")}
                if (exit_code & 0xFFFFFFFF) in {c & 0xFFFFFFFF for c in codes}:
                    hits.append((e, f"exit code 0x{exit_code & 0xFFFFFFFF:08X}"))
                continue
            rx = re.compile(e["pattern"])
            ex = next((ln for ln in lines if rx.search(ln)), None)
            # 'unless': the symptom line is printed even when the cure is active (e.g. the SPU runtime reports the
            # unlifted branch, THEN interprets it); the entry matches only when the cure's line is absent
            if ex is not None and e.get("unless_pattern") and re.search(e["unless_pattern"], text, re.M):
                ex = None
            if ex is not None:
                hits.append((e, ex.strip()[:300]))
        ranked = []
        for e, ex in hits:
            here = any(o["result"] == "proven" and o["game"] == game for o in e["outcomes"]) or \
                (game and e.get("proven_on") and game in (e["proven_on"] or "").split(","))
            rank = {"proven": 1, "candidate": 2, "open": 3, "failed": 4}[e["status"]]
            if here:
                rank = 0
            ranked.append((e, ex, rank))
        sev = {"high": 0, "medium": 1, "low": 2, "info": 3}
        return sorted(ranked, key=lambda t: (t[2], 0 if t[0]["auto"] else 1, sev.get(t[0]["severity"], 4), t[0]["id"]))

    # ------------------------------------------------------------------ learning
    def record_outcome(self, eid, game, run_id, stage, result, evidence="", note=""):
        if result not in RESULTS:
            raise ValueError(result)
        if result == "void" and not note:
            raise ValueError("a void outcome needs a note saying which engine bug invalidated the trial")
        if result == "proven" and not evidence:
            raise ValueError("a proven outcome needs evidence (the passing test run's log)")
        with self.c:
            self.c.execute("INSERT INTO outcome (entry_id,game,run_id,stage,result,evidence,note,created) VALUES (?,?,?,?,?,?,?,?)",
                           (eid, game, run_id, stage, result, evidence, note, now()))
        self.promote(eid)

    def promote(self, eid):
        """a game-specific fix proven on 2+ different games becomes generic (reused automatically everywhere)"""
        games = {r[0] for r in self.c.execute("SELECT DISTINCT game FROM outcome WHERE entry_id=? AND result='proven'", (eid,))}
        if len(games) >= 2:
            with self.c:
                self.c.execute("UPDATE entry SET scope='generic', updated=? WHERE id=? AND scope!='generic'", (now(), eid))
        return games

    def learn_unknown(self, game, run_id, stage, line, evidence=""):
        """remember a failure nobody knows yet -> a 'learned' entry with no fix (status open). Returns its id."""
        import hashlib
        pattern = normalise_line(line)
        eid = "learned-" + stage + "-" + hashlib.sha1(pattern.encode()).hexdigest()[:10]   # stable across runs
        if not self.get(eid):
            self.put(dict(id=eid, title=f"Unknown {stage} failure: {line.strip()[:120]}", stage=stage, kind="log_regex",
                          pattern=pattern, action={"type": "none"}, auto=False, severity="high",
                          cause="not known yet (first seen by the AutoConverter)",
                          solution="needs an engineer: see the report's evidence; when solved, add the fix action here",
                          source="learned", origin_game=game))
        with self.c:
            self.c.execute("INSERT INTO observation (entry_id,game,run_id,stage,line,evidence,created) VALUES (?,?,?,?,?,?,?)",
                           (eid, game, run_id, stage, line.strip()[:400], evidence, now()))
        return eid

    def seen_in(self, eid):
        return sorted({r["game"] for r in self.c.execute("SELECT game FROM observation WHERE entry_id=?", (eid,))} |
                      {r["game"] for r in self.c.execute("SELECT game FROM outcome WHERE entry_id=?", (eid,))})

    def stats(self):
        es = self.entries()
        out = {"entries": len(es)}
        for e in es:
            out[e["status"]] = out.get(e["status"], 0) + 1
        out["auto_applicable"] = sum(1 for e in es if e["auto"])
        for e in es:
            k = "scope_" + ("generic" if e.get("scope", "generic") == "generic" else "game_specific")
            out[k] = out.get(k, 0) + 1
        out["outcomes"] = self.c.execute("SELECT COUNT(*) FROM outcome").fetchone()[0]
        out["observations"] = self.c.execute("SELECT COUNT(*) FROM observation").fetchone()[0]
        out["games"] = sorted({r[0] for r in self.c.execute("SELECT game FROM outcome UNION SELECT game FROM observation")})
        return out


# ---------------------------------------------------------------------------------------------------------------- seed
# Engine-level rules the AutoConverter can apply itself. Each one comes from a real Strikeforce discovery or from the
# ps3recomp toolkit's own troubleshooting guide (docs/GETTING_STARTED.md), named in 'source'.
BUILTIN = [
    dict(id="build-heap-exhausted", stage="build", kind="log_regex",
         pattern=r"(out of memory|compiler is out of heap space|LLVM ERROR: out of memory|std::bad_alloc|fatal error C1060)",
         title="Compiler ran out of memory on the huge lifted translation units",
         cause="too many parallel compiles of 100 MB+ lifted sources",
         solution="halve the build jobs and rebuild", action={"type": "build_jobs_halve"}, auto=True, severity="high",
         source="strikeforce build practice (build.ps1 -j 8; saud.turbo)", origin_game="BLUS30471"),
    dict(id="build-too-many-sections", stage="build", kind="log_regex",
         pattern=r"(C1128|too many sections|number of sections exceeded)",
         title="Object file section limit exceeded", cause="lifted translation units exceed the COFF section limit",
         solution="compile with /bigobj", action={"type": "add_cflag", "flag": "/bigobj"}, auto=True, severity="high",
         source="ps3recomp docs/GETTING_STARTED.md Step 6"),
    dict(id="build-cmake-cache-stale", stage="build", kind="log_regex",
         pattern=r"(CMakeCache\.txt directory .* is different|does not match the generator used previously|Error: could not load cache)",
         title="Stale CMake cache in the work build folder", cause="the build folder was configured by another generator/path",
         solution="delete the work build folder (engine-owned) and reconfigure", action={"type": "clean_build_dir"}, auto=True,
         severity="medium", source="cmake behaviour"),
    dict(id="build-int128-cl", stage="build", kind="log_regex",
         pattern=r"(__int128.*(undeclared|not supported)|__atomic_\w+.*identifier not found)",
         title="Compiled with cl instead of clang-cl", cause="runtime + lifted code need clang-cl builtins",
         solution="force clang-cl as C and C++ compiler", action={"type": "force_clang_cl"}, auto=True, severity="high",
         source="ps3recomp docs/GETTING_STARTED.md Step 6"),
    dict(id="tool-sibling-import", stage="any", kind="log_regex", pattern=r"ModuleNotFoundError: No module named '\w+'",
         title="A ps3recomp tool cannot import its sibling module",
         cause="the tool was started in isolated mode (python -I), which drops the tool's own folder from sys.path",
         solution="run the toolkit tools with their folder on PYTHONPATH (not isolated) and re-run the stage",
         action={"type": "tool_pythonpath"}, auto=True, severity="high",
         source="SW3Z run 2026-12-02 (build_spu_workloads.py -> spu_program_pipeline)", origin_game="BLJM60313"),
    dict(id="run-spurs-stall-runtime-layer", stage="run_test", kind="log_regex",
         pattern=r"(EventFlagWait BLOCKED .*waiting for an SPU workload|\[LWM-BLOCK\] tid=\d+|\[spu-spin\] img=\d+ .*GETLLAR)",
         title="SPURS work never completes / lwmutex wait chain (the unpatched v0.20 runtime)",
         cause="the plain SDK runtime lacks the SPURS, SPU channel, lwcond, GCM flip and audio fixes made for Strikeforce "
               "(same Koei Tecmo KTGL engine family); they live only in the stable build's patched runtime objects",
         solution="link the SAUD runtime layer (12 patched runtime objects of the stable n22 build, runtime_layer/) in front "
                  "of the SDK library and rebuild",
         action={"type": "runtime_layer"}, auto=True, severity="high",
         source="sfauto/fixN23_fpbuf/build/link.rsp (= native_n22 stable link)", origin_game="BLUS30471"),
    dict(id="play-unsupported-function", stage="play_test", kind="log_regex",
         pattern=r"\[engine\] play: unsupported function called: 0x[0-9A-F]{8}",
         title="The game called an import that has no implementation (it got CELL_ERROR_ERROR, not a fake CELL_OK)",
         cause="no handler for that NID in the runtime, the HLE pack or the SDK libraries (owner rule 2026-12-02: never "
               "fake success; PS3_HLE_UNRESOLVED=fail in every engine test run)",
         solution="name the NID (nid_database.compute_nid over the library's function names), read the observed "
                  "arguments in the log ([hle] 0x... r3..r10), implement the real behaviour in hle_pack and rebuild",
         action={"type": "manual", "steps": "implement the function in hle_pack/n22 (see saud_missing_hle.inc, "
                                            "saud_spurs_jq.inc) and register it in MANIFEST.json"},
         auto=False, severity="high", source="owner acceptance criteria 2026-12-02", origin_game="BLJM60313"),
    dict(id="run-spu-runtime-module", stage="run_test", kind="log_regex",
         pattern=r"\[sf-n1\] captured unlifted SPU code img=\d+ pc=0x[0-9A-Fa-f]+",
         title="An SPU task runs code it loads into its own local store at run time (no lifted code: interpreter)",
         cause="SPU code modules (EBOOT data, firmware PIC such as flashATRAC.pic, plugins) are DMA'd into LS and called; "
               "they are in no ELF the SPU stage lifts. SW3Z 2026-12-02: battle task 347837544 called its module at LS "
               "0x220A0 (EBOOT 0x6D7F30), the interpreted call ended the persistent task, a slot stayed 'busy' and the "
               "main thread spun forever (frozen battle)",
         solution="the runtime captures LS + DMA history at the first interpreted entry (SPU_DUMP_UNLIFTED); the SPU stage "
                  "lifts every captured module natively and registers it as a signature-verified LS region "
                  "(saud.spu_overlay.lift_ls_module, Strikeforce N1 generalised), then rebuild",
         action={"type": "spu_lift_runtime_modules"}, auto=True, severity="high",
         source="SW3Z 2026-12-02 (saud.hoststack: main thread spinning on sys_ppu_thread_yield in func_004F6ABC)",
         origin_game="BLJM60313"),
    dict(id="run-spurs-job-unlifted", stage="run_test", kind="log_regex",
         pattern=r"(\[spurs-job\] dispatch MISS fp=0x[0-9A-Fa-f]+|\[saud-jq\] UNSUPPORTED job \S+ \(queue \S+\): no lifted code)",
         title="A SPURS job (job chain or job queue) has no lifted code, so it does not run",
         cause="job binaries are raw code+data blobs the title loads from its data files at run time; they are not in "
               "the EBOOT, so only a run can find them (SPU_DUMP_MISS saves each as spujob_<FP>_<SIZE>.bin)",
         solution="lift the dumped job binaries (saud.spu_jobs: wrap at LS 0, spu_lifter --auto-functions, register by "
                  "fingerprint) and rebuild; the job then runs as native code through spu_workload_dispatch_job",
         action={"type": "spu_lift_runtime_dumps"}, auto=True, severity="high",
         source="SW3Z 2026-12-02: SAUD job queue (saud_spurs_jq.inc) + runtime spu_workload", origin_game="BLJM60313"),
    dict(id="run-spurs-pm-unlifted", stage="run_test", kind="log_regex",
         pattern=r"\[cellSpurs\] wid=\d+ PM NOT LIFTED \(fp=0x[0-9A-Fa-f]+",
         title="A SPURS workload's policy module has no lifted code, so the workload never runs",
         cause="the title hands cellSpursAddWorkload a raw policy module (e.g. a WWS job manager) from its own data, not "
               "an embedded SPU ELF, so the EBOOT SPU stage cannot find it; everything the workload feeds (often all "
               "rendering: draws 0) waits forever. SPU_DUMP_MISS saves it as spujob_<FP>_<SIZE>.bin",
         solution="lift the dumped policy module at its load base (saud.spu_jobs: wrap at LS 0xA00, entry 0xA00, "
                  "spu_lifter --auto-functions, register by fingerprint) and rebuild; spurs_resolve_pm then finds it",
         action={"type": "spu_lift_runtime_dumps"}, auto=True, severity="high",
         source="inFamous NPUA80480 2026-12-02: Wws_Job/CTaskMgr PM fp 0x6FFFB30E41EE17BC (11648 B), black screen with "
                "draws 0", origin_game="NPUA80480"),
    dict(id="run-spu-program-dropped", stage="run_test", kind="log_regex",
         pattern=r"dispatch of an SPU program with no lifted image \(fp=0x[0-9A-Fa-f]+",
         title="An SPU program loaded at run time has no lifted image and is dropped (everything waiting on it stalls)",
         cause="SPU code the game builds/loads at run time is not among the images embedded in the EBOOT",
         solution="every boot test dumps such programs (SPU_DUMP_MISS -> work/spu_dumps, they are complete SPU ELFs); lift "
                  "them to native code with build_spu_workloads --input (same registration as the EBOOT's own SPU "
                  "programs) and rebuild. (SPU_INTERP_MISS covers taskset tasks only: tried on SW3Z, no effect on these)",
         action={"type": "spu_lift_runtime_dumps"}, auto=True, severity="high",
         source="SW3Z 2026-12-02: runtime layer spu_workload message + SPU_DUMP_MISS", origin_game="BLJM60313"),
    dict(id="run-spu-dataword-partials", stage="run_test", kind="log_regex",
         pattern=r"dispatch of an SPU program with no lifted image \(fp=0x[0-9A-Fa-f]+",
         title="Dropped SPU program was lifted, but the pipeline refused it only for data words inside .text",
         cause="the SPU function finder treated strings/tables inside .text as code; their '.word' stubs never run",
         solution="register those lifted programs (engine-generated saud_partials/spu_recomp.c); a stub that ever runs "
                  "prints '[spu] UNSUPPORTED .word ... executed' (guard entry run-spu-dataword-executed)",
         action={"type": "spu_register_dataword_partials"}, auto=True, severity="high",
         source="SW3Z 2026-12-02: B8D923CF (339 .word = ASCII strings), e5ce16a7 (31 .word)", origin_game="BLJM60313"),
    dict(id="run-spu-dataword-executed", stage="run_test", kind="log_regex",
         pattern=r"\[spu\] UNSUPPORTED \.word at LS 0x[0-9A-Fa-f]+ -- executed",
         title="A registered SPU program executed a data word: a wrong function entry was seeded",
         cause="the function finder seeded an entry inside data; the lifted code runs garbage from there",
         solution="find the image + LS address in lift.json/functions.json, remove the bad seed or add the real entry "
                  "(--extra-funcs / saud find-spu), re-lift; until then turn the option spu_register_dataword_partials off",
         action={"type": "manual", "steps": "inspect project/spu/<image>/functions.json at that LS; relift with corrected seeds"},
         auto=False, severity="high", source="ps3recomp runtime/spu/spu_helpers.h spu_unsupported()"),
    dict(id="run-spu-overlay-elf", stage="run_test", kind="log_regex",
         pattern=r"dispatch of an SPU program with no lifted image \(fp=0x[0-9A-Fa-f]+",
         title="Dropped SPU program is an overlay program (several code segments at the same local-store address)",
         cause="overlay ELF (KTGL engine pattern, like Strikeforce's KSG2PS3SPUCloth sec_cloth/sec_ponytail); the stock "
               "pipeline rejects overlapping PT_LOADs by design",
         solution="saud.spu_overlay: lift MAIN + each overlay separately (generalised Strikeforce N4 method) and register the "
                  "overlays as signature-verified regions (lifted code runs only when the resident bytes match)",
         action={"type": "spu_lift_overlays"}, auto=True, severity="high",
         source="SW3Z 2026-12-02 B8875829 (118752 bytes); Strikeforce sfauto/fixN4_spuimg (native_n4..n22)",
         origin_game="BLUS30471"),
    # the engine writes "[engine] play: ..." summary lines into the play-test log (output peaks are not one log line)
    dict(id="play-audio-ring-empty", stage="play_test", kind="log_regex",
         pattern=r"\[engine\] play: audio silent",
         title="Game audio is silent: the mixer never writes the cellAudio port ring (and movies that wait for sound never end)",
         cause="SOLVED ON SW3Z 2026-12-02: the title's mixer is the MultiStream SPU task (KTGL 'KslAudioPort'/'KslMsUpdater'). "
               "It loads flashATRAC.pic from /dev_flash into local store and branches into it; without PS3_DEV_FLASH the load "
               "fails ('Multistream: atrac failed to load') and without SPU_INTERP_UNLIFTED the task ends in its first "
               "millisecond ('branched into unlifted LS ... ending the job'). Then nothing writes the port ring, KslMsUpdater "
               "waits forever on its SPURS event flag (deadlock) and a movie that waits for its sound never ends.",
         solution="the two automatic fixes run-dev-flash-needed + run-spu-interp-unlifted (proven on SW3Z by the engine); if "
                  "both are applied and it is still silent: find the mixer SPU program (dispatch HIT image ids), watch its "
                  "DMA PUTs to the port ring (SF_MIXWATCH, [audio-ring])",
         action={"type": "manual", "steps": "check that run-dev-flash-needed and run-spu-interp-unlifted were applied; then "
                                            "SF_MIXWATCH=1 AUDIO_PEAK=1 boot and map the mixer image"},
         auto=False, severity="high", source="SW3Z play_test 2026-12-02", origin_game="BLJM60313"),
    dict(id="play-movie-audio-silent", stage="play_test", kind="log_regex",
         pattern=r"\[engine\] play: movie sound silent",
         title="Movie sound is silent although the movie player hands real PCM to the game (game music plays)",
         cause="SW3Z 2026-12-02 (root cause found by saud.audio_tool): the runtime cellAudio registered the notify key in "
               "CreateNotifyEventQueue AND again in the game's SetNotifyEventQueue, so the guest got two audio events per "
               "mixed block. The KTGL Ksl port thread polls the movie sound callback (func 0x540090) once per event: "
               "GetFrame ran 378/s for 187.5 blocks/s, every other call was refused by the movie player's pace gate, the "
               "callback returned 0 and the MultiStream movie voice was torn down every block (output 0 while movie099/"
               "097/000 handed PCM 0.87/0.58/0.98). Not the decoder, not PtsToTimePosition, not the movie end.",
         solution="SAUD runtime layer saud_cellAudio.obj: one notify slot per key (rule audio-double-notify, "
                  "SAUD_NOTIFY_DEDUP_OFF=1 = old) restores the game's own movie route; the host movie tap "
                  "([saud-movietap], hle_pack saud_audio.inc) plays a movie only if its PCM is audible and the game's "
                  "output stays silent. Measure with python -m saud.audio_tool run.",
         action={"type": "runtime_layer"}, auto=True, severity="medium", source="SW3Z play_test 2026-12-02 + SAUD Audio Tool",
         origin_game="BLJM60313"),
    dict(id="build-timeout", stage="build", kind="log_regex", pattern=r"^\[engine\] TIMEOUT build",
         title="Build hit the stage time limit", cause="first build compiles the whole runtime + 100 MB+ of lifted C++",
         solution="raise the build time limit once (x2) and continue (objects already built are kept)",
         action={"type": "timeout_x2", "stage": "build"}, auto=True, severity="medium",
         source="strikeforce: full build 16 min at -j 8 (logs/status.txt)", origin_game="BLUS30471"),
    dict(id="lift-timeout", stage="lift", kind="log_regex", pattern=r"^\[engine\] TIMEOUT lift",
         title="PPU lift hit the stage time limit", cause="very large EBOOT",
         solution="raise the lift time limit once (x2)", action={"type": "timeout_x2", "stage": "lift"}, auto=True,
         severity="medium", source="engine"),
    dict(id="run-import-trampoline", stage="run_test", kind="log_regex",
         pattern=r"unresolved indirect call -> 0x39800000",
         title="Guest branched into a firmware import trampoline (0x39800000 = li r12,0)",
         cause="lift without --hle-stubs, or ppu_hle_nids.cpp missing from the build",
         solution="re-lift with --hle-stubs and regenerate ppu_hle_nids.cpp, rebuild",
         action={"type": "relift_hle"}, auto=True, severity="high", source="ps3recomp docs/GETTING_STARTED.md Troubleshooting"),
    dict(id="run-hle-table-empty", stage="run_test", kind="log_regex",
         pattern=r"(no HLE handlers registered|0 HLE handlers)",
         title="Runtime started with no HLE handler table", cause="ppu_hle_nids.cpp not generated/compiled",
         solution="regenerate ppu_hle_nids.cpp and rebuild", action={"type": "relift_hle"}, auto=True, severity="high",
         source="ps3recomp docs/GETTING_STARTED.md Step 5"),
    dict(id="run-spu-interp-unlifted", stage="run_test", kind="log_regex",
         pattern=r"(SPU_INTERP_UNLIFTED|spu.*unlifted.*(refus|abort|not registered)|"
                 r"\[spu\] img=\d+ branched into unlifted LS 0x[0-9A-Fa-f]+ .*ending the job)",
         unless_pattern=r"\[spu\] img=\d+ interpreting unlifted LS",
         title="SPU code that was not lifted is refused instead of interpreted",
         cause="run-time loaded SPU code (job bodies, firmware PIC modules such as flashATRAC.pic that MultiStream "
               "loads into local store) has no lifted image; the SPU task ends in its first millisecond",
         solution="run with SPU_INTERP_UNLIFTED=1 so the SPU interpreter runs it (slower, correct)",
         action={"type": "set_env", "env": {"SPU_INTERP_UNLIFTED": "1"}}, auto=True, severity="high",
         source="strikeforce launchers (all native_n* builds set SPU_INTERP_UNLIFTED=1)", origin_game="BLUS30471",
         proven_on="BLUS30471"),
    dict(id="run-dev-flash-needed", stage="run_test", kind="log_regex",
         pattern=r"(\[fs\] open (FAIL '/dev_flash/[^']+'|'/dev_flash/[^']+' .*(fail|not found|ENOENT))|"
                 r"Multistream: atrac failed to load)",
         title="Game needs PS3 firmware files (dev_flash)",
         cause="title opens firmware fonts/modules (MultiStream audio loads /dev_flash/sys/external/flashATRAC.pic)",
         solution="point PS3_DEV_FLASH at the owner's own installed firmware dev_flash folder",
         action={"type": "set_env_dev_flash"}, auto=True, severity="medium",
         source="strikeforce launchers (PS3_DEV_FLASH=<rpcs3>/dev_flash)", origin_game="BLUS30471", proven_on="BLUS30471"),
    dict(id="run-stuck-call", stage="run_test", kind="log_regex", pattern=r"\[ppu\] FATAL: stuck calling 0x([0-9A-Fa-f]+)",
         title="Guest stuck calling one address", cause="an HLE call keeps failing and the game retries forever",
         solution="find the NID at that address (gen_imports names), implement/stub it", action={"type": "manual",
         "steps": "python ps3recomp/tools/gen_imports.py ELF -o imports_named.json; map the address to its NID"},
         auto=False, severity="high", source="ps3recomp runtime message"),
    dict(id="run-unlifted-call", stage="run_test", kind="log_regex", pattern=r"\[ppu\] call to unlifted function 0x([0-9A-Fa-f]+)",
         title="Call to a PPU function the lift did not cover", cause="function not in the OPD table (reached only by a direct branch)",
         solution="add the address as a function seed (find_functions.py --seed-json) and re-lift",
         action={"type": "manual", "steps": "python ps3recomp/tools/find_functions.py ELF --seed-json out/EBOOT.functions.json; relift"},
         auto=False, severity="high", source="ps3recomp docs/TOOLS.md find_functions"),
    dict(id="run-hotread-spin", stage="run_test", kind="log_regex", pattern=r"\[HOTREAD\] (spinning on|GCM control spin)",
         title="Guest polling a word that never changes", cause="the writer (SPU job, RSX get pointer, another thread) never runs",
         solution="find who should write the address (sf_explorer callers / sf_mtc_report); often an SPU job or GCM flip",
         action={"type": "manual", "steps": "sfauto/tools/callers.py <lr>; check SPU coverage + GCM flips"}, auto=False,
         severity="medium", source="ps3recomp docs/GETTING_STARTED.md Troubleshooting"),
    dict(id="run-access-violation", stage="run_test", kind="exit_code", pattern="0xC0000005",
         title="Process crashed with an access violation", cause="host-side fault outside the guest arena (runtime/HLE bug)",
         solution="rerun with the crash handler / minidump (strikeforce_crash.inc pattern) and read the faulting module + address",
         action={"type": "manual", "steps": "use the ps3-port-debugger skill on the run log"}, auto=False, severity="high",
         source="strikeforce crash work (port/strikeforce_crash.inc)", origin_game="BLUS30471"),
    dict(id="run-stack-overflow", stage="run_test", kind="exit_code", pattern="0xC00000FD",
         title="Host stack overflow", cause="deep guest recursion on a host thread",
         solution="raise the host thread stack size for guest threads", action={"type": "manual",
         "steps": "raise stack size in the runtime thread creation; check recursion cap logs"}, auto=False, severity="high",
         source="windows exit code"),
    dict(id="play-picture-frozen", stage="play_test", kind="log_regex",
         pattern=r"\[engine\] play: picture frozen",
         title="The game stopped presenting frames during the play test (frozen picture / black screen, process alive)",
         cause="the main thread is stuck or looping on a failure: look just before the freeze for '[ppu] unresolved "
               "indirect call', '[null-call]', 'bctr to NULL' (SW3Z 2026-12-02: a truncated jump table while loading a "
               "battle) or a wait chain; BootWatch reports a deadlock only with hard evidence, so a live loop is not one",
         solution="read the log from the last '[sf-frame]' line on; match the first error line against the memory",
         action={"type": "manual", "steps": "grep the play-test log after the last [sf-frame] line for the first error"},
         auto=False, severity="high", source="SW3Z play_test 2026-12-02", origin_game="BLJM60313"),
    dict(id="run-unresolved-indirect-call", stage="run_test", kind="log_regex",
         pattern=r"\[ppu\] unresolved indirect call -> 0x([0-9A-Fa-f]+)",
         title="A computed branch reached an address the lift has no entry for (truncated jump table or missed function)",
         cause="two kinds: (1) the target is INSIDE a lifted function = a switch case the jump-table decoder dropped (SW3Z "
               "2026-12-02: func_00322104's bound `cmplwi cr7,r0,0x3B4` tested a masked copy of the index, the count fell "
               "back to 256 and case 654 = 0x325964 froze the battle load; FIXED in ppu_lifter.py discover_jump_tables, "
               "the engine re-lifts when the lifter changes); (2) the target is a function START no analysis found",
         solution="find the function containing the address in project/recompiled; if it has a `switch` whose cases stop "
                  "short of the address: JT_DEBUG=<bctr address> on the lifter to see the decoded count; if the address is "
                  "a function start: add it as a function seed and re-lift",
         action={"type": "manual", "steps": "JT_DEBUG=0x<bctr> python ps3recomp/tools/ppu_lifter.py ...; or seed the entry"},
         auto=False, severity="high", source="SW3Z play_test 2026-12-02 (battle load freeze)", origin_game="BLJM60313"),
    dict(id="decrypt-retail-self", stage="decrypt", kind="log_regex", pattern=r"^\[decrypt\] RETAIL_ENCRYPTED",
         title="EBOOT.BIN is a retail encrypted SELF", cause="disc executables are encrypted; the toolchain ships no keys",
         solution="decrypt stage runs the owner's RPCS3 '--decrypt' on a work copy automatically (owner approval 2026-12-02) "
                  "and validates EBOOT.elf against the SELF's plaintext ELF + program headers; fallback: supplied/EBOOT.elf",
         action={"type": "manual", "steps": "automatic via RPCS3; else decrypt the work copy -> supplied/EBOOT.elf"},
         auto=False, severity="info", source="strikeforce manual decrypt (2026-10-28) + SW3Z rpcs3 --decrypt (2026-12-02)",
         origin_game="BLUS30471", proven_on="BLUS30471"),
    dict(id="decrypt-rpcs3-failed", stage="decrypt", kind="log_regex", pattern=r"^\[decrypt\] (RPCS3_DECRYPT_FAILED|RPCS3_NOT_FOUND)",
         title="Automatic decryption with RPCS3 did not produce EBOOT.elf",
         cause="RPCS3 missing/moved, or a PSN (NPDRM) title whose RAP/klicensee RPCS3 does not have",
         solution="set SAUD_RPCS3 to rpcs3.exe, or install the title's RAP into RPCS3, or supply EBOOT.elf by hand",
         action={"type": "manual", "steps": "SAUD_RPCS3=<path>\\rpcs3.exe; or supplied/EBOOT.elf"}, auto=False, severity="high",
         source="engine"),
    dict(id="decrypt-rpcs3-open", stage="decrypt", kind="log_regex", pattern=r"^\[decrypt\] RPCS3_RUNNING",
         title="RPCS3 is open, so it cannot run a second instance to decrypt", cause="RPCS3 allows one instance",
         solution="close RPCS3 yourself, then Convert again (the engine never closes it)",
         action={"type": "manual", "steps": "close RPCS3; resume"}, auto=False, severity="medium", source="RPCS3 message"),
    dict(id="decrypt-elf-mismatch", stage="decrypt", kind="log_regex", pattern=r"^\[decrypt\] SUPPLIED_ELF_MISMATCH",
         title="Supplied EBOOT.elf does not belong to this EBOOT.BIN", cause="wrong file, other version/update, or bad decrypt",
         solution="decrypt the EBOOT.BIN of this exact disc/update again", action={"type": "manual",
         "steps": "compare APP_VER; decrypt the work copy of EBOOT.BIN again"}, auto=False, severity="high", source="engine"),
    dict(id="disk-low", stage="any", kind="log_regex", pattern=r"(No space left on device|ENOSPC|not enough space on the disk|^\[engine\] DISK_LOW)",
         title="Not enough free disk space", cause="work copies + lift + build need tens of GB",
         solution="free space yourself (the engine never deletes your files), then Convert again (it resumes)",
         action={"type": "manual", "steps": "free disk space; resume"}, auto=False, severity="high",
         source="Fix DB tools.disk-full-housekeeping", fixdb_key="tools.disk-full-housekeeping", origin_game="BLUS30471"),
]

# Strikeforce symptom library (knowledge/signatures.json) recipe types the engine can apply itself
SIG_RECIPE_AUTO = {"env"}


def seed(mem, kb_dir=None, fixdb_path=None):
    """(re)load the built-in rules + the Strikeforce symptom library + verified Fix DB records. Idempotent."""
    kb_dir = kb_dir or os.path.join(WS, "knowledge")
    n = 0
    for e in BUILTIN:
        mem.put(dict(e)); n += 1
    # SAUD fix library (saud/fixlib.py, 2026-12-04): run-time fixes compiled into every game, each with its detector and
    # its own kill switch
    try:
        from saud.fixlib import RUNTIME_FIXES, GAME_FIXES
        for e in RUNTIME_FIXES + GAME_FIXES:
            mem.put(dict(e)); n += 1
    except ImportError:
        pass
    # SAUD Audio Tool rules (saud/audio_tool.py AUDIO_RULES, 2026-12-02): audio delay, stutter, silent / left-only movie
    # sound. They match the "[audio-tool] cause <id>" lines the tool appends to a failed play test's log.
    try:
        from saud.audio_tool import AUDIO_RULES
        for e in AUDIO_RULES:
            mem.put(dict(e)); n += 1
    except ImportError:
        pass
    # SAUD HLE pack: every NID it implements -> one signature (generated from the pack files themselves)
    hp = os.path.join(WS, "hle_pack")
    try:
        hp = os.path.join(hp, json.load(open(os.path.join(hp, "MANIFEST.json"), encoding="utf-8")).get("dir", ""))
    except Exception:
        pass
    nids = set()
    if os.path.isdir(hp):
        for f in os.listdir(hp):
            if f.endswith(".inc"):
                nids |= set(re.findall(r"ps3_hle_register(?:_ctx)?\(0x([0-9A-Fa-f]{8})u", open(os.path.join(hp, f), encoding="utf-8",
                                                                                              errors="replace").read()))
    if nids:
        mem.put(dict(id="run-hle-gap-pack", stage="run_test", kind="log_regex",
                     pattern=r"UNRESOLVED NID 0x(" + "|".join(sorted(x.upper() for x in nids)) + r")\b",
                     title="Game calls a firmware function the shared runtime fakes, and the SAUD HLE pack implements it",
                     cause="ps3recomp v0.20 HLE gaps (LFQueue push, videoout/audioout layouts, Sail finalize, OSK, kb, l10n, "
                           "syscache, ovis, atrac streaming): faked CELL_OK, the game waits forever or reads garbage",
                     solution=f"compile the SAUD HLE pack ({len(nids)} functions, hle_pack/) into the project and rebuild",
                     action={"type": "hle_pack"}, auto=True, severity="high",
                     source="port/strikeforce_*.inc (Strikeforce stable n22 uses all of them)", origin_game="BLUS30471"))
        n += 1
    # 1. symptom library from the Strikeforce work
    verified = {}
    try:
        from saud.fixdb import FixDB
        fdb = FixDB(fixdb_path) if fixdb_path else FixDB()
        for r in fdb.search(status="verified"):
            verified[r["key"]] = r
    except Exception:
        fdb = None
    p = os.path.join(kb_dir, "signatures.json")
    if os.path.isfile(p):
        sigs = json.load(open(p, encoding="utf-8"))["signatures"]
        pp = os.path.join(WS, "profiles", "strikeforce", "signatures.json")     # Strikeforce-only signatures
        if os.path.isfile(pp):
            sigs += [dict(s, _scope="game:BLUS30471") for s in json.load(open(pp, encoding="utf-8"))["signatures"]]
        for s in sigs:
            scope = "generic" if s.get("generic") else s.get("_scope", "game:BLUS30471")
            rec = s.get("recipe") or {}
            auto = rec.get("type") in SIG_RECIPE_AUTO and isinstance(rec.get("env"), dict)
            action = {"type": "set_env", "env": rec["env"]} if auto else \
                {"type": "manual", "steps": rec.get("command") or rec.get("steps") or rec.get("patch") or str(rec.get("env") or "")}
            fk = s.get("fix")
            mem.put(dict(id="sf-" + s["id"], title=s["title"], stage="run_test", kind="log_regex", pattern=s["regex"],
                         action=action, auto=auto, cause=s.get("cause"), solution=s.get("solution"),
                         severity=s.get("severity", "medium"), scope=scope,
                         source="seed:knowledge/signatures.json" if scope == "generic" else "seed:profiles/strikeforce/signatures.json",
                         origin_game="BLUS30471", fixdb_key=fk,
                         proven_on="BLUS30471" if fk in verified and (verified[fk].get("evidence") or verified[fk].get("tests")) else None))
            n += 1
    # 2. Fix DB records are linked through fixdb_key (their 'verified' status sets proven_on). They are NOT turned into
    #    patterns automatically: their symptoms are prose, and word patterns matched healthy logs (tried 2026-12-02).
    with mem.c:
        mem.c.execute("DELETE FROM entry WHERE source='seed:fixdb (verified)'")
        mem.c.execute("INSERT OR REPLACE INTO meta VALUES ('seeded', ?)", (now(),))
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(prog="saud fixmem")
    ap.add_argument("sub", choices=["stats", "list", "show", "seed", "match", "library"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--status"); ap.add_argument("--stage", default="run_test"); ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--check", action="store_true", help="library: verify every detector and kill switch")
    a = ap.parse_args(argv)
    m = FixMemory(a.db)
    if a.sub == "library":
        from saud.fixlib import main_library
        return main_library(m, a.check)
    if a.sub == "seed":
        print(seed(m), "entries seeded/refreshed ->", a.db)
    elif a.sub == "stats":
        print(json.dumps(m.stats(), indent=1))
    elif a.sub == "list":
        for e in m.entries(status=a.status):
            print(f"{e['status']:9} {'auto ' if e['auto'] else 'manual'} {e['stage']:9} {e.get('scope', 'generic'):15} "
                  f"{e['id']:44} {e['title'][:70]}")
    elif a.sub == "show":
        print(json.dumps(m.get(a.arg), indent=1, ensure_ascii=False))
    elif a.sub == "match":
        text = open(a.arg, encoding="utf-8", errors="replace").read()
        for e, ex, rank in m.match_text(text, a.stage):
            print(f"rank{rank} {e['status']:9} {e['id']:40} | {ex[:120]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
