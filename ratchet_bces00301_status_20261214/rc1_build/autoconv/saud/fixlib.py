"""saud.fixlib -- the SAUD fix library: every fix made for one game, stored with a DETECTOR and a KILL SWITCH, and applied
to the next game automatically when its detector matches. Built on the fix memory (saud.fixmemory,
db/autoconvert_memory.sqlite); this module adds the library view, the kill switches and the run-time fixes that live in
code rather than in an engine action.

Two kinds of entries (both are fix-memory entries, one table):
  engine-applied  the fix memory's automatic actions (set_env, runtime_layer, hle_pack, spu_lift_*, ...). The detector is
                  the failure's log signature; when it matches on ANY game the engine applies the fix, re-runs the stage and
                  records the proof per game. Proven fixes of the baseline kinds are pre-applied on a new game.
  built-in        a run-time fix compiled into every converted game (HLE pack functions, SPURS job queue, SPU overlay /
                  module / job registration, ...): action type 'builtin'. It is present in the next game without any step;
                  its detector is the line the fix prints when it is ACTIVE, and every passing boot / play test where it
                  was active is recorded as an outcome for that game (where it has been proven).

Kill switches (every entry has one):
  SAUD_FIX_OFF=<id>[,<id>...]   or SAUD_FIX_OFF=all
      engine-applied: the engine never applies it (neither as a baseline on a new game nor during diagnosis);
      built-in:       the engine sets the fix's own run-time switch (its 'kill_switch', e.g. SAUD_JQ_OFF=1) in the game's
                      environment, so the compiled-in fix stays off.
  A built-in fix's own switch also works by hand (set it in the launcher environment).

  python -m saud fixmem library            the library: id, kind, detector, kill switch, status, games
  python -m saud fixmem library --check    verify every detector compiles and every kill switch exists in the code
"""
import os, re, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PS3RECOMP = os.path.join(os.path.dirname(WS), "ps3recomp")
FIX_OFF_ENV = "SAUD_FIX_OFF"


def killed_ids(environ=None):
    v = (environ if environ is not None else os.environ).get(FIX_OFF_ENV, "")
    return {x.strip() for x in v.replace(";", ",").split(",") if x.strip()}


def killed(fix_id, environ=None):
    ids = killed_ids(environ)
    return "all" in ids or fix_id in ids


def env_for_killed(entries, environ=None):
    """{VAR: value} that switches off every built-in fix named in SAUD_FIX_OFF (their own run-time switches)."""
    out = {}
    for e in entries:
        a = e.get("action") or {}
        if a.get("type") == "builtin" and a.get("kill_switch") and killed(e["id"], environ):
            k, _, v = a["kill_switch"].partition("=")
            out[k.strip()] = (v or "1").strip()
    return out


# ------------------------------------------------------------------------------------------- built-in run-time fixes
# Each was made for one game and is compiled into every converted game. Detector = the line it prints when active
# (checked on the SW3Z play test 20261202-211229: hle 9 lines, jq 16, ovl 1, mod 3). Components are paths relative to
# SAUD_Universal_Recomp (or ps3recomp/ for "ps3recomp:" paths); --check looks for the kill switch in them.
def _b(id, title, pattern, kill, components, origin, cause, solution, stage="run_test"):
    return dict(id=id, title=title, stage=stage, kind="log_regex", pattern=pattern, auto=1, scope="generic",
                severity="info", source="SAUD fix library (built-in run-time fix)", origin_game=origin,
                action={"type": "builtin", "kill_switch": kill, "components": components}, cause=cause, solution=solution)


RUNTIME_FIXES = [
    _b("builtin-hle-missing-functions", "Firmware functions the runtime lacked (cellSail SetParameter, SJIS/l10n "
       "conversion, sys_prx_register_library)",
       r"\[saud-hle\] (cellSailPlayerSetParameter|SJISstoUTF8s|SJISstoUCS2s|l10n_get_converter|l10n_convert_str|"
       r"sys_prx_register_library)",
       "SAUD_MISSING_HLE_OFF=1", ["hle_pack/n22/saud_missing_hle.inc"], "BLJM60313",
       "the game called firmware functions with no handler (faked CELL_OK before PS3_HLE_UNRESOLVED=fail)",
       "real implementations in the SAUD HLE pack"),
    _b("builtin-spurs-job-queue", "SPURS job queue (cellSpursJq) that runs the jobs as lifted SPU code",
       r"\[saud-jq\] job #\d+", "SAUD_JQ_OFF=1", ["hle_pack/n22/saud_spurs_jq.inc"], "BLJM60313",
       "battle loading hung on a job queue that never ran its jobs",
       "16 job-queue NIDs implemented: one FIFO worker per queue, jobs dispatched to lifted SPU code"),
    _b("builtin-spu-overlay-registration", "SPU overlay programs lifted part by part with signature-verified "
       "registration", r"\[saud-ovl\] registered SPU overlay program", "SAUD_OVL_OFF=1", ["saud/spu_overlay.py"],
       "BLJM60313", "overlay programs (overlapping PT_LOADs) are rejected by the stock SPU pipeline",
       "saud.spu_overlay lifts MAIN + every overlay and registers each overlay as a verified LS region"),
    _b("builtin-spu-runtime-modules", "Run-time loaded SPU code modules (e.g. flashATRAC.pic) lifted from captures",
       r"\[saud-mod\] registered run-time SPU module", "SAUD_MOD_OFF=1", ["saud/spu_overlay.py"], "BLJM60313",
       "a SPURS task ended inside interpreted run-time module code (Shibuki battle freeze)",
       "modules captured by SPU_DUMP_UNLIFTED are lifted as signature-verified LS regions"),
    _b("builtin-spurs-raw-jobs", "Raw SPURS job binaries lifted and registered by fingerprint",
       r"\[saud-jq\] job #\d+ .*fp=0x[0-9A-Fa-f]{16}", "SAUD_JOBS_OFF=1", ["saud/spu_jobs.py"], "BLJM60313",
       "job binaries loaded at run time had no lifted code", "saud.spu_jobs lifts each dumped job at LS 0"),
    _b("builtin-spu-ls-capture", "Local-store capture when the SPU interpreter takes new code (seeds for job-module "
       "lifts)", r"\[saud-spudump\]", "SAUD_SPU_CAPTURE_OFF=1", ["saud/autoconv.py"], "inFamous (T-113)",
       "streamed WWS job modules had no lifted code", "capture the local store + sidecar at the first interpreted entry"),
    _b("builtin-wws-jobmods", "WWS job modules lifted from the EBOOT with run-time seeds",
       r"\[saud-wws\] WWS job modules lifted", "SAUD_AUTO_WWS_OFF=1", ["saud/autoconv.py"], "inFamous (T-113/T-114)",
       "a SPURS policy module streams job modules from fixed EBOOT addresses",
       "saud.spu_wws_jobmods lifts every module and registers it as a verified streamed region", stage="spu"),
    _b("builtin-spu-overlay-capture-seeds", "Run-time captured SPU PCs seeded as overlay function entries",
       r"capture ls_img\d+_pc[0-9A-Fa-f]+\.txt: PC 0x[0-9A-Fa-f]+ verified", "SAUD_OVL_CAPTURE_OFF=1",
       ["saud/autoconv.py", "saud/spu_overlay.py"], "BLJM60313",
       "functions reached only through pointers (0x16520, 0x166D0) ran in the SPU interpreter",
       "verified capture PCs become extra entries of the overlay part", stage="spu"),
    _b("builtin-nid-table-refresh", "HLE NID table refreshed from the current libraries at every build",
       r"NID table refreshed from the current libs", "SAUD_NID_REFRESH_OFF=1", ["saud/autoconv.py"], "BLJM60313",
       "new firmware functions in libs/ never reached a game converted earlier (the table was written once by lift)",
       "gen_hle_nids.py --all before every build; the table is replaced only when it differs", stage="build"),
    _b("builtin-generic-missing-imports", "Generic firmware imports that had no handler (cellKb, sys_prx_register_library, "
       "offline sys_net, inet_*; _cellGcmFunc15 as a logged stub)",
       r"\[saud-hle\] (cellKbRead|cellKbSetLEDStatus|sys_prx_register_library|inet_addr|inet_ntoa|sys_net_\w+|_cellGcmFunc15)",
       "SAUD_MISSING_IMPORTS_OFF=1", ["hle_pack/generic/saud_missing_imports.inc"], "NPUA80480",
       "imports fell to the unresolved default (fake CELL_OK): inet_ntoa returned NULL, connect 'succeeded' (T-129)",
       "real or offline-model handlers; stubs are named [saud-stub] and graded YELLOW by the link verifier"),
    _b("builtin-generic-spurs-lfqueue", "SPURS LFQueue PPU side (generic, registered before the HLE pack)",
       r"\[saud-lfq\] (init|push|pop|detach|line)", "SAUD_LFQ_GENERIC_OFF=1", ["hle_pack/generic/saud_spurs_lfq.inc"], None,
       "titles without the SAUD HLE pack had no LFQueue handlers", "clean-room CellSpursLFQueue guest layout, PPU side"),
    _b("builtin-generic-disc-change", "cellGame disc change callbacks (generic)",
       r"\[saud-hle\] cellGame(Register|Unregister)DiscChangeCallback", "SAUD_GAME_DISC_OFF=1",
       ["hle_pack/generic/saud_game_disc.inc"], None, "the disc change callback imports had no handler",
       "register / unregister handlers from the public cellGame contract"),
    _b("builtin-spu-finder-datawords", "SPU finder: data words in .text are never seeded or lifted as code",
       r"unsupported instructions emitted by lifter", "SAUD_SPU_DATAWORD_RULE_OFF=1", ["ps3recomp:tools/find_spu_functions.py"],
       "BLJM60313",
       "job headers and strings in .text were lifted as code (SPU e5ce16a70a3d: 31 '.word' items, unregistered)",
       "only words that decode as instructions can be function entries; a function ends before data", stage="spu"),
    _b("builtin-gamedata-newdata", "cellGameDataCheckCreate2 reports isNewData=1 when <hdd0>/game/<id> does not exist yet",
       r"\[saud-newdata\] DataCheckCreate2 dir='[^']+': not on the host tree -> isNewData=1",
       "SAUD_GAMEDATA_NEWDATA_OFF=1", ["ps3recomp:libs/system/cellGame.c"], "BCES00301",
       "the runtime answered isNewData=0 on first run, so a title that installs its game data from the disc (Ratchet & Clank: "
       "Quest for Booty func_0036D600) skipped the install and showed 'Game data has become corrupted'",
       "isNewData follows the host tree like firmware (1 when the dir is missing, sizeKB 0, USRDIR created after an OK install); "
       "titles whose dir exists see no change", stage="boot"),
    _b("builtin-audio-drift", "Audio pacer drift correction: the device queue is held at its start level",
       r"\[saud-drift\] nudges [1-9]\d*", "SAUD_AUDIO_DRIFT_OFF=1", ["runtime_layer/src/saud_cellAudio.c"], "BLJM60313",
       "the QPC block pacer had no drift correction: a sound card ~12 ppm faster drained the queue 10.0 -> 4.7 ms in ~7 min "
       "(and a pacer stall dropped it 3.4 ms at once); from then on 6-13% of blocks went in on a nearly empty queue (stutter)",
       "while the 32-block queue average is > 0.5 ms under the level measured in the first ~5.5 s, each block comes 1/32 "
       "block early (about 3% faster for a few blocks, never a burst)", stage="play_test"),
]

# ------------------------------------------------------------------------------------------------- game-scoped fixes
# Engine-applied fixes proven on ONE game (scope game:<id>): the fix memory offers them only to that game, until one is
# proven on a second game (then it can be promoted to generic). Kill switch: SAUD_FIX_OFF=<id>.
GAME_FIXES = [
    dict(id="game-bljm60313-lfq-generic-off", stage="play_test", kind="log_regex", auto=1, scope="game:BLJM60313",
         severity="high", source="SAUD fix library (game fix, SW3Z bisect 2026-12-04)", origin_game="BLJM60313",
         title="SW3Z: keep the HLE pack's SPURS LFQueue handlers (the generic one froze the battle load)",
         # active line of the generic handler that never hands the work to a waiting SPU task (freezing runs: 3 and 4
         # lines; working runs: 0)
         pattern=r"\[saud-lfq\] push q=0x[0-9A-Fa-f]+ woke 0 parked task\(s\)",
         action={"type": "set_env", "env": {"SAUD_LFQ_GENERIC_OFF": "1"}},
         cause="hle_pack/generic/saud_spurs_lfq.inc registers before the n22 pack and ctx dispatch is first-match, so its "
               "_cellSpursLFQueuePushBody replaced the pack's proven handler; the SPU job never released its work slot "
               "(func_004F6ABC spins on slot state 1)",
         solution="SAUD_LFQ_GENERIC_OFF=1 for this game: the pack's handler serves the queue (bisect C2: verdict COMPLETE, "
                  "700 s, battles, 857 pushes via [sf-lfq], 0 freezes)"),
]


def _component_path(c):
    return os.path.join(PS3RECOMP, c.split(":", 1)[1]) if c.startswith("ps3recomp:") else os.path.join(WS, c)


def check(mem):
    """-> (rows, problems). Every entry: detector compiles; kill switch exists. Built-in: its own switch must occur in one
    of its component files; engine-applied: the engine must honour SAUD_FIX_OFF (saud/autoconv.py)."""
    rows, problems = [], []
    engine_src = open(os.path.join(WS, "saud", "autoconv.py"), encoding="utf-8", errors="replace").read()
    engine_kill = "fixlib.killed(" in engine_src
    for e in mem.entries():
        a = e["action"]
        typ = a.get("type", "?")
        det_ok = True
        if e["kind"] == "log_regex":
            try:
                re.compile(e["pattern"])
            except re.error:
                det_ok = False
        if typ == "builtin":
            ks = a.get("kill_switch") or ""
            var = ks.partition("=")[0].strip()
            found = bool(var) and any(os.path.isfile(_component_path(c)) and
                                      var in open(_component_path(c), encoding="utf-8", errors="replace").read()
                                      for c in a.get("components", []))
            kill = ks if found else (f"{ks} (NOT FOUND in {a.get('components')})" if ks else "none yet")
            kill_ok = found
        elif typ == "none":
            kill, kill_ok = "n/a (learned symptom, no fix to apply)", True
        elif not e["auto"]:
            kill, kill_ok = "n/a (manual steps, never applied by the engine)", True
        else:
            kill, kill_ok = f"{FIX_OFF_ENV}={e['id']}", engine_kill
        if not det_ok:
            problems.append(f"{e['id']}: detector does not compile")
        if not kill_ok:
            problems.append(f"{e['id']}: kill switch missing ({kill})")
        games = sorted({o["game"] for o in e["outcomes"] if o["result"] == "proven"} |
                       set(x for x in (e.get("proven_on") or "").split(",") if x))
        rows.append(dict(id=e["id"], kind="built-in" if typ == "builtin" else ("engine" if e["auto"] else "manual"),
                         action=typ, status=e["status"], detector=e["pattern"], kill_switch=kill, games=games,
                         origin=e.get("origin_game") or ""))
    return rows, problems


def unregistered_switches(mem):
    """SAUD_*_OFF switches in the code that no library entry names (features or fixes not in the library yet)."""
    named = {(e["action"].get("kill_switch") or "").partition("=")[0] for e in mem.entries()}
    found = {}
    roots = [os.path.join(WS, "saud"), os.path.join(WS, "hle_pack"), os.path.join(WS, "runtime_layer", "src")]
    for root in roots:
        for r, _, fs in os.walk(root):
            for f in fs:
                if f.endswith((".py", ".inc", ".c", ".cpp", ".h")) and ".bak" not in f:
                    p = os.path.join(r, f)
                    for v in re.findall(r"\b(SAUD_[A-Z0-9_]*OFF)\b", open(p, encoding="utf-8", errors="replace").read()):
                        found.setdefault(v, set()).add(os.path.relpath(p, WS))
    return {v: sorted(ps) for v, ps in sorted(found.items()) if v not in named and v != FIX_OFF_ENV}


def record_active(mem, text, game, run_id, stage):
    """After a PASSING boot / play test: every built-in fix whose detector appears in the log was active in a working run
    of this game -> outcome 'proven' for (fix, game). -> [ids]."""
    hit = []
    for e in mem.entries():
        if e["action"].get("type") != "builtin" or e["kind"] != "log_regex":
            continue
        rx = re.compile(e["pattern"])
        line = next((ln for ln in text.splitlines() if rx.search(ln)), None)
        if line and not any(o["game"] == game and o["run_id"] == run_id for o in e["outcomes"]):
            mem.record_outcome(e["id"], game, run_id, stage, "proven", evidence=line.strip()[:300],
                               note="active in a passing stage (built-in fix)")
            hit.append(e["id"])
    return hit


def main_library(mem, do_check=False):
    rows, problems = check(mem)
    for r in rows:
        print(f"{r['id'][:40]:40} {r['kind']:8} {r['status']:9} kill: {r['kill_switch'][:58]:58} games: {','.join(r['games']) or '-'}")
    n = len(rows)
    kinds = {k: sum(1 for r in rows if r["kind"] == k) for k in ("built-in", "engine", "manual")}
    print(f"\n{n} library entries: {kinds['built-in']} built-in, {kinds['engine']} engine-applied, {kinds['manual']} manual / learned")
    if do_check:
        un = unregistered_switches(mem)
        print(f"kill-switch check: {n - len(problems)}/{n} entries OK")
        for p in problems:
            print("  PROBLEM:", p)
        print(f"SAUD_*_OFF switches in the code that no entry names: {len(un)}")
        for v, ps in un.items():
            print(f"  {v}: {', '.join(ps[:3])}")
        return 1 if problems else 0
    return 0
