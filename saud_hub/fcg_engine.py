# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""fcg_engine.py -- First Connection Game: the engine behind the function map (built on sf_explorer.py).

Every lifted PPU function (`void func_XXXXXXXX(ppu_context* ctx)` in port/recompiled/ppu_recomp_*.cpp) becomes a node;
every direct call and tail call becomes a link. Each node gets an automatic name, a short explanation and a colour:

  GREEN   working and understood: exact name (firmware import with a real HLE handler, a name you gave it, or a
          VERIFIED note in sf_explorer) and no red evidence.
  YELLOW  working as far as we know, but the name is guessed / the purpose is unclear. The default.
  RED     broken, stub or hang: the lifter left untranslated instructions (`/* TODO: ... */`) or a branch into an
          undecoded region, a firmware import whose HLE handler is a stub or missing (nid-autolink report), a hang
          report shows a thread SPINNING / STUCK in it, a journal line tags it [RED]/[BROKEN]/[HANG]/[STUB], or you
          marked it red.

Every colour and every name carries its reason, so nothing is a silent guess. Read-only towards the game and the build:
it reads the lifted sources, sf_explorer's index.db and report/log files. It writes only its own tables inside
index.db (fcg_*) and, when you save a note in the app, a row in sf_explorer's own `notes` table.

  python fcg_engine.py build  [--config FILE]     scan the sources (cached per file) and print the score
  python fcg_engine.py func   0x004A21D0          name, colour, reasons, explanation, callers, callees
  python fcg_engine.py stats                      counts per colour, top red reasons
  python fcg_engine.py export OUT.json            the whole map as JSON (nodes, links, names, colours, reasons)
"""
import argparse, bisect, collections, csv, glob, hashlib, io, json, os, re, sqlite3, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)                       # the folder that holds sf_explorer.py (sfauto/tools on the PC)
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
try:
    import sf_explorer as E                         # the existing function-map tool this app is built on
except Exception:                                   # pragma: no cover - the app still runs on a config with paths
    E = None

VERSION = "1.0-hub"
try:
    from hub_core import classify_todos            # [hub] red-real vs red-data (.word data) split
except Exception:                                  # pragma: no cover
    classify_todos = None
GREEN, YELLOW, RED, DATA = 0, 1, 2, 3                # [hub] DATA = red-data: only .word data left untranslated ("Data, harmless")
STATUS_NAME = {GREEN: "green", YELLOW: "yellow", RED: "red", DATA: "data"}
RANK = {RED: 3, DATA: 2, YELLOW: 1, GREEN: 0}
STATUS_OF = {v: k for k, v in STATUS_NAME.items()}

# ------------------------------------------------------------------------------------------------------------------
# configuration
# ------------------------------------------------------------------------------------------------------------------
DEFAULTS = {
    "root": "",                 # empty = sf_explorer.ROOT (the Strikeforce workspace)
    "index_db": "",             # empty = sf_explorer.DB  (sfauto/explorer/index.db)
    "sources": "",              # empty = sf_explorer.SRC (port/recompiled)
    "source_glob": "ppu_recomp_*.cpp",
    "elf": "",                  # empty = sf_explorer.ELF; only used for the entry point (call depth)
    "entry": "",                # e.g. "0x00010230" when the ELF is not on this PC
    "imports_json": ["{root}/out/EBOOT.imports.json"],
    "autolink_reports": ["{tools}/../nid-autolink/autolink-out/report.json", "{tools}/nid-autolink/autolink-out/report.json",
                         "{root}/nid-autolink/autolink-out/report.json", "{tools}/out/autolink-out/report.json",
                         "{tools}/out/autolink-out/report.csv"],
    "stubhit_tsv": ["{root}/play_cwd/stubhit_table.tsv"],
    "syscall_header": ["{root}/../ps3recomp/runtime/syscalls/lv2_syscall_table.h",
                       "{root}/ps3recomp_sdk/runtime/syscalls/lv2_syscall_table.h"],
    "hang_reports": ["{tools}/out/*hang*.md", "{tools}/out/*hang*.txt", "{tools}/out/hangs/*.txt", "{tools}/out/hangs/*.md",
                     "{root}/sfauto/hangs/*.txt", "{root}/sfauto/hangs/*.md", "{root}/play_logs/*hangdump*.txt"],
    "profiles": ["{tools}/out/**/profile_*.txt", "{root}/sfauto/profiles/**/profile_*.txt"],
    "docs": ["{root}/sfauto/ENGINEERING_JOURNAL.md", "{tools}/PROGRESS.md", "{tools}/out/*.md", "{root}/docs/**/*.md"],
    "regions": [],              # [{"from": "0x004A21D0", "to": "0x004A2F90", "area": "save", "source": "journal line 54"}]
    "hang_blocked_is_red": False,
    "max_evidence_per_func": 12,
    "max_file_mb": 64,
    "parallel": True,
    "ollama": {"enabled": True, "host": "http://127.0.0.1:11434", "model": "", "timeout": 90},
}


def load_config(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    path = path or os.path.join(HERE, "fcg_config.json")
    base = HERE
    if path and os.path.exists(path):
        base = os.path.dirname(os.path.abspath(path))
        with open(path, encoding="utf-8-sig") as f:
            user = json.load(f)
        for k, v in user.items():
            if k.startswith("_"):
                continue
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    cfg["_config_path"] = os.path.abspath(path) if path and os.path.exists(path) else ""
    cfg["_base"] = base
    root = cfg["root"] or (E.ROOT if E else os.path.abspath(os.path.join(TOOLS, "..", "..")))
    cfg["root"] = _abs(root, base)
    cfg["index_db"] = _abs(cfg["index_db"] or (E.DB if E else os.path.join(cfg["root"], "sfauto", "explorer", "index.db")), base)
    cfg["sources"] = _abs(cfg["sources"] or (E.SRC if E else os.path.join(cfg["root"], "port", "recompiled")), base)
    cfg["elf"] = _abs(cfg["elf"] or (E.ELF if E else ""), base) if (cfg["elf"] or E) else ""
    return cfg


def _abs(p, base):
    return p if not p or os.path.isabs(p) else os.path.normpath(os.path.join(base, p))


def expand(cfg, patterns):
    """Glob a list of patterns with {root}/{tools}/{here}/{config} placeholders; missing files are skipped."""
    if isinstance(patterns, str):
        patterns = [patterns]
    out, seen = [], set()
    for p in patterns or []:
        p = p.replace("{root}", cfg["root"]).replace("{tools}", TOOLS).replace("{here}", HERE).replace("{config}", cfg["_base"])
        p = _abs(p, cfg["_base"])
        for f in sorted(glob.glob(p, recursive=True)):
            f = os.path.normpath(f)
            if os.path.isfile(f) and f not in seen:
                seen.add(f); out.append(f)
    return out


# ------------------------------------------------------------------------------------------------------------------
# lifted-source scan (the exact idioms ps3recomp's ppu_lifter.py emits)
# ------------------------------------------------------------------------------------------------------------------
RX_FN = re.compile(r"^void func_([0-9A-Fa-f]{8})\(ppu_context\* ctx\)", re.M)
RX_CALL = re.compile(r"(?:ctx->lr = 0x([0-9A-Fa-f]{8}); )?func_([0-9A-Fa-f]{8})\(ctx\)")
RX_TAIL = re.compile(r"g_trampoline_fn\s*=\s*\(void\(\*\)\(void\*\)\)\w*?func_([0-9A-Fa-f]{8})")
RX_HLE = re.compile(r"ps3_hle_call\(0x([0-9A-Fa-f]{8})u?")
RX_TODO = re.compile(r"/\* TODO: ([^*]*?)\s*\*/")
RX_UNDECODED = re.compile(r"/\* branch into undecoded region \*/")
RX_SC_NUM = re.compile(r"ctx->gpr\[11\] = \(int64_t\)\(int32_t\)\((-?(?:0x[0-9A-Fa-f]+|\d+))\);")
RX_LABEL = re.compile(r"\bloc_([0-9A-Fa-f]{8}):")
RX_GOTO = re.compile(r"goto loc_([0-9A-Fa-f]{8})")
RX_R3_CONST = re.compile(r"^\s*ctx->gpr\[3\] = \(int64_t\)\(int32_t\)\((-?(?:0x[0-9A-Fa-f]+|\d+))\);\s*$")
SCAN_VERSION = "fcg-scan-2-hub1"


def body_features(body):
    """Features of one lifted function body (text from its `void func_` line up to the next one)."""
    calls = [int(m.group(2), 16) for m in RX_CALL.finditer(body)]
    tails = [int(m.group(1), 16) for m in RX_TAIL.finditer(body)]
    hle = RX_HLE.search(body)
    todo = [m.group(1).strip() for m in RX_TODO.finditer(body)]
    undecoded = len(RX_UNDECODED.findall(body))
    tdata, treal, tex = classify_todos(todo) if (classify_todos and todo) else (0, len(todo), [])   # [hub]
    sc = []
    if "lv2_syscall(ctx)" in body:
        nums = [(m.start(), int(m.group(1), 0)) for m in RX_SC_NUM.finditer(body)]
        pos = [p for p, _ in nums]
        for m in re.finditer(r"lv2_syscall\(ctx\)", body):
            i = bisect.bisect_left(pos, m.start()) - 1
            sc.append(nums[i][1] if i >= 0 else -1)
    labels = {}
    for m in RX_LABEL.finditer(body):
        labels.setdefault(m.group(1).upper(), m.start())
    loops = sum(1 for m in RX_GOTO.finditer(body) if labels.get(m.group(1).upper(), 1 << 60) < m.start())
    # statements: everything except the signature, braces, labels, blank lines, comments and the memory snapshot
    stmts = []
    for ln in body.split("\n")[1:]:
        s = ln.strip()
        if not s or s in ("{", "}") or s.startswith("//") or s.startswith("/*") or s == "PPU_MM_SNAP" or RX_LABEL.match(s):
            continue
        stmts.append(s)
        if len(stmts) > 8:
            break
    const_ret = None
    empty = not stmts or stmts == ["return;"]
    if len(stmts) == 2 and stmts[1] == "return;" and not calls and not tails:   # li r3,N ; blr
        m = RX_R3_CONST.match(stmts[0])
        if m:
            const_ret = int(m.group(1), 0)
    return {
        "calls": calls, "tails": tails, "hle": int(hle.group(1), 16) if hle else None, "todo": todo[:8], "ntodo": len(todo), "todo_data": tdata, "todo_real": treal, "todo_ex": tex,
        "undecoded": undecoded, "sc": sc[:16], "loops": loops, "fp": body.count("ctx->fpr["), "vec": body.count("ctx->vr["),
        "mem": body.count("vm_read") + body.count("vm_write"), "indirect": body.count("ps3_indirect_call"),
        "const_ret": const_ret, "empty": bool(empty and not calls and not tails and hle is None),
    }


def scan_file(path):
    """[(addr, file, line, nlines, features)] for one lifted .cpp file."""
    with open(path, encoding="latin1") as f:
        text = f.read()
    starts = [(m.start(), int(m.group(1), 16)) for m in RX_FN.finditer(text)]
    out, line, prev = [], 1, 0
    base = os.path.basename(path)
    for i, (pos, addr) in enumerate(starts):
        line += text.count("\n", prev, pos); prev = pos
        end = starts[i + 1][0] if i + 1 < len(starts) else len(text)
        body = text[pos:end]
        out.append((addr, base, line, body.count("\n") or 1, body_features(body)))
    return out


# ------------------------------------------------------------------------------------------------------------------
# names: firmware areas, verbs, syscall table
# ------------------------------------------------------------------------------------------------------------------
LIB_AREA = [
    ("cellFs", "fs"), ("sys_fs", "fs"), ("cellGcm", "gfx"), ("cellResc", "gfx"), ("cellVideoOut", "video"),
    ("cellAudioOut", "video"), ("cellAudio", "audio"), ("cellAtrac", "audio"), ("cellAdec", "audio"), ("cellMic", "audio"),
    ("cellSail", "movie"), ("cellPamf", "movie"), ("cellDmux", "movie"), ("cellVdec", "movie"), ("cellPad", "input"),
    ("cellKb", "input"), ("cellMouse", "input"), ("sys_io", "input"), ("cellSaveData", "save"), ("cellGame", "gamedata"),
    ("cellMsgDialog", "dialog"), ("cellOsk", "osk"), ("cellSysutil", "sysutil"), ("cellSpurs", "spurs"), ("cellSync", "sync"),
    ("sys_lwmutex", "sync"), ("sys_lwcond", "sync"), ("sys_mutex", "sync"), ("sys_cond", "sync"), ("sys_semaphore", "sync"),
    ("sys_rwlock", "sync"), ("sys_event", "event"), ("sys_ppu_thread", "thread"), ("sys_spu", "spu"), ("sys_raw_spu", "spu"),
    ("sys_time", "time"), ("sys_timer", "time"), ("sys_memory", "mem"), ("sys_mmapper", "mem"), ("_sys_malloc", "mem"),
    ("_sys_free", "mem"), ("_sys_memset", "mem"), ("_sys_memcpy", "mem"), ("_sys_memmove", "mem"), ("_sys_memcmp", "mem"),
    ("cellL10n", "text"), ("UCS2", "text"), ("UTF", "text"), ("_sys_sprintf", "text"), ("_sys_snprintf", "text"),
    ("_sys_str", "text"), ("_sys_printf", "debug"), ("sys_tty", "debug"), ("cellFont", "font"), ("sceNpTrophy", "trophy"),
    ("sceNp", "net"), ("cellNet", "net"), ("sys_net", "net"), ("cellHttp", "net"), ("cellSsl", "net"), ("sys_prx", "prx"),
    ("sys_process", "process"), ("_sys_process", "process"), ("sys_rsx", "gfx"), ("cellSysmodule", "sysutil"),
]
LIB_ONLY_AREA = {"cellSysutil": "sysutil", "sysPrxForUser": "runtime", "sys_net": "net", "cellGcmSys": "gfx", "cellFs": "fs",
                 "sys_io": "input", "cellAudio": "audio", "cellSpurs": "spurs", "cellResc": "gfx", "cellL10n": "text"}
AREA_DESC = {
    "fs": "the file system", "gfx": "the RSX graphics chip", "video": "video output", "audio": "audio", "movie": "movie playback",
    "input": "controller / keyboard input", "save": "save data", "gamedata": "game data / boot checks", "dialog": "system dialogs",
    "osk": "the on-screen keyboard", "sysutil": "system utilities", "spurs": "SPURS (SPU job scheduling)", "sync": "locks and conditions",
    "event": "event queues", "thread": "PPU threads", "spu": "SPU threads", "time": "timers", "mem": "memory", "text": "text / strings",
    "debug": "debug output", "font": "fonts", "trophy": "trophies", "net": "network / PSN", "prx": "PRX modules",
    "process": "the process", "runtime": "the runtime library", "ui": "menus / UI", "game": "game flow (stages, quests)",
    "camera": "the camera", "anim": "animation", "fx": "effects", "math": "math",
}
STR_AREA = [
    (re.compile(r"\.(at3|wav|vag|snd|bnk|xwb|msf)\b|voice|sound|\bbgm|\bse_|audio", re.I), "audio"),
    (re.compile(r"\.(pam|pamf|mp4|m2v)\b|movie", re.I), "movie"),
    (re.compile(r"savedata|\bsave|\.sav\b", re.I), "save"),
    (re.compile(r"\.(gtf|dds|tex|png|tga)\b|texture|shader|\.vpo|\.fpo", re.I), "gfx"),
    (re.compile(r"font|\.ttf\b|glyph", re.I), "font"),
    (re.compile(r"menu|dialog|button|cursor|window", re.I), "ui"),
    (re.compile(r"quest|mission|stage|chapter", re.I), "game"),
    (re.compile(r"camera", re.I), "camera"),
    (re.compile(r"motion|anim", re.I), "anim"),
    (re.compile(r"effect|particle|\befx", re.I), "fx"),
    (re.compile(r"/dev_|\.bin\b|\.dat\b|\.pak\b|\.arc\b|cache", re.I), "fs"),
]
SC_AREA = [("sys_ppu_thread", "thread"), ("sys_lwmutex", "sync"), ("sys_mutex", "sync"), ("sys_cond", "sync"),
           ("sys_lwcond", "sync"), ("sys_semaphore", "sync"), ("sys_rwlock", "sync"), ("sys_event", "event"),
           ("sys_timer", "time"), ("sys_time", "time"), ("sys_fs", "fs"), ("sys_memory", "mem"), ("sys_mmapper", "mem"),
           ("sys_spu", "spu"), ("sys_raw_spu", "spu"), ("sys_process", "process"), ("sys_prx", "prx"), ("sys_tty", "debug"),
           ("sys_rsx", "gfx"), ("sys_net", "net")]
VERB_RANK = ["create", "init", "initialize", "open", "start", "load", "read", "write", "save", "send", "recv", "receive",
             "wait", "lock", "unlock", "signal", "post", "notify", "yield", "join", "sleep", "usleep", "get", "set", "check",
             "update", "draw", "flip", "map", "alloc", "free", "close", "stop", "end", "destroy", "exit", "term", "finalize"]
STOP_TOKENS = {"the", "and", "for", "with", "from", "this", "that", "not", "error", "failed", "fail", "warning", "null",
               "true", "false", "data", "file", "info", "dev", "hdd", "usr", "bin", "dat", "app", "home", "usrdir"}

# LV2 syscall numbers -> names. Generated from ps3recomp runtime/syscalls/lv2_syscall_table.h (MIT, sp00nznet/ps3recomp);
# the real header is read at run time when "syscall_header" points at it.
SYSCALLS = {
    1: "sys_process_getpid", 2: "sys_process_wait_for_child", 3: "sys_process_exit3", 4: "sys_process_get_status",
    5: "sys_process_detach_child", 12: "sys_process_get_number_of_object", 13: "sys_process_get_id",
    14: "sys_process_is_spu_lock_line_reservation_address", 22: "sys_process_exit", 25: "sys_process_get_sdk_version",
    41: "sys_ppu_thread_exit", 43: "sys_ppu_thread_yield", 44: "sys_ppu_thread_join", 45: "sys_ppu_thread_detach",
    46: "sys_ppu_thread_get_join_state", 47: "sys_ppu_thread_set_priority", 48: "sys_ppu_thread_get_priority",
    49: "sys_ppu_thread_get_stack_information", 56: "sys_ppu_thread_rename", 70: "sys_timer_create",
    71: "sys_timer_destroy", 72: "sys_timer_get_information", 73: "sys_timer_start", 74: "sys_timer_stop",
    75: "sys_timer_connect_event_queue", 76: "sys_timer_disconnect_event_queue", 82: "sys_event_flag_create",
    83: "sys_event_flag_destroy", 85: "sys_event_flag_wait", 86: "sys_event_flag_trywait", 87: "sys_event_flag_set",
    90: "sys_semaphore_create", 91: "sys_semaphore_destroy", 92: "sys_semaphore_wait", 93: "sys_semaphore_trywait",
    94: "sys_semaphore_post", 95: "sys_lwmutex_create", 96: "sys_lwmutex_destroy", 97: "sys_lwmutex_lock",
    98: "sys_lwmutex_unlock", 99: "sys_lwmutex_trylock", 100: "sys_mutex_create", 101: "sys_mutex_destroy",
    102: "sys_mutex_lock", 103: "sys_mutex_trylock", 104: "sys_mutex_unlock", 105: "sys_cond_create",
    106: "sys_cond_destroy", 107: "sys_cond_wait", 108: "sys_cond_signal", 109: "sys_cond_signal_all",
    110: "sys_cond_signal_to", 111: "sys_lwcond_create", 112: "sys_lwcond_destroy", 113: "sys_lwcond_wait",
    114: "sys_semaphore_get_value", 115: "sys_lwcond_signal", 116: "sys_lwcond_signal_all",
    118: "sys_event_flag_clear", 120: "sys_rwlock_create", 121: "sys_rwlock_destroy", 122: "sys_rwlock_rlock",
    123: "sys_rwlock_tryrlock", 124: "sys_rwlock_runlock", 125: "sys_rwlock_wlock", 127: "sys_rwlock_wunlock",
    128: "sys_event_queue_create", 129: "sys_event_queue_destroy", 130: "sys_event_queue_receive",
    131: "sys_event_queue_tryreceive", 132: "sys_event_flag_cancel", 133: "sys_event_queue_drain",
    134: "sys_event_port_create", 135: "sys_event_port_destroy", 136: "sys_event_port_connect_local",
    137: "sys_event_port_disconnect", 138: "sys_event_port_send", 139: "sys_event_flag_get", 141: "sys_timer_usleep",
    142: "sys_timer_sleep", 144: "sys_time_get_timezone", 145: "sys_time_get_current_time",
    147: "sys_time_get_timebase_frequency", 148: "sys_rwlock_trywlock", 156: "sys_spu_image_open",
    157: "sys_spu_image_import", 158: "sys_spu_image_close", 159: "sys_spu_image_get_segments",
    165: "sys_spu_thread_get_exit_status", 166: "sys_spu_thread_set_argument", 169: "sys_spu_initialize",
    170: "sys_spu_thread_group_create", 171: "sys_spu_thread_group_destroy", 172: "sys_spu_thread_initialize",
    173: "sys_spu_thread_group_start", 174: "sys_spu_thread_group_suspend", 175: "sys_spu_thread_group_resume",
    176: "sys_spu_thread_group_yield", 177: "sys_spu_thread_group_terminate", 178: "sys_spu_thread_group_join",
    179: "sys_spu_thread_group_set_priority", 180: "sys_spu_thread_group_get_priority",
    181: "sys_spu_thread_write_ls", 182: "sys_spu_thread_read_ls", 184: "sys_spu_thread_write_snr",
    185: "sys_spu_thread_group_connect_event", 186: "sys_spu_thread_group_disconnect_event",
    187: "sys_spu_thread_set_spu_cfg", 188: "sys_spu_thread_get_spu_cfg", 190: "sys_spu_thread_write_spu_mb",
    191: "sys_spu_thread_connect_event", 192: "sys_spu_thread_disconnect_event", 193: "sys_spu_thread_bind_queue",
    194: "sys_spu_thread_unbind_queue", 251: "sys_spu_thread_group_connect_event_all_threads",
    324: "sys_memory_container_create", 325: "sys_memory_container_destroy", 330: "sys_mmapper_allocate_address",
    331: "sys_mmapper_free_address", 332: "sys_mmapper_allocate_shared_memory", 333: "sys_mmapper_free_shared_memory",
    334: "sys_mmapper_map_shared_memory", 335: "sys_mmapper_unmap_shared_memory", 337: "sys_mmapper_search_and_map",
    343: "sys_memory_container_get_size", 348: "sys_memory_allocate", 349: "sys_memory_free",
    350: "sys_memory_allocate_from_container", 351: "sys_memory_get_page_attribute",
    352: "sys_memory_get_user_memory_size", 402: "sys_tty_read", 403: "sys_tty_write",
    461: "sys_prx_get_module_id_by_address", 480: "sys_prx_load_module", 481: "sys_prx_start_module",
    482: "sys_prx_stop_module", 483: "sys_prx_unload_module", 484: "sys_prx_register_module",
    485: "sys_prx_query_module", 486: "sys_prx_register_library", 487: "sys_prx_unregister_library",
    488: "sys_prx_link_library", 489: "sys_prx_unlink_library", 490: "sys_prx_query_library",
    494: "sys_prx_get_module_list", 495: "sys_prx_get_module_info", 496: "sys_prx_get_module_id_by_name",
    610: "sys_dbg_get_thread_list", 801: "sys_fs_open", 802: "sys_fs_read", 803: "sys_fs_write", 804: "sys_fs_close",
    805: "sys_fs_opendir", 806: "sys_fs_readdir", 807: "sys_fs_closedir", 808: "sys_fs_stat", 809: "sys_fs_fstat",
    811: "sys_fs_mkdir", 812: "sys_fs_rename", 813: "sys_fs_rmdir", 814: "sys_fs_unlink", 818: "sys_fs_lseek",
    820: "sys_fs_ftruncate", 840: "sys_fs_fget_block_size", 841: "sys_fs_get_block_size",
}


def area_of_import(name, lib):
    for pre, area in LIB_AREA:
        if name.startswith(pre):
            return area
    return LIB_ONLY_AREA.get(lib or "", None)


def verb_of_import(name):
    for pre, _ in sorted(LIB_AREA, key=lambda t: -len(t[0])):
        if name.startswith(pre):
            rest = name[len(pre):]
            break
    else:
        rest = name
    rest = rest.lstrip("_")
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", rest)] or [rest.lower()]
    for w in words:
        if w in VERB_RANK:
            return w
    return words[0] if words and words[0] else ""


def area_of_syscall(name):
    for pre, area in SC_AREA:
        if name.startswith(pre):
            return area
    return None


def verb_of_syscall(name):
    words = name.split("_")
    for w in reversed(words):
        if w in VERB_RANK:
            return w
    return words[-1] if words else ""


def string_token(s):
    best = ""
    for t in re.findall(r"[A-Za-z][A-Za-z0-9]{2,}", s or ""):
        if t.lower() in STOP_TOKENS:
            continue
        if len(t) > len(best):
            best = t
    return best[:24]


def slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")


def hx(a):
    return "0x%08X" % a


def short(a):
    return "%X" % a


# ------------------------------------------------------------------------------------------------------------------
# the map
# ------------------------------------------------------------------------------------------------------------------
class FunctionMap:
    """In-memory map: nodes (functions), links (calls), evidence, names, colours. Thread-safe for the app."""

    def __init__(self, cfg=None, log=print):
        self.cfg = cfg or load_config()
        self.log = log
        self.lock = threading.RLock()
        self.progress = {"phase": "idle", "done": 0, "total": 0}
        self.warnings = []
        self.built = False

    # ---- database -------------------------------------------------------------------------------------------------
    def db(self):
        try:
            os.makedirs(os.path.dirname(self.cfg["index_db"]) or ".", exist_ok=True)
        except OSError as e:
            raise SystemExit("fcg_engine: cannot create the index folder for %s (%s). Set SAUD_WORKSPACE or index_db in "
                             "fcg_config.json to a writable folder." % (self.cfg["index_db"], e.strerror or e))
        c = sqlite3.connect(self.cfg["index_db"], check_same_thread=False, timeout=30)
        # sf_explorer's own schema (unchanged) + the fcg_* tables of this app
        c.executescript("""create table if not exists funcs(addr int primary key, file text, line int, nlines int);
        create table if not exists calls(caller int, callee int, ret int);
        create table if not exists toc(func int, off int, target int, kind text, text text);
        create table if not exists notes(addr int, text text, verified int, ts text);
        create index if not exists i_callee on calls(callee); create index if not exists i_caller on calls(caller);
        create table if not exists fcg_user(addr int primary key, name text, status text, explanation text, ts text);
        create table if not exists fcg_scan(file text primary key, size int, mtime real, ver text, data text);
        create table if not exists fcg_meta(k text primary key, v text);""")
        return c

    # ---- build ----------------------------------------------------------------------------------------------------
    def build(self):
        t0 = time.time()
        with self.lock:
            self.warnings = []
            self.progress = {"phase": "scanning lifted sources", "done": 0, "total": 0}
            c = self.db()
            scanned = self._scan_sources(c)
            self.progress["phase"] = "reading index and evidence"
            self._load_graph(c, scanned)
            self._load_imports()
            self._load_syscall_names()
            self._load_evidence(c)
            try:                                          # [SAUD Function Intelligence] evidence-verified greens (own module)
                import saud_function_intelligence as _SFI
                self.kb_green = _SFI.engine_verdicts(self)
            except Exception as e:                        # pragma: no cover - the map still builds without it
                self.kb_green = {}
                self.warnings.append(f"SAUD Function Intelligence not loaded: {e}")
            self.progress["phase"] = "naming and colouring"
            self._derive_all()
            self._layout(c)
            c.close()
            self.built = True
            self.build_secs = time.time() - t0
            self.progress = {"phase": "ready", "done": len(self.addrs), "total": len(self.addrs)}
            return self

    def _scan_sources(self, c):
        src = self.cfg["sources"]
        files = sorted(glob.glob(os.path.join(src, self.cfg["source_glob"]))) if src and os.path.isdir(src) else []
        if not files:
            self.warnings.append(f"no lifted sources found in {src or '(not set)'}; using index.db only (no tail calls, "
                                 f"no TODO / stub / syscall detection, no code view)")
            return None
        cached = {f: (s, m, v, d) for f, s, m, v, d in c.execute("select file,size,mtime,ver,data from fcg_scan")}
        todo, results = [], {}
        for f in files:
            st = os.stat(f); key = os.path.basename(f)
            hit = cached.get(key)
            if hit and hit[0] == st.st_size and abs(hit[1] - st.st_mtime) < 1e-3 and hit[2] == SCAN_VERSION:
                results[key] = json.loads(hit[3])
            else:
                todo.append(f)
        self.progress.update(total=len(files), done=len(files) - len(todo))
        if todo:
            self.log(f"scanning {len(todo)} of {len(files)} lifted files (others cached) ...")
            for f, res in self._scan_many(todo):
                st = os.stat(f); key = os.path.basename(f)
                results[key] = res
                c.execute("insert or replace into fcg_scan values(?,?,?,?,?)",
                          (key, st.st_size, st.st_mtime, SCAN_VERSION, json.dumps(res, separators=(",", ":"))))
                self.progress["done"] += 1
            c.commit()
        keep = {os.path.basename(f) for f in files}
        for key in list(cached):
            if key not in keep:
                c.execute("delete from fcg_scan where file=?", (key,))
        c.commit()
        return [r for key in sorted(results) for r in results[key]]

    def _scan_many(self, files):
        par = self.cfg.get("parallel", True) and len(files) > 4 and not sys.executable.lower().endswith("pythonw.exe")
        if par:
            try:
                from concurrent.futures import ProcessPoolExecutor
                with ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
                    for f, res in zip(files, ex.map(scan_file, files, chunksize=2)):
                        yield f, res
                return
            except Exception as e:                       # fall back to one process (pythonw, restricted PCs)
                self.log(f"parallel scan unavailable ({e.__class__.__name__}); scanning in one process")
        for f in files:
            yield f, scan_file(f)

    def _load_graph(self, c, scanned):
        self.toc = collections.defaultdict(list)
        self.notes = collections.defaultdict(list)
        self.user = {}
        db_funcs = {a: (f, l, n) for a, f, l, n in c.execute("select addr,file,line,nlines from funcs")}
        feats = {}
        if scanned is not None:
            info = {}
            for addr, fname, line, nl, ft in scanned:
                info[addr] = (fname, line, nl); feats[addr] = ft
            if not db_funcs:                               # fresh workspace: give sf_explorer its funcs/calls too
                c.executemany("insert or replace into funcs values(?,?,?,?)", [(a,) + v for a, v in info.items()])
                c.executemany("insert into calls values(?,?,?)", [(a, t, 0) for a, ft in feats.items() for t in ft["calls"]])
                c.commit()
                self.log(f"index.db had no functions: filled sf_explorer's funcs/calls from the sources ({len(info)} functions)")
        else:
            info = db_funcs
            for a in info:
                feats[a] = None
            dbcalls = collections.defaultdict(list)
            for a, t in c.execute("select caller,callee from calls"):
                dbcalls[a].append(t)
            for a in info:
                feats[a] = {"calls": dbcalls.get(a, []), "tails": [], "hle": None, "todo": [], "ntodo": 0, "undecoded": 0,
                            "sc": [], "loops": 0, "fp": 0, "vec": 0, "mem": 0, "indirect": 0, "const_ret": None, "empty": False}
        if not info:
            self.warnings.append("no functions: neither lifted sources nor an sf_explorer index were found -- check the paths in "
                                 "fcg_config.json (or run `python sf_explorer.py index` once)")
        for fn, off, v, k, s in c.execute("select func,off,target,kind,text from toc"):
            if k == "string" and s:
                self.toc[fn].append(s)
        for a, t, v, ts in c.execute("select addr,text,verified,ts from notes order by ts"):
            self.notes[a].append({"text": t, "verified": bool(v), "ts": ts})
        for a, n, s, x, ts in c.execute("select addr,name,status,explanation,ts from fcg_user"):
            self.user[a] = {"name": n or "", "status": s or "", "explanation": x or "", "ts": ts or ""}
        # external call targets (no lifted body): import stubs the scan did not see, or code that was not lifted
        targets = set()
        for a, ft in feats.items():
            targets.update(ft["calls"]); targets.update(ft["tails"])
        ext = sorted(t for t in targets if t not in info)
        self.addrs = sorted(info) + ext
        self.addrs.sort()
        self.idx = {a: i for i, a in enumerate(self.addrs)}
        n = len(self.addrs)
        self.info = [info.get(a, ("", 0, 0)) for a in self.addrs]
        self.feat = [feats.get(a) or {"calls": [], "tails": [], "hle": None, "todo": [], "ntodo": 0, "undecoded": 0, "sc": [],
                                      "loops": 0, "fp": 0, "vec": 0, "mem": 0, "indirect": 0, "const_ret": None, "empty": False,
                                      "external": True} for a in self.addrs]
        self.callees = [dict() for _ in range(n)]        # j -> "call" | "tail"
        self.callers = [set() for _ in range(n)]
        for i, a in enumerate(self.addrs):
            ft = self.feat[i]
            for t in ft["calls"]:
                j = self.idx[t]; self.callees[i].setdefault(j, "call"); self.callers[j].add(i)
            for t in ft["tails"]:
                j = self.idx[t]; self.callees[i].setdefault(j, "tail"); self.callers[j].add(i)
        self.ncalls = sum(len(ft["calls"]) + len(ft["tails"]) for ft in self.feat)

    def _load_imports(self):
        self.imp_nid = {}                                # nid -> dict(name, lib, status, why, handler, stub)
        self.imp_stub = {}                               # stub address -> nid
        for p in expand(self.cfg, self.cfg["imports_json"]):
            try:
                rows = read_json(p)
                rows = rows.get("imports", rows) if isinstance(rows, dict) else rows
                for r in rows:
                    nid = int(str(r.get("nid")), 0)
                    d = self.imp_nid.setdefault(nid, {"nid": nid})
                    d.setdefault("lib", r.get("module") or r.get("lib") or "")
                    if r.get("name") or r.get("func"):
                        d.setdefault("name", r.get("name") or r.get("func"))
                    if r.get("stub"):
                        d["stub"] = int(str(r["stub"]), 0); self.imp_stub[d["stub"]] = nid
                self.src_imports = p
            except Exception as e:
                self.warnings.append(f"could not read imports {p}: {e}")
        for p in expand(self.cfg, self.cfg["autolink_reports"]):
            try:
                if p.lower().endswith(".csv"):
                    rows = list(csv.DictReader(io.StringIO(read_text(p, "utf-8-sig"))))
                else:
                    rows = read_json(p)
                for r in rows:
                    nid = int(str(r.get("nid_hex") or r.get("nid")), 0)
                    d = self.imp_nid.setdefault(nid, {"nid": nid})
                    if r.get("name"):
                        d["name"] = r["name"]
                    d["lib"] = r.get("lib") or d.get("lib", "")
                    d["status"] = r.get("status", ""); d["why"] = r.get("why", ""); d["handler"] = r.get("handler", "")
                    d["report"] = os.path.basename(p)
                    if r.get("stub_addr"):
                        d["stub"] = int(str(r["stub_addr"]), 0); self.imp_stub[d["stub"]] = nid
                break                                    # the first report found wins (they are copies of one run)
            except Exception as e:
                self.warnings.append(f"could not read nid-autolink report {p}: {e}")
        for p in expand(self.cfg, self.cfg["stubhit_tsv"]):
            try:
                for l in read_text(p, "latin1").splitlines():
                    q = l.rstrip("\n").split("\t")
                    if len(q) > 3 and q[0].startswith("0x"):
                        nid = int(q[0], 16)
                        d = self.imp_nid.setdefault(nid, {"nid": nid})
                        d["rt_handler"], d["rt_kind"], d["rt_calls"] = q[1], q[2], int(q[3]) if q[3].isdigit() else 0
            except Exception as e:
                self.warnings.append(f"could not read {p}: {e}")
        # nodes that are import stubs: from the lifted body (ps3_hle_call) or from the stub address tables
        self.node_nid = {}
        for i, a in enumerate(self.addrs):
            nid = self.feat[i].get("hle")
            if nid is None:
                nid = self.imp_stub.get(a)
            if nid is not None:
                self.node_nid[i] = nid

    def _load_syscall_names(self):
        self.sysnames = dict(SYSCALLS)
        for p in expand(self.cfg, self.cfg["syscall_header"]):
            try:
                for m in re.finditer(r"#define\s+SYS_(\w+)\s+(\d+)\b", read_text(p, "latin1")):
                    self.sysnames.setdefault(int(m.group(2)), "sys_" + m.group(1).lower())
            except OSError:
                pass

    # ---- evidence -------------------------------------------------------------------------------------------------
    def _load_evidence(self, c):
        cap = self.cfg.get("max_evidence_per_func", 12)
        self.evidence = collections.defaultdict(list)     # i -> [{kind, file, line, text}]
        self.hang = {}                                    # i -> (kind 'spin'|'stuck'|'blocked'|'tag', file, line, text)
        self.seen = {}                                    # i -> (pct, file)
        self.tags = collections.defaultdict(list)         # i -> [(TAG, file, line)]
        self.tag_names = {}                               # i -> (name, file, line)
        self.region_area = {}
        maxb = self.cfg.get("max_file_mb", 64) * 1 << 20
        rx_f = re.compile(r"\bfunc_([0-9A-Fa-f]{8})\b")
        rx_a = re.compile(r"\b0x([0-9A-Fa-f]{6,8})\b")
        rx_tag = re.compile(r"\[(RED|BROKEN|HANG|STUB|GREEN|VERIFIED|YELLOW)\]", re.I)
        rx_name = re.compile(r"\[NAME[:=]\s*([A-Za-z_][A-Za-z0-9_]*)\]", re.I)
        rx_hangword = re.compile(r"\b(spin|spins|spinning|stuck|deadlock\w*|hang|hangs|hung|freez\w*|frozen|infinite loop|never returns)\b", re.I)
        rx_fixed = re.compile(r"\b(fixed|solved|resolved|no longer|not the cause|ruled out|REJECTED)\b", re.I)
        funcs_known = self.idx

        def add(i, kind, f, ln, text):
            lst = self.evidence[i]
            if len(lst) < cap:
                lst.append({"kind": kind, "file": os.path.relpath(f, self.cfg["root"]) if f.startswith(self.cfg["root"]) else f,
                            "line": ln, "text": text.strip()[:300]})

        def funcs_in(line, addresses=True):
            out = [int(m.group(1), 16) for m in rx_f.finditer(line)]
            if addresses:
                out += [int(m.group(1), 16) for m in rx_a.finditer(line)]
            return [funcs_known[a] for a in dict.fromkeys(out) if a in funcs_known]

        # hang reports: saud.hangdump blocks, hangreport.py, or any line naming a function next to a hang word
        for p in expand(self.cfg, self.cfg["hang_reports"]):
            if os.path.getsize(p) > maxb:
                self.warnings.append(f"skipped big hang file {p}"); continue
            state = ""
            for n, l in enumerate(read_text(p).splitlines(), 1):
                s = l.strip()
                if s.startswith("== guest thread"):
                    state = s.split("):", 1)[-1].strip() if "):" in s else s
                    m = re.search(r"SPINNING in (?:\w*?)func_([0-9A-Fa-f]{8})", s)
                    if m and int(m.group(1), 16) in funcs_known:
                        i = funcs_known[int(m.group(1), 16)]
                        self.hang.setdefault(i, ("spin", p, n, s)); add(i, "hang", p, n, s)
                    continue
                if s.startswith("guest call chain") and state:
                    chain = funcs_in(s.split(":", 1)[-1], addresses=False)
                    if chain:
                        inner = chain[0]
                        if "STUCK" in state:
                            self.hang.setdefault(inner, ("stuck", p, n, f"{state} | {s}"))
                        elif "BLOCKED" in state:
                            self.hang.setdefault(inner, ("blocked", p, n, f"{state} | {s}"))
                        for i in chain:
                            add(i, "hang-stack", p, n, f"{state} | {s}")
                    continue
                if s.startswith("== "):
                    state = ""
                fl = funcs_in(s, addresses=False)
                if not fl:
                    continue
                if rx_hangword.search(s) and not rx_fixed.search(s):
                    for i in fl[:1]:
                        self.hang.setdefault(i, ("spin" if re.search(r"spin", s, re.I) else "stuck", p, n, s))
                for i in fl:
                    add(i, "hang", p, n, s)
        # profiles (sf_sampler / sf_crowd_profile): "  12.3%  func_XXXXXXXX" -> seen running
        rx_prof = re.compile(r"^\s*(\d+(?:\.\d+)?)%\s+\S*?func_([0-9A-Fa-f]{8})")
        for p in expand(self.cfg, self.cfg["profiles"]):
            if os.path.getsize(p) > maxb:
                continue
            for n, l in enumerate(read_text(p).splitlines(), 1):
                m = rx_prof.match(l)
                if m and int(m.group(2), 16) in funcs_known:
                    i = funcs_known[int(m.group(2), 16)]; pct = float(m.group(1))
                    if pct > self.seen.get(i, (0, ""))[0]:
                        self.seen[i] = (pct, os.path.basename(p))
        # docs / journals: context lines, [TAG]s and [NAME:x]
        for p in expand(self.cfg, self.cfg["docs"]):
            try:
                if os.path.getsize(p) > maxb:
                    continue
                for n, l in enumerate(read_text(p).splitlines(), 1):
                    if "func_" not in l and "0x" not in l:
                        continue
                    fl = funcs_in(l)
                    if not fl:
                        continue
                    for m in rx_tag.finditer(l):
                        for i in fl:
                            self.tags[i].append((m.group(1).upper(), p, n))
                    m = rx_name.search(l)
                    if m and len(fl) == 1:
                        self.tag_names[fl[0]] = (m.group(1), p, n)
                    for i in fl:
                        add(i, "doc", p, n, l)
            except OSError as e:
                self.warnings.append(f"could not read {p}: {e}")
        # regions from the config: address ranges with a known area (e.g. the save/load module)
        for r in self.cfg.get("regions") or []:
            try:
                lo, hi = int(str(r["from"]), 0), int(str(r["to"]), 0)
            except (KeyError, ValueError):
                continue
            for i in range(bisect.bisect_left(self.addrs, lo), bisect.bisect_right(self.addrs, hi)):
                self.region_area[i] = (r.get("area") or "region", r.get("source", "fcg_config.json regions"))

    # ---- names, colours, explanations ------------------------------------------------------------------------------
    def _imports_called(self, i):
        out = []
        for j in self.callees[i]:
            nid = self.node_nid.get(j)
            if nid is not None:
                d = self.imp_nid.get(nid, {})
                out.append((j, d.get("name") or f"nid_{nid:08X}", d.get("lib", "")))
        return out

    def _own_area(self, i):
        """(area, source, verb) from things this function itself touches."""
        if i in self.region_area:
            a, src = self.region_area[i]
            return a, f"address range ({src})", ""
        imps = self._imports_called(i)
        if imps:
            cnt = collections.Counter(); verbs = []
            for j, name, lib in imps:
                a = area_of_import(name, lib)
                if a:
                    cnt[a] += 1; v = verb_of_import(name)
                    if v and v not in verbs:
                        verbs.append(v)
            if cnt:
                area = cnt.most_common(1)[0][0]
                verbs.sort(key=lambda v: VERB_RANK.index(v) if v in VERB_RANK else 99)
                return area, "firmware calls", "_".join(verbs[:2])
        scs = [self.sysnames.get(n, "") for n in self.feat[i]["sc"] if n >= 0]
        scs = [s for s in scs if s]
        if scs:
            cnt = collections.Counter(a for a in (area_of_syscall(s) for s in scs) if a)
            if cnt:
                area = cnt.most_common(1)[0][0]
                verbs = []
                for s in scs:
                    if area_of_syscall(s) == area:
                        v = verb_of_syscall(s)
                        if v not in verbs:
                            verbs.append(v)
                return area, "system calls", "_".join(verbs[:2])
        for s in self.toc.get(self.addrs[i], []):
            for rx, area in STR_AREA:
                if rx.search(s):
                    return area, f"string '{s[:40]}'", ""
        return None, "", ""

    def _shape(self, i):
        ft, nl = self.feat[i], self.info[i][2]
        ncallee = len(self.callees[i])
        if ft.get("external"):
            return "ext"
        if ft["empty"]:
            return "nop"
        if ft["const_ret"] is not None:
            v = ft["const_ret"]
            return f"ret{v}" if v >= 0 else f"retm{-v}"
        if ft["indirect"] >= 3 or ncallee >= 25:
            return "dispatch"
        if not ncallee and ft["fp"] + ft["vec"] >= 12 and ft["fp"] + ft["vec"] >= 0.15 * max(nl, 1):
            return "vecmath" if ft["vec"] > ft["fp"] else "math"
        if not ncallee and ft["loops"]:
            return "loop"
        if not ncallee:
            return "leaf"
        if nl >= 2000:
            return "big"
        return "sub"

    def _derive_all(self):
        n = len(self.addrs)
        self.name = [""] * n; self.name_src = [""] * n; self.exact = [False] * n
        self.area = [None] * n; self.area_src = [""] * n; self.verb = [""] * n
        self.status = [YELLOW] * n; self.reasons = [[] for _ in range(n)]; self.status_src = [""] * n
        self.auto = [None] * n; self.suspect = [False] * n
        for i in range(n):
            self.area[i], self.area_src[i], self.verb[i] = self._own_area(i)
        own = list(self.area)
        for _ in range(2):                                # areas flow up from callees (two levels), marked low-confidence
            new = list(self.area)
            for i in range(n):
                if self.area[i] is None and self.callees[i]:
                    cnt = collections.Counter(self.area[j] for j in self.callees[i] if self.area[j])
                    if cnt:
                        a, k = cnt.most_common(1)[0]
                        if k * 2 >= sum(cnt.values()):
                            new[i] = a; self.area_src[i] = f"its callees ({k} of {sum(cnt.values())} touch {a})"
            self.area = new
        self.own_area = own
        for i in range(n):
            self._name(i)
        for i in range(n):                                # wrapper names need the callee's final name
            self._wrapper_name(i)
        for i in range(n):
            self._classify(i)

    def _name(self, i):
        a = self.addrs[i]; u = self.user.get(a, {})
        nid = self.node_nid.get(i)
        auto_name, auto_src, exact = "", "", False
        if nid is not None:
            d = self.imp_nid.get(nid, {})
            if d.get("name"):
                auto_name, auto_src, exact = d["name"], f"firmware import NID 0x{nid:08X} ({d.get('lib') or 'library ?'})", True
            else:
                auto_name, auto_src = f"import_{nid:08X}", f"firmware import NID 0x{nid:08X}, name not in any report"
        elif i in self.tag_names:
            nm, p, ln = self.tag_names[i]
            auto_name, auto_src = nm, f"[NAME:] tag in {os.path.basename(p)}:{ln}"
            exact = any(t in ("GREEN", "VERIFIED") for t, _, _ in self.tags.get(i, []))
        else:
            for nt in reversed(self.notes.get(a, [])):
                m = re.match(r"\s*name\s*[:=]\s*([A-Za-z_][A-Za-z0-9_]*)", nt["text"])
                if m:
                    auto_name, auto_src, exact = m.group(1), f"note ({'VERIFIED' if nt['verified'] else 'ASSUMED'}, {nt['ts']})", nt["verified"]
                    break
        if not auto_name:
            shape = self._shape(i)
            area, verb = self.area[i], self.verb[i]
            parts = []
            if area:
                parts.append(area)
            if verb:
                parts.append(verb)
            elif shape not in ("sub",) or not area:
                parts.append(shape)
            if not verb and area and shape == "sub":
                tok = next((string_token(s) for s in self.toc.get(a, []) if string_token(s)), "")
                if tok:
                    parts.append(slug(tok).lower())
            if not area and shape in ("sub", "leaf", "big", "loop"):
                tok = next((string_token(s) for s in self.toc.get(a, []) if string_token(s)), "")
                if tok:
                    parts = ["str", slug(tok).lower()]
            auto_name = "_".join(parts) + "_" + short(a)
            bits = []
            if area:
                bits.append(f"area '{area}' from {self.area_src[i]}")
            if shape not in ("sub",):
                bits.append(f"shape '{shape}' from the lifted body")
            if not bits:
                bits.append("no hint yet (no firmware calls, syscalls, strings or tags)")
            auto_src = "guessed: " + "; ".join(bits)
        self.auto[i] = {"name": auto_name, "name_src": auto_src}
        if u.get("name"):
            self.name[i], self.name_src[i], self.exact[i] = u["name"], f"you ({u.get('ts', '')})", True
        else:
            self.name[i], self.name_src[i], self.exact[i] = auto_name, auto_src, exact

    def _wrapper_name(self, i):
        a = self.addrs[i]
        if self.user.get(a, {}).get("name") or self.exact[i] or i in self.node_nid or i in self.tag_names:
            return
        ft = self.feat[i]
        if len(self.callees[i]) == 1 and len(ft["calls"]) + len(ft["tails"]) <= 2 and self.info[i][2] <= 40 and not ft["indirect"]:
            j = next(iter(self.callees[i]))
            if self.exact[j] and j != i:
                base = re.sub(r"_[0-9A-F]{4,8}$", "", self.name[j])
                self.name[i] = f"wrap_{base}_{short(a)}"
                self.name_src[i] = f"guessed: thin wrapper, its only call is {self.name[j]} (exact name)"
                self.auto[i] = {"name": self.name[i], "name_src": self.name_src[i]}

    def _classify(self, i):
        a = self.addrs[i]; ft = self.feat[i]; u = self.user.get(a, {})
        red, green = [], []
        nid = self.node_nid.get(i)
        data = []                                                                       # [hub] red-data reasons
        if ft.get("ntodo"):
            ex = ", ".join(ft["todo"][:3])
            nreal = ft.get("todo_real", ft["ntodo"])
            if nreal:
                red.append(f"red-real: the lifter left {nreal} real instruction(s) untranslated (/* TODO: {ex} */): they are skipped at run time")
            else:
                data.append(f"Data, harmless: all {ft['ntodo']} untranslated word(s) look like data, not code (/* TODO: {ex} */)")
                data += ft.get("todo_ex", [])[:3]
        if ft.get("undecoded"):
            red.append(f"{ft['undecoded']} branch(es) into a region the lifter could not decode")
        if nid is not None:
            d = self.imp_nid.get(nid, {}); st = d.get("status", ""); nm = d.get("name") or f"NID 0x{nid:08X}"
            if st in ("stub", "missing", "partial"):
                red.append(f"firmware import {nm}: HLE handler is '{st}' in {d.get('report', 'the nid-autolink report')}"
                           + (f" ({d['why']})" if d.get("why") else ""))
            elif d.get("rt_calls") and d.get("rt_kind") and d.get("rt_kind") != "handler":
                red.append(f"firmware import {nm}: called {d['rt_calls']} times in the last run but the runtime has no real "
                           f"handler (stubhit_table: {d.get('rt_kind')})")
            elif st == "linked" or d.get("rt_kind") == "handler":
                green.append(f"exact firmware name; HLE handler has real code ({'nid-autolink: linked' if st == 'linked' else 'runtime handler table'})")
        h = self.hang.get(i)
        if h:
            kind, p, ln, text = h
            where = f"{os.path.basename(p)}:{ln}"
            if kind in ("spin", "stuck"):
                red.append(f"hang: a thread is {'SPINNING' if kind == 'spin' else 'STUCK'} in this function ({where})")
            elif kind == "blocked":
                if self.cfg.get("hang_blocked_is_red"):
                    red.append(f"hang: a thread is BLOCKED in this function ({where})")
                else:
                    self.suspect[i] = True
        for tag, p, ln in self.tags.get(i, []):
            where = f"{os.path.basename(p)}:{ln}"
            if tag in ("RED", "BROKEN", "HANG", "STUB"):
                red.append(f"tagged [{tag}] in {where}")
            elif tag in ("GREEN", "VERIFIED"):
                green.append(f"tagged [{tag}] in {where}")
        vnotes = [n for n in self.notes.get(a, []) if n["verified"]]
        if vnotes:
            green.append(f"VERIFIED note in sf_explorer ({vnotes[-1]['ts']}): {vnotes[-1]['text'][:80]}")
        if u.get("name"):
            green.append(f"named by you: {u['name']}")
        kb = getattr(self, "kb_green", {}).get(a)          # [SAUD Function Intelligence] role + dynamic/test evidence
        if kb:
            green.append(kb["why"])
        if red:
            st, src = RED, "auto"
        elif data:
            st, src = DATA, "auto"
        elif green:
            st, src = GREEN, "auto"
        else:
            st, src = YELLOW, "auto"
        reasons = red if st == RED else (green if st == GREEN else (data if st == DATA else []))
        if st == YELLOW:
            if ft.get("external"):
                reasons = ["called, but no lifted body for this address was found in the sources"]
            elif nid is not None:
                stt = self.imp_nid.get(nid, {}).get("status")
                reasons = [f"exact firmware name; HLE handler status is '{stt}'" if stt else
                           "exact firmware name, but no report says whether its HLE handler is real"]
            else:
                reasons = [f"no red evidence; name {self.name_src[i].split(':')[0] if self.name_src[i].startswith('guessed') else 'not verified'}"]
        auto = {"status": STATUS_NAME[st], "reasons": reasons}
        self.auto[i].update(auto)
        if u.get("status") in STATUS_OF:
            st, src = STATUS_OF[u["status"]], "you"
            reasons = [f"set by you ({u.get('ts', '')})"] + ([f"auto would say {auto['status']}: " + "; ".join(auto["reasons"])]
                                                            if auto["status"] != u["status"] else [])
        self.status[i], self.status_src[i], self.reasons[i] = st, src, reasons

    def explanation(self, i):
        a = self.addrs[i]; ft = self.feat[i]
        u = self.user.get(a, {})
        if u.get("explanation"):
            return u["explanation"]
        s = []
        nid = self.node_nid.get(i)
        imps = self._imports_called(i)
        if nid is not None:
            d = self.imp_nid.get(nid, {}); st = d.get("status", "")
            s.append(f"Firmware import stub for {d.get('name') or 'NID 0x%08X' % nid} ({d.get('lib') or 'unknown library'}): "
                     f"the game calls it and the port answers with its HLE handler"
                     + (f" {d['handler']}" if d.get("handler") else "") + ".")
            s.append({"linked": "That handler has real code.", "stub": "That handler only logs, zero-fills or returns a constant.",
                      "missing": "No handler is registered, so the call silently fakes CELL_OK.",
                      "partial": "That handler has real code but is marked TODO / partial.",
                      "conditional": "That handler is only registered under an env var or #if."}.get(st, "Its handler status is not in the reports."))
        elif ft.get("external"):
            s.append("Called address with no lifted body in the sources: not lifted, or an import stub the scan did not see.")
        elif ft["empty"]:
            s.append("Does nothing: it returns at once (an empty function in the original game).")
        elif ft["const_ret"] is not None:
            s.append(f"Only returns the constant {ft['const_ret']} (a stub-like function in the original game, not a port bug by itself).")
        elif self.name[i].startswith("wrap_"):
            j = next(iter(self.callees[i]))
            s.append(f"Thin wrapper: its only call is {self.name[j]}.")
        else:
            area = self.area[i]
            if imps:
                names = sorted({nm for _, nm, _ in imps})
                s.append(f"Works with {AREA_DESC.get(area, area or 'the firmware')}: calls {', '.join(names[:4])}"
                         + (f" and {len(names) - 4} more firmware functions" if len(names) > 4 else "") + ".")
            elif ft["sc"]:
                scs = sorted({self.sysnames.get(x, f"syscall {x}") for x in ft["sc"] if x >= 0})
                s.append(f"Makes system calls directly: {', '.join(scs[:4])}.")
            elif area and self.own_area[i]:
                s.append(f"Looks related to {AREA_DESC.get(area, area)}: hint from {self.area_src[i]}.")
            elif area:
                s.append(f"Probably part of {AREA_DESC.get(area, area)}: {self.area_src[i]}.")
            shape = self._shape(i)
            if shape in ("math", "vecmath"):
                s.append(f"Leaf with {ft['fp']} floating-point and {ft['vec']} vector register uses: most likely math.")
            elif shape == "dispatch":
                s.append(f"Dispatcher: {ft['indirect']} call(s) through function pointers and {len(self.callees[i])} direct callees.")
            elif shape == "loop":
                s.append("Leaf with a loop (no calls): a copy / search / fill style helper.")
            elif shape == "leaf" and not s:
                s.append(f"Leaf function ({self.info[i][2]} lines, no calls).")
            elif not s:
                s.append(f"Calls {len(self.callees[i])} other function(s); no firmware call, syscall or string tells its purpose yet.")
        strs = [x for x in self.toc.get(a, []) if x.strip()][:2]
        if strs:
            s.append("Uses the string(s) " + ", ".join(repr(x[:40]) for x in strs) + ".")
        nc = len(self.callers[i])
        if not ft.get("external") and nid is None:
            if nc == 0:
                s.append("No direct caller: reached through a function pointer (vtable, callback or thread entry).")
            elif nc >= 20:
                s.append(f"Called from {nc} places: a shared helper.")
        nts = self.notes.get(a)
        if nts:
            s.append(f"Note ({'VERIFIED' if nts[-1]['verified'] else 'ASSUMED'}, {nts[-1]['ts']}): {nts[-1]['text'][:160]}")
        if self.status[i] == RED and self.status_src[i] == "auto":
            s.append("RED because " + self.reasons[i][0] + ".")
        if self.suspect[i]:
            s.append("A hang report shows a thread blocked inside it (hang suspect).")
        return " ".join(s)

    # ---- layout ----------------------------------------------------------------------------------------------------
    def _layout(self, c):
        """Address order along a Hilbert curve: code of one module (contiguous addresses) lands in one blob."""
        n = len(self.addrs)
        k = 1
        while k * k < max(n, 1):
            k *= 2
        self.side = k
        self.xy = [hilbert_d2xy(k, d) for d in range(n)]
        self.graph_hash = hashlib.sha1(("%d:" % n + ",".join(map(str, self.addrs[:5000:7]))).encode()).hexdigest()[:16]
        row = c.execute("select v from fcg_meta where k=?", ("layout:" + self.graph_hash,)).fetchone()
        self.saved_layout = json.loads(row[0]) if row else None

    def save_layout(self, xy):
        with self.lock:
            c = self.db()
            c.execute("insert or replace into fcg_meta values(?,?)", ("layout:" + self.graph_hash, json.dumps(xy)))
            c.commit(); c.close()
            self.saved_layout = xy

    # ---- queries ---------------------------------------------------------------------------------------------------
    def counts(self):
        cnt = collections.Counter(self.status)
        lifted = sum(1 for f in self.feat if not f.get("external"))
        return {"green": cnt[GREEN], "yellow": cnt[YELLOW], "red": cnt[RED], "data": cnt[DATA], "red_real": cnt[RED], "red_data": cnt[DATA],
                "total": len(self.addrs), "lifted": lifted,
                "links": sum(len(x) for x in self.callees), "imports": len(self.node_nid)}

    def map_json(self):
        with self.lock:
            areas = sorted({a for a in self.area if a})
            aidx = {a: k + 1 for k, a in enumerate(areas)}
            nodes = []
            for i, a in enumerate(self.addrs):
                ft = self.feat[i]
                kind = 3 if ft.get("external") else (2 if i in self.node_nid else (1 if not self.callers[i] else 0))
                flags = (1 if self.suspect[i] else 0) | (2 if self.exact[i] else 0) | (4 if i in self.seen else 0) \
                    | (8 if self.user.get(a) else 0) | (16 if self.own_area[i] else 0)
                x, y = self.xy[i]
                nodes.append([a, self.name[i], self.status[i], kind, self.info[i][2], x, y, flags, aidx.get(self.area[i], 0)])
            edges = []
            for i, d in enumerate(self.callees):
                for j in d:
                    edges += (i, j)
            return {"version": VERSION, "nodes": nodes, "edges": edges, "areas": [""] + areas, "side": self.side,
                    "counts": self.counts(), "warnings": self.warnings, "graph_hash": self.graph_hash,
                    "saved_layout": self.saved_layout, "built": time.strftime("%Y-%m-%d %H:%M"),
                    "build_secs": round(getattr(self, "build_secs", 0), 1), "paths": self.paths()}

    def paths(self):
        return {"index_db": self.cfg["index_db"], "sources": self.cfg["sources"], "root": self.cfg["root"],
                "config": self.cfg.get("_config_path") or "(defaults)"}

    def find(self, addr):
        if isinstance(addr, str):
            addr = int(addr.replace("func_", "0x") if addr.startswith("func_") else addr, 0)
        i = self.idx.get(addr)
        if i is None:
            j = bisect.bisect_right(self.addrs, addr) - 1
            if j >= 0 and not self.feat[j].get("external") and addr < self.addrs[j] + 4 * max(self.info[j][2], 1) * 2:
                i = j
        return i

    def detail(self, i):
        with self.lock:
            a = self.addrs[i]; ft = self.feat[i]
            nid = self.node_nid.get(i)
            def brief(j, how=None):
                d = {"a": self.addrs[j], "n": self.name[j], "s": self.status[j]}
                if how:
                    d["how"] = how
                return d
            callers = sorted((brief(j) for j in self.callers[i]), key=lambda d: (-RANK.get(d["s"], 0), d["n"]))
            callees = sorted((brief(j, how) for j, how in self.callees[i].items()), key=lambda d: (-RANK.get(d["s"], 0), d["n"]))
            imp = None
            if nid is not None:
                d = self.imp_nid.get(nid, {})
                imp = {k: d.get(k) for k in ("name", "lib", "status", "why", "handler", "report", "rt_calls", "rt_kind")}
                imp["nid"] = "0x%08X" % nid
            return {
                "addr": a, "hex": hx(a), "func": "func_%08X" % a, "name": self.name[i], "name_src": self.name_src[i],
                "exact": self.exact[i], "status": STATUS_NAME[self.status[i]], "status_src": self.status_src[i],
                "reasons": self.reasons[i], "explanation": self.explanation(i), "area": self.area[i] or "",
                "area_src": self.area_src[i], "file": self.info[i][0], "line": self.info[i][1], "nlines": self.info[i][2],
                "callers": callers, "callees": callees, "red_callees": [c for c in callees if c["s"] == RED],
                "strings": self.toc.get(a, [])[:12], "import": imp,
                "imports_called": sorted({nm for _, nm, _ in self._imports_called(i)}),
                "syscalls": sorted({self.sysnames.get(x, f"syscall {x}") for x in ft["sc"] if x >= 0}),
                "todo": ft["todo"], "ntodo": ft["ntodo"], "undecoded": ft["undecoded"],
                "todo_data": ft.get("todo_data", 0), "todo_real": ft.get("todo_real", ft["ntodo"]), "todo_ex": ft.get("todo_ex", []),
                "features": {k: ft[k] for k in ("fp", "vec", "loops", "indirect", "mem")},
                "shape": self._shape(i), "external": bool(ft.get("external")),
                "evidence": self.evidence.get(i, []), "notes": self.notes.get(a, []), "user": self.user.get(a, {}),
                "seen": {"pct": self.seen[i][0], "file": self.seen[i][1]} if i in self.seen else None,
                "suspect": self.suspect[i], "auto": self.auto[i], "has_code": bool(self.info[i][0]),
            }

    def code(self, i, limit=800):
        fname, line, nl = self.info[i]
        if not fname:
            return ""
        p = os.path.join(self.cfg["sources"], fname)
        if not os.path.exists(p):
            return f"(source file not found: {p})"
        out = []
        with open(p, encoding="latin1") as f:
            for k, l in enumerate(f, 1):
                if k >= line:
                    out.append(l.rstrip("\n"))
                    if len(out) >= min(nl, limit):
                        break
        if nl > limit:
            out.append(f"... ({nl - limit} more lines in {fname})")
        return "\n".join(out)

    # ---- edits (saved in index.db) ---------------------------------------------------------------------------------
    def save_user(self, i, name=None, status=None, explanation=None, note=None, verified=False):
        a = self.addrs[i]
        ts = time.strftime("%Y-%m-%d %H:%M")
        with self.lock:
            u = dict(self.user.get(a, {"name": "", "status": "", "explanation": ""}))
            if name is not None:
                name = name.strip()
                if name and not re.match(r"^[A-Za-z_][A-Za-z0-9_:.@-]{0,80}$", name):
                    raise ValueError("a name must start with a letter or _ and use letters, digits or _ (max 80)")
                u["name"] = name
            if status is not None:
                if status not in ("", "auto", "green", "yellow", "red"):
                    raise ValueError("status must be auto, green, yellow or red")
                u["status"] = "" if status == "auto" else status
            if explanation is not None:
                u["explanation"] = explanation.strip()[:2000]
            u["ts"] = ts
            c = self.db()
            if u["name"] or u["status"] or u["explanation"]:
                c.execute("insert or replace into fcg_user values(?,?,?,?,?)", (a, u["name"], u["status"], u["explanation"], ts))
                self.user[a] = u
            else:
                c.execute("delete from fcg_user where addr=?", (a,)); self.user.pop(a, None)
            if note and note.strip():
                c.execute("insert into notes values(?,?,?,?)", (a, note.strip()[:4000], 1 if verified else 0, ts))
                self.notes[a].append({"text": note.strip()[:4000], "verified": bool(verified), "ts": ts})
            c.commit(); c.close()
            touched = [i] + sorted(self.callers[i])
            for j in touched:
                self._name(j)
            for j in touched:
                self._wrapper_name(j)
            for j in touched:
                self._classify(j)
            return touched



def read_text(p, enc="utf-8"):
    """Whole file as text; closes the handle (bad bytes replaced)."""
    with open(p, encoding=enc, errors="replace", newline="") as f:
        return f.read()


def read_json(p):
    with open(p, encoding="utf-8-sig") as f:
        return json.load(f)

def hilbert_d2xy(n, d):
    x = y = 0
    s, t = 1, d
    while s < n:
        rx = 1 & (t // 2)
        ry = 1 & (t ^ rx)
        if ry == 0:
            if rx == 1:
                x, y = s - 1 - x, s - 1 - y
            x, y = y, x
        x += s * rx; y += s * ry
        t //= 4; s *= 2
    return x, y


# ------------------------------------------------------------------------------------------------------------------
# command line
# ------------------------------------------------------------------------------------------------------------------
def print_detail(d):
    print(f"{d['name']}  ({d['func']})  [{d['status'].upper()}]")
    print(f"  name: {d['name_src']}")
    for r in d["reasons"]:
        print(f"  why {d['status']}: {r}")
    print(f"  {d['explanation']}")
    if d["file"]:
        print(f"  where: {d['file']}:{d['line']}  ({d['nlines']} lines)")
    print("  callers: " + (", ".join(f"{c['n']}" for c in d["callers"][:20]) or "-"))
    print("  callees: " + (", ".join(f"{c['n']}{' (tail)' if c.get('how') == 'tail' else ''}" for c in d["callees"][:20]) or "-"))
    for e in d["evidence"][:6]:
        print(f"  evidence [{e['kind']}] {e['file']}:{e['line']}: {e['text'][:140]}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["build", "func", "stats", "export"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--config")
    a = ap.parse_args(argv)
    fm = FunctionMap(load_config(a.config)).build()
    for w in fm.warnings:
        print("note:", w)
    cnt = fm.counts()
    if a.cmd in ("build", "stats"):
        print(f"{cnt['total']} functions ({cnt['lifted']} lifted, {cnt['imports']} import stubs), {cnt['links']} links  "
              f"| GREEN {cnt['green']}  YELLOW {cnt['yellow']}  RED(real) {cnt['red']}  DATA(harmless) {cnt['data']}  ({fm.build_secs:.1f} s)")
    if a.cmd == "stats":
        why = collections.Counter(re.sub(r"\(.*", "", r)[:70].strip() for i in range(len(fm.addrs)) if fm.status[i] == RED
                                  for r in fm.reasons[i][:1])
        for r, k in why.most_common(12):
            print(f"  {k:6d}  {r}")
    elif a.cmd == "func":
        i = fm.find(a.arg or "")
        if i is None:
            return print("no function at", a.arg)
        print_detail(fm.detail(i))
    elif a.cmd == "export":
        out = a.arg or "fcg_map.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(fm.map_json(), f)
        print("wrote", out)


if __name__ == "__main__":
    main()
