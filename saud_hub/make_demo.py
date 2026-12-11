# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""make_demo.py -- writes a SYNTHETIC workspace for the First Connection Game (no game code, no game data).

  python make_demo.py [OUT_DIR]          default: ./demo

It invents a small "game" in the exact text shape ps3recomp's lifter writes (func_XXXXXXXX bodies, direct calls,
tail calls through g_trampoline_fn, ps3_indirect_call, lv2_syscall with r11, loc_ labels, /* TODO: */ no-ops, import
stubs with ps3_hle_call), plus the evidence files the app reads: an sf_explorer index.db (TOC strings + notes), a
nid-autolink report, a hang report in saud.hangdump format, a sampler profile and a journal with [TAG]s.
Addresses and bodies are made up; the firmware NIDs and names are the public ones from the nid-autolink report.
"""
import json, os, random, sqlite3, sys

# (nid, library, name, status in the nid-autolink report, why)
FIRMWARE = [
    (0x718BF5F8, "sys_fs", "cellFsOpen", "linked", ""), (0x4D5FF8E2, "sys_fs", "cellFsRead", "linked", ""),
    (0x2CB51F0D, "sys_fs", "cellFsClose", "linked", ""), (0x7DE6DCED, "sys_fs", "cellFsStat", "linked", ""),
    (0xA397D042, "sys_fs", "cellFsLseek", "linked", ""), (0xCD7BC431, "cellAudio", "cellAudioPortOpen", "linked", ""),
    (0x89BE28F2, "cellAudio", "cellAudioPortStart", "linked", ""), (0x8EB0E65F, "cellAtrac", "cellAtracDecode", "linked", ""),
    (0xBE07F05E, "cellAtrac", "cellAtracGetSecondBufferInfo", "stub", "body only logs/zero-fills/returns a constant"),
    (0x99EFE171, "cellAtrac", "cellAtracIsSecondBufferNeeded", "stub", "body only logs/zero-fills/returns a constant"),
    (0xC044FAB1, "cellSail", "cellSailDescriptorOpen", "missing", "no registration found; unresolved path fakes CELL_OK"),
    (0x23654375, "cellSail", "cellSailPlayerInitialize2", "partial", "real code but labelled TODO/stub/unimplemented"),
    (0xFBD5C856, "cellSysutil", "cellSaveDataAutoLoad2", "linked", ""), (0x8B72CDA1, "sys_io", "cellPadGetData", "linked", ""),
    (0x1CF98800, "sys_io", "cellPadInit", "linked", ""),
    (0xFF0A21B7, "sys_io", "cellKbRead", "stub", "body only logs/zero-fills/returns a constant"),
    (0x7603D3DB, "cellSysutil", "cellMsgDialogOpen2", "linked", ""), (0xE315A0B2, "cellGcmSys", "cellGcmGetConfiguration", "linked", ""),
    (0x189A74DA, "cellSysutil", "cellSysutilCheckCallback", "linked", ""), (0xACFC8DBC, "cellSpurs", "cellSpursInitialize", "linked", ""),
    (0x1573DC3F, "sysPrxForUser", "sys_lwmutex_lock", "linked", ""), (0x1BC200F4, "sysPrxForUser", "sys_lwmutex_unlock", "linked", ""),
    (0x24A1EA07, "sysPrxForUser", "sys_ppu_thread_create", "linked", ""), (0xF52639EA, "cellGame", "cellGameBootCheck", "linked", ""),
    (0xF0EC3CCC, "cellSysutil", "cellOskDialogSetLayoutMode", "stub", "body only logs/zero-fills/returns a constant"),
    (0x39567781, "sceNpTrophy", "sceNpTrophyInit", "linked", ""), (0x32267A31, "cellSysmodule", "cellSysmoduleLoadModule", "linked", ""),
]
STUB_BASE = 0x005CB000
# module: (base address, functions, firmware it uses, syscalls it makes, strings)
MODULES = [
    ("boot", 0x00010000, 24, ["cellSysmoduleLoadModule", "cellGameBootCheck", "sys_ppu_thread_create", "cellSpursInitialize", "sceNpTrophyInit"], [], ["/dev_hdd0/game/%s/USRDIR", "boot"]),
    ("fs", 0x00080000, 46, ["cellFsOpen", "cellFsRead", "cellFsClose", "cellFsStat", "cellFsLseek"], [], ["/dev_bdvd/PS3_GAME/USRDIR/%s.bin", "cache/%04d.dat", "LinkData.bin"]),
    ("audio", 0x00120000, 60, ["cellAudioPortOpen", "cellAudioPortStart", "cellAtracDecode", "cellAtracGetSecondBufferInfo", "cellAtracIsSecondBufferNeeded"], [97, 98], ["Voice.bin", "bgm_%02d.at3", "se_hit"]),
    ("movie", 0x00180000, 34, ["cellSailDescriptorOpen", "cellSailPlayerInitialize2"], [130], ["opening.pam", "movie/%s.pam"]),
    ("math", 0x00200000, 110, [], [], []),
    ("game", 0x00250000, 230, [], [], ["QuestInfoData", "stage%02d", "Chapter %d", "camera_follow", "motion_idle"]),
    ("sync", 0x00300000, 30, ["sys_lwmutex_lock", "sys_lwmutex_unlock"], [43, 92, 94, 107, 108, 141], []),
    ("ui", 0x00340000, 90, ["cellPadGetData", "cellPadInit", "cellKbRead", "cellMsgDialogOpen2", "cellOskDialogSetLayoutMode", "cellSysutilCheckCallback"], [], ["menu_main", "Press START", "cursor"]),
    ("save", 0x004A2000, 26, ["cellSaveDataAutoLoad2"], [], ["SAVEDATA", "save_%02d.sav"]),
    ("gfx", 0x00520000, 70, ["cellGcmGetConfiguration"], [], ["shader/%s.vpo", "tex_%04d.gtf"]),
]


def fn(addr):
    return "func_%08X" % addr


def body(rng, addr, calls, tails=(), sc=(), loops=0, fp=0, vec=0, todo=(), indirect=0, undecoded=False, filler=4):
    """One lifted function in ps3recomp's shape."""
    L = [f"void {fn(addr)}(ppu_context* ctx) {{", "    PPU_MM_SNAP"]
    pc = addr
    labels = []
    def nxt():
        nonlocal pc
        pc += 4
        return pc
    for k in range(filler):
        L.append(f"    ctx->gpr[{rng.randint(3, 12)}] = vm_read32(ctx->gpr[{rng.randint(1, 31)}] + {rng.randint(0, 64) * 4});"); nxt()
    for k in range(loops):
        lab = nxt(); labels.append(lab)
        L.append(f"loc_{lab:08X}:")
        L.append(f"    ctx->gpr[9] = ctx->gpr[9] + (int64_t)(1);"); nxt()
        L.append(f"    vm_write32(ctx->gpr[3] + ctx->gpr[9] * 4, (uint32_t)ctx->gpr[4]);"); nxt()
    for t in calls:
        L.append(f"    ctx->lr = 0x{nxt():08X}; {fn(t)}(ctx); DRAIN_TRAMPOLINE(ctx);")
    for n in sc:
        L.append(f"    ctx->gpr[11] = (int64_t)(int32_t)({n});"); nxt()
        L.append("    lv2_syscall(ctx);"); nxt()
    for k in range(fp):
        L.append(f"    ctx->fpr[{k % 32}] = ctx->fpr[{(k + 1) % 32}] * ctx->fpr[{(k + 2) % 32}] + ctx->fpr[{(k + 3) % 32}];"); nxt()
    for k in range(vec):
        L.append(f"    ctx->vr[{k % 32}] = vmx_vmaddfp(ctx->vr[{(k + 1) % 32}], ctx->vr[{(k + 2) % 32}], ctx->vr[{(k + 3) % 32}]);"); nxt()
    for t in todo:
        L.append(f"    /* TODO: {t} */;"); nxt()
    for k in range(indirect):
        L.append(f"    ctx->ctr = vm_read32(ctx->gpr[11] + {k * 4}); ctx->lr = 0x{nxt():08X}; ps3_indirect_call(ctx); DRAIN_TRAMPOLINE(ctx);")
    if undecoded:
        L.append(f"    loc_{nxt():08X}: ; /* branch into undecoded region */")
    for lab in labels:
        L.append(f"    if ((int32_t)ctx->gpr[9] < (int32_t)ctx->gpr[5]) goto loc_{lab:08X};"); nxt()
    if tails:
        L.append(f"    {{ g_trampoline_fn = (void(*)(void*)){fn(tails[0])}; return; }}")
    else:
        L.append("    return;")
    L.append("}")
    return L


def make(out):
    rng = random.Random(30471)
    rec = os.path.join(out, "recompiled"); os.makedirs(rec, exist_ok=True)
    stub_of = {}
    funcs = {}                                    # addr -> lines
    for k, (nid, lib, name, st, why) in enumerate(FIRMWARE):
        a = STUB_BASE + 0x20 * k; stub_of[name] = a
        funcs[a] = [f"void {fn(a)}(ppu_context* ctx) {{", "    PPU_MM_SNAP", f"    ps3_hle_call(0x{nid:08X}u, ctx); return;  /* import stub */", "}"]
    mods = {}
    for m, base, count, fw, scs, strs in MODULES:
        addrs, a = [], base
        for k in range(count):
            addrs.append(a); a += 4 * rng.randint(12, 160)
        mods[m] = addrs
    math_leaf = mods["math"]
    strings = {}                                  # addr -> [strings]
    special = {}
    for m, base, count, fw, scs, strs in MODULES:
        addrs = mods[m]
        for k, a in enumerate(addrs):
            calls, tails, sc, loops, fp, vec, todo, ind, und = [], [], [], 0, 0, 0, [], 0, False
            filler = rng.randint(2, 14)
            if m == "math":
                if k % 3 == 0:
                    vec = rng.randint(14, 40)
                elif k % 3 == 1:
                    fp = rng.randint(14, 50)
                else:
                    loops = rng.randint(1, 2)
                if k in (7, 41):
                    todo = ["vmulesh v1,v2,v3"] if k == 7 else ["vrfin v4,v5"]
                if k % 17 == 5:
                    calls = []; fp = 0; vec = 0; loops = 0; filler = 0      # tiny constant getter
                    special[a] = "ret"
            else:
                inner = [x for x in addrs if x != a]
                n_in = rng.choice([0, 1, 1, 2, 2, 3, 4])
                calls += rng.sample(inner, min(n_in, len(inner)))
                if fw and rng.random() < 0.55:
                    calls += [stub_of[x] for x in rng.sample(fw, rng.randint(1, min(3, len(fw))))]
                if scs and rng.random() < 0.6:
                    sc = rng.sample(scs, rng.randint(1, min(2, len(scs))))
                if m in ("game", "gfx", "audio") and rng.random() < 0.5:
                    calls += rng.sample(math_leaf, rng.randint(1, 4))
                if m == "game" and rng.random() < 0.35:
                    other = rng.choice(["fs", "audio", "ui", "gfx", "save", "movie"])
                    calls.append(rng.choice(mods[other]))
                if rng.random() < 0.12:
                    tails = [rng.choice(inner)]
                if rng.random() < 0.08:
                    ind = rng.randint(3, 6)
                if rng.random() < 0.15:
                    loops = 1
                if strs and rng.random() < 0.3:
                    strings[a] = [rng.choice(strs)]
            if m == "game" and k in (100, 101):
                und = True
            lines = body(rng, a, calls, tails, sc, loops, fp, vec, todo, ind, und, filler)
            if special.get(a) == "ret":
                lines = [lines[0], "    PPU_MM_SNAP", f"    ctx->gpr[3] = (int64_t)(int32_t)({rng.choice([0, 1, -1])});", "    return;", "}"]
            funcs[a] = lines
    # the main loop: entry -> boot -> game update; a thin wrapper around cellFsOpen; a wait loop that spins (hang)
    entry = mods["boot"][0]
    funcs[entry] = body(rng, entry, [mods["boot"][1], mods["boot"][2], mods["game"][0], mods["ui"][0]], filler=6)
    wrap = mods["fs"][1]
    funcs[wrap] = body(rng, wrap, [stub_of["cellFsOpen"]], filler=2)
    spin = mods["sync"][3]
    funcs[spin] = body(rng, spin, [], sc=[43], loops=1, filler=3)
    waiter = mods["game"][5]
    funcs[waiter] = body(rng, waiter, [spin, mods["game"][6]], filler=5)
    frame = mods["game"][0]
    funcs[frame] = body(rng, frame, [waiter, mods["game"][1], mods["gfx"][0], mods["audio"][0]], filler=8)
    # write lifted files (ps3recomp splits functions over ppu_recomp_NNN.cpp in address order)
    addrs = sorted(funcs)
    per = 120
    for fi in range(0, len(addrs), per):
        with open(os.path.join(rec, "ppu_recomp_%03d.cpp" % (fi // per)), "w", encoding="latin1", newline="\n") as f:
            f.write('// SYNTHETIC demo lift for the First Connection Game -- not game code\n#include "ppu_recomp.h"\n\n')
            for a in addrs[fi:fi + per]:
                f.write("\n".join(funcs[a]) + "\n\n")
    # sf_explorer index.db: same schema; TOC strings + two notes (one VERIFIED)
    db = os.path.join(out, "index.db")
    if os.path.exists(db):
        os.remove(db)
    c = sqlite3.connect(db)
    c.executescript("""create table funcs(addr int primary key, file text, line int, nlines int);
    create table calls(caller int, callee int, ret int);
    create table toc(func int, off int, target int, kind text, text text);
    create table notes(addr int, text text, verified int, ts text);""")
    off = -0x7000
    for a, ss in strings.items():
        for s in ss:
            off += 8; c.execute("insert into toc values(?,?,?,?,?)", (a, off, 0x00800000 + (off & 0xFFFF), "string", s))
    c.execute("insert into notes values(?,?,?,?)", (mods["save"][0], "name: save_list_builder -- builds the save slot list (read slot+0x7270)", 1, "2026-11-28 10:12"))
    c.execute("insert into notes values(?,?,?,?)", (mods["audio"][2], "maybe the voice bank loader (Voice.bin)", 0, "2026-11-28 11:40"))
    c.commit(); c.close()
    # nid-autolink report (subset of columns)
    os.makedirs(os.path.join(out, "autolink-out"), exist_ok=True)
    rows = [{"lib": lib, "nid_hex": "0x%08X" % nid, "name": name, "status": st, "why": why, "stub_addr": "0x%08X" % stub_of[name]}
            for nid, lib, name, st, why in FIRMWARE]
    with open(os.path.join(out, "autolink-out", "report.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    # hang report in saud.hangdump's shape
    os.makedirs(os.path.join(out, "hangs"), exist_ok=True)
    with open(os.path.join(out, "hangs", "hang_demo_20261201.txt"), "w") as f:
        f.write("# SAUD hang diagnosis: pid 4242 -- SYNTHETIC demo\n# guest dump: demo; host stacks: 3 threads x 5 samples\n\n")
        f.write(f"== guest thread 1 'main' (ONPROC, host tid 100): SPINNING in {fn(spin)} (5 different stacks, always this guest function)\n")
        f.write("   waits for : syscall 43 sys_ppu_thread_yield(r3=0x0, r4=0x0, r5=0x0)\n")
        f.write(f"   guest call chain (innermost first): {fn(spin)} <- {fn(waiter)} <- {fn(frame)} <- {fn(entry)}\n\n")
        f.write(f"== guest thread 7 'movie' (SLEEP, host tid 140): BLOCKED (same stack in every sample, in a wait)\n")
        f.write("   waits for : syscall 130 sys_event_queue_receive(r3=0x8006, r4=0x0, r5=0x0)\n")
        f.write(f"   guest call chain (innermost first): {fn(mods['movie'][3])} <- {fn(mods['movie'][0])}\n\n")
        f.write("summary: 2 guest thread(s), 1 blocked, 1 spinning: 'main' in " + fn(spin) + "\n")
    # sampler profile in sf_sampler's shape
    os.makedirs(os.path.join(out, "profiles"), exist_ok=True)
    with open(os.path.join(out, "profiles", "profile_demo_main.txt"), "w") as f:
        f.write("== thread 100: CPU 940 ms in the 1 s probe, 10000 samples, 97.0% inside the exe\n")
        for k, a in enumerate([frame, waiter, spin, mods["gfx"][0], mods["math"][0], mods["math"][1], mods["audio"][0]]):
            f.write(f"  {30.0 / (k + 1):5.1f}%  {fn(a)}\n")
    # journal with tags
    with open(os.path.join(out, "JOURNAL_demo.md"), "w") as f:
        f.write("# Demo journal (SYNTHETIC)\n\n")
        f.write(f"- 2026-11-29: {fn(frame)} is the per-frame update [NAME:game_frame_update] [GREEN]\n")
        f.write(f"- 2026-11-29: {fn(mods['ui'][4])} draws the title menu cursor [NAME:ui_title_cursor]\n")
        f.write(f"- 2026-11-30: the old hang in {fn(mods['game'][7])} is fixed (was a spin on a job counter)\n")
        f.write(f"- 2026-12-01: {fn(mods['gfx'][3])} writes the wrong blend state [BROKEN]\n")
        f.write(f"- 2026-12-02: save/load module 0x{mods['save'][0]:08X}..0x{mods['save'][-1]:08X}\n")
    cfg = {
        "_comment": "SYNTHETIC demo workspace written by make_demo.py",
        "root": ".", "index_db": "index.db", "sources": "recompiled", "entry": "0x%08X" % entry,
        "imports_json": [], "autolink_reports": ["{config}/autolink-out/report.json"], "stubhit_tsv": [],
        "syscall_header": [], "hang_reports": ["{config}/hangs/*.txt"], "profiles": ["{config}/profiles/*.txt"],
        "docs": ["{config}/JOURNAL_demo.md"],
        "regions": [{"from": "0x%08X" % mods["save"][0], "to": "0x%08X" % mods["save"][-1], "area": "save", "source": "JOURNAL_demo.md:7"}],
        "parallel": False,
    }
    with open(os.path.join(out, "fcg_config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    return {"entry": entry, "wrap": wrap, "spin": spin, "waiter": waiter, "frame": frame, "mods": mods, "stub_of": stub_of,
            "functions": len(funcs)}


if __name__ == "__main__":
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo"))
    info = make(out)
    print(f"demo workspace: {out}  ({info['functions']} synthetic functions)")
