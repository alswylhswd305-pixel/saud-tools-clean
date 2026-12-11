# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""saud_function_intelligence.py -- SAUD Function Intelligence & Pre-Launch Advisor (part of SAUD Hub).

Turns yellow functions of the function map into REAL green ones, only with evidence, AND provides a read-only
Pre-Launch Advisor (Permission Level 2) that inspects the newest session data (gamewatch, RenderDoc, profiler,
error logs, FPS/GPU timing, GAME_LOCK, fix memory) and outputs a prioritized advice list + Attempt Ledger.

  role      what the function is (shared epilogue, getter, setter, memset, lock/yield wrapper, ...), read from the
            lifted C (args r3-r10 read before written, return r3/f1, memory touched by base register, calls,
            firmware imports, lv2 syscalls). Roles are "specific" (one clear job) or "coarse" (e.g. vector math).
  evidence  static  : firmware import / syscall it calls, normalized code hash, same code in another game
            dynamic : hit while playing (sf_sampler profiles, hang stacks, saud_func_hits*.txt live hit files)
            test    : the REAL lifted C of the function compiled alone into a sandbox exe (clang-cl, callees stubbed,
                      guest memory in a private 4 GB reservation) and run: it must return, be deterministic and keep
                      the PS3 calling contract (r1/r2/r13-r31/f14-f31/lr restored; a shared epilogue must pop exactly
                      its frame and restore its saved registers from the stack). Role checks on top: a getter must
                      return the field, a setter must store it, a memset/memcpy must fill/copy exactly n bytes.
  green     ONLY if: the engine has no red evidence AND the role is specific AND at least one TEST passed (a sandbox
            check or an exact-value role oracle) AND no hard test failed. Dynamic evidence (sampled / hit while
            playing) is stored as supporting evidence only and never turns a function green by itself.
            (Rule tightened 2026-12-08: Saud's rule "no green without evidence AND a passing test".)
  advisor   Pre-Launch Advisor (Level 2, read-only): reads newest gamewatch session, RenderDoc captures/exports,
            profiler/sampler outputs, error logs, FPS/draws/CPU/GPU data, GAME_LOCK state and fix_memory.json.
            Lists missing sources as "not available" (never guessed), ranks up to 10 prioritized advice items,
            tracks every approved attempt in the Attempt Ledger (blocking any fix with 3 failures), and STOPS
            at Saud's approval gate. Never modifies a game build, never takes GAME_LOCK, never launches a game.

Shared cross-game knowledge: knowledge/functions.db (sqlite), keyed by a normalized code hash (addresses, labels,
TOC offsets and big constants replaced), so a function proven in one game is recognised in another game.

Permission level 1 (discovery) and 2 (understanding / diagnosis) only: read-only towards every game build and source;
it writes only knowledge/functions.db, knowledge/reports/, knowledge/sandbox/ (its own test exes), and session
advice.md + advice.json. No fixes, no game builds, no game launches.

  python saud_function_intelligence.py advise --game BCES00301 [--session DIR] [--out DIR] [--json]
  python saud_function_intelligence.py ledger --game BCES00301 [--json]
  python saud_function_intelligence.py log-attempt --game G --problem P --fix F --sha SHA --result pass|fail|inconclusive
  python saud_function_intelligence.py run    --game BLUS30471 [--top 100]   rank, analyse, test, decide, store
  python saud_function_intelligence.py index  --game BLJM60313_b625d7        code-hash every lifted function of a game
  python saud_function_intelligence.py hits   --game BCES00301 FILE          ingest a saud_func_hits*.txt live file
  python saud_function_intelligence.py summary --game BLUS30471               counts (verified green / total)
  python saud_function_intelligence.py func   --game BLUS30471 0x000E6748     one function: role, inputs, evidence
  python saud_function_intelligence.py ui     [--game BLUS30471]             the counter + advisor + evidence window
"""
import argparse, collections, concurrent.futures, csv, glob, hashlib, json, math, os, re, sqlite3, struct, subprocess, sys, tempfile, threading, time, zlib

DISPLAY_NAME = "SAUD Function Intelligence"
VERSION = "2.0"
HERE = os.path.dirname(os.path.abspath(__file__))
KDIR = os.environ.get("SAUD_FI_DIR") or os.path.join(HERE, "knowledge")
CACHE = os.path.join(HERE, "hub_cache")

# ------------------------------------------------------------------------------------------------------------------
# database
# ------------------------------------------------------------------------------------------------------------------
SCHEMA = """
create table if not exists func_hash(game text, addr int, hash text, nlines int, file text, line int, primary key(game, addr));
create index if not exists i_fh_hash on func_hash(hash);
create table if not exists src_files(game text, file text, size int, mtime real, primary key(game, file));
create table if not exists knowledge(hash text primary key, role text, role_conf text, role_detail text, inputs text,
    outputs text, status text, why text, first_game text, first_addr int, updated text);
create table if not exists verdict(game text, addr int, hash text, status text, role text, why text, engine_status text,
    score real, rank int, ts text, primary key(game, addr));
create table if not exists evidence(id integer primary key autoincrement, hash text, game text, addr int, kind text,
    name text, passed int, detail text, source text, ts text);
create index if not exists i_ev_hash on evidence(hash);
create table if not exists runs(id integer primary key autoincrement, game text, ts text, n int, summary text);
create table if not exists attempt_ledger(
    id integer primary key autoincrement,
    game text not null,
    problem_id text not null,
    fix_id text not null,
    build_sha256 text not null,
    before_json text not null,
    after_json text not null,
    result text not null,
    notes text default '',
    ts text not null
);
create index if not exists i_al_gp on attempt_ledger(game, problem_id, fix_id);
"""


def db_path():
    return os.path.join(KDIR, "functions.db")


def db():
    os.makedirs(KDIR, exist_ok=True)
    c = sqlite3.connect(db_path(), timeout=30, check_same_thread=False)
    c.executescript(SCHEMA)
    return c


def now():
    return time.strftime("%Y-%m-%d %H:%M")


# ------------------------------------------------------------------------------------------------------------------
# reading the lifted C
# ------------------------------------------------------------------------------------------------------------------
RX_FN = re.compile(r"^void func_([0-9A-Fa-f]{8})\(ppu_context\* ctx\) \{", re.M)
RX_REF = re.compile(r"\bfunc_([0-9A-Fa-f]{8})\b")
RX_MEM = re.compile(r"vm_(read|write)(8|16|32|64)\(ctx->gpr\[(\d+)\] \+ (-?(?:0x[0-9A-Fa-f]+|\d+))")
RX_POP = re.compile(r"ctx->gpr\[1\] = ctx->gpr\[1\] \+ \(int64_t\)\((0x[0-9A-Fa-f]+|\d+)\);")
RX_PUSH = re.compile(r"ctx->gpr\[1\] \+= -(0x[0-9A-Fa-f]+|\d+);|ctx->gpr\[1\] = ctx->gpr\[1\] \+ \(int64_t\)\(-")
RX_CS_STACK = re.compile(r"uint64_t _cs_(\d+) = vm_read64\(ctx->gpr\[1\] \+ (0x[0-9A-Fa-f]+|\d+)\);")
RX_CS_REG = re.compile(r"uint64_t _cs_(\d+) = ctx->gpr\[(\d+)\];")
RX_SC = re.compile(r"ctx->gpr\[11\] = \(int64_t\)\(int32_t\)\((0x[0-9A-Fa-f]+|\d+)\);")
RX_HLE = re.compile(r"ps3_hle_call\((0x[0-9A-Fa-f]+)")
SYSCALLS = {43: "sys_ppu_thread_yield", 41: "sys_ppu_thread_exit", 141: "sys_timer_usleep", 142: "sys_timer_sleep",
            100: "sys_mutex_create", 101: "sys_mutex_destroy", 102: "sys_mutex_lock", 103: "sys_mutex_trylock",
            104: "sys_mutex_unlock", 105: "sys_cond_create", 106: "sys_cond_destroy", 107: "sys_cond_wait",
            108: "sys_cond_signal", 109: "sys_cond_signal_all", 110: "sys_cond_signal_to", 82: "sys_event_flag_create",
            85: "sys_event_flag_wait", 87: "sys_event_flag_set", 130: "sys_event_queue_receive", 138: "sys_event_port_send",
            90: "sys_semaphore_create", 92: "sys_semaphore_wait", 94: "sys_semaphore_post", 95: "_sys_lwmutex_create",
            97: "_sys_lwmutex_lock", 98: "_sys_lwmutex_unlock", 113: "_sys_lwcond_signal", 115: "_sys_lwcond_signal_all",
            147: "sys_time_get_timebase_frequency", 145: "sys_time_get_current_time", 801: "sys_fs_open", 802: "sys_fs_read",
            803: "sys_fs_write", 804: "sys_fs_close", 818: "sys_fs_lseek"}
NID_SUFFIX = bytes.fromhex("6759659904250490566427499489741A")


def nid_of(name):
    return int.from_bytes(hashlib.sha1(name.encode() + NID_SUFFIX).digest()[:4], "little")


def strip_body(body):
    """Statements of a body without signature, braces, comments, blank lines and PPU_MM_SNAP."""
    out = []
    for ln in body.split("\n")[1:]:
        s = ln.strip()
        if not s or s in ("{", "}") or s.startswith("//") or s.startswith("/*") or s == "PPU_MM_SNAP":
            continue
        out.append(s)
    return out


def norm_hash(body):
    """Normalized code hash: same code in two games -> same hash (addresses, labels, return addresses, TOC offsets
    and big constants replaced; struct offsets, frame sizes, small constants and import NIDs kept)."""
    t = "\n".join(strip_body(body))
    t = re.sub(r"ps3_hle_call\(0x([0-9A-Fa-f]+)", lambda m: "ps3_hle_call(NID" + m.group(1).upper(), t)
    t = re.sub(r"\bfunc_[0-9A-Fa-f]{8}\b", "F", t)
    t = re.sub(r"\bloc_[0-9A-Fa-f]{8}\b", "L", t)
    t = re.sub(r"ctx->lr = 0x[0-9A-Fa-f]+;", "ctx->lr = RA;", t)
    t = re.sub(r"ctx->gpr\[2\] \+ -?(0x[0-9A-Fa-f]+|\d+)", "ctx->gpr[2] + T", t)
    t = re.sub(r"\b0x[0-9A-Fa-f]{5,}\b", "K", t)
    return hashlib.sha1(t.encode("latin1", "replace")).hexdigest()[:20]


def split_file(path):
    """[(addr, line, nlines, body)] for one lifted .cpp file."""
    with open(path, encoding="latin1") as f:
        text = f.read()
    starts = [(m.start(), int(m.group(1), 16)) for m in RX_FN.finditer(text)]
    out, line, prev = [], 1, 0
    for k, (pos, addr) in enumerate(starts):
        line += text.count("\n", prev, pos); prev = pos
        end = starts[k + 1][0] if k + 1 < len(starts) else len(text)
        body = text[pos:end]
        out.append((addr, line, body.count("\n") or 1, body))
    return out


def preamble_of(path):
    with open(path, encoding="latin1") as f:
        text = f.read(2_000_000)
    m = RX_FN.search(text)
    return text[:m.start()] if m else ""


def _hash_file(path):
    return os.path.basename(path), [(a, ln, n, norm_hash(b)) for a, ln, n, b in split_file(path)]


def _first_use(text, reg, kind="gpr"):
    """'in' if the register is read before it is written, 'out' if written first, None if unused."""
    pat = re.compile(r"ctx->%s\[%d\]" % (kind, reg))
    for s in text:
        if s.startswith("uint64_t _cs_"):
            continue
        for m in pat.finditer(s):
            rest = s[m.end():m.end() + 4]
            if rest.startswith(" = ") and not rest.startswith(" =="):
                lhs_pos = m.start()
                rhs = s[m.end() + 3:]
                if pat.search(rhs):                 # r3 = r3 + 1: a read
                    return "in"
                if lhs_pos == 0 or s[:lhs_pos].strip() in ("{",):
                    return "out"
            return "in"
    return None


def analyze(body):
    """Static facts of one lifted function (the inputs/outputs part of the evidence model)."""
    st = strip_body(body)
    text = "\n".join(st)
    args = [f"r{n}" for n in range(3, 11) if _first_use(st, n) == "in"]
    fargs = [f"f{n}" for n in range(1, 14) if _first_use(st, n, "fpr") == "in"]
    live_in = [f"r{n}" for n in list(range(0, 1)) + list(range(11, 13)) + list(range(14, 32)) if _first_use(st, n) == "in"]
    ret = []
    if re.search(r"ctx->gpr\[3\] = ", text):
        ret.append("r3")
    if re.search(r"ctx->fpr\[1\] = ", text):
        ret.append("f1")
    mem = collections.defaultdict(lambda: {"r": 0, "w": 0, "fields": []})
    for m in RX_MEM.finditer(text):
        rw, sz, base, off = m.group(1), m.group(2), int(m.group(3)), m.group(4)
        key = "stack(r1)" if base == 1 else "global(TOC r2)" if base == 2 else f"arg {f'r{base}'}" if 3 <= base <= 10 else f"ptr r{base}"
        d = mem[key]; d["r" if rw == "read" else "w"] += 1
        if 3 <= base <= 10 and len(d["fields"]) < 8:
            d["fields"].append(f"{rw[0]}{sz}@{off}")
    pops = [int(x, 0) for x in RX_POP.findall(text)]
    has_push = bool(RX_PUSH.search(text))
    cs_stack = {int(n): int(o, 0) for n, o in RX_CS_STACK.findall(text)}
    cs_reg = sorted(int(n) for n, r in RX_CS_REG.findall(text) if n == r)
    rx_tr = re.compile(r"\{ g_trampoline_fn = \(void\(\*\)\(void\*\)\)func_([0-9A-Fa-f]{8}); return; \}$")
    code = [x for x in st if not x.startswith("uint64_t _cs_")]
    first = code[0] if code else ""
    m = rx_tr.match(first)
    entry_jump = int(m.group(1), 16) if m else None
    block = []                                   # the first block: what this entry runs before its first exit
    for x in code:
        block.append(x)
        if x == "return;" or rx_tr.match(x) or x.startswith("goto ") or re.match(r"loc_[0-9A-Fa-f]{8}:", x):
            break
    btxt = "\n".join(block)
    toc = None
    mt = re.fullmatch(r"vm_write64\(ctx->gpr\[1\] \+ 0x28, ctx->gpr\[2\]\);\n((?:ctx->gpr\[2\] = ctx->gpr\[2\] \+ [^\n]+;\n)+)"
                      r"\{ g_trampoline_fn = \(void\(\*\)\(void\*\)\)func_([0-9A-Fa-f]{8}); return; \}", btxt)
    if mt:
        delta = 0
        for ln in mt.group(1).strip().split("\n"):
            a1 = re.search(r"\(uint32_t\)(0x[0-9A-Fa-f]+|\d+) << 16", ln)
            a2 = re.search(r"\+ \(int64_t\)\((-?(?:0x[0-9A-Fa-f]+|\d+))\);$", ln)
            if a1:
                delta += int(a1.group(1), 0) << 16
                if int(a1.group(1), 0) & 0x8000:
                    delta -= 1 << 32
            elif a2:
                delta += int(a2.group(1), 0)
            else:
                delta = None; break
        if delta is not None:
            toc = (int(mt.group(2), 16), delta)
    gg = re.fullmatch(r"ctx->gpr\[3\] = vm_read32\(ctx->gpr\[2\] \+ (-?(?:0x[0-9A-Fa-f]+|\d+))\);\nreturn;", btxt)
    lr_slot = None
    m2 = re.search(r"ctx->gpr\[0\] = vm_read64\(ctx->gpr\[1\] \+ (0x[0-9A-Fa-f]+|\d+)\);", text)
    if m2 and "ctx->lr = ctx->gpr[0];" in text:
        lr_slot = int(m2.group(1), 0)
    getter = re.fullmatch(r"ctx->gpr\[3\] = vm_read(8|16|32|64)\(ctx->gpr\[3\] \+ (-?(?:0x[0-9A-Fa-f]+|\d+))\);\nreturn;", btxt)
    setter = re.fullmatch(r"vm_write(8|16|32|64)\(ctx->gpr\[3\] \+ (-?(?:0x[0-9A-Fa-f]+|\d+)), ctx->gpr\[(\d+)\]\);\nreturn;", btxt)
    calls = sorted({int(x, 16) for x in RX_REF.findall(text)})
    return {
        "stmts": len(st), "args": args, "fargs": fargs, "live_in": live_in, "returns": ret,
        "memory": {k: dict(v) for k, v in mem.items()},
        "frame_push": has_push, "pops": sorted(set(pops)), "cs_stack": cs_stack, "cs_reg": cs_reg,
        "entry_jump": entry_jump, "lr_slot": lr_slot,
        "fragment": bool(pops) and not has_push and entry_jump is None and toc is None,
        "toc_thunk": toc, "global_getter": int(gg.group(1), 0) if gg else None, "lr_slot_written": bool(lr_slot is not None and
            re.search(r"vm_write64\(ctx->gpr\[1\] \+ %s, ctx->gpr\[0\]\)" % re.escape(hex(lr_slot)).replace("0x", "0x0*"), text, re.I)),
        "getter": (int(getter.group(1)), int(getter.group(2), 0)) if getter else None,
        "setter": (int(setter.group(1)), int(setter.group(2), 0), int(setter.group(3))) if setter else None,
        "syscalls": [int(x, 0) for x in RX_SC.findall(text)] if "lv2_syscall(ctx)" in text else [],
        "hle": [int(x, 16) for x in RX_HLE.findall(text)],
        "indirect": text.count("ps3_indirect_call"), "refs": calls,
        "loops": len(re.findall(r"goto loc_", text)), "fp": text.count("ctx->fpr["), "vec": text.count("ctx->vr["),
    }


# ------------------------------------------------------------------------------------------------------------------
# roles
# ------------------------------------------------------------------------------------------------------------------
LOCK_SC = {100, 102, 103, 104, 107, 108, 109, 110, 92, 94, 97, 98, 85, 87, 130}
LOCK_IMPORTS = ("lwmutex", "mutex", "lwcond", "cond_", "semaphore", "event_flag", "spinlock")


def role_of(facts, imports=(), area="", shape="", ncallees=0, addr=0):
    """(role, confidence 'specific'|'coarse'|'unknown', one-line detail). Imports = names of firmware imports it calls."""
    f = facts
    if f.get("toc_thunk"):
        tgt, d = f["toc_thunk"]
        return ("toc-thunk", "specific", f"linker call stub: saves the TOC at r1+0x28, switches r2 by {d:+#x} (the callee module's TOC) "
                f"and jumps to func_{tgt:08X}")
    if f.get("global_getter") is not None:
        return ("global-getter", "specific", f"returns the 32-bit global at TOC r2{f['global_getter']:+#x}")
    if f["entry_jump"] is not None:
        if f["entry_jump"] != addr:
            return ("jump-stub", "specific", f"its first statement jumps to func_{f['entry_jump']:08X} (lifter fragment entry); "
                    "the code after it is reached only through other entry labels")
    if f["fragment"]:
        regs = ", ".join(f"r{n}" for n in sorted(f["cs_stack"])) or "no saved registers"
        k = max(f["pops"])
        return ("shared-epilogue", "specific", f"tail of a bigger function: restores {regs} from the stack, pops a 0x{k:X} frame and "
                f"returns to its caller's caller (reads registers its caller set: {', '.join(f['live_in'][:6]) or 'none'})")
    if f["getter"]:
        sz, off = f["getter"]
        return ("getter", "specific", f"returns the {sz}-bit field at r3+0x{off:X}")
    if f["setter"]:
        sz, off, src = f["setter"]
        return ("setter", "specific", f"stores r{src} as a {sz}-bit field at r3+0x{off:X}")
    sc = set(f["syscalls"])
    names = [n.lower() for n in imports]
    if sc & {43}:
        return ("thread-yield-wait", "specific", "waits by yielding the thread (lv2 syscall 43 sys_ppu_thread_yield)"
                + (f" in a loop" if f["loops"] else ""))
    if sc & {141, 142}:
        return ("sleep-wait", "specific", "waits by sleeping (lv2 syscall 141 sys_timer_usleep)" + (" in a loop" if f["loops"] else ""))
    if sc & LOCK_SC:
        return ("lock-sync", "specific", "uses lv2 sync primitives: " + ", ".join(SYSCALLS.get(s, str(s)) for s in sorted(sc)))
    if any(k in n for n in names for k in LOCK_IMPORTS):
        return ("lock-protected", "coarse", "runs under a firmware lock: " + ", ".join(sorted(set(imports)))[:120])
    if imports:
        return (f"firmware-user:{fw_area(imports) or area or 'other'}", "coarse", "calls firmware " + ", ".join(sorted(set(imports)))[:120])
    if shape in ("vecmath", "math"):
        return ("vector-math" if shape == "vecmath" else "fp-math", "coarse", f"leaf math ({f['vec']} vector / {f['fp']} FP register uses, no calls)")
    if ncallees >= 50 and not f["loops"]:
        return ("call-sequence", "coarse", f"straight-line sequence calling {ncallees} functions")
    if shape == "loop":
        return ("memory-loop", "coarse", "leaf loop over memory")
    return ("unknown", "unknown", "no single job found in the lifted C yet")


def decide(engine_status, role_conf, evid):
    """The green rule. evid: [{"kind","name","passed"}]. Returns (status, why)."""
    if engine_status == "red":
        return "red", "the engine has red evidence (untranslated instruction, stub import or hang): red wins"
    hard_fail = [e for e in evid if e["kind"] == "test" and e["passed"] == 0]
    if hard_fail:
        return "yellow", "test failed: " + "; ".join(f"{e['name']}: {e.get('detail', '')[:90]}" for e in hard_fail[:2])
    if role_conf != "specific":
        return "yellow", "role is " + ("only coarse" if role_conf == "coarse" else "not determined") + ": not green until one clear job is proven"
    tests = [e for e in evid if e["kind"] == "test" and e["passed"] == 1]
    dyn = [e for e in evid if e["kind"] == "dynamic" and e["passed"] == 1]
    if not tests:
        if dyn:
            return "yellow", "role known + dynamic evidence only (supporting, not a test): " + "; ".join(e["name"] for e in dyn[:3])
        return "yellow", "role is known but there is no passing test yet"
    return "green", "role + test evidence: " + "; ".join(e["name"] for e in tests[:3]) + \
        ("" if not dyn else " (+ supporting dynamic: " + "; ".join(e["name"] for e in dyn[:2]) + ")")


# ------------------------------------------------------------------------------------------------------------------
# sandbox test: the real lifted C, compiled alone
# ------------------------------------------------------------------------------------------------------------------
HARNESS = r'''
// ---- SAUD Function Intelligence sandbox harness (generated; read-only towards the game) ----
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern "C" {
uint8_t* vm_base = 0;
int vm_inline_ok = 0, vm_inline_st_ok = 0;
uint32_t ppu_vm_size = 0, ppu_hle_inject_base = 0xEF000000u, g_barrier_sync_watch = 0, g_null_sweep_hi = 0;
const unsigned char* g_spu_coh_bits = 0;
PPU_THREAD_LOCAL void (*g_trampoline_fn)(void*) = 0;
}
static unsigned long long NREAD, NWRITE, NCOMMIT, STUB_R3; static int NW, NCALL;
struct SW { uint32_t a; int sz; unsigned long long v; }; static SW WR[64];
struct SC { uint32_t to; int kind; unsigned long long r3, r4, r5; }; static SC CL[64];
static void runaway(const char* why) { printf("{\"runaway\":\"%s\",\"nread\":%llu,\"nwrite\":%llu,\"ncall\":%d}\n", why, NREAD, NWRITE, NCALL); fflush(stdout); ExitProcess(3); }
static inline uint8_t* P(uint64_t a) { return vm_base + (uint32_t)a; }
static inline void cnt(int w) { if (w) NWRITE++; else NREAD++; if (NREAD + NWRITE > 50000000ull) runaway("memory-ops"); }
extern "C" uint8_t  vm_read8 (uint64_t a) { cnt(0); return *P(a); }
extern "C" uint16_t vm_read16(uint64_t a) { cnt(0); uint16_t v; memcpy(&v, P(a), 2); return _byteswap_ushort(v); }
extern "C" uint32_t vm_read32(uint64_t a) { cnt(0); uint32_t v; memcpy(&v, P(a), 4); return _byteswap_ulong(v); }
extern "C" uint64_t vm_read64(uint64_t a) { cnt(0); uint64_t v; memcpy(&v, P(a), 8); return _byteswap_uint64(v); }
static void wr(uint64_t a, int sz, unsigned long long v) { cnt(1); if (NW < 64) { WR[NW].a = (uint32_t)a; WR[NW].sz = sz; WR[NW].v = v; } NW++; }
extern "C" void vm_write8 (uint64_t a, uint8_t v)  { wr(a, 1, v); *P(a) = v; }
extern "C" void vm_write16(uint64_t a, uint16_t v) { wr(a, 2, v); v = _byteswap_ushort(v); memcpy(P(a), &v, 2); }
extern "C" void vm_write32(uint64_t a, uint32_t v) { wr(a, 4, v); v = _byteswap_ulong(v); memcpy(P(a), &v, 4); }
extern "C" void vm_write64(uint64_t a, uint64_t v) { wr(a, 8, v); v = _byteswap_uint64(v); memcpy(P(a), &v, 8); }
extern "C" int ppu_stwcx32(uint64_t a, uint32_t e, uint32_t v) { uint32_t cur; memcpy(&cur, P(a), 4); if (cur != e) return 0; wr(a, 4, v); memcpy(P(a), &v, 4); return 1; }
extern "C" int ppu_stdcx64(uint64_t a, uint64_t e, uint64_t v) { uint64_t cur; memcpy(&cur, P(a), 8); if (cur != e) return 0; wr(a, 8, v); memcpy(P(a), &v, 8); return 1; }
extern "C" uint64_t ppu_timebase_now(void) { return 0x100000ull; }
static void callrec(uint32_t to, int kind, ppu_context* c) { if (NCALL < 64) { CL[NCALL].to = to; CL[NCALL].kind = kind; CL[NCALL].r3 = c->gpr[3]; CL[NCALL].r4 = c->gpr[4]; CL[NCALL].r5 = c->gpr[5]; } if (++NCALL > 2000000) runaway("calls"); }
static void stub_ret(ppu_context* c) { uint64_t t = _byteswap_uint64(c->gpr[2]); memcpy(P(c->gpr[1] + 0x28), &t, 8); c->gpr[3] = STUB_R3; }
extern "C" void lv2_syscall(ppu_context* c) { callrec((uint32_t)c->gpr[11], 2, c); c->gpr[3] = 0; }
extern "C" void ps3_indirect_call(ppu_context* c) { callrec((uint32_t)c->ctr, 3, c); stub_ret(c); }
extern "C" void ps3_indirect_call_to(ppu_context* c, uint32_t t) { callrec(t, 3, c); stub_ret(c); }
extern "C" void ps3_hle_call(unsigned int nid, ppu_context* c) { callrec(nid, 4, c); c->gpr[3] = 0; }
@@STUBS@@
@@BODY@@
static LONG CALLBACK veh(PEXCEPTION_POINTERS e) {
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        uintptr_t a = (uintptr_t)e->ExceptionRecord->ExceptionInformation[1], b = (uintptr_t)vm_base;
        if (b && a >= b && a < b + 0x100010000ull) {
            if (++NCOMMIT > 300000) return EXCEPTION_CONTINUE_SEARCH;
            if (VirtualAlloc((void*)(a & ~(uintptr_t)0xFFF), 0x1000, MEM_COMMIT, PAGE_READWRITE)) return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void put64(uint32_t a, uint64_t v) { v = _byteswap_uint64(v); memcpy(P(a), &v, 8); }
static void put32(uint32_t a, uint32_t v) { v = _byteswap_ulong(v); memcpy(P(a), &v, 4); }
static ppu_context CTX, IN0;
int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    char mode = argc > 1 ? argv[1][0] : 'Z';
    vm_base = (uint8_t*)VirtualAlloc(0, 0x100010000ull, MEM_RESERVE, PAGE_NOACCESS);
    if (!vm_base) { printf("{\"error\":\"reserve\"}\n"); return 2; }
    AddVectoredExceptionHandler(1, veh);
    ppu_context* c = &CTX; memset(c, 0, sizeof *c);
    const uint32_t SP = 0x0F000000u - 0x100;
    for (uint32_t a = SP - 0x8000; a < SP + 0x4000; a += 8) put64(a, 0x5A5A000000000000ull | a);
    c->gpr[1] = SP; c->gpr[2] = 0x00A00000u; c->gpr[13] = 0x13131300u;
    for (int n = 14; n < 32; n++) c->gpr[n] = 0x1400000000000000ull + (uint64_t)n * 0x10001ull;
    for (int n = 3; n <= 10; n++) c->gpr[n] = 0x20000000u + (uint32_t)(n - 3) * 0x00100000u;
    for (int n = 0; n < 32; n++) c->fpr[n] = n + 0.25;
    c->lr = 0x00DEAD00u;
    if (mode == 'P') {
        for (int n = 3; n <= 10; n++) { uint32_t b = (uint32_t)c->gpr[n]; for (uint32_t a = b; a < b + 0x1000; a += 4) put32(a, 0xA0000000u | (a & 0x0FFFFFFFu)); }
        for (uint32_t a = 0x00A00000u - 0x8000; a < 0x00A00000u + 0x8000; a += 4) put32(a, 0x30000000u | (a & 0xFFFFFF));
        STUB_R3 = 1;
    }
    if (mode == 'S') { c->gpr[4] = 0x5A; c->gpr[5] = 0x40; }
    if (mode == 'C') { uint32_t s = 0x20100000u; for (uint32_t i = 0; i < 0x100; i++) *P(s + i) = (uint8_t)(i * 7 + 1); c->gpr[4] = s; c->gpr[5] = 0x43; }
    IN0 = *c;
    @@FUNC@@(c);
    void* tf = (void*)g_trampoline_fn; unsigned tail = 0; int tailknown = 0;
    if (tf) for (int k = 0; STUBS[k].p; k++) if (STUBS[k].p == tf) { tail = STUBS[k].a; tailknown = 1; }
    int ms_ok = 1, mc_ok = 1;
    for (int i = 0; i < 0x40; i++) if (*P(0x20000000u + i) != 0x5A) ms_ok = 0;
    if (*P(0x20000000u + 0x40) != 0) ms_ok = 0;
    for (int i = 0; i < 0x43; i++) if (*P(0x20000000u + i) != (uint8_t)(i * 7 + 1)) mc_ok = 0;
    if (*P(0x20000000u + 0x43) != 0) mc_ok = 0;
    printf("{\"mode\":\"%c\",\"tail\":%d,\"tailto\":%u,\"tailknown\":%d,\"gpr\":[", mode, tf ? 1 : 0, tail, tailknown);
    for (int n = 0; n < 32; n++) printf("%s\"0x%llx\"", n ? "," : "", (unsigned long long)c->gpr[n]);
    printf("],\"fsame\":[");
    for (int n = 14; n < 32; n++) printf("%s%d", n > 14 ? "," : "", memcmp(&c->fpr[n], &IN0.fpr[n], 8) == 0);
    printf("],\"lr\":\"0x%llx\",\"ncall\":%d,\"calls\":[", (unsigned long long)c->lr, NCALL);
    for (int k = 0; k < NCALL && k < 64; k++) printf("%s[%u,%d,\"0x%llx\",\"0x%llx\",\"0x%llx\"]", k ? "," : "", CL[k].to, CL[k].kind, CL[k].r3, CL[k].r4, CL[k].r5);
    printf("],\"nread\":%llu,\"nwrite\":%llu,\"nw\":%d,\"writes\":[", NREAD, NWRITE, NW);
    for (int k = 0; k < NW && k < 64; k++) printf("%s[%u,%d,\"0x%llx\"]", k ? "," : "", WR[k].a, WR[k].sz, WR[k].v);
    printf("],\"memset_ok\":%d,\"memcpy_ok\":%d}\n", ms_ok, mc_ok);
    fflush(stdout);
    return 0;
}
'''
SP = 0x0F000000 - 0x100
R1, R2, R13 = SP, 0x00A00000, 0x13131300
IN_GPR = {n: 0x1400000000000000 + n * 0x10001 for n in range(14, 32)}
ARG = {n: 0x20000000 + (n - 3) * 0x00100000 for n in range(3, 11)}


def stack_pattern(a):
    return 0x5A5A000000000000 | (a & 0xFFFFFFFF)


def find_toolchain(root):
    """(clang-cl path, vcvars64.bat path) already on this PC (nothing is installed)."""
    cc = ""
    for cache in glob.glob(os.path.join(root, "port", "bld*", "CMakeCache.txt")):
        with open(cache, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        for ln in lines:
            if ln.startswith("CMAKE_CXX_COMPILER:") or ln.startswith("CMAKE_C_COMPILER:"):
                p = ln.split("=", 1)[1].strip().replace("/", os.sep)
                if os.path.isfile(p) and "clang" in p.lower():
                    cc = p; break
        if cc:
            break
    vv = ""
    for p in glob.glob(r"C:\Program Files*\Microsoft Visual Studio\20*\*\VC\Auxiliary\Build\vcvars64.bat"):
        vv = p; break
    return cc, vv


_ENV = {}


def msvc_env(vcvars):
    if vcvars in _ENV:
        return _ENV[vcvars]
    out = subprocess.run(f'"{vcvars}" >nul && set', capture_output=True, text=True, shell=True).stdout
    env = dict(os.environ)
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1); env[k] = v
    _ENV[vcvars] = env
    return env


def build_sandbox(addr, body, preamble, src_dir, out_dir, cc, env):
    """Compile one lifted function alone. Returns (exe path or None, error text)."""
    os.makedirs(out_dir, exist_ok=True)
    refs = sorted({int(x, 16) for x in RX_REF.findall(body)} - {addr})
    stubs = "\n".join(f"void func_{r:08X}(ppu_context* c) {{ callrec(0x{r:08X}u, 1, c); stub_ret(c); }}" for r in refs)
    table = ",".join(f"{{(void*)&func_{r:08X}, 0x{r:08X}u}}" for r in refs + [addr])
    end = body.find("\n}\n")
    body_def = body[:end + 2] if end > 0 else body.rstrip()
    stubs += "\nvoid func_%08X(ppu_context* ctx);\nstruct STE { void* p; unsigned a; };\n" % addr
    code = preamble + HARNESS.replace("@@STUBS@@", stubs).replace("@@BODY@@", body_def + "\nstatic const STE STUBS[] = {" + table + ", {0, 0}};\n").replace("@@FUNC@@", "func_%08X" % addr)
    cpp = os.path.join(out_dir, f"sbx_{addr:08X}.cpp"); exe = cpp[:-4] + ".exe"
    with open(cpp, "w", encoding="latin1") as f:
        f.write(code)
    inc = [src_dir]
    up = os.path.dirname(os.path.dirname(os.path.abspath(src_dir)))
    for base in (os.path.dirname(os.path.abspath(src_dir)), up, os.path.dirname(up)):
        for pat in ("ps3recomp*/runtime/ppu", "ps3recomp*/runtime", "ps3recomp*/include"):
            inc += [d for d in glob.glob(os.path.join(base, pat)) if os.path.isdir(d) and d not in inc]
    cmd = [cc, "/nologo", "/O1", "/w", "/TP", "/EHs-c-"] + [f"/I{d}" for d in inc[:12]] + [ "/DPPU_NO_INLINE_LOADS", "/DPPU_NO_INLINE_STORES",
           cpp, f"/Fe{exe}", f"/Fo{cpp[:-4]}.obj", "/link", "/nologo", "/STACK:16777216"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300, cwd=out_dir)
    except subprocess.TimeoutExpired:
        return None, "compile timeout"
    if r.returncode != 0 or not os.path.isfile(exe):
        err = (r.stdout + r.stderr).strip().splitlines()
        return None, " | ".join(l for l in err if "error" in l.lower())[:400] or "compile failed"
    return exe, ""


def run_sandbox(exe, mode, timeout=6):
    try:
        r = subprocess.run([exe, mode], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"timeout": True}
    line = (r.stdout or "").strip().splitlines()
    try:
        d = json.loads(line[-1]) if line else {}
    except ValueError:
        d = {}
    d["rc"] = r.returncode
    return d


def contract_check(facts, out, addr):
    """PS3 calling-contract check of one sandbox run. (passed, detail)."""
    g = [int(x, 16) for x in out["gpr"]]
    bad = []
    if facts["fragment"]:
        k = max(facts["pops"])
        if g[1] != R1 + k:
            bad.append(f"r1 0x{g[1]:X} != entry+0x{k:X}")
        for n, s in facts["cs_stack"].items():
            if g[n] != stack_pattern(R1 + s):
                bad.append(f"r{n} not restored from stack slot r1+0x{s:X}")
        if facts["lr_slot"] is not None and not facts.get("lr_slot_written") and int(out["lr"], 16) != stack_pattern(R1 + facts["lr_slot"]):
            bad.append(f"lr not loaded from r1+0x{facts['lr_slot']:X}")
        return (not bad), ("pops 0x%X, restores %s and lr from the stack" % (k, ",".join(f"r{n}" for n in sorted(facts["cs_stack"])) or "no registers")
                           if not bad else "; ".join(bad[:4]))
    if g[1] != R1:
        bad.append(f"r1 0x{g[1]:X} != entry 0x{R1:X}")
    if not out.get("tail") and g[2] != R2:
        bad.append("r2 (TOC) changed")
    for n in range(14, 32):
        if n in facts.get("live_in_regs", ()):
            continue
        if g[n] != IN_GPR[n]:
            bad.append(f"r{n} not preserved")
    if not all(out.get("fsame", [1])):
        bad.append("f14-f31 not preserved")
    if not out.get("tail") and int(out["lr"], 16) != 0xDEAD00:
        bad.append("lr not restored")
    return (not bad), ("r1, r2, r14-r31, f14-f31 and lr kept" + (" up to its tail call" if out.get("tail") else "")
                       if not bad else "; ".join(bad[:4]))


def sandbox_evidence(addr, facts, exe, err):
    """[(name, passed 1/0/-1, detail)] from the sandbox runs + observed inputs/outputs."""
    if not exe:
        return [("sandbox-build", -1, "could not compile alone: " + err)], {}
    z1, z2 = run_sandbox(exe, "Z"), run_sandbox(exe, "Z")
    ev, obs = [], {}
    if z1.get("timeout"):
        return [("sandbox-run", -1, "did not return within 6 s on zeroed memory (waits on another thread or walks data): inconclusive")], {}
    if z1.get("runaway"):
        return [("sandbox-run", -1, f"stopped after {z1.get('nread', 0) + z1.get('nwrite', 0)} memory ops ({z1['runaway']}): inconclusive")], {}
    if z1.get("rc") != 0 or "gpr" not in z1:
        return [("sandbox-run", 0, f"host crash, exit code 0x{(z1.get('rc') or 0) & 0xFFFFFFFF:X}")], {}
    same = {k: v for k, v in z1.items() if k != "rc"} == {k: v for k, v in z2.items() if k != "rc"}
    ev.append(("determinism", 1 if same else 0, "two runs from the same state give the same registers, calls and writes" if same else "two identical runs differ"))
    ok, det = contract_check(facts, z1, addr)
    if facts["entry_jump"] is not None and facts["entry_jump"] != addr:
        ok2 = z1.get("tail") == 1 and z1.get("tailto") == facts["entry_jump"]
        ev.append(("jump-target", 1 if ok2 else 0, f"jumps straight to func_{facts['entry_jump']:08X}" if ok2 else f"jumped to 0x{z1.get('tailto', 0):X}"))
    nv_in = [r for r in facts["live_in"] if r[1:].isdigit() and int(r[1:]) >= 14]
    if not ok and nv_in and not facts["fragment"]:
        ev.append(("calling-contract", -1, f"mid-function piece: it uses the caller's {', '.join(nv_in[:4])}, so the stand-alone "
                   f"contract does not apply ({det})"))
    else:
        ev.append(("calling-contract", 1 if ok else 0, det))
    obs = {"calls": [[f"0x{c[0]:X}", ["", "call", "syscall", "indirect", "hle"][c[1]]] + c[2:4] for c in z1.get("calls", [])[:12]],
           "ncall": z1.get("ncall"), "reads": z1.get("nread"), "writes": z1.get("nwrite"),
           "r3_out": z1["gpr"][3], "tail_to": f"0x{z1.get('tailto', 0):X}" if z1.get("tail") else ""}
    if facts.get("toc_thunk"):
        tgt, d = facts["toc_thunk"]
        g2 = int(z1["gpr"][2], 16)
        saved = [w for w in z1.get("writes", []) if w[0] == (R1 + 0x28) and w[1] == 8 and int(w[2], 16) == R2]
        okt = z1.get("tail") == 1 and z1.get("tailto") == tgt and g2 == (R2 + d) & 0xFFFFFFFFFFFFFFFF and bool(saved)
        ev.append(("toc-thunk-oracle", 1 if okt else 0, f"saved r2 at r1+0x28, r2 -> r2{d:+#x}, jumped to func_{tgt:08X}" if okt else
                   f"tail {z1.get('tailto')}, r2 0x{g2:X}, saved {bool(saved)}"))
    if facts.get("global_getter") is not None:
        p = run_sandbox(exe, "P")
        if "gpr" in p:
            a = (R2 + facts["global_getter"]) & 0xFFFFFFFF
            exp = 0x30000000 | ((a & ~3) & 0xFFFFFF)
            got = int(p["gpr"][3], 16)
            ev.append(("global-getter-oracle", 1 if got == exp else 0, f"r3 = global at r2{facts['global_getter']:+#x}: expected 0x{exp:X}, got 0x{got:X}"))
    if facts["getter"] or facts["setter"]:
        p = run_sandbox(exe, "P")
        if "gpr" in p:
            if facts["getter"]:
                sz, off = facts["getter"]
                a = (ARG[3] + off) & 0xFFFFFFFF
                word = 0xA0000000 | ((a & ~3) & 0x0FFFFFFF)
                exp = {32: word, 64: (word << 32) | (0xA0000000 | (((a & ~3) + 4) & 0x0FFFFFFF)),
                       16: (word >> (16 * (1 - ((a >> 1) & 1)))) & 0xFFFF, 8: (word >> (8 * (3 - (a & 3)))) & 0xFF}[sz]
                got = int(p["gpr"][3], 16)
                ev.append(("getter-oracle", 1 if got == exp else 0, f"r3 = field at r3+0x{off:X}: expected 0x{exp:X}, got 0x{got:X}"))
            else:
                sz, off, src = facts["setter"]
                a = (ARG[3] + off) & 0xFFFFFFFF
                exp = ARG.get(src, IN_GPR.get(src, 0)) & ((1 << (8 * (sz // 8))) - 1) if src in ARG or src in IN_GPR else None
                hit = [w for w in p.get("writes", []) if w[0] == a and w[1] == sz // 8]
                okw = bool(hit) and (exp is None or int(hit[0][2], 16) == exp)
                ev.append(("setter-oracle", 1 if okw else 0, f"stores r{src} at r3+0x{off:X}" + ("" if okw else f": writes seen {p.get('writes', [])[:3]}")))
    if not facts["fragment"] and facts["entry_jump"] is None and {"r3", "r4", "r5"} <= set(facts["args"]):
        s = run_sandbox(exe, "S"); cpy = run_sandbox(exe, "C")
        if s.get("memset_ok") == 1:
            ev.append(("memset-oracle", 1, "memset(dst, 0x5A, 0x40) filled exactly 0x40 bytes"))
        if cpy.get("memcpy_ok") == 1:
            ev.append(("memcpy-oracle", 1, "memcpy(dst, src, 0x43) copied exactly 0x43 bytes"))
    return ev, obs


# ------------------------------------------------------------------------------------------------------------------
# games
# ------------------------------------------------------------------------------------------------------------------
def game_config(key):
    p = os.path.join(CACHE, key, "fcg_config.json")
    if not os.path.isfile(p):
        hits = glob.glob(os.path.join(CACHE, key + "*", "fcg_config.json"))
        if not hits:
            raise SystemExit(f"no hub_cache/{key}*/fcg_config.json")
        p = hits[0]
    with open(p, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    cfg["_config_path"] = p
    return cfg


def game_id(cfg_or_fm):
    cfg = getattr(cfg_or_fm, "cfg", cfg_or_fm) or {}
    gid = cfg.get("hub_game") or os.path.basename(os.path.dirname(cfg.get("index_db", "") or cfg.get("_config_path", "")))
    return (gid or "UNKNOWN").split("_")[0]


def index_game(c, cfg, log=print):
    """Code-hash every lifted function of one game (cached per source file)."""
    gid = game_id(cfg); src = cfg.get("sources", "")
    files = sorted(glob.glob(os.path.join(src, cfg.get("source_glob") or "ppu_recomp_*.cpp"))) if src and os.path.isdir(src) else []
    if not files:
        log(f"{gid}: no lifted sources at {src}"); return 0
    have = {f: (s, m) for f, s, m in c.execute("select file,size,mtime from src_files where game=?", (gid,))}
    todo = [f for f in files if have.get(os.path.basename(f)) != (os.path.getsize(f), os.path.getmtime(f))]
    if todo:
        log(f"{gid}: hashing {len(todo)} of {len(files)} source files ...")
        with concurrent.futures.ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
            for fpath, (base, rows) in zip(todo, ex.map(_hash_file, todo)):
                c.execute("delete from func_hash where game=? and file=?", (gid, base))
                c.executemany("insert or replace into func_hash values(?,?,?,?,?,?)", [(gid, a, h, n, base, ln) for a, ln, n, h in rows])
                c.execute("insert or replace into src_files values(?,?,?,?)", (gid, base, os.path.getsize(fpath), os.path.getmtime(fpath)))
                c.commit()
    return c.execute("select count(*) from func_hash where game=?", (gid,)).fetchone()[0]


BUILTIN_FW_NAMES = """sys_lwmutex_lock sys_lwmutex_unlock sys_lwmutex_trylock sys_lwmutex_create sys_lwmutex_destroy sys_lwcond_wait
sys_lwcond_signal sys_lwcond_signal_all sys_lwcond_create sys_lwcond_destroy sys_time_get_system_time sys_ppu_thread_exit
sys_ppu_thread_get_id sys_ppu_thread_create sys_ppu_thread_once sys_process_exit sys_prx_load_module _sys_memset _sys_memcpy
_sys_memmove _sys_memcmp _sys_strlen _sys_strcmp _sys_strncmp _sys_strcpy _sys_strncpy _sys_strcat _sys_printf _sys_sprintf
_sys_snprintf _sys_vsnprintf _sys_malloc _sys_free _sys_heap_malloc _sys_heap_free _sys_heap_memalign sys_spinlock_lock
sys_spinlock_unlock sys_spinlock_initialize sys_mmapper_allocate_memory cellGcmSetFlipCommand cellGcmGetFlipStatus
cellGcmResetFlipStatus cellGcmSetWaitFlip cellGcmGetLabelAddress cellGcmSetPrepareFlip cellGcmFlush cellGcmCallback
cellGcmGetControlRegister cellGcmGetCurrentField cellGcmSetFlipHandler cellGcmSetVBlankHandler cellGcmGetTiledPitchSize
cellGcmSetDefaultCommandBuffer cellRescSetWaitFlip cellRescSetConvertAndFlip cellSpursAttributeInitialize cellSpursInitialize
cellSpursCreateTaskset cellSpursEventFlagWait cellSpursEventFlagSet _cellSpursLFQueuePushBody _cellSpursLFQueuePopBody
cellSpursJobChainRun cellSyncMutexLock cellSyncMutexUnlock cellAudioGetPortTimestamp cellAudioAdd2chData cellPadGetData
cellPadGetInfo2 cellFsRead cellFsOpen cellFsClose cellFsLseek cellFsStat cellSysutilCheckCallback cellVideoOutGetState
sys_tty_write cellSaveDataAutoSave2""".split()
FW_AREA = [("cellGcm", "graphics(RSX)"), ("cellResc", "graphics(RSX)"), ("cellSpurs", "SPU jobs(SPURS)"), ("cellSync", "sync"),
           ("sys_lwmutex", "sync"), ("sys_lwcond", "sync"), ("sys_spinlock", "sync"), ("cellAudio", "audio"), ("cellFs", "file I/O"),
           ("cellPad", "input"), ("cellSysutil", "system"), ("sys_time", "time"), ("sys_ppu_thread", "thread"), ("_sys_mem", "memory"),
           ("_sys_str", "string"), ("cellSaveData", "save")]


def fw_area(names):
    cnt = collections.Counter(a for n in names for p, a in FW_AREA if n.startswith(p))
    return cnt.most_common(1)[0][0] if cnt else ""


def load_nid_names(extra_globs=()):
    """NID -> firmware name, from ppu_hle_nids.cpp / nid json files on this PC (names hashed with the PS3 NID rule)."""
    names = {nid_of(n): n for n in BUILTIN_FW_NAMES}
    pats = list(extra_globs) + [os.path.join(os.path.expanduser("~"), "Documents", "Codex", "2026-10-28", "task", "ps3recomp_runtime_source", "tools", "nid_from_protos.json")]
    rx = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\b")
    for pat in pats:
        for p in glob.glob(pat)[:3]:
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    txt = f.read()
            except OSError:
                continue
            for w in set(rx.findall(txt)):
                if w.startswith(("cell", "sys", "_sys", "sce", "_cell")):
                    names.setdefault(nid_of(w), w)
    return names


# ------------------------------------------------------------------------------------------------------------------
# the pipeline
# ------------------------------------------------------------------------------------------------------------------
def rank(fm, top):
    import fcg_engine as F
    cand = [i for i in range(len(fm.addrs)) if i not in fm.node_nid and not fm.feat[i].get("external")]
    def score(i):
        return len(fm.callers[i]) + len(fm.callees[i]) + (300 + 100 * fm.seen[i][0] if i in fm.seen else 0)
    order = sorted(cand, key=lambda i: -score(i))[:top]
    return [(i, score(i)) for i in order]


def run(key, top=100, log=print, jobs=6, max_lines=3000):
    import fcg_engine as F
    cfg = game_config(key); gid = game_id(cfg)
    fm = F.FunctionMap(F.load_config(cfg["_config_path"]), log=lambda *a: None).build()
    c = db()
    log(f"{DISPLAY_NAME}: {gid}: map {fm.counts()['total']} functions")
    n_idx = index_game(c, cfg, log)
    log(f"{gid}: {n_idx} functions hashed")
    for other in sorted(os.listdir(CACHE)):
        if os.path.isfile(os.path.join(CACHE, other, "fcg_config.json")) and game_id(game_config(other)) != gid:
            try:
                log(f"cross-game index {other}: {index_game(c, game_config(other), log)} functions")
            except Exception as e:                                    # a game without sources is fine
                log(f"cross-game index {other}: skipped ({e})")
    nid_names = load_nid_names()
    picked = rank(fm, top)
    src = cfg["sources"]
    byfile = collections.defaultdict(list)
    for i, s in picked:
        byfile[fm.info[i][0]].append(i)
    bodies, pre = {}, {}
    for fname, idxs in byfile.items():
        want = {fm.addrs[i] for i in idxs}
        p = os.path.join(src, fname)
        for a, ln, n, b in split_file(p):
            if a in want:
                bodies[a] = b
        pre[fname] = preamble_of(p)
    cc, vv = find_toolchain(cfg["root"])
    env = msvc_env(vv) if (cc and vv) else None
    log(f"sandbox toolchain: {cc or 'none'}")
    sbx = os.path.join(KDIR, "sandbox", gid)
    results = {}

    def work(i):
        a = fm.addrs[i]; body = bodies.get(a, "")
        facts = analyze(body)
        imports = []
        for j in fm.callees[i]:
            nid = fm.node_nid.get(j)
            if nid is not None:
                nm = fm.imp_nid.get(nid, {}).get("name") or nid_names.get(nid) or f"nid_{nid:08X}"
                imports.append(nm)
        role, conf, detail = role_of(facts, imports, fm.area[i] or "", fm._shape(i), len(fm.callees[i]), a)
        ev = []
        if fm.info[i][2] > max_lines:
            ev.append(("sandbox-build", -1, f"not compiled alone: {fm.info[i][2]} lines (limit {max_lines})"))
            obs = {}
        elif env:
            exe, err = build_sandbox(a, body, pre[fm.info[i][0]], src, sbx, cc, env)
            sev, obs = sandbox_evidence(a, facts, exe, err)
            ev += sev
        else:
            ev.append(("sandbox-build", -1, "no clang-cl / vcvars64 on this PC")); obs = {}
        if any(n == "memset-oracle" and p == 1 for n, p, _ in ev):
            role, conf, detail = "memset", "specific", "fills r5 bytes at r3 with the byte r4 (sandbox oracle)"
        elif any(n == "memcpy-oracle" and p == 1 for n, p, _ in ev):
            role, conf, detail = "memcpy", "specific", "copies r5 bytes from r4 to r3 (sandbox oracle)"
        return i, facts, imports, role, conf, detail, ev, obs

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        for i, facts, imports, role, conf, detail, ev, obs in ex.map(work, [i for i, _ in picked]):
            results[i] = (facts, imports, role, conf, detail, ev, obs)
    ts = now()
    hashes = {fm.addrs[i]: norm_hash(bodies.get(fm.addrs[i], "")) for i, _ in picked}
    rows = []
    for rk, (i, sc) in enumerate(picked, 1):
        a = fm.addrs[i]; h = hashes[a]
        facts, imports, role, conf, detail, ev, obs = results[i]
        c.execute("delete from evidence where hash=? and game=? and addr=?", (h, gid, a))
        E = []
        def add(kind, name, passed, detail_, source=""):
            c.execute("insert into evidence(hash,game,addr,kind,name,passed,detail,source,ts) values(?,?,?,?,?,?,?,?,?)",
                      (h, gid, a, kind, name, passed, detail_, source, ts))
            E.append({"kind": kind, "name": name, "passed": passed, "detail": detail_})
        if imports:
            add("static", "calls-firmware", 1, ", ".join(sorted(set(imports)))[:200])
        if facts["syscalls"]:
            add("static", "lv2-syscalls", 1, ", ".join(SYSCALLS.get(s, str(s)) for s in sorted(set(facts["syscalls"]))))
        strs = [x for x in fm.toc.get(a, []) if isinstance(x, str)][:3]
        if strs:
            add("static", "string-refs", 1, " | ".join(strs)[:200])
        others = c.execute("select game, addr from func_hash where hash=? and not (game=? and addr=?) limit 12", (h, gid, a)).fetchall()
        if others:
            add("static", "same-code-elsewhere", 1, ", ".join(f"{g} 0x{x:08X}" for g, x in others), "normalized code hash")
        if i in fm.seen:
            pct, f = fm.seen[i]
            add("dynamic", "sampled-while-playing", 1, f"{pct}% of a thread's 1 s CPU sample while the game ran (sf_sampler)", f)
        for e in fm.evidence.get(i, []):
            if e["kind"] in ("hang-stack",):
                add("dynamic", "on-a-hang-stack", -1, e["text"][:200], e["file"])
        for name, passed, d in ev:
            add("test", name, passed, d, "sandbox: real lifted C, callees stubbed")
        # dynamic / test evidence already stored for the same code by another game or function
        prior = [dict(kind=k, name=n, passed=p, detail=d) for k, n, p, d in c.execute(
            "select kind,name,passed,detail from evidence where hash=? and not (game=? and addr=?) and kind in ('dynamic','test')", (h, gid, a))]
        eng = F.STATUS_NAME[fm.status[i]]
        status, why = decide("red" if eng == "red" else eng, conf, E + prior)
        inputs = {"args": facts["args"], "float_args": facts["fargs"], "regs_from_caller": facts["live_in"],
                  "memory": facts["memory"], "calls": [f"0x{x:08X}" for x in facts["refs"]][:20],
                  "firmware": sorted(set(imports)), "syscalls": [SYSCALLS.get(s, str(s)) for s in sorted(set(facts["syscalls"]))]}
        outputs = {"returns": facts["returns"], "observed": obs}
        cur = c.execute("select status, first_game, first_addr from knowledge where hash=?", (h,)).fetchone()
        first = (cur[1], cur[2]) if cur else (gid, a)
        kstatus = status                      # verified_green() re-checks the stored evidence with decide()
        c.execute("insert or replace into knowledge values(?,?,?,?,?,?,?,?,?,?,?)",
                  (h, role, conf, detail, json.dumps(inputs), json.dumps(outputs), kstatus, why, first[0], first[1], ts))
        c.execute("insert or replace into verdict values(?,?,?,?,?,?,?,?,?,?)", (gid, a, h, status, role, why, eng, sc, rk, ts))
        rows.append({"rank": rk, "addr": f"0x{a:08X}", "engine": eng, "status": status, "role": role, "conf": conf,
                     "detail": detail, "why": why, "evidence": E, "same_code": [f"{g} 0x{x:08X}" for g, x in others]})
    c.commit()
    summ = summary_db(c, gid, fm.counts()["total"])
    c.execute("insert into runs(game,ts,n,summary) values(?,?,?,?)", (gid, ts, len(rows), json.dumps(summ)))
    c.commit()
    os.makedirs(os.path.join(KDIR, "reports"), exist_ok=True)
    rep = os.path.join(KDIR, "reports", f"{gid}_{time.strftime('%Y%m%d_%H%M')}.json")
    with open(rep, "w", encoding="utf-8") as f:
        json.dump({"tool": DISPLAY_NAME, "version": VERSION, "game": gid, "ts": ts, "summary": summ, "functions": rows}, f, indent=1)
    log(f"report: {rep}")
    return summ, rows, rep


# ------------------------------------------------------------------------------------------------------------------
# reading the knowledge (the Hub uses these)
# ------------------------------------------------------------------------------------------------------------------
def verified_green(c, gid):
    """{addr: why} for every function of game gid whose code is green in the knowledge DB (own test or same code
    proven elsewhere). Green is re-checked here against the stored evidence, so a hand-edited DB cannot fake it."""
    out = {}
    reds = {}
    for g_, a_ in c.execute("select game, addr from verdict where engine_status='red'"):
        reds.setdefault(g_, set()).add(a_)
    q = """select f.addr, k.hash, k.role_conf, k.why, k.first_game, k.first_addr from func_hash f join knowledge k on k.hash=f.hash
           where f.game=? and k.status='green'"""
    for a, h, conf, why, fg, fa in c.execute(q, (gid,)).fetchall():
        ev = [dict(kind=k, name=n, passed=p) for k, n, p in c.execute("select kind,name,passed from evidence where hash=?", (h,))]
        if a in reds.get(gid, set()):
            continue                          # engine red wins, also for inherited greens
        st, w = decide("yellow", conf, ev)
        if st == "green":
            own = (fg == gid and fa == a)
            out[a] = ("verified: " + w) if own else (f"verified through same code as {fg} 0x{fa:08X}: " + w)
    return out


def engine_verdicts(fm):
    """Hook for fcg_engine.FunctionMap: {addr: {"status": "green", "why": ...}} (only greens; red evidence still wins)."""
    if not os.path.isfile(db_path()):
        return {}
    c = db()
    try:
        return {a: {"status": "green", "why": w} for a, w in verified_green(c, game_id(fm)).items()}
    finally:
        c.close()


def summary_db(c, gid, total):
    g = verified_green(c, gid)
    v = collections.Counter(s for (s,) in c.execute("select status from verdict where game=?", (gid,)))
    own = {a for (a,) in c.execute("select addr from verdict where game=? and status='green'", (gid,))}
    why_y = collections.Counter(re.sub(r":.*", "", w)[:60] for (w,) in c.execute("select why from verdict where game=? and status='yellow'", (gid,)))
    games = c.execute("select count(distinct game), count(*) from func_hash").fetchone()
    return {"tool": DISPLAY_NAME, "game": gid, "total": total, "verified_green": len(g), "verified_green_tested_here": len(own),
            "verified_green_inherited": len(set(g) - own), "tested": sum(v.values()), "tested_green": v["green"],
            "tested_yellow": v["yellow"], "tested_red": v["red"], "understanding_pct": round(100.0 * len(g) / total, 3) if total else 0,
            "yellow_reasons": why_y.most_common(6), "knowledge_hashes": c.execute("select count(*) from knowledge").fetchone()[0],
            "indexed_games": games[0], "indexed_functions": games[1]}


def summary(gid, total=None):
    c = db()
    try:
        if total is None:
            total = c.execute("select count(*) from func_hash where game=?", (gid,)).fetchone()[0]
        return summary_db(c, gid, total)
    finally:
        c.close()


def func_evidence(gid, addr):
    a = int(str(addr).replace("func_", "0x"), 0) if not isinstance(addr, int) else addr
    c = db()
    try:
        r = c.execute("select hash from func_hash where game=? and addr=?", (gid, a)).fetchone()
        if not r:
            return {"addr": f"0x{a:08X}", "known": False, "status": "not analysed yet"}
        h = r[0]
        k = c.execute("select role,role_conf,role_detail,inputs,outputs,status,why,first_game,first_addr,updated from knowledge where hash=?", (h,)).fetchone()
        v = c.execute("select status, why, engine_status, rank from verdict where game=? and addr=?", (gid, a)).fetchone()
        g = verified_green(c, gid)
        ev = [dict(game=x[0], addr=f"0x{x[1]:08X}", kind=x[2], name=x[3], passed=x[4], detail=x[5], source=x[6], ts=x[7]) for x in c.execute(
            "select game,addr,kind,name,passed,detail,source,ts from evidence where hash=? order by kind, id", (h,))]
        same = [f"{x[0]} 0x{x[1]:08X}" for x in c.execute("select game, addr from func_hash where hash=? and not (game=? and addr=?) limit 20", (h, gid, a))]
        d = {"addr": f"0x{a:08X}", "hash": h, "known": bool(k), "same_code": same, "evidence": ev,
             "status": "green" if a in g else (v[0] if v else (k[5] if k else "not analysed yet")),
             "why": g.get(a) or (v[1] if v else (k[6] if k else ""))}
        if k:
            d.update(role=k[0], role_conf=k[1], role_detail=k[2], inputs=json.loads(k[3] or "{}"), outputs=json.loads(k[4] or "{}"),
                     first=f"{k[7]} 0x{k[8]:08X}", updated=k[9])
        if v:
            d.update(engine_status=v[2], rank=v[3])
        return d
    finally:
        c.close()


def ingest_hits(gid, path):
    """A live hit file (saud_func_hits v1: '<t_ms> func_XXXXXXXX <count>') -> dynamic evidence for that game's code."""
    c = db(); n = 0; ts = now()
    hits = collections.Counter()
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"\s*(\d+)\s+func_([0-9A-Fa-f]{8})\s+(\d+)", ln)
        if m:
            hits[int(m.group(2), 16)] += int(m.group(3))
    for a, cnt in hits.items():
        r = c.execute("select hash from func_hash where game=? and addr=?", (gid, a)).fetchone()
        if not r:
            continue
        c.execute("delete from evidence where hash=? and game=? and addr=? and name='hit-while-playing'", (r[0], gid, a))
        c.execute("insert into evidence(hash,game,addr,kind,name,passed,detail,source,ts) values(?,?,?,?,?,?,?,?,?)",
                  (r[0], gid, a, "dynamic", "hit-while-playing", 1, f"{cnt} hits in the live hit file", os.path.basename(path), ts))
        n += 1
    c.commit(); c.close()
    return {"functions": len(hits), "stored": n}


# ------------------------------------------------------------------------------------------------------------------
# Pre-Launch Advisor (Level 2, read-only) + Attempt Ledger + Approval Gate
# ------------------------------------------------------------------------------------------------------------------
ADVISOR_VERSION = "2.0"
MAX_ADVICE_ITEMS = 10
MAX_FIX_FAILURES = 3
ADVISOR_MANIFEST = {
    "name": "saud_function_intelligence",
    "perm_level": 2,
    "perm_level_by": "author",
    "starts_game": False,
    "purpose": "SAUD Function Intelligence and read-only pre-launch advisor: inspects last session logs, FPS, audio, RenderDoc, profiler, lock state, and fix memory; advises only.",
    "perm_reason": "Level 1-2 discovery, diagnosis, and pre-launch advice only; read-only towards all game builds; never launches a game",
}
REQUIRED_ADVICE_FIELDS = (
    "id", "title", "evidence", "likely_cause", "suggested_action",
    "expected_effect", "risk", "level_needed", "past_attempts", "status",
)
VALID_ATTEMPT_RESULTS = ("pass", "fail", "inconclusive")

_RX_ARABIC_DIGITS = re.compile(r"[\u0660-\u0669\u06F0-\u06F9]")
_RX_GPUTIME = re.compile(r"\[sf-gputime\][^\n]*?batches=(\d+)\s+gpu_busy=([0-9.]+)\s*ms/s(?:\s*\((\d+)%\))?")
_RX_MIX_PACE = re.compile(r"\[sf-mixpace\d*\]\s*blocks\s+(\d+)\s+slips:\s*device-full\s+(\d+)\s+device-empty\s+(\d+)\s+late\s+(\d+)(?:[^\n]*?clip\s+(\d+))?")
_RX_AUDIO_RATE = re.compile(r"\[audio-rate\][^\n]*?silent[=:\s]+([0-9.]+)%", re.I)
_RX_AUDIO_RMS = re.compile(r"(?:rms|peak)[=:\s]+(-?[0-9.]+)", re.I)
_RX_FIOS_FAIL = re.compile(r"fios open archive\s+'([^']+)'\s+failed at open:\s*err\s*=\s*(-?\d+)", re.I)
_RX_FS_FAIL = re.compile(r"\[fs\]\s+open FAIL\s+'([^']+)'(?:\s*->\s*'([^']+)')?", re.I)
_RX_FS_OK = re.compile(r"\[fs\]\s+open\s+'([^']+)'\s*->\s*fd\s+(\d+)", re.I)
_RX_PIECES_STAT = re.compile(r"\[saud-pieces\]\s*claims=(\d+)\s+resolved=(\d+)\s+dropped_by_get=(\d+)\s+bytes_differ=(\d+)\s+rejected=(\d+)\s+table_full=(\d+)")
_RX_PIECES_NOCLAIM = re.compile(r"\[saud-pieces\]\s*no free claim for EA\s+(0x[0-9A-Fa-f]+)\s+at LS\s+(0x[0-9A-Fa-f]+)")
_RX_SPU_SMC_TOT = re.compile(r"\[spu-smc\]\s*total hand-offs\s+(\d+)\s*\(distinct sites so far:\s*(\d+)\)")
_RX_SPU_SMC_SITE = re.compile(r"\[spu-smc\]\s*NEW site #(\d+)\s+img=(\d+)\s+entry=(0x[0-9A-Fa-f]+)\s+stop pc=(0x[0-9A-Fa-f]+)")
_RX_RDOC_TARGET = re.compile(r"colour target\s+ResourceId::(\d+)\s+(\d+)x(\d+)\s+draws\s+(\d+)\s*->\s*(.+)")
_RX_PROF_THREAD = re.compile(r"^==\s*thread\s+(\d+):\s*CPU\s+(\d+)\s*ms[^,]*,\s*(\d+)\s*samples,\s*([0-9.]+)%\s*inside the exe")
_RX_PROF_SYM = re.compile(r"^\s+([0-9.]+)%\s+(.+?)\s*$")
_RX_BAT_SET = re.compile(r'^\s*set\s+(?:"([^=]+)=(.*)"|([A-Za-z_][A-Za-z0-9_]*)=(.*))\s*$', re.I)
_RX_SWITCH_TOKEN = re.compile(r"\b(?:SAUD|SF|PS3|FPS|D3D12|RSX|SPU|AUDIO|FP)_[A-Z0-9_]{2,40}\b")


def _ascii_digits(text):
    """Ensure English digits 0-9 only (never Arabic-Indic digits)."""
    s = str(text or "")
    if not _RX_ARABIC_DIGITS.search(s):
        return s
    trans = {}
    for i in range(10):
        trans[0x0660 + i] = ord("0") + i
        trans[0x06F0 + i] = ord("0") + i
    return s.translate(trans)


def _read_json(path, default=None):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def _require_advisor_level2():
    """Enforce Permission Level 2 via hub_levels.py (read-only advice; never opens Level 3-5)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import hub_levels as HL  # noqa: E402
    return HL.require(ADVISOR_MANIFEST)


def _hub_repo_root(hub_dir=HERE):
    return os.path.normpath(os.path.join(hub_dir, "..", "..", ".."))


def _default_game_lock_path(hub_dir=HERE):
    return os.path.join(_hub_repo_root(hub_dir), "SAUD_Universal_Recomp", "GAME_LOCK.txt")


def _lock_state_text(raw):
    t = (raw or "").strip()
    if not t:
        return "empty"
    first = t.splitlines()[0].strip().lower()
    if first == "free" or first.startswith("free ") or first.startswith("free("):
        return "free"
    return "locked"


def _read_salem_approval_readonly(hub_dir=HERE):
    """Read SAUD_APPROVAL from salem_side/salem_levels.py without modifying anything."""
    p = os.path.join(hub_dir, "salem_side", "salem_levels.py")
    out = {"3": "", "4": "", "5": "LOCKED", "source": p if os.path.isfile(p) else "not available"}
    if not os.path.isfile(p):
        return out
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            txt = f.read()
        m = re.search(r"SAUD_APPROVAL\s*=\s*\{([^}]*)\}", txt)
        if m:
            body = m.group(1)
            for lvl in ("3", "4"):
                ml = re.search(rf"\b{lvl}\s*:\s*(['\"])(.*?)\1", body)
                if ml:
                    out[lvl] = ml.group(2).strip()
    except OSError:
        pass
    out["5"] = "LOCKED"
    return out


# ------------------------------------------------------------------------------------------------------------------
# Attempt Ledger (STEP 4)
# ------------------------------------------------------------------------------------------------------------------
def log_attempt(c, game, problem_id, fix_id, build_sha256, before_numbers, after_numbers, result, notes="", ts=None):
    """Record one approved fix attempt into attempt_ledger. Blocks fix after 3 failures for the same problem."""
    res = str(result or "").strip().lower()
    if res not in VALID_ATTEMPT_RESULTS:
        raise ValueError(f"result must be one of {VALID_ATTEMPT_RESULTS}, got {result!r}")
    g = str(game).upper().strip()
    pid = str(problem_id).strip()
    fid = str(fix_id).strip()
    sha = str(build_sha256 or "unknown").strip()
    bj = json.dumps(before_numbers if before_numbers is not None else {}, sort_keys=True)
    aj = json.dumps(after_numbers if after_numbers is not None else {}, sort_keys=True)
    stamp = ts or time.strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "insert into attempt_ledger(game, problem_id, fix_id, build_sha256, before_json, after_json, result, notes, ts) "
        "values(?,?,?,?,?,?,?,?,?)",
        (g, pid, fid, sha, bj, aj, res, str(notes or ""), stamp),
    )
    c.commit()
    st = fix_ledger_status(c, g, pid, fid)
    return {
        "logged": True, "game": g, "problem_id": pid, "fix_id": fid,
        "build_sha256": sha, "result": res, "ts": stamp,
        "fail_count": st["fail_count"], "blocked": st["blocked"], "status": st["status"],
    }


def ledger_entries(c, game=None, problem_id=None, fix_id=None):
    """Read logged attempts from attempt_ledger."""
    q = "select id, game, problem_id, fix_id, build_sha256, before_json, after_json, result, notes, ts from attempt_ledger"
    wh, args = [], []
    if game:
        wh.append("upper(game)=?"); args.append(str(game).upper())
    if problem_id:
        wh.append("problem_id=?"); args.append(str(problem_id))
    if fix_id:
        wh.append("fix_id=?"); args.append(str(fix_id))
    if wh:
        q += " where " + " and ".join(wh)
    q += " order by id asc"
    rows = []
    for r in c.execute(q, args).fetchall():
        try:
            bef = json.loads(r[5]) if r[5] else {}
        except ValueError:
            bef = {}
        try:
            aft = json.loads(r[6]) if r[6] else {}
        except ValueError:
            aft = {}
        rows.append({
            "id": r[0], "game": r[1], "problem_id": r[2], "fix_id": r[3],
            "build_sha256": r[4], "before": bef, "after": aft,
            "result": r[7], "notes": r[8], "ts": r[9], "source": "attempt_ledger",
        })
    return rows


def load_historical_partswitch_attempts(game, hub_dir=HERE):
    """Read-only observation of historical A->B->A results in partswitch_results/ for this game."""
    g = str(game).upper().strip()
    base = os.path.join(hub_dir, "partswitch_results")
    if not os.path.isdir(base):
        return []
    out = []
    for sub in sorted(os.listdir(base)):
        rp = os.path.join(base, sub, "results.json")
        if not os.path.isfile(rp):
            continue
        d = _read_json(rp)
        if not isinstance(d, dict):
            continue
        if str(d.get("profile", "")).upper() != g:
            continue
        sw = d.get("switch") or {}
        sw_id = str(sw.get("id") or sub)
        env = sw.get("env") or {}
        spots = d.get("spots") or {}
        a1_in = (spots.get("A1") or {}).get("inside") or {}
        b_in = (spots.get("B") or {}).get("inside") or {}
        if "water" in str(d.get("tool", "")).lower() and ("FP_KILL" in env or "SAUD_SKIP_FP" in env):
            problem_id = f"{g[:4]}-W1" if g == "BCES00301" else f"{g}-WATER"
            fix_id = "FP_SKIP_DECK"
            # Run B still showed water_visible=True inside the dry deck spot -> failed to fix the deck look
            b_vis = b_in.get("water_visible")
            res = "fail" if b_vis is True else ("pass" if b_vis is False else "inconclusive")
            out.append({
                "game": g,
                "problem_id": problem_id,
                "fix_id": fix_id,
                "switch_id": sw_id,
                "build_sha256": str(((d.get("runs") or {}).get("B") or {}).get("tag") or "historical"),
                "before": {"A1_water_pct": a1_in.get("water_pct"), "A1_water_visible": a1_in.get("water_visible")},
                "after": {"B_water_pct": b_in.get("water_pct"), "B_water_visible": b_in.get("water_visible")},
                "result": res,
                "notes": f"{sw_id} ({', '.join(f'{k}={v}' for k, v in sorted(env.items()))}): {sw.get('name', '')}",
                "ts": str(d.get("made") or ""),
                "source": rp,
            })
    return out


def _merge_attempts(db_rows, extra_rows, game, problem_id=None, fix_id=None):
    g = str(game).upper()
    seen = set()
    merged = []
    for row in list(db_rows) + list(extra_rows or ()):
        if str(row.get("game", "")).upper() != g:
            continue
        if problem_id is not None and row.get("problem_id") != problem_id:
            continue
        if fix_id is not None and row.get("fix_id") != fix_id:
            continue
        key = (row.get("problem_id"), row.get("fix_id"), row.get("ts"), row.get("result"), row.get("notes", "")[:60])
        if key in seen:
            continue
        seen.add(key)
        merged.append(row)
    return merged


def fix_ledger_status(c, game, problem_id, fix_id, extra_attempts=()):
    """Check Attempt Ledger + historical attempts for (game, problem_id, fix_id)."""
    db_rows = ledger_entries(c, game, problem_id, fix_id) if c is not None else []
    rows = _merge_attempts(db_rows, extra_attempts, game, problem_id, fix_id)
    fails = sum(1 for r in rows if r.get("result") == "fail")
    passes = sum(1 for r in rows if r.get("result") == "pass")
    incon = sum(1 for r in rows if r.get("result") == "inconclusive")
    blocked = fails >= MAX_FIX_FAILURES
    if blocked:
        status = "blocked (3 failures)" if fails == MAX_FIX_FAILURES else f"blocked ({fails} failures)"
    elif passes > 0:
        status = f"prior_pass ({passes} pass, {fails} fail)"
    elif fails > 0:
        status = f"prior_fail ({fails} fail, {MAX_FIX_FAILURES - fails} left before block)"
    else:
        status = "no_prior_attempts"
    return {
        "game": str(game).upper(), "problem_id": problem_id, "fix_id": fix_id,
        "total": len(rows), "fail_count": fails, "pass_count": passes, "inconclusive_count": incon,
        "blocked": blocked, "status": status, "attempts": rows,
    }


def is_fix_blocked(c, game, problem_id, fix_id, extra_attempts=()):
    return fix_ledger_status(c, game, problem_id, fix_id, extra_attempts)["blocked"]


def problem_history(c, game, problem_id, known_patterns=None, physics_issues=None, extra_attempts=()):
    """Aggregate study/attempt count and earlier findings so problems studied 2+ times build on prior work."""
    db_rows = ledger_entries(c, game, problem_id) if c is not None else []
    rows = _merge_attempts(db_rows, extra_attempts, game, problem_id)
    findings = []
    studied = len(rows)
    for r in rows:
        findings.append(f"[{r.get('result')}] {r.get('fix_id')} ({r.get('ts', '')}): {r.get('notes', '')[:120]}")
    for iss in (physics_issues or ()):
        if iss.get("id") == problem_id:
            tw = int(iss.get("times_worked") or 0)
            studied = max(studied, tw)
            if iss.get("what_is_known"):
                findings.append(str(iss["what_is_known"])[:220])
            for s in (iss.get("sources") or [])[:4]:
                findings.append("src: " + str(s))
    for pat in (known_patterns or ()):
        if pat.get("id") == problem_id:
            tw = int(pat.get("worked_times") or 0)
            studied = max(studied, tw)
            if pat.get("status"):
                findings.append(f"{pat['id']}: {pat['status']}")
            for s in (pat.get("sources") or [])[:3]:
                findings.append("src: " + str(s))
    return {
        "problem_id": problem_id,
        "studied_count": studied,
        "must_build_on_prior": studied >= 2,
        "attempts": rows,
        "earlier_findings": findings[:8],
    }


# ------------------------------------------------------------------------------------------------------------------
# PNG empty/black render-target check (stdlib PNG decoder + optional PIL fast path)
# ------------------------------------------------------------------------------------------------------------------
def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _inspect_png_black(path):
    """Inspect an exported RenderDoc PNG target to see if it is empty/black. Uses PIL if installed, else stdlib."""
    if not os.path.isfile(path):
        return {"ok": False, "error": "file not found"}
    try:
        from PIL import Image  # optional fast path; never installed by us
        with Image.open(path) as im:
            rgb = im.convert("RGB")
            w, h = rgb.size
            # Downsample very large targets slightly only if huge, or compute exact histogram
            hist = rgb.histogram()
            total = max(1, w * h)
            r_h, g_h, b_h = hist[0:256], hist[256:512], hist[512:768]
            max_r = max((i for i in range(256) if r_h[i]), default=0)
            max_g = max((i for i in range(256) if g_h[i]), default=0)
            max_b = max((i for i in range(256) if b_h[i]), default=0)
            max_rgb = max(max_r, max_g, max_b)
            mean_r = sum(i * r_h[i] for i in range(256)) / total
            mean_g = sum(i * g_h[i] for i in range(256)) / total
            mean_b = sum(i * b_h[i] for i in range(256)) / total
            mean_luma = round(0.299 * mean_r + 0.587 * mean_g + 0.114 * mean_b, 2)
            # Sample pixels (exact for small, strided for large) for near-black pct
            step = max(1, int(math.sqrt(total / 20000))) if total > 25000 else 1
            px = rgb.load()
            black_n = samp_n = 0
            for y in range(0, h, step):
                for x in range(0, w, step):
                    r, g, b = px[x, y]
                    samp_n += 1
                    if r <= 2 and g <= 2 and b <= 2:
                        black_n += 1
            black_pct = round(100.0 * black_n / max(1, samp_n), 2)
            empty = (max_rgb <= 2) or (black_pct >= 99.5)
            return {"ok": True, "width": w, "height": h, "max_rgb": max_rgb, "mean_luma": mean_luma,
                    "black_pct": black_pct, "empty_black": empty}
    except Exception:
        pass
    # Pure-Python stdlib PNG reader (8-bit Gray/RGB/RGBA/Gray+Alpha)
    try:
        with open(path, "rb") as f:
            raw = f.read()
        if raw[:8] != b"\x89PNG\r\n\x1a\n":
            return {"ok": False, "error": "not a PNG"}
        pos, w, h, bit_depth, color_type = 8, 0, 0, 8, 2
        idat = bytearray()
        palette = None
        while pos + 8 <= len(raw):
            length, ctype = struct.unpack(">I4s", raw[pos:pos + 8])
            cdata = raw[pos + 8:pos + 8 + length]
            pos += 12 + length
            if ctype == b"IHDR":
                w, h, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", cdata)
                if bit_depth != 8 or interlace != 0:
                    return {"ok": False, "error": f"unsupported PNG depth={bit_depth} interlace={interlace}"}
            elif ctype == b"PLTE":
                palette = cdata
            elif ctype == b"IDAT":
                idat.extend(cdata)
            elif ctype == b"IEND":
                break
        bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
        bpp = bpp_map.get(color_type)
        if not bpp or w <= 0 or h <= 0:
            return {"ok": False, "error": f"unsupported color_type={color_type}"}
        dec = zlib.decompress(bytes(idat))
        stride = w * bpp
        prev = bytearray(stride)
        max_rgb = 0
        black_n = samp_n = 0
        luma_sum = 0.0
        idx = 0
        step = max(1, h // 128) if (w * h) > 65536 else 1
        for y in range(h):
            ft = dec[idx]; idx += 1
            row = bytearray(dec[idx:idx + stride]); idx += stride
            if ft == 1:
                for i in range(bpp, stride):
                    row[i] = (row[i] + row[i - bpp]) & 0xFF
            elif ft == 2:
                for i in range(stride):
                    row[i] = (row[i] + prev[i]) & 0xFF
            elif ft == 3:
                for i in range(stride):
                    a = row[i - bpp] if i >= bpp else 0
                    row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
            elif ft == 4:
                for i in range(stride):
                    a = row[i - bpp] if i >= bpp else 0
                    b = prev[i]
                    c_ = prev[i - bpp] if i >= bpp else 0
                    row[i] = (row[i] + _paeth(a, b, c_)) & 0xFF
            prev = row
            if y % step != 0:
                continue
            xstep = max(1, w // 128) if (w * h) > 65536 else 1
            for x in range(0, w, xstep):
                o = x * bpp
                if color_type in (0, 4):
                    r = g = b_ = row[o]
                elif color_type == 3 and palette:
                    pi = row[o] * 3
                    r, g, b_ = palette[pi], palette[pi + 1], palette[pi + 2]
                else:
                    r, g, b_ = row[o], row[o + 1], row[o + 2]
                m = max(r, g, b_)
                if m > max_rgb:
                    max_rgb = m
                luma_sum += 0.299 * r + 0.587 * g + 0.114 * b_
                samp_n += 1
                if r <= 2 and g <= 2 and b_ <= 2:
                    black_n += 1
        black_pct = round(100.0 * black_n / max(1, samp_n), 2)
        mean_luma = round(luma_sum / max(1, samp_n), 2)
        empty = (max_rgb <= 2) or (black_pct >= 99.5)
        return {"ok": True, "width": w, "height": h, "max_rgb": max_rgb, "mean_luma": mean_luma,
                "black_pct": black_pct, "empty_black": empty}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ------------------------------------------------------------------------------------------------------------------
# STEP 1: Read the last run (Level 1-2, strictly read-only)
# ------------------------------------------------------------------------------------------------------------------
def find_latest_session(game, hub_dir=HERE):
    """Find newest salem_side/gamewatch_sessions/*_<GAME> folder without touching anything."""
    g = str(game).upper().strip()
    sroot = os.path.join(hub_dir, "salem_side", "gamewatch_sessions")
    if not os.path.isdir(sroot):
        return None
    hits = [os.path.join(sroot, d) for d in os.listdir(sroot)
            if os.path.isdir(os.path.join(sroot, d)) and d.upper().endswith("_" + g)]
    if not hits:
        return None
    return sorted(hits)[-1]


def _parse_bat_env_readonly(bat_path):
    """Extract set K=V switches from a launcher bat without running it."""
    if not bat_path or not os.path.isfile(bat_path):
        return {}, {}
    env, lines_map = {}, {}
    d = os.path.dirname(os.path.abspath(bat_path)) + os.sep
    try:
        with open(bat_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return {}, {}
    for ln_no, ln in enumerate(lines, 1):
        m = _RX_BAT_SET.match(ln)
        if not m:
            continue
        k = (m.group(1) or m.group(3) or "").strip()
        v = (m.group(2) if m.group(1) is not None else (m.group(4) or "")).strip()
        v = v.replace("%~dp0", d)
        v = re.sub(r"%([A-Za-z0-9_]+)%", lambda mm: env.get(mm.group(1), mm.group(0)), v)
        env[k] = v
        lines_map[k] = ln_no
    return env, lines_map


def _parse_window_csv(path):
    """Parse window.csv preserving exact 1-based row numbers."""
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace", newline="") as f:
            rdr = csv.DictReader(f)
            for row_no, r in enumerate(rdr, 2):
                def _flt(k):
                    v = (r.get(k) or "").strip()
                    try:
                        return float(v) if v != "" else None
                    except ValueError:
                        return None
                def _int(k):
                    v = (r.get(k) or "").strip()
                    try:
                        return int(float(v)) if v != "" else None
                    except ValueError:
                        return None
                rows.append({
                    "row": row_no,
                    "t": _flt("t"),
                    "alive": _int("alive"),
                    "fps": _flt("fps"),
                    "draws": _int("draws"),
                    "hung": _int("hung"),
                    "cpu_pct": _flt("cpu_pct"),
                    "rss_mb": _flt("rss_mb"),
                    "title": r.get("title") or "",
                })
    except OSError:
        return []
    return rows


def _parse_renderdoc_dir(root_dir):
    """Inspect a directory for RenderDoc .rdc captures, export_log.txt, scan.json, pixhist.txt, color_*.png."""
    if not root_dir or not os.path.isdir(root_dir):
        return None
    rdcs = sorted(glob.glob(os.path.join(root_dir, "**", "*.rdc"), recursive=True))
    exp_logs = sorted(glob.glob(os.path.join(root_dir, "**", "export_log.txt"), recursive=True))
    scans = sorted(glob.glob(os.path.join(root_dir, "**", "scan.json"), recursive=True))
    pixhists = sorted(glob.glob(os.path.join(root_dir, "**", "pixhist.txt"), recursive=True))
    if not (rdcs or exp_logs or scans):
        return None
    info = {
        "dir": root_dir,
        "rdc_files": rdcs[:4],
        "draw_count": None,
        "passes_count": 0,
        "targets": [],
        "empty_black_targets": [],
        "pixhist_path": pixhists[0] if pixhists else None,
        "export_log_path": exp_logs[0] if exp_logs else None,
        "scan_json_path": scans[0] if scans else None,
    }
    if exp_logs:
        try:
            with open(exp_logs[0], encoding="utf-8", errors="replace") as f:
                txt = f.read()
            md = re.search(r"draws:\s*(\d+)", txt)
            if md:
                info["draw_count"] = int(md.group(1))
            for ln in txt.splitlines():
                mt = _RX_RDOC_TARGET.search(ln)
                if mt:
                    rid, w, h, dr, imgp = mt.group(1), int(mt.group(2)), int(mt.group(3)), int(mt.group(4)), mt.group(5).strip()
                    if not os.path.isfile(imgp):
                        cand = os.path.join(os.path.dirname(exp_logs[0]), os.path.basename(imgp))
                        if os.path.isfile(cand):
                            imgp = cand
                    px = _inspect_png_black(imgp) if os.path.isfile(imgp) else {"ok": False, "error": "png missing"}
                    t_entry = {"resource_id": rid, "size": f"{w}x{h}", "draws": dr, "png": imgp, "pixel_check": px}
                    info["targets"].append(t_entry)
                    if dr == 0 or (px.get("ok") and px.get("empty_black")):
                        info["empty_black_targets"].append(t_entry)
            info["passes_count"] = len(info["targets"])
        except OSError:
            pass
    if scans and info["draw_count"] is None:
        # Read draw_count cleanly (avoid loading massive draws list if huge)
        try:
            with open(scans[0], encoding="utf-8", errors="replace") as f:
                head = f.read(4096)
            md = re.search(r'"draw_count"\s*:\s*(\d+)', head)
            if md:
                info["draw_count"] = int(md.group(1))
            if os.path.getsize(scans[0]) < 8_000_000:
                sc = _read_json(scans[0])
                if isinstance(sc, dict):
                    info["draw_count"] = sc.get("draw_count", info["draw_count"])
                    tset = sorted({str(dr.get("target")) for dr in (sc.get("draws") or []) if dr.get("target") is not None})
                    if tset and not info["passes_count"]:
                        info["passes_count"] = len(tset)
        except OSError:
            pass
    return info


def _parse_profiler_file(path):
    """Parse sf_sampler / sample_when_running profile_*.txt output."""
    if not path or not os.path.isfile(path):
        return None
    threads = []
    cur = None
    in_obj = False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    for ln in lines:
        mt = _RX_PROF_THREAD.match(ln)
        if mt:
            cur = {
                "tid": int(mt.group(1)),
                "cpu_ms": int(mt.group(2)),
                "samples": int(mt.group(3)),
                "in_exe_pct": float(mt.group(4)),
                "top_symbols": [],
                "top_objs": [],
            }
            threads.append(cur)
            in_obj = False
            continue
        if cur is None:
            continue
        if ln.strip().startswith("-- by object file:"):
            in_obj = True
            continue
        if ln.strip().startswith("-- "):
            in_obj = False
            continue
        ms = _RX_PROF_SYM.match(ln)
        if ms:
            pct, sym = float(ms.group(1)), ms.group(2).strip()
            if in_obj:
                if len(cur["top_objs"]) < 5:
                    cur["top_objs"].append({"pct": pct, "obj": sym})
            else:
                if len(cur["top_symbols"]) < 8 and not sym.startswith("<module "):
                    cur["top_symbols"].append({"pct": pct, "symbol": sym})
    return {"path": path, "threads": threads}


def _find_archived_artifacts(game, exe_path, hub_dir=HERE, runs_dir=None):
    """Read-only lookup for archived RenderDoc captures, profiler files, and matching .map files."""
    g = str(game).upper()
    candidates = []
    if runs_dir and os.path.isdir(runs_dir):
        candidates.append(runs_dir)
    groot = os.path.join(_hub_repo_root(hub_dir), "SAUD_Universal_Recomp", g)
    cl1_runs = os.path.join(groot, "cl1", "runs")
    if os.path.isdir(cl1_runs) and cl1_runs not in candidates:
        candidates.append(cl1_runs)
    # 1. Existing .map file elsewhere
    found_map = None
    if exe_path:
        map_name = os.path.splitext(os.path.basename(exe_path))[0] + ".map"
        search_roots = [os.path.dirname(exe_path), os.path.join(groot, "cl1"), groot]
        if runs_dir:
            search_roots.insert(0, os.path.dirname(runs_dir))
        for sr in search_roots:
            if not sr or not os.path.isdir(sr):
                continue
            direct = os.path.join(sr, map_name)
            if os.path.isfile(direct):
                found_map = direct
                break
            for sub in sorted(glob.glob(os.path.join(sr, "bld*", map_name))):
                if os.path.isfile(sub):
                    found_map = sub
                    break
            if found_map:
                break
    # 2. Archived RenderDoc & profiler runs
    arch_rdoc = None
    arch_prof = None
    for rdir in candidates:
        subdirs = sorted([os.path.join(rdir, d) for d in os.listdir(rdir) if os.path.isdir(os.path.join(rdir, d))],
                         key=lambda p: os.path.getmtime(p), reverse=True)
        for sd in subdirs:
            bn = os.path.basename(sd).lower()
            if arch_rdoc is None and ("rdc" in bn or os.path.isdir(os.path.join(sd, "rdoc"))):
                parsed = _parse_renderdoc_dir(sd)
                if parsed:
                    arch_rdoc = parsed
            if arch_prof is None and ("sampler" in bn or "prof" in bn):
                profs = sorted(glob.glob(os.path.join(sd, "profile_*.txt")) + glob.glob(os.path.join(sd, "sampler_profile.txt")))
                if profs:
                    arch_prof = _parse_profiler_file(profs[-1])
            if arch_rdoc and arch_prof:
                break
    return found_map, arch_rdoc, arch_prof


def _parse_game_log(log_path, session_dir):
    """Parse game.log / boot_*.log / play_last.log with exact 1-based line numbers."""
    res = {
        "path": log_path,
        "line_count": 0,
        "audio": {
            "out_configure_line": None,
            "init_line": None,
            "buffer_line": None,
            "port_config_line": None,
            "port_config_status": None,
            "mix_thread_line": None,
            "port_open_line": None,
            "port_start_line": None,
            "init_fail_lines": [],
            "mix_blocks": 0,
            "mix_device_full": 0,
            "mix_device_empty": 0,
            "mix_late": 0,
            "mix_clip": 0,
            "mix_last_line": None,
            "audio_rate_lines": [],
            "silent_pct_samples": [],
            "rms_peak_samples": [],
            "mix_f32_path": None,
            "mix_f32_peak": None,
            "muted_or_disabled": [],
        },
        "gpu_busy": [],
        "file_open_fails": [],
        "file_open_ok": [],
        "sdl3_missing_line": None,
        "pieces_last": None,
        "pieces_noclaim_lines": [],
        "spu_smc_last": None,
        "spu_smc_sites": [],
        "condhandoff_last": None,
        "vbase_last": None,
        "fatal_lines": [],
        "log_tags": collections.Counter(),
    }
    if not log_path or not os.path.isfile(log_path):
        return res
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return res
    res["line_count"] = len(lines)
    au = res["audio"]
    for ln_no, ln in enumerate(lines, 1):
        # Tag counter
        mtag = re.match(r"^\s*\[([A-Za-z0-9_\-]+)\]", ln)
        if mtag:
            res["log_tags"][mtag.group(1)] += 1
        low = ln.lower()
        # Audio chain
        if "AudioOutConfigure" in ln and "-> ok" in ln and au["out_configure_line"] is None:
            au["out_configure_line"] = ln_no
        elif "[cellAudio] Init()" in ln and au["init_line"] is None:
            au["init_line"] = ln_no
        elif "audio device buffer" in low and au["buffer_line"] is None:
            au["buffer_line"] = ln_no
        elif "[cellAudio] GetPortConfig" in ln and au["port_config_line"] is None:
            au["port_config_line"] = ln_no
            ms = re.search(r"status=([A-Z_]+)", ln)
            au["port_config_status"] = ms.group(1) if ms else "UNKNOWN"
        elif "[cellAudio] Mixing thread started" in ln and au["mix_thread_line"] is None:
            au["mix_thread_line"] = ln_no
        elif "[cellAudio] PortOpen(" in ln and au["port_open_line"] is None:
            au["port_open_line"] = ln_no
        elif "[cellAudio] PortStart(" in ln and au["port_start_line"] is None:
            au["port_start_line"] = ln_no
        if ("cellaudio" in low or "audioout" in low or "wasapi" in low or "xaudio" in low) and (
                "fail" in low or "error" in low or "could not open" in low or "init failed" in low):
            if "failed 0" not in low:
                au["init_fail_lines"].append({"line": ln_no, "text": ln.strip()[:220]})
        if "ps3_no_audio" in low or "ps3_mute" in low or "audio muted" in low or "audio disabled" in low:
            au["muted_or_disabled"].append({"line": ln_no, "text": ln.strip()[:200]})
        mm = _RX_MIX_PACE.search(ln)
        if mm:
            au["mix_blocks"] = int(mm.group(1))
            au["mix_device_full"] = int(mm.group(2))
            au["mix_device_empty"] = int(mm.group(3))
            au["mix_late"] = int(mm.group(4))
            au["mix_clip"] = int(mm.group(5) or 0)
            au["mix_last_line"] = ln_no
        mar = _RX_AUDIO_RATE.search(ln)
        if mar:
            au["audio_rate_lines"].append({"line": ln_no, "text": ln.strip()[:220]})
            au["silent_pct_samples"].append(float(mar.group(1)))
            mrms = _RX_AUDIO_RMS.search(ln)
            if mrms:
                au["rms_peak_samples"].append(float(mrms.group(1)))
        # GPU busy
        mg = _RX_GPUTIME.search(ln)
        if mg:
            res["gpu_busy"].append({
                "line": ln_no,
                "batches": int(mg.group(1)),
                "gpu_busy_ms_s": float(mg.group(2)),
                "pct": int(mg.group(3)) if mg.group(3) else round(float(mg.group(2)) / 10.0, 1),
            })
        # File opens
        mf1 = _RX_FIOS_FAIL.search(ln)
        if mf1:
            res["file_open_fails"].append({
                "line": ln_no, "kind": "fios", "path": mf1.group(1),
                "basename": os.path.basename(mf1.group(1).replace("\\", "/")).lower(),
                "err": mf1.group(2), "text": ln.strip()[:220],
            })
        mf2 = _RX_FS_FAIL.search(ln)
        if mf2:
            res["file_open_fails"].append({
                "line": ln_no, "kind": "fs", "path": mf2.group(1),
                "basename": os.path.basename(mf2.group(1).replace("\\", "/")).lower(),
                "err": "open FAIL", "text": ln.strip()[:220],
            })
        mok = _RX_FS_OK.search(ln)
        if mok:
            res["file_open_ok"].append({
                "line": ln_no, "path": mok.group(1),
                "basename": os.path.basename(mok.group(1).replace("\\", "/")).lower(),
                "fd": int(mok.group(2)), "text": ln.strip()[:220],
            })
        if "SDL3.dll not found" in ln and res["sdl3_missing_line"] is None:
            res["sdl3_missing_line"] = ln_no
        # SPU / pieces / sync / vbase
        mp = _RX_PIECES_STAT.search(ln)
        if mp:
            res["pieces_last"] = {
                "line": ln_no, "claims": int(mp.group(1)), "resolved": int(mp.group(2)),
                "dropped_by_get": int(mp.group(3)), "bytes_differ": int(mp.group(4)),
                "rejected": int(mp.group(5)), "table_full": int(mp.group(6)),
            }
        mnc = _RX_PIECES_NOCLAIM.search(ln)
        if mnc and len(res["pieces_noclaim_lines"]) < 12:
            res["pieces_noclaim_lines"].append({"line": ln_no, "ea": mnc.group(1), "ls": mnc.group(2)})
        msmc = _RX_SPU_SMC_TOT.search(ln)
        if msmc:
            res["spu_smc_last"] = {"line": ln_no, "handoffs": int(msmc.group(1)), "distinct_sites": int(msmc.group(2))}
        msite = _RX_SPU_SMC_SITE.search(ln)
        if msite and len(res["spu_smc_sites"]) < 30:
            res["spu_smc_sites"].append({"line": ln_no, "site": int(msite.group(1)), "entry": msite.group(3), "stop_pc": msite.group(4)})
        if "[saud-condhandoff]" in ln:
            res["condhandoff_last"] = {"line": ln_no, "text": ln.strip()[:200]}
        if "[saud-vbase]" in ln:
            res["vbase_last"] = {"line": ln_no, "text": ln.strip()[:200]}
        # Real fatal/crash/hang lines (ignore "failed 0")
        if re.search(r"(\[sf-crash\]|access violation|\bhalted=1\b|\bpanic\b|\bfatal\b|unresolved import)", low):
            if len(res["fatal_lines"]) < 10:
                res["fatal_lines"].append({"line": ln_no, "text": ln.strip()[:220]})
    # Check for mix.f32 in session_dir (non-silent float32 PCM verification)
    if session_dir and os.path.isdir(session_dir):
        mf32 = os.path.join(session_dir, "mix.f32")
        if os.path.isfile(mf32) and os.path.getsize(mf32) >= 4:
            au["mix_f32_path"] = mf32
            try:
                with open(mf32, "rb") as f:
                    raw = f.read(min(os.path.getsize(mf32), 4 * 1024 * 1024))
                cnt = len(raw) // 4
                if cnt > 0:
                    vals = struct.unpack(f"<{cnt}f", raw[:cnt * 4])
                    au["mix_f32_peak"] = round(max((abs(v) for v in vals if math.isfinite(v)), default=0.0), 6)
            except OSError:
                pass
    return res


def _match_fix_memory(fix_memory_path, switches, log_tags, game):
    """Cross-reference switches and log tags against hub_cache/fix_memory.json (read-only)."""
    fm = _read_json(fix_memory_path)
    if not isinstance(fm, dict):
        return []
    entries = fm.get("entries") or []
    wanted = {k.upper() for k in switches} | {f"[{t}]".upper() for t in log_tags if t.startswith(("saud-", "sf-"))}
    if not wanted:
        return []
    by_tok = collections.defaultdict(list)
    g_up = str(game).upper()
    for e in entries:
        txt = " ".join(str(e.get(k, "")) for k in ("heading", "text", "summary", "line_text"))
        if not txt:
            continue
        tu = txt.upper()
        for tok in wanted:
            if tok in tu:
                if len(by_tok[tok]) < 4:
                    by_tok[tok].append({
                        "file": e.get("file") or e.get("source") or "",
                        "line": e.get("line") or 0,
                        "heading": (e.get("heading") or "")[:140],
                        "kind": e.get("kind") or "",
                        "game_match": g_up in tu,
                    })
    hits = []
    for tok, rows in sorted(by_tok.items()):
        rows.sort(key=lambda r: (0 if r["game_match"] else 1, r["file"], r["line"]))
        hits.append({"token": tok, "count": len(rows), "first": rows[0], "matches": rows})
    return hits


def collect_session(
    game,
    session_dir=None,
    hub_dir=HERE,
    lock_path=None,
    fix_memory_path=None,
    known_patterns_path=None,
    physics_profile_path=None,
    runs_dir=None,
):
    """STEP 1 (Level 1-2, read-only): read newest session data and list every missing source as 'not available'."""
    _require_advisor_level2()
    g = str(game).upper().strip()
    sdir = session_dir or find_latest_session(g, hub_dir)
    sources = {}
    summary_data = None
    summary_path = os.path.join(sdir, "summary.json") if sdir else None
    if summary_path and os.path.isfile(summary_path):
        summary_data = _read_json(summary_path)
        sources["gamewatch_summary"] = {"status": "available", "path": summary_path}
    else:
        sources["gamewatch_summary"] = {"status": "not available", "reason": "no summary.json in session directory"}

    # window.csv
    wcsv_path = os.path.join(sdir, "window.csv") if sdir else None
    wrows = []
    if wcsv_path and os.path.isfile(wcsv_path):
        wrows = _parse_window_csv(wcsv_path)
        sources["window_csv"] = {"status": "available", "path": wcsv_path, "rows": len(wrows)}
    else:
        sources["window_csv"] = {"status": "not available", "reason": "no window.csv in session directory"}

    # timeline.jsonl
    tl_path = os.path.join(sdir, "timeline.jsonl") if sdir else None
    timeline = []
    if tl_path and os.path.isfile(tl_path):
        try:
            with open(tl_path, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    ln = ln.strip()
                    if ln:
                        timeline.append(json.loads(ln))
        except Exception:
            pass
        sources["timeline_jsonl"] = {"status": "available", "path": tl_path, "events": len(timeline)}
    else:
        sources["timeline_jsonl"] = {"status": "not available", "reason": "no timeline.jsonl in session directory"}

    # Error logs: game.log -> boot_*.log -> play_last.log
    log_path = None
    if sdir and os.path.isdir(sdir):
        for cand in [os.path.join(sdir, "game.log")] + sorted(glob.glob(os.path.join(sdir, "boot_*.log"))) + [os.path.join(sdir, "play_last.log")]:
            if os.path.isfile(cand):
                log_path = cand
                break
    log_data = _parse_game_log(log_path, sdir) if log_path else _parse_game_log(None, sdir)
    if log_path:
        sources["error_log"] = {"status": "available", "path": log_path, "lines": log_data["line_count"]}
    else:
        sources["error_log"] = {"status": "not available", "reason": "no game.log / boot_*.log / play_last.log found"}

    # Shots
    shots_dir = os.path.join(sdir, "shots") if sdir else None
    shot_files = sorted(glob.glob(os.path.join(shots_dir, "*.png"))) if (shots_dir and os.path.isdir(shots_dir)) else []
    if shot_files:
        sources["shots"] = {"status": "available", "path": shots_dir, "count": len(shot_files)}
    else:
        sources["shots"] = {"status": "not available", "reason": "no shots/*.png in session directory"}

    # GAME_LOCK (strictly read-only)
    lpath = lock_path or _default_game_lock_path(hub_dir)
    lock_before_path = os.path.join(sdir, "GAME_LOCK.before.txt") if sdir else None
    lock_before_txt = None
    if lock_before_path and os.path.isfile(lock_before_path):
        with open(lock_before_path, encoding="utf-8", errors="replace") as f:
            lock_before_txt = f.read().strip()
    lock_now_txt = None
    if lpath and os.path.isfile(lpath):
        with open(lpath, encoding="utf-8", errors="replace") as f:
            lock_now_txt = f.read().strip()
    lock_info = {
        "lock_path": lpath,
        "lock_now_text": lock_now_txt,
        "lock_now_state": _lock_state_text(lock_now_txt) if lock_now_txt is not None else "not available",
        "lock_before_path": lock_before_path if (lock_before_path and os.path.isfile(lock_before_path)) else None,
        "lock_before_text": lock_before_txt,
        "lock_before_state": _lock_state_text(lock_before_txt) if lock_before_txt is not None else "not available",
        "lock_restored": summary_data.get("lock_restored") if isinstance(summary_data, dict) else None,
    }
    if lock_now_txt is not None:
        sources["game_lock"] = {"status": "available", "path": lpath, "state": lock_info["lock_now_state"]}
    else:
        sources["game_lock"] = {"status": "not available", "reason": f"GAME_LOCK.txt not found at {lpath}"}

    # Exe, base_bat switches, and .map check
    exe_path = (summary_data or {}).get("exe") or ""
    exe_sha = (summary_data or {}).get("exe_sha256") or "unknown"
    base_bat = (summary_data or {}).get("base_bat") or ""
    bat_env, bat_lines = _parse_bat_env_readonly(base_bat)
    preflight_board = _read_json(os.path.join(sdir, "preflight_board.json")) if sdir else None
    if not bat_env and isinstance(preflight_board, dict):
        bat_env = dict(((preflight_board.get("spec") or {}).get("env")) or {})

    # RenderDoc in session vs archived
    rdoc_session = _parse_renderdoc_dir(sdir) if sdir else None
    if rdoc_session:
        sources["renderdoc_session"] = {
            "status": "available", "path": rdoc_session["dir"],
            "draw_count": rdoc_session["draw_count"], "passes": rdoc_session["passes_count"],
            "empty_black_targets": len(rdoc_session["empty_black_targets"]),
        }
    else:
        sources["renderdoc_session"] = {"status": "not available", "reason": "no .rdc capture or export inside this session folder"}

    # Profiler in session vs archived
    prof_session = None
    if sdir and os.path.isdir(sdir):
        pfiles = sorted(glob.glob(os.path.join(sdir, "sampler_profile.txt")) + glob.glob(os.path.join(sdir, "profile_*.txt")))
        if pfiles:
            prof_session = _parse_profiler_file(pfiles[-1])
    if prof_session:
        sources["profiler_session"] = {"status": "available", "path": prof_session["path"], "threads": len(prof_session["threads"])}
    else:
        sreason = ((summary_data or {}).get("sampler") or {}).get("reason") or "no sampler_profile.txt / profile_*.txt in session folder"
        sources["profiler_session"] = {"status": "not available", "reason": sreason}

    # Exe .map check & archived artifacts lookup
    exe_map_expected = (os.path.splitext(exe_path)[0] + ".map") if exe_path else ""
    exe_map_present = bool(exe_map_expected and os.path.isfile(exe_map_expected))
    found_map_elsewhere, arch_rdoc, arch_prof = _find_archived_artifacts(g, exe_path, hub_dir, runs_dir)
    if found_map_elsewhere and exe_map_expected and os.path.normcase(found_map_elsewhere) == os.path.normcase(exe_map_expected):
        found_map_elsewhere = None
    if exe_map_present:
        sources["exe_map"] = {"status": "available", "path": exe_map_expected, "bytes": os.path.getsize(exe_map_expected)}
    else:
        sources["exe_map"] = {
            "status": "not available",
            "reason": f"missing link map next to exe ({os.path.basename(exe_map_expected) if exe_map_expected else 'unknown'})",
            "existing_elsewhere": found_map_elsewhere,
        }
    if arch_rdoc:
        sources["renderdoc_archived"] = {
            "status": "available (archived, prior build)", "path": arch_rdoc["dir"],
            "draw_count": arch_rdoc["draw_count"], "passes": arch_rdoc["passes_count"],
            "empty_black_targets": len(arch_rdoc["empty_black_targets"]),
        }
    if arch_prof:
        sources["profiler_archived"] = {
            "status": "available (archived, prior build)", "path": arch_prof["path"],
            "threads": len(arch_prof["threads"]),
        }

    # Audio non-silent telemetry source status
    au = log_data["audio"]
    if au["audio_rate_lines"] or au["mix_f32_path"]:
        sources["audio_telemetry"] = {
            "status": "available",
            "path": au["mix_f32_path"] or log_path,
            "audio_rate_samples": len(au["audio_rate_lines"]),
            "mix_f32_peak": au["mix_f32_peak"],
        }
    else:
        sources["audio_telemetry"] = {
            "status": "not available",
            "reason": "no AUDIO_RATE=1 log telemetry and no mix.f32 sample capture in this session",
        }

    # Knowledge sources (read-only)
    fm_path = fix_memory_path if fix_memory_path is not None else os.path.join(hub_dir, "hub_cache", "fix_memory.json")
    kp_path = known_patterns_path if known_patterns_path is not None else os.path.join(hub_dir, "learned", "known_patterns.json")
    pp_path = physics_profile_path if physics_profile_path is not None else os.path.join(hub_dir, "inspectors", "physics", "physics_profiles", f"{g}.json")
    fm_hits = _match_fix_memory(fm_path, bat_env, log_data["log_tags"], g) if os.path.isfile(fm_path) else []
    kp_data = _read_json(kp_path) if os.path.isfile(kp_path) else None
    pp_data = _read_json(pp_path) if os.path.isfile(pp_path) else None
    if os.path.isfile(fm_path):
        sources["fix_memory"] = {"status": "available", "path": fm_path, "matched_tokens": len(fm_hits)}
    else:
        sources["fix_memory"] = {"status": "not available", "reason": "fix_memory.json not found"}
    if os.path.isfile(pp_path):
        sources["physics_profile"] = {"status": "available", "path": pp_path, "known_issues": len((pp_data or {}).get("known_issues") or [])}
    else:
        sources["physics_profile"] = {"status": "not available", "reason": f"no physics_profiles/{g}.json"}

    return {
        "game": g,
        "session_dir": sdir,
        "exe": exe_path,
        "exe_sha256": exe_sha,
        "base_bat": base_bat,
        "bat_env": bat_env,
        "bat_lines": bat_lines,
        "summary": summary_data,
        "window_rows": wrows,
        "timeline": timeline,
        "log": log_data,
        "lock": lock_info,
        "exe_map": {
            "expected": exe_map_expected,
            "present": exe_map_present,
            "elsewhere": found_map_elsewhere,
            "elsewhere_bytes": os.path.getsize(found_map_elsewhere) if (found_map_elsewhere and os.path.isfile(found_map_elsewhere)) else None,
        },
        "renderdoc_session": rdoc_session,
        "renderdoc_archived": arch_rdoc,
        "profiler_session": prof_session,
        "profiler_archived": arch_prof,
        "fix_memory_hits": fm_hits,
        "known_patterns": (kp_data or {}).get("patterns", []) + (kp_data or {}).get("problems", []) if isinstance(kp_data, dict) else [],
        "physics_profile": pp_data,
        "sources": sources,
    }


# ------------------------------------------------------------------------------------------------------------------
# STEP 2 & 3: Pre-Launch Advice Analyzer + Ranking + Approval Gate
# ------------------------------------------------------------------------------------------------------------------
def _percentile(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = max(0, min(len(s) - 1, int(math.floor(p * (len(s) - 1)))))
    return round(s[idx], 2)


def _analyze_audio(data):
    """Classify audio strictly into init_failed / initialised_silent / initialised_unverified / ok_non_silent / not_available."""
    log = data["log"]
    if not log.get("path"):
        return {"state": "not_available", "evidence": "error_log: not available"}
    au = log["audio"]
    env = data.get("bat_env") or {}
    has_mixer = bool(au["mix_thread_line"] or au["mix_blocks"] > 0)
    chain_ok = bool(au["init_line"] and au["port_open_line"] and au["port_start_line"] and has_mixer)
    log_name = os.path.basename(log["path"])

    # Case 1: Init failed or audio device disabled
    if str(env.get("PS3_NO_AUDIO", "")).strip() in ("1", "true", "yes") or au["init_fail_lines"] or not chain_ok:
        missing = []
        if not au["init_line"]:
            missing.append("cellAudio Init()")
        if not au["port_open_line"]:
            missing.append("PortOpen")
        if not au["port_start_line"]:
            missing.append("PortStart")
        if not has_mixer:
            missing.append("Mixing thread")
        ev_parts = []
        if au["init_fail_lines"]:
            f0 = au["init_fail_lines"][0]
            ev_parts.append(f"{log_name}:L{f0['line']} ({f0['text']})")
        if missing:
            ev_parts.append(f"{log_name}: missing init chain step(s): {', '.join(missing)}")
        if str(env.get("PS3_NO_AUDIO", "")).strip() in ("1", "true", "yes"):
            ev_parts.append("launcher sets PS3_NO_AUDIO=1")
        return {"state": "init_failed", "missing_steps": missing, "evidence": "; ".join(ev_parts)}

    # Build init-ok citation
    cites = [f"{log_name}:L{x}" for x in (
        au["out_configure_line"], au["init_line"], au["port_config_line"],
        au["mix_thread_line"], au["port_open_line"], au["port_start_line"],
    ) if x]
    mix_cite = (f"{log_name}:L{au['mix_last_line']} blocks={au['mix_blocks']} "
                f"device-full={au['mix_device_full']} device-empty={au['mix_device_empty']} late={au['mix_late']}") if au["mix_last_line"] else "no mixpace lines"

    # Case 2: Initialised, but proven SILENT (muted switch, 99%+ silent in [audio-rate], or mix.f32 peak == 0)
    muted_sw = str(env.get("PS3_MUTE", "")).strip() in ("1", "true", "yes")
    rate_silent = bool(au["silent_pct_samples"] and (sum(au["silent_pct_samples"]) / len(au["silent_pct_samples"])) >= 99.0)
    f32_silent = (au["mix_f32_peak"] is not None and au["mix_f32_peak"] < 1e-5)
    if muted_sw or rate_silent or f32_silent:
        why_s = []
        if muted_sw:
            why_s.append("launcher sets PS3_MUTE=1")
        if rate_silent:
            avg_s = round(sum(au["silent_pct_samples"]) / len(au["silent_pct_samples"]), 2)
            l0 = au["audio_rate_lines"][0]["line"]
            why_s.append(f"{log_name}:L{l0} [audio-rate] avg silent={avg_s}%")
        if f32_silent:
            why_s.append(f"mix.f32 peak={au['mix_f32_peak']} (< 1e-5)")
        return {
            "state": "initialised_silent",
            "init_cites": cites,
            "mix_summary": mix_cite,
            "evidence": f"init ok ({', '.join(cites[:4])}); {mix_cite}; SILENT: {'; '.join(why_s)}",
        }

    # Case 3: Initialised AND verified non-silent
    rate_active = bool(au["silent_pct_samples"] and (sum(au["silent_pct_samples"]) / len(au["silent_pct_samples"])) < 99.0)
    f32_active = (au["mix_f32_peak"] is not None and au["mix_f32_peak"] >= 1e-5)
    if rate_active or f32_active:
        ver_s = []
        if rate_active:
            avg_s = round(sum(au["silent_pct_samples"]) / len(au["silent_pct_samples"]), 2)
            ver_s.append(f"[audio-rate] avg silent={avg_s}%")
        if f32_active:
            ver_s.append(f"mix.f32 peak={au['mix_f32_peak']}")
        return {
            "state": "ok_non_silent",
            "init_cites": cites,
            "mix_summary": mix_cite,
            "slips_high": au["mix_device_empty"] > 10 or au["mix_late"] > 50,
            "evidence": f"init ok ({', '.join(cites[:4])}); {mix_cite}; verified non-silent ({'; '.join(ver_s)})",
        }

    # Case 4: Initialised & mixer ran, but non-silent output was NOT measured
    return {
        "state": "initialised_unverified",
        "init_cites": cites,
        "mix_summary": mix_cite,
        "mix_blocks": au["mix_blocks"],
        "device_empty": au["mix_device_empty"],
        "late": au["mix_late"],
        "device_full": au["mix_device_full"],
        "evidence": f"init ok ({', '.join(cites)}); {mix_cite}; AUDIO_RATE/mix.f32: not available",
    }


def _scene_stats(rows):
    if not rows:
        return None
    fps_vals = [r["fps"] for r in rows if r["fps"] is not None]
    dr_vals = [r["draws"] for r in rows if r["draws"] is not None]
    cpu_vals = [r["cpu_pct"] for r in rows if r["cpu_pct"] is not None]
    t_vals = [r["t"] for r in rows if r["t"] is not None]
    min_row = min((r for r in rows if r["fps"] is not None), key=lambda x: x["fps"], default=None)
    max_row = max((r for r in rows if r["fps"] is not None), key=lambda x: x["fps"], default=None)
    return {
        "samples": len(rows),
        "row_range": f"R{rows[0]['row']}-R{rows[-1]['row']}",
        "t_range": [t_vals[0], t_vals[-1]] if t_vals else None,
        "avg_fps": round(sum(fps_vals) / len(fps_vals), 2) if fps_vals else None,
        "min_fps": round(min(fps_vals), 2) if fps_vals else None,
        "min_row": min_row["row"] if min_row else None,
        "min_t": min_row["t"] if min_row else None,
        "min_draws": min_row["draws"] if min_row else None,
        "max_fps": round(max(fps_vals), 2) if fps_vals else None,
        "max_draws_at_max_fps": max_row["draws"] if max_row else None,
        "p5_fps": _percentile(fps_vals, 0.05),
        "avg_draws": round(sum(dr_vals) / len(dr_vals), 1) if dr_vals else None,
        "min_draws_all": min(dr_vals) if dr_vals else None,
        "max_draws_all": max(dr_vals) if dr_vals else None,
        "avg_cpu_pct": round(sum(cpu_vals) / len(cpu_vals), 2) if cpu_vals else None,
        "min_cpu_pct": round(min(cpu_vals), 2) if cpu_vals else None,
        "max_cpu_pct": round(max(cpu_vals), 2) if cpu_vals else None,
    }


def _analyze_fps(data):
    """Split window.csv into Title/Menu vs Gameplay windows and compare against GPU busy ms/s."""
    rows = [r for r in data.get("window_rows", []) if r["fps"] is not None]
    if not rows:
        return {"available": False}
    title_rows = [r for r in rows if (r["draws"] is None or r["draws"] <= 50)]
    play_rows = [r for r in rows if (r["draws"] is not None and r["draws"] > 50)]
    light_play = [r for r in play_rows if r["draws"] <= 1000]
    heavy_play = [r for r in play_rows if r["draws"] > 1500]
    title_st = _scene_stats(title_rows)
    play_st = _scene_stats(play_rows)
    light_st = _scene_stats(light_play)
    heavy_st = _scene_stats(heavy_play)

    gpu_rows = data["log"].get("gpu_busy") or []
    gpu_avg = round(sum(x["gpu_busy_ms_s"] for x in gpu_rows) / len(gpu_rows), 1) if gpu_rows else None
    gpu_peak = max(gpu_rows, key=lambda x: x["gpu_busy_ms_s"], default=None) if gpu_rows else None
    if gpu_avg is None and isinstance(data.get("summary"), dict):
        gb = data["summary"].get("gpu_busy_ms_per_s") or {}
        if gb.get("avg") is not None:
            gpu_avg = float(gb["avg"])

    target = play_st or _scene_stats(rows)
    has_drops = bool(target and ((target["avg_fps"] is not None and target["avg_fps"] < 55.0) or (target["min_fps"] is not None and target["min_fps"] < 40.0)))
    has_session_prof = data.get("profiler_session") is not None

    if gpu_avg is None:
        bound = "unknown (inference only: GPU busy ms/s not available)"
        is_inference = True
    elif gpu_avg >= 800.0 or (gpu_peak and gpu_peak["gpu_busy_ms_s"] >= 920.0 and target["avg_fps"] < 50.0):
        bound = "GPU-bound"
        is_inference = False
    elif gpu_avg < 400.0 and has_drops:
        bound = "CPU/emulation-bound"
        is_inference = not has_session_prof  # GPU-idle is measured; exact hot CPU thread is inferred without session sampler
    else:
        bound = "mixed CPU+GPU"
        is_inference = not has_session_prof

    return {
        "available": True,
        "title": title_st,
        "gameplay": play_st,
        "light_gameplay": light_st,
        "heavy_gameplay": heavy_st,
        "gpu_samples": len(gpu_rows),
        "gpu_avg_ms_s": gpu_avg,
        "gpu_peak": gpu_peak,
        "has_drops": has_drops,
        "bottleneck": bound,
        "is_inference": is_inference,
        "has_session_profiler": has_session_prof,
    }


def _analyze_file_opens(data):
    """Separate genuinely unresolved file-open failures from fallback opens that succeeded later."""
    fails = data["log"].get("file_open_fails") or []
    oks = data["log"].get("file_open_ok") or []
    ok_by_base = collections.defaultdict(list)
    for o in oks:
        ok_by_base[o["basename"]].append(o)
    resolved = []
    unresolved = []
    seen_res = set()
    seen_unres = set()
    for f in fails:
        bn = f["basename"]
        later = [o for o in ok_by_base.get(bn, ()) if o["line"] > f["line"]]
        if later:
            key = (bn, later[0]["line"])
            if key not in seen_res:
                seen_res.add(key)
                resolved.append({"fail": f, "fallback_ok": later[0]})
        else:
            key = (bn, f["path"])
            if key not in seen_unres:
                seen_unres.add(key)
                unresolved.append(f)
    return resolved, unresolved


def _score_item(ev_str, exp_eff, past_ok, low_risk):
    total = int(ev_str) + int(exp_eff) + int(past_ok) + int(low_risk)
    return total, {
        "evidence_strength": int(ev_str),
        "expected_effect": int(exp_eff),
        "past_success": int(past_ok),
        "low_risk": int(low_risk),
    }


def analyze_session(data, conn=None, approval_ids=None, hub_dir=HERE):
    """STEP 2 & 3: Build prioritized advice list (max 10), enforce Attempt Ledger 3-failure block & Approval Gate."""
    _require_advisor_level2()
    g = data["game"]
    own_conn = False
    c = conn
    if c is None:
        c = db()
        own_conn = True
    try:
        hist_attempts = load_historical_partswitch_attempts(g, hub_dir)
        kp_list = data.get("known_patterns") or []
        pp_issues = (data.get("physics_profile") or {}).get("known_issues") or []
        summary_data = data.get("summary") or {}
        log_name = os.path.basename(data["log"]["path"]) if data["log"].get("path") else "game.log"

        candidates = []
        blocked_fixes = []

        def _add_item(
            item_id, problem_id, fix_id, title, evidence, likely_cause, suggested_action,
            expected_effect, risk, level_needed, score_tuple,
        ):
            # Never allow Level 5 suggestions
            lvl = max(2, min(4, int(level_needed)))
            fls = fix_ledger_status(c, g, problem_id, fix_id, hist_attempts)
            ph = problem_history(c, g, problem_id, kp_list, pp_issues, hist_attempts)
            past_summary = {
                "fix_status": fls["status"],
                "fix_fail_count": fls["fail_count"],
                "fix_pass_count": fls["pass_count"],
                "problem_studied_count": ph["studied_count"],
                "must_build_on_prior": ph["must_build_on_prior"],
                "earlier_findings": ph["earlier_findings"][:4],
                "records": fls["attempts"][-5:],
            }
            sc_total, sc_brk = _score_item(*score_tuple)
            entry = {
                "id": _ascii_digits(item_id),
                "problem_id": _ascii_digits(problem_id),
                "fix_id": _ascii_digits(fix_id),
                "title": _ascii_digits(title),
                "evidence": _ascii_digits(evidence),
                "likely_cause": _ascii_digits(likely_cause),
                "suggested_action": _ascii_digits(suggested_action),
                "expected_effect": _ascii_digits(expected_effect),
                "risk": _ascii_digits(risk),
                "level_needed": lvl,
                "past_attempts": past_summary,
                "status": "ready_level2" if lvl <= 2 else "awaiting_approval",
                "score": sc_total,
                "score_breakdown": sc_brk,
            }
            if fls["blocked"]:
                entry["status"] = fls["status"]
                entry["suggested_action"] = f"DO NOT RETRY ({fls['status']}); see past_attempts and choose a different root-cause direction"
                if (problem_id, fix_id) not in seen_blocked_pairs:
                    seen_blocked_pairs.add((problem_id, fix_id))
                    blocked_fixes.append(entry)
                return
            if ph["must_build_on_prior"]:
                entry["likely_cause"] = _ascii_digits(
                    f"{entry['likely_cause']} [Prior work: studied {ph['studied_count']}x — build on earlier findings, do not restart from scratch.]"
                )
            candidates.append(entry)

        # Pre-populate seen_blocked_pairs from attempt_ledger or historical partswitch results
        seen_blocked_pairs = set()
        all_rows = _merge_attempts(ledger_entries(c, g), hist_attempts, g)
        pair_counts = collections.Counter((r["problem_id"], r["fix_id"]) for r in all_rows if r.get("result") == "fail")
        for (pid, fid), cnt in sorted(pair_counts.items()):
            if cnt >= MAX_FIX_FAILURES:
                seen_blocked_pairs.add((pid, fid))
                fls = fix_ledger_status(c, g, pid, fid, hist_attempts)
                ev_srcs = ", ".join(os.path.basename(os.path.dirname(r["source"])) if r.get("source") and r["source"] != "attempt_ledger" else f"ledger#{r.get('id', '?')}" for r in fls["attempts"][:4])
                blocked_fixes.append({
                    "id": _ascii_digits(f"BLOCKED-{pid}-{fid}"),
                    "problem_id": _ascii_digits(pid),
                    "fix_id": _ascii_digits(fid),
                    "title": _ascii_digits(f"Blocked fix {fid} for {pid}"),
                    "evidence": _ascii_digits(f"{cnt} failed attempts in ledger/history: {ev_srcs}"),
                    "likely_cause": _ascii_digits("Fix repeatedly failed to resolve the target problem."),
                    "suggested_action": _ascii_digits(f"DO NOT RETRY — {fls['status']}"),
                    "expected_effect": _ascii_digits("0 (previously failed 3+ times)"),
                    "risk": _ascii_digits("high (wasted experiment)"),
                    "level_needed": 3,
                    "past_attempts": {
                        "fix_status": fls["status"],
                        "fix_fail_count": fls["fail_count"],
                        "fix_pass_count": fls["pass_count"],
                        "problem_studied_count": cnt,
                        "must_build_on_prior": True,
                        "earlier_findings": [r.get("notes", "")[:140] for r in fls["attempts"][:4]],
                        "records": fls["attempts"][-5:],
                    },
                    "status": fls["status"],
                    "score": 0,
                    "score_breakdown": {"evidence_strength": 0, "expected_effect": 0, "past_success": 0, "low_risk": 0},
                })

        # 1. GAME_LOCK leak check
        lk = data["lock"]
        lock_leaked = (lk["lock_restored"] is False) or (lk["lock_now_state"] not in ("free", "not available"))
        if lock_leaked:
            ev = f"GAME_LOCK.txt state={lk['lock_now_state']} ({(lk['lock_now_text'] or '')[:120]}); summary.json lock_restored={lk['lock_restored']}"
            _add_item(
                "ADV-GAMELOCK-LEAK", "GAME_LOCK_LEAK", "VERIFY_AND_RELEASE_LOCK",
                "GAME_LOCK is not free after session",
                ev,
                "Previous session exited without releasing GAME_LOCK.txt or another game process is still holding it.",
                "Verify no converted game exe is running, inspect GAME_LOCK.before.txt, and obtain Saud's approval before releasing the lock.",
                "GAME_LOCK state locked -> free (unblocks safe future sessions)",
                "low (must confirm no running game first)",
                2,
                (30, 28, 18, 18),
            )

        # 2. Fatal / crash / hang lines
        fatals = data["log"].get("fatal_lines") or []
        hangs = summary_data.get("hang_or_freeze") or []
        crashed = bool(summary_data.get("crashed"))
        if crashed or hangs or fatals:
            ev_p = []
            if crashed:
                ev_p.append(f"summary.json crashed=true exit_code={summary_data.get('exit_code')}")
            if hangs:
                ev_p.append(f"summary.json hang_or_freeze={len(hangs)}")
            if fatals:
                ev_p.append(f"{log_name}:L{fatals[0]['line']} ({fatals[0]['text'][:140]})")
            _add_item(
                "ADV-STABILITY-FAULT", "SESSION_CRASH_OR_HANG", "TRIAGE_CRASH_LOG",
                "Crash, halt, or hang detected in last session",
                "; ".join(ev_p),
                "Unhandled exception, unresolved HLE import, or thread hang during the recorded session.",
                "Inspect the exact crash/hang log line and map address before running any further build tests.",
                "Eliminate crash/hang (crashed true -> false, hang_or_freeze -> 0)",
                "medium (stability blocker)",
                2,
                (30, 30, 14, 18),
            )

        # 3. Missing .map file next to exe (profiler cannot run)
        emap = data["exe_map"]
        sampler_info = summary_data.get("sampler") or {}
        map_missing = (not emap["present"] and bool(emap["expected"])) or (
            sampler_info.get("status") == "skipped" and "map" in str(sampler_info.get("reason", "")).lower()
        )
        if map_missing:
            ev_m = f"summary.json sampler.status={sampler_info.get('status', 'unknown')} ({sampler_info.get('reason', 'missing .map')})"
            if emap["elsewhere"]:
                ev_m += f"; matching map already exists at {emap['elsewhere']} ({emap['elsewhere_bytes']} B)"
                act = (f"In a NEW side folder, pair a copy of {os.path.basename(data['exe'])} with "
                       f"{emap['elsewhere']} (or pass --map in an isolated gamewatch run) so the sampler runs.")
                exp_m = "Sampler status skipped -> ok (>= 5000 CPU samples/thread to directly measure hot functions)"
                past_sc = 18
            else:
                act = "Generate the link .map file on the next approved isolated side rebuild (/MAP) so sf_sampler can resolve symbols."
                exp_m = "Sampler status skipped -> ok (enables function-level CPU hotspot profiling)"
                past_sc = 14
            _add_item(
                "ADV-MAP-MISSING", "MISSING_LINK_MAP", "PROVIDE_EXE_MAP_IN_SIDE_RUN",
                "Missing .map file next to exe blocks CPU profiler",
                ev_m,
                "The linker .map symbol file is not beside the tested exe, so sample_when_running.py skipped profiling.",
                act,
                exp_m,
                "low (symbol file only; original build folder untouched)",
                3,
                (30, 26, past_sc, 18),
            )

        # 4. Frame drops & bottleneck (Title vs Gameplay scene split)
        fps_a = _analyze_fps(data)
        if fps_a.get("available") and fps_a["has_drops"]:
            t_st = fps_a["title"]
            p_st = fps_a["gameplay"] or _scene_stats([r for r in data["window_rows"] if r["fps"] is not None])
            l_st = fps_a["light_gameplay"]
            h_st = fps_a["heavy_gameplay"]
            ev_parts = []
            if t_st:
                ev_parts.append(
                    f"window.csv:{t_st['row_range']} title/menu (draws<=50, n={t_st['samples']}): "
                    f"avg {t_st['avg_fps']} FPS (min {t_st['min_fps']}, max {t_st['max_fps']}), CPU {t_st['min_cpu_pct']}-{t_st['max_cpu_pct']}%"
                )
            ev_parts.append(
                f"window.csv:{p_st['row_range']} gameplay (draws {p_st['min_draws_all']}-{p_st['max_draws_all']}, n={p_st['samples']}): "
                f"avg {p_st['avg_fps']} FPS (min {p_st['min_fps']} at R{p_st['min_row']} t={p_st['min_t']}s draws={p_st['min_draws']}, "
                f"p5 {p_st['p5_fps']}, max {p_st['max_fps']}), CPU {p_st['min_cpu_pct']}-{p_st['max_cpu_pct']}%"
            )
            if l_st and h_st:
                ev_parts.append(f"light gameplay (draws<=1000, n={l_st['samples']}): avg {l_st['avg_fps']} FPS vs heavy (draws>1500, n={h_st['samples']}): avg {h_st['avg_fps']} FPS")
            if fps_a["gpu_avg_ms_s"] is not None:
                pk = fps_a["gpu_peak"]
                pk_s = f", peak {pk['gpu_busy_ms_s']} ms/s ({pk['pct']}%) at {log_name}:L{pk['line']}" if pk else ""
                ev_parts.append(f"[sf-gputime] (n={fps_a['gpu_samples']}): GPU busy avg {fps_a['gpu_avg_ms_s']} ms/s ({round(fps_a['gpu_avg_ms_s']/10.0, 1)}%){pk_s}")
            else:
                ev_parts.append("[sf-gputime]: not available")

            # Note archived profiler clue if session profiler missing
            prof_clue = ""
            if not fps_a["has_session_profiler"] and data.get("profiler_archived"):
                th = data["profiler_archived"]["threads"]
                top_bits = []
                for x in th[:3]:
                    sym0 = x["top_symbols"][0] if x["top_symbols"] else None
                    if sym0:
                        top_bits.append(f"tid {x['tid']} ({x['cpu_ms']} ms/s: {sym0['symbol']} {sym0['pct']}%)")
                if top_bits:
                    prof_clue = f" Archived prior-build profile ({os.path.basename(data['profiler_archived']['path'])}) points to: " + "; ".join(top_bits) + "."

            if fps_a["bottleneck"] == "GPU-bound":
                cause = "GPU-bound (directly measured: GPU busy approaches 1000 ms/s while gameplay FPS drops)."
                act = "Profile heavy pixel/post-processing passes in RenderDoc and test render-scale / shader optimizations in an isolated side build."
                target_fps = min(60, int(round((p_st["avg_fps"] or 30) * 1.35)))
                exp_eff = f"Gameplay avg FPS {p_st['avg_fps']} -> ~{target_fps} by cutting GPU busy below 750 ms/s"
            elif fps_a["bottleneck"] == "CPU/emulation-bound":
                idle_avg = round(max(0.0, 100.0 - fps_a["gpu_avg_ms_s"] / 10.0), 1)
                idle_min = round(max(0.0, 100.0 - (fps_a["gpu_peak"]["gpu_busy_ms_s"] if fps_a.get("gpu_peak") else fps_a["gpu_avg_ms_s"]) / 10.0), 1)
                inf_tag = (
                    f"GPU idle ({idle_min}-{idle_avg}%) is directly measured; exact per-thread host CPU culprit in this exe is an INFERENCE until this build is profiled with its .map file."
                    if fps_a["is_inference"] else
                    f"Confirmed CPU/emulation-bound (GPU idle {idle_min}-{idle_avg}%) by session GPU-busy + sampler data."
                )
                cause = f"CPU/emulation-bound: FPS scales inversely with draw count while GPU is mostly idle. {inf_tag}{prof_clue}"
                act = "After capturing this build's sampler profile (ADV-MAP-MISSING), run an isolated Level-3 side-build experiment targeting the hottest RSX CPU draw-submission / PPU / SPU loop via gamewatch."
                target_fps = min(60, int(round((p_st["avg_fps"] or 35) + 12)))
                exp_eff = f"Gameplay avg FPS {p_st['avg_fps']} -> ~{target_fps} (heavy-draw window {h_st['avg_fps'] if h_st else p_st['min_fps']} -> ~{min(55, int(round((h_st['avg_fps'] if h_st else 25) + 12)))} FPS)"
            else:
                cause = f"Gameplay FPS drop ({fps_a['bottleneck']}); inference only without full GPU/CPU profiling."
                act = "Enable [sf-gputime] and link .map profiling in an isolated side run to separate GPU vs CPU time."
                exp_eff = f"Classify bottleneck for gameplay avg FPS {p_st['avg_fps']} before tuning"

            _add_item(
                "ADV-FPS-DROPS", "frame_pacing", "OPTIMIZE_HOT_BOTTLENECK",
                f"Gameplay frame drops ({p_st['avg_fps']} avg / {p_st['min_fps']} min FPS) — {fps_a['bottleneck']}",
                "; ".join(ev_parts),
                cause,
                act,
                exp_eff,
                "medium (isolated side build + Level-4 A/B verification needed)",
                3,
                (30 if not fps_a["is_inference"] else 26, 28, 15, 12),
            )

        # 5. Audio check (init failed vs initialised-but-silent vs initialised-unverified)
        aud = _analyze_audio(data)
        if aud["state"] == "init_failed":
            _add_item(
                "ADV-AUDIO-INIT-FAIL", "audio_pacing", "FIX_AUDIO_INIT",
                "Audio initialisation failed",
                aud["evidence"],
                "cellAudio init/PortOpen/PortStart chain did not complete or audio output device was disabled/failed.",
                "Inspect the first audio error line in game.log and verify launcher has no PS3_NO_AUDIO=1 before testing an isolated side run.",
                "Complete cellAudio Init -> PortOpen -> PortStart -> Mixing thread (init_failed -> ok)",
                "low-medium (diagnostic + side run)",
                3,
                (30, 28, 14, 16),
            )
        elif aud["state"] == "initialised_silent":
            _add_item(
                "ADV-AUDIO-SILENT", "audio_pacing", "DIAGNOSE_SILENT_MIX",
                "Audio initialised but silent (zero non-silent samples reached device)",
                aud["evidence"],
                "cellAudio initialised and started, but mixed audio output was silent (muted switch, stalled SPU audio job, or empty ring buffer).",
                "Check PS3_MUTE and trace SPU audio job output / cellAudio ring buffer in an isolated Level-3 side run (AUDIO_RATE=1).",
                "Non-silent audio blocks 0% -> >50% (peak > -40 dBFS)",
                "low (isolated diagnostic run)",
                3,
                (30, 28, 14, 16),
            )
        elif aud["state"] == "initialised_unverified":
            _add_item(
                "ADV-AUDIO-UNVERIFIED", "audio_pacing", "VERIFY_AUDIO_NON_SILENT",
                f"Audio initialised ({aud['mix_blocks']} mixer blocks) — non-silent output unverified",
                aud["evidence"],
                f"Init chain (Init/PortOpen/PortStart/Mixing thread) succeeded with device-empty={aud['device_empty']} and late={aud['late']}, so init did NOT fail; however, AUDIO_RATE=1 / mix.f32 was not enabled, so non-silent sample delivery is unknown (not assumed).",
                "Run a short isolated side session via hub_gamewatch.py with AUDIO_RATE=1 (or mix.f32 capture) to confirm non-silent samples reach the device.",
                "Audio sample verification unknown -> measured (verify silent_pct < 99% and peak > -60 dBFS, device-empty=0)",
                "low (read-only diagnostic env flag in isolated side run)",
                3,
                (22, 20, 16, 18),
            )
        elif aud["state"] == "ok_non_silent" and aud.get("slips_high"):
            _add_item(
                "ADV-AUDIO-SLIPS", "audio_pacing", "TUNE_AUDIO_BUFFER",
                "Audio non-silent but mixer underruns/late slips are elevated",
                aud["evidence"],
                "Audio mixer fell behind device consumption during gameplay CPU spikes.",
                "Test an isolated side run tuning SF_AUDIO_TARGET_MS / PS3_AUDIO_BUF_MS via gamewatch.",
                "Audio device-empty underruns -> 0 and late slips reduced by >= 80%",
                "low (isolated env switch test)",
                3,
                (26, 20, 15, 16),
            )

        # 6. File-open errors (ONLY unresolved ones; resolved fallbacks are stored separately!)
        resolved_fs, unresolved_fs = _analyze_file_opens(data)
        if unresolved_fs:
            ev_fs = "; ".join(f"{log_name}:L{x['line']} ({x['path']} {x['err']})" for x in unresolved_fs[:3])
            _add_item(
                "ADV-FS-OPEN-FAIL", "UNRESOLVED_FILE_OPEN", "CHECK_VFS_PATHS",
                f"Unresolved file-open error(s) ({len(unresolved_fs)} file(s) without fallback open)",
                ev_fs,
                "Game failed to open one or more files and no later fallback open succeeded for the same filename.",
                "Verify VFS/HDD0/USRDIR mapping and game asset layout in the sandbox config (read-only check first).",
                f"Unresolved file-open failures {len(unresolved_fs)} -> 0",
                "low (read-only VFS path verification)",
                2,
                (28, 24, 15, 20),
            )

        # 7. RenderDoc empty/black render targets (from session RenderDoc if present)
        rdoc_s = data.get("renderdoc_session")
        if rdoc_s and (rdoc_s["draw_count"] == 0 or rdoc_s["empty_black_targets"]):
            eb = rdoc_s["empty_black_targets"]
            ev_r = (f"RenderDoc {os.path.basename(rdoc_s['dir'])}: draws={rdoc_s['draw_count']}, passes={rdoc_s['passes_count']}, "
                    f"empty/black targets={len(eb)} (" + ", ".join(
                        f"ResourceId::{t['resource_id']} {t['size']} draws={t['draws']} max_rgb={t['pixel_check'].get('max_rgb', '?')}"
                        for t in eb[:3]) + ")")
            _add_item(
                "ADV-RDOC-EMPTY-RT", "RENDERDOC_EMPTY_TARGET", "INSPECT_EMPTY_PASS",
                f"RenderDoc capture has {len(eb)} empty/black render target(s)",
                ev_r,
                "A render pass either emitted 0 draws or cleared/wrote all-black pixels to its color target.",
                "Inspect the listed ResourceId pass state (viewport, scissor, blend, RT alias, shader outputs) in RenderDoc offline.",
                f"Empty/black color targets {len(eb)} -> 0 (or confirm intentionally unused pass)",
                "low (Level-2 offline RenderDoc inspection)",
                2,
                (30, 24, 14, 20),
            )

        # 8. SPU [saud-pieces] table_full overflow
        pc = data["log"].get("pieces_last")
        if pc and pc["table_full"] > 0:
            nc = data["log"].get("pieces_noclaim_lines") or []
            nc_s = f"; e.g. {log_name}:L{nc[0]['line']} no free claim EA {nc[0]['ea']} at LS {nc[0]['ls']}" if nc else ""
            _add_item(
                "ADV-SPU-PIECES-FULL", "[saud-pieces]", "EXPAND_PIECES_TABLE",
                f"[saud-pieces] claim table overflowed {pc['table_full']} times",
                f"{log_name}:L{pc['line']} claims={pc['claims']} resolved={pc['resolved']} dropped_by_get={pc['dropped_by_get']} bytes_differ={pc['bytes_differ']} table_full={pc['table_full']}{nc_s}",
                "Fixed-size pieces claim table saturated during gameplay, leaving piece EAs to fall back to the SPU interpreter.",
                "In an isolated side build (building on RATCHET_PROGRESS.md:28,415), raise the pieces claim-table size / recycle dropped claims and re-measure via gamewatch.",
                f"[saud-pieces] table_full {pc['table_full']} -> 0 (eliminates overflow interpreter fallbacks)",
                "low-medium (isolated side build; guarded by SAUD_PIECES_OFF)",
                3,
                (30, 22, 16, 14),
            )

        # 9. SPU [spu-smc] high interpreter handoffs
        smc = data["log"].get("spu_smc_last")
        if smc and smc["handoffs"] >= 100000:
            sites_s = ", ".join(f"#{s['site']}@{s['entry']}" for s in (data["log"].get("spu_smc_sites") or [])[:4])
            _add_item(
                "ADV-SPU-SMC-HANDOFFS", "spu_code_coverage", "LIFT_HOT_SMC_SITES",
                f"High SPU interpreter handoffs ({smc['handoffs']:,} across {smc['distinct_sites']} SMC sites)",
                f"{log_name}:L{smc['line']} [spu-smc] total hand-offs {smc['handoffs']} (distinct sites so far: {smc['distinct_sites']})" + (f"; examples: {sites_s}" if sites_s else ""),
                "Unlifted or self-modifying SPU code sites still drop out of lifted SPU code into the interpreter.",
                "After profiling this build with its .map file, rank which of the distinct SMC sites consume real CPU time and lift only the hot sites in an isolated side build.",
                f"SPU SMC interpreter handoffs {smc['handoffs']:,} -> < 200,000 (~1-5 FPS in SPU-heavy scenes, pending sampler)",
                "medium (SPU lifting requires isolated side-build verification)",
                3,
                (28, 22, 14, 12),
            )

        # 10. Known open physics/rendering issues from physics_profiles/<GAME>.json (avoiding any blocked fix!)
        for iss in pp_issues:
            st_l = str(iss.get("status", "")).lower()
            if "open" not in st_l:
                continue
            iid = str(iss.get("id") or "OPEN-ISSUE")
            if iid == "BCES-W1":
                arch_r = data.get("renderdoc_archived")
                pix_ev = ""
                if arch_r and arch_r.get("pixhist_path"):
                    pix_ev = f"; archived cl1k pixhist: {arch_r['pixhist_path']} (eid 10049 writes depth 0.949-0.965 ahead of deck 0.979-0.986)"
                _add_item(
                    "ADV-BCES-W1-OFFLINE-DIFF", "BCES-W1", "OFFLINE_RDOC_VS_RPCS3_DIFF",
                    "BCES-W1 open: ship deck water-look (FP-skip blocked 3x; inspect depth/VS offline)",
                    f"inspectors/physics/physics_profiles/{g}.json: known_issue BCES-W1 (open, times_worked={iss.get('times_worked', 0)}){pix_ev}",
                    "FP_KILL / SAUD_SKIP_FP on 0x01383941 & 0x01387E81 failed 3 times (BLOCKED). Draw eid 10049 still writes opaque bluish color at nearer depth than deck (user clip plane or vertex/depth transform lead unproven).",
                    "Run Level-2 read-only offline comparison of cl1k_wb_rdc3 dump_floor/draw_10049.json + VS_18603.txt + pixhist.txt against an RPCS3 reference before any new Level-3 experiment.",
                    "Pinpoint exact RSX clip/depth/VS divergence causing eid 10049 depth < deck depth (0 wasted side runs)",
                    "low (Level-2 read-only offline analysis)",
                    2,
                    (24, 24, 15, 20),
                )
                break

        # 11. Tooling / observability issues discovered in summary.json
        phys_st = summary_data.get("physics_inspector") or {}
        if phys_st.get("status") == "failed":
            _add_item(
                "ADV-TOOL-PHYS-HOOK", "GAMEWATCH_PHYSICS_HOOK", "FIX_PHYS_KNOWN_LIST_HANDLING",
                "Gamewatch physics_inspector hook failed (masked known issues)",
                f"summary.json physics_inspector.status='failed', reason={phys_st.get('reason')!r}",
                "hub_gamewatch.py called .items() on PF.physics_known() which returns a list, hiding known game issues from summary.json.",
                "With Saud's approval to edit salem_side/hub_gamewatch.py, accept both list and dict from PF.physics_known() and add a unit test.",
                "summary.json physics_inspector status failed -> ok (surfaces known issues automatically)",
                "low (hub reporting hook only; zero game-build change)",
                2,
                (30, 14, 18, 20),
            )

        # False-positive error_first line ("failed 0")
        err_first = summary_data.get("error_first") or []
        fp_zero = [e for e in err_first if re.search(r"\bfailed\s+0\b", str(e.get("line", "")), re.I)]
        if fp_zero:
            _add_item(
                "ADV-TOOL-ERR-FILTER", "GAMEWATCH_ERR_REGEX", "IGNORE_FAILED_ZERO_IN_LOGWATCH",
                "Log error detector flagged benign 'failed 0' telemetry line",
                f"summary.json error_first t={fp_zero[0].get('t')}s: {str(fp_zero[0].get('line', ''))[:140]}",
                "Substring match on 'failed' matched 'failed 0' in [sf-async] status telemetry, inflating error_kinds.",
                "Treat 'failed 0' as non-error during triage; optionally tighten RX_ERR in a future approved hub_gamewatch.py update.",
                "False-positive error_kinds reduced by 1 on clean runs",
                "low (read-only log classifier)",
                2,
                (28, 10, 18, 20),
            )

        # 12. Known fix_memory.json launcher switch advisory (actionable active *_OFF / kill switches)
        bat_env = data.get("bat_env") or {}
        bat_b = os.path.basename(data.get("base_bat") or "launcher.bat")
        fm_by_tok = {h["token"]: h for h in data.get("fix_memory_hits", [])}
        if str(bat_env.get("SAUD_SETTINGS_OFF", "")).strip() == "1":
            fm_s = fm_by_tok.get("SAUD_SETTINGS_OFF")
            cite = f"fix_memory: {fm_s['first']['file']}:{fm_s['first']['line']}" if fm_s else "summary.json fix_memory_hits SAUD_SETTINGS_OFF"
            ln_s = (data.get("bat_lines") or {}).get("SAUD_SETTINGS_OFF")
            _add_item(
                "ADV-SWITCH-SETTINGS-OFF", "SAUD_SETTINGS_OFF_IN_BAT", "NOTE_SETTINGS_OVERLAY_DISABLED",
                "Launcher sets SAUD_SETTINGS_OFF=1 (in-game F10 settings UI disabled)",
                f"{bat_b}{f':L{ln_s}' if ln_s else ''} sets SAUD_SETTINGS_OFF=1 ({cite})",
                "PLAY launcher disables the F10 settings overlay for unattended stability tests.",
                "Keep SAUD_SETTINGS_OFF=1 for unattended runs; unset it only in a separate side launcher when testing F10 settings UI.",
                "F10 settings overlay disabled -> enabled in interactive side launcher (0 impact on base launcher)",
                "low (informational / side launcher only)",
                2,
                (24, 10, 16, 20),
            )
        for sw_k, sw_v in sorted(bat_env.items()):
            ku = sw_k.upper()
            if ku == "SAUD_SETTINGS_OFF" or not ku.endswith("_OFF"):
                continue
            if str(sw_v).strip().lower() in ("", "0", "false", "off", "no"):
                continue
            fm_h = fm_by_tok.get(ku)
            if not fm_h:
                continue
            ln_k = (data.get("bat_lines") or {}).get(sw_k)
            f0 = fm_h["first"]
            _add_item(
                f"ADV-FIXMEM-{ku}", ku, f"REVIEW_{ku}",
                f"Active kill switch {ku}={sw_v} matches fix_memory.json",
                f"{bat_b}{f':L{ln_k}' if ln_k else ''} sets {ku}={sw_v}; fix_memory: {f0['file']}:{f0['line']} ({f0['heading'][:90]})",
                f"Launcher explicitly disables the fix controlled by {ku}; fix_memory records prior work on this switch.",
                f"Review {f0['file']}:{f0['line']} before keeping {ku}={sw_v} active; test toggling it only in an isolated Level-3 side run.",
                f"Confirm whether disabling {ku} is intentional or regresses the original fix",
                "low (Level-2 review before any Level-3 side test)",
                2,
                (26, 16, 16, 20),
            )

        # Sort deterministically by: score desc (evidence_strength + expected_effect + past_success + low_risk), level asc, id asc
        candidates.sort(key=lambda x: (-x["score"], x["level_needed"], x["id"]))
        ranked = candidates[:MAX_ADVICE_ITEMS]
        for idx, it in enumerate(ranked, 1):
            it["rank"] = idx

        advice = {
            "tool": DISPLAY_NAME,
            "advisor_version": ADVISOR_VERSION,
            "permission_level": 2,
            "mode": "advises_only_read_only",
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "game": g,
            "session_dir": data.get("session_dir"),
            "exe": data.get("exe"),
            "exe_sha256": data.get("exe_sha256"),
            "base_bat": data.get("base_bat"),
            "metrics": {
                "fps": fps_a,
                "audio": aud,
                "lock": data["lock"],
                "resolved_file_fallbacks": resolved_fs,
                "unresolved_file_errors": unresolved_fs,
                "sdl3_missing_line": data["log"].get("sdl3_missing_line"),
                "renderdoc_session": data.get("renderdoc_session"),
                "renderdoc_archived": {
                    "dir": data["renderdoc_archived"]["dir"],
                    "draw_count": data["renderdoc_archived"]["draw_count"],
                    "passes_count": data["renderdoc_archived"]["passes_count"],
                    "empty_black_targets": len(data["renderdoc_archived"]["empty_black_targets"]),
                } if data.get("renderdoc_archived") else None,
            },
            "sources": data["sources"],
            "missing_sources": {k: v for k, v in data["sources"].items() if v.get("status") == "not available"},
            "items": ranked,
            "blocked_fixes": blocked_fixes,
            "total_candidates": len(candidates),
        }
        return apply_approval_gate(advice, approval_ids=approval_ids, hub_dir=hub_dir)
    finally:
        if own_conn:
            c.close()


def apply_approval_gate(advice, approval_ids=None, hub_dir=HERE):
    """STEP 3: Enforce permission gate & Saud's approval by ID. Never launches a game or applies fixes."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import hub_levels as HL  # noqa: E402
    salem_ap = _read_salem_approval_readonly(hub_dir)
    approved_set = {str(x).strip().upper() for x in (approval_ids or ()) if str(x).strip()}
    allowed_max = int(HL.ALLOWED_MAX)
    lvl3_open = allowed_max >= 3 and bool(salem_ap.get("3"))
    lvl4_open = allowed_max >= 4 and bool(salem_ap.get("4"))

    approved_ready = []
    awaiting = []
    for it in advice.get("items", []):
        lvl = int(it["level_needed"])
        iid = it["id"].upper()
        if str(it.get("status", "")).startswith("blocked"):
            continue
        if lvl >= 5:
            it["status"] = "locked_level5"
            awaiting.append(it["id"])
        elif lvl <= 2:
            it["status"] = "approved_level2" if iid in approved_set else "ready_level2"
            if iid in approved_set:
                approved_ready.append(it["id"])
        elif lvl == 3:
            if iid in approved_set and lvl3_open:
                it["status"] = "approved_for_side_experiment"
                approved_ready.append(it["id"])
            elif iid in approved_set:
                it["status"] = "id_approved_waiting_level3_gate"
                awaiting.append(it["id"])
            else:
                it["status"] = "awaiting_approval"
                awaiting.append(it["id"])
        elif lvl == 4:
            if iid in approved_set and lvl4_open:
                it["status"] = "approved_for_verification"
                approved_ready.append(it["id"])
            elif iid in approved_set:
                it["status"] = "id_approved_waiting_level4_gate"
                awaiting.append(it["id"])
            else:
                it["status"] = "awaiting_approval"
                awaiting.append(it["id"])

    advice["approval_gate"] = {
        "stopped": True,
        "auto_applied": False,
        "game_launched": False,
        "game_lock_touched": False,
        "allowed_max": allowed_max,
        "salem_approval": salem_ap,
        "level_5": "LOCKED",
        "approved_ids_supplied": sorted(approved_set),
        "approved_ready_ids": approved_ready,
        "awaiting_approval_ids": awaiting,
        "instruction": (
            "STOPPED AT APPROVAL GATE. No fix was applied and no game was launched. "
            "Saud approves items by ID (in SAUD_APPROVAL or a hub prompt). "
            "Approved Level-3 items run ONLY as isolated experiments in a NEW side folder / side exe via salem_side\\hub_gamewatch.py. "
            "Level 4 needs approval. Level 5 (Self-Repair) stays LOCKED."
        ),
    }
    return advice


def format_advice_markdown(advice):
    """Render advice.md: English UI, English digits 0-9, measured numbers only."""
    lines = [
        f"# SAUD Pre-Launch Advisor — {advice['game']}",
        "",
        f"- **Tool**: {advice['tool']} v{advice['advisor_version']} (Permission Level {advice['permission_level']}, read-only — advises only)",
        f"- **Generated**: {advice['generated_at']}",
        f"- **Session**: `{advice.get('session_dir') or 'not available'}`",
        f"- **Executable**: `{os.path.basename(advice.get('exe') or 'unknown')}` (`sha256: {advice.get('exe_sha256') or 'unknown'}`)",
        f"- **GAME_LOCK**: `{advice['metrics']['lock']['lock_now_state']}` (session `lock_restored={advice['metrics']['lock']['lock_restored']}`; never modified by advisor)",
        "",
        "## Sources & Missing Data (never guessed)",
        "",
        "| Source | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for k, v in advice.get("sources", {}).items():
        st = v.get("status", "not available")
        det = v.get("reason") or v.get("path") or ""
        if k == "exe_map" and v.get("existing_elsewhere"):
            det = f"{det}; found at {v['existing_elsewhere']}"
        elif k in ("renderdoc_session", "renderdoc_archived") and v.get("draw_count") is not None:
            det = f"draws={v['draw_count']}, passes={v.get('passes', 0)}, empty_black={v.get('empty_black_targets', 0)} ({v.get('path', '')})"
        lines.append(f"| `{k}` | {st} | {str(det).replace('|', '/')} |")

    # Scene-split FPS summary
    fps = advice["metrics"]["fps"]
    if fps.get("available"):
        lines += ["", "## Frame-Rate & Bottleneck Summary", ""]
        if fps.get("title"):
            t = fps["title"]
            lines.append(f"- **Title / Menu** (`window.csv:{t['row_range']}`, `draws <= 50`, `n={t['samples']}`): avg **{t['avg_fps']} FPS** (min {t['min_fps']}, max {t['max_fps']}), CPU {t['min_cpu_pct']}-{t['max_cpu_pct']}%")
        if fps.get("gameplay"):
            p = fps["gameplay"]
            lines.append(f"- **Gameplay** (`window.csv:{p['row_range']}`, `draws {p['min_draws_all']}-{p['max_draws_all']}`, `n={p['samples']}`): avg **{p['avg_fps']} FPS** (min {p['min_fps']} at `R{p['min_row']}` `t={p['min_t']}s` `draws={p['min_draws']}`, p5 {p['p5_fps']}, max {p['max_fps']}), CPU {p['min_cpu_pct']}-{p['max_cpu_pct']}%")
        if fps.get("light_gameplay") and fps.get("heavy_gameplay"):
            lg, hg = fps["light_gameplay"], fps["heavy_gameplay"]
            lines.append(f"- **Draw scaling**: light gameplay (`draws <= 1000`, `n={lg['samples']}`) avg **{lg['avg_fps']} FPS** vs heavy gameplay (`draws > 1500`, `n={hg['samples']}`) avg **{hg['avg_fps']} FPS**")
        if fps.get("gpu_avg_ms_s") is not None:
            pk = fps.get("gpu_peak")
            pks = f", peak {pk['gpu_busy_ms_s']} ms/s ({pk['pct']}%) at L{pk['line']}" if pk else ""
            lines.append(f"- **GPU busy** (`[sf-gputime]`, `n={fps['gpu_samples']}`): avg **{fps['gpu_avg_ms_s']} ms/s** ({round(fps['gpu_avg_ms_s']/10.0, 1)}%){pks}")
        else:
            lines.append("- **GPU busy**: not available")
        lines.append(f"- **Bottleneck classification**: **{fps['bottleneck']}** ({'inference for per-thread host CPU until session sampler runs' if fps['is_inference'] else 'directly measured'})")

    # Audio summary
    aud = advice["metrics"]["audio"]
    lines += [
        "",
        "## Audio Check",
        "",
        f"- **State**: `{aud.get('state')}`",
        f"- **Evidence**: {aud.get('evidence', 'not available')}",
    ]

    # Prioritized advice table
    items = advice.get("items") or []
    lines += [
        "",
        f"## Prioritized Pre-Launch Advice ({len(items)} / max {MAX_ADVICE_ITEMS})",
        "",
        "| # | ID | Level | Risk | Score | Status | Title | Expected Effect |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for it in items:
        lines.append(
            f"| {it['rank']} | `{it['id']}` | L{it['level_needed']} | {it['risk'].split(' ')[0]} | "
            f"{it['score']} | `{it['status']}` | {it['title'].replace('|', '/')} | {it['expected_effect'].replace('|', '/')} |"
        )

    lines += ["", "## Detailed Advice Items", ""]
    for it in items:
        pa = it["past_attempts"]
        pa_txt = f"fix={pa['fix_status']} (fails={pa['fix_fail_count']}, passes={pa['fix_pass_count']}); problem_studied={pa['problem_studied_count']}x"
        if pa["earlier_findings"]:
            pa_txt += " — " + " | ".join(pa["earlier_findings"][:2])
        lines += [
            f"### {it['rank']}. `{it['id']}` — {it['title']}",
            f"- **Evidence**: {it['evidence']}",
            f"- **Likely cause**: {it['likely_cause']}",
            f"- **Suggested action**: {it['suggested_action']}",
            f"- **Expected effect**: {it['expected_effect']}",
            f"- **Risk**: {it['risk']}",
            f"- **Level needed**: {it['level_needed']}",
            f"- **Past attempts**: {pa_txt}",
            f"- **Status**: `{it['status']}` (rank score {it['score']}: {it['score_breakdown']})",
            "",
        ]

    # Blocked fixes (3+ failures)
    blocked = advice.get("blocked_fixes") or []
    lines += ["## Blocked Fixes (3+ Failures — Never Suggested Again)", ""]
    if not blocked:
        lines.append("None recorded for this game.")
    else:
        lines += [
            "| Problem | Fix | Status | Evidence |",
            "| --- | --- | --- | --- |",
        ]
        for b in blocked:
            lines.append(f"| `{b['problem_id']}` | `{b['fix_id']}` | `{b['status']}` | {b['evidence'].replace('|', '/')} |")

    # Resolved fallbacks (checked and verified harmless)
    rfs = advice["metrics"].get("resolved_file_fallbacks") or []
    lines += ["", "## Resolved File-Open Fallbacks (Verified Harmless)", ""]
    if not rfs:
        lines.append("None.")
    else:
        for rf in rfs:
            f0, ok0 = rf["fail"], rf["fallback_ok"]
            lines.append(f"- `L{f0['line']}` failed `{f0['path']}` (`{f0['err']}`) -> **succeeded** at `L{ok0['line']}` (`{ok0['path']} -> fd {ok0['fd']}`)")
    if advice["metrics"].get("sdl3_missing_line"):
        lines.append(f"- `L{advice['metrics']['sdl3_missing_line']}` `SDL3.dll not found next to the exe` -> fell back to XInput pads (informational)")

    # Approval gate
    ag = advice["approval_gate"]
    lines += [
        "",
        "## Approval Gate (STOPPED — No Auto-Fix)",
        "",
        f"- **Current `ALLOWED_MAX`**: `{ag['allowed_max']}` (Levels 1-2 allowed; Levels 3-4 require Saud's approval; Level 5 `{ag['level_5']}`)",
        f"- **`salem_levels.SAUD_APPROVAL`**: Level 3=`{ag['salem_approval'].get('3') or 'OFF'}`, Level 4=`{ag['salem_approval'].get('4') or 'OFF'}`, Level 5=`LOCKED`",
        f"- **Auto-applied**: `{ag['auto_applied']}` | **Game launched**: `{ag['game_launched']}` | **GAME_LOCK touched**: `{ag['game_lock_touched']}`",
        f"- **Next step**: {ag['instruction']}",
        "",
    ]
    return _ascii_digits("\n".join(lines))


def write_advice(advice, out_dir):
    """Atomically write advice.json and advice.md next to the session directory."""
    os.makedirs(out_dir, exist_ok=True)
    jpath = os.path.join(out_dir, "advice.json")
    mpath = os.path.join(out_dir, "advice.md")
    md_text = format_advice_markdown(advice)
    j_text = _ascii_digits(json.dumps(advice, indent=1, ensure_ascii=True))
    with open(jpath + ".tmp", "w", encoding="utf-8", newline="\n") as f:
        f.write(j_text + "\n")
    os.replace(jpath + ".tmp", jpath)
    with open(mpath + ".tmp", "w", encoding="utf-8", newline="\n") as f:
        f.write(md_text)
    os.replace(mpath + ".tmp", mpath)
    return {"advice_json": jpath, "advice_md": mpath}


def advise(game, session_dir=None, out_dir=None, write=True, approval_ids=None, hub_dir=HERE, conn=None, **collect_kw):
    """Run the Level-2 read-only Pre-Launch Advisor end-to-end and STOP at the Approval Gate."""
    _require_advisor_level2()
    data = collect_session(game, session_dir=session_dir, hub_dir=hub_dir, **collect_kw)
    result = analyze_session(data, conn=conn, approval_ids=approval_ids, hub_dir=hub_dir)
    if write:
        target_dir = out_dir or data.get("session_dir") or os.path.join(KDIR, "reports")
        result["written"] = write_advice(result, target_dir)
    return result


# ------------------------------------------------------------------------------------------------------------------
# the window (own local page: the counter + Pre-Launch Advisor + per-function evidence)
# ------------------------------------------------------------------------------------------------------------------
PAGE = r"""<!doctype html><html lang="en" translate="no"><head><meta charset="utf-8"><meta name="google" content="notranslate"><title>SAUD Function Intelligence & Pre-Launch Advisor</title><style>
body{background:#0d1117;color:#c9d1d9;font:14px Segoe UI,Arial;margin:0;padding:16px}h1{font-size:20px;margin:0 0 4px}
.muted{color:#8b949e}.big{font-size:40px;font-weight:700;color:#3fb950}.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px;margin:10px 0}
.row{display:flex;gap:12px;flex-wrap:wrap}.k{min-width:150px}.g{color:#3fb950}.y{color:#d29922}.r{color:#f85149}
table{border-collapse:collapse;width:100%;font-size:12px}td,th{border-bottom:1px solid #21262d;padding:3px 6px;text-align:left;vertical-align:top}
input{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:5px 8px;width:160px}button{background:#238636;color:#fff;border:0;border-radius:6px;padding:6px 12px;cursor:pointer}
tr.sel{background:#1f2937}tr:hover{background:#161f2b;cursor:pointer}</style></head><body>
<h1>SAUD Function Intelligence &amp; Pre-Launch Advisor</h1><div class="muted">Level 2 read-only: evidence-verified function map + Pre-Launch Advisor (advises only; never applies fixes or launches a game).</div>
<div class="card"><div class="row"><div class="k"><div class="muted">Verified green</div><div class="big" id="vg">-</div><div class="muted" id="tot"></div></div>
<div class="k"><div class="muted">Real understanding</div><div class="big" id="pct">-</div></div>
<div class="k"><div class="muted">Tested in this game</div><div id="tested" style="font-size:22px"></div></div><div class="k" id="why"></div></div></div>
<div class="card"><b>Pre-Launch Advisor (read-only, approval-gated)</b> <span id="adv_meta" class="muted"></span><table id="adv_tb"><tr><th>#</th><th>id</th><th>lvl</th><th>risk</th><th>status</th><th>title</th><th>expected effect</th></tr></table><div id="adv_blk" class="muted" style="margin-top:6px"></div></div>
<div class="card"><b>Function evidence</b> <input id="q" placeholder="0x000E6748"> <button onclick="show(document.getElementById('q').value)">Show</button><div id="fe" class="muted" style="margin-top:8px">Click a row below or type an address.</div></div>
<div class="card"><b>Analysed functions (by impact)</b><table id="tb"><tr><th>#</th><th>address</th><th>status</th><th>role</th><th>why</th></tr></table></div>
<script>
const G=@@GAME@@;const T=@@TOKEN@@;const H={"X-SFI-Token":T};
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const cls=s=>s=="green"?"g":s=="red"?"r":"y";
async function j(u){const r=await fetch(u,{headers:H});return r.json();}
async function load(){const s=await j("/api/summary?game="+G);document.getElementById("vg").textContent=s.verified_green;
document.getElementById("tot").textContent="of "+s.total.toLocaleString("en-US")+" functions ("+s.verified_green_tested_here+" tested here, "+s.verified_green_inherited+" by same code)";
document.getElementById("pct").textContent=s.understanding_pct+"%";
document.getElementById("tested").innerHTML=`${s.tested} analysed: <span class=g>${s.tested_green} green</span> · <span class=y>${s.tested_yellow} yellow</span> · <span class=r>${s.tested_red} red</span>`;
document.getElementById("why").innerHTML="<div class=muted>Why still yellow</div>"+s.yellow_reasons.map(x=>`<div>${x[1]} × ${esc(x[0])}</div>`).join("");
const adv=await j("/api/advice?game="+G);document.getElementById("adv_meta").textContent=adv.session_dir?("Session: "+adv.session_dir+" | ALLOWED_MAX="+adv.approval_gate.allowed_max):"No session found";
document.getElementById("adv_tb").innerHTML="<tr><th>#</th><th>id</th><th>lvl</th><th>risk</th><th>status</th><th>title</th><th>expected effect</th></tr>"+(adv.items||[]).map(x=>`<tr><td>${x.rank}</td><td>${esc(x.id)}</td><td>L${x.level_needed}</td><td>${esc(x.risk)}</td><td>${esc(x.status)}</td><td>${esc(x.title)}</td><td>${esc(x.expected_effect)}</td></tr>`).join("");
document.getElementById("adv_blk").textContent=(adv.blocked_fixes&&adv.blocked_fixes.length)?("Blocked fixes: "+adv.blocked_fixes.map(b=>b.problem_id+"/"+b.fix_id+" ("+b.status+")").join("; ")):"Blocked fixes: none";
const rows=await j("/api/rows?game="+G);const tb=document.getElementById("tb");
tb.innerHTML="<tr><th>#</th><th>address</th><th>status</th><th>role</th><th>why</th></tr>"+rows.map(r=>`<tr onclick="show('${r.addr}')"><td>${r.rank}</td><td>${r.addr}</td><td class=${cls(r.status)}>${r.status}</td><td>${esc(r.role)}</td><td>${esc(r.why)}</td></tr>`).join("");}
async function show(a){const d=await j("/api/func?game="+G+"&a="+encodeURIComponent(a));let h=`<div><b>${d.addr}</b> <span class=${cls(d.status)}>${esc(d.status)}</span> · ${esc(d.why)}</div>`;
if(d.role)h+=`<div>Role: <b>${esc(d.role)}</b> (${esc(d.role_conf)}) — ${esc(d.role_detail)}</div><div class=muted>Inputs: ${esc(JSON.stringify(d.inputs))}</div><div class=muted>Outputs: ${esc(JSON.stringify(d.outputs))}</div>`;
if(d.same_code&&d.same_code.length)h+=`<div>Same code in: ${esc(d.same_code.join(", "))}</div>`;
h+="<table><tr><th>kind</th><th>check</th><th>result</th><th>detail</th><th>where</th></tr>"+(d.evidence||[]).map(e=>`<tr><td>${e.kind}</td><td>${esc(e.name)}</td><td class=${e.passed==1?"g":e.passed==0?"r":"y"}>${e.passed==1?"pass":e.passed==0?"FAIL":"inconclusive"}</td><td>${esc(e.detail)}</td><td>${esc(e.game)} ${e.addr}</td></tr>`).join("")+"</table>";
document.getElementById("fe").innerHTML=h;}
let shown=false;load().then(()=>{const r=document.querySelector("#tb tr:nth-child(2) td:nth-child(2)");if(r&&!shown){shown=true;show(r.textContent);}});setInterval(load,15000);
</script></body></html>"""


def serve(gid, open_window=True):
    import secrets
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse
    token = secrets.token_urlsafe(16)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            u = urlparse(self.path); q = parse_qs(u.query)
            t = self.headers.get("X-SFI-Token") or (q.get("t") or [""])[0]
            if not secrets.compare_digest(t, token):
                return self._send(403, {"error": "bad token"})
            g = (q.get("game") or [gid])[0]
            if u.path == "/":
                return self._send(200, PAGE.replace("@@GAME@@", json.dumps(gid)).replace("@@TOKEN@@", json.dumps(token)), "text/html")
            if u.path == "/api/summary":
                c = db()
                try:
                    tot = c.execute("select count(*) from func_hash where game=?", (g,)).fetchone()[0]
                    return self._send(200, summary_db(c, g, tot))
                finally:
                    c.close()
            if u.path == "/api/rows":
                c = db()
                try:
                    return self._send(200, [{"rank": r, "addr": f"0x{a:08X}", "status": s, "role": ro, "why": w} for r, a, s, ro, w in
                                            c.execute("select rank, addr, status, role, why from verdict where game=? order by rank", (g,))])
                finally:
                    c.close()
            if u.path == "/api/func":
                return self._send(200, func_evidence(g, (q.get("a") or ["0"])[0]))
            if u.path == "/api/advice":
                return self._send(200, advise(g, write=False))
            if u.path == "/api/ledger":
                c = db()
                try:
                    return self._send(200, {"game": g.upper(), "entries": ledger_entries(c, g),
                                            "historical": load_historical_partswitch_attempts(g)})
                finally:
                    c.close()
            return self._send(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    url = f"http://127.0.0.1:{srv.server_address[1]}/?t={token}"
    print(url, flush=True)
    if open_window:
        for b in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
            if os.path.isfile(b):
                prof = os.path.join(tempfile.gettempdir(), "saud_fi_edge")
                subprocess.Popen([b, f"--app={url}", f"--user-data-dir={prof}", "--window-size=1400,900"]); break
    srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "index", "hits", "summary", "func", "ui", "advise", "ledger", "log-attempt"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--game", default="BLUS30471")
    ap.add_argument("--top", type=int, default=100)
    ap.add_argument("--no-window", action="store_true")
    ap.add_argument("--session", default=None, help="Explicit gamewatch session directory for advise")
    ap.add_argument("--out", default=None, help="Output directory for advice.md + advice.json (defaults to session dir)")
    ap.add_argument("--no-write", action="store_true", help="Do not write advice.md / advice.json")
    ap.add_argument("--approve", default="", help="Comma-separated item IDs approved by Saud (advisory status only)")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")
    ap.add_argument("--problem", default="", help="Problem ID for log-attempt / ledger")
    ap.add_argument("--fix", default="", help="Fix ID for log-attempt / ledger")
    ap.add_argument("--sha", default="unknown", help="Build sha256 for log-attempt")
    ap.add_argument("--before", default="{}", help="Before metrics JSON for log-attempt")
    ap.add_argument("--after", default="{}", help="After metrics JSON for log-attempt")
    ap.add_argument("--result", default="", help="Attempt result: pass | fail | inconclusive")
    ap.add_argument("--notes", default="", help="Notes for log-attempt")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        s, rows, rep = run(a.game, a.top)
        print(json.dumps(s, indent=1))
    elif a.cmd == "index":
        c = db(); print(index_game(c, game_config(a.game))); c.close()
    elif a.cmd == "hits":
        print(ingest_hits(game_id(game_config(a.game)), a.arg))
    elif a.cmd == "summary":
        print(json.dumps(summary(game_id(game_config(a.game))), indent=1))
    elif a.cmd == "func":
        print(json.dumps(func_evidence(game_id(game_config(a.game)), a.arg), indent=1))
    elif a.cmd == "ui":
        serve(game_id(game_config(a.game)) if os.path.isdir(os.path.join(CACHE, a.game)) else a.game.split("_")[0], not a.no_window)
    elif a.cmd == "advise":
        app_ids = [x.strip() for x in (a.approve or "").split(",") if x.strip()]
        res = advise(a.game.split("_")[0], session_dir=a.session, out_dir=a.out, write=not a.no_write, approval_ids=app_ids)
        if a.as_json:
            print(_ascii_digits(json.dumps(res, indent=1, ensure_ascii=True)))
        else:
            print(format_advice_markdown(res))
            if res.get("written"):
                print(f"Wrote: {res['written']['advice_md']}")
                print(f"Wrote: {res['written']['advice_json']}")
    elif a.cmd == "ledger":
        g = a.game.split("_")[0].upper()
        c = db()
        try:
            db_rows = ledger_entries(c, g, a.problem or None, a.fix or None)
            hist = load_historical_partswitch_attempts(g)
            merged = _merge_attempts(db_rows, hist, g, a.problem or None, a.fix or None)
            out = {"game": g, "count": len(merged), "entries": merged}
            if a.as_json:
                print(_ascii_digits(json.dumps(out, indent=1, ensure_ascii=True)))
            else:
                print(f"Attempt Ledger for {g}: {len(merged)} entry/entries")
                for r in merged:
                    print(f"  [{r['result']:12s}] {r['problem_id']} / {r['fix_id']} sha={str(r['build_sha256'])[:12]} ts={r['ts']} :: {r['notes']}")
        finally:
            c.close()
    elif a.cmd == "log-attempt":
        if not (a.problem and a.fix and a.result):
            raise SystemExit("log-attempt requires --problem, --fix, and --result (pass|fail|inconclusive)")
        g = a.game.split("_")[0].upper()
        c = db()
        try:
            out = log_attempt(c, g, a.problem, a.fix, a.sha, json.loads(a.before), json.loads(a.after), a.result, a.notes)
            print(_ascii_digits(json.dumps(out, indent=1, ensure_ascii=True)))
        finally:
            c.close()


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    main()
