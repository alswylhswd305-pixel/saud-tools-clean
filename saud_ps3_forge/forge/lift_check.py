# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge lift-check: compare lifted C, instruction by instruction, with the clean-room PPU reference model.

Input: lifted C split per instruction. Either a .c/.txt file with markers
      /* @insn 0x38630001 */  ctx->gpr[3] = ctx->gpr[3] + (int64_t)(int16_t)1;
      /* @insn 0x7C632214 @pc 0x00010004 */ ...
  (every marker starts the snippet of one PPU word; optional @pc sets the guest address, default 0x10000), or a JSON
  list [{"word": "0x...", "pc": "0x...", "c": "..."}].
The snippet may use: ctx->gpr[N] ctx->cr ctx->xer ctx->lr ctx->ctr, locals, goto loc_XXXXXXXX, return (= branch to LR),
func_XXXXXXXX(ctx) (= branch/call target), and the helpers vm_read8/16/32/64(ea), vm_write8/16/32/64(ea, v),
bswap16/32/64(v), vr_u32(v, lane) / vr_set_u32(v, lane, x), vr_f32(v, lane) / vr_set_f32(v, lane, x),
vr_u8(v, i) / vr_set_u8(v, i, x), vr_load(v, ea) / vr_store(v, ea) (16 raw big-endian bytes, lane 0 = most significant).
Pass --prelude FILE to add your own C helper definitions (compiler backend only).

For every instruction it builds seeded random states (registers, CR, XER SO/OV/CA, LR, CTR, vector registers with normal
floats, 4 KiB of big-endian test memory; load/store base registers point into that memory), runs the reference model
(forge.ppu_ref.step) and the lifted snippet, and reports the exact fields that differ (GPRs, CR, XER, LR, CTR, next PC,
memory bytes, vector lanes; float lanes allow 1 ulp). Backends: "cc" compiles one C harness per instruction with
gcc / clang / cc when one is found (or --cc), "eval" uses the deterministic C-subset evaluator (forge.cexpr) and needs no
compiler. Not an emulator: one instruction at a time, no OS, no GPU, no game loop.
"""
import json, os, random, re, shutil, struct, subprocess, tempfile

from . import cexpr, outputs, ppu_ref
from .cexpr import Val

MEM_BASE, MEM_SIZE = 0x20000, 0x1000
FP_OPS = {"vaddfp", "vsubfp", "vmaddfp"}


# ------------------------------------------------------------------ snippets
def parse_snippets(text):
    t = text.strip()
    if t.startswith("["):
        out = []
        for e in json.loads(t):
            out.append({"word": outputs.hx(e["word"]), "pc": outputs.hx(e.get("pc", 0x10000)), "c": e["c"], "name": e.get("name")})
        return out
    out = []
    parts = re.split(r"/\*\s*@insn\s+(0x[0-9A-Fa-f]+)((?:\s+@pc\s+0x[0-9A-Fa-f]+)?)\s*\*/", text)
    for k in range(1, len(parts), 3):
        pcm = re.search(r"0x[0-9A-Fa-f]+", parts[k + 1] or "")
        out.append({"word": int(parts[k], 16), "pc": int(pcm.group(0), 16) if pcm else 0x10000, "c": parts[k + 2].strip(), "name": None})
    return out


# ------------------------------------------------------------------ random states
def _vec(rng):
    lanes = []
    for _ in range(4):
        e = rng.randint(100, 154)                                   # normal floats, |x| in ~[2^-27, 2^27]
        lanes.append((rng.getrandbits(1) << 31) | (e << 23) | rng.getrandbits(23))
    return ppu_ref.v_from_u32(lanes)


def random_state(rng, word, pc):
    _randbits = rng.getrandbits          # same calls in the same order as before (identical seeded states)
    g = [rng.getrandbits(64) if rng.random() < 0.7 else rng.choice([0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, (1 << 64) - 1,
                                                                    (1 << 63), rng.getrandbits(16)]) for _ in range(32)]
    st = ppu_ref.State(g, [_vec(rng) for _ in range(32)], cr=rng.getrandbits(32), xer=rng.getrandbits(3) << 29,
                       lr=rng.getrandbits(32) & ~3, ctr=rng.choice([0, 1, 2, rng.getrandbits(32)]), pc=pc,
                       mem_base=MEM_BASE, mem=bytearray([_randbits(8) for _ in range(MEM_SIZE)]))
    op = word >> 26
    ra, rb = (word >> 16) & 31, (word >> 11) & 31
    target = MEM_BASE + 0x400 + (rng.randrange(0, 0x400) & ~0xF)
    if op in (32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 44, 45, 58, 62):              # D/DS-form memory access
        d = ppu_ref.s16(word & (0xFFFC if op in (58, 62) else 0xFFFF))
        if ra:
            st.gpr[ra] = (target - d) & ppu_ref.M64
    elif op == 31 and ((word >> 1) & 0x3FF) in (87, 119, 279, 311, 23, 55, 21, 53, 215, 247, 407, 439, 151, 183, 149, 181, 103, 231):
        off = rng.randrange(0, 0x100) & ~7
        if ra and rb != ra:
            st.gpr[ra] = (target - off) & ppu_ref.M64
            st.gpr[rb] = off
        elif ra:
            st.gpr[ra] = target // 2 & ~7
        else:
            st.gpr[rb] = target
    return st


# ------------------------------------------------------------------ evaluator helpers
def helpers(st):
    def mread(ea, n):
        return int.from_bytes(st._mread(ea.u() & 0xFFFFFFFF, n), "big")

    def mwrite(ea, v, n):
        st._mwrite(ea.u() & 0xFFFFFFFF, (v.u() & ((1 << (8 * n)) - 1)).to_bytes(n, "big"))
        return Val(0)

    def vget(v, i, n):
        b = st.vr[v.v]
        return int.from_bytes(b[n * i.v:n * i.v + n], "big")

    def vset(v, i, x, n):
        b = bytearray(st.vr[v.v])
        b[n * i.v:n * i.v + n] = (x.u() & ((1 << (8 * n)) - 1)).to_bytes(n, "big")
        st.vr[v.v] = bytes(b)
        return Val(0)

    def swap(v, n):
        return int.from_bytes((v.u() & ((1 << (8 * n)) - 1)).to_bytes(n, "big")[::-1], "big")

    def vsetf(v, i, x):
        return vset(v, i, Val(ppu_ref.u32f(x.v if x.fl else float(x.v)), 32, False), 4)
    return {
        "vm_read8": lambda ea: Val(mread(ea, 1), 8, False), "vm_read16": lambda ea: Val(mread(ea, 2), 16, False),
        "vm_read32": lambda ea: Val(mread(ea, 4), 32, False), "vm_read64": lambda ea: Val(mread(ea, 8), 64, False),
        "vm_write8": lambda ea, v: mwrite(ea, v, 1), "vm_write16": lambda ea, v: mwrite(ea, v, 2),
        "vm_write32": lambda ea, v: mwrite(ea, v, 4), "vm_write64": lambda ea, v: mwrite(ea, v, 8),
        "bswap16": lambda v: Val(swap(v, 2), 16, False), "bswap32": lambda v: Val(swap(v, 4), 32, False),
        "bswap64": lambda v: Val(swap(v, 8), 64, False),
        "vr_u32": lambda v, i: Val(vget(v, i, 4), 32, False), "vr_set_u32": lambda v, i, x: vset(v, i, x, 4),
        "vr_u8": lambda v, i: Val(vget(v, i, 1), 8, False), "vr_set_u8": lambda v, i, x: vset(v, i, x, 1),
        "vr_f32": lambda v, i: Val(ppu_ref.f32(vget(v, i, 4)), 32, fl=True), "vr_set_f32": vsetf,
        "vr_load": lambda v, ea: (st.vr.__setitem__(v.v, st._mread(ea.u() & 0xFFFFFFFF, 16)), Val(0))[1],
        "vr_store": lambda v, ea: (st._mwrite(ea.u() & 0xFFFFFFFF, st.vr[v.v]), Val(0))[1],
    }


def eval_snippet(c, st):
    s = st.copy()
    nxt = cexpr.run_c(c, s, helpers(s))
    s.pc = (s.pc + 4) & ppu_ref.M64 if nxt is None else nxt & ppu_ref.M64
    return s


# ------------------------------------------------------------------ C compiler backend
C_PRELUDE = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;
typedef struct { uint64_t gpr[32]; uint8_t vr[32][16]; uint32_t cr; uint32_t xer; uint64_t lr; uint64_t ctr; } ppu_context;
#define MEM_BASE 0x%XULL
#define MEM_SIZE 0x%X
static uint8_t g_mem[MEM_SIZE];
static int g_fault;
static uint8_t* gm(uint64_t ea, int n) { uint64_t o = (uint32_t)ea - MEM_BASE; if (o + n > MEM_SIZE) { g_fault = 1; return g_mem; } return g_mem + o; }
static uint64_t rd(uint64_t ea, int n) { uint8_t* p = gm(ea, n); uint64_t v = 0; for (int i = 0; i < n; i++) v = (v << 8) | p[i]; return v; }
static void wr(uint64_t ea, uint64_t v, int n) { uint8_t* p = gm(ea, n); for (int i = n - 1; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; } }
static inline uint8_t vm_read8(uint64_t ea) { return (uint8_t)rd(ea, 1); }
static inline uint16_t vm_read16(uint64_t ea) { return (uint16_t)rd(ea, 2); }
static inline uint32_t vm_read32(uint64_t ea) { return (uint32_t)rd(ea, 4); }
static inline uint64_t vm_read64(uint64_t ea) { return rd(ea, 8); }
static inline void vm_write8(uint64_t ea, uint64_t v) { wr(ea, v, 1); }
static inline void vm_write16(uint64_t ea, uint64_t v) { wr(ea, v, 2); }
static inline void vm_write32(uint64_t ea, uint64_t v) { wr(ea, v, 4); }
static inline void vm_write64(uint64_t ea, uint64_t v) { wr(ea, v, 8); }
static inline uint16_t bswap16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }
static inline uint32_t bswap32(uint32_t v) { return ((v >> 24) & 0xFF) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24); }
static inline uint64_t bswap64(uint64_t v) { return ((uint64_t)bswap32((uint32_t)v) << 32) | bswap32((uint32_t)(v >> 32)); }
static ppu_context* g_ctx;
static inline uint32_t vr_u32(int v, int i) { uint8_t* p = g_ctx->vr[v] + 4 * i; return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void vr_set_u32(int v, int i, uint32_t x) { uint8_t* p = g_ctx->vr[v] + 4 * i; p[0] = x >> 24; p[1] = x >> 16; p[2] = x >> 8; p[3] = x; }
static inline uint8_t vr_u8(int v, int i) { return g_ctx->vr[v][i]; }
static inline void vr_set_u8(int v, int i, uint8_t x) { g_ctx->vr[v][i] = x; }
static inline float vr_f32(int v, int i) { uint32_t u = vr_u32(v, i); float f; memcpy(&f, &u, 4); return f; }
static inline void vr_set_f32(int v, int i, float f) { uint32_t u; memcpy(&u, &f, 4); vr_set_u32(v, i, u); }
static inline void vr_load(int v, uint64_t ea) { memcpy(g_ctx->vr[v], gm(ea, 16), 16); }
static inline void vr_store(int v, uint64_t ea) { memcpy(gm(ea, 16), g_ctx->vr[v], 16); }
'''


def find_cc(explicit=None):
    if explicit:
        return explicit
    for c in ("gcc", "clang", "cc"):
        p = shutil.which(c)
        if p:
            return p
    return None


def _rewrite(c):
    c = re.sub(r"\bgoto\s+loc_([0-9A-Fa-f]+)\s*;", r"{ __next = 0x\1ULL; goto __done; }", c)
    c = re.sub(r"\breturn\s*;", "{ __next = ctx->lr & ~3ULL; goto __done; }", c)
    c = re.sub(r"\bfunc_([0-9A-Fa-f]{8})\s*\(\s*ctx\s*\)\s*;", r"{ __next = 0x\1ULL; goto __done; }", c)
    return c


def cc_run(c, states, cc, prelude=""):
    """Compile c once, run it on every state -> list of final states (or raises RuntimeError with the compiler text)."""
    def hexs(xs):
        return ",".join("0x%XULL" % x for x in xs)
    n = len(states)
    lines = [C_PRELUDE % (MEM_BASE, MEM_SIZE), prelude,
             "static void step(ppu_context* ctx, uint64_t pc, uint64_t* next) { uint64_t __next = pc + 4; (void)pc;",
             _rewrite(c), "__done: *next = __next; }",
             "static const uint64_t G[%d][32] = {%s};" % (n, ",".join("{%s}" % hexs(s.gpr) for s in states)),
             "static const uint64_t S[%d][5] = {%s};" % (n, ",".join("{%s}" % hexs([s.cr, s.xer, s.lr, s.ctr, s.pc]) for s in states)),
             "static const uint8_t V[%d][512] = {%s};" % (n, ",".join("{%s}" % ",".join(str(b) for v in s.vr for b in v) for s in states)),
             "static const uint8_t M[%d][%d] = {%s};" % (n, MEM_SIZE, ",".join("{%s}" % ",".join(str(b) for b in s.mem) for s in states)),
             "int main(void) { for (int t = 0; t < %d; t++) { ppu_context c; g_ctx = &c; g_fault = 0;" % n,
             " memcpy(c.gpr, G[t], 256); memcpy(c.vr, V[t], 512); c.cr = (uint32_t)S[t][0]; c.xer = (uint32_t)S[t][1];"
             " c.lr = S[t][2]; c.ctr = S[t][3]; memcpy(g_mem, M[t], MEM_SIZE); uint64_t nx = 0; step(&c, S[t][4], &nx);",
             " printf(\"T %d %d\\n\", t, g_fault); for (int i = 0; i < 32; i++) printf(\"%llx \", (unsigned long long)c.gpr[i]);",
             " printf(\"\\n%x %x %llx %llx %llx\\n\", c.cr, c.xer, (unsigned long long)c.lr, (unsigned long long)c.ctr, (unsigned long long)nx);",
             " for (int i = 0; i < 512; i++) printf(\"%02x\", ((uint8_t*)c.vr)[i]); printf(\"\\n\");",
             " for (int i = 0; i < MEM_SIZE; i++) printf(\"%02x\", g_mem[i]); printf(\"\\n\"); } return 0; }"]
    with tempfile.TemporaryDirectory() as td:
        src, exe = os.path.join(td, "lc.c"), os.path.join(td, "lc.exe" if os.name == "nt" else "lc")
        with open(src, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        p = subprocess.run([cc, "-O0", "-fwrapv", "-fno-strict-aliasing", "-w", "-o", exe, src], capture_output=True, text=True, timeout=120)
        if p.returncode:
            raise RuntimeError("compile failed: " + (p.stderr or p.stdout)[-800:])
        r = subprocess.run([exe], capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise RuntimeError("harness exit %d" % r.returncode)
    out, L = [], r.stdout.split("\n")
    for t in range(n):
        base = 5 * t
        fault = L[base].split()[2] == "1"
        g = [int(x, 16) for x in L[base + 1].split()]
        cr, xer, lr, ctr, nx = (int(x, 16) for x in L[base + 2].split())
        vb = bytes.fromhex(L[base + 3])
        s = states[t].copy()
        s.gpr, s.cr, s.xer, s.lr, s.ctr, s.pc = g, cr, xer, lr, ctr, nx
        s.vr = [vb[16 * i:16 * i + 16] for i in range(32)]
        s.mem = bytearray(bytes.fromhex(L[base + 4]))
        out.append((s, fault))
    return out


# ------------------------------------------------------------------ compare
def _ulp_close(a, b):
    if a == b:
        return True
    ia, ib = struct.unpack(">i", struct.pack(">I", a))[0], struct.unpack(">i", struct.pack(">I", b))[0]
    if (ia < 0) != (ib < 0):
        return False
    return abs(ia - ib) <= 1


def diff(ref, got, mn):
    d = []
    for i in range(32):
        if ref.gpr[i] != got.gpr[i]:
            d.append(("r%d" % i, "0x%016X" % ref.gpr[i], "0x%016X" % got.gpr[i]))
    for f, w in (("cr", 8), ("xer", 8), ("lr", 16), ("ctr", 16), ("pc", 16)):
        a, b = getattr(ref, f), getattr(got, f)
        if a != b:
            d.append((f if f != "pc" else "next_pc", "0x%0*X" % (w, a), "0x%0*X" % (w, b)))
    for i in range(32):
        if ref.vr[i] != got.vr[i]:
            if mn in FP_OPS:
                la = struct.unpack(">4I", ref.vr[i]); lb = struct.unpack(">4I", got.vr[i])
                if all(_ulp_close(x, y) for x, y in zip(la, lb)):
                    continue
            d.append(("v%d" % i, ref.vr[i].hex(), got.vr[i].hex()))
    if ref.mem != got.mem:
        k = next(i for i in range(len(ref.mem)) if ref.mem[i] != got.mem[i])
        d.append(("mem@0x%08X" % (MEM_BASE + k), ref.mem[k:k + 8].hex(), got.mem[k:k + 8].hex()))
    return d


PARALLEL_MIN_SNIPPETS = 64      # below this, process start-up costs more than it saves
_W = {}


def _worker_init(trials, seed, use, cc, prelude):
    _W.update(trials=trials, seed=seed, use=use, cc=cc, prelude=prelude)


def _worker(item):
    k, sn = item
    return _check_one(k, sn, _W["trials"], _W["seed"], _W["use"], _W["cc"], _W["prelude"])


def _jobs():
    """Worker processes: env SAUD_LIFT_CHECK_JOBS (1 = serial), default min(8, CPU count)."""
    v = os.environ.get("SAUD_LIFT_CHECK_JOBS")
    if v:
        try:
            return max(1, int(v))
        except ValueError:
            return 1
    return max(1, min(8, os.cpu_count() or 1))


def _check_one(k, sn, trials, seed, use, cc, prelude):
    rng = random.Random((seed * 1000003) ^ k ^ sn["word"])
    states = [random_state(rng, sn["word"], sn["pc"]) for _ in range(trials)]
    res = {"index": k, "word": "0x%08X" % sn["word"], "pc": "0x%08X" % sn["pc"], "backend": use, "trials": trials,
           "mismatching_trials": 0, "mismatches": []}
    try:
        refs = [ppu_ref.step(s, sn["word"]) for s in states]
        res["mnemonic"] = refs[0][1]
    except NotImplementedError as e:
        res.update(status="uncovered", reason=str(e)); return res
    try:
        gots = cc_run(sn["c"], states, cc, prelude) if use == "cc" else [(eval_snippet(sn["c"], s), False) for s in states]
    except (RuntimeError, cexpr.CError, IndexError, KeyError) as e:
        res.update(status="error", reason="%s: %s" % (type(e).__name__, e)); return res
    for t, ((ref, _), (got, fault)) in enumerate(zip(refs, gots)):
        dd = diff(ref, got, res["mnemonic"])
        if fault:
            dd.append(("memory", "in range", "lifted code accessed outside test memory"))
        if dd:
            res["mismatching_trials"] += 1
            if len(res["mismatches"]) < 5:
                res["mismatches"].append({"trial": t, "fields": [{"field": f, "expected": a, "got": b} for f, a, b in dd]})
    res["status"] = "pass" if not res["mismatching_trials"] else "mismatch"
    return res


def check(snips, trials=64, seed=20261217, backend="auto", cc=None, prelude=""):
    cc = find_cc(cc) if backend in ("auto", "cc") else None
    if backend == "cc" and not cc:
        raise SystemExit("lift-check: no C compiler found (gcc / clang / cc); use --backend eval")
    use = "cc" if cc else "eval"
    jobs = _jobs()
    if jobs > 1 and len(snips) >= PARALLEL_MIN_SNIPPETS:
        try:
            import multiprocessing
            from concurrent.futures import ProcessPoolExecutor
            ctx = multiprocessing.get_context("fork") if "fork" in multiprocessing.get_all_start_methods() else None
            chunk = max(1, len(snips) // (jobs * 8))
            with ProcessPoolExecutor(max_workers=jobs, mp_context=ctx, initializer=_worker_init,
                                     initargs=(trials, seed, use, cc, prelude)) as ex:
                return list(ex.map(_worker, enumerate(snips), chunksize=chunk))
        except Exception:                                  # noqa: BLE001  (no multiprocessing: run serially, same results)
            pass
    results = []
    for k, sn in enumerate(snips):
        results.append(_check_one(k, sn, trials, seed, use, cc, prelude))
    return results


def render(results):
    L = ["# lift-check report", "", "Per-instruction comparison of lifted C with the clean-room PPU reference model (no emulator).", "",
         "| # | word | mnemonic | backend | status | mismatching trials |", "|---|---|---|---|---|---|"]
    for r in results:
        L.append("| %d | %s | %s | %s | %s | %d/%d |" % (r["index"], r["word"], r.get("mnemonic", "?"), r["backend"], r["status"],
                                                      r["mismatching_trials"], r["trials"]))
    for r in results:
        if r["status"] != "pass":
            L += ["", "## #%d %s %s: %s" % (r["index"], r["word"], r.get("mnemonic", "?"), r["status"])]
            if r.get("reason"):
                L.append(r["reason"])
            for m in r["mismatches"][:3]:
                L.append("- trial %d: " % m["trial"] + "; ".join("%s expected %s got %s" % (f["field"], f["expected"], f["got"]) for f in m["fields"][:6]))
    return "\n".join(L) + "\n"


def run(path, trials=64, seed=20261217, backend="auto", cc=None, prelude_path=None, out=None):
    ins = [x for x in (path, prelude_path) if x]
    with outputs.guard(ins) as g:
        with open(path, encoding="utf-8") as f:
            snips = parse_snippets(f.read())
        prelude = ""
        if prelude_path:
            with open(prelude_path, encoding="utf-8") as f:
                prelude = f.read()
        res = check(snips, trials, seed, backend, cc, prelude)
        d = outputs.out_dir(out, "lift_check", ins)
        w = outputs.Writer(d, ins)
        w.json("lift_check.json", res)
        w.text("lift_check.md", render(res))
    counts = {}
    for r in res:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"instructions": len(res), "by_status": counts, "backend": res[0]["backend"] if res else None, "out_dir": d,
            "originals_unchanged": not g.changed}
