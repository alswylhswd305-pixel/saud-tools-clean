/* Copyright (C) 2026 Saud Hamad Alsuwailih (alswylhswd305-pixel)
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
 *
 * spu_replay_main.c -- SAUD Hub offline SPU replay harness (own code, Salem 2026-12-08).
 * Runs ONE captured SPU local-store snapshot from <pc> either through the runtime's SPU interpreter (spu_interp.c,
 * unchanged, #included the same way tests/spu_interp_diff_test.c does) or through a lifted module's C (second TU),
 * with the same deterministic start registers and the same deterministic channel stubs, and writes the end state to
 * a file. hub_spureplay.py compares two end states word for word. No DMA is performed (MFC commands are only hashed),
 * so the replay covers the code path that works on what is already in local store at capture time.
 *
 * usage: spu_replay.exe <mode interp|lifted> <ls.bin> <pc hex> <lr hex> <out.bin> [--seed N] [--reg N=HEX]...
 *                        [--flip-ls HEXADDR] [--cap N] [--regs-file F]
 * --regs-file: 2048 bytes = r0..r127, 4 big-endian words each (preferred slot first), the registers recorded at capture
 * time; when given they replace the seeded stand-ins (and --reg still overrides single registers on top).
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spu_interp.c"
#undef A
#undef B
#undef T
#undef I
#undef DST
#undef DSTC
#undef PREF
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "replay_table.inc"   /* generated: replay_tab[] = { {addr, fn}, ... , {0xFFFFFFFF, 0} } */

static jmp_buf g_jb;
static int g_lifted_mode;             /* lifted run: the interpreter may rejoin lifted entries (as the runtime does) */
static uint32_t g_handoffs;           /* lifted run: branches to code outside the module handed to the interpreter */
static uint64_t g_handoff_steps;
static uint32_t g_lr, g_unres, g_rd_n, g_wr_n, g_cnt_n;
static uint64_t g_hops, g_hopcap = 50000000ull, g_chash = 1469598103934665603ull;
static void mix(uint64_t v) { g_chash ^= v; g_chash *= 1099511628211ull; }
enum { END_NONE = 0, END_RET = 1, END_STOP = 2, END_HALT = 3, END_UNRESOLVED = 4, END_HOPCAP = 5, END_STEPCAP = 6, END_FELLOFF = 7 };

/* ---- runtime stubs (same set the differential test uses, plus what lifted modules reference) ---- */
u128 spu_rdch(spu_context* c, uint32_t ch) {
    (void)c; u128 v; memset(&v, 0, sizeof v); g_rd_n++;
    if (ch == 24) v._u32[0] = 0xFFFFFFFFu;          /* MFC_RdTagStat: every tag complete (no DMA in replay) */
    else if (ch == 27) v._u32[0] = 1u;              /* MFC_RdAtomicStat */
    else v._u32[0] = 0x5A000000u ^ (ch << 16) ^ g_rd_n;
    mix(((uint64_t)1 << 40) | ((uint64_t)ch << 32) | v._u32[0]);
    return v;
}
void spu_wrch(spu_context* c, uint32_t ch, u128 v) {
    (void)c; g_wr_n++;
    mix(((uint64_t)2 << 40) | ((uint64_t)ch << 32) | v._u32[0]);
    mix(((uint64_t)v._u32[1] << 32) | v._u32[2]); mix(v._u32[3]);
}
uint32_t spu_rchcnt(spu_context* c, uint32_t ch) { (void)c; g_cnt_n++; mix(((uint64_t)3 << 40) | ch); return 1; }
int g_spu_ls_watch_n, g_spu_ls_probe, g_wws_read_probe, g_wws_code_probe, g_spu_smc_watch, g_spu_ls_dbg;
static spu_lifted_fn tab_find(uint32_t a);
/* interpreter run: never rejoins (pure reference). lifted run: rejoins at the module's lifted entries, the same rule the
 * runtime uses (spu_interp_run_until returns when spu_lifted_lookup hits). */
spu_lifted_fn spu_lifted_lookup(const spu_context* c, uint32_t a) { (void)c; return g_lifted_mode ? tab_find(a & SPU_LS_MASK) : 0; }
int (*g_spu_lv2_stop_hook)(spu_context*) = 0;
void spu_spurs_taskset_syscall(spu_context* c) { (void)c; }
void spu_trace_pc(spu_context* c, uint32_t pc) { (void)c; (void)pc; }
void spu_trace_rt(spu_context* c, uint32_t rt) { (void)c; (void)rt; }
void spu_trace_init(const char* p) { (void)p; }
SPU_THREAD_LOCAL void (*g_spu_trampoline_fn)(spu_context*) = 0;
uint8_t* vm_base = 0;
void spu_ls_watch_slow(uint32_t l, int w, const uint8_t* p, uint32_t pc, uint32_t lr) { (void)l;(void)w;(void)p;(void)pc;(void)lr; }
volatile int g_spu_direct = 0;                 /* always the trampoline: bounded host stack, every hop counted */
uint8_t g_spu_stack_reset_hint[1024];
void spu_direct_init(void) {}
void spu_register_function(uint32_t a, void (*f)(spu_context*)) { (void)a; (void)f; }
void spu_img_restore(spu_context* ctx, int32_t s) { ctx->image_id = s; }
void spu_halt(spu_context* ctx) { ctx->status |= SPU_STATUS_STOPPED_BY_HALT; longjmp(g_jb, END_HALT); }
void spu_stop(spu_context* ctx) { ctx->status |= SPU_STATUS_STOPPED_BY_STOP; longjmp(g_jb, END_STOP); }

static spu_lifted_fn tab_find(uint32_t a) {
    for (int i = 0; replay_tab[i].a != 0xFFFFFFFFu; i++) if (replay_tab[i].a == a) return replay_tab[i].f;
    return 0;
}
void spu_indirect_branch(spu_context* ctx);
/* Code outside the module (the image's main code, a helper in another overlay): the runtime runs it in the interpreter
 * from live local store and comes back at the next lifted entry; the replay does the same, so a call out of the module
 * no longer ends the compare. The interpreter part is then shared by both runs; only the lifted part is under test. */
static void interp_handoff(spu_context* ctx, uint32_t pc) {
    g_handoffs++; if (!g_unres) g_unres = pc;
    uint32_t r = spu_interp_run_until(ctx, pc, g_lr);
    g_handoff_steps += g_spu_interp_steps;
    uint32_t p = ctx->pc & SPU_LS_MASK;
    if (p == g_lr && r == g_lr) longjmp(g_jb, END_RET);
    if (r == 0x2000u && g_handoff_steps >= g_hopcap) longjmp(g_jb, END_STEPCAP);
    if (r == p && tab_find(p)) { ctx->status = SPU_STATUS_RUNNING; g_spu_trampoline_fn = spu_indirect_branch; return; }
    if (ctx->status & SPU_STATUS_STOPPED_BY_HALT) longjmp(g_jb, END_HALT);
    longjmp(g_jb, END_STOP);
}
void spu_indirect_branch(spu_context* ctx) {
    uint32_t pc = ctx->pc & SPU_LS_MASK;
    if (pc == g_lr) longjmp(g_jb, END_RET);
    spu_lifted_fn f = tab_find(pc);
    if (!f) { interp_handoff(ctx, pc); return; }
    g_spu_trampoline_fn = f;
}
void spu_indirect_branch_mt(spu_context* ctx) { spu_indirect_branch(ctx); }
static void run_tramps(spu_context* ctx, uint32_t ret_pc) {
    for (;;) {
        void (*t)(spu_context*) = g_spu_trampoline_fn;
        if (!t) return;
        if (t == spu_indirect_branch) {
            uint32_t pc = ctx->pc & SPU_LS_MASK;
            g_spu_trampoline_fn = 0;
            if (ret_pc != 0xFFFFFFFFu && pc == (ret_pc & SPU_LS_MASK)) return;
            spu_indirect_branch(ctx);
            continue;
        }
        g_spu_trampoline_fn = 0;
        if (++g_hops > g_hopcap) longjmp(g_jb, END_HOPCAP);
        t(ctx);
    }
}
void spu_drain_call(spu_context* ctx, uint32_t return_pc) { run_tramps(ctx, return_pc); }

static uint32_t rnd_s = 1;
static uint32_t rnd(void) { rnd_s ^= rnd_s << 13; rnd_s ^= rnd_s >> 17; rnd_s ^= rnd_s << 5; return rnd_s; }

typedef struct { char magic[4]; uint32_t ver, end, pc, status, stop_code, rd_n, wr_n, cnt_n, unres, pad[2];
                 uint64_t hops, steps, chash; } rp_hdr;

static spu_context g_ctx;
int main(int argc, char** argv) {
    if (argc < 6) { fprintf(stderr, "usage: %s interp|lifted ls.bin pc lr out.bin [--seed N] [--reg N=HEX] [--flip-ls A] [--cap N]\n", argv[0]); return 2; }
    int lifted = !strcmp(argv[1], "lifted");
    uint32_t pc = (uint32_t)strtoul(argv[3], 0, 16) & SPU_LS_MASK; g_lr = (uint32_t)strtoul(argv[4], 0, 16) & SPU_LS_MASK;
    uint8_t* ls = (uint8_t*)calloc(1, 0x40000 + 4096);
    FILE* f = fopen(argv[2], "rb"); if (!f) { fprintf(stderr, "cannot open %s\n", argv[2]); return 2; }
    size_t n = fread(ls, 1, 0x40000, f); fclose(f);
    if (n != 0x40000) { fprintf(stderr, "ls image is %zu bytes, need 262144\n", n); return 2; }
    uint32_t seed = 1; int flip = -1; uint64_t cap = 50000000ull; const char* regs_file = 0;
    struct { int r; uint32_t v; } regs[64]; int nreg = 0;
    for (int i = 6; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed = (uint32_t)strtoul(argv[++i], 0, 0);
        else if (!strcmp(argv[i], "--flip-ls") && i + 1 < argc) flip = (int)(strtoul(argv[++i], 0, 16) & 0x3FFFC);
        else if (!strcmp(argv[i], "--cap") && i + 1 < argc) cap = strtoull(argv[++i], 0, 0);
        else if (!strcmp(argv[i], "--regs-file") && i + 1 < argc) regs_file = argv[++i];
        else if (!strcmp(argv[i], "--reg") && i + 1 < argc && nreg < 64) {
            char* e; regs[nreg].r = (int)strtol(argv[++i], &e, 10);
            regs[nreg].v = (*e == '=') ? (uint32_t)strtoul(e + 1, 0, 16) : 0; if (regs[nreg].r >= 0 && regs[nreg].r < 128) nreg++;
        }
    }
    if (flip >= 0) ls[flip] ^= 0x01;
    memset(&g_ctx, 0, sizeof g_ctx);
    g_ctx.ls = ls; g_ctx.image_id = 1; g_ctx.status = SPU_STATUS_RUNNING;
    rnd_s = seed ? seed : 1;
    for (int r = 0; r < 128; r++) for (int l = 0; l < 4; l++) g_ctx.gpr[r]._u32[l] = rnd();
    memset(&g_ctx.gpr[0], 0, 16); g_ctx.gpr[0]._u32[0] = g_lr;
    memset(&g_ctx.gpr[1], 0, 16); g_ctx.gpr[1]._u32[0] = 0x3FFD0u;
    if (regs_file) {
        uint8_t rb[2048]; FILE* rf = fopen(regs_file, "rb");
        if (!rf || fread(rb, 1, 2048, rf) != 2048) { fprintf(stderr, "bad regs file %s\n", regs_file); return 2; }
        fclose(rf);
        for (int r = 0; r < 128; r++) for (int l = 0; l < 4; l++) {
            const uint8_t* q = rb + 16 * r + 4 * l;
            g_ctx.gpr[r]._u32[l] = ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) | ((uint32_t)q[2] << 8) | q[3];
        }
    }
    for (int i = 0; i < nreg; i++) { memset(&g_ctx.gpr[regs[i].r], 0, 16); g_ctx.gpr[regs[i].r]._u32[0] = regs[i].v; }
    g_hopcap = cap; g_lifted_mode = lifted;
    { char b[64]; snprintf(b, sizeof b, "SPU_STEPCAP=%llu", (unsigned long long)cap); _putenv(b); _putenv("YDKJ_SPU_TRACE=1"); }
    uint32_t end = END_NONE; uint64_t steps = 0;
    int j = setjmp(g_jb);
    if (j == 0) {
        if (lifted) {
            spu_lifted_fn f0 = tab_find(pc);
            if (!f0) { g_unres = pc; end = END_UNRESOLVED; }
            else {
                g_ctx.pc = pc; g_ctx.host_depth = 0; f0(&g_ctx); run_tramps(&g_ctx, 0xFFFFFFFFu);
                end = ((g_ctx.pc & SPU_LS_MASK) == g_lr) ? END_RET : END_FELLOFF;
            }
        } else {
            uint32_t r = spu_interp_run_until(&g_ctx, pc, g_lr);
            steps = g_spu_interp_steps;
            if ((g_ctx.pc & SPU_LS_MASK) == g_lr && r == g_lr) end = END_RET;
            else if (r == 0x2000u && steps >= cap) end = END_STEPCAP;
            else if (g_ctx.status & SPU_STATUS_STOPPED_BY_HALT) end = END_HALT;
            else end = END_STOP;
        }
    } else end = (uint32_t)j;
    if (!lifted) steps = g_spu_interp_steps;
    rp_hdr h; memset(&h, 0, sizeof h); memcpy(h.magic, "SRPL", 4); h.ver = 1; h.end = end; h.pc = g_ctx.pc & SPU_LS_MASK;
    h.status = g_ctx.status; h.stop_code = g_ctx.stop_code; h.rd_n = g_rd_n; h.wr_n = g_wr_n; h.cnt_n = g_cnt_n; h.unres = g_unres;
    h.hops = g_hops; h.steps = steps; h.chash = g_chash; h.pad[0] = g_handoffs; h.pad[1] = (uint32_t)g_handoff_steps;
    FILE* o = fopen(argv[5], "wb"); if (!o) return 2;
    fwrite(&h, sizeof h, 1, o);
    for (int r = 0; r < 128; r++) fwrite(&g_ctx.gpr[r], 16, 1, o);
    fwrite(ls, 1, 0x40000, o); fclose(o);
    printf("end=%u pc=0x%05X hops=%llu steps=%llu rd=%u wr=%u\n", end, h.pc, (unsigned long long)g_hops, (unsigned long long)steps, g_rd_n, g_wr_n);
    return 0;
}
