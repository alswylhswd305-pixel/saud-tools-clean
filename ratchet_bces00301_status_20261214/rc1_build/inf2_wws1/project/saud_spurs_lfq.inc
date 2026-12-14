/* ---------------------------------------------------------------------------------------------------------------
 * saud_spurs_lfq.inc -- SAUD generic HLE: SPURS LFQueue PPU side (any title). Always compiled into the project
 * (saud.autoconv project stage, hle_pack/generic/), registered BEFORE the optional SAUD HLE pack, so a title that also
 * uses the pack keeps the pack's (Strikeforce-proven) handlers for the same NIDs.
 *
 * Clean-room from the public CellSyncLFQueue / CellSpursLFQueue guest layout (one 128-byte, 128-aligned big-endian
 * line). No RPCS3/GPL code. NIDs checked against the name hash (SHA-1 of name + suffix, first 4 bytes little-endian):
 *
 * Name                                 | NID        | Here
 * _cellSpursLFQueueInitialize          | 0x011EE38B | SDK line layout (paired with PushBody: the runtime's own
 *                                      |            | initializer writes depth at +0x0C = push1.m_h7/m_h8, so a fresh
 *                                      |            | queue looks FULL to an SDK-protocol producer)
 * _cellSpursLFQueuePushBody            | 0x8A85674D | s32 (CellSpursLFQueue* q, const void* buffer, u32 isBlocking)
 *                                      |            | copy one element, advance push1 reserve+complete, wake the head
 *                                      |            | waiter of push2 (tag = (wid << 8) | task)
 * cellSpursLFQueueDetachLv2EventQueue  | 0x73E06F91 | s32 (CellSpursLFQueue* q): clears the attached event queue id
 *                                      |            | (m_eq_id, +0x7C); Attach is a no-op in the runtime, so this
 *                                      |            | mostly validates and returns CELL_OK
 *
 * Line layout: 0x00 pop1 (h1..h4), 0x08 push1 (h5..h8), 0x10 size, 0x14 depth, 0x18 buffer (u64, bit 0 = ANY2ANY),
 * 0x20 bs[4], 0x24 direction, 0x28 v1, 0x2C init, 0x30 push2 (pack + hs1[15]), 0x50 pop2, 0x70 eaSignal (u64),
 * 0x78 v2, 0x7C eq_id. Direction: 0 SPU2SPU, 1 SPU2PPU, 2 PPU2SPU, 3 ANY2ANY.
 * Error codes are the CELL_SPURS_TASK_ERROR_* set (0x804109xx).
 *
 * Wake of a parked SPU consumer, two paths:
 *  1. SDK ring (PPU2SPU): push2.pack head/tail ring + hs1[] tags, head waiter signalled.
 *  2. Parked-object wake (any direction; required for ANY2ANY, where push2.pack stays 0xFFFF): the SPU task library
 *     parks a consumer in WAIT_SIGNAL naming the QUEUE as its wait object (LS 0x2FD0, low nibble = flags), and the
 *     runtime records it (spu_taskset_parked_add). After a successful push every task of the queue's owner taskset
 *     (eaSignal, or for spurs|1 each wklInfo1[0..15].arg) that is parked on THIS queue is signalled
 *     (spu_taskset_signal_parked_obj). The task library re-reads the line on wake, so an extra wake is harmless.
 *  3. Lost-wakeup guard (wake_table_tags): when nobody is parked yet, the tags in the q+0x30 waiter table whose
 *     taskset already proved to consume THIS queue get a latched signal.
 *     Measured 2026-12-02 on inFamous NPUA80480 (dir 3, owner spurs|1): before the push the consumer had written its
 *     tag (wid 3 << 8 | task 0) = 0x0300 at q+0x32 and 0x0001 at q+0x04, left pack at 0xFFFF, and parked on
 *     wobj 0x108C4A85 (= queue | 5); the ring path found no waiter and the task slept forever.
 *  4. Stranded-element watchdog (stall_watch): SPURS signals are one latched bit per task, so two pushes landing while
 *     the consumer is still busy buy it only ONE pass through WAIT_SIGNAL; the consumer then parks again with an
 *     element still in the ring and nobody left to push. A low-cost host thread re-checks every queue that has a
 *     proven consumer: if pushed-but-unpopped elements exist (push1.m_h8 != pop1.m_h1) and pop1.m_h1 has not moved for
 *     SAUD_LFQ_STALL_MS (default 8 ms) it signals the tasks parked on THAT queue again (parked tasks only, never a
 *     latched guess). Level-triggered, so it cannot over-wake a consumer that is making progress.
 *     Measured 2026-12-03 on inFamous NPUA80480: 21 pushes from 3 PPU threads, 20 pops (h1=0x14, h8=0x15), the PPU
 *     thread that pushed the last element waited forever on its event flag bit 0x0004.
 * SAUD_LFQ_TRACE=1 dumps the line at init / before a push / 8 times after init (diagnosis only).
 *
 * Limits (honest): one serialized PPU producer per process (reserve and complete advance together); a blocking push
 * waits by sleeping, not on an lv2 event queue. PopBody (0x35DAE22B) is not implemented here (no title seen calling it).
 * Off switch: SAUD_LFQ_GENERIC_OFF=1 (registers nothing; the runtime's own behaviour comes back).
 * -------------------------------------------------------------------------------------------------------------*/
#include <atomic>
#include <mutex>
#include <thread>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include "ppu_context.h"
extern "C" uint8_t* vm_base;
extern "C" void spu_lockline_lock(void);
extern "C" void spu_lockline_unlock(void);
extern "C" void spu_coh_notify_write(uint32_t ea);
extern "C" void spu_taskset_signal_task(uint32_t taskset_ea, uint32_t taskId);
extern "C" int spu_taskset_signal_parked_obj(uint32_t taskset_ea, uint32_t wait_obj);
extern "C" void ps3_hle_register_ctx(uint32_t nid, const char* name, void (*fn)(ppu_context*));

namespace saud_lfq {
static const uint32_t E_AGAIN = 0x80410901u, E_INVAL = 0x80410902u, E_PERM = 0x80410909u,
                      E_STAT = 0x8041090Fu, E_ALIGN = 0x80410910u, E_NULL = 0x80410911u;
static inline uint8_t* P(uint32_t ea) { return vm_base + ea; }
static inline uint16_t r16(uint32_t ea) { const uint8_t* p = P(ea); return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t r32(uint32_t ea) { const uint8_t* p = P(ea); return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void w16(uint32_t ea, uint16_t v) { uint8_t* p = P(ea); p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void w32(uint32_t ea, uint32_t v) { uint8_t* p = P(ea); p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static inline void w64(uint32_t ea, uint64_t v) { w32(ea, (uint32_t)(v >> 32)); w32(ea + 4, (uint32_t)v); }
static std::mutex g_push_mu;
static std::atomic<unsigned> g_log_init{0}, g_log_push{0}, g_log_full{0}, g_log_detach{0}, g_log_wake{0};
/* SAUD_LFQ_TRACE=1: dump the 128-byte queue line (diagnosis only; reads guest memory, changes nothing) */
static int trace_on() { static int s = -1; if (s < 0) { const char* e = getenv("SAUD_LFQ_TRACE"); s = (e && e[0] == '1') ? 1 : 0; } return s; }
static void dump_line(const char* tag, uint32_t q)
{
    char b[512]; int n = 0;
    for (uint32_t o = 0; o < 128; o += 4) n += snprintf(b + n, sizeof b - n, "%s%08X", (o & 15) ? " " : (o ? " | " : ""), r32(q + o));
    fprintf(stderr, "[saud-lfq] line %s q=0x%08X: %s\n", tag, q, b);
}
static void watch_line(uint32_t q)
{
    std::thread([q] { for (int i = 0; i < 8; i++) { std::this_thread::sleep_for(std::chrono::milliseconds(500)); dump_line("watch", q); } }).detach();
}

/* s32 _cellSpursLFQueueInitialize(void* tasksetOrSpurs, CellSpursLFQueue* q, const void* buffer, u32 size,
 *                                 u32 depth, u32 direction) */
static void hle_init(ppu_context* ctx)
{
    const uint32_t owner = (uint32_t)ctx->gpr[3], q = (uint32_t)ctx->gpr[4], buf = (uint32_t)ctx->gpr[5];
    const uint32_t size = (uint32_t)ctx->gpr[6], depth = (uint32_t)ctx->gpr[7], dir = (uint32_t)ctx->gpr[8];
    uint32_t rc = 0;
    if (!q || (size && !buf)) rc = E_NULL;
    else if ((size && (size > 0x4000 || (size & 15))) || !depth || depth > 0x7FFF || dir > 3) rc = E_INVAL;
    else if ((q & 127) || (buf & 15)) rc = E_ALIGN;
    else {
        spu_lockline_lock();
        const uint32_t init = r32(q + 0x2C);
        if (init == 2) {                                   /* already constructed: same parameters only */
            if (r32(q + 0x10) != size || r32(q + 0x14) != depth || (r32(q + 0x1C) & ~1u) != buf) rc = E_INVAL;
        } else if (init != 0) {
            rc = E_STAT;
        } else {
            memset(P(q), 0, 128);
            w32(q + 0x10, size);
            w32(q + 0x14, depth);
            w64(q + 0x18, (uint64_t)buf | (dir == 3 ? 1u : 0u));
            w32(q + 0x20, 0xFFFFFFFFu);                    /* bs[4] = -1 */
            w32(q + 0x24, dir);
            w32(q + 0x28, dir == 3 ? 0xFFFFFFFFu : 0u);    /* v1 */
            if (dir == 3) { w16(q + 0x30, 0xFFFF); w16(q + 0x50, 0xFFFF); }
            w64(q + 0x70, (uint64_t)owner);                /* eaSignal = taskset (or spurs | 1) */
        }
        spu_coh_notify_write(q);
        spu_lockline_unlock();
    }
    if (trace_on() && rc == 0) { dump_line("init", q); watch_line(q); }
    if (g_log_init++ < 16)
        fprintf(stderr, "[saud-lfq] init owner=0x%08X q=0x%08X buf=0x%08X size=%u depth=%u dir=%u -> 0x%08X\n",
                owner, q, buf, size, depth, dir, rc);
    ctx->gpr[3] = rc;
}

/* s32 _cellSpursLFQueuePushBody(CellSpursLFQueue* q, const void* buffer, u32 isBlocking) */
/* (queue, taskset) pairs proven to be consumers: a task of that taskset was found parked on that queue */
static std::mutex g_known_mu;
static uint32_t g_known_q[32], g_known_ts[32];
static void known_add(uint32_t q, uint32_t ts)
{
    std::lock_guard<std::mutex> g(g_known_mu);
    for (int i = 0; i < 32; i++) if (g_known_q[i] == q && g_known_ts[i] == ts) return;
    for (int i = 0; i < 32; i++) if (!g_known_q[i]) { g_known_q[i] = q; g_known_ts[i] = ts; return; }
}
static bool known(uint32_t q, uint32_t ts)
{
    std::lock_guard<std::mutex> g(g_known_mu);
    for (int i = 0; i < 32; i++) if (g_known_q[i] == q && g_known_ts[i] == ts) return true;
    return false;
}
static uint32_t owner_taskset(uint32_t q, uint32_t wid)     /* eaSignal taskset, or wklInfo1[wid].arg for spurs|1 */
{
    const uint32_t sig = r32(q + 0x74);
    if (!(sig & 1u)) return sig;
    if (wid >= 16) return 0;
    const uint32_t ts = r32((sig & ~1u) + 0xB00u + wid * 0x20u + 0xCu);
    return (ts & 0x7Fu) ? 0 : ts;
}
/* signal every task of the queue's owner taskset(s) parked in WAIT_SIGNAL on this queue; returns how many */
static int wake_parked_on_queue(uint32_t q)
{
    const uint32_t sig = r32(q + 0x74);
    if (!sig) return 0;
    int n = 0;
    for (uint32_t wid = 0; wid < ((sig & 1u) ? 16u : 1u); wid++) {
        const uint32_t ts = owner_taskset(q, wid);
        if (!ts) continue;
        const int k = spu_taskset_signal_parked_obj(ts, q);
        if (k > 0) known_add(q, ts);
        n += k;
    }
    return n;
}
/* Lost-wakeup guard: a consumer that registered in the line but had not parked yet when the push ran is found by
 * neither path above. Its tag (wid << 8 | task) sits in the 16-halfword waiter table at q+0x30. Signal (latched:
 * the taskset's signalled bit, so its next WAIT_SIGNAL returns at once) each tag whose taskset is a proven consumer
 * of THIS queue. Measured on inFamous: 2 pushed elements stranded with the consumer asleep, every slot = 0x0300. */
static int wake_table_tags(uint32_t q)
{
    uint16_t done[16]; int nd = 0, n = 0;
    for (uint32_t i = 0; i < 16; i++) {
        const uint16_t hs = r16(q + 0x30 + 2 * i);
        const uint32_t wid = hs >> 8, task = hs & 0xFFu;
        if (wid >= 16 || task >= 128) continue;
        bool dup = false;
        for (int j = 0; j < nd; j++) dup |= done[j] == hs;
        if (dup) continue;
        done[nd++] = hs;
        const uint32_t ts = owner_taskset(q, wid);
        if (ts && known(q, ts)) { spu_taskset_signal_task(ts, task); n++; }
    }
    return n;
}

/* Stranded-element watchdog (item 4 of the header) */
static std::mutex g_wd_mu;
static uint32_t g_wd_q[32];
static std::atomic<unsigned> g_log_stall{0};
static void stall_watch_thread()
{
    unsigned stall_ms = 8;
    { const char* e = getenv("SAUD_LFQ_STALL_MS"); if (e && atoi(e) > 0) stall_ms = (unsigned)atoi(e); }
    uint32_t last_h1[32]; unsigned still[32];
    for (int i = 0; i < 32; i++) { last_h1[i] = 0xFFFFFFFFu; still[i] = 0; }
    for (;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        uint32_t qs[32];
        { std::lock_guard<std::mutex> g(g_wd_mu); memcpy(qs, g_wd_q, sizeof qs); }
        for (int i = 0; i < 32; i++) {
            const uint32_t q = qs[i];
            if (!q) continue;
            const uint32_t depth = r32(q + 0x14), ring = 2 * depth;
            if (!depth || depth > 0x8000) continue;
            const uint32_t h1 = r16(q + 0x00), h8 = r16(q + 0x0E);
            const uint32_t pending = (h8 + ring - h1) % ring;
            if (!pending || h1 != last_h1[i]) { last_h1[i] = h1; still[i] = 0; continue; }
            if ((still[i] += 2) < stall_ms) continue;
            still[i] = 0;
            const int woke = wake_parked_on_queue(q);
            if (woke && g_log_stall++ < 16)
                fprintf(stderr, "[saud-lfq] watchdog q=0x%08X %u element(s) stranded (h1=0x%04X h8=0x%04X), re-woke %d parked task(s)\n",
                        q, pending, h1, h8, woke);
        }
    }
}
static void stall_watch_add(uint32_t q)
{
    static std::once_flag once;
    {
        std::lock_guard<std::mutex> g(g_wd_mu);
        int fr = -1;
        for (int i = 0; i < 32; i++) { if (g_wd_q[i] == q) return; if (!g_wd_q[i] && fr < 0) fr = i; }
        if (fr < 0) return;
        g_wd_q[fr] = q;
    }
    std::call_once(once, [] { std::thread(stall_watch_thread).detach(); });
}

static void hle_push(ppu_context* ctx)
{
    const uint32_t q = (uint32_t)ctx->gpr[3], src = (uint32_t)ctx->gpr[4], blocking = (uint32_t)ctx->gpr[5];
    if (!q || !src) { ctx->gpr[3] = E_NULL; return; }
    if (q & 127) { ctx->gpr[3] = E_ALIGN; return; }
    uint32_t rc = 0, slot = 0, dest = 0;
    for (unsigned spins = 0;; spins++) {
        uint32_t sig_ts = 0, sig_task = 0xFFFFFFFFu;
        {
            std::lock_guard<std::mutex> g(g_push_mu);
            spu_lockline_lock();
            if (trace_on() && g_log_push < 8) dump_line("push-before", q);
            const uint32_t dir = r32(q + 0x24), size = r32(q + 0x10), depth = r32(q + 0x14);
            const uint32_t buf = r32(q + 0x1C) & ~1u, ring = 2 * depth;
            if (dir != 2 && dir != 3) rc = E_PERM;         /* only PPU2SPU / ANY2ANY queues take a PPU push */
            else if (!depth || !size || !buf) rc = E_STAT;
            else {
                const uint32_t h1 = r16(q + 0x00), h8 = r16(q + 0x0E);
                const uint32_t used = (h8 + ring - h1) % ring;
                if (used >= depth) rc = E_AGAIN;
                else {
                    slot = h8;
                    dest = buf + size * (slot >= depth ? slot - depth : slot);
                    memcpy(P(dest), P(src), size);
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    const uint16_t next = (uint16_t)(slot + 1 >= ring ? 0 : slot + 1);
                    w16(q + 0x0E, next);                   /* push1.m_h8: reserved  */
                    w16(q + 0x08, next);                   /* push1.m_h5: completed (published before the wake) */
                    rc = 0;
                    /* wake the HEAD waiter only: push2.pack (q+0x30) = 5-bit waiter ring (head bits 10..14, tail
                     * bits 0..4), hs1[15] (q+0x32) = waiter tags (wid << 8) | task. eaSignal (q+0x70) is the taskset,
                     * or the CellSpurs instance with bit 0 set: then the taskset is wklInfo1[wid].arg (+0xB00 + wid*0x20,
                     * low word at +0xC). Tag 0 is a valid WID0/task0 tag. */
                    const uint16_t pack = r16(q + 0x30);
                    const uint32_t head = (pack >> 10) & 0x1F, tail = pack & 0x1F;
                    if (pack != 0xFFFF && head != tail) {
                        const uint32_t idx = head >= 15 ? head - 15 : head;
                        const uint16_t hs = r16(q + 0x32 + 2 * idx);
                        sig_task = hs & 0xFFu;
                        sig_ts = r32(q + 0x74);
                        if ((sig_ts & 1u) && (hs >> 8) < 16) sig_ts = r32((sig_ts & ~1u) + 0xB00u + (uint32_t)(hs >> 8) * 0x20u + 0xCu);
                        else if (sig_ts & 1u) sig_ts = 0;      /* wid out of range: no guessed target */
                        const uint16_t nh = (uint16_t)(head == 0x1D ? 0 : (head + 1) << 10);
                        w16(q + 0x30, (uint16_t)((pack & 0x83FF) | nh));
                    }
                }
            }
            if (rc == 0) { spu_coh_notify_write(dest); spu_coh_notify_write(q); }   /* notify under the lock */
            spu_lockline_unlock();
        }
        if (rc == 0 && sig_ts && sig_task < 128) spu_taskset_signal_task(sig_ts, sig_task);
        else if (rc == 0) {
            const int woke = wake_parked_on_queue(q);
            const int latched = woke ? 0 : wake_table_tags(q);
            if (woke) stall_watch_add(q);                 /* proven consumer: guard against coalesced signals */
            if ((woke || latched) && g_log_wake++ < 16)
                fprintf(stderr, "[saud-lfq] push q=0x%08X woke %d parked task(s), %d latched from the waiter table\n", q, woke, latched);
        }
        if (rc == E_AGAIN && blocking) {
            if (g_log_full++ < 4) fprintf(stderr, "[saud-lfq] push q=0x%08X full, blocking wait\n", q);
            std::this_thread::sleep_for(std::chrono::microseconds(spins < 64 ? 0 : 200));
            continue;
        }
        break;
    }
    if (g_log_push++ < 24)
        fprintf(stderr, "[saud-lfq] push q=0x%08X src=0x%08X blk=%u slot=%u dest=0x%08X -> 0x%08X\n",
                q, src, blocking, slot, dest, rc);
    ctx->gpr[3] = rc;
}

/* s32 cellSpursLFQueueDetachLv2EventQueue(CellSpursLFQueue* q) */
static void hle_detach(ppu_context* ctx)
{
    const uint32_t q = (uint32_t)ctx->gpr[3];
    uint32_t rc = 0;
    if (!q) rc = E_NULL;
    else if (q & 127) rc = E_ALIGN;
    else {
        spu_lockline_lock();
        w32(q + 0x7C, 0);                                  /* m_eq_id: no event queue attached any more */
        spu_coh_notify_write(q);
        spu_lockline_unlock();
    }
    if (g_log_detach++ < 8) fprintf(stderr, "[saud-lfq] detach q=0x%08X -> 0x%08X\n", q, rc);
    ctx->gpr[3] = rc;
}
} /* namespace saud_lfq */

static void saud_register_generic_lfq(void)
{
    { const char* e = getenv("SAUD_LFQ_GENERIC_OFF"); if (e && e[0] == '1') return; }
    ps3_hle_register_ctx(0x011EE38Bu, "_cellSpursLFQueueInitialize[saud-generic]", saud_lfq::hle_init);
    ps3_hle_register_ctx(0x8A85674Du, "_cellSpursLFQueuePushBody[saud-generic]", saud_lfq::hle_push);
    ps3_hle_register_ctx(0x73E06F91u, "cellSpursLFQueueDetachLv2EventQueue[saud-generic]", saud_lfq::hle_detach);
}
