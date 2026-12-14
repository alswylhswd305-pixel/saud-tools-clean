/* 1801_audio: sys_lwcond with real wait/signal for conds whose signaler we see.
 * Based on our own 1792 ppu_lwcond.inc (same author/team, not GPL-derived).
 * 1801 change vs 1792: HYBRID default. A cond gets real (no-spurious-wakeup)
 * wait semantics only after the title has called sys_lwcond_signal* on it at
 * least once. A cond we never see signaled (its waker lives on a path we do
 * not model, e.g. SPU/SPURS side) keeps the old Sleep(1) poll, because the
 * all-real 1792 build stalled at the movie001 SPURS task start (cause not
 * isolated). Root problem this fixes: the title's KSG async file worker
 * (lifted func_0002B760) does not re-check its "message posted" flag after
 * lwcond_wait, so every spurious poll wakeup replayed the previous read
 * request (bogus AddStreamData sizes, stale ring chunks, early "done").
 *   SF_LWCOND=0  old 1800 behaviour (no-op signal, Sleep(1) poll everywhere)
 *   SF_LWCOND=1  hybrid (default)
 *   SF_LWCOND=2  real wait for every cond (1792 behaviour)
 *
 * Original 1792 header follows.
 * 1792: real sys_lwcond wait / signal / signal_all / signal_to / destroy.
 *
 * Original code for this port. Behaviour paraphrased from the public
 * PSL1GHT documentation in ppu/include/lv2/cond.h (BSD-3-Clause):
 *   - sys_lwcond_t is 8 bytes: +0 associated lwmutex (guest EA), +4 queue id
 *     (cond.h:16-20). Titles treat a zero mutex pointer as invalid
 *     (existing comment in ppu_sysprx.cpp).
 *   - Wait: the caller must already hold that mutex. The wait atomically
 *     unlocks it, blocks until a signal, then re-acquires the mutex before
 *     returning (cond.h:42-54).
 *   - timeout_usec is in microseconds; 0 means no timeout / wait forever
 *     (cond.h:50). A nonzero timeout that expires returns CELL_ETIMEDOUT
 *     (error_codes.h:29, 0x8001000B).
 *   - Signal wakes one waiter; SignalAll wakes every waiter; SignalTo wakes
 *     the waiter whose PPU thread id matches (cond.h:56-73). Signal with no
 *     waiter is lost (no "pending" credit). SignalTo with no such waiter
 *     returns CELL_ESRCH (error_codes.h:23).
 *   - Wait without owning the mutex returns CELL_EPERM (error_codes.h:27).
 *   - Destroy while a waiter is still queued returns CELL_EBUSY
 *     (error_codes.h:28) and leaves the object alone.
 *
 * Not derived from RPCS3 or any other GPL source. The previous ctx bodies
 * in this file were no-op signal / Sleep(1) wait (which is why a title can
 * still run: waiters wake themselves every millisecond). That poll is kept
 * behind SF_LWCOND=0 for an A/B comparison.
 *
 * Included from ppu_sysprx.cpp after LwmSlot / lwm_acquire / lwm_release
 * so the wait can drop and re-take the same semaphore-backed mutex used by
 * sys_lwmutex_lock (ownership may move across threads; a CS would be wrong).
 */
#ifndef CELL_OK
#define CELL_OK        0x00000000
#define CELL_ESRCH     0x80010005
#define CELL_EPERM     0x80010009
#define CELL_EBUSY     0x8001000A
#define CELL_ETIMEDOUT 0x8001000B
#define CELL_EFAULT    0x8001000D
#define CELL_EKRESOURCE 0x80010011
#endif

static int lwc_enabled(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SF_LWCOND");
        v = 2;   /* [goldenG2] default = real wait for every cond; SF_LWCOND=1 restores the 1801 hybrid, =0 the legacy poll */
        if (e && e[0] == '0' && e[1] == 0) v = 0;
        else if (e && e[0] == '1' && e[1] == 0) v = 1;
        else if (e && e[0] == '2' && e[1] == 0) v = 2;
        fprintf(stderr, "[sf-lwc] 1801_audio SF_LWCOND=%d (%s)\n", v,
                v == 0 ? "legacy Sleep(1) poll, no-op signal" :
                v == 1 ? "hybrid: real wait once a cond has been signaled, poll otherwise" :
                         "real wait/signal for every cond");
        fflush(stderr);
    }
    return v;
}

/* Open-addressed table, same shape as LwmSlot, keyed by the guest lwcond EA. */
#define LWC_HASH 4096u
#define LWC_POOL 256

struct LwcWaiter {
    struct LwcWaiter* next;
    struct LwcWaiter* prev;
    uint32_t tid;
    HANDLE ev;
    volatile long signaled;
    long long t0_us; uint32_t lr; uint32_t to_ms;
};

struct LwcSlot {
    volatile long addr;          /* guest lwcond EA, 0 = free */
    uint32_t mutex_ea;
    CRITICAL_SECTION lock;
    struct LwcWaiter* head;
    volatile long waiters;
    int inited;
    int dead;                /* set by destroy; create clears it */
    volatile long seen_signal;   /* 1801: title signaled this cond at least once */
    /* [sf-lwct1805] SF_LWCTRACE counters */
    volatile long long t_wreal, t_wpoll, t_wto, t_s1, t_sall, t_sto, t_miss, t_notown, t_create;
    long long p_wreal, p_wpoll, p_wto, p_s1, p_sall, p_sto, p_miss, p_notown, p_create;
    volatile uint32_t t_lw_tid, t_lw_lr, t_ls_tid, t_ls_lr;
};

static struct LwcSlot g_lwc[LWC_HASH];
static struct LwcWaiter g_lwc_pool[LWC_POOL];
static struct LwcWaiter* g_lwc_free;
static volatile long g_lwc_tab_lock = 0;
static volatile long g_lwc_pool_lock = 0;
static volatile long g_lwc_pool_ready = 0;
static volatile long long g_lwc_wait_n, g_lwc_sig_n, g_lwc_all_n, g_lwc_to_n, g_lwc_timeout_n, g_lwc_poll_n, g_lwc_real_conds, g_lwc_eperm_poll_n;

static void lwc_pool_once(void)
{
    if (g_lwc_pool_ready) return;
    while (_InterlockedExchange(&g_lwc_pool_lock, 1)) YieldProcessor();
    if (!g_lwc_pool_ready) {
        for (unsigned i = 0; i < LWC_POOL; i++) {
            g_lwc_pool[i].next = (i + 1 < LWC_POOL) ? &g_lwc_pool[i + 1] : nullptr;
            g_lwc_pool[i].prev = nullptr;
            g_lwc_pool[i].ev = NULL;
            g_lwc_pool[i].tid = 0;
            g_lwc_pool[i].signaled = 0;
        }
        g_lwc_free = &g_lwc_pool[0];
        g_lwc_pool_ready = 1;
    }
    _InterlockedExchange(&g_lwc_pool_lock, 0);
}

static struct LwcWaiter* lwc_waiter_alloc(void)
{
    lwc_pool_once();
    while (_InterlockedExchange(&g_lwc_pool_lock, 1)) YieldProcessor();
    struct LwcWaiter* w = g_lwc_free;
    if (w) g_lwc_free = w->next;
    _InterlockedExchange(&g_lwc_pool_lock, 0);
    if (!w) return nullptr;
    w->next = w->prev = nullptr;
    w->tid = 0;
    w->signaled = 0;
    w->ev = CreateEventA(NULL, FALSE, FALSE, NULL); /* auto-reset, unsignaled */
    if (!w->ev) {
        while (_InterlockedExchange(&g_lwc_pool_lock, 1)) YieldProcessor();
        w->next = g_lwc_free;
        g_lwc_free = w;
        _InterlockedExchange(&g_lwc_pool_lock, 0);
        return nullptr;
    }
    return w;
}

static void lwc_waiter_free(struct LwcWaiter* w)
{
    if (!w) return;
    if (w->ev) { CloseHandle(w->ev); w->ev = NULL; }
    w->next = w->prev = nullptr;
    w->tid = 0;
    w->signaled = 0;
    while (_InterlockedExchange(&g_lwc_pool_lock, 1)) YieldProcessor();
    w->next = g_lwc_free;
    g_lwc_free = w;
    _InterlockedExchange(&g_lwc_pool_lock, 0);
}

static struct LwcSlot* lwc_slot(uint32_t addr)
{
    if (!addr) return nullptr;
    uint32_t h = (addr * 2654435761u) & (LWC_HASH - 1);
    for (uint32_t i = 0; i < LWC_HASH; i++) {
        uint32_t idx = (h + i) & (LWC_HASH - 1);
        long cur = g_lwc[idx].addr;
        if ((uint32_t)cur == addr) return &g_lwc[idx];
        if (cur == 0) {
            while (_InterlockedExchange(&g_lwc_tab_lock, 1)) YieldProcessor();
            struct LwcSlot* r = nullptr;
            if (g_lwc[idx].addr == 0) {
                if (!g_lwc[idx].inited) {
                    InitializeCriticalSection(&g_lwc[idx].lock);
                    g_lwc[idx].inited = 1;
                }
                g_lwc[idx].head = nullptr;
                g_lwc[idx].waiters = 0;
                g_lwc[idx].mutex_ea = 0;
                g_lwc[idx].dead = 0;
                g_lwc[idx].seen_signal = 0;
                g_lwc[idx].addr = (long)addr;
                r = &g_lwc[idx];
            } else if ((uint32_t)g_lwc[idx].addr == addr) {
                r = &g_lwc[idx];
            }
            _InterlockedExchange(&g_lwc_tab_lock, 0);
            if (r) return r;
        }
    }
    return nullptr;
}

static void lwc_enqueue(struct LwcSlot* sl, struct LwcWaiter* w)
{
    w->prev = nullptr;
    w->next = sl->head;
    if (sl->head) sl->head->prev = w;
    sl->head = w;
    sl->waiters++;
}

static void lwc_unlink(struct LwcSlot* sl, struct LwcWaiter* w)
{
    if (w->prev) w->prev->next = w->next;
    else sl->head = w->next;
    if (w->next) w->next->prev = w->prev;
    w->next = w->prev = nullptr;
    if (sl->waiters > 0) sl->waiters--;
}

/* FIFO: the oldest waiter is at the tail of a push-front list. */
static struct LwcWaiter* lwc_oldest_unsignaled(struct LwcSlot* sl)
{
    struct LwcWaiter* w = sl->head;
    struct LwcWaiter* last = nullptr;
    while (w) {
        if (!w->signaled) last = w;
        w = w->next;
    }
    return last;
}

static int lwc_wake_one(struct LwcSlot* sl)
{
    struct LwcWaiter* w = lwc_oldest_unsignaled(sl);
    if (!w) return 0;
    w->signaled = 1;
    if (w->ev) SetEvent(w->ev);
    return 1;
}

static int lwc_wake_all(struct LwcSlot* sl)
{
    int n = 0;
    for (struct LwcWaiter* w = sl->head; w; w = w->next) {
        if (w->signaled) continue;
        w->signaled = 1;
        if (w->ev) SetEvent(w->ev);
        n++;
    }
    return n;
}

static int lwc_wake_tid(struct LwcSlot* sl, uint32_t tid)
{
    for (struct LwcWaiter* w = sl->head; w; w = w->next) {
        if (w->tid == tid && !w->signaled) {
            w->signaled = 1;
            if (w->ev) SetEvent(w->ev);
            return 1;
        }
    }
    return 0;
}

/* Recreate at a reused EA must not inherit leftover waiters. */
static void lwc_flush(struct LwcSlot* sl)
{
    if (!sl || !sl->inited) return;
    EnterCriticalSection(&sl->lock);
    for (struct LwcWaiter* w = sl->head; w; w = w->next) {
        w->signaled = 1;
        if (w->ev) SetEvent(w->ev);
    }
    LeaveCriticalSection(&sl->lock);
    fprintf(stderr, "[sf-lwc] cond_flush ea=0x%08X leftover_waiters=%ld\n",
            (uint32_t)sl->addr, sl->waiters);
    fflush(stderr);
}


/* Periodic rate line so a test can compare against the old ~2300 signal_all/sec poll. */
static void lwct_report(void);
static void lwc_maybe_report(void)
{
    lwct_report();
    static volatile long gate = 0;
    static long long last_us, last_all, last_sig, last_wait;
    if (_InterlockedExchange(&gate, 1)) return;
    long long now = lwm_now_us();
    if (!last_us) { last_us = now; _InterlockedExchange(&gate, 0); return; }
    if (now - last_us < 10000000ll) { _InterlockedExchange(&gate, 0); return; }
    long long all = g_lwc_all_n, sig = g_lwc_sig_n, w = g_lwc_wait_n;
    double dt = (double)(now - last_us) / 1000000.0;
    if (dt < 0.5) { _InterlockedExchange(&gate, 0); return; }
    fprintf(stderr,
        "[sf-lwc] stats dt=%.1fs signal_all=%lld (%.1f/s) signal=%lld (%.1f/s) real_wait=%lld (%.1f/s) timeout=%lld poll_wait=%lld real_conds=%lld eperm_poll=%lld\n",
        dt, all, (all - last_all) / dt, sig, (sig - last_sig) / dt, w, (w - last_wait) / dt,
        (long long)g_lwc_timeout_n, (long long)g_lwc_poll_n, (long long)g_lwc_real_conds,
        (long long)g_lwc_eperm_poll_n);
    fflush(stderr);
    last_us = now; last_all = all; last_sig = sig; last_wait = w;
    _InterlockedExchange(&gate, 0);
}

/* 1801: first signal on a cond switches it to real wait semantics (hybrid). */
static void lwc_mark_seen(struct LwcSlot* sl, ppu_context* ctx, const char* kind)
{
    if (!sl || sl->seen_signal) return;
    if (_InterlockedExchange(&sl->seen_signal, 1) == 0) {
        long long n = InterlockedIncrement64(&g_lwc_real_conds);
        if (n <= 64) {
            fprintf(stderr, "[sf-lwc] cond 0x%08X -> real wait (first %s, lr=0x%08X tid=%u, real_conds=%lld)\n",
                    (uint32_t)sl->addr, kind, (uint32_t)ctx->lr, (uint32_t)ctx->thread_id, n);
            fflush(stderr);
        }
    }
}

static int lwct_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_LWCTRACE"); v = (e && *e && *e != '0') ? 1 : 0;
        if (v) { fprintf(stderr, "[sf-lwct1805] SF_LWCTRACE=1 per-cond accounting every 10 s\n"); fflush(stderr); } }
    return v;
}
static void lwct_sig(struct LwcSlot* sl, ppu_context* ctx, int kind, int woke)
{
    if (!sl || !lwct_on()) return;
    if (kind == 0) InterlockedIncrement64(&sl->t_s1); else if (kind == 1) InterlockedIncrement64(&sl->t_sall); else InterlockedIncrement64(&sl->t_sto);
    if (!woke) InterlockedIncrement64(&sl->t_miss);
    uint32_t mtx = vm_read32((uint32_t)sl->addr + 0x00);
    if (mtx && vm_read32(mtx + LWM_OWNER) != LWM_SELF(ctx)) InterlockedIncrement64(&sl->t_notown);
    sl->t_ls_tid = (uint32_t)ctx->thread_id; sl->t_ls_lr = (uint32_t)ctx->lr;
}
static void lwct_report(void)
{
    static volatile long gate = 0; static long long last = 0;
    if (!lwct_on()) return;
    if (_InterlockedExchange(&gate, 1)) return;
    long long now = lwm_now_us();
    if (!last) last = now;
    if (now - last < 10000000ll) { _InterlockedExchange(&gate, 0); return; }
    last = now;
    for (unsigned i = 0; i < LWC_HASH; i++) {
        struct LwcSlot* sl = &g_lwc[i];
        if (!sl->addr || !sl->inited) continue;
        long long d_wr = sl->t_wreal - sl->p_wreal, d_wp = sl->t_wpoll - sl->p_wpoll, d_to = sl->t_wto - sl->p_wto;
        long long d_s1 = sl->t_s1 - sl->p_s1, d_sa = sl->t_sall - sl->p_sall, d_st = sl->t_sto - sl->p_sto;
        long long d_mi = sl->t_miss - sl->p_miss, d_no = sl->t_notown - sl->p_notown, d_cr = sl->t_create - sl->p_create;
        char wl[512]; int n = 0; wl[0] = 0; long long oldest = 0;
        EnterCriticalSection(&sl->lock);
        for (struct LwcWaiter* w = sl->head; w && n < 400; w = w->next) {
            long long age = (now - w->t0_us) / 1000; if (age > oldest) oldest = age;
            n += snprintf(wl + n, sizeof(wl) - n, " %u(lr=%X age=%lldms to=%u%s)", w->tid, w->lr, age, w->to_ms, w->signaled ? " SIG" : "");
        }
        LeaveCriticalSection(&sl->lock);
        if (!(d_wr | d_wp | d_to | d_s1 | d_sa | d_st | d_cr) && oldest < 2000) continue;
        fprintf(stderr, "[sf-lwct1805] cond %08X mtx %08X real=%d d10s: wreal=%lld wpoll=%lld wto=%lld s1=%lld sall=%lld sto=%lld miss=%lld notown=%lld create=%lld | lastW %u@%X lastS %u@%X | waiters:%s\n",
            (uint32_t)sl->addr, vm_read32((uint32_t)sl->addr), (int)sl->seen_signal, d_wr, d_wp, d_to, d_s1, d_sa, d_st, d_mi, d_no, d_cr,
            sl->t_lw_tid, sl->t_lw_lr, sl->t_ls_tid, sl->t_ls_lr, wl[0] ? wl : " none");
        sl->p_wreal = sl->t_wreal; sl->p_wpoll = sl->t_wpoll; sl->p_wto = sl->t_wto; sl->p_s1 = sl->t_s1; sl->p_sall = sl->t_sall;
        sl->p_sto = sl->t_sto; sl->p_miss = sl->t_miss; sl->p_notown = sl->t_notown; sl->p_create = sl->t_create;
    }
    fflush(stderr);
    _InterlockedExchange(&gate, 0);
}

static void sys_lwcond_create(ppu_context* ctx)
{
    static uint32_t s_lwcond_id = 0x4C000000u;
    uint32_t lwcond  = (uint32_t)ctx->gpr[3];
    uint32_t lwmutex = (uint32_t)ctx->gpr[4];
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    vm_write32(lwcond + 0x00, lwmutex);
    vm_write32(lwcond + 0x04, ++s_lwcond_id);
    struct LwcSlot* sl = lwc_slot(lwcond);
    if (sl) {
        if (sl->waiters) lwc_flush(sl);
        sl->mutex_ea = lwmutex;
        sl->dead = 0;
        sl->seen_signal = 0;
        if (lwct_on()) InterlockedIncrement64(&sl->t_create);
    }
    ctx->gpr[3] = 0;
}

static void sys_lwcond_destroy(ppu_context* ctx)
{
    uint32_t lwcond = (uint32_t)ctx->gpr[3];
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    if (!lwc_enabled()) { ctx->gpr[3] = 0; return; }
    struct LwcSlot* sl = lwc_slot(lwcond);
    if (sl) {
        EnterCriticalSection(&sl->lock);
        if (sl->waiters > 0) {
            LeaveCriticalSection(&sl->lock);
            ctx->gpr[3] = CELL_EBUSY;
            return;
        }
        sl->dead = 1;
        LeaveCriticalSection(&sl->lock);
    }
    /* Titles treat a zero mutex pointer as an invalid cond (ppu_sysprx.cpp). */
    vm_write32(lwcond + 0x00, 0);
    vm_write32(lwcond + 0x04, 0);
    ctx->gpr[3] = 0;
}

static void sys_lwcond_signal(ppu_context* ctx)
{
    uint32_t lwcond = (uint32_t)ctx->gpr[3];
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    if (!lwc_enabled()) { ctx->gpr[3] = 0; return; }
    struct LwcSlot* sl = lwc_slot(lwcond);
    if (sl) {
        lwc_mark_seen(sl, ctx, "signal");
        EnterCriticalSection(&sl->lock);
        int wk = lwc_wake_one(sl);
        LeaveCriticalSection(&sl->lock);
        lwct_sig(sl, ctx, 0, wk);
    }
    InterlockedIncrement64(&g_lwc_sig_n);
    lwc_maybe_report();
    ctx->gpr[3] = 0;
}

static void sys_lwcond_signal_all(ppu_context* ctx)
{
    uint32_t lwcond = (uint32_t)ctx->gpr[3];
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    if (!lwc_enabled()) { ctx->gpr[3] = 0; return; }
    struct LwcSlot* sl = lwc_slot(lwcond);
    if (sl) {
        lwc_mark_seen(sl, ctx, "signal_all");
        EnterCriticalSection(&sl->lock);
        int wk = lwc_wake_all(sl);
        LeaveCriticalSection(&sl->lock);
        lwct_sig(sl, ctx, 1, wk);
    }
    InterlockedIncrement64(&g_lwc_all_n);
    lwc_maybe_report();
    ctx->gpr[3] = 0;
}

static void sys_lwcond_signal_to(ppu_context* ctx)
{
    uint32_t lwcond = (uint32_t)ctx->gpr[3];
    uint32_t tid    = (uint32_t)ctx->gpr[4];
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    if (!lwc_enabled()) { ctx->gpr[3] = 0; return; }
    struct LwcSlot* sl = lwc_slot(lwcond);
    int found = 0;
    if (sl) {
        lwc_mark_seen(sl, ctx, "signal_to");
        EnterCriticalSection(&sl->lock);
        found = lwc_wake_tid(sl, tid);
        LeaveCriticalSection(&sl->lock);
        lwct_sig(sl, ctx, 2, found);
    }
    InterlockedIncrement64(&g_lwc_to_n);
    ctx->gpr[3] = found ? CELL_OK : CELL_ESRCH;
}

static void sys_lwcond_wait(ppu_context* ctx)
{
    uint32_t lwcond  = (uint32_t)ctx->gpr[3];
    uint64_t timeout = ctx->gpr[4]; /* microseconds; 0 = no timeout (cond.h:50) */
    if (!lwcond) { ctx->gpr[3] = CELL_EFAULT; return; }
    uint32_t lwmutex = vm_read32(lwcond + 0x00);
    if (!lwmutex) { ctx->gpr[3] = CELL_ESRCH; return; }

    struct LwmSlot* msl = lwm_slot(lwmutex);
    uint32_t self = LWM_SELF(ctx);
    uint32_t own  = vm_read32(lwmutex + LWM_OWNER);
    uint32_t rc   = vm_read32(lwmutex + LWM_RECUR);

    const int mode = lwc_enabled();
    int use_poll = (mode == 0);
    if (mode == 1) {
        struct LwcSlot* s0 = lwc_slot(lwcond);
        if (!s0 || !s0->seen_signal) use_poll = 1;
    }
    if (!use_poll && own != self) {
        /* Not the owner (or ownership written by a path we do not track):
         * keep the old poll for this call instead of failing with EPERM. */
        use_poll = 1;
        InterlockedIncrement64(&g_lwc_eperm_poll_n);
    }
    if (use_poll) {
        /* Legacy poll: drop the mutex, Sleep(1), re-acquire, always OK. */
        InterlockedIncrement64(&g_lwc_poll_n);
        if (lwct_on()) { struct LwcSlot* sp = lwc_slot(lwcond); if (sp) { InterlockedIncrement64(&sp->t_wpoll); sp->t_lw_tid = (uint32_t)ctx->thread_id; sp->t_lw_lr = (uint32_t)ctx->lr; } }
        if (msl) {
            vm_write32(lwmutex + LWM_RECUR, 0);
            vm_write32(lwmutex + LWM_OWNER, 0);
            ppu_thread_note_block(ctx->thread_id);
            lwm_release(msl);
            Sleep(1);
            lwm_acquire(msl, 0);
            vm_write32(lwmutex + LWM_OWNER, own);
            vm_write32(lwmutex + LWM_RECUR, rc ? rc : 1);
        }
        lwc_maybe_report();
        ctx->gpr[3] = 0;
        return;
    }

    /* Ownership was checked above (non-owner falls back to the poll). */

    struct LwcSlot* sl = lwc_slot(lwcond);
    if (!sl || !msl) { ctx->gpr[3] = CELL_EKRESOURCE; return; }
    if (sl->dead) { ctx->gpr[3] = CELL_ESRCH; return; }

    struct LwcWaiter* w = lwc_waiter_alloc();
    if (!w) { ctx->gpr[3] = CELL_EKRESOURCE; return; }
    w->tid = self;
    w->signaled = 0;
    w->t0_us = lwm_now_us(); w->lr = (uint32_t)ctx->lr; w->to_ms = timeout ? (uint32_t)((timeout + 999ull) / 1000ull) : 0;
    if (lwct_on()) { InterlockedIncrement64(&sl->t_wreal); sl->t_lw_tid = (uint32_t)ctx->thread_id; sl->t_lw_lr = (uint32_t)ctx->lr; }

    /* Enqueue while still holding the mutex, then drop it, then block.
     * A signaler does not need the mutex; because the waiter is already
     * on the list, a signal in the window before WaitForSingleObject
     * cannot be lost (the auto-reset event stays posted). */
    EnterCriticalSection(&sl->lock);
    lwc_enqueue(sl, w);
    LeaveCriticalSection(&sl->lock);

    vm_write32(lwmutex + LWM_RECUR, 0);
    vm_write32(lwmutex + LWM_OWNER, 0);
    ppu_thread_note_block(ctx->thread_id);
    lwm_release(msl);

    DWORD ms = INFINITE;
    if (timeout) {
        unsigned long long m = (timeout + 999ull) / 1000ull;
        ms = m > 0xFFFFFFFEull ? 0xFFFFFFFEu : (DWORD)m;
    }
    DWORD wr = WaitForSingleObject(w->ev, ms);

    lwm_acquire(msl, 0);
    vm_write32(lwmutex + LWM_OWNER, self);
    vm_write32(lwmutex + LWM_RECUR, rc ? rc : 1);

    EnterCriticalSection(&sl->lock);
    int got = w->signaled || (wr == WAIT_OBJECT_0);
    lwc_unlink(sl, w);
    LeaveCriticalSection(&sl->lock);
    lwc_waiter_free(w);

    InterlockedIncrement64(&g_lwc_wait_n);
    lwc_maybe_report();
    if (!got) {
        InterlockedIncrement64(&g_lwc_timeout_n);
        if (lwct_on()) InterlockedIncrement64(&sl->t_wto);
        ctx->gpr[3] = CELL_ETIMEDOUT;
        return;
    }
    ctx->gpr[3] = CELL_OK;
}
