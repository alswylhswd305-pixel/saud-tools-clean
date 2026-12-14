/* SAUD FPS system (DRAFT, 2026-12-04). See saud_fps_system.h and docs/FPS_SYSTEM_DESIGN.md.
 * Not wired into any game build. Clean-room, MIT. English only. */
#include "saud_fps_system.h"
#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/* ------------------------------------------------------------------ config */
void saud_fps_config_defaults(saud_fps_config* c)
{
    memset(c, 0, sizeof(*c));
    c->unlock = 0;
    c->target_fps = 60;
    c->model = SAUD_FPS_MODEL_UNKNOWN;
    c->speed_check = 1;
    c->speed_tol = 0.05;
    c->speed_window_s = 2.0;
    c->speed_need = 3;
    c->speed_comp = 0;
    c->flip_hsync = 0;
    c->hitch_log = 1;
    c->hitch_factor = 1.8;
    c->hitch_min_ms = 20.0;
}

static int key_eq(const char* a, size_t n, const char* key)
{
    return strlen(key) == n && strncmp(a, key, n) == 0;
}

int saud_fps_config_parse_line(saud_fps_config* c, const char* line)
{
    const char* p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#' || *p == ';' || *p == '[') return 0;
    const char* eq = strchr(p, '=');
    if (!eq) return 0;
    size_t n = (size_t)(eq - p);
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
    const char* v = eq + 1;
    while (*v == ' ' || *v == '\t') v++;
    long   iv = strtol(v, NULL, 0);
    double dv = strtod(v, NULL);
    unsigned long uv = strtoul(v, NULL, 0);
    if (key_eq(p, n, "SAUD_FPS_UNLOCK"))        { c->unlock = iv ? 1 : 0; return 1; }
    if (key_eq(p, n, "SAUD_FPS_TARGET"))        { c->target_fps = (int)iv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_MODEL"))         {
        if (!strncmp(v, "variable", 8)) c->model = SAUD_FPS_MODEL_VARIABLE_DT;
        else if (!strncmp(v, "fixed", 5)) c->model = SAUD_FPS_MODEL_FIXED_STEP;
        else if (!strncmp(v, "mixed", 5)) c->model = SAUD_FPS_MODEL_MIXED;
        else if (!strncmp(v, "unknown", 7)) c->model = SAUD_FPS_MODEL_UNKNOWN;
        else c->model = (int)iv;
        return 1; }
    if (key_eq(p, n, "SAUD_FPS_SPEEDCHECK"))    { c->speed_check = iv ? 1 : 0; return 1; }
    if (key_eq(p, n, "SAUD_FPS_SPEED_TOL"))     { c->speed_tol = dv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_SPEED_WINDOW"))  { c->speed_window_s = dv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_SPEED_NEED"))    { c->speed_need = (int)iv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_SPEEDCOMP"))     { c->speed_comp = iv ? 1 : 0; return 1; }
    if (key_eq(p, n, "SAUD_FPS_FLIP_HSYNC"))    { c->flip_hsync = iv ? 1 : 0; return 1; }
    if (key_eq(p, n, "SAUD_FPS_DT_CLAMP_ADDR")) { c->clamp_addr = (uint32_t)uv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_DT_CLAMP"))      { c->clamp_value = dv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_GAMETIME_ADDR")) { c->gametime_addr = (uint32_t)uv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_HITCH_LOG"))     { c->hitch_log = iv ? 1 : 0; return 1; }
    if (key_eq(p, n, "SAUD_FPS_HITCH_FACTOR"))  { c->hitch_factor = dv; return 1; }
    if (key_eq(p, n, "SAUD_FPS_HITCH_MIN_MS"))  { c->hitch_min_ms = dv; return 1; }
    return 0;
}

int saud_fps_config_parse_text(saud_fps_config* c, const char* text)
{
    int used = 0;
    char line[512];
    while (text && *text) {
        size_t n = strcspn(text, "\r\n");
        size_t k = n < sizeof(line) - 1 ? n : sizeof(line) - 1;
        memcpy(line, text, k);
        line[k] = 0;
        used += saud_fps_config_parse_line(c, line);
        text += n;
        while (*text == '\r' || *text == '\n') text++;
    }
    return used;
}

int saud_fps_config_validate(saud_fps_config* c)
{
    int fixed = 0;
    if (c->target_fps != 60 && c->target_fps != 120 && c->target_fps != 144) { c->target_fps = 60; fixed++; }
    if (c->model < 0 || c->model > 3) { c->model = SAUD_FPS_MODEL_UNKNOWN; fixed++; }
    if (!(c->speed_tol >= 0.01 && c->speed_tol <= 0.5)) { c->speed_tol = 0.05; fixed++; }
    if (!(c->speed_window_s >= 0.5 && c->speed_window_s <= 10.0)) { c->speed_window_s = 2.0; fixed++; }
    if (c->speed_need < 1 || c->speed_need > 20) { c->speed_need = 3; fixed++; }
    if (!(c->hitch_factor >= 1.2 && c->hitch_factor <= 5.0)) { c->hitch_factor = 1.8; fixed++; }
    if (!(c->hitch_min_ms >= 1.0 && c->hitch_min_ms <= 500.0)) { c->hitch_min_ms = 20.0; fixed++; }
    if (c->clamp_value != 0.0 && !(c->clamp_value >= 0.005 && c->clamp_value <= 0.5)) { c->clamp_value = 0.0; fixed++; }
    /* An unknown or mixed title is only unlocked with the speed check on. */
    if (c->unlock && (c->model == SAUD_FPS_MODEL_UNKNOWN || c->model == SAUD_FPS_MODEL_MIXED) && !c->speed_check) {
        c->speed_check = 1; fixed++;
    }
    return fixed;
}

int saud_fps_choose_strategy(const saud_fps_config* c)
{
    if (!c->unlock) return SAUD_FPS_STRATEGY_OFF;
    switch (c->model) {
    case SAUD_FPS_MODEL_VARIABLE_DT: return SAUD_FPS_STRATEGY_UNLOCK;
    /* Fixed step: presenting faster makes the game faster. Keep the logic rate and add
     * presented frames with interpolation / frame generation instead. */
    case SAUD_FPS_MODEL_FIXED_STEP:  return SAUD_FPS_STRATEGY_INTERP;
    case SAUD_FPS_MODEL_MIXED:       return SAUD_FPS_STRATEGY_UNLOCK;
    default:                         return c->speed_check ? SAUD_FPS_STRATEGY_UNLOCK : SAUD_FPS_STRATEGY_OFF;
    }
}

int saud_fps_vblank_hz(const saud_fps_config* c, int strategy)
{
    return strategy == SAUD_FPS_STRATEGY_UNLOCK ? c->target_fps : 60;
}

/* ------------------------------------------------------------------ pacer */
void saud_fps_pacer_init(saud_fps_pacer* p, int hz, uint64_t now_us)
{
    if (hz <= 0) hz = 60;
    p->period_q16 = ((uint64_t)1000000 << 16) / (uint64_t)hz;
    p->next_q16 = (now_us << 16) + p->period_q16;
    p->ticks = 0;
}

int saud_fps_pacer_due(saud_fps_pacer* p, uint64_t now_us, int max_burst)
{
    uint64_t now = now_us << 16;
    int fired = 0;
    while (now >= p->next_q16 && fired < max_burst) {
        p->next_q16 += p->period_q16;   /* deadline += period: no drift, no rounding creep */
        p->ticks++;
        fired++;
    }
    if (now >= p->next_q16)             /* far behind (debugger, hidden window): resync, no burst */
        p->next_q16 = now + p->period_q16;
    return fired;
}

uint64_t saud_fps_pacer_wait_us(const saud_fps_pacer* p, uint64_t now_us)
{
    uint64_t now = now_us << 16;
    return p->next_q16 > now ? (p->next_q16 - now + 0xFFFF) >> 16 : 0;
}

/* ------------------------------------------------------------------ speed check */
void saud_fps_speed_init(saud_fps_speed* s, double window_s, double tol, int need)
{
    memset(s, 0, sizeof(*s));
    s->window_s = window_s > 0 ? window_s : 2.0;
    s->tol = tol > 0 ? tol : 0.05;
    s->need = need > 0 ? need : 3;
    s->baseline = 1.0;
    s->last_ratio = 1.0;
}

void saud_fps_speed_set_baseline(saud_fps_speed* s, double ratio)
{
    s->baseline = ratio > 0 ? ratio : 1.0;
}

void saud_fps_speed_enable_comp(saud_fps_speed* s, int on)
{
    s->comp = on ? 1 : 0;
}

int saud_fps_speed_sample(saud_fps_speed* s, double game_dt_s, double wall_dt_s)
{
    if (wall_dt_s <= 0) return SAUD_FPS_SPEED_PENDING;
    s->acc_wall += wall_dt_s;
    s->acc_game += game_dt_s;
    if (s->acc_wall < s->window_s) return SAUD_FPS_SPEED_PENDING;
    double ratio = (s->acc_game / s->acc_wall) / s->baseline;
    s->last_ratio = ratio;
    s->acc_wall = s->acc_game = 0;
    s->windows++;
    double prev = s->prev_ratio;
    s->prev_ratio = ratio;
    if (ratio > 1.0 + s->tol) {
        int converging = s->comp && prev > 0 && ratio < prev - 0.5 * s->tol;
        if (!converging && ++s->fast_run >= s->need) { s->reverted = 1; return SAUD_FPS_SPEED_REVERT; }
        return SAUD_FPS_SPEED_FAST;
    }
    s->fast_run = 0;
    if (ratio < 1.0 - s->tol) return SAUD_FPS_SPEED_SLOW;
    return SAUD_FPS_SPEED_OK;
}

/* ------------------------------------------------------------------ timescale */
void saud_fps_timescale_init(saud_fps_timescale* t, uint64_t raw_now)
{
    t->base_raw = raw_now;
    t->base_scaled = raw_now;
    t->scale = 1.0;
}

uint64_t saud_fps_timescale_apply(const saud_fps_timescale* t, uint64_t raw)
{
    if (raw <= t->base_raw) return t->base_scaled;      /* never runs backwards */
    return t->base_scaled + (uint64_t)((double)(raw - t->base_raw) * t->scale);
}

void saud_fps_timescale_set(saud_fps_timescale* t, uint64_t raw_now, double scale)
{
    uint64_t cur = saud_fps_timescale_apply(t, raw_now);  /* rebase: no jump at the change */
    t->base_raw = raw_now;
    t->base_scaled = cur;
    t->scale = scale;
}

double saud_fps_speed_compensate(saud_fps_timescale* t, const saud_fps_speed* s, uint64_t raw_now)
{
    double r = s->last_ratio;
    if (s->reverted) {                      /* unlock reverted: hand the game its real clock back */
        saud_fps_timescale_set(t, raw_now, 1.0);
        return 1.0;
    }
    if (!(r > 0.05)) return t->scale;
    double want = t->scale / r;
    double next = t->scale + 0.5 * (want - t->scale);   /* damped: half the error per window */
    if (next < 0.5) next = 0.5;
    if (next > 2.0) next = 2.0;
    saud_fps_timescale_set(t, raw_now, next);
    return next;
}

/* ------------------------------------------------------------------ dt clamp */
double saud_fps_clamped_dt(double wall_dt_s, double clamp_s)
{
    if (wall_dt_s < 0) return 0;
    return (clamp_s > 0 && wall_dt_s > clamp_s) ? clamp_s : wall_dt_s;
}

double saud_fps_dt_clamp_plan(double game_clamp_s, double min_fps)
{
    double want = min_fps > 0 ? 1.0 / min_fps : game_clamp_s;
    return want > game_clamp_s ? want : game_clamp_s;
}

/* ------------------------------------------------------------------ hitch detector */
void saud_fps_hitch_init(saud_fps_hitch* h, double factor, double min_ms)
{
    memset(h, 0, sizeof(*h));
    h->factor = factor > 1.0 ? factor : 1.8;
    h->min_ms = min_ms > 0 ? min_ms : 20.0;
}

static int cmp_dbl(const void* a, const void* b)
{
    double x = *(const double*)a, y = *(const double*)b;
    return x < y ? -1 : x > y;
}

static int ring_copy(const saud_fps_hitch* h, double* out, int last)
{
    int n = h->n < last ? h->n : last;
    for (int i = 0; i < n; i++)
        out[i] = h->ft_ms[(h->head - 1 - i + SAUD_FPS_RING) % SAUD_FPS_RING];
    return n;
}

double saud_fps_hitch_median_ms(const saud_fps_hitch* h)
{
    double tmp[121];
    int n = ring_copy(h, tmp, 121);
    if (!n) return 0;
    qsort(tmp, (size_t)n, sizeof(double), cmp_dbl);
    return tmp[n / 2];
}

int saud_fps_hitch_push(saud_fps_hitch* h, double t_s, double frame_ms)
{
    int hitch = 0;
    h->t_now = t_s;
    if (h->n >= 10) {
        double med = saud_fps_hitch_median_ms(h);
        double thr = med * h->factor;
        if (med + h->min_ms > thr) thr = med + h->min_ms;
        if (frame_ms > thr) {
            hitch = 1;
            h->hitch_t[h->hhead] = t_s;
            h->hitch_ms[h->hhead] = frame_ms;
            h->hhead = (h->hhead + 1) % SAUD_FPS_HITCHES;
            if (h->nh < SAUD_FPS_HITCHES) h->nh++;
            h->total_hitches++;
        }
    }
    h->ft_ms[h->head] = frame_ms;
    h->head = (h->head + 1) % SAUD_FPS_RING;
    if (h->n < SAUD_FPS_RING) h->n++;
    return hitch;
}

double saud_fps_hitch_avg_fps(const saud_fps_hitch* h)
{
    double sum = 0;
    for (int i = 0; i < h->n; i++) sum += h->ft_ms[i];
    return sum > 0 ? 1000.0 * h->n / sum : 0;
}

double saud_fps_hitch_low1_fps(const saud_fps_hitch* h)
{
    static double tmp[SAUD_FPS_RING];
    int n = ring_copy(h, tmp, SAUD_FPS_RING);
    if (!n) return 0;
    qsort(tmp, (size_t)n, sizeof(double), cmp_dbl);
    int idx = (int)floor(0.99 * (n - 1));
    return tmp[idx] > 0 ? 1000.0 / tmp[idx] : 0;
}

int saud_fps_hitch_periodic(const saud_fps_hitch* h, double* period_s, double* cv)
{
    int n = h->nh < 33 ? h->nh : 33;
    if (n < 4) { if (period_s) *period_s = 0; if (cv) *cv = 0; return 0; }
    double t[33];
    for (int i = 0; i < n; i++)
        t[n - 1 - i] = h->hitch_t[(h->hhead - 1 - i + SAUD_FPS_HITCHES) % SAUD_FPS_HITCHES];
    double mean = 0, var = 0;
    for (int i = 1; i < n; i++) mean += t[i] - t[i - 1];
    mean /= (n - 1);
    for (int i = 1; i < n; i++) { double d = (t[i] - t[i - 1]) - mean; var += d * d; }
    var /= (n - 1);
    double c = mean > 0 ? sqrt(var) / mean : 1e9;
    if (period_s) *period_s = mean;
    if (cv) *cv = c;
    return c < 0.25;
}

void saud_fps_hitch_report(const saud_fps_hitch* h, FILE* f)
{
    double per = 0, cv = 0;
    int periodic = saud_fps_hitch_periodic(h, &per, &cv);
    fprintf(f, "[fps] frames=%d avg=%.1f fps low1=%.1f fps median=%.2f ms hitches=%ld",
            h->n, saud_fps_hitch_avg_fps(h), saud_fps_hitch_low1_fps(h), saud_fps_hitch_median_ms(h),
            h->total_hitches);
    if (periodic) fprintf(f, " periodic every %.3f s (cv %.2f)", per, cv);
    fprintf(f, "\n");
}

/* ------------------------------------------------------------------ watchdog */
void saud_fps_watchdog_flip(saud_fps_watchdog* w, double now_ms, double median_ms, const saud_fps_hitch* h)
{
    double thr = median_ms * (h ? h->factor : 1.8);
    double add = median_ms + (h ? h->min_ms : 20.0);
    w->last_flip_ms = now_ms;
    w->threshold_ms = thr > add ? thr : add;
    w->armed = median_ms > 0;
}

int saud_fps_watchdog_poll(saud_fps_watchdog* w, double now_ms)
{
    if (w->armed && now_ms - w->last_flip_ms > w->threshold_ms) {
        w->armed = 0;          /* one sample set per stall */
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ thread sampling */
static struct { void* h; char name[32]; } s_threads[SAUD_FPS_MAX_THREADS];
static int s_nthreads;

int saud_fps_threads_register(void* thread_handle, const char* name)
{
    if (s_nthreads >= SAUD_FPS_MAX_THREADS || !thread_handle) return -1;
    s_threads[s_nthreads].h = thread_handle;
    const char* src = name ? name : "thread";
    size_t k = 0;
    for (; src[k] && k < sizeof(s_threads[0].name) - 1; k++) s_threads[s_nthreads].name[k] = src[k];
    s_threads[s_nthreads].name[k] = 0;
    return s_nthreads++;
}

int saud_fps_threads_sample(FILE* log, double now_ms)
{
    int done = 0;
#if defined(_WIN32) && defined(_M_X64)
    for (int i = 0; i < s_nthreads; i++) {
        HANDLE th = (HANDLE)s_threads[i].h;
        if (GetThreadId(th) == GetCurrentThreadId()) continue;   /* never suspend ourselves */
        if (SuspendThread(th) == (DWORD)-1) continue;
        CONTEXT cx;
        memset(&cx, 0, sizeof(cx));
        cx.ContextFlags = CONTEXT_CONTROL;
        BOOL ok = GetThreadContext(th, &cx);
        ResumeThread(th);
        if (!ok) continue;
        if (log) fprintf(log, "[fps-hitch] t=%.1f ms thread=%s rip=0x%016llX rsp=0x%016llX\n", now_ms,
                         s_threads[i].name, (unsigned long long)cx.Rip, (unsigned long long)cx.Rsp);
        done++;
    }
#else
    (void)log; (void)now_ms;
#endif
    return done;
}