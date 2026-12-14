/* SAUD FPS system (DRAFT, 2026-12-04) -- game-agnostic frame-rate unlock, speed check,
 * speed compensation and hitch detector for the SAUD PS3 recompilation runtime.
 *
 * Status: NOT wired into any game build. Nothing here runs unless a backend calls it,
 * and every feature is off by default (SAUD_FPS_UNLOCK=0).
 *
 * Pieces (all plain C, no globals, unit-tested from tests/test_fps_system.py):
 *   config      ini/env keys -> saud_fps_config, with safe defaults and validation
 *   strategy    choose OFF / UNLOCK (variable dt) / INTERP (fixed step: logic stays,
 *               extra frames come from frame generation) from the detector's model
 *   pacer       drift-free deadline pacer for the emulated vblank (replaces a
 *               GetTickCount64 16 ms tick, which has ~15.6 ms resolution)
 *   speed       in-game time vs wall time over windows; FAST / SLOW / OK; auto-revert
 *   timescale   continuous, monotonic scaling of the guest time source (timebase,
 *               sys_time_get_system_time) for speed compensation of variable-dt titles
 *   dtclamp     planning for a title's max-dt clamp constant (e.g. 1/15)
 *   hitch       frame-time ring, hitch flagging, periodicity, avg and 1% low
 *   watchdog    "a frame is taking too long right now" -> sample thread stacks
 *
 * Clean-room, MIT. English only. */
#ifndef SAUD_FPS_SYSTEM_H
#define SAUD_FPS_SYSTEM_H
#include <stdint.h>
#include <stdio.h>
#ifdef __cplusplus
extern "C" {
#endif

/* ---- detector model (tools/fps_detect.py "timestep_model") */
enum { SAUD_FPS_MODEL_UNKNOWN = 0, SAUD_FPS_MODEL_VARIABLE_DT = 1, SAUD_FPS_MODEL_FIXED_STEP = 2,
       SAUD_FPS_MODEL_MIXED = 3 };
enum { SAUD_FPS_STRATEGY_OFF = 0, SAUD_FPS_STRATEGY_UNLOCK = 1, SAUD_FPS_STRATEGY_INTERP = 2 };

typedef struct saud_fps_config {
    int      unlock;          /* SAUD_FPS_UNLOCK        0 (default) / 1 */
    int      target_fps;      /* SAUD_FPS_TARGET        60 (default) / 120 / 144 */
    int      model;           /* SAUD_FPS_MODEL         0 unknown, 1 variable_dt, 2 fixed_step, 3 mixed */
    int      speed_check;     /* SAUD_FPS_SPEEDCHECK    1 (default): revert if the game runs fast */
    double   speed_tol;       /* SAUD_FPS_SPEED_TOL     0.05 = +-5 % */
    double   speed_window_s;  /* SAUD_FPS_SPEED_WINDOW  2.0 s per measurement window */
    int      speed_need;      /* SAUD_FPS_SPEED_NEED    3 consecutive FAST windows before revert */
    int      speed_comp;      /* SAUD_FPS_SPEEDCOMP     0 (default): scale the guest time source */
    int      flip_hsync;      /* SAUD_FPS_FLIP_HSYNC    0 (default): apply the detector's VSYNC->HSYNC patch */
    uint32_t clamp_addr;      /* SAUD_FPS_DT_CLAMP_ADDR guest address of the max-dt float, 0 = none */
    double   clamp_value;     /* SAUD_FPS_DT_CLAMP      new max-dt seconds, 0 = keep the game's */
    uint32_t gametime_addr;   /* SAUD_FPS_GAMETIME_ADDR guest float/double the game advances per frame, 0 = none */
    int      hitch_log;       /* SAUD_FPS_HITCH_LOG     1 (default) */
    double   hitch_factor;    /* SAUD_FPS_HITCH_FACTOR  1.8 x median frame time */
    double   hitch_min_ms;    /* SAUD_FPS_HITCH_MIN_MS  20 ms above the median */
} saud_fps_config;

void   saud_fps_config_defaults(saud_fps_config* c);
int    saud_fps_config_parse_line(saud_fps_config* c, const char* line);   /* 1 if a key was used */
int    saud_fps_config_parse_text(saud_fps_config* c, const char* text);   /* number of keys used */
int    saud_fps_config_validate(saud_fps_config* c);                       /* number of values fixed */
int    saud_fps_choose_strategy(const saud_fps_config* c);
int    saud_fps_vblank_hz(const saud_fps_config* c, int strategy);         /* emulated vblank rate */

/* ---- pacer: deadlines on a microsecond clock (QueryPerformanceCounter in the backend) */
typedef struct { uint64_t period_q16; uint64_t next_q16; uint64_t ticks; } saud_fps_pacer;
void     saud_fps_pacer_init(saud_fps_pacer* p, int hz, uint64_t now_us);
int      saud_fps_pacer_due(saud_fps_pacer* p, uint64_t now_us, int max_burst);  /* ticks to fire now */
uint64_t saud_fps_pacer_wait_us(const saud_fps_pacer* p, uint64_t now_us);

/* ---- speed check: game seconds advanced vs wall seconds */
enum { SAUD_FPS_SPEED_PENDING = 0, SAUD_FPS_SPEED_OK = 1, SAUD_FPS_SPEED_FAST = 2, SAUD_FPS_SPEED_SLOW = 3,
       SAUD_FPS_SPEED_REVERT = 4 };
typedef struct {
    double window_s, tol; int need;
    double acc_wall, acc_game, last_ratio, baseline;  /* baseline: ratio measured at the original rate */
    int fast_run, windows, reverted;
    int comp; double prev_ratio;   /* comp: a compensation loop is running; a FAST window that is
                                   * converging (ratio falling) does not count toward a revert */
} saud_fps_speed;
void   saud_fps_speed_init(saud_fps_speed* s, double window_s, double tol, int need);
void   saud_fps_speed_set_baseline(saud_fps_speed* s, double ratio);      /* default 1.0 */
void   saud_fps_speed_enable_comp(saud_fps_speed* s, int on);
int    saud_fps_speed_sample(saud_fps_speed* s, double game_dt_s, double wall_dt_s);

/* ---- timescale: guest_time = base_scaled + (raw - base_raw) * scale; continuous on change */
typedef struct { uint64_t base_raw, base_scaled; double scale; } saud_fps_timescale;
void     saud_fps_timescale_init(saud_fps_timescale* t, uint64_t raw_now);
uint64_t saud_fps_timescale_apply(const saud_fps_timescale* t, uint64_t raw);
void     saud_fps_timescale_set(saud_fps_timescale* t, uint64_t raw_now, double scale);
/* One compensation step after a speed window: scale /= measured ratio (bounded 0.5..2.0,
 * damped). Returns the new scale. Only meaningful for variable-dt titles. */
double   saud_fps_speed_compensate(saud_fps_timescale* t, const saud_fps_speed* s, uint64_t raw_now);

/* ---- dt clamp */
/* The game time advanced by one frame of a variable-dt title: min(wall_dt, clamp). */
double saud_fps_clamped_dt(double wall_dt_s, double clamp_s);
/* A clamp that keeps game speed down to min_fps (e.g. 10 fps -> 0.1 s); never lowers the game's own. */
double saud_fps_dt_clamp_plan(double game_clamp_s, double min_fps);

/* ---- hitch detector */
#define SAUD_FPS_RING   1024
#define SAUD_FPS_HITCHES 128
typedef struct {
    double ft_ms[SAUD_FPS_RING]; int n, head;
    double hitch_t[SAUD_FPS_HITCHES], hitch_ms[SAUD_FPS_HITCHES]; int nh, hhead; long total_hitches;
    double factor, min_ms, t_now;
} saud_fps_hitch;
void   saud_fps_hitch_init(saud_fps_hitch* h, double factor, double min_ms);
int    saud_fps_hitch_push(saud_fps_hitch* h, double t_s, double frame_ms);  /* 1 = this frame is a hitch */
double saud_fps_hitch_median_ms(const saud_fps_hitch* h);
double saud_fps_hitch_avg_fps(const saud_fps_hitch* h);
double saud_fps_hitch_low1_fps(const saud_fps_hitch* h);                   /* 1% low */
int    saud_fps_hitch_periodic(const saud_fps_hitch* h, double* period_s, double* cv);
void   saud_fps_hitch_report(const saud_fps_hitch* h, FILE* f);

/* ---- watchdog: call from a 1-2 ms timer thread; returns 1 when the frame in progress has
 * already exceeded the hitch threshold (sample thread stacks NOW, while the stall happens). */
typedef struct { double last_flip_ms, threshold_ms; int armed; } saud_fps_watchdog;
void saud_fps_watchdog_flip(saud_fps_watchdog* w, double now_ms, double median_ms, const saud_fps_hitch* h);
int  saud_fps_watchdog_poll(saud_fps_watchdog* w, double now_ms);

/* Thread sampling for attribution (Windows: SuspendThread + GetThreadContext; elsewhere 0). */
#define SAUD_FPS_MAX_THREADS 32
int  saud_fps_threads_register(void* thread_handle, const char* name);
int  saud_fps_threads_sample(FILE* log, double now_ms);   /* writes "name rip rsp" per thread */

#ifdef __cplusplus
}
#endif
#endif