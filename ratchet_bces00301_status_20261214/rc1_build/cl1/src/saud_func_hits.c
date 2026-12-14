/* saud_func_hits.c -- BCES00301 side builds only (Claude, 2026-12-08).  Own code.
 *
 * Per-function hit counter (SAUD_HIT, see saud_func_hits.h).  OFF by default: nothing is counted and no file is
 * written unless the environment has SAUD_FUNC_HITS=1 when the exe starts.
 *
 * When on:
 *   - a fixed table of 65536 slots {guest address, count}; a slot is claimed with one compare-exchange and counted
 *     with one atomic add (no lock, no allocation).  A function that finds no free slot within 64 probes is counted
 *     in `lost` (written in the file's last comment line of every interval that had any).
 *   - a writer thread wakes every SAUD_FUNC_HITS_MS (default 1000) ms and appends the slots that changed to
 *     <current folder>\saud_func_hits_<YYYYMMDD_HHMMSS>.txt  (or SAUD_FUNC_HITS_FILE), format of LIVE_MODE_DESIGN.md:
 *         # saud_func_hits v1 game=BCES00301 exe=<tag> start=<local time>
 *         <t_ms since start> func_XXXXXXXX <count in this interval>
 *     A new file per start, so nothing is ever overwritten; the hub reads saud_func_hits*.txt.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAUD_HITS_N     65536u
#define SAUD_HITS_PROBE 64u

volatile int g_saud_hits_on = 0;

typedef struct { volatile LONG addr; volatile LONG count; } saud_hit_slot;
static saud_hit_slot s_slot[SAUD_HITS_N];
static volatile LONG s_lost = 0;
static FILE* s_out = NULL;
static ULONGLONG s_t0 = 0;
static DWORD s_period_ms = 1000;

void saud_hit_slow(unsigned int guest_addr)
{
    unsigned int h = ((guest_addr >> 2) * 2654435761u) >> 16;          /* top 16 bits: 0 .. 65535 */
    unsigned int k;
    if (guest_addr == 0) return;
    for (k = 0; k < SAUD_HITS_PROBE; k++) {
        saud_hit_slot* s = &s_slot[(h + k) & (SAUD_HITS_N - 1)];
        LONG a = s->addr;
        if (a == 0) {
            a = InterlockedCompareExchange(&s->addr, (LONG)guest_addr, 0);
            if (a == 0) a = (LONG)guest_addr;                          /* we claimed it */
        }
        if ((unsigned int)a == guest_addr) { InterlockedIncrement(&s->count); return; }
    }
    InterlockedIncrement(&s_lost);
}

static void saud_hits_flush(void)
{
    unsigned int i;
    DWORD t = (DWORD)(GetTickCount64() - s_t0);
    LONG lost;
    int n = 0;
    for (i = 0; i < SAUD_HITS_N; i++) {
        LONG a = s_slot[i].addr, c;
        if (a == 0 || s_slot[i].count == 0) continue;
        c = InterlockedExchange(&s_slot[i].count, 0);
        if (c) { fprintf(s_out, "%lu func_%08X %ld\n", (unsigned long)t, (unsigned int)a, (long)c); n++; }
    }
    lost = InterlockedExchange(&s_lost, 0);
    if (lost) fprintf(s_out, "# t_ms=%lu lost=%ld (table full near these addresses)\n", (unsigned long)t, (long)lost);
    if (n || lost) fflush(s_out);
}

static DWORD WINAPI saud_hits_writer(LPVOID unused)
{
    (void)unused;
    for (;;) { Sleep(s_period_ms); saud_hits_flush(); }
    return 0;
}

static void saud_hits_init(void)
{
    char path[MAX_PATH], exe[MAX_PATH], tag[64] = "unknown";
    const char* on = getenv("SAUD_FUNC_HITS");
    const char* f = getenv("SAUD_FUNC_HITS_FILE");
    const char* ms = getenv("SAUD_FUNC_HITS_MS");
    SYSTEMTIME st;
    if (!on || strcmp(on, "1") != 0) return;                          /* default: off */
    GetLocalTime(&st);
    if (f && *f) {
        snprintf(path, sizeof path, "%s", f);
    } else {
        snprintf(path, sizeof path, "saud_func_hits_%04u%02u%02u_%02u%02u%02u.txt",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
    s_out = fopen(path, "a");
    if (!s_out) { fprintf(stderr, "[saud-hits] cannot open %s: hit counter stays off\n", path); return; }
    if (GetModuleFileNameA(NULL, exe, sizeof exe)) {                   /* SAUD_PS3_BCES00301_<tag>.exe -> <tag> */
        char* b = strrchr(exe, '\\'); char* u; char* dot;
        b = b ? b + 1 : exe; dot = strrchr(b, '.'); if (dot) *dot = 0;
        u = strrchr(b, '_'); snprintf(tag, sizeof tag, "%s", u ? u + 1 : b);
    }
    if (ms && atoi(ms) >= 100) s_period_ms = (DWORD)atoi(ms);
    s_t0 = GetTickCount64();
    fprintf(s_out, "# saud_func_hits v1 game=BCES00301 exe=%s start=%04u-%02u-%02uT%02u:%02u:%02u period_ms=%lu\n",
            tag, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, (unsigned long)s_period_ms);
    fflush(s_out);
    g_saud_hits_on = 1;
    CloseHandle(CreateThread(NULL, 0, saud_hits_writer, NULL, 0, NULL));
    fprintf(stderr, "[saud-hits] ON: per-function hits -> %s every %lu ms\n", path, (unsigned long)s_period_ms);
}

/* Run saud_hits_init before main (CRT initializer table). */
#pragma section(".CRT$XCU", read)
__declspec(allocate(".CRT$XCU")) void (*saud_hits_crt_init)(void) = saud_hits_init;
#pragma comment(linker, "/include:saud_hits_crt_init")
