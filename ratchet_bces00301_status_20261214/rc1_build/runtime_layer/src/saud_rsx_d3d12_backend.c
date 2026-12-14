/*
 * ps3recomp - D3D12 RSX Backend
 *
 * Translates RSX GPU state to D3D12 rendering commands.
 *
 * Phase 1 implementation:
 *   - Win32 window + D3D12 device + swap chain
 *   - Clear render target to RSX clear color
 *   - Present with vsync
 *   - Basic vertex-colored triangle rendering
 *
 * This file is C with COM calls (D3D12 is a COM API).
 * We use the C interface (__uuidof not available in C, so we
 * define GUIDs manually).
 */

#ifdef _WIN32

#include <time.h>
#include <stdarg.h>
#include "ps3emu/log_first.h"
#include "rsx_d3d12_backend.h"
#include "rsx_present_policy.h"
#include "rsx_gpu_wait.h"
#include "rsx_primitives.h"
#include "rsx_vertex_fetch.h"
#include "rsx_texture_layout.h"
#include "rsx_fp_decompiler.h"   /* rsx_fp_shadow_desc in D3D12DrawRecord */
#include "cellGcmSys.h"   /* cellGcmGetDisplayBufferByFlipIndex: the flipped buffer, for the drop counters */
#include "rsx_present_thread.h"
#include "sf_pso_library.h"   /* [sf-psolib] */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* We need these GUIDs — define them here to avoid uuid.lib dependency.
 * initguid.h only turns DEFINE_GUID into a definition for headers included
 * after it, so it has to come first. */
#include <initguid.h>

/* D3D12 headers */
#include <d3d12.h>
#include <d3d12sdklayers.h>   /* ID3D12Debug / ID3D12InfoQueue */
#include <dxgi1_4.h>
#include <dxgi1_6.h>
#include <d3dcompiler.h>
#include "rsx_d3d12_device.h"

/* Link libraries */
#pragma comment(lib, "d3d12.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")

/* ===== [sf-sc1812] persistent D3DCompile cache ===== */
static unsigned long long s_sc_hit = 0, s_sc_miss = 0; static double s_sc_hit_ms = 0, s_sc_miss_ms = 0;
static double sc_now_ms(void) { LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return c.QuadPart * 1000.0 / f.QuadPart; }
static unsigned long long sc_fnv(unsigned long long h, const void* p, size_t n) { const unsigned char* q = (const unsigned char*)p; for (size_t i = 0; i < n; i++) { h ^= q[i]; h *= 1099511628211ull; } return h; }
/* ===== [sf-sw1813] background warm-up of the shader cache ===== */
typedef struct sw_ent { unsigned long long h; unsigned char* buf; long sz; int state; } sw_ent; /* state 1 = loading, 2 = ready (buf may be NULL = unusable) */
static sw_ent** s_sw_e = NULL; static int s_sw_n = 0, s_sw_cap = 0; static CRITICAL_SECTION s_sw_cs; static CONDITION_VARIABLE s_sw_cv;
static volatile LONG s_sw_on = 0; static char s_sw_dir[600];
static unsigned long long s_sw_mem_hit = 0, s_sw_waits = 0; static double s_sw_wait_ms = 0;
static unsigned char* sw_readfile(const char* path, long* szo)
{
    FILE* f = fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char* b = (sz > 16) ? (unsigned char*)malloc((size_t)sz) : NULL;
    if (b && fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); b = NULL; }
    fclose(f); if (b) *szo = sz; return b;
}
static sw_ent* sw_find_locked(unsigned long long h) { for (int i = 0; i < s_sw_n; i++) if (s_sw_e[i]->h == h) return s_sw_e[i]; return NULL; }
static int sw_get(unsigned long long h, unsigned char** buf, long* sz)
{
    if (!s_sw_on) return 0;
    int r = 0; EnterCriticalSection(&s_sw_cs);
    sw_ent* e = sw_find_locked(h);
    if (e) {
        if (e->state == 1) { LARGE_INTEGER f, c0, c1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c0);
            while (e->state == 1) SleepConditionVariableCS(&s_sw_cv, &s_sw_cs, INFINITE);
            QueryPerformanceCounter(&c1); s_sw_waits++; s_sw_wait_ms += (c1.QuadPart - c0.QuadPart) * 1000.0 / f.QuadPart; }
        if (e->buf) { *buf = e->buf; *sz = e->sz; s_sw_mem_hit++; r = 1; }
    }
    LeaveCriticalSection(&s_sw_cs); return r;
}
static void sw_drop(unsigned long long h)   /* memory entry failed verification: forget it, render thread re-reads the file */
{
    if (!s_sw_on) return; EnterCriticalSection(&s_sw_cs); sw_ent* e = sw_find_locked(h); if (e && e->state == 2) e->buf = NULL; LeaveCriticalSection(&s_sw_cs);
}
static DWORD WINAPI sw_thread(LPVOID u)
{
    (void)u; LARGE_INTEGER f, c0, c1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c0);
    char pat[700]; snprintf(pat, sizeof pat, "%s\\*.sfsc", s_sw_dir);
    WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA(pat, &fd); int nf = 0; unsigned long long bytes = 0;
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            unsigned long long h = strtoull(fd.cFileName, NULL, 16);
            EnterCriticalSection(&s_sw_cs);
            if (sw_find_locked(h)) { LeaveCriticalSection(&s_sw_cs); continue; }
            sw_ent* e = (sw_ent*)calloc(1, sizeof *e); e->h = h; e->state = 1;
            if (s_sw_n == s_sw_cap) { s_sw_cap = s_sw_cap ? s_sw_cap * 2 : 256; s_sw_e = (sw_ent**)realloc(s_sw_e, sizeof(sw_ent*) * (size_t)s_sw_cap); }
            s_sw_e[s_sw_n++] = e; LeaveCriticalSection(&s_sw_cs);
            char p[700]; snprintf(p, sizeof p, "%s\\%s", s_sw_dir, fd.cFileName); long sz = 0; unsigned char* b = sw_readfile(p, &sz);
            EnterCriticalSection(&s_sw_cs); e->buf = b; e->sz = sz; e->state = 2; WakeAllConditionVariable(&s_sw_cv); LeaveCriticalSection(&s_sw_cs);
            if (b) { nf++; bytes += (unsigned long long)sz; }
        } while (FindNextFileA(fh, &fd));
        FindClose(fh);
    }
    QueryPerformanceCounter(&c1);
    fprintf(stderr, "[sf-sw1813] warm-up thread done: %d cache files, %llu bytes in memory, %.1f ms (background)%c", nf, bytes, (c1.QuadPart - c0.QuadPart) * 1000.0 / f.QuadPart, 10);
    return 0;
}
static void sw_start(const char* dir)
{
    const char* off = getenv("SF_SHADERWARM_OFF"); if (off && atoi(off)) { fprintf(stderr, "[sf-sw1813] warm-up thread OFF%c", 10); return; }
    InitializeCriticalSection(&s_sw_cs); InitializeConditionVariable(&s_sw_cv); snprintf(s_sw_dir, sizeof s_sw_dir, "%s", dir); s_sw_on = 1;
    HANDLE t = CreateThread(NULL, 0, sw_thread, NULL, 0, NULL);
    if (t) { SetThreadPriority(t, THREAD_PRIORITY_LOWEST); CloseHandle(t); fprintf(stderr, "[sf-sw1813] warm-up thread started (lowest priority)%c", 10); }
    else { s_sw_on = 0; fprintf(stderr, "[sf-sw1813] warm-up thread start failed, 1812 behaviour%c", 10); }
}
static const char* sc_dir(void)
{
    static char d[600]; static int init = 0;
    if (!init) { init = 1; const char* off = getenv("SF_SHADERCACHE_OFF"); const char* e = getenv("SF_SHADERCACHE_DIR");
        if (off && atoi(off)) d[0] = 0; else { snprintf(d, sizeof d, "%s", (e && *e) ? e : "shadercache"); CreateDirectoryA(d, NULL); sw_start(d); }
        fprintf(stderr, "[sf-sc1812] shader cache %s%c", d[0] ? d : "OFF", 10); }
    return d;
}
static SRWLOCK s_sc_stat_lock = SRWLOCK_INIT;   /* [sf-async] the cache is also used by shader worker threads */
/* [sf-async] lookup_only = 1: return the cached bytecode, or E_FAIL with *code = NULL, and never compile. */
static HRESULT sf_sc_compile_ex(LPCVOID src, SIZE_T n, LPCSTR name, const D3D_SHADER_MACRO* defs, ID3DInclude* inc,
                                LPCSTR entry, LPCSTR target, UINT f1, UINT f2, ID3DBlob** code, ID3DBlob** err,
                                int lookup_only)
{
    const char* dir = sc_dir();
    if (!dir[0] || defs || inc || !src || !code) {
        if (lookup_only) { if (code) *code = NULL; if (err) *err = NULL; return E_FAIL; }
        return D3DCompile(src, n, name, defs, inc, entry, target, f1, f2, code, err);
    }
    double t0 = sc_now_ms();
    const char* nm = name ? name : ""; const char* en = entry ? entry : ""; const char* tg = target ? target : "";
    unsigned int fl[2] = { f1, f2 };
    unsigned long long h = 1469598103934665603ull;
    h = sc_fnv(h, src, n); h = sc_fnv(h, nm, strlen(nm) + 1); h = sc_fnv(h, en, strlen(en) + 1); h = sc_fnv(h, tg, strlen(tg) + 1); h = sc_fnv(h, fl, sizeof fl);
    char path[700]; snprintf(path, sizeof path, "%s\\%016llx.sfsc", dir, h);
    /* file: "SFSC1812" | u64 n | src | u32 len+name | u32 len+entry | u32 len+target | u32 f1 f2 | u64 blob | blob */
    unsigned char* buf = NULL; long sz = 0; int own = 0;
    int inmem = sw_get(h, &buf, &sz);                         /* [sf-sw1813] memory entry (waits only if that one is loading right now) */
    if (!inmem) { buf = sw_readfile(path, &sz); own = 1; }    /* not in memory: 1812 behaviour, read the file now */
    if (buf) {
        int ok = 0; ID3DBlob* blob = NULL;
        if (sz > 16 && !memcmp(buf, "SFSC1812", 8)) {
            size_t o = 8; unsigned long long sn; memcpy(&sn, buf + o, 8); o += 8;
            if (sn == n && o + n <= (size_t)sz && !memcmp(buf + o, src, n)) { o += n; ok = 1;
                const char* strs[3] = { nm, en, tg };
                for (int i = 0; i < 3 && ok; i++) { unsigned int L; if (o + 4 > (size_t)sz) { ok = 0; break; } memcpy(&L, buf + o, 4); o += 4;
                    if (L != strlen(strs[i]) || o + L > (size_t)sz || memcmp(buf + o, strs[i], L)) ok = 0; o += L; }
                unsigned int ff[2]; unsigned long long bl;
                if (ok && o + 16 <= (size_t)sz) { memcpy(ff, buf + o, 8); o += 8; memcpy(&bl, buf + o, 8); o += 8;
                    if (ff[0] != f1 || ff[1] != f2 || o + bl != (size_t)sz || !bl) ok = 0;
                    else if (SUCCEEDED(D3DCreateBlob((SIZE_T)bl, &blob)) && blob) memcpy(blob->lpVtbl->GetBufferPointer(blob), buf + o, (size_t)bl);
                    else ok = 0; } else ok = 0; } }
        if (own) free(buf);
        if (ok && blob) { *code = blob; if (err) *err = NULL; double d = sc_now_ms() - t0;
            AcquireSRWLockExclusive(&s_sc_stat_lock); s_sc_hit++; s_sc_hit_ms += d;
            const unsigned long long nh = s_sc_hit, nm2 = s_sc_miss; ReleaseSRWLockExclusive(&s_sc_stat_lock);
            if (nh <= 40 || (nh % 200) == 0) fprintf(stderr, "[sf-sc1812] hit %s %s %.2f ms (hits=%llu misses=%llu)%c", nm, tg, d, nh, nm2, 10);
            return S_OK; }
        if (blob) blob->lpVtbl->Release(blob);
        if (inmem) sw_drop(h);
    }
    if (lookup_only) { *code = NULL; if (err) *err = NULL; return E_FAIL; }   /* [sf-async] miss: a worker compiles it */
    HRESULT hr = D3DCompile(src, n, name, defs, inc, entry, target, f1, f2, code, err);
    double d = sc_now_ms() - t0;
    AcquireSRWLockExclusive(&s_sc_stat_lock); s_sc_miss++; s_sc_miss_ms += d;
    const unsigned long long nh = s_sc_hit, nm2 = s_sc_miss; ReleaseSRWLockExclusive(&s_sc_stat_lock);
    if (SUCCEEDED(hr) && *code) {
        char tmp[720]; snprintf(tmp, sizeof tmp, "%s.%lu.tmp", path, (unsigned long)GetCurrentThreadId());
        FILE* w = fopen(tmp, "wb");
        if (w) { unsigned long long sn = n, bl = (*code)->lpVtbl->GetBufferSize(*code); const char* strs[3] = { nm, en, tg };
            fwrite("SFSC1812", 1, 8, w); fwrite(&sn, 8, 1, w); fwrite(src, 1, n, w);
            for (int i = 0; i < 3; i++) { unsigned int L = (unsigned int)strlen(strs[i]); fwrite(&L, 4, 1, w); fwrite(strs[i], 1, L, w); }
            fwrite(fl, 4, 2, w); fwrite(&bl, 8, 1, w); fwrite((*code)->lpVtbl->GetBufferPointer(*code), 1, (size_t)bl, w);
            int bad = ferror(w); fclose(w);
            if (bad || !MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp); }
    }
    fprintf(stderr, "[sf-sc1812] miss %s %s compiled in %.1f ms (hits=%llu misses=%llu)%c", nm, tg, d, nh, nm2, 10);
    return hr;
}
static HRESULT WINAPI sf_sc_D3DCompile(LPCVOID src, SIZE_T n, LPCSTR name, const D3D_SHADER_MACRO* defs, ID3DInclude* inc,
                                       LPCSTR entry, LPCSTR target, UINT f1, UINT f2, ID3DBlob** code, ID3DBlob** err)
{
    return sf_sc_compile_ex(src, n, name, defs, inc, entry, target, f1, f2, code, err, 0);
}
#define D3DCompile sf_sc_D3DCompile

/* ===== [sf-async] asynchronous guest fragment shader + pipeline compilation (2026-12-02) =====
 * Before: a guest fragment program seen for the first time was compiled (D3DCompile) and turned into a pipeline
 * (CreateGraphicsPipelineState) on the render thread, inside the frame. With a cold cache ([sf-sc1812] bytecode,
 * [sf-psolib] pipeline library) every new program stalled the frame for tens to hundreds of milliseconds.
 * Now: the render thread still translates the program (RSX ucode -> HLSL, cheap) and still takes the synchronous
 * path when both disk caches already hold it (a cache hit costs about a millisecond). Anything else becomes a job
 * for a small pool of worker threads. The draw waits at most what is left of a small per-frame budget and is
 * otherwise skipped (or drawn with the fallback pixel shader) until its pipeline is ready, normally a frame or two.
 * Thread safety: ID3D12Device creation methods are free-threaded; D3DCompile is thread-safe; the bytecode cache
 * writes through per-thread temporary files and keeps its counters under a lock; sf_pso_library serialises access
 * to its library. A job owns copies of everything it reads (HLSL text, VS/PS bytecode, input layout) and holds
 * references on the device and the root signature, so cache eviction or backend shutdown on the render thread
 * never frees anything a worker still uses. Only the render thread touches the pipeline cache (s_d3d.vp_fp);
 * workers only touch their own job.
 * Environment: PS3_ASYNC_SHADERS=0 = old synchronous behaviour (default on);
 *   PS3_ASYNC_SHADERS_THREADS=<1..8> worker threads (default logical CPUs / 8, clamped to 1..3);
 *   PS3_ASYNC_SHADERS_WAIT_MS=<0..100> milliseconds per frame the render thread may wait for pending pipelines
 *   (default 3); PS3_ASYNC_SHADERS_FALLBACK=1 draws pending draws with the fallback pixel shader instead of
 *   skipping them. */
typedef struct sf_as_job {
    struct sf_as_job* next;
    volatile LONG state;                     /* SF_AS_QUEUED / SF_AS_RUNNING / SF_AS_READY / SF_AS_FAILED */
    volatile LONG refs;                      /* one for the worker queue, one for the cache entry */
    ID3D12Device* dev;                       /* AddRef'd */
    ID3D12RootSignature* rs;                 /* AddRef'd */
    char* hlsl; SIZE_T hlsl_len;             /* NULL when the pixel shader bytecode was already cached */
    void* vs_code; void* ps_code;
    D3D12_INPUT_ELEMENT_DESC il[16];
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd;   /* its pointers point into this job */
    char lib_path[700];
    ID3D12PipelineState* pso;                /* the result; owned by the job until the cache entry takes it */
    unsigned fp_addr;
    double t_submit;
} sf_as_job;
enum { SF_AS_QUEUED = 0, SF_AS_RUNNING = 1, SF_AS_READY = 2, SF_AS_FAILED = 3 };
static int s_as_on = -1, s_as_threads = 0, s_as_fallback = 0;
static double s_as_wait_cfg_ms = 3.0, s_as_wait_left_ms = 3.0;
static CRITICAL_SECTION s_as_cs; static CONDITION_VARIABLE s_as_work_cv;
static sf_as_job* s_as_head = NULL; static sf_as_job* s_as_tail = NULL;
static volatile LONG s_as_inflight = 0;
static volatile LONG s_as_ready_n = 0, s_as_failed_n = 0;
static unsigned long long s_as_submitted = 0, s_as_skipped = 0, s_as_waits = 0, s_as_sync_hits = 0;
static unsigned long long s_as_frames = 0, s_as_last_report = 0;
static int s_as_last_pending = 0;            /* set by vp_get_fp_pso_impl: its NULL means "still compiling" */

static LONG sf_as_state(sf_as_job* j) { return InterlockedCompareExchange(&j->state, 0, 0); }

static void sf_as_unref(sf_as_job* j)
{
    if (InterlockedDecrement(&j->refs) != 0) return;
    if (j->pso) j->pso->lpVtbl->Release(j->pso);
    if (j->rs) j->rs->lpVtbl->Release(j->rs);
    if (j->dev) j->dev->lpVtbl->Release(j->dev);
    free(j->hlsl); free(j->vs_code); free(j->ps_code); free(j);
}

static DWORD WINAPI sf_as_worker(LPVOID arg)
{
    (void)arg;
    for (;;) {
        EnterCriticalSection(&s_as_cs);
        while (!s_as_head) SleepConditionVariableCS(&s_as_work_cv, &s_as_cs, INFINITE);
        sf_as_job* j = s_as_head;
        s_as_head = j->next; if (!s_as_head) s_as_tail = NULL;
        j->next = NULL;
        LeaveCriticalSection(&s_as_cs);
        InterlockedExchange(&j->state, SF_AS_RUNNING);

        HRESULT hr = S_OK; ID3DBlob* pb = NULL; ID3DBlob* err = NULL;
        const double t0 = sc_now_ms();
        if (!j->ps_code) {   /* same name/entry/target/flags as the synchronous path: same [sf-sc1812] cache file */
            hr = sf_sc_compile_ex(j->hlsl, j->hlsl_len, "guest_fp", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &err, 0);
            if (FAILED(hr) || !pb) {
                static volatile LONG nfail = 0;
                if (InterlockedIncrement(&nfail) <= 16)
                    fprintf(stderr, "[sf-async] PS compile FAIL (fp=0x%08X): %s%c", j->fp_addr,
                            err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?", 10);
                if (SUCCEEDED(hr)) hr = E_FAIL;
            } else {
                j->pd.PS.pShaderBytecode = pb->lpVtbl->GetBufferPointer(pb);
                j->pd.PS.BytecodeLength  = pb->lpVtbl->GetBufferSize(pb);
            }
        }
        const double t1 = sc_now_ms();
        ID3D12PipelineState* pso = NULL;
        if (SUCCEEDED(hr)) {
            hr = sfpso_create(j->dev, j->lib_path[0] ? j->lib_path : NULL, &j->pd, &pso, NULL);
            if (FAILED(hr) || !pso) {
                static volatile LONG nfail2 = 0;
                if (InterlockedIncrement(&nfail2) <= 16)
                    fprintf(stderr, "[sf-async] PSO FAIL (fp=0x%08X, 0x%08lX)%c", j->fp_addr, (unsigned long)hr, 10);
                if (pso) pso->lpVtbl->Release(pso);
                pso = NULL;
                if (SUCCEEDED(hr)) hr = E_FAIL;
            }
        }
        const double t2 = sc_now_ms();
        if (err) err->lpVtbl->Release(err);
        if (pb) { pb->lpVtbl->Release(pb); j->pd.PS.pShaderBytecode = NULL; j->pd.PS.BytecodeLength = 0; }
        j->pso = pso;                                         /* published by the interlocked state store below */
        InterlockedExchange(&j->state, SUCCEEDED(hr) ? SF_AS_READY : SF_AS_FAILED);
        const LONG nr = SUCCEEDED(hr) ? InterlockedIncrement(&s_as_ready_n) : s_as_ready_n;
        if (FAILED(hr)) InterlockedIncrement(&s_as_failed_n);
        InterlockedDecrement(&s_as_inflight);
        if (SUCCEEDED(hr) && (nr <= 24 || (nr % 100) == 0))
            fprintf(stderr, "[sf-async] fp=0x%08X pipeline ready %.1f ms after submit (shader %.1f ms%s, pipeline %.1f ms; ready %ld)%c",
                    j->fp_addr, t2 - j->t_submit, t1 - t0, j->hlsl ? "" : " cached", t2 - t1, (long)nr, 10);
        sf_as_unref(j);
    }
}

/* Render thread only. Starts the worker pool on first use. */
static int sf_as_enabled(void)
{
    if (s_as_on >= 0) return s_as_on;
    const char* e = getenv("PS3_ASYNC_SHADERS");
    s_as_on = (e && e[0] == '0') ? 0 : 1;
    if (!s_as_on) {
        fprintf(stderr, "[sf-async] OFF (PS3_ASYNC_SHADERS=0): shaders and pipelines compile on the render thread%c", 10);
        return 0;
    }
    SYSTEM_INFO si; GetSystemInfo(&si);
    int n = (int)si.dwNumberOfProcessors / 8; if (n < 1) n = 1; if (n > 3) n = 3;
    e = getenv("PS3_ASYNC_SHADERS_THREADS");
    if (e && atoi(e) > 0) { n = atoi(e); if (n > 8) n = 8; }
    e = getenv("PS3_ASYNC_SHADERS_WAIT_MS");
    if (e && *e) { const double w = atof(e); s_as_wait_cfg_ms = w < 0.0 ? 0.0 : (w > 100.0 ? 100.0 : w); }
    s_as_wait_left_ms = s_as_wait_cfg_ms;
    e = getenv("PS3_ASYNC_SHADERS_FALLBACK"); s_as_fallback = (e && atoi(e)) ? 1 : 0;
    (void)sc_dir();   /* initialise the bytecode cache directory here, never first on a worker */
    InitializeCriticalSection(&s_as_cs); InitializeConditionVariable(&s_as_work_cv);
    for (int i = 0; i < n; i++) {
        HANDLE t = CreateThread(NULL, 0, sf_as_worker, NULL, 0, NULL);
        if (!t) break;
        SetThreadPriority(t, THREAD_PRIORITY_BELOW_NORMAL);
        CloseHandle(t); s_as_threads++;
    }
    if (!s_as_threads) {
        s_as_on = 0;
        fprintf(stderr, "[sf-async] no worker thread could be started: OFF (synchronous compilation)%c", 10);
        return 0;
    }
    fprintf(stderr, "[sf-async] ON: %d shader worker thread(s), render thread waits at most %.1f ms per frame, "
                    "pending draws are %s (PS3_ASYNC_SHADERS=0 = synchronous)%c",
            s_as_threads, s_as_wait_cfg_ms, s_as_fallback ? "drawn with the fallback pixel shader" : "skipped", 10);
    return 1;
}

/* Render thread only. pd must be complete except for PS when ps_blob is NULL (then hlsl is compiled by the
 * worker). Returns the job (two references: queue + caller) or NULL when out of memory. */
static sf_as_job* sf_as_submit(ID3D12Device* dev, const char* lib_path, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                               const char* hlsl, ID3DBlob* ps_blob, unsigned fp_addr)
{
    if (!dev || pd->InputLayout.NumElements > 16) return NULL;
    sf_as_job* j = (sf_as_job*)calloc(1, sizeof *j);
    if (!j) return NULL;
    j->pd = *pd;
    const SIZE_T vl = pd->VS.BytecodeLength;
    if (vl) {
        j->vs_code = malloc(vl);
        if (!j->vs_code) { free(j); return NULL; }
        memcpy(j->vs_code, pd->VS.pShaderBytecode, vl);
    }
    j->pd.VS.pShaderBytecode = j->vs_code;
    if (ps_blob) {
        const SIZE_T pl = ps_blob->lpVtbl->GetBufferSize(ps_blob);
        j->ps_code = malloc(pl ? pl : 1u);
        if (!j->ps_code) { free(j->vs_code); free(j); return NULL; }
        memcpy(j->ps_code, ps_blob->lpVtbl->GetBufferPointer(ps_blob), pl);
        j->pd.PS.pShaderBytecode = j->ps_code; j->pd.PS.BytecodeLength = pl;
    } else {
        j->hlsl_len = strlen(hlsl);
        j->hlsl = (char*)malloc(j->hlsl_len + 1u);
        if (!j->hlsl) { free(j->vs_code); free(j); return NULL; }
        memcpy(j->hlsl, hlsl, j->hlsl_len + 1u);
        j->pd.PS.pShaderBytecode = NULL; j->pd.PS.BytecodeLength = 0;
    }
    const UINT ne = pd->InputLayout.NumElements;
    if (ne) memcpy(j->il, pd->InputLayout.pInputElementDescs, sizeof(D3D12_INPUT_ELEMENT_DESC) * ne);
    j->pd.InputLayout.pInputElementDescs = ne ? j->il : NULL;   /* semantic names are string literals */
    j->pd.CachedPSO.pCachedBlob = NULL; j->pd.CachedPSO.CachedBlobSizeInBytes = 0;
    j->dev = dev; dev->lpVtbl->AddRef(dev);
    j->rs = pd->pRootSignature; if (j->rs) j->rs->lpVtbl->AddRef(j->rs);
    j->pd.pRootSignature = j->rs;
    snprintf(j->lib_path, sizeof j->lib_path, "%s", lib_path ? lib_path : "");
    j->fp_addr = fp_addr;
    j->state = SF_AS_QUEUED;
    j->refs = 2;
    j->t_submit = sc_now_ms();
    InterlockedIncrement(&s_as_inflight);
    EnterCriticalSection(&s_as_cs);
    if (s_as_tail) s_as_tail->next = j; else s_as_head = j;
    s_as_tail = j;
    WakeConditionVariable(&s_as_work_cv);
    LeaveCriticalSection(&s_as_cs);
    s_as_submitted++;
    return j;
}

/* Render thread only: wait (spinning, precise to the microsecond) until the job is final or this frame's budget is
 * used up. A timed sleep is not used because the default Windows timer would overshoot by up to ~15 ms. */
static LONG sf_as_wait(sf_as_job* j)
{
    LONG st = sf_as_state(j);
    if (st >= SF_AS_READY || s_as_wait_left_ms <= 0.0) return st;
    const double t0 = sc_now_ms();
    for (;;) {
        st = sf_as_state(j);
        if (st >= SF_AS_READY) break;
        if (sc_now_ms() - t0 >= s_as_wait_left_ms) break;
        for (int k = 0; k < 64; k++) YieldProcessor();
        SwitchToThread();
    }
    s_as_wait_left_ms -= sc_now_ms() - t0;
    if (s_as_wait_left_ms < 0.0) s_as_wait_left_ms = 0.0;
    s_as_waits++;
    return st;
}

/* Once per frame (sf_draw_gate_frame): refill the wait budget and report progress now and then. */
static void sf_as_frame(void)
{
    if (s_as_on != 1) return;
    s_as_wait_left_ms = s_as_wait_cfg_ms;
    s_as_frames++;
    if (s_as_frames - s_as_last_report >= 600 && s_as_submitted) {
        s_as_last_report = s_as_frames;
        static unsigned long long last_sub = ~0ull, last_skip = ~0ull;
        if (last_sub != s_as_submitted || last_skip != s_as_skipped) {
            last_sub = s_as_submitted; last_skip = s_as_skipped;
            fprintf(stderr, "[sf-async] jobs submitted %llu, ready %ld, failed %ld, in flight %ld; synchronous cache hits %llu; "
                            "draws skipped while pending %llu; budget waits %llu%c",
                    s_as_submitted, (long)s_as_ready_n, (long)s_as_failed_n, (long)s_as_inflight,
                    s_as_sync_hits, s_as_skipped, s_as_waits, 10);
        }
    }
}

/* ---------------------------------------------------------------------------
 * Constants
 * -----------------------------------------------------------------------*/

#define FRAME_COUNT         2   /* double buffering */
#define MAX_VERTICES    393216  /* per-frame vertex buffer (dbgfont submits
                                 * ~7.5k verts/frame; leave generous headroom) */
#define VP_MAX_INDICES  (1u << 22)  /* per-frame index buffer of indexed VP draws, x2 parity; [sf-maxdraws] was 1<<21 */
#define MAX_DRAWS         4096  /* [sf-maxdraws] was 2048: a Strikeforce crowd frame is ~2,630 draws. per-frame draw records. Sized from the
                                 * measured worst case (~1841, FRAME_BUDGET);
                                 * the per-draw constant buffer is
                                 * VP_CB_STRIDE * MAX_DRAWS * 2 bytes, so 16384
                                 * asked for a 264 MB upload allocation. */
/* Per-draw VP constant-buffer slot: vp_c[512] + posscale + posoffset
 * (514 vec4 = 8224 B) rounded up to D3D12's 256-byte CBV alignment.
 * Constants are snapshotted at RECORD time -- wave's passes each set their
 * own texScale/offset uniforms, so one per-frame snapshot ran every pass
 * with the LAST pass's constants. */
#define VP_CB_STRIDE      8448
/* b1 per-draw FP slot: rsx_texscale[4] + rsx_alphatest + fp_k[64]
 * = 69 float4 = 1104 B, rounded to D3D12's 256-byte CBV alignment. */
#define VP_FPCB_STRIDE    1280
#define VERTEX_STRIDE       36  /* bytes per host vertex: pos3 + col4 + uv2 */

typedef struct {
    u32 vb_byte_offset; /* offset into vb_mapped where this draw's verts live */
    u32 vertex_count;
    u32 topology;       /* rsx_topology (NOT a D3D value; see topo_to_d3d) */
    int textured;       /* 1 = sample the bound font/atlas texture (dbgfont) */
    int is_vp;          /* 1 = real VP path: vb_byte_offset indexes vp_vb (float4) */
    /* VP path per-draw shader/texture state, captured at draw_arrays time. */
    u32 fp_addr;        /* SET_SHADER_PROGRAM value (guest FP ucode location)   */
    u32 fp_ctrl;        /* SET_SHADER_CONTROL export bits at draw time (FP_CTRL_BITS) */
    u32 alpha_ctl;      /* alpha test: enable<<16 | (func&0xFF)<<8 | ref */
    u32 begin_epoch;    /* SET_BEGIN_END generation, for batch concatenation */
    u32 cull;           /* packed face culling: bit0 enable, bit1 cull FRONT
                         * (else BACK), bit2 front face is CCW. RSX culls back
                         * faces on most solid geometry; rendering everything
                         * double-sided lets a shell's interior faces show
                         * through and shade unlit (black). */
    u64 zs_key;         /* packed guest depth/stencil state (rsx_zs_key), PSO key */
    u32 stencil_ref;    /* guest stencil reference at draw time (dynamic state) */
    u32 cmask;          /* D3D write mask from SET_COLOR_MASK at draw time
                         * (wave's sim passes write single lanes of the height
                         * maps; ignoring the mask stomped persistent state) */
    /* Per-unit textures (t0-t3): decompiled FPs sample up to 4 units
     * (demosaic's interpolation passes read 3). Captured at draw time. */
    struct {
        u32 off;        /* resolved vm offset (guest upload source), 0 = none */
        u32 raw;        /* raw RSX offset (offscreen-RT matching) */
        u32 w, h, fmt;  /* dims + RSX base format */
        u32 ctrl1;      /* NV4097 TEXTURE_CONTROL1: component remap crossbar */
        u32 mips;       /* SET_TEXTURE_FORMAT bits 16..31: mipmap level count.
                         * Cube faces sit one whole mip pyramid apart, so this
                         * is what sets the face stride. */
        u32 pitch;      /* SET_TEXTURE_CONTROL3 bits 0..19: row pitch for linear textures */
        int cube;       /* SET_TEXTURE_FORMAT bit 2: a cube texture. Sampled
                         * with a 3-component direction, not a 2D uv -- treating
                         * one as 2D is what makes an environment-mapped chrome
                         * surface come out with black patches and banding. */
        int set;
        u32 addr, filter, ctrl0, border;   /* TEXTURE_ADDRESS/FILTER/CONTROL0/BORDER_COLOR */
    } tex[16];
    int tex_rt[16];     /* pre-pass: OffRT index sampled by unit, -1 = none */
    int tex_ds[16];     /* pre-pass: OffDS read through unit u (its colour copy is tex_rt), -1 = none */
    /* Depth-comparison (shadow) units, filled by the pre-pass from each unit's
     * format/ADDRESS zfunc/FILTER/CONTROL0 (dr_shadow_units). A unit in
     * shadow_mask samples the depth surface itself (R24 view) and the FP is
     * decompiled with the comparison helper; every other unit is unchanged. */
    u32 shadow_mask;
    rsx_fp_shadow_desc shadow[16];
    int tex_slot;       /* legacy single-slot path (atlas); -1 = none */
    int vs_idx;         /* VPVSEntry slot for this draw's vertex program (-1 = primary) */
    int blend;          /* guest blend enable at draw time */
    u32 blend_key;      /* packed guest blend state (factors+equation), PSO key */
    /* Render-to-texture: which colour surface this op targets. 0 = a display
     * buffer (the swap-chain backbuffer); else the resolved vm offset of an
     * offscreen surface (demosaic chains its effect passes through local-
     * memory buffers and composites from them). */
    u32 rt_off;
    /* Which per-draw constant slot this record's constants were written to.
     * vp_record_cb writes them keyed by the RECORD index, so any pass that
     * reorders or compacts s_d3d.draws (DRAW_KEEP_TEX, DRAW_LAST_TEX,
     * DRAW_LIMIT) would otherwise make every surviving draw read some other
     * object's MVP -- silently transforming it somewhere else entirely. */
    u32 cb_slot;
    u32 rt_mrt[3];      /* colour targets B,C,D (MRT1/2/3), 0 = none. Deferred
                         * shading G-buffers write 3-4 targets in one pass. */
    u32 rt_w, rt_h;     /* surface clip dims at record time (offscreen RT size) */
    u32 rt_fmt;         /* RSX surface colour format (SET_SURFACE_FORMAT [4:0]) */
    u32 zeta_off;       /* depth surface (SET_SURFACE_ZETA_OFFSET) when the surface has one */
    int no_color;       /* colour target NONE with a depth surface: a depth-only pass */
    int has_zeta;       /* the surface has a depth buffer (its offset may be 0) */
    /* Guest viewport rect at draw time (target pixels). Sub-viewport layouts
     * (wave's debug tiles) position quads with this, not with constants --
     * forcing full-target viewports drew every tile window-sized. */
    u32 vp_x, vp_y, vp_w, vp_h;
    /* Ordered clear op (offscreen surfaces only; display clears stay the
     * frame-start backbuffer clear). is_clear records also set is_vp so the
     * legacy replay pass skips them. */
    int   is_clear;
    float cc[4];
    u32   clear_mask;   /* CLEAR_SURFACE bits: 0x01 depth, 0x02 stencil, 0xF0 colour */
    float clear_z;
    u8    clear_s;
    /* Indexed VP draw (upload_tris_vp_ix): ib_first/index_count are u32
     * indices into vp_ib, relative to the vertex at vb_byte_offset. */
    int   indexed;
    u32   ib_first, index_count;
    /* [sf-fix1797] is_clear == 2: an in-order GPU copy (NV3089 1:1 blit out of the display
     * surface) into the off_rt at rt_off. Read only for such records (memset on creation). */
    u32   cp_sx, cp_sy, cp_dx, cp_dy, cp_w, cp_h;
    /* [sf-1803] guest scissor (0x08C0/0x08C4), depth clip range (0x0394/0x0398), window offset
     * (0x02B8), SHADER_WINDOW (0x1D88) and the TEX_COORD_CONTROL 2D bits, at draw time. */
    u32   sc_x, sc_y, sc_w, sc_h;
    float cmin, cmax;
    u32   winofs, shwin, texcc2d;
    u32   fpk1803;      /* extra FP pipeline key: texcc 2D bits + WPOS window convention */
} D3D12DrawRecord;
/* An indexed run (upload_tris_vp_ix) may take the next batch; cleared with the records. */
static int s_ix_run_valid;

/* [saud-vtxpack] T-121: compact vertex records for indexed-triangle runs (see the T-121 patch header).
 * SAUD_VTXPACK_OFF=1 or SAUD_T121_OFF=1 = the single-slot 256-byte layout for every record. */
static int saud_vtxpack_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_VTXPACK_OFF");
        const char* t = getenv("SAUD_T121_OFF");
        v = ((e && atoi(e)) || (t && atoi(t))) ? 0 : 1;
        if (getenv("RSX_CAP") || getenv("VP_TESTTRI")) v = 0;   /* these read vp_vb as 256-byte records */
        fprintf(stderr, "[saud-vtxpack] compact indexed-triangle vertex records (per-slot input layout) %s%c",
                v ? "ON" : "OFF (SAUD_VTXPACK_OFF=1 / SAUD_T121_OFF=1 or RSX_CAP / VP_TESTTRI)", 10);
    }
    return v;
}
/* One entry per draw record of the current batch; valid only when gen/vbo/ibf all match the record. */
typedef struct { u32 gen, vbo, ibf, stride, cofs; u32 mask; } SaudPkRec;
static SaudPkRec s_pk_rec[MAX_DRAWS];
static u32 s_pk_gen = 1;
/* The current indexed run: packed or not, its record size, template offset, first vertex byte, slot mask. */
static int s_pk_run;
static u32 s_pk_stride, s_pk_cofs, s_pk_vofs, s_pk_mask;
static float s_pk_tmpl[16][4];
static unsigned long long s_pk_vtx, s_pk_runs, s_pk_bytes;   /* packed vertices, runs, bytes written (log) */
static inline u32 saud_pk_align256(u32 x) { return (x + 255u) & ~255u; }

/* Offscreen render target (render-to-texture). Persistent across frames --
 * pass N's output is sampled by pass N+1 and possibly by later frames. */
typedef struct {
    ID3D12Resource*       res;
    ID3D12Resource*       up;          /* init-upload staging (kept alive) */
    u32                   off, w, h;   /* raw RSX offset + dims */
    u32                   dxgi;        /* DXGI_FORMAT of the resource */
    D3D12_RESOURCE_STATES st;          /* tracked resource state */
    int                   used;        /* referenced this frame */
    unsigned long long    seq;         /* [saud-rtalias] last time this slot was created or drawn into */
} OffRT;
#define MAX_OFF_RTS  128 /* titles with bloom pyramids and cubemap RTT passes allocate 20+ surfaces */

/* Depth surface, one per guest zeta offset. The pass chain keeps several
 * (God of War HD: the scene's 2x-AA depth at 0x17F0000 and the resolved depth
 * at 0x2240000) and reads one back as a texture, so they cannot share the one
 * depth buffer that is reset whenever a pass changes targets. */
typedef struct {
    ID3D12Resource*       res;         /* R24G8_TYPELESS: a D24S8 DSV and two SRVs */
    u32                   off, w, h;
    D3D12_RESOURCE_STATES st;
    int                   cleared;     /* initialised to 1.0/0 on first use */
    u32                   gen;         /* bumped by every draw or clear that writes it */
    u32                   conv_gen;    /* gen its colour copy was made from */
    u64                   last_frame;  /* frame_count of the last pass that bound it */
    u32                   zfmt;        /* [saud-dbalias] guest depth format (SET_SURFACE_FORMAT [7:5]) */
    unsigned long long    seq;         /* [saud-dbalias] last time this slot was created or bound */
} OffDS;
/* [saud-dbalias] 16 slots (SRV heap 135..166, below DRAW_SRV_BASE 256); the old path still uses 6. */
#define MAX_OFF_DS   16
#define OLD_OFF_DS_POOL 6
#define RT_SRV_BASE  5   /* SRV heap slots 5..132 hold offscreen-RT SRVs */
#define DS_SRV_BASE  135 /* SRV heap slots 135..166 hold depth + stencil SRVs (2 per OffDS) */
/* Per-draw SRV windows: each VP draw gets 16 consecutive descriptors (t0-t15)
 * so multi-unit fragment programs see all their textures. */
#define DRAW_SRV_BASE 256
#define DRAW_SRV_STRIDE 16
#define SRV_HEAP_SIZE (DRAW_SRV_BASE + MAX_DRAWS * DRAW_SRV_STRIDE)

/* Per-frame VP texture slot: a guest texture uploaded for this frame's VP
 * draws (re-uploaded every frame -- gcm/cube's plasma animates in guest
 * memory). Each draw that samples it writes its own SRV into its window at
 * DRAW_SRV_BASE. */
typedef struct {
    ID3D12Resource* res;
    ID3D12Resource* up;
    u32 off, w, h, fmt; /* current contents (resource reused when dims match) */
    u32 pitch;
    u32 csum;           /* sparse checksum of the source bytes last uploaded */
    int cube;           /* resource is a 6-face cube, sampled as TextureCube */
    u32 key;            /* the ORIGINAL bound offset -- the cache lookup key.
                         * off is the RESOLVED source after TEX_OFF_BIAS/TEX_REMAP
                         * shift it, so keying on off never matches the raw offset
                         * a later draw arrives with, and every draw re-uploads. */
    int used;           /* referenced this frame */
    u32 last_frame;     /* frame_count when last referenced: the slot least
                         * recently used is the one given to a new texture */
} VPTexSlot;
/* Distinct textures uploadable per frame. */
#define VP_TEX_SLOTS 1024   /* [saud-texslots] T-116: was 256; SAUD_TEXCACHE_OFF=1 uses only the first 256 */
/* Guest texture uploads are staged in one persistently mapped upload buffer,
 * a part per frame in flight, reset when that frame's command allocator is
 * (the GPU has finished its copies by then). A committed upload buffer per
 * texture cost about two thirds of a texture burst in God of War HD: 50 new
 * textures in one report interval spent 41 ms creating their upload buffers.
 * A texture that does not fit in what is left of the part uses its own buffer,
 * as before. */
#define TEX_RING_PART (32u << 20)

/* Decompiled-VS cache: one entry per distinct vertex-program ucode seen at
 * draw time (hashed). Apps switch VPs between draws (gcm/cube: its MVP cube VP
 * vs dbgfont-gcm's text VP); compiling only the first left later draws
 * transformed by the wrong program (text offscreen). */
typedef struct {
    u32 hash;               /* FNV-1a of the ucode */
    ID3DBlob* vs;
    int uses_c03;
} VPVSEntry;
#define VP_VS_CACHE 512 /* wave uses 5+ distinct VPs; at 4 the cache
                         * thrashed every frame and eviction shifted slots
                         * under recorded vs_idx values -- the display mesh
                         * drew with the WRONG vertex program (sub-rect +
                         * edge slivers instead of fullscreen). A fight in
                         * SoulCalibur II HD uses more than 16. */

/* Compiled guest-FP pipeline cache: decompiled VS (by cache slot) + decompiled
 * PS (fragment ucode at fp_addr). */
typedef struct {
    u32 fp_addr;
    int vs_idx;             /* VPVSEntry slot this PSO's VS came from */
    u32 vs_hash;            /* validates the slot hasn't been evicted */
    u32 gen;
    u32 blend;              /* packed guest blend key (enable+factors+eq, PSO key) */
    int nrt;                /* bound colour target count (PSO key)       */
    u32 rtfmt;              /* DXGI format of the colour targets (PSO key) */
    u32 ctrl;               /* SHADER_CONTROL export bits (PSO key)       */
    u32 ucode_hash;         /* FNV-1a of the FP ucode: apps re-patch inline
                             * constants per frame (wave's stamp position/
                             * amplitude) -- address-only keying served the
                             * stale compile forever. */
    u32 cmask;              /* colour write mask (PSO key) */
    u32 cull;               /* packed face culling (PSO key) */
    u32 cube_mask;          /* which units are cube textures (PSO key): the HLSL
                             * declares those samplers as TextureCube, so a cube
                             * and a 2D variant of the same program are different
                             * pipelines and must not share a cache entry. */
    u32 unnorm_mask;        /* unnormalized textures mask (PSO key) */
    u32 unnorm_dim[16][3];  /* unnormalized dimensions for scaling */
    u64 zs;                 /* depth/stencil state, rsx_zs_key (PSO key) */
    u32 shadow_mask;        /* depth-comparison units (PSO key) */
    rsx_fp_shadow_desc shadow[16];  /* their compare func/filter (PSO key) */
    u32 k1803;              /* [sf-1803] texcc 2D bits + WPOS convention (PSO key) */
    struct sf_as_job* as_job;   /* [sf-async] non-NULL while a worker builds this entry's pipeline (pso is NULL) */
    ID3D12PipelineState* pso;
} VPFPEntry;
/* Guest-FP PSO cache. 16 entries thrashed badly: this title needs far more
 * distinct (fp, vs, blend, rt, cmask, ucode-hash) combinations than that in a
 * single frame, so the FIFO evicted entries that were needed again immediately
 * and ~17 shaders were recompiled EVERY frame -- about half the frame's CPU
 * time. Entries are small (a PSO pointer plus key fields). */
#define VP_FP_CACHE 2048

/* ---------------------------------------------------------------------------
 * Internal state
 * -----------------------------------------------------------------------*/

typedef struct {
    /* Window */
    HWND hwnd;
    u32  width;
    u32  height;
    int  window_closed;

    /* D3D12 core */
    ID3D12Device*              device;
    ID3D12CommandQueue*        cmd_queue;
    IDXGISwapChain3*           swap_chain;
    int                        tearing;     /* D3D12_VSYNC=0 and the swap chain allows tearing */
    ID3D12DescriptorHeap*      rtv_heap;
    u32                        rtv_descriptor_size;
    ID3D12Resource*            render_targets[FRAME_COUNT];
    ID3D12CommandAllocator*    cmd_allocators[FRAME_COUNT];
    ID3D12GraphicsCommandList* cmd_list;

    /* Synchronization */
    ID3D12Fence* fence;
    HANDLE       fence_event;
    u64          fence_values[FRAME_COUNT];
    u32          frame_index;
    u32          present_buffer_id;   /* buffer the current flip names (for
                                       * the CPU-blit scanout fallback) */

    /* Pipeline */
    ID3D12RootSignature*  root_signature;
    ID3D12PipelineState*  pipeline_state;         /* triangle class — default */
    ID3D12PipelineState*  pipeline_state_lines;   /* line class */
    ID3D12PipelineState*  pipeline_state_points;  /* point class */

    /* Depth/stencil */
    ID3D12DescriptorHeap* dsv_heap;
    ID3D12Resource*       depth_buffer;

    /* Dynamic vertex buffer (upload heap) */
    ID3D12Resource*       vertex_buffer;
    D3D12_VERTEX_BUFFER_VIEW vb_view;
    void*                 vb_mapped;      /* persistently mapped */
    u32                   vb_offset;      /* current write position */

    int                   pipeline_ready; /* 1 if root sig + PSO created */

    /* Debug: copy the presented backbuffer to disk as BMP for the first N
     * frames (enabled by env CELLMARK_DUMP). Lets us verify what actually
     * rendered without racing the window/process lifetime. */
    ID3D12Resource*       readback_buf;
    u32                   readback_pitch;
    int                   dump_frames_left;
    int                   dump_skip_left;   /* CELLMARK_DUMP_SKIP: presents to ignore first */

    /* Textured pipeline (dbgfont / 2D atlas quads). The font atlas is an 8-bit
     * coverage texture uploaded as R8_UNORM and sampled in the pixel shader. */
    ID3D12PipelineState*  pipeline_state_tex;   /* triangle + texture + blend */
    ID3D12DescriptorHeap* srv_heap;             /* shader-visible, 1 SRV slot  */
    ID3D12Resource*       tex_resource;         /* current atlas texture       */
    ID3D12Resource*       tex_upload;           /* staging buffer for uploads  */
    u32                   tex_w, tex_h;         /* dims of tex_resource         */
    int                   tex_ready;            /* 1 once an atlas is uploaded  */
    u32                   tex_src_offset;       /* guest RSX offset of atlas    */
    int                   tex_bound;            /* a texture is bound for draws */
    int                   tex_dirty;            /* re-upload needed this frame  */

    /* Real RSX vertex-program path: the captured VP is decompiled to HLSL and
     * used as the vertex shader, fed the raw float4 attrib0 + the vp_c[]
     * constant bank. This produces exact position + texcoord (vs. the frac
     * approximation). Used for the 2D/dbgfont quad draws. */
    ID3D12RootSignature*  vp_root_sig;          /* CBV(b0) + SRV table + sampler */
    ID3D12PipelineState*  pipeline_state_vp;    /* decompiled VS + atlas PS      */
    ID3D12PipelineState*  pipeline_state_vp_color; /* decompiled VS + colour PS (untextured 3D) */
    ID3D12Resource*       vp_vb;                /* raw float4 attrib0, per-frame */
    void*                 vp_vb_mapped;
    u32                   vp_vb_offset;
    ID3D12Resource*       vp_ib;                /* u32 indices of indexed VP draws, per-frame */
    void*                 vp_ib_mapped;
    u32                   vp_ib_offset;         /* in indices */
    ID3D12Resource*       vp_cb;                /* per-draw VP constant slots    */
    void*                 vp_cb_mapped;
    ID3D12Resource*       vp_fpcb;              /* per-draw FP texscale (b1)     */
    void*                 vp_fpcb_mapped;
    int                   vp_ready;             /* VS+PSO compiled ok            */
    u32                   vp_compiled_bytes;    /* ucode size when last compiled */
    ID3DBlob*             vp_vs_blob;           /* kept for guest-FP PSO builds  */
    u32                   vp_gen;               /* bumped per VP recompile       */
    int                   vp_uses_c03;          /* VS references vp_c[0..3]      */
    VPTexSlot             vp_tex[VP_TEX_SLOTS]; /* per-frame VP texture slots    */
    ID3D12Resource*       tex_ring;             /* texture upload ring, FRAME_COUNT parts */
    u8*                   tex_ring_ptr;         /* persistently mapped           */
    u64                   tex_ring_used[FRAME_COUNT];
    VPVSEntry             vp_vs[VP_VS_CACHE];   /* per-draw decompiled VS cache  */
    int                   vp_vs_n;
    VPFPEntry             vp_fp[VP_FP_CACHE];   /* guest-FP PSO cache            */
    int                   vp_fp_n;
    u32                   srv_inc;              /* CBV_SRV_UAV descriptor size   */
    /* VP path: latest texture bound per unit (t0-t15). */
    struct { u32 off, raw, w, h, fmt, ctrl1, mips, pitch; int cube; int set;
             u32 addr, filter, ctrl0, border; } cur_texs[16];
    /* Guest sampler states, one shader-visible descriptor each (samp_key[i]
     * describes descriptor i; 0 and 1 are the defaults for units with none). */
    ID3D12DescriptorHeap* samp_heap;
    u32                   samp_inc, samp_n;
    u32                   samp_key[2048][4];

    /* Render-to-texture: offscreen RT pool + their RTV heap. */
    OffRT                 off_rt[MAX_OFF_RTS];
    OffDS                 off_ds[MAX_OFF_DS];
    ID3D12DescriptorHeap* ds_heap;              /* one DSV per OffDS              */
    ID3D12RootSignature*  dsconv_rs;            /* depth -> guest colour bytes    */
    ID3D12PipelineState*  dsconv_pso;
    /* DRAW_ARRAYS batch merging (see d3d12_draw_arrays): the vertex index one
     * past the last batch, and whether the current BEGIN/END may still be
     * extended. */
    u32                   merge_first_end;
    int                   merge_prev_draw;
    ID3D12DescriptorHeap* rt_rtv_heap;          /* MAX_OFF_RTS RTVs (CPU only)   */

    /* Frame-parity double buffering for the per-draw upload streams (vp_vb
     * vertices, vp_cb constants, vp_fpcb texscales): records for frame N+1
     * are written while frame N's GPU work may still be reading -- writes go
     * to the other half. Toggled at the end of render_frame. */
    int                   vp_parity;

    /* Per-frame draw recording */
    int                   frame_recording; /* 1 if cmd list is open for recording */
    u32                   draw_count;      /* draws this frame */
    D3D12DrawRecord       draws[MAX_DRAWS];

    /* Pointer to current RSX state (set before draw calls) */
    const rsx_state*      current_rsx_state;

    /* Current frame state */
    float clear_color[4];  /* RGBA float */

    /* Stats */
    u64 frame_count;
    u64 last_fps_time;
    u32 fps;

    int initialized;
} D3D12State;

static D3D12State s_d3d;
/* ---- [sf-1803] scissor / attrib masks / tex coord control / viewport xform / clip range /
 * window offset / shader window / vertex invalidate. Each has an off switch (=1 restores 1801). */
extern volatile unsigned g_sf_texcc[10], g_sf_shader_window, g_sf_window_offset, g_sf_vtx_inval;
static int sf1803_off(const char* name, int* cache)
{
    if (*cache < 0) { const char* e = getenv(name); *cache = (e && e[0] == '1') ? 1 : 0;
        fprintf(stderr, "[sf-1803] %s=%d%c", name, *cache, 10); }
    return *cache;
}
static int s_off_scissor = -1, s_off_attrmask = -1, s_off_texcc = -1, s_off_vpxform = -1,
           s_off_cliprange = -1, s_off_winofs = -1, s_off_winorigin = -1, s_off_vtxinv = -1;
static u32 s_sf1803_fpk;   /* the draw's fpk1803, set before vp_get_fp_pso (part of the FP key) */
static void sf1803_rec(D3D12DrawRecord* dr)
{
    const rsx_state* st = s_d3d.current_rsx_state;
    dr->sc_x = st ? st->scissor_x : 0; dr->sc_y = st ? st->scissor_y : 0;
    dr->sc_w = st ? st->scissor_w : 4096; dr->sc_h = st ? st->scissor_h : 4096;
    dr->cmin = st ? st->clip_min : 0.0f; dr->cmax = st ? st->clip_max : 1.0f;
    dr->winofs = g_sf_window_offset;
    dr->shwin = g_sf_shader_window;
    u32 m = 0;
    for (int i = 0; i < 10; i++) if (g_sf_texcc[i] & 1u) m |= 1u << i;
    dr->texcc2d = m;
    u32 k = 0;
    if (!sf1803_off("TEXCC_OFF", &s_off_texcc)) k |= m;
    if (!sf1803_off("WINORIGIN_OFF", &s_off_winorigin) && ((dr->shwin >> 12) & 0xFu) == 1u && (dr->shwin & 0xFFFu))
        k |= ((dr->shwin & 0xFFFu) << 10) | ((((dr->shwin >> 16) & 0xFu) == 1u) ? (1u << 22) : 0u) | (1u << 23);
    dr->fpk1803 = k;
}
/* Viewport epilogue x/y from the guest SET_VIEWPORT_SCALE/OFFSET (window = ndc * scale + offset),
 * expressed in the D3D viewport the replay sets from the guest rect (0x0A00/0x0A04); and the
 * z lane rebased on the depth clip range so D3D's [MinDepth,MaxDepth] clip equals the guest's. */
static void sf1803_vpx(const rsx_state* st, const D3D12DrawRecord* dr, float* vpx)
{
    if (!st || !dr) return;
    if (!sf1803_off("VPXFORM_OFF", &s_off_vpxform) && dr->vp_w >= 2 && dr->vp_h >= 2) {
        const float sx = st->viewport_scale[0], sy = st->viewport_scale[1];
        const float ox = st->viewport_offset[0], oy = st->viewport_offset[1];
        if (sx != 0.0f && sy != 0.0f) {
            const float vw = (float)dr->vp_w, vh = (float)dr->vp_h;
            float a = 2.0f * sx / vw, c = 2.0f * (ox - (float)dr->vp_x) / vw - 1.0f;
            float bb = -2.0f * sy / vh, d = 1.0f - 2.0f * (oy - (float)dr->vp_y) / vh;
            if (fabsf(a - 1.0f) < 1e-5f) a = 1.0f;  if (fabsf(c) < 1e-5f) c = 0.0f;
            if (fabsf(bb - 1.0f) < 1e-5f) bb = 1.0f; if (fabsf(d) < 1e-5f) d = 0.0f;
            if (isfinite(a) && isfinite(bb) && isfinite(c) && isfinite(d)) {
                vpx[0] = a; vpx[4] = c; vpx[1] = bb; vpx[5] = d;
                if (a != 1.0f || bb != 1.0f || c != 0.0f || d != 0.0f) {
                    static int _n = 0; static float la = 0, lb = 0, lc = 0, ld = 0;
                    if (_n < 24 && (a != la || bb != lb || c != lc || d != ld)) { _n++; la = a; lb = bb; lc = c; ld = d;
                        fprintf(stderr, "[sf-vpxform1803] rect %u,%u %ux%u scale (%g,%g) offset (%g,%g) -> ndc x*%g%+g y*%g%+g%c",
                                dr->vp_x, dr->vp_y, dr->vp_w, dr->vp_h, (double)sx, (double)sy, (double)ox, (double)oy,
                                (double)a, (double)c, (double)bb, (double)d, 10); } }
            }
        }
    }
    if (!sf1803_off("CLIPRANGE_OFF", &s_off_cliprange)) {
        const float lo = dr->cmin, hi = dr->cmax;
        if (lo >= 0.0f && hi <= 1.0f && hi > lo && !(lo == 0.0f && hi == 1.0f)) {
            const float r = hi - lo;
            vpx[2] = vpx[2] / r; vpx[6] = (vpx[6] - lo) / r;
            static int _n = 0; if (_n < 8) { _n++;
                fprintf(stderr, "[sf-cliprange1803] depth clip [%g,%g]%c", (double)lo, (double)hi, 10); }
        }
    }
}
/* Per-draw viewport/scissor: window offset, depth clip range, and the guest scissor intersected
 * with the viewport rect and the target. */
static void sf1803_fix_rect(const D3D12DrawRecord* dr, int guest_rect, float tw, float th,
                            D3D12_VIEWPORT* dvp, D3D12_RECT* dsc)
{
    long ox = 0, oy = 0;
    if (!sf1803_off("WINOFS_OFF", &s_off_winofs) && dr->winofs) {
        ox = (long)(dr->winofs & 0xFFFFu); oy = (long)(dr->winofs >> 16);
        if (guest_rect) {
            dvp->TopLeftX += (float)ox; dvp->TopLeftY += (float)oy;
            dsc->left += ox; dsc->right += ox; dsc->top += oy; dsc->bottom += oy;
        }
    }
    if (!sf1803_off("CLIPRANGE_OFF", &s_off_cliprange)) {
        if (dr->cmin >= 0.0f && dr->cmax <= 1.0f && dr->cmax > dr->cmin) {
            dvp->MinDepth = dr->cmin; dvp->MaxDepth = dr->cmax;
        }
    }
    if (!sf1803_off("SCISSOR_OFF", &s_off_scissor)) {
        long l = (long)dr->sc_x + ox, t = (long)dr->sc_y + oy;
        long r = l + (long)dr->sc_w, btm = t + (long)dr->sc_h;
        if (l < dsc->left) l = dsc->left;
        if (t < dsc->top) t = dsc->top;
        if (r > dsc->right) r = dsc->right;
        if (btm > dsc->bottom) btm = dsc->bottom;
        if (l < 0) l = 0;
        if (t < 0) t = 0;
        if (r > (long)tw) r = (long)tw;
        if (btm > (long)th) btm = (long)th;
        if (r <= l || btm <= t) { l = t = r = btm = 0; }
        if (l != dsc->left || t != dsc->top || r != dsc->right || btm != dsc->bottom) {
            static int _n = 0; static long pl = -1, pt = -1, pr = -1, pb = -1;
            if (_n < 40 && (l != pl || t != pt || r != pr || btm != pb)) { _n++; pl = l; pt = t; pr = r; pb = btm;
                fprintf(stderr, "[sf-scissor1803] target %gx%g vp-rect (%ld,%ld)-(%ld,%ld) guest scissor x=%u y=%u w=%u h=%u -> (%ld,%ld)-(%ld,%ld)%c",
                        (double)tw, (double)th, (long)dsc->left, (long)dsc->top, (long)dsc->right, (long)dsc->bottom,
                        dr->sc_x, dr->sc_y, dr->sc_w, dr->sc_h, l, t, r, btm, 10); }
        }
        dsc->left = l; dsc->top = t; dsc->right = r; dsc->bottom = btm;
    }
}
/* VS: SET_VERTEX_ATTRIB_INPUT_MASK (0x1FF0, bit i = attribute i is fetched) and
 * SET_VERTEX_ATTRIB_OUTPUT_MASK (0x1FF4: bit0/2 front/back diffuse, 1/3 front/back specular,
 * 4 fog, 12/13 TEX8/9, 14..21 TEX0..7). An attribute that is not fetched reads as the
 * decompiler's unset value (0,0,0,1); an output that is not sent to the FP reads as an unwritten
 * output does (0,0,0,1). */
static u32 sf1803_vs_key(const rsx_state* st)
{
    if (!st || sf1803_off("ATTRMASK_OFF", &s_off_attrmask)) return 0;
    static int out_on = -1; if (out_on < 0) { const char* e = getenv("ATTRMASK_OUT"); out_on = (e && e[0] == '1') ? 1 : 0; }
    return (st->vertex_attrib_input_mask & 0xFFFFu) ^ (out_on ? st->vertex_attrib_output_mask * 2654435761u : 0u) ^ 0x18030000u;
}
static void sf1803_vs_patch(const rsx_state* st, char* hlsl, size_t cap)
{
    if (!st || sf1803_off("ATTRMASK_OFF", &s_off_attrmask)) return;
    const u32 im = st->vertex_attrib_input_mask & 0xFFFFu, om = st->vertex_attrib_output_mask;
    char ins[1024]; int n = 0; ins[0] = 0;
    if (im) for (u32 a = 0; a < 16; a++)
        if (!(im & (1u << a))) n += snprintf(ins + n, sizeof ins - (size_t)n, "    v[%u]=float4(0,0,0,1);\n", a);
    static const char at_in[] = "    float4 r[32]; float4 o[16];\n";
    char* p = strstr(hlsl, at_in);
    size_t len = strlen(hlsl);
    if (n > 0 && p && len + (size_t)n + 1 < cap) {
        memmove(p + n, p, len - (size_t)(p - hlsl) + 1); memcpy(p, ins, (size_t)n); len += (size_t)n;
    }
    char outs[1024]; int m = 0; outs[0] = 0;
    /* Output mask zeroing is opt-in (ATTRMASK_OUT=1): with it on the title menu drew nothing in the
     * 1803 test (03:18 run), so the bit layout or its timing is not proven on this title. */
    static int out_on = -1; if (out_on < 0) { const char* e = getenv("ATTRMASK_OUT"); out_on = (e && e[0] == '1') ? 1 : 0; }
    if (om && out_on) {
        if (!(om & 0x5u)) m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.col0=float4(0,0,0,1);\n");
        if (!(om & 0xAu)) m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.col1=float4(0,0,0,1);\n");
        if (!(om & 0x10u)) m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.fog=float4(0,0,0,1);\n");
        for (u32 t = 0; t < 8; t++) if (!(om & (1u << (14 + t))))
            m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.t%u=float4(0,0,0,1);\n", t);
        if (!(om & (1u << 12))) m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.t8=float4(0,0,0,1);\n");
        if (!(om & (1u << 13))) m += snprintf(outs + m, sizeof outs - (size_t)m, "    Out.t9=float4(0,0,0,1);\n");
    }
    static const char at_ret[] = "    return Out;\n";
    char* r = NULL; for (char* q = strstr(hlsl, at_ret); q; q = strstr(q + 1, at_ret)) r = q;
    if (m > 0 && r && len + (size_t)m + 1 < cap) {
        memmove(r + m, r, len - (size_t)(r - hlsl) + 1); memcpy(r, outs, (size_t)m);
    }
    { static int _n = 0; if (_n < 16 && (n > 0 || m > 0)) { _n++;
        fprintf(stderr, "[sf-attrmask1803] in 0x%04X out 0x%08X: %d unfetched attrib(s) defaulted, %s outputs masked%c",
                im, om, n / 26, m > 0 ? "some" : "no", 10); } }
}
/* FP: TEX_COORD_CONTROL 2D bit -> that texcoord's r,q read as 0,1; SHADER_WINDOW origin BOTTOM
 * -> WPOS.y counted from the bottom edge (height - y), INTEGER centres -> -0.5. Both come in
 * through s_sf1803_fpk (already gated by TEXCC_OFF / WINORIGIN_OFF at record time). */
static void sf1803_fp_patch(char* hlsl, size_t cap, u32 fpk)
{
    if (!fpk) return;
    size_t len = strlen(hlsl);
    if (fpk & (1u << 23)) {
        static const char old[] = "#define _rsx_wpos(p) (p)\n";
        char* p = strstr(hlsl, old);
        if (p) {
            char nw[192];
            const u32 h = (fpk >> 10) & 0xFFFu; const char* cb = (fpk & (1u << 22)) ? " - 0.5" : "";
            int k = snprintf(nw, sizeof nw, "#define _rsx_wpos(p) float4((p).x%s, (%u.0 - (p).y)%s, (p).z, (p).w)\n", cb, h, cb);
            const size_t ol = sizeof old - 1;
            if (len - ol + (size_t)k + 1 < cap) {
                memmove(p + k, p + ol, len - (size_t)(p - hlsl) - ol + 1); memcpy(p, nw, (size_t)k);
                len = len - ol + (size_t)k;
                static int _n = 0; if (_n < 12) { _n++;
                    fprintf(stderr, "[sf-winorigin1803] WPOS bottom-origin h=%u%s%c", h, cb, 10); }
            }
        }
    }
    const u32 m = fpk & 0x3FFu;
    if (m) {
        static const char* const entries[] = { "main(PSInput input) : SV_TARGET {\n", "main(PSInput input) {\n" };
        char* e = NULL; size_t el = 0;
        for (int i = 0; i < 2 && !e; i++) { e = strstr(hlsl, entries[i]); el = strlen(entries[i]); }
        if (e) {
            char ins[512]; int n = 0; ins[0] = 0;
            const int has89 = strstr(hlsl, "tc8:TEXCOORD8") != NULL;
            for (u32 i = 0; i < 10; i++) {
                if (!(m & (1u << i))) continue;
                if (i >= 8 && !has89) continue;
                char nm[16]; snprintf(nm, sizeof nm, "input.tc%u", i);
                if (!strstr(hlsl, nm)) continue;   /* not read: nothing to do */
                n += snprintf(ins + n, sizeof ins - (size_t)n, "    input.tc%u.zw = float2(0.0, 1.0);\n", i);
            }
            char* at = e + el;
            if (n > 0 && len + (size_t)n + 1 < cap) {
                memmove(at + n, at, len - (size_t)(at - hlsl) + 1); memcpy(at, ins, (size_t)n);
                static int _n = 0; if (_n < 12) { _n++;
                    fprintf(stderr, "[sf-texcc1803] 2D texcoord mask 0x%03X applied%c", m, 10); }
            }
        }
    }
}
/* ---- end [sf-1803] helpers ---- */
char g_rsx_title_base[128] = "ps3recomp";
static u32 s_dbg_last_draws = 0;
static u64 s_req_verts = 0, s_req_draws = 0, s_drop_draws = 0;
/* Raw bind offset of the duck's texture, identified by CONTENT (duck.tga is
 * overwhelmingly yellow, avg 243,191,23). VRAM offsets move between runs, so a
 * hard-coded offset in a filter silently matches nothing and the run looks like
 * "renders nothing" -- which cost real time. DRAW_KEEP_TEX=duck resolves here. */
/* Copy of the last completed frame, bound wherever a draw samples a
 * DISPLAY-SIZED texture. On RSX this title renders its reflection into a corner
 * of the render surface and then samples that surface as a texture; our backend
 * renders into a D3D backbuffer, so the guest memory behind that sampler is
 * never written and it reads empty -- which is why the water had no reflection.
 * Feeding it the previous frame costs one frame of latency, which for a water
 * reflection is not visible. */
static ID3D12Resource* s_screen_copy = NULL;
/* [saud-disptex] 2026-12-03 (SAUD runtime layer, generic): the display buffer read back in the middle of a frame.
 *
 * Titles with a deferred renderer may composite the lit scene INTO the display buffer and then sample that display
 * buffer as a texture later in the same frame (inFamous NPUA80480: op "scene composite" draws to display buffer
 * 0x013B0000, the next draw renders into 0x021C0000 sampling t0 = 0x013B0000 1280x720 fmt 0xA5, the post chain and
 * the final composite then read 0x021C0000). This backend draws every display-buffer draw into the swap-chain
 * backbuffer, so the old binding of that texture was the backbuffer copy taken at the END OF THE PREVIOUS FRAME
 * (s_screen_copy) or guest memory the GPU never writes. The scene copy came out black, so the post chain and the
 * final picture stayed black (only the HUD drawn last showed) and the black end-of-frame copy fed the next frame.
 * Now, when a draw samples a display-buffer offset at the display size after a draw of the same frame went to the
 * display, the backbuffer is copied into s_dt_res right before that draw (in op order) and the unit binds s_dt_res.
 * SAUD_DISP_TEX_OFF=1 keeps the old binding (the classification is still logged, for A/B runs). */
static ID3D12Resource* s_dt_res = NULL;
static unsigned char s_dt_prior[MAX_DRAWS];   /* a display draw of this frame precedes this record */
static unsigned char s_dt_need[MAX_DRAWS];    /* this record binds s_dt_res: copy the backbuffer before it */
/* [saud-t122-fb] feedback copy (2026-12-04, T-122 HDR). A draw whose fragment program samples the colour target it
 * renders into (an in-place tone-map, soft particles, refraction) is a read/write hazard in D3D12: the SRV of a
 * resource in RENDER_TARGET state is undefined. On RSX the texture unit reads the surface memory as it was before
 * the draw. Such a record binds a scratch copy of its target, taken just before the draw. Only units the program
 * actually fetches from count (rsx_fp_texture_units), so a stale bind of the target costs nothing.
 * SAUD_FBCOPY_OFF=1 restores the old direct bind. */
/* [saud-t122-hdr] last-writer order of colour targets and the depth surfaces that alias them (2026-12-04, T-122 HDR).
 * A colour surface and a depth surface at the same offset are the same memory on RSX; a texture read of that
 * offset sees whichever was written LAST. The depth-as-colour conversion (ds_convert) used to run whenever the
 * depth surface's generation moved -- including the backend's own first-bind clear to 1.0, which the guest never
 * issued -- and so overwrote colour drawn after it with the converted depth (1.0 = white). Each guest write now
 * stamps a global sequence; the conversion runs only when the depth write is newer than the colour write.
 * SAUD_HDR_FIX_OFF=1 = old behaviour. */
static unsigned long long s_wseq = 0;
static unsigned long long s_rt_wseq[MAX_OFF_RTS];   /* last colour write (draw or clear) into off_rt[i] */
static unsigned long long s_ds_wseq[MAX_OFF_DS];    /* last guest depth write (clear or depth-writing draw) into off_ds[i] */
static unsigned long long s_dsc_done, s_dsc_skip;
static short s_fb_src[MAX_DRAWS];   /* off_rt slot copied before this record, -1 = none (set in the prepare pass) */
static short s_fb_dst[MAX_DRAWS];   /* scratch entry it is copied into */
#define SAUD_FB_MAX 8
static ID3D12Resource* s_fb_res[SAUD_FB_MAX];
static u32 s_fb_w[SAUD_FB_MAX], s_fb_h[SAUD_FB_MAX], s_fb_fmt[SAUD_FB_MAX];
static unsigned long long s_fb_binds, s_fb_copies, s_fb_unused, s_fb_full;
static unsigned long long s_dt_seen = 0, s_dt_binds = 0, s_dt_copies = 0;

/* [saud-opcap] T-116 diagnostic (SAUD_OPCAP_FP=<hex fp>): backbuffer before [0] / after [1] the first display draw
 * with that fragment program in a batch; written by RSX_CAP as opcap_pre/post_opNNN.bmp. */
static ID3D12Resource* s_oc_res[2] = { NULL, NULL };
static int s_oc_have[2] = { 0, 0 };
static int s_oc_op = -1;

/* [saud-opcap-rt] T-116 diagnostic (SAUD_OPCAP_RT=<hex offset>): a copy of that offscreen target after each draw into it. */
#define SAUD_OCR_MAX 64
static ID3D12Resource* s_ocr_res[SAUD_OCR_MAX];
static u32 s_ocr_w[SAUD_OCR_MAX], s_ocr_h[SAUD_OCR_MAX], s_ocr_fmt[SAUD_OCR_MAX];
static int s_ocr_op[SAUD_OCR_MAX];
static int s_ocr_n = 0, s_ocr_pend_slot = -1, s_ocr_pend_op = -1;
static u32 saud_opcap_rt(void)
{
    static int init = 0; static u32 v = 0;
    if (!init) { init = 1; const char* e = getenv("SAUD_OPCAP_RT"); v = e ? (u32)strtoul(e, NULL, 16) : 0;
                 if (v) fprintf(stderr, "[saud-opcap-rt] diagnostic ON: copy of target 0x%08X after each draw into it (RSX_CAP writes opcap_rt_*.bmp)%c", v, 10); }
    return v;
}
static u32 saud_opcap_fp(void)
{
    static int init = 0; static u32 v = 0;
    if (!init) { init = 1; const char* e = getenv("SAUD_OPCAP_FP"); v = e ? (u32)strtoul(e, NULL, 16) : 0;
                 if (v) fprintf(stderr, "[saud-opcap] diagnostic ON: backbuffer copied before/after the first display draw"
                                        " with fp=0x%08X in each batch (RSX_CAP writes opcap_pre/post_opNNN.bmp)%c", v, 10); }
    return v;
}
static int saud_disptex_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_DISP_TEX_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-disptex] display buffer sampled after a display draw of the same frame reads the "
                        "in-frame backbuffer copy: %s%c", v ? "ON" : "OFF (SAUD_DISP_TEX_OFF=1)", 10);
    }
    return v;
}
/* Sub-viewport render-to-texture. This title renders its reflection/refraction
 * pre-pass into a REGION of the same surface (vp 0,208 512x512 and 0,208
 * 1024x512, cmask=F) and then samples a texture of exactly that size. On
 * hardware the pass lands in the buffer that texture points at; our backend
 * renders into D3D resources, so that guest buffer is never written and every
 * fluid sampler reads zero. Capture each region into a matching resource and
 * bind it for samplers whose guest source is empty and whose size matches.
 *
 * SUBVP_RTT=1 to enable. OFF by default because it cannot be validated on this
 * title yet: the fluid draws that would consume these captures never rasterize
 * (see below), so binding them changes nothing observable. The capture and
 * binding themselves are confirmed working -- SUBVP_DBG shows the 512x512 and
 * 256x256 regions captured and handed to fp 0x5DB81/0x5EA81/0x5EF81/0x5E381. */
#define SUBVP_SLOTS 4
static struct { ID3D12Resource* res; u32 x, y, w, h; } s_subvp[SUBVP_SLOTS];
static int s_subvp_n = 0;

static void subvp_note(u32 x, u32 y, u32 w, u32 h)
{
    if (!w || !h || w > s_d3d.width || h > s_d3d.height) return;
    if (w == s_d3d.width && h == s_d3d.height) return;      /* full-screen pass */
    for (int i = 0; i < s_subvp_n; i++)
        if (s_subvp[i].w == w && s_subvp[i].h == h) { s_subvp[i].x = x; s_subvp[i].y = y; return; }
    if (s_subvp_n >= SUBVP_SLOTS) return;
    s_subvp[s_subvp_n].x = x; s_subvp[s_subvp_n].y = y;
    s_subvp[s_subvp_n].w = w; s_subvp[s_subvp_n].h = h;
    s_subvp[s_subvp_n].res = NULL;
    s_subvp_n++;
}

/* Copy each noted region out of the backbuffer. Called at the same moment as
 * screen_copy_capture -- after the reduced-viewport passes and before the
 * full-screen scene overwrites them. */
static void subvp_capture(u32 fi)
{
    static int en = -1;
    if (en < 0) { const char* e = getenv("SUBVP_RTT"); en = e ? atoi(e) : 0; }
    if (!en || !s_d3d.device || !s_subvp_n) return;
    for (int i = 0; i < s_subvp_n; i++) {
        if (!s_subvp[i].res) {
            D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
            D3D12_RESOURCE_DESC td = {0};
            td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
            td.Width = s_subvp[i].w; td.Height = s_subvp[i].h;
            td.DepthOrArraySize = 1; td.MipLevels = 1;
            td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
            td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
            if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                    s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
                    D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL,
                    &IID_ID3D12Resource, (void**)&s_subvp[i].res)))
                { s_subvp[i].res = NULL; continue; }
        }
        D3D12_RESOURCE_BARRIER bb[2] = {0};
        bb[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        bb[0].Transition.pResource   = s_d3d.render_targets[fi];
        bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
        bb[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        bb[1] = bb[0];
        bb[1].Transition.pResource   = s_subvp[i].res;
        bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);

        D3D12_TEXTURE_COPY_LOCATION dstl = {0}, srcl = {0};
        dstl.pResource = s_subvp[i].res;
        dstl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; dstl.SubresourceIndex = 0;
        srcl.pResource = s_d3d.render_targets[fi];
        srcl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; srcl.SubresourceIndex = 0;
        D3D12_BOX box; box.left = s_subvp[i].x; box.top = s_subvp[i].y;
        box.front = 0; box.right = s_subvp[i].x + s_subvp[i].w;
        box.bottom = s_subvp[i].y + s_subvp[i].h; box.back = 1;
        if (box.right > s_d3d.width)  box.right  = s_d3d.width;
        if (box.bottom > s_d3d.height) box.bottom = s_d3d.height;
        s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dstl, 0, 0, 0, &srcl, &box);

        bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
        bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
        bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
        bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);
        { static int _n = 0; if (getenv("SUBVP_DBG") && PS3_LOG_FIRST(_n, 8))
            fprintf(stderr, "[SUBVP] captured %ux%u from (%u,%u)%c",
                    s_subvp[i].w, s_subvp[i].h, s_subvp[i].x, s_subvp[i].y, 10); }
    }
}
static void screen_copy_capture(u32 fi);   /* fwd */
static int  s_sc_dump_pending = 0;
static u32 s_duck_raw = 0;   /* as BOUND (what draw records carry) */
static u32 s_duck_off = 0;   /* as RESOLVED (what the uploader sees)   */
/* PERF=1: where a frame's CPU time actually goes. Guessing at this is how you
 * spend an afternoon optimising the wrong loop. */
static double s_perf_tex = 0.0, s_perf_frame = 0.0, s_perf_vtx = 0.0, s_perf_rf = 0.0;
static double s_perf_gpu = 0.0, s_perf_pre = 0.0, s_perf_srv = 0.0, s_perf_pso = 0.0;
static int s_perf_pso_calls = 0, s_perf_pso_miss = 0, s_perf_pso_hashbytes = 0;
static u64    s_perf_nverts = 0;
static u64    s_perf_texbytes = 0;
static int    s_perf_ntex = 0;
static double perf_now(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}
static int perf_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("PERF"); v = e ? atoi(e) : 0; }
    return v;
}
/* ===== [sf-ft1810] per-frame frame-time log (LOG-ONLY; FRAMELOG=1) ===== */
static int ft_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("FRAMELOG"); v = (e && atoi(e)) ? 1 : 0; }
    return v;
}
static double ft_rf_acc = 0.0, ft_wrap_t0 = 0.0, ft_fence = 0.0, ft_vs = 0.0, ft_fp = 0.0, ft_present = 0.0;
static unsigned ft_vs_miss = 0, ft_fp_miss = 0, ft_batches = 0, ft_flush = 0;
static int ft_in_draw = 0; static double ft_draw = 0.0, ft_draw_nested = 0.0;   /* time inside draw_arrays/draw_indexed minus nested render_frame */
static unsigned long long ft_draws = 0, ft_vpverts = 0;
/* [saud-t120prof] T-120 LOG-ONLY profile of the draw-record path (PERF=1; SAUD_T120PROF=0 = off). */
static double s_t120_exp = 0, s_t120_cb = 0, s_t120_fpk = 0, s_t120_cbcp = 0, s_t120_probe = 0;
static unsigned long long s_t120_nvtx = 0, s_t120_ncb = 0, s_t120_fpk_same = 0, s_t120_path[4];
static unsigned long long s_t120_pr_draws = 0, s_t120_pr_verts = 0, s_t120_pr_hit = 0, s_t120_pr_hitv = 0,
                          s_t120_pr_ahit = 0, s_t120_pr_ahitv = 0, s_t120_pr_skip = 0, s_t120_pr_bytes = 0;
static unsigned s_t120_batch = 1, s_t120_frames = 0;
/* [saud-t124prof] T-124 log-only vertex-path profile: SAUD_T124PROF=1 (needs PERF=1). Per frame: index references vs
 * unique vertices decoded, rdtsc time inside the decode+copy, the (type,size) histogram of decoded attributes, and
 * whether a decoded vertex repeats one decoded earlier in this frame or in the previous frame at the same guest
 * address with the same layout (exact = identical decoded record). */
#include <intrin.h>
static int s_t124p = -1;
static unsigned long long s_t124_refs, s_t124_uniq, s_t124_span, s_t124_runs, s_t124_dec_tsc, s_t124_fn_tsc;
static unsigned long long s_t124_fmt[8][5], s_t124_rep_same, s_t124_rep_same_x, s_t124_rep_prev, s_t124_rep_prev_x, s_t124_slow, s_t124_note_tsc;
static unsigned long long s_t124_tsc0; static double s_t124_t0;
static unsigned s_t124_frame = 2;
static int s_t124_hit; static u32 s_t124_hit_ibf;   /* [saud-t124-reuse] */
static unsigned long long s_t124_calls, s_t124_keyed, s_t124_hits, s_t124_hit_refs, s_t124_hit_verts, s_t124_hbytes, s_t124_merged;
#define T124_HB 22
static unsigned long long* s_t124_hk; static unsigned long long* s_t124_hv; static unsigned* s_t124_hf;
static int t124p_on(void)
{
    if (s_t124p < 0) { const char* e = getenv("SAUD_T124PROF"); s_t124p = (e && atoi(e)) ? atoi(e) : 0;
        if (s_t124p >= 2) { s_t124_hk = (unsigned long long*)calloc((size_t)1 << T124_HB, 8); s_t124_hv = (unsigned long long*)calloc((size_t)1 << T124_HB, 8);
                       s_t124_hf = (unsigned*)calloc((size_t)1 << T124_HB, 4);
                       if (!s_t124_hk || !s_t124_hv || !s_t124_hf) s_t124p = 0; }
        if (s_t124p) fprintf(stderr, "[saud-t124prof] vertex-path profile ON (log only, level %d: 2 = also the repeat table)%c", s_t124p, 10); }
    return s_t124p;
}
static void t124p_note(unsigned long long key, const void* rec, size_t nb)
{
    unsigned long long h = 1469598103934665603ull; const unsigned char* b = (const unsigned char*)rec;
    for (size_t i = 0; i < nb; i++) { h ^= b[i]; h *= 1099511628211ull; }
    unsigned long long k = key * 0x9E3779B97F4A7C15ull; unsigned slot = (unsigned)(k >> (64 - T124_HB));
    for (int pr = 0; pr < 8; pr++, slot = (slot + 1) & ((1u << T124_HB) - 1u)) {
        if (s_t124_hf[slot] == 0 || (s_t124_hf[slot] + 1u < s_t124_frame)) {   /* empty or stale: claim */
            s_t124_hk[slot] = key; s_t124_hv[slot] = h; s_t124_hf[slot] = s_t124_frame; return; }
        if (s_t124_hk[slot] == key) {
            if (s_t124_hf[slot] == s_t124_frame) { s_t124_rep_same++; if (s_t124_hv[slot] == h) s_t124_rep_same_x++; }
            else { s_t124_rep_prev++; if (s_t124_hv[slot] == h) s_t124_rep_prev_x++; }
            s_t124_hv[slot] = h; s_t124_hf[slot] = s_t124_frame; return; }
    }
}
static unsigned long long s_srvc_hit, s_srvc_miss, s_fs_fast;   /* [saud-srvcache] [saud-vtxopt] defined below */
static double s_t120_drawsum = 0;
static int t120_prof_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SAUD_T120PROF"); v = (perf_on() && !(e && !atoi(e))) ? 1 : 0;
                 if (v) fprintf(stderr, "[saud-t120prof] draw-record profile ON (log only)%c", 10); }
    return v;
}
static double ft_gpu_busy = 0.0, ft_gpu_lag = 0.0; static unsigned ft_gpu_n = 0;   /* [sf-gputime] */
/* PERF accumulators are reset by the [PERF] print; keep monotonic totals in ft_c_* (added before every reset). */
static double ft_c_tex = 0, ft_c_vtx = 0, ft_c_pre = 0, ft_c_srv = 0, ft_c_pso = 0, ft_c_gpu = 0;
static unsigned long long ft_c_psocalls = 0, ft_c_psomiss = 0, ft_c_ntex = 0, ft_c_nverts = 0;
static void ft_perf_flush(void)
{
    ft_c_tex += s_perf_tex; ft_c_vtx += s_perf_vtx; ft_c_pre += s_perf_pre; ft_c_srv += s_perf_srv;
    ft_c_pso += s_perf_pso; ft_c_gpu += s_perf_gpu;
    ft_c_psocalls += (unsigned)s_perf_pso_calls; ft_c_psomiss += (unsigned)s_perf_pso_miss;
    ft_c_ntex += (unsigned)s_perf_ntex; ft_c_nverts += s_perf_nverts;
}
static char s_ft_base[1024] = "";
static FILE* s_ft_f = NULL; static unsigned long long s_ft_n = 0, s_ft_slowlog = 0;
static double s_ft_t0 = 0.0, s_ft_prev_p = 0.0;
static double s_ft_l_tex = 0, s_ft_l_vtx = 0, s_ft_l_pre = 0, s_ft_l_srv = 0, s_ft_l_pso = 0, s_ft_l_gpu = 0;
static unsigned long long s_ft_l_pc = 0, s_ft_l_pm = 0, s_ft_l_nt = 0, s_ft_l_nv = 0;
static double ft_wall_ms(void)
{
    SYSTEMTIME st; GetLocalTime(&st);
    return ((st.wHour * 60.0 + st.wMinute) * 60.0 + st.wSecond) * 1000.0 + st.wMilliseconds;
}
static void ft_wall_str(char* o, size_t n)
{
    SYSTEMTIME st; GetLocalTime(&st);
    snprintf(o, n, "%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}
#include <tlhelp32.h>
/* Per-second per-thread CPU (FRAMELOG_THREADS=0 disables): <FRAMELOG_FILE>.threads.csv = wall_ms,t_ms,tid,start_addr,name,cpu_ms,kernel_ms.
 * start_addr (+ image base in the header line) resolves offline against the exe's .map; name = SetThreadDescription if the thread has one. */
typedef LONG (NTAPI *ft_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef HRESULT (WINAPI *ft_GetTD)(HANDLE, PWSTR*);
static FILE* s_ft_tf = NULL; static double s_ft_thr_last_t = 0.0;
static DWORD s_ft_tid[1024]; static unsigned long long s_ft_tcpu[1024], s_ft_tker[1024]; static int s_ft_tn = 0;
static void ft_thread_sample(double now, double t_ms, const char* base)
{
    static int en = -1; if (en < 0) { const char* e = getenv("FRAMELOG_THREADS"); en = (e && !atoi(e)) ? 0 : 1; }
    if (!en || now - s_ft_thr_last_t < 1.0) return;
    s_ft_thr_last_t = now;
    if (!s_ft_tf) {
        char fn[1100]; snprintf(fn, sizeof fn, "%s.threads.csv", base); s_ft_tf = fopen(fn, "wb"); if (!s_ft_tf) { en = 0; return; }
        setvbuf(s_ft_tf, NULL, _IOFBF, 1 << 16);
        fprintf(s_ft_tf, "# image_base=0x%llX (start_addr - image_base = RVA, look up in the .map)\nwall_ms,t_ms,tid,start_addr,name,cpu_ms,kernel_ms\n", (unsigned long long)(uintptr_t)GetModuleHandleA(NULL));
    }
    static ft_NtQIT nq = NULL; static ft_GetTD gtd = NULL; static int init = 0;
    if (!init) { init = 1; HMODULE nt = GetModuleHandleA("ntdll.dll"), k = GetModuleHandleA("kernel32.dll");
        if (nt) nq = (ft_NtQIT)GetProcAddress(nt, "NtQueryInformationThread"); if (k) gtd = (ft_GetTD)GetProcAddress(k, "GetThreadDescription"); }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te; te.dwSize = sizeof te; DWORD pid = GetCurrentProcessId(); double wall = ft_wall_ms();
    if (Thread32First(snap, &te)) do {
        if (te.th32OwnerProcessID != pid) continue;
        HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID); if (!h) h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID); if (!h) continue;
        FILETIME c, e, k, u; if (GetThreadTimes(h, &c, &e, &k, &u)) {
            unsigned long long ku = (((unsigned long long)k.dwHighDateTime << 32) | k.dwLowDateTime), uu = (((unsigned long long)u.dwHighDateTime << 32) | u.dwLowDateTime);
            unsigned long long tot = ku + uu; int ix = -1;
            for (int i = 0; i < s_ft_tn; i++) if (s_ft_tid[i] == te.th32ThreadID) { ix = i; break; }
            unsigned long long dcpu = 0, dker = 0;
            if (ix >= 0) { dcpu = tot - s_ft_tcpu[ix]; dker = ku - s_ft_tker[ix]; }
            else if (s_ft_tn < 1024) { ix = s_ft_tn++; s_ft_tid[ix] = te.th32ThreadID; }
            if (ix >= 0) { s_ft_tcpu[ix] = tot; s_ft_tker[ix] = ku; }
            if (dcpu >= 5000ull) {   /* >= 0.5 ms in the last second */
                ULONG_PTR sa = 0; if (nq) nq(h, 9 /*ThreadQuerySetWin32StartAddress*/, &sa, sizeof sa, NULL);
                char nm[64] = ""; PWSTR w = NULL;
                if (gtd && SUCCEEDED(gtd(h, &w)) && w) { WideCharToMultiByte(CP_UTF8, 0, w, -1, nm, sizeof nm - 1, NULL, NULL); LocalFree(w); }
                for (char* q = nm; *q; q++) if (*q == ',') *q = ';';
                fprintf(s_ft_tf, "%.0f,%.0f,%lu,0x%llX,%s,%.2f,%.2f\n", wall, t_ms, (unsigned long)te.th32ThreadID, (unsigned long long)sa, nm, dcpu / 10000.0, dker / 10000.0);
            } }
        CloseHandle(h);
    } while (Thread32Next(snap, &te));
    CloseHandle(snap); fflush(s_ft_tf);
}
static void ft_fence_add(double d)
{
    if (!ft_on()) return;
    ft_fence += d;
    if (d * 1000.0 > 8.0) { char w[24]; ft_wall_str(w, sizeof w);
        fprintf(stderr, "[sf-ft] %s fence_wait %.1f ms (single wait)%c", w, d * 1000.0, 10); }
}
/* One row per real present. now = QPC seconds right after Present returned; pres = Present() duration in s. */
static void ft_present_row(double now, double pres)
{
    if (!ft_on()) return;
    if (!s_ft_f) {
        const char* fp = getenv("FRAMELOG_FILE"); if (!fp || !*fp) fp = "frametime1810.csv";
        snprintf(s_ft_base, sizeof s_ft_base, "%s", fp);
        s_ft_f = fopen(fp, "wb");
        if (!s_ft_f) { fprintf(stderr, "[sf-ft] cannot open %s%c", fp, 10); return; }
        setvbuf(s_ft_f, NULL, _IOFBF, 1 << 16);
        char w[24]; ft_wall_str(w, sizeof w);
        fprintf(s_ft_f, "# sf-ft1810 start wall=%s file=%s (t_ms = since first present, dt_ms = present-to-present)\n", w, fp);
        fprintf(s_ft_f, "n,wall_ms,t_ms,dt_ms,batches,flush,draws,vp_verts,rf_ms,fence_ms,present_ms,vs_ms,vs_miss,fp_ms,fp_miss,tex_ms,vtx_ms,pre_ms,srv_ms,pso_ms,rec_ms,pso_calls,pso_miss,ntex,nverts,other_ms,draw_ms,gpu_ms,gpu_lag_ms,gpu_n\n");
        s_ft_t0 = now; s_ft_prev_p = now;
        fprintf(stderr, "[sf-ft] per-frame log on: %s%c", fp, 10);
        ft_wrap_t0 = now; ft_rf_acc = 0; ft_fence = ft_vs = ft_fp = 0; ft_vs_miss = ft_fp_miss = 0; ft_batches = ft_flush = 0; ft_draws = ft_vpverts = 0;
        return;
    }
    double dt = (now - s_ft_prev_p) * 1000.0;
    double rf = (ft_rf_acc + (now - ft_wrap_t0)) * 1000.0;
    /* PERF totals = flushed monotonic + current (reset-by-print safe) */
    double tex = ft_c_tex + s_perf_tex, vtx = ft_c_vtx + s_perf_vtx, pre = ft_c_pre + s_perf_pre, srv = ft_c_srv + s_perf_srv,
           pso = ft_c_pso + s_perf_pso, gpu = ft_c_gpu + s_perf_gpu;
    unsigned long long pc = ft_c_psocalls + (unsigned)s_perf_pso_calls, pm = ft_c_psomiss + (unsigned)s_perf_pso_miss,
           nt = ft_c_ntex + (unsigned)s_perf_ntex, nv = ft_c_nverts + s_perf_nverts;
    double d_vtx = (vtx - s_ft_l_vtx) * 1000.0;
    double other = dt - rf - ft_vs * 1000.0 - d_vtx;   /* fp/PSO time is already inside rf */
    s_ft_n++;
    fprintf(s_ft_f, "%llu,%.0f,%.3f,%.3f,%u,%u,%llu,%llu,%.3f,%.3f,%.3f,%.3f,%u,%.3f,%u,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%llu,%llu,%llu,%llu,%.3f,%.3f,%.3f,%.3f,%u\n",
            s_ft_n, ft_wall_ms(), (now - s_ft_t0) * 1000.0, dt, ft_batches, ft_flush, ft_draws, ft_vpverts, rf, ft_fence * 1000.0, pres * 1000.0,
            ft_vs * 1000.0, ft_vs_miss, ft_fp * 1000.0, ft_fp_miss,
            (tex - s_ft_l_tex) * 1000.0, d_vtx, (pre - s_ft_l_pre) * 1000.0, (srv - s_ft_l_srv) * 1000.0, (pso - s_ft_l_pso) * 1000.0,
            (gpu - s_ft_l_gpu) * 1000.0, pc - s_ft_l_pc, pm - s_ft_l_pm, nt - s_ft_l_nt, nv - s_ft_l_nv, other, ft_draw * 1000.0, ft_gpu_busy * 1000.0, ft_gpu_lag * 1000.0, ft_gpu_n);
    if ((s_ft_n & 63) == 0) fflush(s_ft_f);
    if (dt > 50.0) {
        static double thr = -1; if (thr < 0) { const char* e = getenv("FRAMELOG_SLOW_MS"); thr = e ? atof(e) : 50.0; }
        if (dt >= thr && s_ft_slowlog++ < 5000) { char w[24]; ft_wall_str(w, sizeof w);
            fprintf(stderr, "[sf-ft] %s SLOW frame n=%llu t=%.0fms dt=%.1f rf=%.1f fence=%.1f vs=%.1f(%u) fp=%.1f(%u) vtx=%.1f other=%.1f batches=%u flush=%u draws=%llu verts=%llu%c",
                    w, s_ft_n, (now - s_ft_t0) * 1000.0, dt, rf, ft_fence * 1000.0, ft_vs * 1000.0, ft_vs_miss, ft_fp * 1000.0, ft_fp_miss, d_vtx, other,
                    ft_batches, ft_flush, ft_draws, ft_vpverts, 10); }
    }
    if (t120_prof_on()) {
        s_t120_drawsum += ft_draw * 1000.0;
        s_t124_frame++;   /* [saud-t124prof] */
        if (s_t124_t0 == 0 && t124p_on()) { s_t124_tsc0 = __rdtsc(); s_t124_t0 = perf_now(); }
        if (++s_t120_frames >= 60) {
            const double f = (double)s_t120_frames;
            fprintf(stderr, "[saud-t120prof] frames=%u per frame: draw_ms=%.2f exp_ms=%.2f cb_ms=%.2f (fpk_ms=%.2f vconst_copy_ms=%.2f) "
                            "probe_ms=%.2f vtx_converted=%.0f cb_calls=%.0f fp_same_as_prev=%.0f paths(ixtri=%.0f ixstrip=%.0f otherix=%.0f arrays=%.0f) "
                            "probe draws=%.0f verts=%.0f exact_repeat draws=%.0f verts=%.0f addr_repeat draws=%.0f verts=%.0f skipped=%.0f hashed_kb=%.0f%c",
                    s_t120_frames, s_t120_drawsum / f, s_t120_exp * 1000.0 / f, s_t120_cb * 1000.0 / f, s_t120_fpk * 1000.0 / f,
                    s_t120_cbcp * 1000.0 / f, s_t120_probe * 1000.0 / f, s_t120_nvtx / f, s_t120_ncb / f, s_t120_fpk_same / f,
                    s_t120_path[0] / f, s_t120_path[1] / f, s_t120_path[2] / f, s_t120_path[3] / f,
                    s_t120_pr_draws / f, s_t120_pr_verts / f, s_t120_pr_hit / f, s_t120_pr_hitv / f, s_t120_pr_ahit / f, s_t120_pr_ahitv / f,
                    s_t120_pr_skip / f, s_t120_pr_bytes / 1024.0 / f, 10);
            fprintf(stderr, "[saud-t120prof] totals: srvcache reused %llu resolved %llu; fpsnap copy reused %llu%c",
                    s_srvc_hit, s_srvc_miss, s_fs_fast, 10);
            fprintf(stderr, "[saud-vtxpack] totals: packed runs %llu, packed vertices %llu, avg record %.1f B (was 256 B)%c",
                    s_pk_runs, s_pk_vtx, s_pk_vtx ? (double)s_pk_bytes / (double)s_pk_vtx : 0.0, 10);
            fprintf(stderr, "[saud-t124-reuse] totals: calls %llu keyed %llu hits %llu (%.1f%%) merged %llu reused index refs %llu hashed %.1f MB%c",
                    s_t124_calls, s_t124_keyed, s_t124_hits, s_t124_keyed ? 100.0 * (double)s_t124_hits / (double)s_t124_keyed : 0.0,
                    s_t124_merged, s_t124_hit_refs, (double)s_t124_hbytes / 1048576.0, 10);
            if (t124p_on()) {   /* [saud-t124prof] */
                const unsigned long long tn = __rdtsc(); const double pn = perf_now();
                const double tpm = (s_t124_t0 > 0 && pn > s_t124_t0) ? (double)(tn - s_t124_tsc0) / ((pn - s_t124_t0) * 1000.0) : 0.0;
                char fb[700]; int fo = 0; static const char* tn_[8] = {"t0","S16N","F32","F16","U8N","S16","CMP","UB256"};
                for (int ty = 0; ty < 8; ty++) for (int sz = 1; sz <= 4; sz++) if (s_t124_fmt[ty][sz] && fo < 640)
                    fo += snprintf(fb + fo, sizeof fb - fo, " %sx%d=%.0f", tn_[ty], sz, s_t124_fmt[ty][sz] / f);
                fprintf(stderr, "[saud-t124prof] frames=%u per frame: ixtri runs=%.0f index_refs=%.0f unique_decoded=%.0f span=%.0f "
                                "fn_ms=%.2f decode_copy_ms=%.2f nonvfast_verts=%.0f repeat_same_frame=%.0f (exact %.0f) "
                                "repeat_prev_frame=%.0f (exact %.0f) fmt:%s%c",
                        s_t120_frames, s_t124_runs / f, s_t124_refs / f, s_t124_uniq / f, s_t124_span / f,
                        tpm > 0 ? (double)(s_t124_fn_tsc - s_t124_note_tsc) / tpm / f : 0.0, tpm > 0 ? s_t124_dec_tsc / tpm / f : 0.0, s_t124_slow / f,
                        s_t124_rep_same / f, s_t124_rep_same_x / f, s_t124_rep_prev / f, s_t124_rep_prev_x / f, fb, 10);
                s_t124_tsc0 = tn; s_t124_t0 = pn;
                s_t124_refs = s_t124_uniq = s_t124_span = s_t124_runs = s_t124_dec_tsc = s_t124_fn_tsc = s_t124_slow = s_t124_note_tsc = 0;
                s_t124_rep_same = s_t124_rep_same_x = s_t124_rep_prev = s_t124_rep_prev_x = 0; memset(s_t124_fmt, 0, sizeof s_t124_fmt);
            }
            s_t120_frames = 0; s_t120_drawsum = 0; s_t120_exp = s_t120_cb = s_t120_fpk = s_t120_cbcp = s_t120_probe = 0;
            s_t120_nvtx = s_t120_ncb = s_t120_fpk_same = 0; memset(s_t120_path, 0, sizeof s_t120_path);
            s_t120_pr_draws = s_t120_pr_verts = s_t120_pr_hit = s_t120_pr_hitv = s_t120_pr_ahit = s_t120_pr_ahitv = s_t120_pr_skip = s_t120_pr_bytes = 0;
        }
    }
    s_ft_prev_p = now;
    s_ft_l_tex = tex; s_ft_l_vtx = vtx; s_ft_l_pre = pre; s_ft_l_srv = srv; s_ft_l_pso = pso; s_ft_l_gpu = gpu;
    s_ft_l_pc = pc; s_ft_l_pm = pm; s_ft_l_nt = nt; s_ft_l_nv = nv;
    ft_rf_acc = 0.0; ft_wrap_t0 = now;   /* the part of this render_frame after Present belongs to the next frame */
    ft_fence = ft_vs = ft_fp = 0.0; ft_vs_miss = ft_fp_miss = 0; ft_batches = ft_flush = 0; ft_draws = ft_vpverts = 0; ft_draw = 0.0; ft_gpu_busy = ft_gpu_lag = 0.0; ft_gpu_n = 0;
    ft_thread_sample(now, (now - s_ft_t0) * 1000.0, s_ft_base);   /* [sf-ft1810] ~1 ms once per second */
}
/* [sf-pace1801] FPS_CAP and LOG-ONLY pacing counters.
 * FPS_CAP=<f>: at most f presents per second, on an even grid (high-resolution waitable timer).
 * Default 60; FPS_CAP=0 turns it off; any value is accepted. The game only presents on its own flips,
 * so a cap above the game's flip rate (59.94/s on the console) never waits: it cannot add frames. */
static double s_pace_cap_us = -1.0;
static double pace_cap_period_us(void)
{
    if (s_pace_cap_us < 0) {
        const char* e = getenv("FPS_CAP");
        double f = e ? atof(e) : 60.0;
        s_pace_cap_us = (f > 0.0) ? 1000000.0 / f : 0.0;
        printf("[sf-pace1801] FPS_CAP=%s -> %s\n", e ? e : "(default 60)", f > 0.0 ? "on" : "off");
    }
    return s_pace_cap_us;
}
static void pace_be_sleep_us(double us)
{
    static HANDLE t = NULL; static int tried = 0;
    if (us <= 0) return;
    if (!tried) {
        tried = 1;
        t = CreateWaitableTimerExW(NULL, NULL, 0x00000002 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
        if (!t) t = CreateWaitableTimerExW(NULL, NULL, 0, TIMER_ALL_ACCESS);
    }
    if (t) {
        LARGE_INTEGER due; due.QuadPart = -(LONGLONG)(us * 10.0);
        if (SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE)) { WaitForSingleObject(t, 1000); return; }
    }
    Sleep((DWORD)(us / 1000.0));
}
/* LOG-ONLY accounting (stderr every 300 presents unless PACE_LOG_OFF=1). */
static double s_pace_fence_wait_s = 0.0, s_pace_present_s = 0.0, s_pace_cap_wait_s = 0.0;
static unsigned long long s_pace_batches = 0, s_pace_flush_batches = 0, s_pace_nopresent_batches = 0;
static unsigned long long s_pace_hist[8];   /* present-to-present ms: <12,<20,<28,<36,<50,<100,<250,>=250 */
static unsigned long long s_pace_over33 = 0, s_pace_n = 0, s_pace_cap_waits = 0;
static double s_pace_last_present = 0.0, s_pace_win_t0 = 0.0, s_pace_max_iv = 0.0, s_pace_sum_iv = 0.0;
static double s_pace_cap_grid = 0.0;
/* Debug switches read on every draw, quad or bind go through this: getenv
 * takes the CRT environment lock and scans every variable, and a dozen of
 * them per draw was a quarter of God of War HD's drain-thread time (ucrtbase
 * in PS3_SAMPLE_DRAIN). Read once, like the switches that already cache. */
static int env_on(const char* name, int* cache)
{
    if (*cache < 0) *cache = getenv(name) ? 1 : 0;
    return *cache;
}
static int s_env_noalphatest = -1, s_env_vp_nofixproj = -1, s_env_vp_fixproj = -1,
           s_env_vp_attrs = -1, s_env_vtx_dump = -1, s_env_movie_bind = -1;
/* The switches whose VALUE is read, not just their presence, need the string
 * back rather than a flag. The cache starts at (char*)1, which getenv never
 * returns, so a switch that is genuinely unset is still only looked up once. */
static const char* env_str(const char* name, const char** cache)
{
    if (*cache == (const char*)1) *cache = getenv(name);
    return *cache;
}
static const char *s_env_rtt_dump = (const char*)1, *s_env_rtt_pass = (const char*)1,
                  *s_env_rtt_savert = (const char*)1, *s_env_mempeek = (const char*)1,
                  *s_env_rsx_cap = (const char*)1, *s_env_texfmtdbg = (const char*)1;
static void vp_sampler_defaults(void);
/* RENDERDOC_DLL=<path to renderdoc.dll>: load RenderDoc's capture layer before
 * the device exists, and after each CELLMARK_DUMP capture the next frame that
 * carries at least CELLMARK_DUMP_MINDRAWS draws, up to RENDERDOC_MAX captures
 * (default 2), as RENDERDOC_DIR/gcm_*.rdc (default directory "rdoc"). The
 * in-application API is a table of function pointers (renderdoc_app.h,
 * RENDERDOC_API_1_6_0); only the slots used here are named. */
typedef int (__cdecl* rdoc_get_api_fn)(int version, void** out);
static void** s_rdoc;
static int    s_rdoc_pending, s_rdoc_active, s_rdoc_done, s_rdoc_max;
enum { RDOC_SET_CAPTURE_PATH = 11, RDOC_START_FRAME = 19, RDOC_END_FRAME = 21 };

static void rdoc_load(void)
{
    const char* dll = getenv("RENDERDOC_DLL");
    if (!dll || !*dll) return;
    HMODULE m = LoadLibraryA(dll);
    rdoc_get_api_fn get = m ? (rdoc_get_api_fn)(void*)GetProcAddress(m, "RENDERDOC_GetAPI") : NULL;
    void* api = NULL;
    if (!get || !get(10600, &api) || !api) {
        printf("[rdoc] cannot load RenderDoc from %s%c", dll, 10);
        return;
    }
    s_rdoc = (void**)api;
    const char* dir = getenv("RENDERDOC_DIR");
    char tmpl[512];
    snprintf(tmpl, sizeof tmpl, "%s/gcm", dir && *dir ? dir : "rdoc");
    ((void (__cdecl*)(const char*))s_rdoc[RDOC_SET_CAPTURE_PATH])(tmpl);
    const char* mx = getenv("RENDERDOC_MAX");
    s_rdoc_max = mx ? atoi(mx) : 2;
    printf("[rdoc] RenderDoc loaded; up to %d captures as %s_*.rdc%c", s_rdoc_max, tmpl, 10);
}

static void rdoc_frame_begin(u32 draws)
{
    static int mind = -1;
    if (mind < 0) { const char* e = getenv("CELLMARK_DUMP_MINDRAWS"); mind = e ? atoi(e) : 0; }
    if (!s_rdoc || !s_rdoc_pending || draws < (u32)mind) return;
    ((void (__cdecl*)(void*, void*))s_rdoc[RDOC_START_FRAME])(NULL, NULL);
    s_rdoc_pending = 0;
    s_rdoc_active = 1;
}

static void rdoc_frame_end(void)
{
    if (!s_rdoc_active) return;
    const u32 ok = ((u32 (__cdecl*)(void*, void*))s_rdoc[RDOC_END_FRAME])(NULL, NULL);
    s_rdoc_active = 0;
    s_rdoc_done++;
    printf("[rdoc] capture %d %s%c", s_rdoc_done, ok ? "written" : "FAILED", 10);
}

/* While RenderDoc is loaded, name a D3D12 object after the guest data it holds
 * (texture offset and format, render-target offset, fragment program), so a
 * capture reads in guest terms. */
static void rdoc_name(ID3D12Object* o, const char* fmt, ...)
{
    if (!s_rdoc || !o) return;
    char s[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s, sizeof s, fmt, ap);
    va_end(ap);
    WCHAR w[160];
    MultiByteToWideChar(CP_ACP, 0, s, -1, w, 160);
    o->lpVtbl->SetName(o, w);
}

static void rdoc_request(void)
{
    if (s_rdoc && !s_rdoc_pending && !s_rdoc_active && s_rdoc_done < s_rdoc_max) s_rdoc_pending = 1;
}


/* DBG_LOCK: running clip-space centroid of the tracked mesh (RSX_DBG_VTX's
 * texture), so the debug camera can follow it. The ducks are driven by the
 * physics sim and drift every frame, so a fixed DBG_CENTER loses them as soon
 * as the magnification is high enough to make one recognisable. */
static float s_lock_x = 0.0f, s_lock_y = 0.0f;
static int   s_lock_valid = 0;
/* Accumulated over one frame, published at the frame boundary. Averaging as the
 * frame is recorded makes the aim wander while it is being used, which at high
 * magnification walks the target off-screen entirely. */
static double s_lock_sx = 0.0, s_lock_sy = 0.0;
static u32    s_lock_n  = 0;

/* ---------------------------------------------------------------------------
 * Win32 window
 * -----------------------------------------------------------------------*/

/* ---- [sf-hidpi 1794] SF_HIDPI=1: DPI-aware borderless window + whole-number-scale present ----
 * The exe is DPI-unaware, so on a 300% Windows scale the 1280x720 window is
 * bitmap-stretched by Windows (soft, and squashed vertically once the window is
 * taller than the work area). With SF_HIDPI=1: the process is per-monitor DPI
 * aware, the window is a borderless popup covering its monitor at physical size,
 * the swap chain is the monitor size, and the game keeps rendering into its own
 * 1280x720 colour buffers (render_targets[], now committed textures). Right before
 * Present each frame is drawn into the swap-chain buffer at the largest whole-number
 * scale that fits (x3 on 3840x2160): one game pixel -> scale x scale screen pixels via
 * a texel Load (no filtering), centred, black around it. Unset = unchanged path. */
typedef struct {
    int  on;
    LONG mx, my;              /* monitor origin (physical px) */
    u32  bw, bh;              /* swap-chain size = monitor size (physical px) */
    u32  gw, gh, scale, ox, oy;
    int  fit; u32 iw, ih; float ratio;   /* [saud-t126] image rectangle size, scaled-to-fit mode, game px per screen px */
    const char* aware;
    ID3D12Resource*            bb[FRAME_COUNT];
    ID3D12DescriptorHeap*      rtv;
    ID3D12DescriptorHeap*      srv;
    u32                        rtv_inc, srv_inc;
    ID3D12RootSignature*       rs;
    ID3D12PipelineState*       pso;
    ID3D12CommandAllocator*    alloc[FRAME_COUNT];
    ID3D12GraphicsCommandList* cl;
    u64                        frames;
} SfHiDpi;
static SfHiDpi s_hd;
static u32 s_rs = 1;   /* [sf-rscale] native render scale (1 = off), fixed in hidpi_setup before the device exists */
static inline u32 RS(void) { return s_rs; }
/* [saud-t123-af] anisotropic filtering override (rc18 [sf-quality] SF_ANISO, generic): -1 = read SF_ANISO once; 0 = the guest's
 * own sampler state; 2..16 = that many taps on every bilinear / trilinear guest sampler. The level is part of the sampler key, so a
 * live change (F10 menu) only creates new descriptors and never rewrites one the GPU may still be reading. */
static volatile int s_t123_af = -1;
static int t123_af_level(void)
{
    if (s_t123_af < 0) { const char* e = getenv("SF_ANISO"); int v = e ? atoi(e) : 0; v = v < 2 ? 0 : v > 16 ? 16 : v;
        s_t123_af = v; fprintf(stderr, "[saud-t123-af] anisotropic filtering: %s (SF_ANISO=%s)%c", v ? "override" : "guest state", e ? e : "unset", 10);
        if (v) fprintf(stderr, "[saud-t123-af] %dx anisotropic on bilinear/trilinear samplers%c", v, 10); }
    return s_t123_af;
}
/* [saud-t123-aa] FXAA-style edge anti-aliasing in the SF_HIDPI present pass (rc18 [sf-aa] SF_AA, generic): -1 = read SF_AA once. */
static volatile int s_t123_aa = -1;
static int t123_aa_on(void)
{
    if (s_t123_aa < 0) { const char* e = getenv("SF_AA"); s_t123_aa = (e && *e && *e != '0') ? 1 : 0;
        fprintf(stderr, "[saud-t123-aa] anti-aliasing: %s%c", s_t123_aa ? "FXAA (SF_HIDPI present pass)" : "off", 10); }
    return s_t123_aa;
}

/* [saud-t126] image rectangle for a swap chain of bw x bh: whole-number scale when it fills (almost) as much as a fit would, else scaled to fit. */
static void t126_layout(u32 bw, u32 bh)
{
    s_hd.bw = bw; s_hd.bh = bh;
    const u32 gw = s_hd.gw, gh = s_hd.gh;
    const double fx = (double)bw / gw, fy = (double)bh / gh, f = fx < fy ? fx : fy;
    const u32 sx = bw / gw, sy = bh / gh, sc = sx < sy ? sx : sy;
    if (sc >= 1 && (double)sc >= 0.9 * f) { s_hd.fit = 0; s_hd.scale = sc; s_hd.iw = gw * sc; s_hd.ih = gh * sc; }
    else {
        s_hd.fit = 1; s_hd.scale = sc ? sc : 1; s_hd.iw = (u32)(gw * f + 0.5); s_hd.ih = (u32)(gh * f + 0.5);
        if (s_hd.iw < 1) s_hd.iw = 1; if (s_hd.ih < 1) s_hd.ih = 1; if (s_hd.iw > bw) s_hd.iw = bw; if (s_hd.ih > bh) s_hd.ih = bh;
        s_hd.ratio = (float)gw / (float)s_hd.iw;
    }
    s_hd.ox = (bw - s_hd.iw) / 2; s_hd.oy = (bh - s_hd.ih) / 2;
}
static void hidpi_setup(u32 gw, u32 gh)
{
    const char* e = getenv("SF_HIDPI");
    if (!e || *e != '1') return;
    typedef BOOL   (WINAPI *PFN_SPDAC)(HANDLE);
    typedef HANDLE (WINAPI *PFN_STDAC)(HANDLE);
    HMODULE u = GetModuleHandleA("user32.dll");
    PFN_SPDAC spdac = u ? (PFN_SPDAC)GetProcAddress(u, "SetProcessDpiAwarenessContext") : NULL;
    PFN_STDAC stdac = u ? (PFN_STDAC)GetProcAddress(u, "SetThreadDpiAwarenessContext") : NULL;
    const HANDLE PMV2 = (HANDLE)(intptr_t)-4;   /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
    if (spdac && spdac(PMV2))      s_hd.aware = "process per-monitor-v2";
    else if (stdac && stdac(PMV2)) s_hd.aware = "thread per-monitor-v2";
    else { fprintf(stderr, "[sf-hidpi] could not become DPI aware (err %lu): SF_HIDPI ignored\n", GetLastError()); return; }
    POINT pt = {0, 0};
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
    if (!mon || !GetMonitorInfoA(mon, &mi)) { fprintf(stderr, "[sf-hidpi] no monitor info: SF_HIDPI ignored\n"); return; }
    u32 mw = (u32)(mi.rcMonitor.right - mi.rcMonitor.left), mh = (u32)(mi.rcMonitor.bottom - mi.rcMonitor.top);
    if (mw < gw || mh < gh) { fprintf(stderr, "[sf-hidpi] monitor %ux%u smaller than game %ux%u: SF_HIDPI ignored\n", mw, mh, gw, gh); return; }
    { const char* rse = getenv("SF_RENDER_SCALE"); int rs = rse ? atoi(rse) : 1;   /* [sf-rscale] */
      if (rs < 1) rs = 1; if (rs > 4) rs = 4;
      while (rs > 1 && (mw < gw * (u32)rs || mh < gh * (u32)rs)) rs--;
      s_rs = (u32)rs; gw *= s_rs; gh *= s_rs;
      fprintf(stderr, "[sf-rscale] render scale x%u: guest %ux%u rendered natively at %ux%u (SF_RENDER_SCALE)\n", s_rs, gw / s_rs, gh / s_rs, gw, gh); }
    u32 sx = mw / gw, sy = mh / gh;
    s_hd.scale = sx < sy ? sx : sy;
    s_hd.mx = mi.rcMonitor.left; s_hd.my = mi.rcMonitor.top;
    s_hd.bw = mw; s_hd.bh = mh; s_hd.gw = gw; s_hd.gh = gh;
    s_hd.ox = (mw - gw * s_hd.scale) / 2; s_hd.oy = (mh - gh * s_hd.scale) / 2;
    s_hd.on = 1;
    fprintf(stderr, "[sf-hidpi] on (%s): monitor %ux%u at (%ld,%ld); game %ux%u x%u -> image %ux%u at (%u,%u)\n",
            s_hd.aware, mw, mh, (long)s_hd.mx, (long)s_hd.my, gw, gh, s_hd.scale,
            gw * s_hd.scale, gh * s_hd.scale, s_hd.ox, s_hd.oy);
}

/* The game's colour buffer i: a 1280x720 committed texture instead of swap-chain buffer i. */
static HRESULT hidpi_make_game_rt(u32 i, u32 w, u32 h)
{
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td; memset(&td, 0, sizeof td);
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    td.Width = w; td.Height = h; td.DepthOrArraySize = 1; td.MipLevels = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
    td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    td.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    return s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
        D3D12_RESOURCE_STATE_PRESENT, NULL, &IID_ID3D12Resource, (void**)&s_d3d.render_targets[i]);
}

static int hidpi_init_present(void)
{
    t126_layout(s_hd.bw, s_hd.bh);   /* [saud-t126] */
    ID3D12Device* d = s_d3d.device;
    HRESULT hr;
    D3D12_DESCRIPTOR_HEAP_DESC hd; memset(&hd, 0, sizeof hd);
    hd.NumDescriptors = FRAME_COUNT; hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    if (FAILED(d->lpVtbl->CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_hd.rtv))) return -1;
    hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV; hd.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
    if (FAILED(d->lpVtbl->CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_hd.srv))) return -1;
    s_hd.rtv_inc = d->lpVtbl->GetDescriptorHandleIncrementSize(d, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    s_hd.srv_inc = d->lpVtbl->GetDescriptorHandleIncrementSize(d, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
    D3D12_CPU_DESCRIPTOR_HANDLE rh, sh;
    s_hd.rtv->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_hd.rtv, &rh);
    s_hd.srv->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_hd.srv, &sh);
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        if (FAILED(s_d3d.swap_chain->lpVtbl->GetBuffer(s_d3d.swap_chain, i, &IID_ID3D12Resource, (void**)&s_hd.bb[i]))) return -1;
        d->lpVtbl->CreateRenderTargetView(d, s_hd.bb[i], NULL, rh);
        rh.ptr += s_hd.rtv_inc;
        D3D12_SHADER_RESOURCE_VIEW_DESC sv; memset(&sv, 0, sizeof sv);
        sv.Format = DXGI_FORMAT_R8G8B8A8_UNORM; sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
        sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING; sv.Texture2D.MipLevels = 1;
        d->lpVtbl->CreateShaderResourceView(d, s_d3d.render_targets[i], &sv, sh);
        sh.ptr += s_hd.srv_inc;
        if (FAILED(d->lpVtbl->CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT,
                &IID_ID3D12CommandAllocator, (void**)&s_hd.alloc[i]))) return -1;
    }
    if (FAILED(d->lpVtbl->CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_hd.alloc[0], NULL,
            &IID_ID3D12GraphicsCommandList, (void**)&s_hd.cl))) return -1;
    s_hd.cl->lpVtbl->Close(s_hd.cl);

    D3D12_DESCRIPTOR_RANGE rg; memset(&rg, 0, sizeof rg);
    rg.RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV; rg.NumDescriptors = 1;
    D3D12_ROOT_PARAMETER rp[2]; memset(rp, 0, sizeof rp);
    rp[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
    rp[0].Constants.ShaderRegister = 0; rp[0].Constants.Num32BitValues = 8;   /* [saud-t126] k + m */
    rp[0].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
    rp[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
    rp[1].DescriptorTable.NumDescriptorRanges = 1; rp[1].DescriptorTable.pDescriptorRanges = &rg;
    rp[1].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
    D3D12_ROOT_SIGNATURE_DESC rd; memset(&rd, 0, sizeof rd);
    rd.NumParameters = 2; rd.pParameters = rp;
    ID3DBlob* sig = NULL; ID3DBlob* err = NULL;
    hr = D3D12SerializeRootSignature(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &sig, &err);
    if (FAILED(hr)) { fprintf(stderr, "[sf-hidpi] root sig: %s\n", err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?"); return -1; }
    hr = d->lpVtbl->CreateRootSignature(d, 0, sig->lpVtbl->GetBufferPointer(sig), sig->lpVtbl->GetBufferSize(sig),
                                        &IID_ID3D12RootSignature, (void**)&s_hd.rs);
    sig->lpVtbl->Release(sig);
    if (FAILED(hr)) return -1;

    static const char vs[] =
        "float4 main(uint id : SV_VertexID) : SV_Position {\n"
        "  float2 p = float2((id << 1) & 2, id & 2);\n"
        "  return float4(p * float2(2, -2) + float2(-1, 1), 0, 1); }\n";
    static const char ps[] =
        "Texture2D<float4> t : register(t0);\n"
        "cbuffer C : register(b0) { int4 k; float4 m; };\n"   /* k = offset x, offset y, scale, filter (0 point, 1 bilinear [sf-1806b]) */
        "float4 main(float4 pos : SV_Position) : SV_Target {\n"
        "  if (k.w & 4) {\n"   /* [saud-t126] scaled-to-fit (windowed): m.x = game px per screen px; box downscale, bilinear upscale */
        "    uint tw, th; t.GetDimensions(tw, th); int2 mx = int2((int)tw - 1, (int)th - 1);\n"
        "    float r = m.x; float2 src = (pos.xy - (float2)k.xy) * r;\n"
        "    if (r <= 1.0) {\n"
        "      float2 f = src - 0.5; float2 b = floor(f); float2 a = f - b;\n"
        "      int2 p0 = clamp((int2)b, int2(0, 0), mx), p1 = clamp((int2)b + 1, int2(0, 0), mx);\n"
        "      float3 c00 = t.Load(int3(p0.x, p0.y, 0)).rgb, c10 = t.Load(int3(p1.x, p0.y, 0)).rgb;\n"
        "      float3 c01 = t.Load(int3(p0.x, p1.y, 0)).rgb, c11 = t.Load(int3(p1.x, p1.y, 0)).rgb;\n"
        "      return float4(lerp(lerp(c00, c10, a.x), lerp(c01, c11, a.x), a.y), 1); }\n"
        "    int n = min(4, (int)ceil(r)); float3 acc = float3(0, 0, 0);\n"
        "    for (int j = 0; j < n; j++) for (int i = 0; i < n; i++) {\n"
        "      float2 o = (float2(i, j) + 0.5) / n - 0.5;\n"
        "      acc += t.Load(int3(clamp((int2)floor(src + o * r), int2(0, 0), mx), 0)).rgb; }\n"
        "    return float4(acc / (float)(n * n), 1); }\n"
        "  if (k.w & 2) {\n"   /* [saud-t123-aa] edge AA on the game grid at this pixel (bit 1), then point/bilinear as before */
        "    uint aw, ah; t.GetDimensions(aw, ah); int2 mx = int2((int)aw - 1, (int)ah - 1);\n"
        "    int2 c0 = clamp((int2(pos.xy) - k.xy) / k.z, int2(0, 0), mx);\n"
        "    float3 L3 = float3(0.299, 0.587, 0.114);\n"
        "    float3 cM = t.Load(int3(c0, 0)).rgb;\n"
        "    float3 cN = t.Load(int3(clamp(c0 + int2(0, -1), int2(0, 0), mx), 0)).rgb, cS = t.Load(int3(clamp(c0 + int2(0, 1), int2(0, 0), mx), 0)).rgb;\n"
        "    float3 cW = t.Load(int3(clamp(c0 + int2(-1, 0), int2(0, 0), mx), 0)).rgb, cE = t.Load(int3(clamp(c0 + int2(1, 0), int2(0, 0), mx), 0)).rgb;\n"
        "    float lM = dot(cM, L3), lN = dot(cN, L3), lS = dot(cS, L3), lW = dot(cW, L3), lE = dot(cE, L3);\n"
        "    float lmin = min(lM, min(min(lN, lS), min(lW, lE))), lmax = max(lM, max(max(lN, lS), max(lW, lE)));\n"
        "    if (lmax - lmin > max(0.0625, lmax * 0.166)) {\n"
        "      float lNW = dot(t.Load(int3(clamp(c0 + int2(-1, -1), int2(0, 0), mx), 0)).rgb, L3), lNE = dot(t.Load(int3(clamp(c0 + int2(1, -1), int2(0, 0), mx), 0)).rgb, L3);\n"
        "      float lSW = dot(t.Load(int3(clamp(c0 + int2(-1, 1), int2(0, 0), mx), 0)).rgb, L3), lSE = dot(t.Load(int3(clamp(c0 + int2(1, 1), int2(0, 0), mx), 0)).rgb, L3);\n"
        "      float2 dir = float2(-((lNW + lNE) - (lSW + lSE)), (lNW + lSW) - (lNE + lSE));\n"
        "      float red = max((lNW + lNE + lSW + lSE) * 0.03125, 1.0 / 128.0);\n"
        "      dir = clamp(dir / (min(abs(dir.x), abs(dir.y)) + red), -4.0, 4.0);\n"
        "      float2 p = (float2)c0 + 0.5;\n"
        "      float3 a1 = t.Load(int3(clamp((int2)(p + dir * (1.0 / 3.0 - 0.5)), int2(0, 0), mx), 0)).rgb;\n"
        "      float3 a2 = t.Load(int3(clamp((int2)(p + dir * (2.0 / 3.0 - 0.5)), int2(0, 0), mx), 0)).rgb;\n"
        "      float3 b1 = t.Load(int3(clamp((int2)(p + dir * -0.5), int2(0, 0), mx), 0)).rgb;\n"
        "      float3 b2 = t.Load(int3(clamp((int2)(p + dir * 0.5), int2(0, 0), mx), 0)).rgb;\n"
        "      float3 rA = 0.5 * (a1 + a2), rB = 0.5 * rA + 0.25 * (b1 + b2); float lB = dot(rB, L3);\n"
        "      return float4((lB < lmin || lB > lmax) ? rA : rB, 1); }\n"
        "    if ((k.w & 1) == 0) return float4(cM, 1); }\n"
        "  if ((k.w & 1) == 0) {\n"
        "    int2 q = (int2(pos.xy) - k.xy) / k.z;\n"
        "    return float4(t.Load(int3(q, 0)).rgb, 1); }\n"
        "  uint tw, th; t.GetDimensions(tw, th);\n"
        "  float2 f = (pos.xy - (float2)k.xy) / (float)k.z - 0.5;\n"
        "  float2 b = floor(f); float2 a = f - b;\n"
        "  int2 mx = int2((int)tw - 1, (int)th - 1);\n"
        "  int2 p0 = clamp((int2)b, int2(0, 0), mx), p1 = clamp((int2)b + 1, int2(0, 0), mx);\n"
        "  float3 c00 = t.Load(int3(p0.x, p0.y, 0)).rgb, c10 = t.Load(int3(p1.x, p0.y, 0)).rgb;\n"
        "  float3 c01 = t.Load(int3(p0.x, p1.y, 0)).rgb, c11 = t.Load(int3(p1.x, p1.y, 0)).rgb;\n"
        "  return float4(lerp(lerp(c00, c10, a.x), lerp(c01, c11, a.x), a.y), 1); }\n";
    ID3DBlob *vb = NULL, *pb = NULL;
    if (FAILED(D3DCompile(vs, sizeof vs - 1, "sf_hidpi_vs", NULL, NULL, "main", "vs_5_0", 0, 0, &vb, &err)) ||
        FAILED(D3DCompile(ps, sizeof ps - 1, "sf_hidpi_ps", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &err))) {
        fprintf(stderr, "[sf-hidpi] shader: %s\n", err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?");
        return -1;
    }
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd; memset(&pd, 0, sizeof pd);
    pd.pRootSignature = s_hd.rs;
    pd.VS.pShaderBytecode = vb->lpVtbl->GetBufferPointer(vb); pd.VS.BytecodeLength = vb->lpVtbl->GetBufferSize(vb);
    pd.PS.pShaderBytecode = pb->lpVtbl->GetBufferPointer(pb); pd.PS.BytecodeLength = pb->lpVtbl->GetBufferSize(pb);
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = 0xFFFFFFFFu;
    pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    pd.RasterizerState.DepthClipEnable = TRUE;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = 1; pd.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
    pd.SampleDesc.Count = 1;
    hr = d->lpVtbl->CreateGraphicsPipelineState(d, &pd, &IID_ID3D12PipelineState, (void**)&s_hd.pso);
    vb->lpVtbl->Release(vb); pb->lpVtbl->Release(pb);
    if (FAILED(hr)) { fprintf(stderr, "[sf-hidpi] PSO failed 0x%08lX\n", hr); return -1; }
    return 0;
}

static void hidpi_log_window(void)
{
    typedef UINT (WINAPI *PFN_GDFW)(HWND);
    HMODULE u = GetModuleHandleA("user32.dll");
    PFN_GDFW gdfw = u ? (PFN_GDFW)GetProcAddress(u, "GetDpiForWindow") : NULL;
    UINT dpi = gdfw ? gdfw(s_d3d.hwnd) : 0;
    RECT cr; memset(&cr, 0, sizeof cr); GetClientRect(s_d3d.hwnd, &cr);
    DXGI_SWAP_CHAIN_DESC1 d1; memset(&d1, 0, sizeof d1);
    s_d3d.swap_chain->lpVtbl->GetDesc1(s_d3d.swap_chain, &d1);
    D3D12_RESOURCE_DESC gd;
    s_d3d.render_targets[0]->lpVtbl->GetDesc(s_d3d.render_targets[0], &gd);
    fprintf(stderr, "[sf-hidpi] window dpi=%u (%u%%) client %ldx%ld; swapchain backbuffer %ux%u; game colour buffer %llux%u; scale x%u; image %ux%u at (%u,%u); letterbox %ux%u\n",
            dpi, dpi * 100 / 96, (long)(cr.right - cr.left), (long)(cr.bottom - cr.top),
            d1.Width, d1.Height, (unsigned long long)gd.Width, gd.Height, s_hd.scale,
            s_hd.gw * s_hd.scale, s_hd.gh * s_hd.scale, s_hd.ox, s_hd.oy,
            s_hd.bw - s_hd.gw * s_hd.scale, s_hd.bh - s_hd.gh * s_hd.scale);
}

/* Draw game buffer fi into swap-chain buffer fi (both in PRESENT here), on the same queue, before Present. */
static void hidpi_upscale(u32 fi, u32 dfi)   /* [saud-t126] game buffer fi -> swap-chain buffer dfi */
{
    ID3D12GraphicsCommandList* cl = s_hd.cl;
    s_hd.alloc[fi]->lpVtbl->Reset(s_hd.alloc[fi]);
    cl->lpVtbl->Reset(cl, s_hd.alloc[fi], s_hd.pso);
    D3D12_RESOURCE_BARRIER b[2]; memset(b, 0, sizeof b);
    b[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b[0].Transition.pResource = s_d3d.render_targets[fi];
    b[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b[0].Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
    b[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    b[1] = b[0];
    b[1].Transition.pResource = s_hd.bb[dfi];
    b[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    cl->lpVtbl->ResourceBarrier(cl, 2, b);
    D3D12_CPU_DESCRIPTOR_HANDLE rh;
    s_hd.rtv->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_hd.rtv, &rh);
    rh.ptr += (SIZE_T)dfi * s_hd.rtv_inc;
    static const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    cl->lpVtbl->ClearRenderTargetView(cl, rh, black, 0, NULL);
    cl->lpVtbl->OMSetRenderTargets(cl, 1, &rh, FALSE, NULL);
    ID3D12DescriptorHeap* hp[1] = { s_hd.srv };
    cl->lpVtbl->SetDescriptorHeaps(cl, 1, hp);
    cl->lpVtbl->SetGraphicsRootSignature(cl, s_hd.rs);
    static int s_bil = -1;   /* [sf-1806b] SF1806_HIDPI_BILINEAR=1: opt-in bilinear; default point */
    if (s_bil < 0) { const char* e = getenv("SF1806_HIDPI_BILINEAR"); s_bil = (e && e[0] == '1') ? 1 : 0;
        fprintf(stderr, "[sf-1806b] HiDPI upscale filter: %s%c", s_bil ? "bilinear (SF1806_HIDPI_BILINEAR=1)" : "point (default)", 10); }
    u32 k[8] = { s_hd.ox, s_hd.oy, s_hd.scale, (u32)s_bil | (t123_aa_on() ? 2u : 0u) | (s_hd.fit ? 4u : 0u) };   /* [saud-t123-aa] bit 1, [saud-t126] bit 2 = fit */
    { float rt = s_hd.fit ? s_hd.ratio : 1.0f; memcpy(&k[4], &rt, 4); k[5] = k[6] = k[7] = 0; }
    cl->lpVtbl->SetGraphicsRoot32BitConstants(cl, 0, 8, k, 0);
    D3D12_GPU_DESCRIPTOR_HANDLE gh;
    s_hd.srv->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_hd.srv, &gh);
    gh.ptr += (UINT64)fi * s_hd.srv_inc;
    cl->lpVtbl->SetGraphicsRootDescriptorTable(cl, 1, gh);
    const u32 iw = s_hd.iw, ih = s_hd.ih;   /* [saud-t126] */
    D3D12_VIEWPORT vp = { (float)s_hd.ox, (float)s_hd.oy, (float)iw, (float)ih, 0.0f, 1.0f };
    D3D12_RECT sc = { (LONG)s_hd.ox, (LONG)s_hd.oy, (LONG)(s_hd.ox + iw), (LONG)(s_hd.oy + ih) };
    cl->lpVtbl->RSSetViewports(cl, 1, &vp);
    cl->lpVtbl->RSSetScissorRects(cl, 1, &sc);
    cl->lpVtbl->IASetPrimitiveTopology(cl, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    cl->lpVtbl->DrawInstanced(cl, 3, 1, 0, 0);
    b[0].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE; b[0].Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    b[1].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;         b[1].Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    cl->lpVtbl->ResourceBarrier(cl, 2, b);
    cl->lpVtbl->Close(cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
    if (s_hd.frames++ == 0)
        fprintf(stderr, "[sf-hidpi] first scaled present: game %ux%u -> backbuffer %ux%u, image %ux%u at (%u,%u), point (texel Load) x%u\n",
                s_hd.gw, s_hd.gh, s_hd.bw, s_hd.bh, iw, ih, s_hd.ox, s_hd.oy, s_hd.scale);
}
/* ---- end [sf-hidpi 1794] ---- */

/* ===== [saud-t123-shot] [saud-t123-menu] [saud-t123-ini] T-123 rc18 port (generic, English only) ===== */
static void wait_for_gpu(void);
/* ===== [saud-t127] shared state: HDR10 output + frame generation (implementation in the [saud-t127] block further below) =====
 * Clean-room, MIT-compatible code written for this port; nothing copied from any emulator or SDK sample.
 * HDR10 follows Saud's own Strikeforce [sf-dhx] design: in HDR the swap chain is R10G10B10A2 + ST.2084/Rec.2020 and s_hd.bb[] become
 * 8-bit compose buffers (game image + F10 / Save Slots / FPS overlays exactly as in SDR), encoded to PQ by one pass right before Present. */
static volatile int  s_t127_hdr_on = 0;           /* the swap chain is HDR10 right now */
static volatile LONG s_t127_hdr_req = -1;         /* -1 nothing new; 0 / 1 wanted: applied by the presenting thread at the safe point */
static volatile int  s_t127_hdr_want = 0;         /* SAUD_HDR10 / F10 row HDR10 */
static volatile int  s_t127_hdr_disp = -1;        /* Windows HDR for the window's screen: 1 on, 0 off, -1 unknown */
static float s_t127_hdr_white = 200.0f, s_t127_hdr_peak = 1000.0f, s_t127_hdr_maxnits = 0.0f;
static float s_t127_hdr_white_env = 0.0f, s_t127_hdr_peak_req = 1000.0f, s_t127_hdr_sdrwhite = 0.0f;   /* [saud-t127] SAUD_HDR_WHITE override, requested peak, Windows SDR white level */
static ID3D12Resource* s_t127_sc[FRAME_COUNT];    /* HDR: the real R10G10B10A2 swap-chain buffers */
static volatile int  s_t127_fg_owner = 0;         /* 1 = the frame-generation thread presents; the render thread only hands over game frames */
static volatile int  s_t127_fg_target = 0;        /* SAUD_FG_TARGET: 0 off, 60 / 120 / 144 presented frames per second */
static volatile int  s_t127_gfps = -1;            /* real game frames (RSX flips) per second, measured over 0.5 s */
static DWORD s_t127_fg_tid = 0;
static void t127_idle(void);                      /* frame-generation thread: wait until the queue is idle (its own fence) */
static int  t127_hdr_decide(LONG req);
static HRESULT t127_make_compose(u32 i, u32 w, u32 h);
static void t127_hdr_views(void);
static void t127_set_fg(int target);
/* ===== [saud-t126] live display mode (Windowed <-> Borderless), live swap-chain resize =====
 * Only when the process started with SF_HIDPI=1 (the present-pass architecture: the game keeps rendering into its own colour
 * buffers, a final pass draws them into the swap-chain buffer). The window style / position change runs on the window's own
 * thread (the wndproc: F10 menu row, Alt+Enter); WM_SIZE only records the new client size. The render thread applies it at one
 * safe point right before the present pass: wait for the GPU, release the swap-chain buffers, ResizeBuffers, recreate the RTVs,
 * recompute the image rectangle. Window drag-resizing goes through the same path. */
static volatile LONG s_t126_ready = 0, s_t126_dirty = 0; static volatile u32 s_t126_want_w = 0, s_t126_want_h = 0;
static int s_t126_is_borderless = 1, s_t126_has_saved = 0; static RECT s_t126_saved;
static void t126_frame(HWND h, DWORD style, LONG* fw, LONG* fh)
{
    typedef BOOL (WINAPI *PFN_ADJ)(LPRECT, DWORD, BOOL, DWORD, UINT); typedef UINT (WINAPI *PFN_DPI)(HWND);
    HMODULE u = GetModuleHandleA("user32.dll"); RECT fr = { 0, 0, 0, 0 };
    PFN_ADJ adj = u ? (PFN_ADJ)GetProcAddress(u, "AdjustWindowRectExForDpi") : NULL; PFN_DPI gd = u ? (PFN_DPI)GetProcAddress(u, "GetDpiForWindow") : NULL;
    UINT dpi = (gd && h) ? gd(h) : 0; if (!dpi) dpi = 96;
    if (adj) adj(&fr, style, FALSE, 0, dpi); else AdjustWindowRect(&fr, style, FALSE);
    *fw = fr.right - fr.left; *fh = fr.bottom - fr.top;
}
/* default windowed rectangle: 1920 px wide client (game aspect) if it fits the monitor work area, else the largest that fits; centred */
static void t126_default_rect(HWND h, HMONITOR mon, LONG* x, LONG* y, LONG* ww, LONG* wh)
{
    MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; RECT wa;
    if (mon && GetMonitorInfoA(mon, &mi)) wa = mi.rcWork; else SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    LONG fw, fh; t126_frame(h, WS_OVERLAPPEDWINDOW, &fw, &fh);
    const LONG aw = (wa.right - wa.left) - fw, ah = (wa.bottom - wa.top) - fh;
    const u32 gw = s_hd.gw ? s_hd.gw : 16, gh = s_hd.gh ? s_hd.gh : 9;
    LONG cw = 1920, ch = (LONG)((long long)1920 * gh / gw);
    if (aw > 0 && ah > 0 && (cw > aw || ch > ah)) {
        if ((long long)aw * gh <= (long long)ah * gw) { cw = aw; ch = (LONG)((long long)aw * gh / gw); }
        else { ch = ah; cw = (LONG)((long long)ah * gw / gh); } }
    *ww = cw + fw; *wh = ch + fh;
    *x = wa.left + ((wa.right - wa.left) - *ww) / 2; *y = wa.top + ((wa.bottom - wa.top) - *wh) / 2;
}
/* window thread only. 1 = borderless popup over the monitor the window is on, 0 = normal framed window (restores the last windowed rectangle). */
static void t126_window_apply(int borderless)
{
    HWND h = s_d3d.hwnd; if (!h || !s_hd.on || !s_t126_ready) return;
    HMONITOR mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; if (!mon || !GetMonitorInfoA(mon, &mi)) return;
    if (borderless) {
        if (!s_t126_is_borderless) { GetWindowRect(h, &s_t126_saved); s_t126_has_saved = 1; }
        SetWindowLongPtrA(h, GWL_STYLE, (LONG_PTR)(WS_POPUP | WS_VISIBLE));
        s_hd.mx = mi.rcMonitor.left; s_hd.my = mi.rcMonitor.top;
        SetWindowPos(h, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                     SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    } else {
        LONG x, y, w, hh;
        if (s_t126_has_saved && s_t126_saved.right - s_t126_saved.left >= 320 && s_t126_saved.bottom - s_t126_saved.top >= 240) {
            x = s_t126_saved.left; y = s_t126_saved.top; w = s_t126_saved.right - s_t126_saved.left; hh = s_t126_saved.bottom - s_t126_saved.top; }
        else t126_default_rect(h, mon, &x, &y, &w, &hh);
        SetWindowLongPtrA(h, GWL_STYLE, (LONG_PTR)(WS_OVERLAPPEDWINDOW | WS_VISIBLE));
        SetWindowPos(h, HWND_TOP, x, y, w, hh, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    }
    s_t126_is_borderless = borderless;
    fprintf(stderr, "[saud-t126] display mode -> %s%c", borderless ? "Borderless Fullscreen" : "Windowed", 10);
}
/* render thread or frame-generation thread (whichever presents), right before the present pass of a frame.
 * Applies a pending window resize and a pending HDR10 <-> SDR switch. Returns the swap-chain buffer index to draw into. */
static u32 t126_present_prepare(u32 fi)
{
    (void)fi;
    const LONG hq = s_t127_hdr_req;
    if (!s_t126_dirty && hq < 0) return s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain);   /* [saud-t127] */
    u32 w = s_hd.bw, h = s_hd.bh;
    if (s_t126_dirty) { w = s_t126_want_w; h = s_t126_want_h; InterlockedExchange(&s_t126_dirty, 0); }
    if (w < 64 || h < 64) { w = s_hd.bw; h = s_hd.bh; }
    int hdr = s_t127_hdr_on;
    if (hq >= 0) { InterlockedExchange(&s_t127_hdr_req, -1); hdr = t127_hdr_decide(hq); }   /* [saud-t127] */
    if (w == s_hd.bw && h == s_hd.bh && hdr == s_t127_hdr_on) return s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain);
    if (GetCurrentThreadId() == s_t127_fg_tid) t127_idle(); else wait_for_gpu();   /* nothing in flight uses a back buffer now */
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        if (s_hd.bb[i]) { s_hd.bb[i]->lpVtbl->Release(s_hd.bb[i]); s_hd.bb[i] = NULL; }
        if (s_t127_sc[i]) { s_t127_sc[i]->lpVtbl->Release(s_t127_sc[i]); s_t127_sc[i] = NULL; }
    }
    IDXGISwapChain3* sc = s_d3d.swap_chain;
    const UINT scf = s_d3d.tearing ? DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING : 0;
    HRESULT hr = sc->lpVtbl->ResizeBuffers(sc, FRAME_COUNT, w, h, hdr ? DXGI_FORMAT_R10G10B10A2_UNORM : DXGI_FORMAT_R8G8B8A8_UNORM, scf);
    if (FAILED(hr) && hdr) {
        fprintf(stderr, "[saud-t127] ResizeBuffers %ux%u HDR10 R10G10B10A2 failed (0x%08lX): SDR%c", w, h, (unsigned long)hr, 10);
        hdr = 0; hr = sc->lpVtbl->ResizeBuffers(sc, FRAME_COUNT, w, h, DXGI_FORMAT_R8G8B8A8_UNORM, scf);
    }
    if (FAILED(hr)) fprintf(stderr, "[saud-t126] ResizeBuffers %ux%u failed (0x%08lX): keeping the old size%c", w, h, (unsigned long)hr, 10);
    if (hdr) {
        UINT csf = 0;
        if (FAILED(sc->lpVtbl->CheckColorSpaceSupport(sc, DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020, &csf)) || !(csf & DXGI_SWAP_CHAIN_COLOR_SPACE_SUPPORT_FLAG_PRESENT)) {
            fprintf(stderr, "[saud-t127] the swap chain does not accept ST.2084 / Rec.2020 (support flags %u): SDR%c", csf, 10);
            hdr = 0; hr = sc->lpVtbl->ResizeBuffers(sc, FRAME_COUNT, w, h, DXGI_FORMAT_R8G8B8A8_UNORM, scf);
        }
    }
    { const HRESULT h2 = sc->lpVtbl->SetColorSpace1(sc, hdr ? DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020 : DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
      if (FAILED(h2)) fprintf(stderr, "[saud-t127] SetColorSpace1 failed (0x%08lX)%c", (unsigned long)h2, 10); }
    s_t127_hdr_on = hdr;
    { DXGI_SWAP_CHAIN_DESC1 sd; memset(&sd, 0, sizeof sd); sc->lpVtbl->GetDesc1(sc, &sd); if (sd.Width >= 64 && sd.Height >= 64) { w = sd.Width; h = sd.Height; } }
    D3D12_CPU_DESCRIPTOR_HANDLE rh; s_hd.rtv->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_hd.rtv, &rh);
    int ok = 1;
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        ID3D12Resource* b = NULL;
        if (FAILED(sc->lpVtbl->GetBuffer(sc, i, &IID_ID3D12Resource, (void**)&b))) { ok = 0; break; }
        if (hdr) { s_t127_sc[i] = b; if (FAILED(t127_make_compose(i, w, h))) { ok = 0; break; } }   /* s_hd.bb[i] = 8-bit compose buffer */
        else s_hd.bb[i] = b;
        s_d3d.device->lpVtbl->CreateRenderTargetView(s_d3d.device, s_hd.bb[i], NULL, rh); rh.ptr += s_hd.rtv_inc;
    }
    if (!ok) { fprintf(stderr, "[saud-t126] could not re-acquire the swap-chain buffers%c", 10); return s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain); }
    if (hdr) t127_hdr_views();
    t126_layout(w, h);
    fprintf(stderr, "[saud-t126] swap chain now %ux%u %s: image %ux%u at (%u,%u), %s%c", s_hd.bw, s_hd.bh,
            hdr ? "HDR10 R10G10B10A2 ST.2084 Rec.2020" : "SDR R8G8B8A8 sRGB", s_hd.iw, s_hd.ih, s_hd.ox, s_hd.oy,
            s_hd.fit ? "scaled to fit (box downscale / bilinear)" : "whole-number scale", 10);
    return s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain);
}
/* [saud-t126-hud] on-screen FPS counter, top-left. SAUD_FPS_HUD=0 turns it off (default on); F10 row "FPS counter". */
static volatile int s_t126_hud = -1;
static int t126_hud_on(void) { if (s_t126_hud < 0) { const char* e = getenv("SAUD_FPS_HUD"); s_t126_hud = (e && *e == '0') ? 0 : 1; } return s_t126_hud; }
/* ===== [saud-t126] end ===== */
/* [saud-t123-ini] saud_settings.ini next to the exe, KEY=VALUE per line, only the switches listed in s_t123_keys. The file exists
 * only after the F10 menu's Save; at start-up its values win over the launcher environment (a saved menu choice takes effect,
 * the old value is logged). SAUD_SETTINGS_OFF=1 ignores the file (automated tests). */
static const char* const s_t123_keys[] = { "SF_RENDER_SCALE", "SF_HIDPI", "SF_ANISO", "SF_AA", "D3D12_VSYNC", "FPS_CAP", "SAUD_DISPLAY_MODE", "SAUD_FPS_HUD", "SAUD_HDR10", "SAUD_FG", "SAUD_FG_TARGET" };   /* [saud-t127] */
static void t123_ini_path(char* p, size_t n)
{
    DWORD k = GetModuleFileNameA(NULL, p, (DWORD)n); while (k && p[k - 1] != '\\' && p[k - 1] != '/') k--; p[k] = 0;
    strncat(p, "saud_settings.ini", n - strlen(p) - 1);
}
static void t123_settings_load(void)
{
    { const char* off = getenv("SAUD_SETTINGS_OFF"); if (off && atoi(off)) { fprintf(stderr, "[saud-t123-ini] SAUD_SETTINGS_OFF=1: saud_settings.ini ignored%c", 10); return; } }
    char path[MAX_PATH]; t123_ini_path(path, sizeof path);
    FILE* f = fopen(path, "r"); if (!f) { fprintf(stderr, "[saud-t123-ini] no %s (defaults / environment)%c", path, 10); return; }
    char line[256]; int used = 0, kept = 0;
    while (fgets(line, sizeof line, f)) {
        char* eq = strchr(line, '='); if (!eq || line[0] == '#' || line[0] == ';') continue;
        *eq = 0; char* v = eq + 1; size_t L = strlen(v); while (L && (v[L - 1] == '\n' || v[L - 1] == '\r' || v[L - 1] == ' ')) v[--L] = 0;
        for (size_t i = 0; i < sizeof s_t123_keys / sizeof s_t123_keys[0]; i++) if (!strcmp(line, s_t123_keys[i])) {
            const char* was = getenv(line); if (was) kept++;
            fprintf(stderr, "[saud-t123-ini] %s=%s from saud_settings.ini (environment had %s)%c", line, v, was ? was : "unset", 10);
            _putenv_s(line, v); used++;
        }
    }
    fclose(f);
    fprintf(stderr, "[saud-t123-ini] %s: %d applied (%d of them replaced an environment value)%c", path, used, kept, 10);
}

/* [saud-t123-shot] F12: the internal game render target (render-scale size) -> BMP. Own command list on the same queue,
 * waited with its own fence, so it runs only when asked. */
static volatile LONG s_t123_shot_req = 0;
static ID3D12CommandAllocator* s_t123_shot_alloc; static ID3D12GraphicsCommandList* s_t123_shot_cl;
static ID3D12Fence* s_t123_shot_fence; static UINT64 s_t123_shot_fv = 0; static HANDLE s_t123_shot_ev;
static u32 s_t123_shots = 0;
static void t123_shot_capture(u32 fi)
{
    if (!InterlockedExchange(&s_t123_shot_req, 0)) return;
    ID3D12Resource* rt = s_d3d.render_targets[fi]; if (!rt) return;
    D3D12_RESOURCE_DESC rd; rt->lpVtbl->GetDesc(rt, &rd);
    if (rd.Format != DXGI_FORMAT_R8G8B8A8_UNORM && rd.Format != DXGI_FORMAT_B8G8R8A8_UNORM) { fprintf(stderr, "[saud-t123-shot] format %d not 8-bit RGBA: skipped%c", (int)rd.Format, 10); return; }
    const u32 w = (u32)rd.Width, h = rd.Height, pitch = (w * 4 + 255) & ~255u; const UINT64 size = (UINT64)pitch * h;
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = D3D12_HEAP_TYPE_READBACK;
    D3D12_RESOURCE_DESC bd; memset(&bd, 0, sizeof bd); bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; bd.Width = size; bd.Height = 1;
    bd.DepthOrArraySize = 1; bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    ID3D12Resource* rb = NULL;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_COPY_DEST, NULL,
            &IID_ID3D12Resource, (void**)&rb))) { fprintf(stderr, "[saud-t123-shot] readback buffer failed%c", 10); return; }
    if (!s_t123_shot_cl) {
        s_d3d.device->lpVtbl->CreateCommandAllocator(s_d3d.device, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_t123_shot_alloc);
        s_d3d.device->lpVtbl->CreateCommandList(s_d3d.device, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_t123_shot_alloc, NULL, &IID_ID3D12GraphicsCommandList, (void**)&s_t123_shot_cl);
        s_t123_shot_cl->lpVtbl->Close(s_t123_shot_cl);
        s_d3d.device->lpVtbl->CreateFence(s_d3d.device, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void**)&s_t123_shot_fence);
        s_t123_shot_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    }
    if (!s_t123_shot_cl || !s_t123_shot_fence) { rb->lpVtbl->Release(rb); return; }
    s_t123_shot_alloc->lpVtbl->Reset(s_t123_shot_alloc); s_t123_shot_cl->lpVtbl->Reset(s_t123_shot_cl, s_t123_shot_alloc, NULL);
    D3D12_RESOURCE_BARRIER b; memset(&b, 0, sizeof b); b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = rt; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
    s_t123_shot_cl->lpVtbl->ResourceBarrier(s_t123_shot_cl, 1, &b);
    D3D12_TEXTURE_COPY_LOCATION dst, src; memset(&dst, 0, sizeof dst); memset(&src, 0, sizeof src);
    src.pResource = rt; src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; src.SubresourceIndex = 0;
    dst.pResource = rb; dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    dst.PlacedFootprint.Footprint.Format = rd.Format; dst.PlacedFootprint.Footprint.Width = w;
    dst.PlacedFootprint.Footprint.Height = h; dst.PlacedFootprint.Footprint.Depth = 1; dst.PlacedFootprint.Footprint.RowPitch = pitch;
    s_t123_shot_cl->lpVtbl->CopyTextureRegion(s_t123_shot_cl, &dst, 0, 0, 0, &src, NULL);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE; b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    s_t123_shot_cl->lpVtbl->ResourceBarrier(s_t123_shot_cl, 1, &b);
    s_t123_shot_cl->lpVtbl->Close(s_t123_shot_cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)s_t123_shot_cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
    s_d3d.cmd_queue->lpVtbl->Signal(s_d3d.cmd_queue, s_t123_shot_fence, ++s_t123_shot_fv);
    if (s_t123_shot_fence->lpVtbl->GetCompletedValue(s_t123_shot_fence) < s_t123_shot_fv) {
        s_t123_shot_fence->lpVtbl->SetEventOnCompletion(s_t123_shot_fence, s_t123_shot_fv, s_t123_shot_ev); WaitForSingleObject(s_t123_shot_ev, 5000); }
    u8* p = NULL; D3D12_RANGE rr = { 0, (SIZE_T)size };
    if (FAILED(rb->lpVtbl->Map(rb, 0, &rr, (void**)&p)) || !p) { rb->lpVtbl->Release(rb); return; }
    char dir[MAX_PATH]; const char* sd = getenv("SAUD_SHOT_DIR");
    if (sd) snprintf(dir, sizeof dir, "%s", sd);
    else { DWORD n = GetModuleFileNameA(NULL, dir, MAX_PATH); while (n && dir[n - 1] != '\\') n--; dir[n] = 0; strncat(dir, "screenshots", sizeof dir - strlen(dir) - 1); }
    CreateDirectoryA(dir, NULL);
    SYSTEMTIME st; GetLocalTime(&st); char path[MAX_PATH + 80];
    snprintf(path, sizeof path, "%s\\shot_%04u%02u%02u-%02u%02u%02u-%03u_%ux%u.bmp", dir, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, w, h);
    FILE* f = fopen(path, "wb");
    if (f) {
        const u32 img = w * h * 4; u8 hd[54]; memset(hd, 0, sizeof hd); hd[0] = 'B'; hd[1] = 'M';
        *(u32*)(hd + 2) = 54 + img; *(u32*)(hd + 10) = 54; *(u32*)(hd + 14) = 40; *(int*)(hd + 18) = (int)w; *(int*)(hd + 22) = -(int)h;
        *(u16*)(hd + 26) = 1; *(u16*)(hd + 28) = 32; *(u32*)(hd + 34) = img;
        fwrite(hd, 1, 54, f);
        u8* row = (u8*)malloc((size_t)w * 4); const int bgr_src = rd.Format == DXGI_FORMAT_B8G8R8A8_UNORM;
        for (u32 y = 0; y < h && row; y++) {
            const u8* sp = p + (UINT64)y * pitch;
            for (u32 x = 0; x < w; x++) { row[4 * x] = sp[4 * x + (bgr_src ? 0 : 2)]; row[4 * x + 1] = sp[4 * x + 1]; row[4 * x + 2] = sp[4 * x + (bgr_src ? 2 : 0)]; row[4 * x + 3] = 255; }
            fwrite(row, 1, (size_t)w * 4, f);
        }
        free(row); fclose(f); s_t123_shots++;
    }
    D3D12_RANGE wr = { 0, 0 }; rb->lpVtbl->Unmap(rb, 0, &wr); rb->lpVtbl->Release(rb);
    fprintf(stderr, "[saud-t123-shot] %s: internal %ux%u (render scale x%u, aniso %d, FXAA %d)%c", f ? path : "WRITE FAILED", w, h, RS(), t123_af_level(), t123_aa_on(), 10);
}

/* [saud-t123-menu] F10 settings overlay. Keyboard: Up/Down select, Left/Right change, Enter = activate, F10 / Esc = close.
 * The panel is drawn with GDI into a 32-bit DIB only when something changed, then copied into the presented buffer just
 * before Present (same queue, after the game image), so the game's own frame is never touched.
 * Rows marked (restart) are saved to saud_settings.ini and used at the next start; the others apply at once. */
enum { T123_ROW_RES = 0, T123_ROW_DISP, T123_ROW_AF, T123_ROW_AA, T123_ROW_VSYNC, T123_ROW_FPS, T123_ROW_HUD, T123_ROW_HDR, T123_ROW_FG, T123_ROW_SLOTS, T123_ROW_SHOT, T123_ROW_SAVE, T123_ROW_EXIT, T123_ROW_CLOSE, T123_NROWS };
static SRWLOCK s_t123_lock = SRWLOCK_INIT;
static volatile int s_t123_open = 0, s_t123_dirty = 1, s_t123_focus = 0;
static int s_t123_res = -1, s_t123_disp = -1, s_t123_vs = -1, s_t123_fps = 60;   /* menu values: res index, display 0/1, vsync 0/1, [saud-t125] FPS cap */
static volatile int s_t123_vsync_live = -1;   /* -1 = D3D12_VSYNC at start; 0 = off; 1 = on */
static char s_t123_msg[160];
static const int s_t123_af_vals[5] = { 0, 2, 4, 8, 16 };
static u8* s_t123_px; static HDC s_t123_dc; static HBITMAP s_t123_bmp; static int s_t123_pw, s_t123_ph;
static ID3D12Resource* s_t123_up[FRAME_COUNT]; static u8* s_t123_upp[FRAME_COUNT]; static u32 s_t123_upsz;
static ID3D12CommandAllocator* s_t123_alloc[FRAME_COUNT]; static ID3D12GraphicsCommandList* s_t123_cl;
static int t123_menu_off(void) { static int o = -1; if (o < 0) { const char* e = getenv("SAUD_MENU_OFF"); o = (e && atoi(e)) ? 1 : 0; } return o; }
static void t123_menu_init_values(void)
{
    if (s_t123_res >= 0) return;
    const char* r = getenv("SF_RENDER_SCALE"); const int rs = r ? atoi(r) : 1; s_t123_res = rs >= 3 ? 2 : rs == 2 ? 1 : 0;
    const char* h = getenv("SF_HIDPI"); s_t123_disp = (h && *h == '1') ? 1 : 0;
    { const char* dm = getenv("SAUD_DISPLAY_MODE"); if (s_t123_disp && dm && *dm == '0') s_t123_disp = 0; }   /* [saud-t126] */
    const char* v = getenv("D3D12_VSYNC"); s_t123_vs = (v && *v == '0') ? 0 : 1;
    { const char* fc = getenv("FPS_CAP"); s_t123_fps = fc ? atoi(fc) : 60; if (s_t123_fps < 0) s_t123_fps = 0; }   /* [saud-t125] */
}
static void t123_settings_save(void)
{
    char path[MAX_PATH]; t123_ini_path(path, sizeof path);
    FILE* f = fopen(path, "w");
    if (!f) { snprintf(s_t123_msg, sizeof s_t123_msg, "Could not write saud_settings.ini"); return; }
    static const char* const rsv[3] = { "1", "2", "3" };
    fprintf(f, "# SAUD Universal Recomp settings (F10 menu Save). These values win over the launcher. SAUD_SETTINGS_OFF=1 ignores this file.\n");
    fprintf(f, "SF_RENDER_SCALE=%s\nSF_HIDPI=%d\nSAUD_DISPLAY_MODE=%d\nSF_ANISO=%d\nSF_AA=%d\nD3D12_VSYNC=%d\nFPS_CAP=%d\nSAUD_FPS_HUD=%d\n", rsv[s_t123_res], (s_hd.on || s_t123_disp) ? 1 : 0, s_t123_disp, t123_af_level(), t123_aa_on(), s_t123_vs, s_t123_fps, t126_hud_on());
    fprintf(f, "SAUD_HDR10=%d\nSAUD_FG_TARGET=%d\n", s_t127_hdr_want ? 1 : 0, s_t127_fg_target);   /* [saud-t127] */
    fclose(f);
    snprintf(s_t123_msg, sizeof s_t123_msg, "Saved all F10 settings to saud_settings.ini (render resolution applies at the next start)");
    fprintf(stderr, "[saud-t123-menu] saved %s%c", path, 10);
}
/* ===== [saud-t125] Save Slots overlay (F9 / F10 -> Save Slots) + silent background auto-save =====
 * Clean-room, MIT-compatible code written for this port; nothing copied from any emulator.
 * What it does, and what it deliberately does not do:
 *  - Reads the game's own save folder (PS3_SAVEDATA_DIR, else .\saves, else ..\game\saves) and shows six square tiles:
 *    SLOT 1 = the game's live save folder (read-only here), SLOT 2 = AUTOSAVE mirror, SLOT 3..6 = snapshots the player makes.
 *  - Snapshots, the AUTOSAVE mirror and the pre-restore backups live in a SIBLING folder "saves_slots" (not inside the saves
 *    folder), because cellSaveData lists every folder of the saves folder whose name starts with the game's prefix and picks
 *    the first one: an extra BCUS98119_INFAMOUS_* folder there could be loaded or overwritten by the game.
 *  - All disk work (scan, copy, restore) runs on one low-priority worker thread; the render thread only reads a small snapshot
 *    struct under s_t123_lock, so a slow disk can never stall a frame.
 *  - Nothing is ever deleted. Replaced snapshots are moved to saves_slots\_history, the live save is copied to
 *    saves_slots\_backups\PRE_RESTORE_<time> before any restore. Files are copied to a temp name and renamed into place.
 *  - The game's own writes (cellSaveDataAutoSave2 etc.) are not touched or hooked. The worker only watches STATE / PARAM.SFO
 *    of the live folder and mirrors it to AUTOSAVE once the file has been stable for 1.5 s. */
#define T125_NTILE 6
#define T125_MAXF  24
typedef struct { int exists; char name[64]; ULONGLONG size; ULONGLONG mt; } T125Tile;
static volatile int s_t125_open = 0, s_t125_sel = 0;
static T125Tile s_t125_tile[T125_NTILE];     /* under s_t123_lock */
static int s_t125_arm = -1; static DWORD s_t125_arm_until = 0;
static volatile LONG s_t125_req_act = 0, s_t125_req_slot = 0, s_t125_rescan = 1, s_t125_started = 0, s_t125_padprime = 0;
static volatile DWORD s_t125_toast_until = 0; static int s_t125_toast_shown = 0, s_t125_lastmode = 0;
static WCHAR s_t125_saves[MAX_PATH], s_t125_slots[MAX_PATH];
static ULONGLONG s_t125_seen_size = 0, s_t125_seen_mt = 0, s_t125_pend_size = 0, s_t125_pend_mt = 0; static int s_t125_seen_valid = 0, s_t125_pend_valid = 0;
static DWORD s_t125_pend_t = 0; static u32 s_t125_ticks = 0;
static const char* const s_t125_marker = "SAUD_SLOT.txt";
enum { T125_K_LEFT = 0, T125_K_RIGHT, T125_K_UP, T125_K_DOWN, T125_K_ENTER, T125_K_OVER, T125_K_CLOSE };

static ULONGLONG t125_ft64(const FILETIME* f) { return ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime; }
static void t125_msg(const char* fmt, ...)
{
    char b[160]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    AcquireSRWLockExclusive(&s_t123_lock); snprintf(s_t123_msg, sizeof s_t123_msg, "%s", b); s_t123_dirty = 1; ReleaseSRWLockExclusive(&s_t123_lock);
    fprintf(stderr, "[saud-t125] %s%c", b, 10);
}
static void t125_paths(void)
{
    WCHAR raw[MAX_PATH]; raw[0] = 0; const char* e = getenv("PS3_SAVEDATA_DIR");
    if (e && *e) MultiByteToWideChar(CP_ACP, 0, e, -1, raw, MAX_PATH);
    else { DWORD a = GetFileAttributesW(L".\\saves"); wcscpy(raw, (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) ? L".\\saves" : L"..\\game\\saves"); }
    GetFullPathNameW(raw, MAX_PATH, s_t125_saves, NULL);
    size_t L = wcslen(s_t125_saves); while (L > 3 && (s_t125_saves[L - 1] == L'\\' || s_t125_saves[L - 1] == L'/')) s_t125_saves[--L] = 0;
    wcscpy(s_t125_slots, s_t125_saves); L = wcslen(s_t125_slots);
    while (L > 0 && s_t125_slots[L - 1] != L'\\' && s_t125_slots[L - 1] != L'/') L--;
    s_t125_slots[L] = 0; wcsncat(s_t125_slots, L"saves_slots", MAX_PATH - wcslen(s_t125_slots) - 1);
    fprintf(stderr, "[saud-t125] saves folder: %ls ; slots folder: %ls%c", s_t125_saves, s_t125_slots, 10);
}
static int t125_isdir(const WCHAR* p) { DWORD a = GetFileAttributesW(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
static int t125_stat(const WCHAR* dir, const WCHAR* file, WIN32_FILE_ATTRIBUTE_DATA* d)
{
    WCHAR p[MAX_PATH + 80]; swprintf(p, MAX_PATH + 80, L"%ls\\%ls", dir, file);
    return GetFileAttributesExW(p, GetFileExInfoStandard, d) && !(d->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
}
static void t125_ts(WCHAR* o, int n) { SYSTEMTIME s; GetLocalTime(&s); swprintf(o, n, L"%04u%02u%02u_%02u%02u%02u", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond); }
/* the live save folder: BCUS98119_INFAMOUS_0 when present, else the first folder that has a STATE file, else the first folder */
static int t125_find_live(WCHAR* out, int n)
{
    WCHAR pat[MAX_PATH + 8]; swprintf(pat, MAX_PATH + 8, L"%ls\\*", s_t125_saves);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return 0;
    WCHAR first[64] = L"", withs[64] = L""; int pref = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.' || wcslen(fd.cFileName) >= 64) continue;
        if (!wcscmp(fd.cFileName, L"BCUS98119_INFAMOUS_0")) pref = 1;
        if (!first[0]) wcscpy(first, fd.cFileName);
        if (!withs[0]) { WCHAR d[MAX_PATH + 80]; WIN32_FILE_ATTRIBUTE_DATA a; swprintf(d, MAX_PATH + 80, L"%ls\\%ls", s_t125_saves, fd.cFileName);
            if (t125_stat(d, L"STATE", &a)) wcscpy(withs, fd.cFileName); }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    const WCHAR* pick = pref ? L"BCUS98119_INFAMOUS_0" : withs[0] ? withs : first; if (!pick[0] || (int)wcslen(pick) >= n) return 0;
    wcscpy(out, pick); return 1;
}
static void t125_read_marker(const WCHAR* dir, char* out, int n)
{
    WCHAR p[MAX_PATH + 80]; swprintf(p, MAX_PATH + 80, L"%ls\\SAUD_SLOT.txt", dir); out[0] = 0;
    FILE* f = _wfopen(p, L"r"); if (!f) return;
    if (fgets(out, n, f)) { size_t L = strlen(out); while (L && (out[L - 1] == '\n' || out[L - 1] == '\r' || out[L - 1] == ' ')) out[--L] = 0; }
    fclose(f);
}
static void t125_write_marker(const WCHAR* dir, const WCHAR* live)
{
    WCHAR p[MAX_PATH + 80]; swprintf(p, MAX_PATH + 80, L"%ls\\SAUD_SLOT.txt", dir);
    FILE* f = _wfopen(p, L"w"); if (!f) return; fprintf(f, "%ls\n", live); fclose(f);
}
static void t125_read_tile(const WCHAR* dir, T125Tile* t)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (t125_isdir(dir) && t125_stat(dir, L"STATE", &a)) { t->exists = 1; t->size = ((ULONGLONG)a.nFileSizeHigh << 32) | a.nFileSizeLow; t->mt = t125_ft64(&a.ftLastWriteTime); }
}
static void t125_tile_dir(int i, const WCHAR* live, WCHAR* o)
{
    if (i == 0) swprintf(o, MAX_PATH + 80, L"%ls\\%ls", s_t125_saves, live);
    else if (i == 1) swprintf(o, MAX_PATH + 80, L"%ls\\AUTOSAVE", s_t125_slots);
    else swprintf(o, MAX_PATH + 80, L"%ls\\SLOT%d", s_t125_slots, i + 1);
}
static void t125_refresh(void)
{
    T125Tile t[T125_NTILE]; memset(t, 0, sizeof t); WCHAR live[64] = L""; const int has = t125_find_live(live, 64); WCHAR d[MAX_PATH + 80];
    for (int i = 0; i < T125_NTILE; i++) {
        if (i == 0 && !has) continue;
        t125_tile_dir(i, live, d); t125_read_tile(d, &t[i]);
        if (!t[i].exists) continue;
        if (i == 0) WideCharToMultiByte(CP_UTF8, 0, live, -1, t[i].name, 63, NULL, NULL);
        else if (i == 1) strcpy(t[i].name, "AUTOSAVE");
        else { t125_read_marker(d, t[i].name, 63); if (!t[i].name[0]) strcpy(t[i].name, "SNAPSHOT"); }
    }
    AcquireSRWLockExclusive(&s_t123_lock);
    if (memcmp(t, s_t125_tile, sizeof t)) { memcpy(s_t125_tile, t, sizeof t); s_t123_dirty = 1; }
    ReleaseSRWLockExclusive(&s_t123_lock);
}
/* copy every regular file of src into dst: each file goes to saves_slots\_tmp first, is size-checked, then renamed over the target
 * (replace). STATE goes last. Returns the number of files, or -1 on any failure (no file is ever deleted). */
static int t125_copy_files(const WCHAR* src, const WCHAR* dst, int skip_marker)
{
    WCHAR tmpd[MAX_PATH + 16]; swprintf(tmpd, MAX_PATH + 16, L"%ls\\_tmp", s_t125_slots);
    CreateDirectoryW(s_t125_slots, NULL); CreateDirectoryW(tmpd, NULL); CreateDirectoryW(dst, NULL);
    if (!t125_isdir(dst) || !t125_isdir(tmpd)) return -1;
    static WCHAR names[T125_MAXF][64]; int n = 0;
    WCHAR pat[MAX_PATH + 8]; swprintf(pat, MAX_PATH + 8, L"%ls\\*", src);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || wcslen(fd.cFileName) >= 64 || n >= T125_MAXF) continue;
        if (skip_marker && !_wcsicmp(fd.cFileName, L"SAUD_SLOT.txt")) continue;
        wcscpy(names[n++], fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (int i = 0; i < n - 1; i++) if (!wcscmp(names[i], L"STATE")) { WCHAR sw[64]; wcscpy(sw, names[i]); wcscpy(names[i], names[n - 1]); wcscpy(names[n - 1], sw); }
    for (int i = 0; i < n; i++) {
        WCHAR s[MAX_PATH + 80], t[MAX_PATH + 80], dd[MAX_PATH + 80]; WIN32_FILE_ATTRIBUTE_DATA a, b;
        swprintf(s, MAX_PATH + 80, L"%ls\\%ls", src, names[i]); swprintf(t, MAX_PATH + 80, L"%ls\\%ls", tmpd, names[i]); swprintf(dd, MAX_PATH + 80, L"%ls\\%ls", dst, names[i]);
        if (!CopyFileW(s, t, FALSE)) return -1;
        if (!GetFileAttributesExW(s, GetFileExInfoStandard, &a) || !GetFileAttributesExW(t, GetFileExInfoStandard, &b) ||
            a.nFileSizeLow != b.nFileSizeLow || a.nFileSizeHigh != b.nFileSizeHigh) return -1;
        if (!MoveFileExW(t, dd, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) return -1;
    }
    return n;
}
static int t125_live_sig(WCHAR* live, int n, ULONGLONG* size, ULONGLONG* mt)
{
    if (!t125_find_live(live, n)) return 0;
    WCHAR d[MAX_PATH + 80]; WIN32_FILE_ATTRIBUTE_DATA a, b; swprintf(d, MAX_PATH + 80, L"%ls\\%ls", s_t125_saves, live);
    if (!t125_stat(d, L"STATE", &a)) return 0;
    *size = ((ULONGLONG)a.nFileSizeHigh << 32) | a.nFileSizeLow; *mt = t125_ft64(&a.ftLastWriteTime);
    if (t125_stat(d, L"PARAM.SFO", &b)) { const ULONGLONG m2 = t125_ft64(&b.ftLastWriteTime); if (m2 > *mt) *mt = m2; }
    return 1;
}
/* silent auto-save: mirror the live folder to saves_slots\AUTOSAVE when the game has written it and the files have been stable for 1.5 s */
static void t125_autosave_poll(void)
{
    WCHAR live[64]; ULONGLONG size, mt; if (!t125_live_sig(live, 64, &size, &mt)) return;
    if (s_t125_seen_valid && size == s_t125_seen_size && mt == s_t125_seen_mt) { s_t125_pend_valid = 0; return; }
    if (!s_t125_pend_valid || s_t125_pend_size != size || s_t125_pend_mt != mt) { s_t125_pend_size = size; s_t125_pend_mt = mt; s_t125_pend_valid = 1; s_t125_pend_t = GetTickCount(); return; }
    if (GetTickCount() - s_t125_pend_t < 1500) return;
    const int silent = !s_t125_seen_valid;   /* the first look after start-up is not a game write: no indicator */
    WCHAR src[MAX_PATH + 80], dst[MAX_PATH + 80]; t125_tile_dir(0, live, src); t125_tile_dir(1, live, dst);
    T125Tile cur; memset(&cur, 0, sizeof cur); t125_read_tile(dst, &cur);
    WIN32_FILE_ATTRIBUTE_DATA sa; const int same = cur.exists && t125_stat(src, L"STATE", &sa) && cur.mt == t125_ft64(&sa.ftLastWriteTime) && cur.size == size;
    if (size == 0 || same) { s_t125_seen_size = size; s_t125_seen_mt = mt; s_t125_seen_valid = 1; s_t125_pend_valid = 0; return; }
    if (t125_copy_files(src, dst, 0) > 0) {
        s_t125_seen_size = size; s_t125_seen_mt = mt; s_t125_seen_valid = 1; s_t125_pend_valid = 0;
        fprintf(stderr, "[saud-t125] autosave: mirrored %ls to AUTOSAVE (STATE %llu bytes)%c", live, size, 10);
        if (!silent) { s_t125_toast_until = GetTickCount() + 2500; if (!s_t125_toast_until) s_t125_toast_until = 1; }
        InterlockedExchange(&s_t125_rescan, 1);
    } else {
        s_t125_pend_t = GetTickCount();   /* e.g. the game still has a file open: try again in 1.5 s */
        static DWORD last_log = 0; if (GetTickCount() - last_log > 15000) { last_log = GetTickCount(); fprintf(stderr, "[saud-t125] autosave: copy failed, will retry%c", 10); }
    }
}
static void t125_do_snapshot(int tile)
{
    WCHAR live[64]; WCHAR src[MAX_PATH + 80], dst[MAX_PATH + 80], stage[MAX_PATH + 80], ts[24]; WIN32_FILE_ATTRIBUTE_DATA a;
    if (!t125_find_live(live, 64)) { t125_msg("No game save found to copy"); return; }
    t125_tile_dir(0, live, src); t125_tile_dir(tile, live, dst);
    if (!t125_stat(src, L"STATE", &a)) { t125_msg("The game save has no STATE file yet"); return; }
    t125_ts(ts, 24); CreateDirectoryW(s_t125_slots, NULL);
    swprintf(stage, MAX_PATH + 80, L"%ls\\_stage_%ls", s_t125_slots, ts);
    if (t125_copy_files(src, stage, 0) <= 0) { t125_msg("Could not copy the save (the game may be writing it): try again"); return; }
    t125_write_marker(stage, live);
    WCHAR hist[MAX_PATH + 80]; hist[0] = 0;
    if (t125_isdir(dst)) {
        WCHAR hd[MAX_PATH + 16]; swprintf(hd, MAX_PATH + 16, L"%ls\\_history", s_t125_slots); CreateDirectoryW(hd, NULL);
        swprintf(hist, MAX_PATH + 80, L"%ls\\SLOT%d_%ls", hd, tile + 1, ts);
        if (!MoveFileExW(dst, hist, 0)) { t125_msg("Could not set the old SLOT %d aside: nothing was changed", tile + 1); return; }
    }
    if (!MoveFileExW(stage, dst, 0)) {
        if (hist[0]) MoveFileExW(hist, dst, 0);
        t125_msg("Could not finish saving to SLOT %d: the old slot was kept", tile + 1); return; }
    t125_msg(hist[0] ? "Saved to SLOT %d (the old slot is kept in saves_slots\\_history)" : "Saved the current game save to SLOT %d", tile + 1);
}
static void t125_do_restore(int tile)
{
    WCHAR live[64] = L""; WCHAR src[MAX_PATH + 80], livedir[MAX_PATH + 80], ts[24]; WIN32_FILE_ATTRIBUTE_DATA a;
    const int has = t125_find_live(live, 64); t125_tile_dir(tile, live, src);
    if (!t125_stat(src, L"STATE", &a)) { t125_msg("SLOT %d has no save to load", tile + 1); return; }
    if (!has) { char m[64]; t125_read_marker(src, m, 64); if (!m[0]) strcpy(m, "BCUS98119_INFAMOUS_0"); MultiByteToWideChar(CP_UTF8, 0, m, -1, live, 64); }
    swprintf(livedir, MAX_PATH + 80, L"%ls\\%ls", s_t125_saves, live); t125_ts(ts, 24);
    WCHAR bk[MAX_PATH + 100] = L"";
    if (t125_isdir(livedir) && t125_stat(livedir, L"STATE", &a)) {
        WCHAR bd[MAX_PATH + 16]; swprintf(bd, MAX_PATH + 16, L"%ls\\_backups", s_t125_slots); CreateDirectoryW(s_t125_slots, NULL); CreateDirectoryW(bd, NULL);
        swprintf(bk, MAX_PATH + 100, L"%ls\\PRE_RESTORE_%ls_%ls", bd, ts, live);
        if (t125_copy_files(livedir, bk, 0) <= 0) { t125_msg("Could not back up the current save: nothing was changed"); return; }
    }
    CreateDirectoryW(s_t125_saves, NULL);
    if (t125_copy_files(src, livedir, 1) <= 0) { t125_msg("Restore stopped part-way: your previous save is in saves_slots\\_backups"); return; }
    { WCHAR l2[64]; ULONGLONG sz, mt; if (t125_live_sig(l2, 64, &sz, &mt)) { s_t125_seen_size = sz; s_t125_seen_mt = mt; s_t125_seen_valid = 1; s_t125_pend_valid = 0; } }
    t125_msg("SLOT %d loaded into the game save. Use Load / Continue in the game to play it (previous save backed up)", tile + 1);
}
static DWORD WINAPI t125_worker(LPVOID p)
{
    (void)p; SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    DWORD last_poll = 0, last_scan = 0;
    for (;;) {
        const LONG act = InterlockedExchange(&s_t125_req_act, 0);
        if (act) { const int tile = (int)s_t125_req_slot; if (tile >= 1 && tile < T125_NTILE) { if (act == 1) t125_do_snapshot(tile); else t125_do_restore(tile); } t125_refresh(); }
        const DWORD now = GetTickCount();
        if (now - last_poll >= 500) { last_poll = now; t125_autosave_poll(); }
        if (InterlockedExchange(&s_t125_rescan, 0) || (s_t125_open && now - last_scan >= 300)) { last_scan = now; t125_refresh(); }
        Sleep(50);
    }
    return 0;
}
static int t125_toast_active(void) { const DWORD u = s_t125_toast_until; return u && (int)(GetTickCount() - u) < 0; }
static void t125_set_open(int on)   /* under s_t123_lock */
{
    s_t125_open = on; s_t125_arm = -1; s_t123_dirty = 1; s_t123_msg[0] = 0;
    if (on) { s_t123_open = 0; InterlockedExchange(&s_t125_rescan, 1); InterlockedExchange(&s_t125_padprime, 1); }
    fprintf(stderr, "[saud-t125] save slots %s%c", on ? "open" : "closed", 10);
}
static void t125_key(int k)   /* under s_t123_lock */
{
    int sel = s_t125_sel; if (sel < 0 || sel >= T125_NTILE) sel = 0;
    if (k != T125_K_ENTER) s_t125_arm = -1;
    switch (k) {
    case T125_K_LEFT:  sel = (sel + T125_NTILE - 1) % T125_NTILE; break;
    case T125_K_RIGHT: sel = (sel + 1) % T125_NTILE; break;
    case T125_K_UP: case T125_K_DOWN: sel = (sel + 3) % T125_NTILE; break;
    case T125_K_CLOSE: t125_set_open(0); return;
    case T125_K_ENTER:
        if (sel == 0) { snprintf(s_t123_msg, sizeof s_t123_msg, "SLOT 1 is the game's own save and is written by the game. Use SLOT 3 to 6 to keep copies"); }
        else if (!s_t125_tile[sel].exists) {
            if (sel == 1) snprintf(s_t123_msg, sizeof s_t123_msg, "AUTOSAVE is empty: it fills when the game saves");
            else { InterlockedExchange(&s_t125_req_slot, sel); InterlockedExchange(&s_t125_req_act, 1); snprintf(s_t123_msg, sizeof s_t123_msg, "Saving to SLOT %d ...", sel + 1); } }
        else if (s_t125_arm == sel && (int)(GetTickCount() - s_t125_arm_until) < 0) {
            s_t125_arm = -1; InterlockedExchange(&s_t125_req_slot, sel); InterlockedExchange(&s_t125_req_act, 2); snprintf(s_t123_msg, sizeof s_t123_msg, "Loading SLOT %d ...", sel + 1); }
        else { s_t125_arm = sel; s_t125_arm_until = GetTickCount() + 5000;
            snprintf(s_t123_msg, sizeof s_t123_msg, "Press the same button again to load SLOT %d into the game save (the current save is backed up first)", sel + 1); }
        break;
    case T125_K_OVER:
        if (sel >= 2) { InterlockedExchange(&s_t125_req_slot, sel); InterlockedExchange(&s_t125_req_act, 1); snprintf(s_t123_msg, sizeof s_t123_msg, "Saving to SLOT %d ...", sel + 1); }
        else snprintf(s_t123_msg, sizeof s_t123_msg, "Only SLOT 3 to 6 can be saved to");
        break;
    default: break;
    }
    s_t125_sel = sel; s_t123_dirty = 1;
}
/* controller (XInput, loaded at run time) is read only while the Save Slots overlay is open */
static DWORD (WINAPI *s_t125_xget)(DWORD, void*); static int s_t125_xtried = 0, s_t125_xport = -1; static DWORD s_t125_xscan = 0; static unsigned s_t125_xprev = 0;
typedef struct { DWORD pkt; WORD btn; BYTE lt, rt; SHORT lx, ly, rx, ry; } T125XS;
static void t125_pad_poll(void)
{
    if (!s_t125_xtried) { s_t125_xtried = 1;
        static const WCHAR* const nm[] = { L"XInput1_4.dll", L"XInput1_3.dll", L"XInput9_1_0.dll" };
        for (int k = 0; k < 3 && !s_t125_xget; k++) { HMODULE m = LoadLibraryExW(nm[k], NULL, LOAD_LIBRARY_SEARCH_SYSTEM32); if (m) s_t125_xget = (DWORD (WINAPI*)(DWORD, void*))(void (*)(void))GetProcAddress(m, "XInputGetState"); } }
    if (!s_t125_xget) return;
    T125XS st; memset(&st, 0, sizeof st); const DWORD now = GetTickCount();
    if (s_t125_xport < 0) {
        if (now - s_t125_xscan < 500) return; s_t125_xscan = now;
        for (int p = 0; p < 4; p++) if (s_t125_xget((DWORD)p, &st) == 0) { s_t125_xport = p; break; }
        if (s_t125_xport < 0) return;
    } else if (s_t125_xget((DWORD)s_t125_xport, &st) != 0) { s_t125_xport = -1; s_t125_xprev = 0; return; }
    unsigned m = st.btn & 0xF;   /* d-pad: 1 up, 2 down, 4 left, 8 right */
    if (st.btn & 0x1000) m |= 0x10;   /* A */
    if (st.btn & 0x2000) m |= 0x20;   /* B */
    if (st.btn & 0x4000) m |= 0x40;   /* X */
    if (st.ly > 20000) m |= 1; if (st.ly < -20000) m |= 2; if (st.lx < -20000) m |= 4; if (st.lx > 20000) m |= 8;
    if (InterlockedExchange(&s_t125_padprime, 0)) { s_t125_xprev = m; return; }   /* buttons already held when it opened do nothing */
    const unsigned e = m & ~s_t125_xprev; s_t125_xprev = m;
    if (!e) return;
    AcquireSRWLockExclusive(&s_t123_lock);
    if (s_t125_open) {
        if (e & 4) t125_key(T125_K_LEFT); if (e & 8) t125_key(T125_K_RIGHT); if (e & 1) t125_key(T125_K_UP); if (e & 2) t125_key(T125_K_DOWN);
        if (e & 0x10) t125_key(T125_K_ENTER); if (e & 0x40) t125_key(T125_K_OVER); if (e & 0x20) t125_key(T125_K_CLOSE);
    }
    ReleaseSRWLockExclusive(&s_t123_lock);
}
static void t125_tick(void)   /* render thread, once per present */
{
    if (!InterlockedCompareExchange(&s_t125_started, 1, 0)) {
        t125_paths();
        HANDLE th = CreateThread(NULL, 0, t125_worker, NULL, 0, NULL); if (th) CloseHandle(th);
    }
    s_t125_ticks++;
    { static int env = -1; if (env < 0) { const char* e = getenv("SAUD_SAVEMENU_OPEN"); env = (e && atoi(e)) ? 1 : 0; }
      if (env == 1 && s_t125_ticks > 240) { env = 2; AcquireSRWLockExclusive(&s_t123_lock); t125_set_open(1); ReleaseSRWLockExclusive(&s_t123_lock); } }
    if (s_t125_open) {
        t125_pad_poll();
        if (s_t125_arm >= 0 && (int)(GetTickCount() - s_t125_arm_until) >= 0) { AcquireSRWLockExclusive(&s_t123_lock); s_t125_arm = -1; s_t123_msg[0] = 0; s_t123_dirty = 1; ReleaseSRWLockExclusive(&s_t123_lock); }
    }
    { const int act = t125_toast_active(); if (act) s_t125_toast_shown = 1; else if (s_t125_toast_shown) { s_t125_toast_shown = 0; s_t123_dirty = 1; } }
}
static int t125_ensure_dib(int pw, int ph)
{
    if (!s_t123_dc || pw != s_t123_pw || ph != s_t123_ph) {
        if (s_t123_bmp) DeleteObject(s_t123_bmp);
        if (!s_t123_dc) s_t123_dc = CreateCompatibleDC(NULL);
        BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = pw; bi.bmiHeader.biHeight = -ph;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
        s_t123_bmp = CreateDIBSection(s_t123_dc, &bi, DIB_RGB_COLORS, (void**)&s_t123_px, NULL, 0);
        if (!s_t123_bmp) { s_t123_px = NULL; return 0; }
        SelectObject(s_t123_dc, s_t123_bmp); s_t123_pw = pw; s_t123_ph = ph;
    }
    return 1;
}
static HFONT t125_font(int h, int w) { return CreateFontW(-h, 0, 0, 0, w, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI"); }
static void t125_rect(HDC dc, int l, int t, int r, int b, COLORREF c) { HBRUSH br = CreateSolidBrush(c); RECT rc = { l, t, r, b }; FillRect(dc, &rc, br); DeleteObject(br); }
static void t125_draw_slots(int pw, int ph)   /* under s_t123_lock: same GDI palette and fonts as the F10 menu */
{
    if (!t125_ensure_dib(pw, ph)) return;
    HDC dc = s_t123_dc; const int u = ph / 27 > 12 ? ph / 27 : 12;
    t125_rect(dc, 0, 0, pw, ph, RGB(18, 22, 30));
    t125_rect(dc, 0, 0, pw, 3, RGB(200, 160, 70)); t125_rect(dc, 0, ph - 3, pw, ph, RGB(200, 160, 70));
    t125_rect(dc, 0, 0, 3, ph, RGB(200, 160, 70)); t125_rect(dc, pw - 3, 0, pw, ph, RGB(200, 160, 70));
    SetBkMode(dc, TRANSPARENT);
    HFONT fh = t125_font(u * 11 / 10, FW_BOLD), fb = t125_font(u * 8 / 10, FW_BOLD), fn = t125_font(u * 65 / 100, FW_NORMAL), fs = t125_font(u * 55 / 100, FW_NORMAL);
    HGDIOBJ of = SelectObject(dc, fh); SetTextColor(dc, RGB(240, 230, 205));
    RECT r = { u, u / 2, pw - u, u / 2 + u * 3 / 2 }; DrawTextW(dc, L"SAUD Universal Recomp - Save Slots", -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, fs); SetTextColor(dc, RGB(150, 160, 175));
    RECT ri = { u, u * 2, pw - u, u * 3 }; DrawTextW(dc, L"Arrows select   Space / Enter / A  save or load   O / X  save over a slot   F9 / Esc / B  close", -1, &ri, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    const int T = u * 19 / 2, G = u, gw = 3 * T + 2 * G, left = (pw - gw) / 2, top = u * 7 / 2;
    for (int i = 0; i < T125_NTILE; i++) {
        const int x = left + (i % 3) * (T + G), y = top + (i / 3) * (T + G), sel = (i == s_t125_sel), p = u * 6 / 10; const T125Tile* t = &s_t125_tile[i];
        t125_rect(dc, x, y, x + T, y + T, sel ? RGB(220, 175, 70) : RGB(70, 78, 92));
        const int bw = sel ? 4 : 2; t125_rect(dc, x + bw, y + bw, x + T - bw, y + T - bw, sel ? RGB(62, 52, 28) : RGB(30, 36, 48));
        WCHAR w[96]; RECT rr;
        swprintf(w, 96, L"SLOT %d", i + 1); SelectObject(dc, fb); SetTextColor(dc, sel ? RGB(255, 225, 150) : RGB(225, 220, 210));
        rr.left = x + p; rr.right = x + T - p; rr.top = y + p; rr.bottom = y + p + u * 3 / 2; DrawTextW(dc, w, -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, fn);
        if (t->exists) {
            WCHAR nm[72]; MultiByteToWideChar(CP_UTF8, 0, t->name, -1, nm, 72);
            SetTextColor(dc, RGB(225, 220, 210)); rr.top = y + p + u * 2; rr.bottom = rr.top + u * 3 / 2; DrawTextW(dc, nm, -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            swprintf(w, 96, L"STATE %.1f KB", (double)t->size / 1024.0); SetTextColor(dc, RGB(190, 200, 215));
            rr.top = y + p + u * 4; rr.bottom = rr.top + u * 3 / 2; DrawTextW(dc, w, -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            FILETIME f, lf; SYSTEMTIME st; f.dwLowDateTime = (DWORD)(t->mt & 0xFFFFFFFFu); f.dwHighDateTime = (DWORD)(t->mt >> 32);
            FileTimeToLocalFileTime(&f, &lf); FileTimeToSystemTime(&lf, &st);
            swprintf(w, 96, L"%04u-%02u-%02u  %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
            rr.top = y + p + u * 11 / 2; rr.bottom = rr.top + u * 3 / 2; DrawTextW(dc, w, -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        } else {
            SetTextColor(dc, RGB(130, 140, 155)); rr.top = y + p + u * 2; rr.bottom = rr.top + u * 3 / 2; DrawTextW(dc, i == 1 ? L"AUTOSAVE (empty)" : L"EMPTY SLOT", -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }
    if (s_t123_msg[0]) { WCHAR m[160]; MultiByteToWideChar(CP_UTF8, 0, s_t123_msg, -1, m, 160); SelectObject(dc, fs); SetTextColor(dc, RGB(150, 210, 160));
        RECT rm = { u, ph - u * 3 / 2, pw - u, ph - u / 3 }; DrawTextW(dc, m, -1, &rm, DT_LEFT | DT_VCENTER | DT_SINGLELINE); }
    SelectObject(dc, of); DeleteObject(fh); DeleteObject(fb); DeleteObject(fn); DeleteObject(fs);
    GdiFlush();
}
static void t125_draw_toast(int pw, int ph)   /* the small AUTOSAVE indicator, top-right corner */
{
    if (!t125_ensure_dib(pw, ph)) return;
    HDC dc = s_t123_dc;
    t125_rect(dc, 0, 0, pw, ph, RGB(200, 160, 70)); t125_rect(dc, 2, 2, pw - 2, ph - 2, RGB(18, 22, 30));
    SetBkMode(dc, TRANSPARENT); HFONT f = t125_font(ph * 5 / 10, FW_BOLD); HGDIOBJ of = SelectObject(dc, f); SetTextColor(dc, RGB(240, 230, 205));
    RECT r = { 0, 0, pw, ph }; DrawTextW(dc, L"AUTOSAVE", -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, of); DeleteObject(f); GdiFlush();
}
static void t125_fps_apply(int f)   /* live FPS cap: the pacer reads s_pace_cap_us on every present */
{
    s_pace_cap_us = f > 0 ? 1000000.0 / (double)f : 0.0; s_pace_cap_grid = 0.0;
    if (f > 0) fprintf(stderr, "[saud-t125] FPS cap now %d (live)%c", f, 10); else fprintf(stderr, "[saud-t125] FPS cap now unlimited (live)%c", 10);
}
/* ===== [saud-t125] end ===== */
static void t123_menu_change(int d)   /* under s_t123_lock */
{
    switch (s_t123_focus) {
    case T123_ROW_RES:  s_t123_res = (s_t123_res + d + 3) % 3; snprintf(s_t123_msg, sizeof s_t123_msg, "Render resolution: Save, then restart the game"); break;
    case T123_ROW_DISP: s_t123_disp ^= 1;   /* [saud-t126] live when the present pass is on (SF_HIDPI=1 at start) */
        if (s_hd.on) { t126_window_apply(s_t123_disp); snprintf(s_t123_msg, sizeof s_t123_msg, "Display mode applied now. Save settings keeps it"); }
        else snprintf(s_t123_msg, sizeof s_t123_msg, "Display mode: this run started without SF_HIDPI=1, so Save, then restart the game"); break;
    case T123_ROW_AF: { int i = 0; const int cur = t123_af_level(); for (int k = 0; k < 5; k++) if (s_t123_af_vals[k] == cur) i = k;
        i = (i + d + 5) % 5; s_t123_af = s_t123_af_vals[i]; s_t123_msg[0] = 0;
        fprintf(stderr, "[saud-t123-menu] anisotropic filtering now %d (live)%c", s_t123_af, 10); break; }
    case T123_ROW_AA:   s_t123_aa = t123_aa_on() ? 0 : 1; snprintf(s_t123_msg, sizeof s_t123_msg, !s_hd.on ? "FXAA runs in the SF_HIDPI=1 present pass only" : s_hd.fit ? "FXAA applies in the whole-number view; a scaled window is already smoothed by the downscale" : "");
        fprintf(stderr, "[saud-t123-menu] FXAA now %d (live)%c", s_t123_aa, 10); break;
    case T123_ROW_VSYNC: s_t123_vs ^= 1; s_t123_vsync_live = s_t123_vs; s_t123_msg[0] = 0;
        fprintf(stderr, "[saud-t123-menu] VSync now %d (live)%c", s_t123_vs, 10); break;
    case T123_ROW_FPS: { static const int fv[5] = { 0, 30, 60, 120, 144 }; int i = 0; for (int k = 0; k < 5; k++) if (fv[k] == s_t123_fps) i = k;
        i = (i + d + 5) % 5; s_t123_fps = fv[i]; t125_fps_apply(s_t123_fps);
        snprintf(s_t123_msg, sizeof s_t123_msg, "FPS cap applies now; Save settings keeps it. The game never runs faster than its own frame rate"); break; }
    case T123_ROW_HUD: s_t126_hud = t126_hud_on() ? 0 : 1; s_t123_msg[0] = 0; fprintf(stderr, "[saud-t126-hud] FPS counter now %s (live)%c", s_t126_hud ? "on" : "off", 10); break;
    case T123_ROW_HDR:   /* [saud-t127] live: the presenting thread switches the swap chain at its safe point */
        if (!s_hd.on) { snprintf(s_t123_msg, sizeof s_t123_msg, "HDR10 needs SF_HIDPI=1 at start: Save, then restart the game"); s_t127_hdr_want ^= 1; break; }
        s_t127_hdr_want ^= 1; InterlockedExchange(&s_t127_hdr_req, s_t127_hdr_want ? 1 : 0);
        snprintf(s_t123_msg, sizeof s_t123_msg, s_t127_hdr_want ? "HDR10 on: applies now when Windows HDR is on for this screen" : "HDR10 off: SDR output");
        fprintf(stderr, "[saud-t127] HDR10 row now %d (live)%c", s_t127_hdr_want, 10); break;
    case T123_ROW_FG: { static const int gv[4] = { 0, 60, 120, 144 }; int i = 0; for (int k = 0; k < 4; k++) if (gv[k] == s_t127_fg_target) i = k;
        i = (i + d + 4) % 4;
        if (!s_hd.on) { snprintf(s_t123_msg, sizeof s_t123_msg, "Frame Gen needs SF_HIDPI=1 at start: Save, then restart the game"); s_t127_fg_target = gv[i]; break; }
        t127_set_fg(gv[i]);
        snprintf(s_t123_msg, sizeof s_t123_msg, gv[i] ? "Frame Gen: generated frames between real game frames; the game keeps its own speed" : "Frame Gen off: only real game frames");
        break; }
    case T123_ROW_SLOTS: break;
    default: break;
    }
    s_t123_dirty = 1;
}
static void t123_menu_activate(HWND hwnd)   /* under s_t123_lock */
{
    switch (s_t123_focus) {
    case T123_ROW_SLOTS: t125_set_open(1); break;
    case T123_ROW_SHOT: InterlockedExchange(&s_t123_shot_req, 1); snprintf(s_t123_msg, sizeof s_t123_msg, "Screenshot saved to the screenshots folder"); break;
    case T123_ROW_SAVE: t123_settings_save(); break;
    case T123_ROW_EXIT: fprintf(stderr, "[saud-t123-menu] Exit Game%c", 10); s_t123_open = 0; PostMessageA(hwnd, WM_CLOSE, 0, 0); break;
    case T123_ROW_CLOSE: s_t123_open = 0; break;
    default: t123_menu_change(1); break;
    }
    s_t123_dirty = 1;
}
/* Returns 1 when the menu used the message. Runs on the window thread. */
static int t123_menu_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_KEYDOWN && wp == VK_F12) { InterlockedExchange(&s_t123_shot_req, 1); return 1; }   /* [saud-t123-shot] */
    if (t123_menu_off()) return 0;
    if (msg == WM_SYSKEYDOWN && wp == VK_RETURN) {   /* [saud-t126] Alt+Enter: Windowed <-> Borderless through the same live path */
        if (!(lp & (1 << 30))) {
            AcquireSRWLockExclusive(&s_t123_lock); t123_menu_init_values();
            if (s_hd.on) { s_t123_disp ^= 1; t126_window_apply(s_t123_disp); s_t123_dirty = 1; snprintf(s_t123_msg, sizeof s_t123_msg, "Display mode applied now. Save settings keeps it"); }
            ReleaseSRWLockExclusive(&s_t123_lock); }
        return 1; }
    if (msg == WM_KEYDOWN && wp == VK_F9) {   /* [saud-t125] Save Slots */
        AcquireSRWLockExclusive(&s_t123_lock); const int on = !s_t125_open; t125_set_open(on); ReleaseSRWLockExclusive(&s_t123_lock); return 1; }
    if ((msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && wp == VK_F10) {
        AcquireSRWLockExclusive(&s_t123_lock); t123_menu_init_values(); s_t125_open = 0; s_t123_open = !s_t123_open; s_t123_dirty = 1; s_t123_msg[0] = 0; ReleaseSRWLockExclusive(&s_t123_lock);
        fprintf(stderr, "[saud-t123-menu] F10: menu %s%c", s_t123_open ? "open" : "closed", 10); return 1; }
    if (msg == WM_SYSKEYUP && wp == VK_F10) return 1;
    if (s_t125_open && msg == WM_KEYDOWN) {   /* [saud-t125] Save Slots keys; the game never sees them through this window proc */
        const int rpt = (lp & (1 << 30)) != 0; int k = -1;
        switch (wp) { case VK_LEFT: k = T125_K_LEFT; break; case VK_RIGHT: k = T125_K_RIGHT; break; case VK_UP: k = T125_K_UP; break; case VK_DOWN: k = T125_K_DOWN; break;
                      case VK_RETURN: case VK_SPACE: if (!rpt) k = T125_K_ENTER; else return 1; break; case 'O': if (!rpt) k = T125_K_OVER; else return 1; break; case VK_ESCAPE: k = T125_K_CLOSE; break; default: break; }
        if (k < 0) return 0;
        AcquireSRWLockExclusive(&s_t123_lock); t125_key(k); ReleaseSRWLockExclusive(&s_t123_lock); return 1; }
    if (!s_t123_open || msg != WM_KEYDOWN) return 0;
    AcquireSRWLockExclusive(&s_t123_lock);
    int used = 1;
    switch (wp) {
    case VK_UP:     s_t123_focus = (s_t123_focus + T123_NROWS - 1) % T123_NROWS; s_t123_dirty = 1; break;
    case VK_DOWN:   s_t123_focus = (s_t123_focus + 1) % T123_NROWS; s_t123_dirty = 1; break;
    case VK_LEFT:   t123_menu_change(-1); break;
    case VK_RIGHT:  t123_menu_change(1); break;
    case VK_RETURN: case VK_SPACE: t123_menu_activate(hwnd); break;
    case VK_ESCAPE: s_t123_open = 0; s_t123_dirty = 1; break;
    default: used = 0; break;
    }
    ReleaseSRWLockExclusive(&s_t123_lock);
    return used;
}
static void t123_menu_draw(int pw, int ph)   /* under s_t123_lock: GDI into the DIB */
{
    if (!s_t123_dc || pw != s_t123_pw || ph != s_t123_ph) {
        if (s_t123_bmp) DeleteObject(s_t123_bmp);
        if (!s_t123_dc) s_t123_dc = CreateCompatibleDC(NULL);
        BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = pw; bi.bmiHeader.biHeight = -ph;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
        s_t123_bmp = CreateDIBSection(s_t123_dc, &bi, DIB_RGB_COLORS, (void**)&s_t123_px, NULL, 0);
        if (!s_t123_bmp) { s_t123_px = NULL; return; }
        SelectObject(s_t123_dc, s_t123_bmp); s_t123_pw = pw; s_t123_ph = ph;
    }
    HDC dc = s_t123_dc; const int u = ph / 27 > 12 ? ph / 27 : 12;   /* one row unit */
    RECT all = { 0, 0, pw, ph }; HBRUSH bg = CreateSolidBrush(RGB(18, 22, 30)); FillRect(dc, &all, bg); DeleteObject(bg);
    HBRUSH fr = CreateSolidBrush(RGB(200, 160, 70)); RECT t1 = { 0, 0, pw, 3 }, t2 = { 0, ph - 3, pw, ph }, t3 = { 0, 0, 3, ph }, t4 = { pw - 3, 0, pw, ph };
    FillRect(dc, &t1, fr); FillRect(dc, &t2, fr); FillRect(dc, &t3, fr); FillRect(dc, &t4, fr); DeleteObject(fr);
    SetBkMode(dc, TRANSPARENT);
    HFONT fh = CreateFontW(-(u * 11 / 10), 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    HFONT fn = CreateFontW(-(u * 7 / 10), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    HFONT fs = CreateFontW(-(u * 5 / 10), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    HGDIOBJ of = SelectObject(dc, fh); SetTextColor(dc, RGB(240, 230, 205));
    RECT r = { u, u / 2, pw - u, u / 2 + u * 3 / 2 }; DrawTextW(dc, L"SAUD Universal Recomp - Settings", -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, fs); SetTextColor(dc, RGB(150, 160, 175));
    { WCHAR info[200]; swprintf(info, 200, L"Render %ux%u   Output %ux%u   F10 / Esc close   Up/Down select   Left/Right change   Enter apply",
          s_d3d.width * RS(), s_d3d.height * RS(), s_hd.on ? s_hd.bw : s_d3d.width, s_hd.on ? s_hd.bh : s_d3d.height);
      RECT ri = { u, u * 2, pw - u, u * 3 }; DrawTextW(dc, info, -1, &ri, DT_LEFT | DT_VCENTER | DT_SINGLELINE); }
    static const WCHAR* const resn[3] = { L"1280 x 720 (original)", L"2560 x 1440 (QHD)", L"3840 x 2160 (4K)" };
    static const WCHAR* const afn[5] = { L"Off (game setting)", L"2x", L"4x", L"8x", L"16x" };
    const WCHAR* lab[T123_NROWS] = { L"Render resolution (restart)", s_hd.on ? L"Display mode" : L"Display mode (restart)", L"Anisotropic filtering", L"Anti-aliasing",
                                     L"VSync", L"FPS cap", L"FPS counter", L"HDR10", L"Frame Gen", L"Save slots (F9)", L"Take screenshot (F12)", L"Save settings", L"Exit game", L"Close menu" };
    WCHAR val[T123_NROWS][64]; memset(val, 0, sizeof val);
    wcscpy(val[T123_ROW_RES], resn[s_t123_res < 0 ? 0 : s_t123_res]);
    wcscpy(val[T123_ROW_DISP], s_t123_disp ? L"Fullscreen (borderless)" : L"Window");
    { int i = 0; const int cur = t123_af_level(); for (int k = 0; k < 5; k++) if (s_t123_af_vals[k] == cur) i = k; wcscpy(val[T123_ROW_AF], afn[i]); }
    wcscpy(val[T123_ROW_AA], t123_aa_on() ? L"FXAA" : L"Off");
    wcscpy(val[T123_ROW_VSYNC], s_t123_vs ? L"On" : L"Off");
    { WCHAR fb[32]; if (s_t123_fps > 0) swprintf(fb, 32, L"%d", s_t123_fps); else wcscpy(fb, L"Unlimited (0)"); wcscpy(val[T123_ROW_FPS], fb); }   /* [saud-t125] */
    wcscpy(val[T123_ROW_HUD], t126_hud_on() ? L"On" : L"Off");   /* [saud-t126-hud] */
    wcscpy(val[T123_ROW_HDR], !s_t127_hdr_want ? L"Off" : s_t127_hdr_on ? L"On (HDR10 active)" : s_t127_hdr_disp == 0 ? L"On (Windows HDR off: SDR)" : L"On");   /* [saud-t127] */
    { WCHAR gb[32]; if (s_t127_fg_target > 0) swprintf(gb, 32, L"%d", s_t127_fg_target); else wcscpy(gb, L"Off"); wcscpy(val[T123_ROW_FG], gb); }
    SelectObject(dc, fn);
    for (int i = 0; i < T123_NROWS; i++) {
        const int y = u * 3 + u / 2 + i * u * 5 / 4;
        RECT rr = { u / 2, y, pw - u / 2, y + u * 9 / 8 };
        if (i == s_t123_focus) { HBRUSH fb = CreateSolidBrush(RGB(62, 52, 28)); FillRect(dc, &rr, fb); DeleteObject(fb);
            HBRUSH gb = CreateSolidBrush(RGB(220, 175, 70)); RECT bar = { u / 2, y, u / 2 + 5, y + u * 9 / 8 }; FillRect(dc, &bar, gb); DeleteObject(gb); }
        SetTextColor(dc, i == s_t123_focus ? RGB(255, 225, 150) : i == T123_ROW_EXIT ? RGB(235, 140, 120) : RGB(225, 220, 210));
        RECT rl = { u, y, pw / 2 + u, y + u * 9 / 8 }; DrawTextW(dc, lab[i], -1, &rl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (val[i][0]) { WCHAR vb[80]; swprintf(vb, 80, L"<  %ls  >", val[i]); RECT rv = { pw / 2, y, pw - u, y + u * 9 / 8 };
            SetTextColor(dc, i == s_t123_focus ? RGB(255, 235, 180) : RGB(190, 200, 215)); DrawTextW(dc, vb, -1, &rv, DT_RIGHT | DT_VCENTER | DT_SINGLELINE); }
    }
    if (s_t123_msg[0]) { WCHAR m[160]; MultiByteToWideChar(CP_UTF8, 0, s_t123_msg, -1, m, 160); SelectObject(dc, fs); SetTextColor(dc, RGB(150, 210, 160));
        RECT rm = { u, ph - u * 3 / 2, pw - u, ph - u / 3 }; DrawTextW(dc, m, -1, &rm, DT_LEFT | DT_VCENTER | DT_SINGLELINE); }
    SelectObject(dc, of); DeleteObject(fh); DeleteObject(fn); DeleteObject(fs);
    GdiFlush();
}
static u32 s_t123_menu_frames = 0;
static void t123_menu_present(u32 fi)
{
    t125_tick();   /* [saud-t125] */
    const int mode = s_t123_open ? 1 : s_t125_open ? 2 : t125_toast_active() ? 3 : 0;   /* 1 settings, 2 save slots, 3 AUTOSAVE indicator */
    if (!mode) return;
    ID3D12Resource* bb = s_hd.on ? s_hd.bb[fi] : s_d3d.render_targets[fi];
    u32 bw = s_hd.on ? s_hd.bw : s_d3d.width * RS(), bh = s_hd.on ? s_hd.bh : s_d3d.height * RS();
    if (!bb || bw < 320 || bh < 240) return;
    int ph = (int)(bh * (mode == 2 ? 56 : 52) / 100), pw = ph * 4 / 3; if (pw > (int)bw - 8) { pw = (int)bw - 8; ph = pw * 3 / 4; }
    int px = ((int)bw - pw) / 2, py = ((int)bh - ph) / 2;
    if (mode == 3) { ph = (int)bh / 30 > 28 ? (int)bh / 30 : 28; pw = ph * 9 / 2; px = (int)bw - pw - (int)bh / 50; py = (int)bh / 50; if (px < 0) px = 0; }
    AcquireSRWLockExclusive(&s_t123_lock);
    if ((mode == 1 && !s_t123_open) || (mode == 2 && !s_t125_open)) { ReleaseSRWLockExclusive(&s_t123_lock); return; }
    t123_menu_init_values();
    if (s_t123_dirty || mode != s_t125_lastmode || pw != s_t123_pw || ph != s_t123_ph) {
        if (mode == 1) t123_menu_draw(pw, ph); else if (mode == 2) t125_draw_slots(pw, ph); else t125_draw_toast(pw, ph);
        s_t125_lastmode = mode; s_t123_dirty = 0; }
    if (!s_t123_px) { ReleaseSRWLockExclusive(&s_t123_lock); return; }
    const u32 pitch = ((u32)pw * 4 + 255) & ~255u, need = pitch * (u32)ph;
    if (need > s_t123_upsz) {
        for (int f = 0; f < FRAME_COUNT; f++) if (s_t123_up[f]) { s_t123_up[f]->lpVtbl->Release(s_t123_up[f]); s_t123_up[f] = NULL; }
        if (GetCurrentThreadId() == s_t127_fg_tid) t127_idle(); else wait_for_gpu();   /* old upload buffers may still be read ([saud-t127] the presenting thread's fence) */
        D3D12_HEAP_PROPERTIES hu; memset(&hu, 0, sizeof hu); hu.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd; memset(&bd, 0, sizeof bd); bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; bd.Width = need; bd.Height = 1;
        bd.DepthOrArraySize = 1; bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        for (int f = 0; f < FRAME_COUNT; f++) {
            D3D12_RANGE nr = { 0, 0 };
            if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hu, D3D12_HEAP_FLAG_NONE, &bd,
                    D3D12_RESOURCE_STATE_GENERIC_READ, NULL, &IID_ID3D12Resource, (void**)&s_t123_up[f]))) { s_t123_upsz = 0; ReleaseSRWLockExclusive(&s_t123_lock); return; }
            s_t123_up[f]->lpVtbl->Map(s_t123_up[f], 0, &nr, (void**)&s_t123_upp[f]);
        }
        s_t123_upsz = need;
    }
    u8* dst = s_t123_upp[fi];
    for (int yy = 0; yy < ph; yy++) {
        const u8* sp = s_t123_px + (u64)yy * pw * 4; u8* dp = dst + (u64)yy * pitch;
        for (int x = 0; x < pw; x++) { dp[4 * x] = sp[4 * x + 2]; dp[4 * x + 1] = sp[4 * x + 1]; dp[4 * x + 2] = sp[4 * x]; dp[4 * x + 3] = s_t127_hdr_on ? 0 : 255; }   /* [saud-t127] alpha 0 = overlay (HDR paper white) */
    }
    ReleaseSRWLockExclusive(&s_t123_lock);
    if (!s_t123_cl) {
        for (int f = 0; f < FRAME_COUNT; f++)
            s_d3d.device->lpVtbl->CreateCommandAllocator(s_d3d.device, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_t123_alloc[f]);
        if (FAILED(s_d3d.device->lpVtbl->CreateCommandList(s_d3d.device, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_t123_alloc[0], NULL,
                &IID_ID3D12GraphicsCommandList, (void**)&s_t123_cl))) { s_t123_cl = NULL; return; }
        s_t123_cl->lpVtbl->Close(s_t123_cl);
    }
    ID3D12GraphicsCommandList* cl = s_t123_cl;
    s_t123_alloc[fi]->lpVtbl->Reset(s_t123_alloc[fi]); cl->lpVtbl->Reset(cl, s_t123_alloc[fi], NULL);
    D3D12_RESOURCE_BARRIER b; memset(&b, 0, sizeof b); b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = bb; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;
    cl->lpVtbl->ResourceBarrier(cl, 1, &b);
    D3D12_TEXTURE_COPY_LOCATION d, src; memset(&d, 0, sizeof d); memset(&src, 0, sizeof src);
    d.pResource = bb; d.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; d.SubresourceIndex = 0;
    src.pResource = s_t123_up[fi]; src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    src.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8G8B8A8_UNORM; src.PlacedFootprint.Footprint.Width = (UINT)pw;
    src.PlacedFootprint.Footprint.Height = (UINT)ph; src.PlacedFootprint.Footprint.Depth = 1; src.PlacedFootprint.Footprint.RowPitch = pitch;
    cl->lpVtbl->CopyTextureRegion(cl, &d, (UINT)px, (UINT)py, 0, &src, NULL);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST; b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    cl->lpVtbl->ResourceBarrier(cl, 1, &b);
    cl->lpVtbl->Close(cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
    if (s_t123_menu_frames++ == 0) fprintf(stderr, "[saud-t123-menu] first menu frame: panel %dx%d at (%d,%d) on %ux%u%c", pw, ph, px, py, bw, bh, 10);
}
/* ===== [saud-t126-hud] FPS counter overlay =====
 * The number is the real present rate: presents counted over a 0.5 s window (so the digits do not jitter), drawn with GDI into a small
 * DIB only when the number or the size changes, copied into the presented buffer after the game image (and after the F10 / Save Slots
 * panel) on the same queue, like the other overlays. The background is an opaque dark box with a thin border for contrast on any scene. */
static HDC s_t126_hdc; static HBITMAP s_t126_hbmp; static u8* s_t126_hpx; static int s_t126_hw, s_t126_hh;
static ID3D12Resource* s_t126_hup[FRAME_COUNT]; static u8* s_t126_hupp[FRAME_COUNT]; static u32 s_t126_hupsz;
static ID3D12CommandAllocator* s_t126_halloc[FRAME_COUNT]; static ID3D12GraphicsCommandList* s_t126_hcl;
static u32 s_t126_hcnt = 0; static double s_t126_ht0 = 0.0; static int s_t126_hfps = -1, s_t126_hdrawn = -2;
static void t126_hud_present(u32 fi)
{
    if (!t126_hud_on()) return;
    const double now = perf_now();
    if (s_t126_ht0 == 0.0) s_t126_ht0 = now;
    s_t126_hcnt++;
    if (now - s_t126_ht0 >= 0.5) { s_t126_hfps = (int)((double)s_t126_hcnt / (now - s_t126_ht0) + 0.5); s_t126_hcnt = 0; s_t126_ht0 = now; }
    if (s_t126_hfps < 0) return;
    ID3D12Resource* bb = s_hd.on ? s_hd.bb[fi] : s_d3d.render_targets[fi];
    const u32 bw = s_hd.on ? s_hd.bw : s_d3d.width * RS(), bh = s_hd.on ? s_hd.bh : s_d3d.height * RS();
    if (!bb || bw < 320 || bh < 240) return;
    const int fgo = s_t127_fg_owner && s_t127_gfps >= 0;   /* [saud-t127] frame generation presents: show both numbers */
    const int ph = (int)bh / 24 > 28 ? (int)bh / 24 : 28, pw = fgo ? ph * 15 / 2 : ph * 7 / 2, px = (int)bh / 54, py = (int)bh / 54;
    const int hkey = fgo ? 1000000 + s_t126_hfps * 1000 + s_t127_gfps : s_t126_hfps;
    if (pw + px > (int)bw) return;
    if (!s_t126_hdc || pw != s_t126_hw || ph != s_t126_hh || hkey != s_t126_hdrawn) {
        if (!s_t126_hdc) s_t126_hdc = CreateCompatibleDC(NULL);
        if (!s_t126_hbmp || pw != s_t126_hw || ph != s_t126_hh) {
            if (s_t126_hbmp) DeleteObject(s_t126_hbmp);
            BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = pw; bi.bmiHeader.biHeight = -ph;
            bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
            s_t126_hbmp = CreateDIBSection(s_t126_hdc, &bi, DIB_RGB_COLORS, (void**)&s_t126_hpx, NULL, 0);
            if (!s_t126_hbmp) { s_t126_hpx = NULL; return; }
            SelectObject(s_t126_hdc, s_t126_hbmp); s_t126_hw = pw; s_t126_hh = ph;
        }
        HDC dc = s_t126_hdc; RECT all = { 0, 0, pw, ph };
        HBRUSH br = CreateSolidBrush(RGB(200, 160, 70)); FillRect(dc, &all, br); DeleteObject(br);
        RECT in = { 2, 2, pw - 2, ph - 2 }; br = CreateSolidBrush(RGB(12, 14, 20)); FillRect(dc, &in, br); DeleteObject(br);
        SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(255, 255, 255));
        HFONT f = CreateFontW(-(ph * 56 / 100), 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        HGDIOBJ of = SelectObject(dc, f); WCHAR t[48];
        if (fgo) swprintf(t, 48, L"OUT: %d | GAME: %d", s_t126_hfps, s_t127_gfps); else swprintf(t, 48, L"FPS: %d", s_t126_hfps);
        DrawTextW(dc, t, -1, &all, DT_CENTER | DT_VCENTER | DT_SINGLELINE); SelectObject(dc, of); DeleteObject(f); GdiFlush();
        s_t126_hdrawn = hkey;
    }
    if (!s_t126_hpx) return;
    const u32 pitch = ((u32)pw * 4 + 255) & ~255u, need = pitch * (u32)ph;
    if (need > s_t126_hupsz) {
        for (int f = 0; f < FRAME_COUNT; f++) if (s_t126_hup[f]) { s_t126_hup[f]->lpVtbl->Release(s_t126_hup[f]); s_t126_hup[f] = NULL; }
        if (GetCurrentThreadId() == s_t127_fg_tid) t127_idle(); else wait_for_gpu();   /* old upload buffers may still be read ([saud-t127] the presenting thread's fence) */
        D3D12_HEAP_PROPERTIES hu; memset(&hu, 0, sizeof hu); hu.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd; memset(&bd, 0, sizeof bd); bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; bd.Width = need; bd.Height = 1;
        bd.DepthOrArraySize = 1; bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        for (int f = 0; f < FRAME_COUNT; f++) {
            D3D12_RANGE nr = { 0, 0 };
            if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hu, D3D12_HEAP_FLAG_NONE, &bd,
                    D3D12_RESOURCE_STATE_GENERIC_READ, NULL, &IID_ID3D12Resource, (void**)&s_t126_hup[f]))) { s_t126_hupsz = 0; return; }
            s_t126_hup[f]->lpVtbl->Map(s_t126_hup[f], 0, &nr, (void**)&s_t126_hupp[f]);
        }
        s_t126_hupsz = need;
    }
    u8* dst = s_t126_hupp[fi];
    for (int yy = 0; yy < ph; yy++) {
        const u8* sp = s_t126_hpx + (u64)yy * pw * 4; u8* dp = dst + (u64)yy * pitch;
        for (int x = 0; x < pw; x++) { dp[4 * x] = sp[4 * x + 2]; dp[4 * x + 1] = sp[4 * x + 1]; dp[4 * x + 2] = sp[4 * x]; dp[4 * x + 3] = s_t127_hdr_on ? 0 : 255; }   /* [saud-t127] alpha 0 = overlay (HDR paper white) */
    }
    if (!s_t126_hcl) {
        for (int f = 0; f < FRAME_COUNT; f++)
            s_d3d.device->lpVtbl->CreateCommandAllocator(s_d3d.device, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_t126_halloc[f]);
        if (FAILED(s_d3d.device->lpVtbl->CreateCommandList(s_d3d.device, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_t126_halloc[0], NULL,
                &IID_ID3D12GraphicsCommandList, (void**)&s_t126_hcl))) { s_t126_hcl = NULL; return; }
        s_t126_hcl->lpVtbl->Close(s_t126_hcl);
    }
    ID3D12GraphicsCommandList* cl = s_t126_hcl;
    s_t126_halloc[fi]->lpVtbl->Reset(s_t126_halloc[fi]); cl->lpVtbl->Reset(cl, s_t126_halloc[fi], NULL);
    D3D12_RESOURCE_BARRIER b; memset(&b, 0, sizeof b); b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = bb; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;
    cl->lpVtbl->ResourceBarrier(cl, 1, &b);
    D3D12_TEXTURE_COPY_LOCATION d, src; memset(&d, 0, sizeof d); memset(&src, 0, sizeof src);
    d.pResource = bb; d.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; d.SubresourceIndex = 0;
    src.pResource = s_t126_hup[fi]; src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    src.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8G8B8A8_UNORM; src.PlacedFootprint.Footprint.Width = (UINT)pw;
    src.PlacedFootprint.Footprint.Height = (UINT)ph; src.PlacedFootprint.Footprint.Depth = 1; src.PlacedFootprint.Footprint.RowPitch = pitch;
    cl->lpVtbl->CopyTextureRegion(cl, &d, (UINT)px, (UINT)py, 0, &src, NULL);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST; b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    cl->lpVtbl->ResourceBarrier(cl, 1, &b);
    cl->lpVtbl->Close(cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
}
/* ===== [saud-t126-hud] end ===== */
/* ===== [saud-t127] HDR10 output + frame generation =====
 * Clean-room, MIT-compatible code written for this port; nothing copied from any emulator, driver SDK or GPL source.
 *
 * HDR10 (SAUD_HDR10=1, F10 row "HDR10"):
 *  - The window's screen is found by HMONITOR in a FRESH DXGI factory (an old factory keeps a stale colour space after the Windows
 *    HDR switch), and IDXGIOutput6::GetDesc1 is logged in full. Only when its ColorSpace is DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020
 *    (Windows "Use HDR" on) does the swap chain become R10G10B10A2 + SetColorSpace1(G2084 / P2020). Otherwise it stays plain SDR
 *    R8G8B8A8 (never a washed-out PQ image on an SDR desktop), and the menu says Windows HDR is off.
 *  - Encode pass: game sRGB (2.2) -> linear -> BT.709 to BT.2020 primaries -> nits (paper white SAUD_HDR_WHITE, else the Windows SDR white level) ->
 *    gentle highlight expansion above 60 % luminance up to SAUD_HDR_PEAK (default 1000, never above the screen's MaxLuminance)
 *    -> ST.2084 PQ. Overlay pixels (menu, Save Slots, FPS counter) are marked by alpha 0 in the compose buffer and stay at paper white.
 *  - IDXGIFactory::IsCurrent is polled once a second: switching Windows HDR on/off while the game runs re-evaluates the output.
 *
 * Frame generation (SAUD_FG_TARGET=60/120/144, F10 row "Frame Gen"; SAUD_FG=0 forces it off):
 *  - The game is NOT sped up: the render thread runs the game's own RSX flips exactly as before; it only copies each finished game
 *    frame into a 3-slot history on the GPU and no longer calls Present itself.
 *  - A separate presenting thread runs on a high-resolution timer at the target rate. For each output frame at time T it uses the
 *    last two real game frames A (older) and B (newer) and the phase t = (T - arrival of B) / game frame interval:
 *      1. once per new pair: luminance pyramids (1/4 and 1/8 size), coarse block matching on 1/8 (8x8 blocks, +-8 px full search),
 *         fine block matching on 1/4 (8x8 blocks; zero, temporal and 9 coarse-neighbour predictors, +-2 px and half-pixel refinement),
 *         symmetric (centred between A and B, so no holes), then a 3x3 vector-median filter and a frame-wide match score;
 *      2. per output frame: motion-compensated bidirectional interpolation at t, with occlusion handling (when the two warped samples
 *         disagree the nearer frame's warped sample is used, no double image), low-confidence blocks and scene cuts fall back to the
 *         nearer REAL frame, and static pixels use exact texels (the game's own HUD stays sharp);
 *      3. the same present pass as before (FXAA / fit), then the F10 / Save Slots / FPS overlays on top of EVERY presented frame,
 *         then the HDR10 encode (if on) and Present.
 *  - Honest numbers: the HUD shows "OUT: <presented/s> | GAME: <real game frames/s>" while frame generation presents, and the plain
 *    "FPS: <n>" otherwise; the log ([saud-t127-fg]) prints presented, real and generated frames per second and the GPU time.
 *  - The display is one game frame behind the game (interpolation needs the next real frame), as with every interpolating method. */
static int d3d12_vsync_off(void);
static ID3D12DescriptorHeap *s_t127_hdr_rtvh = NULL, *s_t127_hdr_srvh = NULL;
static ID3D12PipelineState* s_t127_hdr_pso = NULL;
static ID3D12CommandAllocator* s_t127_hdr_alloc[FRAME_COUNT]; static ID3D12GraphicsCommandList* s_t127_hdr_cl = NULL;
static int s_t127_hdr_init_state = 0;
static IDXGIFactory1* s_t127_fac = NULL; static double s_t127_fac_t = 0.0;
static const char* t127_cs_name(int cs)
{
    switch (cs) {
    case DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709:    return "RGB_FULL_G22_NONE_P709 (SDR)";
    case DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709:    return "RGB_FULL_G10_NONE_P709 (scRGB)";
    case DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020: return "RGB_FULL_G2084_NONE_P2020 (HDR10)";
    default: return "other";
    }
}
/* 1 = Windows HDR on for the screen that shows the window, 0 = off, -1 = unknown. Logs DXGI_OUTPUT_DESC1. */
/* Windows "SDR content brightness" for the display \\.\DISPLAYn (DISPLAYCONFIG_SDR_WHITE_LEVEL, 1000 = 80 nits), 0 if unknown */
static float t127_sdr_white(const WCHAR* gdi_name)
{
    UINT32 np = 0, nm = 0; float nits = 0.0f;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) != ERROR_SUCCESS || !np) return 0.0f;
    DISPLAYCONFIG_PATH_INFO* pa = (DISPLAYCONFIG_PATH_INFO*)calloc(np, sizeof *pa);
    DISPLAYCONFIG_MODE_INFO* mo = (DISPLAYCONFIG_MODE_INFO*)calloc(nm ? nm : 1, sizeof *mo);
    if (pa && mo && QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pa, &nm, mo, NULL) == ERROR_SUCCESS) {
        for (UINT32 i = 0; i < np && nits <= 0.0f; i++) {
            DISPLAYCONFIG_SOURCE_DEVICE_NAME sn; memset(&sn, 0, sizeof sn);
            sn.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME; sn.header.size = sizeof sn;
            sn.header.adapterId = pa[i].sourceInfo.adapterId; sn.header.id = pa[i].sourceInfo.id;
            if (DisplayConfigGetDeviceInfo(&sn.header) != ERROR_SUCCESS || lstrcmpiW(sn.viewGdiDeviceName, gdi_name) != 0) continue;
            DISPLAYCONFIG_SDR_WHITE_LEVEL wl; memset(&wl, 0, sizeof wl);
            wl.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL; wl.header.size = sizeof wl;
            wl.header.adapterId = pa[i].targetInfo.adapterId; wl.header.id = pa[i].targetInfo.id;
            if (DisplayConfigGetDeviceInfo(&wl.header) == ERROR_SUCCESS && wl.SDRWhiteLevel) nits = (float)wl.SDRWhiteLevel * 80.0f / 1000.0f;
        }
    }
    free(pa); free(mo);
    return nits;
}
static int t127_hdr_detect(int log)
{
    IDXGIFactory1* f = NULL; int on = -1;
    if (FAILED(CreateDXGIFactory1(&IID_IDXGIFactory1, (void**)&f)) || !f) return -1;
    HMONITOR mon = s_d3d.hwnd ? MonitorFromWindow(s_d3d.hwnd, MONITOR_DEFAULTTOPRIMARY) : MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    for (UINT a = 0; on < 0; a++) {
        IDXGIAdapter1* ad = NULL; if (f->lpVtbl->EnumAdapters1(f, a, &ad) == DXGI_ERROR_NOT_FOUND || !ad) break;
        for (UINT o = 0; on < 0; o++) {
            IDXGIOutput* out = NULL; if (ad->lpVtbl->EnumOutputs(ad, o, &out) == DXGI_ERROR_NOT_FOUND || !out) break;
            DXGI_OUTPUT_DESC od; memset(&od, 0, sizeof od); out->lpVtbl->GetDesc(out, &od);
            if (od.Monitor == mon) {
                IDXGIOutput6* o6 = NULL;
                if (SUCCEEDED(out->lpVtbl->QueryInterface(out, &IID_IDXGIOutput6, (void**)&o6)) && o6) {
                    DXGI_OUTPUT_DESC1 d; memset(&d, 0, sizeof d);
                    if (SUCCEEDED(o6->lpVtbl->GetDesc1(o6, &d))) {
                        on = d.ColorSpace == DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020; s_t127_hdr_maxnits = d.MaxLuminance; s_t127_hdr_sdrwhite = t127_sdr_white(d.DeviceName);
                        if (log) {
                            char dn[64]; WideCharToMultiByte(CP_UTF8, 0, d.DeviceName, -1, dn, sizeof dn, NULL, NULL);
                            fprintf(stderr, "[saud-t127] DXGI_OUTPUT_DESC1 %s %ldx%ld: ColorSpace=%d %s, BitsPerColor=%u, MinLuminance=%.4f, MaxLuminance=%.1f, "
                                            "MaxFullFrameLuminance=%.1f nits, red(%.3f,%.3f) green(%.3f,%.3f) blue(%.3f,%.3f) white(%.4f,%.4f) -> Windows HDR %s%c",
                                    dn, (long)(d.DesktopCoordinates.right - d.DesktopCoordinates.left), (long)(d.DesktopCoordinates.bottom - d.DesktopCoordinates.top),
                                    (int)d.ColorSpace, t127_cs_name((int)d.ColorSpace), d.BitsPerColor, (double)d.MinLuminance, (double)d.MaxLuminance,
                                    (double)d.MaxFullFrameLuminance, (double)d.RedPrimary[0], (double)d.RedPrimary[1], (double)d.GreenPrimary[0], (double)d.GreenPrimary[1],
                                    (double)d.BluePrimary[0], (double)d.BluePrimary[1], (double)d.WhitePoint[0], (double)d.WhitePoint[1], on ? "ON" : "OFF", 10);
                            fprintf(stderr, "[saud-t127] Windows SDR content brightness (SDR white level) for %s: %.0f nits%c", dn, (double)s_t127_hdr_sdrwhite, 10);
                        }
                    }
                    o6->lpVtbl->Release(o6);
                } else if (log) fprintf(stderr, "[saud-t127] IDXGIOutput6 not available: HDR state unknown%c", 10);
            }
            out->lpVtbl->Release(out);
        }
        ad->lpVtbl->Release(ad);
    }
    if (s_t127_fac) s_t127_fac->lpVtbl->Release(s_t127_fac);
    s_t127_fac = f;   /* kept for IsCurrent() */
    if (on < 0 && log) fprintf(stderr, "[saud-t127] no DXGI output found for the window's monitor: HDR state unknown%c", 10);
    s_t127_hdr_disp = on;
    return on;
}
/* presenting thread, once per present: a display-configuration change (Windows HDR switched, monitor change) re-evaluates HDR10 */
static void t127_hdr_poll(void)
{
    if (!s_t127_hdr_want || !s_t127_fac) return;
    const double now = perf_now(); if (now - s_t127_fac_t < 1.0) return; s_t127_fac_t = now;
    if (!s_t127_fac->lpVtbl->IsCurrent(s_t127_fac)) {
        fprintf(stderr, "[saud-t127] display configuration changed: re-checking Windows HDR%c", 10);
        InterlockedExchange(&s_t127_hdr_req, 1);
    }
}
static int t127_hdr_init(void)
{
    if (s_t127_hdr_init_state) return s_t127_hdr_init_state > 0;
    s_t127_hdr_init_state = -1;
    ID3D12Device* d = s_d3d.device; if (!d || !s_hd.rs) return 0;
    D3D12_DESCRIPTOR_HEAP_DESC hd; memset(&hd, 0, sizeof hd);
    hd.NumDescriptors = FRAME_COUNT; hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    if (FAILED(d->lpVtbl->CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_t127_hdr_rtvh))) return 0;
    hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV; hd.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
    if (FAILED(d->lpVtbl->CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_t127_hdr_srvh))) return 0;
    for (u32 i = 0; i < FRAME_COUNT; i++)
        if (FAILED(d->lpVtbl->CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_t127_hdr_alloc[i]))) return 0;
    if (FAILED(d->lpVtbl->CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_t127_hdr_alloc[0], NULL, &IID_ID3D12GraphicsCommandList, (void**)&s_t127_hdr_cl))) return 0;
    s_t127_hdr_cl->lpVtbl->Close(s_t127_hdr_cl);
    static const char vs[] =
        "float4 main(uint id : SV_VertexID) : SV_Position {\n"
        "  float2 p = float2((id << 1) & 2, id & 2);\n"
        "  return float4(p * float2(2, -2) + float2(-1, 1), 0, 1); }\n";
    static const char ps[] =   /* k.x paper white nits, k.y peak nits; compose alpha 0 = overlay pixel (no highlight expansion) */
        "Texture2D<float4> t : register(t0);\n"
        "cbuffer C : register(b0) { float4 k; float4 m; };\n"
        "float3 pq(float3 L) { const float m1 = 0.1593017578125, m2 = 78.84375, c1 = 0.8359375, c2 = 18.8515625, c3 = 18.6875;\n"
        "  float3 p = pow(saturate(L), m1); return pow((c1 + c2 * p) / (1.0 + c3 * p), m2); }\n"
        "float4 main(float4 pos : SV_Position) : SV_Target {\n"
        "  float4 c = t.Load(int3((int2)pos.xy, 0));\n"
        "  float3 l = pow(saturate(c.rgb), 2.2);\n"
        "  float Y = dot(l, float3(0.2126, 0.7152, 0.0722));\n"
        "  float e = max(k.y / max(k.x, 1.0) - 1.0, 0.0) * step(0.5, c.a);\n"
        "  float u = saturate((Y - 0.6) / 0.4); l *= 1.0 + e * u * u;\n"
        "  const float3x3 M = { 0.627404, 0.329283, 0.043313,  0.069097, 0.919540, 0.011362,  0.016391, 0.088013, 0.895595 };\n"
        "  float3 r = max(mul(M, l), 0.0);\n"
        "  return float4(pq(r * (k.x / 10000.0)), 1); }\n";
    ID3DBlob *vb = NULL, *pb = NULL, *err = NULL;
    if (FAILED(D3DCompile(vs, sizeof vs - 1, "t127_hdr_vs", NULL, NULL, "main", "vs_5_0", 0, 0, &vb, &err)) ||
        FAILED(D3DCompile(ps, sizeof ps - 1, "t127_hdr_ps", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &err))) {
        fprintf(stderr, "[saud-t127] HDR shader: %s%c", err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?", 10); return 0; }
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd; memset(&pd, 0, sizeof pd);
    pd.pRootSignature = s_hd.rs;
    pd.VS.pShaderBytecode = vb->lpVtbl->GetBufferPointer(vb); pd.VS.BytecodeLength = vb->lpVtbl->GetBufferSize(vb);
    pd.PS.pShaderBytecode = pb->lpVtbl->GetBufferPointer(pb); pd.PS.BytecodeLength = pb->lpVtbl->GetBufferSize(pb);
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = 0xFFFFFFFFu;
    pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID; pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE; pd.RasterizerState.DepthClipEnable = TRUE;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = 1; pd.RTVFormats[0] = DXGI_FORMAT_R10G10B10A2_UNORM; pd.SampleDesc.Count = 1;
    HRESULT hr = d->lpVtbl->CreateGraphicsPipelineState(d, &pd, &IID_ID3D12PipelineState, (void**)&s_t127_hdr_pso);
    vb->lpVtbl->Release(vb); pb->lpVtbl->Release(pb);
    if (FAILED(hr)) { fprintf(stderr, "[saud-t127] HDR PSO failed 0x%08lX%c", (unsigned long)hr, 10); return 0; }
    s_t127_hdr_init_state = 1; fprintf(stderr, "[saud-t127] HDR10 encode pass ready (PQ ST.2084, Rec.2020)%c", 10);
    return 1;
}
static void t127_msg(const char* m)   /* NOT under s_t123_lock */
{
    AcquireSRWLockExclusive(&s_t123_lock); snprintf(s_t123_msg, sizeof s_t123_msg, "%s", m); s_t123_dirty = 1; ReleaseSRWLockExclusive(&s_t123_lock);
}
/* presenting thread, inside t126_present_prepare: what the swap chain should be after a request */
static int t127_hdr_decide(LONG req)
{
    if (!req) { if (s_t127_hdr_on) t127_msg("HDR10 off: SDR output"); return 0; }
    const int disp = t127_hdr_detect(1);
    if (disp != 1) {
        fprintf(stderr, "[saud-t127] SAUD_HDR10=1 but Windows HDR is %s for this screen: SDR R8G8B8A8 output (HDR10 starts by itself once Windows HDR is on)%c",
                disp == 0 ? "OFF" : "unknown", 10);
        t127_msg("HDR10 is ready, but Windows HDR is off: turn on Settings > Display > Use HDR (the game switches by itself)");
        return 0;
    }
    if (!t127_hdr_init()) { t127_msg("HDR10 could not be set up (see the log): SDR output"); return 0; }
    /* paper white: SAUD_HDR_WHITE if set, else the Windows SDR white level (the game matches the desktop), else 200 nits */
    const char* wsrc = "default";
    float white = 200.0f;
    if (s_t127_hdr_white_env > 0.0f) { white = s_t127_hdr_white_env; wsrc = "SAUD_HDR_WHITE"; }
    else if (s_t127_hdr_sdrwhite >= 80.0f) { white = s_t127_hdr_sdrwhite; wsrc = "Windows SDR white level"; }
    /* peak: SAUD_HDR_PEAK (default 1000), never above the screen's MaxLuminance, never below paper white */
    float peak = s_t127_hdr_peak_req; if (s_t127_hdr_maxnits > 0.0f && peak > s_t127_hdr_maxnits) peak = s_t127_hdr_maxnits;
    if (peak < white) peak = white;
    s_t127_hdr_white = white; s_t127_hdr_peak = peak;
    fprintf(stderr, "[saud-t127] HDR10 on: paper white %.0f nits (%s), peak %.0f nits (requested %.0f, screen max %.0f)%c", (double)white, wsrc, (double)peak,
            (double)s_t127_hdr_peak_req, (double)s_t127_hdr_maxnits, 10);
    t127_msg("HDR10 on (Windows HDR is on for this screen)");
    return 1;
}
static HRESULT t127_make_compose(u32 i, u32 w, u32 h)   /* HDR: 8-bit compose buffer i (game + overlays exactly as in SDR) */
{
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td; memset(&td, 0, sizeof td);
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D; td.Width = w; td.Height = h; td.DepthOrArraySize = 1; td.MipLevels = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1; td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    td.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    return s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
        D3D12_RESOURCE_STATE_PRESENT, NULL, &IID_ID3D12Resource, (void**)&s_hd.bb[i]);
}
static void t127_hdr_views(void)   /* RTVs of the real swap-chain buffers, SRVs of the compose buffers */
{
    if (!s_t127_hdr_rtvh || !s_t127_hdr_srvh) return;
    ID3D12Device* d = s_d3d.device;
    const u32 sinc = d->lpVtbl->GetDescriptorHandleIncrementSize(d, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        if (!s_t127_sc[i] || !s_hd.bb[i]) continue;
        D3D12_CPU_DESCRIPTOR_HANDLE r; s_t127_hdr_rtvh->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_t127_hdr_rtvh, &r); r.ptr += (SIZE_T)i * s_hd.rtv_inc;
        d->lpVtbl->CreateRenderTargetView(d, s_t127_sc[i], NULL, r);
        D3D12_CPU_DESCRIPTOR_HANDLE s; s_t127_hdr_srvh->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_t127_hdr_srvh, &s); s.ptr += (SIZE_T)i * sinc;
        D3D12_SHADER_RESOURCE_VIEW_DESC sv; memset(&sv, 0, sizeof sv);
        sv.Format = DXGI_FORMAT_R8G8B8A8_UNORM; sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
        sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING; sv.Texture2D.MipLevels = 1;
        d->lpVtbl->CreateShaderResourceView(d, s_hd.bb[i], &sv, s);
    }
}
/* HDR: compose buffer dfi -> HDR10 swap-chain buffer dfi, after every overlay, right before Present (no-op in SDR) */
static void t127_hdr_encode(u32 dfi)
{
    if (!s_t127_hdr_on || dfi >= FRAME_COUNT || !s_t127_sc[dfi] || !s_hd.bb[dfi] || !s_t127_hdr_pso) return;
    ID3D12GraphicsCommandList* cl = s_t127_hdr_cl;
    s_t127_hdr_alloc[dfi]->lpVtbl->Reset(s_t127_hdr_alloc[dfi]);
    cl->lpVtbl->Reset(cl, s_t127_hdr_alloc[dfi], s_t127_hdr_pso);
    D3D12_RESOURCE_BARRIER b[2]; memset(b, 0, sizeof b);
    b[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION; b[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES; b[1] = b[0];
    b[0].Transition.pResource = s_hd.bb[dfi];    b[0].Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b[0].Transition.StateAfter = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    b[1].Transition.pResource = s_t127_sc[dfi]; b[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b[1].Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
    cl->lpVtbl->ResourceBarrier(cl, 2, b);
    D3D12_CPU_DESCRIPTOR_HANDLE rh; s_t127_hdr_rtvh->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_t127_hdr_rtvh, &rh); rh.ptr += (SIZE_T)dfi * s_hd.rtv_inc;
    cl->lpVtbl->OMSetRenderTargets(cl, 1, &rh, FALSE, NULL);
    ID3D12DescriptorHeap* hp[1] = { s_t127_hdr_srvh }; cl->lpVtbl->SetDescriptorHeaps(cl, 1, hp);
    cl->lpVtbl->SetGraphicsRootSignature(cl, s_hd.rs);
    float k[8] = { s_t127_hdr_white, s_t127_hdr_peak, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f };
    cl->lpVtbl->SetGraphicsRoot32BitConstants(cl, 0, 8, k, 0);
    D3D12_GPU_DESCRIPTOR_HANDLE gh; s_t127_hdr_srvh->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_t127_hdr_srvh, &gh);
    gh.ptr += (UINT64)dfi * s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
    cl->lpVtbl->SetGraphicsRootDescriptorTable(cl, 1, gh);
    D3D12_VIEWPORT vp = { 0.0f, 0.0f, (float)s_hd.bw, (float)s_hd.bh, 0.0f, 1.0f };
    D3D12_RECT scr = { 0, 0, (LONG)s_hd.bw, (LONG)s_hd.bh };
    cl->lpVtbl->RSSetViewports(cl, 1, &vp); cl->lpVtbl->RSSetScissorRects(cl, 1, &scr);
    cl->lpVtbl->IASetPrimitiveTopology(cl, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    cl->lpVtbl->DrawInstanced(cl, 3, 1, 0, 0);
    b[0].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE; b[0].Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    b[1].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;         b[1].Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    cl->lpVtbl->ResourceBarrier(cl, 2, b);
    cl->lpVtbl->Close(cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
    { static int once = 0; if (!once) { once = 1; fprintf(stderr, "[saud-t127] first HDR10 present: paper white %.0f nits, peak %.0f nits%c", (double)s_t127_hdr_white, (double)s_t127_hdr_peak, 10); } }
}
/* ---- [saud-t127] frame generation ---- */
#define T127_HIST 3
static const char s_t127_cs[] =
    "Texture2D<float4> H0 : register(t0);\n"
    "Texture2D<float4> H1 : register(t1);\n"
    "Texture2D<float4> H2 : register(t2);\n"
    "Texture2D<float> S4A : register(t3);\n"
    "Texture2D<float> S4B : register(t4);\n"
    "Texture2D<float> S8A : register(t5);\n"
    "Texture2D<float> S8B : register(t6);\n"
    "RWTexture2D<float> U4A : register(u0);\n"
    "RWTexture2D<float> U4B : register(u1);\n"
    "RWTexture2D<float> U8A : register(u2);\n"
    "RWTexture2D<float> U8B : register(u3);\n"
    "RWTexture2D<float4> UO : register(u4);\n"
    "RWStructuredBuffer<float4> FC : register(u5);\n"
    "RWStructuredBuffer<float4> FF : register(u6);\n"
    "RWStructuredBuffer<float4> FM : register(u7);\n"
    "RWStructuredBuffer<uint> ST : register(u8);\n"
    "SamplerState LS : register(s0);\n"
    "cbuffer K : register(b0) { uint ia, ib, gw, gh, l4w, l4h, l8w, l8h, cw, chh, fw, fh; float tt, cut; uint fl, pad; };\n"
    "float4 HL(uint i, int2 p) { p = clamp(p, int2(0, 0), int2(gw - 1, gh - 1));\n"
    "  if (i == 0) return H0.Load(int3(p, 0)); if (i == 1) return H1.Load(int3(p, 0)); return H2.Load(int3(p, 0)); }\n"
    "float4 HS(uint i, float2 q) { float2 uv = q / float2(gw, gh);\n"
    "  if (i == 0) return H0.SampleLevel(LS, uv, 0); if (i == 1) return H1.SampleLevel(LS, uv, 0); return H2.SampleLevel(LS, uv, 0); }\n"
    "float Lu(float3 c) { return dot(c, float3(0.299, 0.587, 0.114)); }\n"
    /* luminance at 1/4 size (4x4 box) for A and B; also clears the frame-wide match score */
    "[numthreads(8, 8, 1)] void CSL4(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x == 0 && id.y == 0) { ST[0] = 0; ST[1] = 0; ST[2] = 0; ST[3] = 0; }\n"
    "  if (id.x >= l4w || id.y >= l4h) return;\n"
    "  int2 b = int2(id.xy) * 4; float a = 0, c = 0;\n"
    "  [unroll] for (int j = 0; j < 4; j++) [unroll] for (int i = 0; i < 4; i++) { a += Lu(HL(ia, b + int2(i, j)).rgb); c += Lu(HL(ib, b + int2(i, j)).rgb); }\n"
    "  U4A[id.xy] = a / 16.0; U4B[id.xy] = c / 16.0; }\n"
    "[numthreads(8, 8, 1)] void CSL8(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x >= l8w || id.y >= l8h) return;\n"
    "  int2 b = int2(id.xy) * 2; int2 m = int2(l4w - 1, l4h - 1); float a = 0, c = 0;\n"
    "  [unroll] for (int j = 0; j < 2; j++) [unroll] for (int i = 0; i < 2; i++) { int2 q = min(b + int2(i, j), m); a += U4A[q]; c += U4B[q]; }\n"
    "  U8A[id.xy] = a * 0.25; U8B[id.xy] = c * 0.25; }\n"
    /* symmetric block cost: A at q - d/2, B at q + d/2 (centred between the two frames), mean absolute difference */
    "float Sad8(int2 o, float2 d) { float s = 0; float2 iv = 1.0 / float2(l8w, l8h);\n"
    "  [unroll] for (int j = 0; j < 8; j++) [unroll] for (int i = 0; i < 8; i++) { float2 q = float2(o) + float2(i, j) + 0.5;\n"
    "    s += abs(S8A.SampleLevel(LS, (q - 0.5 * d) * iv, 0) - S8B.SampleLevel(LS, (q + 0.5 * d) * iv, 0)); }\n"
    "  return s / 64.0; }\n"
    "float Sad4(int2 o, float2 d) { float s = 0; float2 iv = 1.0 / float2(l4w, l4h);\n"
    "  [unroll] for (int j = 0; j < 8; j++) [unroll] for (int i = 0; i < 8; i++) { float2 q = float2(o) + float2(i, j) + 0.5;\n"
    "    s += abs(S4A.SampleLevel(LS, (q - 0.5 * d) * iv, 0) - S4B.SampleLevel(LS, (q + 0.5 * d) * iv, 0)); }\n"
    "  return s / 64.0; }\n"
    /* coarse: 8x8 blocks on the 1/8 image, full search +-8 px (= +-64 game px), zero motion preferred on near ties */
    "[numthreads(8, 8, 1)] void CSC(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x >= cw || id.y >= chh) return;\n"
    "  int2 o = int2(id.xy) * 8; float s0 = Sad8(o, float2(0, 0)); float best = s0 * 0.9, bs = s0; float2 bd = float2(0, 0);\n"
    "  [loop] for (int y = -8; y <= 8; y++) [loop] for (int x = -8; x <= 8; x++) { if (x == 0 && y == 0) continue;\n"
    "    float2 d = float2(x, y); float s = Sad8(o, d); float c = s + 0.0015 * length(d); if (c < best) { best = c; bs = s; bd = d; } }\n"
    "  FC[id.y * cw + id.x] = float4(bd, bs, s0); }\n"
    /* fine: 8x8 blocks on the 1/4 image; predictors zero, temporal (previous pair), 3x3 coarse neighbours; then +-2 px and half-pixel refinement */
    "[numthreads(8, 8, 1)] void CSF(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x >= fw || id.y >= fh) return;\n"
    "  const uint ix = id.y * fw + id.x; int2 o = int2(id.xy) * 8;\n"
    "  float s0 = Sad4(o, float2(0, 0)); float best = s0 * 0.9, bs = s0; float2 bd = float2(0, 0);\n"
    "  float2 cand[10]; cand[0] = (fl & 1) ? FM[ix].xy : float2(0, 0);\n"
    "  int2 cb = int2(id.xy) / 2; int n = 1;\n"
    "  [unroll] for (int dy = -1; dy <= 1; dy++) [unroll] for (int dx = -1; dx <= 1; dx++) {\n"
    "    int2 q = clamp(cb + int2(dx, dy), int2(0, 0), int2(cw - 1, chh - 1)); cand[n++] = FC[q.y * cw + q.x].xy * 2.0; }\n"
    "  [loop] for (int k = 0; k < 10; k++) { float2 d = cand[k]; float s = Sad4(o, d); float c = s + 0.001 * length(d); if (c < best) { best = c; bs = s; bd = d; } }\n"
    "  float2 ce = bd;\n"
    "  [loop] for (int y = -2; y <= 2; y++) [loop] for (int x = -2; x <= 2; x++) { if (x == 0 && y == 0) continue;\n"
    "    float2 d = ce + float2(x, y); float s = Sad4(o, d); float c = s + 0.001 * length(d); if (c < best) { best = c; bs = s; bd = d; } }\n"
    "  ce = bd;\n"
    "  [loop] for (int y2 = -1; y2 <= 1; y2++) [loop] for (int x2 = -1; x2 <= 1; x2++) { if (x2 == 0 && y2 == 0) continue;\n"
    "    float2 d = ce + 0.5 * float2(x2, y2); float s = Sad4(o, d); float c = s + 0.001 * length(d); if (c < best) { best = c; bs = s; bd = d; } }\n"
    "  FF[ix] = float4(bd, bs, s0); }\n"
    /* 3x3 vector median (the neighbour vector closest to all others) + frame-wide mean match error for scene-cut detection */
    "[numthreads(8, 8, 1)] void CSM(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x >= fw || id.y >= fh) return;\n"
    "  const uint ix = id.y * fw + id.x; float2 v[9]; int n = 0;\n"
    "  [unroll] for (int dy = -1; dy <= 1; dy++) [unroll] for (int dx = -1; dx <= 1; dx++) {\n"
    "    int2 q = clamp(int2(id.xy) + int2(dx, dy), int2(0, 0), int2(fw - 1, fh - 1)); v[n++] = FF[q.y * fw + q.x].xy; }\n"
    "  int bi = 4; float bsum = 1e30;\n"
    "  [unroll] for (int i = 0; i < 9; i++) { float s = 0; [unroll] for (int j = 0; j < 9; j++) { float2 e = abs(v[i] - v[j]); s += e.x + e.y; } if (s < bsum) { bsum = s; bi = i; } }\n"
    "  float4 me = FF[ix]; FM[ix] = float4(v[bi], me.z, me.w);\n"
    "  InterlockedAdd(ST[0], (uint)(saturate(me.z) * 4096.0)); InterlockedAdd(ST[1], 1u); }\n"
    /* per output frame: motion-compensated bidirectional interpolation at phase tt */
    "[numthreads(8, 8, 1)] void CSI(uint3 id : SV_DispatchThreadID) {\n"
    "  if (id.x >= gw || id.y >= gh) return;\n"
    "  int2 p = int2(id.xy); float4 A0 = HL(ia, p), B0 = HL(ib, p); float4 nr = tt < 0.5 ? A0 : B0;\n"
    "  float ms = (float)ST[0] / (4096.0 * max((float)ST[1], 1.0));\n"
    "  if (ms > cut) { UO[p] = float4(nr.rgb, 1); return; }\n"
    "  float2 g = (float2(p) + 0.5) / 32.0 - 0.5; int2 g0 = int2(floor(g)); float2 f = g - float2(g0); int2 mx = int2(fw - 1, fh - 1);\n"
    "  int2 a = clamp(g0, int2(0, 0), mx), b = clamp(g0 + int2(1, 1), int2(0, 0), mx);\n"
    "  float4 v = lerp(lerp(FM[a.y * fw + a.x], FM[a.y * fw + b.x], f.x), lerp(FM[b.y * fw + a.x], FM[b.y * fw + b.x], f.x), f.y);\n"
    "  float2 d = v.xy * 4.0; float conf = saturate(1.0 - (v.z - 0.03) / 0.05);\n"
    "  float4 c;\n"
    "  if (dot(d, d) < 0.0625) c = lerp(A0, B0, tt);\n"
    "  else { float2 q = float2(p) + 0.5; float4 cA = HS(ia, q - tt * d), cB = HS(ib, q + (1.0 - tt) * d);\n"
    "    float e = abs(Lu(cA.rgb) - Lu(cB.rgb)); float4 bl = lerp(cA, cB, tt); float4 nw = tt < 0.5 ? cA : cB;\n"
    "    c = lerp(bl, nw, saturate((e - 0.05) / 0.10)); }\n"
    "  c = lerp(nr, c, conf);\n"
    "  UO[p] = float4(c.rgb, 1); }\n";
enum { T127_CS_L4 = 0, T127_CS_L8, T127_CS_C, T127_CS_F, T127_CS_M, T127_CS_I, T127_NCS };
/* descriptor heap: 0..2 history SRVs, 3..6 luma SRVs, 7 output SRV | 8..11 luma UAVs, 12 output UAV, 13..15 vector fields, 16 score */
enum { T127_D_HIST = 0, T127_D_OUTSRV = 7, T127_D_UAV = 8, T127_NDESC = 17 };
typedef struct {
    int inited, failed;
    u32 gw, gh, l4w, l4h, l8w, l8h, cw, ch, fw, fh;
    ID3D12Resource* hist[T127_HIST]; ID3D12Resource* lum[4]; ID3D12Resource* out;
    ID3D12Resource* fc; ID3D12Resource* ff; ID3D12Resource* fm; ID3D12Resource* st;
    ID3D12DescriptorHeap* heap; u32 inc;
    ID3D12RootSignature* crs; ID3D12PipelineState* pso[T127_NCS];
    ID3D12CommandAllocator* palloc[FRAME_COUNT]; ID3D12GraphicsCommandList* pcl;    /* render thread: game frame -> history */
    ID3D12CommandAllocator* falloc[FRAME_COUNT]; ID3D12GraphicsCommandList* fcl;    /* frame-generation thread */
    ID3D12Fence* fence; HANDLE fev; u64 fv, fv_bb[FRAME_COUNT];
    ID3D12QueryHeap* qh; ID3D12Resource* qrb; u64* qrbp; double tsf; int qvalid[FRAME_COUNT], qme[FRAME_COUNT];
} T127Fg;
static T127Fg s_fg;
static SRWLOCK s_t127_fg_lock = SRWLOCK_INIT;     /* history slots: render-thread publish vs frame-generation snapshot + submit */
static SRWLOCK s_t127_pres_lock = SRWLOCK_INIT;   /* who presents */
static int s_t127_prev = -1, s_t127_curr = -1; static u32 s_t127_seq = 0;   /* under s_t127_fg_lock */
static double s_t127_t_curr = 0.0, s_t127_dt = 1.0 / 30.0;                 /* under s_t127_fg_lock */
static volatile LONG s_t127_game_frames = 0, s_t127_quit = 0;
static HANDLE s_t127_thread = NULL;
static u32 s_t127_gcnt = 0; static double s_t127_gt0 = 0.0;
static void t127_game_tick(void)   /* render thread, once per real game frame (an RSX flip that presents) */
{
    InterlockedIncrement(&s_t127_game_frames);
    const double now = perf_now(); if (s_t127_gt0 == 0.0) s_t127_gt0 = now;
    s_t127_gcnt++;
    if (now - s_t127_gt0 >= 0.5) { s_t127_gfps = (int)((double)s_t127_gcnt / (now - s_t127_gt0) + 0.5); s_t127_gcnt = 0; s_t127_gt0 = now; }
}
static void t127_wait(u64 v)
{
    if (!s_fg.fence || s_fg.fence->lpVtbl->GetCompletedValue(s_fg.fence) >= v) return;
    s_fg.fence->lpVtbl->SetEventOnCompletion(s_fg.fence, v, s_fg.fev);
    while (WaitForSingleObject(s_fg.fev, 2000) == WAIT_TIMEOUT) {
        const HRESULT r = s_d3d.device->lpVtbl->GetDeviceRemovedReason(s_d3d.device);
        if (FAILED(r)) { fprintf(stderr, "[saud-t127-fg] device removed (0x%08lX) while waiting: frame generation stops%c", (unsigned long)r, 10); s_fg.failed = 1; return; }
        fprintf(stderr, "[saud-t127-fg] STUCK waiting for fence %llu (completed %llu)%c", (unsigned long long)v, (unsigned long long)s_fg.fence->lpVtbl->GetCompletedValue(s_fg.fence), 10);
    }
}
static void t127_idle(void)
{
    if (!s_fg.fence) { wait_for_gpu(); return; }
    s_fg.fv++; s_d3d.cmd_queue->lpVtbl->Signal(s_d3d.cmd_queue, s_fg.fence, s_fg.fv); t127_wait(s_fg.fv);
}
static ID3D12Resource* t127_tex(u32 w, u32 h, DXGI_FORMAT f, D3D12_RESOURCE_FLAGS fl, D3D12_RESOURCE_STATES st)
{
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td; memset(&td, 0, sizeof td);
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D; td.Width = w; td.Height = h; td.DepthOrArraySize = 1; td.MipLevels = 1;
    td.Format = f; td.SampleDesc.Count = 1; td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN; td.Flags = fl;
    ID3D12Resource* r = NULL;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td, st, NULL, &IID_ID3D12Resource, (void**)&r))) return NULL;
    return r;
}
static ID3D12Resource* t127_buf(u64 bytes, D3D12_HEAP_TYPE ht, D3D12_RESOURCE_FLAGS fl, D3D12_RESOURCE_STATES st)
{
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = ht;
    D3D12_RESOURCE_DESC bd; memset(&bd, 0, sizeof bd); bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; bd.Width = bytes; bd.Height = 1;
    bd.DepthOrArraySize = 1; bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR; bd.Flags = fl;
    ID3D12Resource* r = NULL;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &bd, st, NULL, &IID_ID3D12Resource, (void**)&r))) return NULL;
    return r;
}
static D3D12_CPU_DESCRIPTOR_HANDLE t127_cpu(u32 i) { D3D12_CPU_DESCRIPTOR_HANDLE h; s_fg.heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_fg.heap, &h); h.ptr += (SIZE_T)i * s_fg.inc; return h; }
static D3D12_GPU_DESCRIPTOR_HANDLE t127_gpu(u32 i) { D3D12_GPU_DESCRIPTOR_HANDLE h; s_fg.heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_fg.heap, &h); h.ptr += (UINT64)i * s_fg.inc; return h; }
/* render thread, first game frame with frame generation on: every GPU object frame generation needs (about 70 MB at 4K) */
static int t127_fg_create(void)
{
    if (s_fg.inited) return 1;
    if (s_fg.failed) return 0;
    s_fg.failed = 1;   /* until everything below succeeded */
    ID3D12Device* d = s_d3d.device; HRESULT hr;
    D3D12_RESOURCE_DESC gd; s_d3d.render_targets[0]->lpVtbl->GetDesc(s_d3d.render_targets[0], &gd);
    if (gd.Format != DXGI_FORMAT_R8G8B8A8_UNORM) { fprintf(stderr, "[saud-t127-fg] game colour buffer format %d is not R8G8B8A8: frame generation off%c", (int)gd.Format, 10); return 0; }
    s_fg.gw = (u32)gd.Width; s_fg.gh = gd.Height;
    s_fg.l4w = (s_fg.gw + 3) / 4; s_fg.l4h = (s_fg.gh + 3) / 4; s_fg.l8w = (s_fg.l4w + 1) / 2; s_fg.l8h = (s_fg.l4h + 1) / 2;
    s_fg.cw = (s_fg.l8w + 7) / 8; s_fg.ch = (s_fg.l8h + 7) / 8; s_fg.fw = (s_fg.l4w + 7) / 8; s_fg.fh = (s_fg.l4h + 7) / 8;
    for (int i = 0; i < T127_HIST; i++) if (!(s_fg.hist[i] = t127_tex(s_fg.gw, s_fg.gh, DXGI_FORMAT_R8G8B8A8_UNORM, D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_COMMON))) return 0;
    for (int i = 0; i < 4; i++) {
        const u32 w = i < 2 ? s_fg.l4w : s_fg.l8w, h = i < 2 ? s_fg.l4h : s_fg.l8h;
        if (!(s_fg.lum[i] = t127_tex(w, h, DXGI_FORMAT_R32_FLOAT, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_UNORDERED_ACCESS))) return 0;
    }
    if (!(s_fg.out = t127_tex(s_fg.gw, s_fg.gh, DXGI_FORMAT_R8G8B8A8_UNORM, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_UNORDERED_ACCESS))) return 0;
    const u32 nc = s_fg.cw * s_fg.ch, nf = s_fg.fw * s_fg.fh;
    if (!(s_fg.fc = t127_buf((u64)nc * 16, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON)) ||
        !(s_fg.ff = t127_buf((u64)nf * 16, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON)) ||
        !(s_fg.fm = t127_buf((u64)nf * 16, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON)) ||
        !(s_fg.st = t127_buf(16, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON))) return 0;
    D3D12_DESCRIPTOR_HEAP_DESC hd; memset(&hd, 0, sizeof hd);
    hd.NumDescriptors = T127_NDESC; hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV; hd.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
    if (FAILED(d->lpVtbl->CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_fg.heap))) return 0;
    s_fg.inc = d->lpVtbl->GetDescriptorHandleIncrementSize(d, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
    D3D12_SHADER_RESOURCE_VIEW_DESC sv; memset(&sv, 0, sizeof sv);
    sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D; sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING; sv.Texture2D.MipLevels = 1;
    sv.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    for (int i = 0; i < T127_HIST; i++) d->lpVtbl->CreateShaderResourceView(d, s_fg.hist[i], &sv, t127_cpu(T127_D_HIST + i));
    d->lpVtbl->CreateShaderResourceView(d, s_fg.out, &sv, t127_cpu(T127_D_OUTSRV));
    sv.Format = DXGI_FORMAT_R32_FLOAT;
    for (int i = 0; i < 4; i++) d->lpVtbl->CreateShaderResourceView(d, s_fg.lum[i], &sv, t127_cpu(3 + i));
    D3D12_UNORDERED_ACCESS_VIEW_DESC uv; memset(&uv, 0, sizeof uv);
    uv.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE2D; uv.Format = DXGI_FORMAT_R32_FLOAT;
    for (int i = 0; i < 4; i++) d->lpVtbl->CreateUnorderedAccessView(d, s_fg.lum[i], NULL, &uv, t127_cpu(T127_D_UAV + i));
    uv.Format = DXGI_FORMAT_R8G8B8A8_UNORM; d->lpVtbl->CreateUnorderedAccessView(d, s_fg.out, NULL, &uv, t127_cpu(T127_D_UAV + 4));
    memset(&uv, 0, sizeof uv); uv.ViewDimension = D3D12_UAV_DIMENSION_BUFFER; uv.Format = DXGI_FORMAT_UNKNOWN; uv.Buffer.StructureByteStride = 16;
    uv.Buffer.NumElements = nc; d->lpVtbl->CreateUnorderedAccessView(d, s_fg.fc, NULL, &uv, t127_cpu(T127_D_UAV + 5));
    uv.Buffer.NumElements = nf; d->lpVtbl->CreateUnorderedAccessView(d, s_fg.ff, NULL, &uv, t127_cpu(T127_D_UAV + 6));
    d->lpVtbl->CreateUnorderedAccessView(d, s_fg.fm, NULL, &uv, t127_cpu(T127_D_UAV + 7));
    uv.Buffer.StructureByteStride = 4; uv.Buffer.NumElements = 4; d->lpVtbl->CreateUnorderedAccessView(d, s_fg.st, NULL, &uv, t127_cpu(T127_D_UAV + 8));
    /* compute root signature: b0 = 16 constants, t0..t7, u0..u8, s0 = linear clamp */
    D3D12_DESCRIPTOR_RANGE rg[2]; memset(rg, 0, sizeof rg);
    rg[0].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV; rg[0].NumDescriptors = 8;
    rg[1].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_UAV; rg[1].NumDescriptors = 9;
    D3D12_ROOT_PARAMETER rp[3]; memset(rp, 0, sizeof rp);
    rp[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS; rp[0].Constants.Num32BitValues = 16; rp[0].ShaderVisibility = D3D12_SHADER_VISIBILITY_ALL;
    rp[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE; rp[1].DescriptorTable.NumDescriptorRanges = 1; rp[1].DescriptorTable.pDescriptorRanges = &rg[0];
    rp[2].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE; rp[2].DescriptorTable.NumDescriptorRanges = 1; rp[2].DescriptorTable.pDescriptorRanges = &rg[1];
    D3D12_STATIC_SAMPLER_DESC ss; memset(&ss, 0, sizeof ss);
    ss.Filter = D3D12_FILTER_MIN_MAG_MIP_LINEAR; ss.AddressU = ss.AddressV = ss.AddressW = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
    ss.MaxLOD = D3D12_FLOAT32_MAX; ss.ShaderVisibility = D3D12_SHADER_VISIBILITY_ALL;
    D3D12_ROOT_SIGNATURE_DESC rd; memset(&rd, 0, sizeof rd); rd.NumParameters = 3; rd.pParameters = rp; rd.NumStaticSamplers = 1; rd.pStaticSamplers = &ss;
    ID3DBlob *sig = NULL, *err = NULL;
    if (FAILED(D3D12SerializeRootSignature(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &sig, &err))) {
        fprintf(stderr, "[saud-t127-fg] root signature: %s%c", err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?", 10); return 0; }
    hr = d->lpVtbl->CreateRootSignature(d, 0, sig->lpVtbl->GetBufferPointer(sig), sig->lpVtbl->GetBufferSize(sig), &IID_ID3D12RootSignature, (void**)&s_fg.crs);
    sig->lpVtbl->Release(sig); if (FAILED(hr)) return 0;
    static const char* const ent[T127_NCS] = { "CSL4", "CSL8", "CSC", "CSF", "CSM", "CSI" };
    for (int i = 0; i < T127_NCS; i++) {
        ID3DBlob* cb = NULL; err = NULL;
        if (FAILED(D3DCompile(s_t127_cs, sizeof s_t127_cs - 1, "t127_fg_cs", NULL, NULL, ent[i], "cs_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &cb, &err))) {
            fprintf(stderr, "[saud-t127-fg] shader %s: %s%c", ent[i], err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?", 10); return 0; }
        D3D12_COMPUTE_PIPELINE_STATE_DESC cd; memset(&cd, 0, sizeof cd);
        cd.pRootSignature = s_fg.crs; cd.CS.pShaderBytecode = cb->lpVtbl->GetBufferPointer(cb); cd.CS.BytecodeLength = cb->lpVtbl->GetBufferSize(cb);
        hr = d->lpVtbl->CreateComputePipelineState(d, &cd, &IID_ID3D12PipelineState, (void**)&s_fg.pso[i]);
        cb->lpVtbl->Release(cb);
        if (FAILED(hr)) { fprintf(stderr, "[saud-t127-fg] compute PSO %s failed 0x%08lX%c", ent[i], (unsigned long)hr, 10); return 0; }
    }
    for (u32 i = 0; i < FRAME_COUNT; i++)
        if (FAILED(d->lpVtbl->CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_fg.palloc[i])) ||
            FAILED(d->lpVtbl->CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void**)&s_fg.falloc[i]))) return 0;
    if (FAILED(d->lpVtbl->CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_fg.palloc[0], NULL, &IID_ID3D12GraphicsCommandList, (void**)&s_fg.pcl))) return 0;
    s_fg.pcl->lpVtbl->Close(s_fg.pcl);
    if (FAILED(d->lpVtbl->CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, s_fg.falloc[0], NULL, &IID_ID3D12GraphicsCommandList, (void**)&s_fg.fcl))) return 0;
    s_fg.fcl->lpVtbl->Close(s_fg.fcl);
    if (FAILED(d->lpVtbl->CreateFence(d, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void**)&s_fg.fence))) return 0;
    s_fg.fev = CreateEventA(NULL, FALSE, FALSE, NULL);
    { D3D12_QUERY_HEAP_DESC qd; memset(&qd, 0, sizeof qd); qd.Type = D3D12_QUERY_HEAP_TYPE_TIMESTAMP; qd.Count = 2 * FRAME_COUNT;
      if (SUCCEEDED(d->lpVtbl->CreateQueryHeap(d, &qd, &IID_ID3D12QueryHeap, (void**)&s_fg.qh)) &&
          (s_fg.qrb = t127_buf(16 * FRAME_COUNT, D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_COPY_DEST)) != NULL) {
          D3D12_RANGE r0 = { 0, 16 * FRAME_COUNT }; s_fg.qrb->lpVtbl->Map(s_fg.qrb, 0, &r0, (void**)&s_fg.qrbp);
          UINT64 fq = 0; s_d3d.cmd_queue->lpVtbl->GetTimestampFrequency(s_d3d.cmd_queue, &fq); s_fg.tsf = fq ? (double)fq : 0.0;
      } }
    s_fg.failed = 0; s_fg.inited = 1;
    fprintf(stderr, "[saud-t127-fg] ready: game frames %ux%u, motion search 1/8 %ux%u (%ux%u blocks) and 1/4 %ux%u (%ux%u blocks), 3 history slots, GPU timestamps %s%c",
            s_fg.gw, s_fg.gh, s_fg.l8w, s_fg.l8h, s_fg.cw, s_fg.ch, s_fg.l4w, s_fg.l4h, s_fg.fw, s_fg.fh, s_fg.tsf > 0 ? "on" : "off", 10);
    return 1;
}
static void t127_tr(ID3D12GraphicsCommandList* cl, ID3D12Resource* r, D3D12_RESOURCE_STATES a, D3D12_RESOURCE_STATES b)
{
    D3D12_RESOURCE_BARRIER x; memset(&x, 0, sizeof x); x.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    x.Transition.pResource = r; x.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES; x.Transition.StateBefore = a; x.Transition.StateAfter = b;
    cl->lpVtbl->ResourceBarrier(cl, 1, &x);
}
static void t127_uav(ID3D12GraphicsCommandList* cl) { D3D12_RESOURCE_BARRIER x; memset(&x, 0, sizeof x); x.Type = D3D12_RESOURCE_BARRIER_TYPE_UAV; cl->lpVtbl->ResourceBarrier(cl, 1, &x); }
/* render thread: hand the finished game frame fi (game colour buffer, PRESENT state) to frame generation. The frame is copied on the
 * GPU; nothing here waits, and the game's own timing is unchanged. */
static void t127_fg_push(u32 fi)
{
    if (!s_fg.inited && !t127_fg_create()) return;
    ID3D12GraphicsCommandList* cl = s_fg.pcl;
    s_fg.palloc[fi]->lpVtbl->Reset(s_fg.palloc[fi]); cl->lpVtbl->Reset(cl, s_fg.palloc[fi], NULL);
    AcquireSRWLockExclusive(&s_t127_fg_lock);
    int w = 0; while (w == s_t127_prev || w == s_t127_curr) w++;
    t127_tr(cl, s_d3d.render_targets[fi], D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_COPY_SOURCE);
    t127_tr(cl, s_fg.hist[w], D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_COPY_DEST);
    cl->lpVtbl->CopyResource(cl, s_fg.hist[w], s_d3d.render_targets[fi]);
    t127_tr(cl, s_fg.hist[w], D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COMMON);
    t127_tr(cl, s_d3d.render_targets[fi], D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_PRESENT);
    cl->lpVtbl->Close(cl);
    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists);
    const double now = perf_now();
    if (s_t127_t_curr > 0.0) { const double iv = now - s_t127_t_curr; if (iv > 0.004 && iv < 0.15) s_t127_dt = s_t127_dt * 0.8 + iv * 0.2; }
    s_t127_prev = s_t127_curr; s_t127_curr = w; s_t127_t_curr = now; s_t127_seq++;
    ReleaseSRWLockExclusive(&s_t127_fg_lock);
}
/* frame-generation thread, holding s_t127_pres_lock: one presented frame */
static u32 s_t127_me_seq = 0; static int s_t127_me_ok = 0;
static double s_t127_st_t0 = 0.0, s_t127_last_p = 0.0, s_t127_iv_sum = 0.0, s_t127_iv_max = 0.0, s_t127_gpu_sum = 0.0, s_t127_gpu_max = 0.0, s_t127_gpu_me_sum = 0.0, s_t127_pc_sum = 0.0;
static u32 s_t127_n_out = 0, s_t127_n_gen = 0, s_t127_n_real = 0, s_t127_n_iv = 0, s_t127_n_gpu = 0, s_t127_n_gpu_me = 0; static LONG s_t127_g0 = 0;
static void t127_fg_present_one(void)
{
    t127_hdr_poll();
    const u32 dfi = t126_present_prepare(0);
    if (dfi >= FRAME_COUNT || !s_hd.bb[dfi]) return;
    t127_wait(s_fg.fv_bb[dfi]);
    if (s_fg.failed) return;
    if (s_fg.qvalid[dfi] && s_fg.qrbp && s_fg.tsf > 0) {   /* GPU time of this buffer's previous frame-generation pass */
        const u64 a = s_fg.qrbp[dfi * 2], b = s_fg.qrbp[dfi * 2 + 1];
        if (b > a) { const double ms = (double)(b - a) * 1000.0 / s_fg.tsf; s_t127_gpu_sum += ms; s_t127_n_gpu++; if (ms > s_t127_gpu_max) s_t127_gpu_max = ms;
                     if (s_fg.qme[dfi]) { s_t127_gpu_me_sum += ms; s_t127_n_gpu_me++; } }
        s_fg.qvalid[dfi] = 0;
    }
    ID3D12GraphicsCommandList* cl = s_fg.fcl;
    s_fg.falloc[dfi]->lpVtbl->Reset(s_fg.falloc[dfi]); cl->lpVtbl->Reset(cl, s_fg.falloc[dfi], NULL);
    int interp = 0, me = 0;
    AcquireSRWLockExclusive(&s_t127_fg_lock);
    const int ia = s_t127_prev, ib = s_t127_curr; const u32 seq = s_t127_seq;
    double t = (perf_now() - s_t127_t_curr) / (s_t127_dt > 0.001 ? s_t127_dt : 0.0333);
    if (ib < 0) { ReleaseSRWLockExclusive(&s_t127_fg_lock); cl->lpVtbl->Close(cl); return; }
    int src = ib;
    if (ia >= 0 && t > 0.0 && t < 0.995) { interp = 1; if (seq != s_t127_me_seq || !s_t127_me_ok) me = 1; }
    else if (ia >= 0 && t <= 0.0) src = ia;
    if (s_fg.qh) cl->lpVtbl->EndQuery(cl, s_fg.qh, D3D12_QUERY_TYPE_TIMESTAMP, dfi * 2);
    const D3D12_RESOURCE_STATES SRV = D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE | D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    t127_tr(cl, s_fg.hist[ib], D3D12_RESOURCE_STATE_COMMON, SRV);
    if (ia >= 0) t127_tr(cl, s_fg.hist[ia], D3D12_RESOURCE_STATE_COMMON, SRV);
    ID3D12DescriptorHeap* hp[1] = { s_fg.heap }; cl->lpVtbl->SetDescriptorHeaps(cl, 1, hp);
    if (interp) {
        u32 k[16] = { (u32)ia, (u32)ib, s_fg.gw, s_fg.gh, s_fg.l4w, s_fg.l4h, s_fg.l8w, s_fg.l8h, s_fg.cw, s_fg.ch, s_fg.fw, s_fg.fh, 0, 0, (u32)(s_t127_me_ok ? 1 : 0), 0 };
        { float tt = (float)t, cut = 0.12f; memcpy(&k[12], &tt, 4); memcpy(&k[13], &cut, 4); }
        cl->lpVtbl->SetComputeRootSignature(cl, s_fg.crs);
        cl->lpVtbl->SetComputeRoot32BitConstants(cl, 0, 16, k, 0);
        cl->lpVtbl->SetComputeRootDescriptorTable(cl, 1, t127_gpu(0));
        cl->lpVtbl->SetComputeRootDescriptorTable(cl, 2, t127_gpu(T127_D_UAV));
        if (me) {
            cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_L4]); cl->lpVtbl->Dispatch(cl, (s_fg.l4w + 7) / 8, (s_fg.l4h + 7) / 8, 1); t127_uav(cl);
            cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_L8]); cl->lpVtbl->Dispatch(cl, (s_fg.l8w + 7) / 8, (s_fg.l8h + 7) / 8, 1); t127_uav(cl);
            for (int i = 0; i < 4; i++) t127_tr(cl, s_fg.lum[i], D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE);
            cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_C]); cl->lpVtbl->Dispatch(cl, (s_fg.cw + 7) / 8, (s_fg.ch + 7) / 8, 1); t127_uav(cl);
            cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_F]); cl->lpVtbl->Dispatch(cl, (s_fg.fw + 7) / 8, (s_fg.fh + 7) / 8, 1); t127_uav(cl);
            cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_M]); cl->lpVtbl->Dispatch(cl, (s_fg.fw + 7) / 8, (s_fg.fh + 7) / 8, 1); t127_uav(cl);
            for (int i = 0; i < 4; i++) t127_tr(cl, s_fg.lum[i], D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE, D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
            s_t127_me_seq = seq; s_t127_me_ok = 1;
        }
        cl->lpVtbl->SetPipelineState(cl, s_fg.pso[T127_CS_I]); cl->lpVtbl->Dispatch(cl, (s_fg.gw + 7) / 8, (s_fg.gh + 7) / 8, 1);
        t127_tr(cl, s_fg.out, D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE);
    }
    /* the same present pass as hidpi_upscale (scale / fit / FXAA), from the generated frame or a real one, into buffer dfi */
    t127_tr(cl, s_hd.bb[dfi], D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_RENDER_TARGET);
    { D3D12_CPU_DESCRIPTOR_HANDLE rh; s_hd.rtv->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_hd.rtv, &rh); rh.ptr += (SIZE_T)dfi * s_hd.rtv_inc;
      static const float black[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
      cl->lpVtbl->ClearRenderTargetView(cl, rh, black, 0, NULL);
      cl->lpVtbl->OMSetRenderTargets(cl, 1, &rh, FALSE, NULL);
      cl->lpVtbl->SetPipelineState(cl, s_hd.pso);
      cl->lpVtbl->SetGraphicsRootSignature(cl, s_hd.rs);
      static int bil = -1; if (bil < 0) { const char* e = getenv("SF1806_HIDPI_BILINEAR"); bil = (e && e[0] == '1') ? 1 : 0; }
      u32 k[8] = { s_hd.ox, s_hd.oy, s_hd.scale, (u32)bil | (t123_aa_on() ? 2u : 0u) | (s_hd.fit ? 4u : 0u), 0, 0, 0, 0 };
      { float rt = s_hd.fit ? s_hd.ratio : 1.0f; memcpy(&k[4], &rt, 4); }
      cl->lpVtbl->SetGraphicsRoot32BitConstants(cl, 0, 8, k, 0);
      cl->lpVtbl->SetGraphicsRootDescriptorTable(cl, 1, t127_gpu(interp ? T127_D_OUTSRV : (u32)(T127_D_HIST + src)));
      D3D12_VIEWPORT vp = { (float)s_hd.ox, (float)s_hd.oy, (float)s_hd.iw, (float)s_hd.ih, 0.0f, 1.0f };
      D3D12_RECT sc = { (LONG)s_hd.ox, (LONG)s_hd.oy, (LONG)(s_hd.ox + s_hd.iw), (LONG)(s_hd.oy + s_hd.ih) };
      cl->lpVtbl->RSSetViewports(cl, 1, &vp); cl->lpVtbl->RSSetScissorRects(cl, 1, &sc);
      cl->lpVtbl->IASetPrimitiveTopology(cl, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
      cl->lpVtbl->DrawInstanced(cl, 3, 1, 0, 0); }
    t127_tr(cl, s_hd.bb[dfi], D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_PRESENT);
    if (interp) t127_tr(cl, s_fg.out, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
    t127_tr(cl, s_fg.hist[ib], SRV, D3D12_RESOURCE_STATE_COMMON);
    if (ia >= 0) t127_tr(cl, s_fg.hist[ia], SRV, D3D12_RESOURCE_STATE_COMMON);
    if (s_fg.qh && s_fg.qrb) {
        cl->lpVtbl->EndQuery(cl, s_fg.qh, D3D12_QUERY_TYPE_TIMESTAMP, dfi * 2 + 1);
        cl->lpVtbl->ResolveQueryData(cl, s_fg.qh, D3D12_QUERY_TYPE_TIMESTAMP, dfi * 2, 2, s_fg.qrb, (UINT64)dfi * 16);
        s_fg.qvalid[dfi] = 1; s_fg.qme[dfi] = me;
    }
    cl->lpVtbl->Close(cl);
    { ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cl }; s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, lists); }
    ReleaseSRWLockExclusive(&s_t127_fg_lock);
    t123_menu_present(dfi);    /* F10 / Save Slots / AUTOSAVE over every presented frame (never interpolated) */
    t126_hud_present(dfi);     /* OUT | GAME counter */
    t127_hdr_encode(dfi);
    const double p0 = perf_now();
    HRESULT hr = d3d12_vsync_off() ? s_d3d.swap_chain->lpVtbl->Present(s_d3d.swap_chain, 0, s_d3d.tearing ? DXGI_PRESENT_ALLOW_TEARING : 0)
                                   : s_d3d.swap_chain->lpVtbl->Present(s_d3d.swap_chain, 1, 0);
    const double p1 = perf_now();
    s_fg.fv++; s_d3d.cmd_queue->lpVtbl->Signal(s_d3d.cmd_queue, s_fg.fence, s_fg.fv); s_fg.fv_bb[dfi] = s_fg.fv;
    if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) { fprintf(stderr, "[saud-t127-fg] Present failed 0x%08lX: frame generation stops%c", (unsigned long)hr, 10); s_fg.failed = 1; }
    /* honest counters: every present is an output frame; "generated" = synthesised between two real game frames */
    s_t127_n_out++; if (interp) s_t127_n_gen++; else s_t127_n_real++;
    s_t127_pc_sum += p1 - p0;
    if (s_t127_last_p > 0.0) { const double iv = (p1 - s_t127_last_p) * 1000.0; s_t127_iv_sum += iv; s_t127_n_iv++; if (iv > s_t127_iv_max) s_t127_iv_max = iv; }
    s_t127_last_p = p1;
    if (s_t127_st_t0 == 0.0) { s_t127_st_t0 = p1; s_t127_g0 = s_t127_game_frames; }
    const double dt = p1 - s_t127_st_t0;
    if (dt >= 2.0) {
        const LONG g = s_t127_game_frames - s_t127_g0;
        fprintf(stderr, "[saud-t127-fg] %.2fs: OUT %.1f fps presented | GAME %.1f fps real RSX flips | generated %.1f/s, real-frame presents %.1f/s | target %d | "
                        "interval avg %.2f max %.2f ms | FG GPU %.3f ms avg, %.3f max, %.3f with motion search | present call %.2f ms | game interval est %.2f ms | HDR10 %s%c",
                dt, s_t127_n_out / dt, g / dt, s_t127_n_gen / dt, s_t127_n_real / dt, s_t127_fg_target,
                s_t127_n_iv ? s_t127_iv_sum / s_t127_n_iv : 0.0, s_t127_iv_max,
                s_t127_n_gpu ? s_t127_gpu_sum / s_t127_n_gpu : 0.0, s_t127_gpu_max, s_t127_n_gpu_me ? s_t127_gpu_me_sum / s_t127_n_gpu_me : 0.0,
                s_t127_n_out ? s_t127_pc_sum * 1000.0 / s_t127_n_out : 0.0, s_t127_dt * 1000.0, s_t127_hdr_on ? "on" : "off", 10);
        s_t127_st_t0 = p1; s_t127_g0 = s_t127_game_frames;
        s_t127_n_out = s_t127_n_gen = s_t127_n_real = s_t127_n_iv = s_t127_n_gpu = s_t127_n_gpu_me = 0;
        s_t127_iv_sum = s_t127_iv_max = s_t127_gpu_sum = s_t127_gpu_max = s_t127_gpu_me_sum = s_t127_pc_sum = 0.0;
    }
}
static DWORD WINAPI t127_fg_thread(LPVOID unused)
{
    (void)unused;
    s_t127_fg_tid = GetCurrentThreadId();
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    HANDLE tm = CreateWaitableTimerExW(NULL, NULL, 0x00000002 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
    if (!tm) tm = CreateWaitableTimerExW(NULL, NULL, 0, TIMER_ALL_ACCESS);
    double next = 0.0;
    while (!s_t127_quit) {
        const int tgt = s_t127_fg_target;
        double tc; AcquireSRWLockShared(&s_t127_fg_lock); tc = s_t127_t_curr; const int have = s_t127_curr >= 0; ReleaseSRWLockShared(&s_t127_fg_lock);
        const int ready = tgt > 0 && s_hd.on && s_fg.inited && !s_fg.failed && have;
        if (!ready || (!s_t127_fg_owner && perf_now() - tc > 0.25)) {   /* take over only with a fresh game frame */
            if (s_t127_fg_owner && !ready) {
                AcquireSRWLockExclusive(&s_t127_pres_lock); t127_idle(); s_t127_fg_owner = 0; ReleaseSRWLockExclusive(&s_t127_pres_lock);
                fprintf(stderr, "[saud-t127-fg] frame generation off: the game presents its own frames again%c", 10);
            }
            Sleep(10); next = 0.0; continue;
        }
        if (!s_t127_fg_owner) {
            AcquireSRWLockExclusive(&s_t127_pres_lock); t127_idle(); s_t127_fg_owner = 1; ReleaseSRWLockExclusive(&s_t127_pres_lock);
            s_t127_st_t0 = 0.0; s_t127_last_p = 0.0;
            fprintf(stderr, "[saud-t127-fg] frame generation on: target %d presented fps, game keeps its own speed (%.1f ms per real frame)%c", tgt, s_t127_dt * 1000.0, 10);
        }
        const double per = 1.0 / (double)tgt; double now = perf_now();
        if (next <= 0.0 || now - next > per) next = now;
        else if (next > now) {
            const double us = (next - now) * 1e6;
            if (tm && us > 600.0) { LARGE_INTEGER due; due.QuadPart = -(LONGLONG)((us - 500.0) * 10.0); if (SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE)) WaitForSingleObject(tm, 100); }
            while (perf_now() < next) YieldProcessor();
        }
        AcquireSRWLockExclusive(&s_t127_pres_lock);
        if (s_t127_fg_owner && !s_t127_quit) t127_fg_present_one();
        ReleaseSRWLockExclusive(&s_t127_pres_lock);
        next += per;
    }
    if (s_t127_fg_owner) { AcquireSRWLockExclusive(&s_t127_pres_lock); t127_idle(); s_t127_fg_owner = 0; ReleaseSRWLockExclusive(&s_t127_pres_lock); }
    if (tm) CloseHandle(tm);
    return 0;
}
static void t127_set_fg(int target)   /* any thread: 0 off, else presented frames per second */
{
    if (target < 0) target = 0; if (target > 240) target = 240;
    s_t127_fg_target = target;
    fprintf(stderr, "[saud-t127-fg] Frame Gen target now %s%d (live)%c", target ? "" : "off ", target, 10);
}
/* init_d3d12, after the present pass exists */
static void t127_init(void)
{
    { const char* e = getenv("SAUD_HDR10"); s_t127_hdr_want = (e && atoi(e)) ? 1 : 0; }
    { const char* e = getenv("SAUD_HDR_WHITE"); if (e && atof(e) >= 80.0) s_t127_hdr_white_env = (float)atof(e); }
    { const char* e = getenv("SAUD_HDR_PEAK");  if (e && atof(e) >= 100.0) s_t127_hdr_peak_req = (float)atof(e); }
    { const char* e = getenv("SAUD_FG_TARGET"); int t = e ? atoi(e) : 0; const char* f = getenv("SAUD_FG"); if (f && *f == '0') t = 0; s_t127_fg_target = t < 0 ? 0 : t > 240 ? 240 : t; }
    const int disp = t127_hdr_detect(1);
    fprintf(stderr, "[saud-t127] SAUD_HDR10=%d (Windows HDR %s), SAUD_FG_TARGET=%d, present pass %s%c", s_t127_hdr_want,
            disp == 1 ? "ON" : disp == 0 ? "OFF" : "unknown", s_t127_fg_target, s_hd.on ? "on" : "off (SF_HIDPI=0: HDR10 and Frame Gen need SF_HIDPI=1)", 10);
    if (!s_hd.on) { s_t127_fg_target = 0; return; }
    if (s_t127_hdr_want) InterlockedExchange(&s_t127_hdr_req, 1);
    s_t127_thread = CreateThread(NULL, 0, t127_fg_thread, NULL, 0, NULL);
}
static void t127_stop(void)   /* shutdown: the frame-generation thread stops presenting before the swap chain goes */
{
    s_t127_quit = 1;
    if (s_t127_thread) { WaitForSingleObject(s_t127_thread, 2000); CloseHandle(s_t127_thread); s_t127_thread = NULL; }
}
/* ===== [saud-t127] end ===== */
/* ===== [saud-t123] end ===== */

static LRESULT CALLBACK d3d12_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (t123_menu_wndproc(hwnd, msg, wp, lp)) return 0;   /* [saud-t123-menu] F10 menu, [saud-t123-shot] F12 */
    switch (msg) {
    case WM_SIZE:   /* [saud-t126] record the new client size; the render thread resizes the swap chain */
        if (s_t126_ready && wp != SIZE_MINIMIZED && LOWORD(lp) && HIWORD(lp)) { s_t126_want_w = LOWORD(lp); s_t126_want_h = HIWORD(lp); InterlockedExchange(&s_t126_dirty, 1); }
        return 0;
    case WM_CLOSE:
        s_d3d.window_closed = 1;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_KEYDOWN:
        /* [sf-esc] Esc used to destroy the window: one accidental key press quit the game with no chance to save.
         * A PC player presses Esc to pause; the game's pause is START (Enter on the keyboard map). The window's
         * close button and Alt+F4 still quit. SF_ESC_QUIT=1 restores the old behaviour. */
        if (wp == VK_ESCAPE) {
            static int esc_quit = -1; if (esc_quit < 0) { const char* e = getenv("SF_ESC_QUIT"); esc_quit = (e && atoi(e)) ? 1 : 0; }
            if (esc_quit) { s_d3d.window_closed = 1; DestroyWindow(hwnd); }
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static HWND create_window(u32 width, u32 height, const char* title)
{
    WNDCLASSEXA wc = {0};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = d3d12_wndproc;
    wc.hInstance = GetModuleHandle(NULL);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpszClassName = "ps3recomp_d3d12";
    RegisterClassExA(&wc);

    RECT wr = {0, 0, (LONG)width, (LONG)height};
    AdjustWindowRect(&wr, WS_OVERLAPPEDWINDOW, FALSE);

    /* Keep the display awake (see rsx_null_backend.c). */
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
    if (s_hd.on) { const char* dm = getenv("SAUD_DISPLAY_MODE");   /* [saud-t126] SAUD_DISPLAY_MODE=0: start in a normal window */
      if (dm && *dm == '0') {
        POINT p0 = {0, 0}; HMONITOR mon = MonitorFromPoint(p0, MONITOR_DEFAULTTOPRIMARY); LONG x, y, w, h;
        t126_default_rect(NULL, mon, &x, &y, &w, &h);
        HWND hw = CreateWindowExA(0, "ps3recomp_d3d12", title ? title : "ps3recomp (D3D12)", WS_OVERLAPPEDWINDOW | WS_VISIBLE, (int)x, (int)y, (int)w, (int)h,
                                  NULL, NULL, GetModuleHandle(NULL), NULL);
        if (hw) { RECT cr; GetClientRect(hw, &cr); if (cr.right >= 64 && cr.bottom >= 64) { s_hd.bw = (u32)cr.right; s_hd.bh = (u32)cr.bottom; }
                  s_t126_is_borderless = 0; fprintf(stderr, "[saud-t126] starting in a window, client %ldx%ld%c", (long)cr.right, (long)cr.bottom, 10); }
        return hw; } }
    if (s_hd.on)   /* [sf-hidpi 1794] borderless popup covering the monitor, physical px (Esc / Alt+F4 close it) */
        return CreateWindowExA(0, "ps3recomp_d3d12", title ? title : "ps3recomp (D3D12)",
                               WS_POPUP | WS_VISIBLE, (int)s_hd.mx, (int)s_hd.my, (int)s_hd.bw, (int)s_hd.bh,
                               NULL, NULL, GetModuleHandle(NULL), NULL);
    /* [saud-winfit] T-116 (SAUD_WINFIT_OFF=1 = old): keep the client at the exact game aspect, inside the monitor
     * work area, centred. Windows clamps a window taller than the screen, and DXGI then stretches the swap chain
     * into the shorter client (seen: 1280x720 -> 3840x2103 client at (24,93) on a 3840x2160 300 % display, image
     * squashed to 1.826:1 and the bottom rows under the taskbar). */
    { const char* e = getenv("SAUD_WINFIT_OFF");
      if (!(e && atoi(e))) {
        RECT wa; POINT p0 = {0, 0}; HMONITOR mon = MonitorFromPoint(p0, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
        if (mon && GetMonitorInfoA(mon, &mi)) wa = mi.rcWork; else SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
        RECT fr = {0, 0, 0, 0}; AdjustWindowRect(&fr, WS_OVERLAPPEDWINDOW, FALSE);   /* frame thickness */
        const LONG fw = fr.right - fr.left, fh = fr.bottom - fr.top;
        const LONG aw = (wa.right - wa.left) - fw, ah = (wa.bottom - wa.top) - fh;
        LONG cw = (LONG)width, ch = (LONG)height;
        if (aw > 0 && ah > 0 && (cw > aw || ch > ah)) {
            if ((long long)aw * height <= (long long)ah * width) { cw = aw; ch = (LONG)((long long)aw * height / width); }
            else { ch = ah; cw = (LONG)((long long)ah * width / height); }
        }
        const LONG ww = cw + fw, wh = ch + fh;
        const LONG x = wa.left + ((wa.right - wa.left) - ww) / 2, y = wa.top + ((wa.bottom - wa.top) - wh) / 2;
        fprintf(stderr, "[saud-winfit] game %ux%u -> client %ldx%ld (aspect kept) window %ldx%ld at (%ld,%ld) in work area"
                        " %ldx%ld at (%ld,%ld) (SAUD_WINFIT_OFF=1 = old)%c", width, height, (long)cw, (long)ch, (long)ww, (long)wh,
                (long)x, (long)y, (long)(wa.right - wa.left), (long)(wa.bottom - wa.top), (long)wa.left, (long)wa.top, 10);
        return CreateWindowExA(0, "ps3recomp_d3d12", title ? title : "ps3recomp (D3D12)",
                               WS_OVERLAPPEDWINDOW | WS_VISIBLE, (int)x, (int)y, (int)ww, (int)wh,
                               NULL, NULL, GetModuleHandle(NULL), NULL);
      } }
    return CreateWindowExA(
        0, "ps3recomp_d3d12",
        title ? title : "ps3recomp (D3D12)",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT,
        wr.right - wr.left, wr.bottom - wr.top,
        NULL, NULL, GetModuleHandle(NULL), NULL);
}

/* ---------------------------------------------------------------------------
 * D3D12 initialization
 * -----------------------------------------------------------------------*/

/* D3D12_VSYNC=0: present without waiting for the vblank, for measuring a title
 * past the display's rate. Read once. */
static int d3d12_vsync_off(void)
{
    static int off = -1;
    if (off < 0) { const char* e = getenv("D3D12_VSYNC"); off = e && *e == '0'; }
    if (s_t123_vsync_live >= 0) return !s_t123_vsync_live;   /* [saud-t123-menu] live VSync */
    return off;
}

static int init_d3d12(u32 width, u32 height)
{
    HRESULT hr;

    /* Enable debug layer in debug builds */
    /* Debug layer: on in debug builds, or in any build when D3D12_DBG is set
     * (so a Release run can capture exact PSO/validation errors). */
    if (
#ifdef NDEBUG
        getenv("D3D12_DBG")
#else
        !getenv("D3D12_NO_DBG") /* D3D12_NO_DBG=1 disables the debug layer in debug builds */
#endif
    ) {
        ID3D12Debug* debug_controller = NULL;
        hr = D3D12GetDebugInterface(&IID_ID3D12Debug, (void**)&debug_controller);
        if (SUCCEEDED(hr) && debug_controller) {
            debug_controller->lpVtbl->EnableDebugLayer(debug_controller);
            debug_controller->lpVtbl->Release(debug_controller);
            printf("[D3D12] Debug layer enabled\n");
        } else {
            printf("[D3D12] Debug layer requested but unavailable (0x%08lX) -- "
                   "install 'Graphics Tools' optional feature\n", hr);
        }
    }

    rdoc_load();   /* before the factory and device: RenderDoc hooks their creation */

    /* Create DXGI factory */
    IDXGIFactory4* factory = NULL;
    hr = CreateDXGIFactory1(&IID_IDXGIFactory4, (void**)&factory);
    if (FAILED(hr)) {
        printf("[D3D12] ERROR: CreateDXGIFactory1 failed (0x%08lX)\n", hr);
        return -1;
    }

    /* Create D3D12 device: the high-performance (discrete) adapter first, as
     * a NULL adapter usually lands on the integrated GPU of a dual-GPU laptop;
     * then the default adapter; then WARP (rsx_d3d12_device.h). Set
     * CELLMARK_IGPU to order the low-power one first (for A/B testing a
     * suspected iGPU-driver stall). */
    if (rsx_d3d12_create_device(factory, &s_d3d.device, "d3d12 backend",
                                getenv("CELLMARK_IGPU")
                                    ? DXGI_GPU_PREFERENCE_MINIMUM_POWER
                                    : DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE) < 0) {
        factory->lpVtbl->Release(factory);
        return -1;
    }

    /* Create command queue */
    D3D12_COMMAND_QUEUE_DESC queue_desc = {0};
    queue_desc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    hr = s_d3d.device->lpVtbl->CreateCommandQueue(
        s_d3d.device, &queue_desc, &IID_ID3D12CommandQueue, (void**)&s_d3d.cmd_queue);
    if (FAILED(hr)) {
        printf("[D3D12] ERROR: CreateCommandQueue failed\n");
        factory->lpVtbl->Release(factory);
        return -1;
    }

    /* Create swap chain */
    DXGI_SWAP_CHAIN_DESC1 sc_desc = {0};
    sc_desc.Width = s_hd.on ? s_hd.bw : width;     /* [sf-hidpi 1794] monitor-size swap chain */
    sc_desc.Height = s_hd.on ? s_hd.bh : height;
    sc_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sc_desc.SampleDesc.Count = 1;
    sc_desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sc_desc.BufferCount = FRAME_COUNT;
    sc_desc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    /* D3D12_VSYNC=0 presents with a sync interval of 0, but a windowed
     * flip-model swap chain still waits for the compositor, which runs at the
     * display's rate, unless it allows tearing. So allow it where DXGI can. */
    {   /* [saud-t126] always create the swap chain tearing-capable so the F10 VSync row works live in both directions */
        IDXGIFactory5* factory5 = NULL;
        BOOL tear = FALSE;
        if (SUCCEEDED(factory->lpVtbl->QueryInterface(
                factory, &IID_IDXGIFactory5, (void**)&factory5))) {
            if (FAILED(factory5->lpVtbl->CheckFeatureSupport(
                    factory5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tear, sizeof tear)))
                tear = FALSE;
            factory5->lpVtbl->Release(factory5);
        }
        s_d3d.tearing = tear ? 1 : 0;
        if (tear) sc_desc.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING;
        if (d3d12_vsync_off()) printf("[D3D12] D3D12_VSYNC=0: tearing %s\n", tear ? "allowed" : "not supported");
    }

    IDXGISwapChain1* swap_chain1 = NULL;
    hr = factory->lpVtbl->CreateSwapChainForHwnd(
        factory, (IUnknown*)s_d3d.cmd_queue,
        s_d3d.hwnd, &sc_desc, NULL, NULL, &swap_chain1);
    if (FAILED(hr)) {
        printf("[D3D12] ERROR: CreateSwapChainForHwnd failed (0x%08lX)\n", hr);
        factory->lpVtbl->Release(factory);
        return -1;
    }

    /* Disable Alt+Enter fullscreen toggle */
    factory->lpVtbl->MakeWindowAssociation(factory, s_d3d.hwnd, DXGI_MWA_NO_ALT_ENTER);
    factory->lpVtbl->Release(factory);

    /* Query SwapChain3 interface */
    hr = swap_chain1->lpVtbl->QueryInterface(
        swap_chain1, &IID_IDXGISwapChain3, (void**)&s_d3d.swap_chain);
    swap_chain1->lpVtbl->Release(swap_chain1);
    if (FAILED(hr)) {
        printf("[D3D12] ERROR: QueryInterface for SwapChain3 failed\n");
        return -1;
    }

    s_d3d.frame_index = s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain);

    /* Create RTV descriptor heap */
    D3D12_DESCRIPTOR_HEAP_DESC rtv_heap_desc = {0};
    rtv_heap_desc.NumDescriptors = FRAME_COUNT;
    rtv_heap_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    hr = s_d3d.device->lpVtbl->CreateDescriptorHeap(
        s_d3d.device, &rtv_heap_desc, &IID_ID3D12DescriptorHeap, (void**)&s_d3d.rtv_heap);
    if (FAILED(hr)) return -1;

    s_d3d.rtv_descriptor_size = s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
        s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);

    /* Create RTVs for each frame */
    D3D12_CPU_DESCRIPTOR_HANDLE rtv_handle;
    s_d3d.rtv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.rtv_heap, &rtv_handle);

    for (u32 i = 0; i < FRAME_COUNT; i++) {
        if (s_hd.on)   /* [sf-hidpi 1794] game colour buffer stays width x height */
            hr = hidpi_make_game_rt(i, width * RS(), height * RS());   /* [sf-rscale] */
        else
        hr = s_d3d.swap_chain->lpVtbl->GetBuffer(
            s_d3d.swap_chain, i, &IID_ID3D12Resource, (void**)&s_d3d.render_targets[i]);
        if (FAILED(hr)) return -1;

        s_d3d.device->lpVtbl->CreateRenderTargetView(
            s_d3d.device, s_d3d.render_targets[i], NULL, rtv_handle);
        rtv_handle.ptr += s_d3d.rtv_descriptor_size;
    }

    if (s_hd.on && hidpi_init_present() != 0) {   /* [sf-hidpi 1794] */
        printf("[D3D12] ERROR: SF_HIDPI present path setup failed\n");
        return -1;
    }
    if (s_hd.on) InterlockedExchange(&s_t126_ready, 1);   /* [saud-t126] WM_SIZE / live display mode may act from here on */
    t127_init();   /* [saud-t127] HDR10 detection / request, frame-generation thread */

    /* ---------------------------------------------------------------
     * Depth/stencil buffer
     * 24-bit depth + 8-bit stencil (DXGI_FORMAT_D24_UNORM_S8_UINT).
     * One shared depth texture across both frames — RSX games on PS3
     * typically use a single zeta surface.
     * ---------------------------------------------------------------*/
    {
        D3D12_DESCRIPTOR_HEAP_DESC dsv_heap_desc = {0};
        dsv_heap_desc.NumDescriptors = 1;
        dsv_heap_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_DSV;
        hr = s_d3d.device->lpVtbl->CreateDescriptorHeap(
            s_d3d.device, &dsv_heap_desc, &IID_ID3D12DescriptorHeap,
            (void**)&s_d3d.dsv_heap);
        if (FAILED(hr)) {
            printf("[D3D12] DSV heap creation failed\n");
            return -1;
        }

        D3D12_HEAP_PROPERTIES heap_props = {0};
        heap_props.Type = D3D12_HEAP_TYPE_DEFAULT;

        D3D12_RESOURCE_DESC depth_desc = {0};
        depth_desc.Dimension          = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
        /* Sized to cover the LARGEST render target, not just the window:
         * D3D12 clips rasterization to the smallest bound attachment, and
         * this DSV is shared by every pass -- with a window-sized depth
         * buffer, draws into larger offscreen RTs (wave's 1920x1080 input
         * image) were silently cropped to the window rect. */
        depth_desc.Width              = 2048 * RS();   /* [sf-rscale] */
        depth_desc.Height             = 2048 * RS();
        depth_desc.DepthOrArraySize   = 1;
        depth_desc.MipLevels          = 1;
        depth_desc.Format             = DXGI_FORMAT_D24_UNORM_S8_UINT;
        depth_desc.SampleDesc.Count   = 1;
        depth_desc.Layout             = D3D12_TEXTURE_LAYOUT_UNKNOWN;
        depth_desc.Flags              = D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL;

        D3D12_CLEAR_VALUE depth_clear = {0};
        depth_clear.Format                       = DXGI_FORMAT_D24_UNORM_S8_UINT;
        depth_clear.DepthStencil.Depth           = 1.0f;
        depth_clear.DepthStencil.Stencil         = 0;

        hr = s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &heap_props, D3D12_HEAP_FLAG_NONE,
            &depth_desc, D3D12_RESOURCE_STATE_DEPTH_WRITE, &depth_clear,
            &IID_ID3D12Resource, (void**)&s_d3d.depth_buffer);
        if (FAILED(hr)) {
            printf("[D3D12] Depth buffer creation failed (0x%08lX)\n", hr);
            return -1;
        }

        D3D12_DEPTH_STENCIL_VIEW_DESC dsv_desc = {0};
        dsv_desc.Format         = DXGI_FORMAT_D24_UNORM_S8_UINT;
        dsv_desc.ViewDimension  = D3D12_DSV_DIMENSION_TEXTURE2D;

        D3D12_CPU_DESCRIPTOR_HANDLE dsv_handle;
        s_d3d.dsv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.dsv_heap, &dsv_handle);
        s_d3d.device->lpVtbl->CreateDepthStencilView(
            s_d3d.device, s_d3d.depth_buffer, &dsv_desc, dsv_handle);

        printf("[D3D12] Depth buffer created (%llux%u D24S8; window %ux%u, render scale x%u, game colour target %ux%u) [saud-t123-depth]\n",
               (unsigned long long)depth_desc.Width, depth_desc.Height, width, height, RS(), width * RS(), height * RS());
    }

    /* Create command allocators and command list */
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        hr = s_d3d.device->lpVtbl->CreateCommandAllocator(
            s_d3d.device, D3D12_COMMAND_LIST_TYPE_DIRECT,
            &IID_ID3D12CommandAllocator, (void**)&s_d3d.cmd_allocators[i]);
        if (FAILED(hr)) return -1;
    }

    hr = s_d3d.device->lpVtbl->CreateCommandList(
        s_d3d.device, 0, D3D12_COMMAND_LIST_TYPE_DIRECT,
        s_d3d.cmd_allocators[0], NULL,
        &IID_ID3D12GraphicsCommandList, (void**)&s_d3d.cmd_list);
    if (FAILED(hr)) return -1;

    /* Close the command list (it starts in recording state) */
    s_d3d.cmd_list->lpVtbl->Close(s_d3d.cmd_list);

    /* Create fence */
    hr = s_d3d.device->lpVtbl->CreateFence(
        s_d3d.device, 0, D3D12_FENCE_FLAG_NONE,
        &IID_ID3D12Fence, (void**)&s_d3d.fence);
    if (FAILED(hr)) return -1;

    s_d3d.fence_event = CreateEvent(NULL, FALSE, FALSE, NULL);
    memset(s_d3d.fence_values, 0, sizeof(s_d3d.fence_values));

    /* ---------------------------------------------------------------
     * Create root signature with 16 root constants (one mat4 MVP at b0).
     * Visible only to the vertex shader — pixel shader doesn't need it.
     * ---------------------------------------------------------------*/
    {
        /* param 0: mat4 MVP as 16 root constants at b0 (vertex shader).
         * param 1: one SRV (t0) descriptor table for the atlas texture (pixel).
         * static sampler s0: linear clamp. The plain (untextured) PSO simply
         * never references t0/s0, so it ignores them. */
        D3D12_DESCRIPTOR_RANGE srv_range = {0};
        srv_range.RangeType          = D3D12_DESCRIPTOR_RANGE_TYPE_SRV;
        srv_range.NumDescriptors     = 1;
        srv_range.BaseShaderRegister = 0;   /* t0 */
        srv_range.OffsetInDescriptorsFromTableStart = D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND;

        D3D12_ROOT_PARAMETER root_params[2] = {0};
        root_params[0].ParameterType            = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
        root_params[0].Constants.ShaderRegister = 0;   /* b0 */
        root_params[0].Constants.RegisterSpace  = 0;
        root_params[0].Constants.Num32BitValues = 16;  /* mat4 */
        root_params[0].ShaderVisibility         = D3D12_SHADER_VISIBILITY_VERTEX;
        root_params[1].ParameterType            = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
        root_params[1].DescriptorTable.NumDescriptorRanges = 1;
        root_params[1].DescriptorTable.pDescriptorRanges   = &srv_range;
        root_params[1].ShaderVisibility         = D3D12_SHADER_VISIBILITY_PIXEL;

        D3D12_STATIC_SAMPLER_DESC samp = {0};
        samp.Filter           = D3D12_FILTER_MIN_MAG_MIP_LINEAR;
        samp.AddressU         = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
        samp.AddressV         = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
        samp.AddressW         = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
        samp.ShaderRegister   = 0;   /* s0 */
        samp.MaxLOD           = D3D12_FLOAT32_MAX;
        samp.ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;

        D3D12_ROOT_SIGNATURE_DESC rs_desc = {0};
        rs_desc.NumParameters     = 2;
        rs_desc.pParameters       = root_params;
        rs_desc.NumStaticSamplers = 1;
        rs_desc.pStaticSamplers   = &samp;
        rs_desc.Flags         = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT
                              | D3D12_ROOT_SIGNATURE_FLAG_DENY_HULL_SHADER_ROOT_ACCESS
                              | D3D12_ROOT_SIGNATURE_FLAG_DENY_DOMAIN_SHADER_ROOT_ACCESS
                              | D3D12_ROOT_SIGNATURE_FLAG_DENY_GEOMETRY_SHADER_ROOT_ACCESS;

        ID3DBlob* signature_blob = NULL;
        ID3DBlob* error_blob = NULL;
        hr = D3D12SerializeRootSignature(&rs_desc, D3D_ROOT_SIGNATURE_VERSION_1,
                                          &signature_blob, &error_blob);
        if (FAILED(hr)) {
            printf("[D3D12] Root signature serialization failed: %s\n",
                   error_blob ? (const char*)error_blob->lpVtbl->GetBufferPointer(error_blob) : "?");
            if (error_blob) error_blob->lpVtbl->Release(error_blob);
            return -1;
        }

        hr = s_d3d.device->lpVtbl->CreateRootSignature(
            s_d3d.device, 0,
            signature_blob->lpVtbl->GetBufferPointer(signature_blob),
            signature_blob->lpVtbl->GetBufferSize(signature_blob),
            &IID_ID3D12RootSignature, (void**)&s_d3d.root_signature);
        signature_blob->lpVtbl->Release(signature_blob);
        if (FAILED(hr)) {
            printf("[D3D12] Root signature creation failed\n");
            return -1;
        }
    }

    /* ---------------------------------------------------------------
     * Compile shaders and create PSO
     * ---------------------------------------------------------------*/
    {
        /* Basic vertex-colored shader.
         * The MVP matrix arrives via root constants as 4 vec4 columns
         * (PS3/OpenGL column-major convention). We multiply explicitly so
         * we don't depend on HLSL's matrix packing — matches PS3 semantics
         * `gl_Position = MVP * vec4(pos, 1.0)`. */
        static const char vs_hlsl[] =
            "cbuffer cb0 : register(b0) {\n"
            "    float4 mvp_col0;\n"
            "    float4 mvp_col1;\n"
            "    float4 mvp_col2;\n"
            "    float4 mvp_col3;\n"
            "};\n"
            "struct VSInput  { float3 pos : POSITION; float4 col : COLOR; };\n"
            "struct VSOutput { float4 pos : SV_POSITION; float4 col : COLOR; };\n"
            "VSOutput main(VSInput i) {\n"
            "    VSOutput o;\n"
            "    float4 p = float4(i.pos, 1.0);\n"
            "    o.pos = mvp_col0 * p.x + mvp_col1 * p.y + mvp_col2 * p.z + mvp_col3 * p.w;\n"
            "    o.col = i.col;\n"
            "    return o;\n"
            "}\n";
        static const char ps_hlsl[] =
            "struct PSInput { float4 pos : SV_POSITION; float4 col : COLOR; };\n"
            "float4 main(PSInput i) : SV_TARGET { return i.col; }\n";

        ID3DBlob* vs_blob = NULL;
        ID3DBlob* ps_blob = NULL;
        ID3DBlob* err = NULL;

        hr = D3DCompile(vs_hlsl, sizeof(vs_hlsl) - 1, "vs_basic", NULL, NULL,
                        "main", "vs_5_0", 0, 0, &vs_blob, &err);
        if (FAILED(hr)) {
            printf("[D3D12] VS compile failed: %s\n",
                   err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "unknown");
            if (err) err->lpVtbl->Release(err);
        }

        hr = D3DCompile(ps_hlsl, sizeof(ps_hlsl) - 1, "ps_basic", NULL, NULL,
                        "main", "ps_5_0", 0, 0, &ps_blob, &err);
        if (FAILED(hr)) {
            printf("[D3D12] PS compile failed: %s\n",
                   err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "unknown");
            if (err) err->lpVtbl->Release(err);
        }

        if (vs_blob && ps_blob) {
            D3D12_INPUT_ELEMENT_DESC input_layout[] = {
                {"POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0,
                 D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                {"COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 12,
                 D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                {"TEXCOORD", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 28,
                 D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
            };

            D3D12_GRAPHICS_PIPELINE_STATE_DESC pso_desc = {0};
            pso_desc.pRootSignature = s_d3d.root_signature;
            pso_desc.VS.pShaderBytecode = vs_blob->lpVtbl->GetBufferPointer(vs_blob);
            pso_desc.VS.BytecodeLength = vs_blob->lpVtbl->GetBufferSize(vs_blob);
            pso_desc.PS.pShaderBytecode = ps_blob->lpVtbl->GetBufferPointer(ps_blob);
            pso_desc.PS.BytecodeLength = ps_blob->lpVtbl->GetBufferSize(ps_blob);
            pso_desc.InputLayout.pInputElementDescs = input_layout;
            pso_desc.InputLayout.NumElements = 3;
            pso_desc.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
            pso_desc.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
            pso_desc.BlendState.RenderTarget[0].RenderTargetWriteMask =
                D3D12_COLOR_WRITE_ENABLE_ALL;
            pso_desc.SampleMask = UINT_MAX;
            pso_desc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
            pso_desc.NumRenderTargets = 1;
            pso_desc.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
            pso_desc.DSVFormat = DXGI_FORMAT_D24_UNORM_S8_UINT;
            /* Depth test enabled, write enabled, LESS func.
             * Games with depth_test_enable=0 in RSX state can still render —
             * LESS just means new-z must be less than existing — but future
             * work should mirror RSX depth state into a PSO cache. */
            pso_desc.DepthStencilState.DepthEnable    = TRUE;
            pso_desc.DepthStencilState.DepthWriteMask = D3D12_DEPTH_WRITE_MASK_ALL;
            pso_desc.DepthStencilState.DepthFunc      = D3D12_COMPARISON_FUNC_LESS_EQUAL;
            pso_desc.DepthStencilState.StencilEnable  = FALSE;
            pso_desc.SampleDesc.Count = 1;

            hr = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
                s_d3d.device, &pso_desc,
                &IID_ID3D12PipelineState, (void**)&s_d3d.pipeline_state);
            if (SUCCEEDED(hr)) {
                s_d3d.pipeline_ready = 1;
                printf("[D3D12] Pipeline state created (triangle class)\n");
            } else {
                printf("[D3D12] PSO TRIANGLE creation failed (0x%08lX)\n", hr);
            }

            /* Line-class PSO — same shader, LINE topology type. */
            pso_desc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_LINE;
            hr = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
                s_d3d.device, &pso_desc,
                &IID_ID3D12PipelineState, (void**)&s_d3d.pipeline_state_lines);
            if (SUCCEEDED(hr)) printf("[D3D12] Pipeline state created (line class)\n");
            else printf("[D3D12] PSO LINE creation failed (0x%08lX)\n", hr);

            /* Point-class PSO. */
            pso_desc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_POINT;
            hr = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
                s_d3d.device, &pso_desc,
                &IID_ID3D12PipelineState, (void**)&s_d3d.pipeline_state_points);
            if (SUCCEEDED(hr)) printf("[D3D12] Pipeline state created (point class)\n");
            else printf("[D3D12] PSO POINT creation failed (0x%08lX)\n", hr);

            vs_blob->lpVtbl->Release(vs_blob);
            ps_blob->lpVtbl->Release(ps_blob);
        }

        /* -----------------------------------------------------------------
         * Textured triangle PSO (dbgfont / 2D atlas quads). Same MVP VS but
         * carrying UV; the PS samples the single-channel atlas as coverage
         * and modulates the vertex color, with straight alpha blending so
         * glyph edges composite over the framebuffer. Depth off (2D overlay).
         * ----------------------------------------------------------------*/
        {
            static const char vs_tex[] =
                "cbuffer cb0 : register(b0){float4 c0;float4 c1;float4 c2;float4 c3;};\n"
                "struct VSIn { float3 pos:POSITION; float4 col:COLOR; float2 uv:TEXCOORD; };\n"
                "struct VSOut{ float4 pos:SV_POSITION; float4 col:COLOR; float2 uv:TEXCOORD; };\n"
                "VSOut main(VSIn i){ VSOut o; float4 p=float4(i.pos,1.0);\n"
                "  o.pos=c0*p.x+c1*p.y+c2*p.z+c3*p.w; o.col=i.col; o.uv=i.uv; return o; }\n";
            static const char ps_tex[] =
                "Texture2D tex : register(t0);\n"
                "SamplerState smp : register(s0);\n"
                "struct PSIn{ float4 pos:SV_POSITION; float4 col:COLOR; float2 uv:TEXCOORD; };\n"
                "float4 main(PSIn i):SV_TARGET{\n"
                /* dbgfont texcoords are compressed ~10x (U) / ~8x (V) vs. the
                 * atlas; scale to recover glyph cells. Exact per-glyph offset
                 * still being calibrated. */
                "  float2 uv2 = float2(i.uv.x*10.0, i.uv.y*8.0 + 0.59);\n"
                "  float cov = tex.Sample(smp, uv2).r;\n"
                "  return float4(i.col.rgb, i.col.a * cov); }\n";

            ID3DBlob *vtb = NULL, *ptb = NULL, *e2 = NULL;
            hr = D3DCompile(vs_tex, sizeof(vs_tex) - 1, "vs_tex", NULL, NULL, "main", "vs_5_0", 0, 0, &vtb, &e2);
            if (FAILED(hr)) printf("[D3D12] VS(tex) compile failed: %s\n", e2 ? (const char*)e2->lpVtbl->GetBufferPointer(e2) : "?");
            hr = D3DCompile(ps_tex, sizeof(ps_tex) - 1, "ps_tex", NULL, NULL, "main", "ps_5_0", 0, 0, &ptb, &e2);
            if (FAILED(hr)) printf("[D3D12] PS(tex) compile failed: %s\n", e2 ? (const char*)e2->lpVtbl->GetBufferPointer(e2) : "?");

            if (vtb && ptb) {
                D3D12_INPUT_ELEMENT_DESC il[] = {
                    {"POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0,  D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                    {"COLOR",    0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 12, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                    {"TEXCOORD", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 28, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
                };
                D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
                pd.pRootSignature = s_d3d.root_signature;
                pd.VS.pShaderBytecode = vtb->lpVtbl->GetBufferPointer(vtb);
                pd.VS.BytecodeLength  = vtb->lpVtbl->GetBufferSize(vtb);
                pd.PS.pShaderBytecode = ptb->lpVtbl->GetBufferPointer(ptb);
                pd.PS.BytecodeLength  = ptb->lpVtbl->GetBufferSize(ptb);
                pd.InputLayout.pInputElementDescs = il;
                pd.InputLayout.NumElements = 3;
                pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
                pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
                pd.BlendState.RenderTarget[0].BlendEnable    = TRUE;
                pd.BlendState.RenderTarget[0].SrcBlend       = D3D12_BLEND_SRC_ALPHA;
                pd.BlendState.RenderTarget[0].DestBlend      = D3D12_BLEND_INV_SRC_ALPHA;
                pd.BlendState.RenderTarget[0].BlendOp        = D3D12_BLEND_OP_ADD;
                pd.BlendState.RenderTarget[0].SrcBlendAlpha  = D3D12_BLEND_ONE;
                pd.BlendState.RenderTarget[0].DestBlendAlpha = D3D12_BLEND_INV_SRC_ALPHA;
                pd.BlendState.RenderTarget[0].BlendOpAlpha   = D3D12_BLEND_OP_ADD;
                pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
                pd.SampleMask = UINT_MAX;
                pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
                pd.NumRenderTargets = 1;
                pd.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
                pd.DSVFormat = DXGI_FORMAT_D24_UNORM_S8_UINT;
                pd.DepthStencilState.DepthEnable = FALSE;
                pd.DepthStencilState.StencilEnable = FALSE;
                pd.SampleDesc.Count = 1;
                hr = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
                    s_d3d.device, &pd, &IID_ID3D12PipelineState, (void**)&s_d3d.pipeline_state_tex);
                if (SUCCEEDED(hr)) printf("[D3D12] Pipeline state created (textured class)\n");
                else printf("[D3D12] PSO TEX creation failed (0x%08lX)\n", hr);
            }
            if (vtb) vtb->lpVtbl->Release(vtb);
            if (ptb) ptb->lpVtbl->Release(ptb);
        }

        /* SRV descriptor heap (shader-visible). Layout: slot 0 = legacy atlas
         * (dbgfont / textured 2D path), slots 1-4 = per-draw VP textures,
         * 5-20 = offscreen render targets (render-to-texture), rest spare.
         * All slots start as null SRVs so any 4-wide table window (the
         * root signature binds t0-t3) is valid on tier-1 hardware. */
        {
            D3D12_DESCRIPTOR_HEAP_DESC hd = {0};
            {
                D3D12_DESCRIPTOR_HEAP_DESC sh = {0};
                sh.Type = D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER;
                sh.NumDescriptors = 2048;
                sh.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
                if (FAILED(s_d3d.device->lpVtbl->CreateDescriptorHeap(
                        s_d3d.device, &sh, &IID_ID3D12DescriptorHeap, (void**)&s_d3d.samp_heap)))
                    printf("[D3D12] sampler heap creation failed%c", 10);
                else {
                    s_d3d.samp_inc = s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
                        s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER);
                    vp_sampler_defaults();
                }
            }
            hd.Type  = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
            hd.NumDescriptors = SRV_HEAP_SIZE;
            hd.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
            hr = s_d3d.device->lpVtbl->CreateDescriptorHeap(
                s_d3d.device, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_d3d.srv_heap);
            if (FAILED(hr)) printf("[D3D12] SRV heap creation failed (0x%08lX)\n", hr);
            else {
                s_d3d.srv_inc = s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
                    s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
                D3D12_SHADER_RESOURCE_VIEW_DESC nv = {0};
                nv.Format = DXGI_FORMAT_R8_UNORM;
                nv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
                nv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
                nv.Texture2D.MipLevels = 1;
                D3D12_CPU_DESCRIPTOR_HANDLE hh;
                s_d3d.srv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &hh);
                for (int _i = 0; _i < SRV_HEAP_SIZE; _i++) {
                    s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, NULL, &nv, hh);
                    hh.ptr += s_d3d.srv_inc;
                }
            }
        }

        /* RTV heap for offscreen render targets (CPU-visible only). */
        {
            D3D12_DESCRIPTOR_HEAP_DESC hd = {0};
            hd.Type  = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
            hd.NumDescriptors = MAX_OFF_RTS;
            hr = s_d3d.device->lpVtbl->CreateDescriptorHeap(
                s_d3d.device, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_d3d.rt_rtv_heap);
            if (FAILED(hr)) printf("[D3D12] offscreen RTV heap creation failed (0x%08lX)\n", hr);
        }
    }

    /* ---------------------------------------------------------------
     * Create dynamic vertex buffer (upload heap, 4MB)
     * ---------------------------------------------------------------*/
    {
        D3D12_HEAP_PROPERTIES heap_props = {0};
        heap_props.Type = D3D12_HEAP_TYPE_UPLOAD;

        D3D12_RESOURCE_DESC buf_desc = {0};
        buf_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        buf_desc.Width = MAX_VERTICES * VERTEX_STRIDE;
        buf_desc.Height = 1;
        buf_desc.DepthOrArraySize = 1;
        buf_desc.MipLevels = 1;
        buf_desc.SampleDesc.Count = 1;
        buf_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

        hr = s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &heap_props, D3D12_HEAP_FLAG_NONE,
            &buf_desc, D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
            &IID_ID3D12Resource, (void**)&s_d3d.vertex_buffer);
        if (SUCCEEDED(hr)) {
            D3D12_RANGE read_range = {0, 0};
            s_d3d.vertex_buffer->lpVtbl->Map(
                s_d3d.vertex_buffer, 0, &read_range, &s_d3d.vb_mapped);
            s_d3d.vb_view.BufferLocation =
                s_d3d.vertex_buffer->lpVtbl->GetGPUVirtualAddress(s_d3d.vertex_buffer);
            s_d3d.vb_view.StrideInBytes = VERTEX_STRIDE;
            s_d3d.vb_view.SizeInBytes = MAX_VERTICES * VERTEX_STRIDE;
            printf("[D3D12] Vertex buffer created (%u KB)\n",
                   (MAX_VERTICES * VERTEX_STRIDE) / 1024);
        }
    }

    /* ---------------------------------------------------------------
     * Real vertex-program path resources: root signature (CBV b0 for the
     * vp_c[] bank + SRV t0 + static sampler s0), a raw-float4 vertex buffer,
     * and the constant-bank buffer. The PSO itself is built lazily once the
     * game uploads its VP microcode (render_frame).
     * ---------------------------------------------------------------*/
    {
        /* 4-descriptor SRV table (t0-t3) so decompiled fragment programs can
         * sample up to 4 texture units; the hardcoded atlas/colour PSs use only
         * t0 and are unaffected. Matching 4 static samplers s0-s3. */
        D3D12_DESCRIPTOR_RANGE srv_range = {0};
        srv_range.RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV;
        srv_range.NumDescriptors = 16;
        srv_range.BaseShaderRegister = 0;
        srv_range.OffsetInDescriptorsFromTableStart = D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND;

        D3D12_ROOT_PARAMETER rp[19] = {0};
        rp[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_CBV;   /* b0 = vp_c bank */
        rp[0].Descriptor.ShaderRegister = 0;
        rp[0].ShaderVisibility = D3D12_SHADER_VISIBILITY_VERTEX;
        rp[1].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
        rp[1].DescriptorTable.NumDescriptorRanges = 1;
        rp[1].DescriptorTable.pDescriptorRanges = &srv_range;
        rp[1].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
        rp[2].ParameterType = D3D12_ROOT_PARAMETER_TYPE_CBV;   /* b1 = FP texscale */
        rp[2].Descriptor.ShaderRegister = 1;
        rp[2].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;

        /* s0-s15: one sampler table per unit, filled per draw from the guest's
         * TEXTURE_ADDRESS/FILTER/CONTROL0 (vp_sampler). */
        D3D12_DESCRIPTOR_RANGE samp_range[16] = {0};
        for (int _s = 0; _s < 16; _s++) {
            samp_range[_s].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER;
            samp_range[_s].NumDescriptors = 1;
            samp_range[_s].BaseShaderRegister = (UINT)_s;
            rp[3 + _s].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
            rp[3 + _s].DescriptorTable.NumDescriptorRanges = 1;
            rp[3 + _s].DescriptorTable.pDescriptorRanges = &samp_range[_s];
            rp[3 + _s].ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
        }

        D3D12_ROOT_SIGNATURE_DESC rd = {0};
        rd.NumParameters = 19; rd.pParameters = rp;
        rd.NumStaticSamplers = 0; rd.pStaticSamplers = NULL;
        rd.Flags = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT;

        ID3DBlob* sig = NULL; ID3DBlob* err = NULL;
        hr = D3D12SerializeRootSignature(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &sig, &err);
        if (SUCCEEDED(hr)) {
            s_d3d.device->lpVtbl->CreateRootSignature(s_d3d.device, 0,
                sig->lpVtbl->GetBufferPointer(sig), sig->lpVtbl->GetBufferSize(sig),
                &IID_ID3D12RootSignature, (void**)&s_d3d.vp_root_sig);
            sig->lpVtbl->Release(sig);
        } else if (err) { printf("[D3D12] VP root sig: %s\n", (const char*)err->lpVtbl->GetBufferPointer(err)); err->lpVtbl->Release(err); }

        /* raw float4 vertex buffer + constant bank (both UPLOAD, persistently mapped) */
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd = {0};
        bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; bd.Height = 1;
        bd.DepthOrArraySize = 1; bd.MipLevels = 1; bd.SampleDesc.Count = 1;
        bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        D3D12_RANGE nr = {0,0};

        bd.Width = (u64)MAX_VERTICES * 256 * 2;  /* generic VP vertex: 16 float4 slots,
                                          * DOUBLE-buffered by frame parity so a
                                          * new frame's upload never overwrites
                                          * vertices the in-flight GPU frame is
                                          * still reading (was: torn/missing
                                          * triangles mixing stale+new verts) */
        /* Failure here leaves vp_vb_mapped NULL and every VP draw silently
         * declines to upload -- the scene just does not render, with no error
         * anywhere. Report the size too: this buffer is
         * MAX_VERTICES * 256 * 2 bytes and grows fast. */
        fprintf(stderr, "[VPVB] per-frame vertex buffer: %llu MB (%u verts, x2 parity)%c",
                (unsigned long long)(bd.Width >> 20), (unsigned)MAX_VERTICES, 10);
        if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp,
                D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.vp_vb)))
            s_d3d.vp_vb->lpVtbl->Map(s_d3d.vp_vb, 0, &nr, &s_d3d.vp_vb_mapped);
        else
            fprintf(stderr, "[VPVB] ALLOCATION FAILED -- no VP geometry will render%c", 10);

        bd.Width = (u64)VP_MAX_INDICES * 4 * 2;   /* u32 indices, x2 parity */
        if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp,
                D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.vp_ib)))
            s_d3d.vp_ib->lpVtbl->Map(s_d3d.vp_ib, 0, &nr, &s_d3d.vp_ib_mapped);
        else
            fprintf(stderr, "[VPIB] allocation failed -- indexed draws are expanded to lists%c", 10);

        bd.Width = (u64)VP_CB_STRIDE * MAX_DRAWS * 2;   /* per-draw constant slots, x2 parity */
        /* A failure here is silent and catastrophic: vp_record_cb returns early,
         * every draw loses its constants, and the whole scene transforms by
         * zeros -- indistinguishable from a broken vertex program. Say so. */
        fprintf(stderr, "[VPCB] per-draw constant buffer: %llu MB (%d draws)%c",
                (unsigned long long)(bd.Width >> 20), MAX_DRAWS, 10);
        if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp,
                D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.vp_cb)))
            s_d3d.vp_cb->lpVtbl->Map(s_d3d.vp_cb, 0, &nr, &s_d3d.vp_cb_mapped);

        bd.Width = (u64)VP_FPCB_STRIDE * MAX_DRAWS * 2;  /* per-draw FP slots (b1), x2 parity */
        if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp,
                D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.vp_fpcb)))
            s_d3d.vp_fpcb->lpVtbl->Map(s_d3d.vp_fpcb, 0, &nr, &s_d3d.vp_fpcb_mapped);

        printf("[D3D12] VP path resources: rootsig=%p vb=%p cb=%p\n",
               (void*)s_d3d.vp_root_sig, (void*)s_d3d.vp_vb, (void*)s_d3d.vp_cb);
    }

    printf("[D3D12] Initialization complete (%ux%u, %u buffers, pipeline=%s)\n",
           width, height, FRAME_COUNT,
           s_d3d.pipeline_ready ? "ready" : "NOT ready");
    return 0;
}

/* ---------------------------------------------------------------------------
 * Frame sync helpers
 * -----------------------------------------------------------------------*/

typedef struct { const char* what; u64 want; } D3DFenceWaitCtx;
static int d3d_fw_wait_2s(void* c) {
    (void)c;
    return WaitForSingleObject(s_d3d.fence_event, 2000) != WAIT_TIMEOUT;
}
static int d3d_fw_removed(void* c) {
    (void)c;
    return s_d3d.device->lpVtbl->GetDeviceRemovedReason(s_d3d.device) != 0 /* != S_OK */;
}
static void d3d_fw_timeout(void* c, unsigned timeouts, int removed) {
    D3DFenceWaitCtx* w = (D3DFenceWaitCtx*)c;
    printf("[D3D12] %s STUCK %us: want %llu got %llu removed=0x%08lX%s\n", w->what, 2 * timeouts,
           (unsigned long long)w->want,
           (unsigned long long)s_d3d.fence->lpVtbl->GetCompletedValue(s_d3d.fence),
           (long)s_d3d.device->lpVtbl->GetDeviceRemovedReason(s_d3d.device),
           removed ? " (device removed, giving up)" : "");
    fflush(stdout);
}
/* The fence event is already armed for `want`. Returns 1 when reached, 0 for a removed device. */
static int fence_wait_alive(const char* what, u64 want)
{
    D3DFenceWaitCtx w = { what, want };
    RsxGpuWaitOps ops = { d3d_fw_wait_2s, d3d_fw_removed, d3d_fw_timeout };
    return rsx_gpu_wait_alive(&ops, &w);
}

/* ===== [sf-gputime] LOG-ONLY GPU timestamps per batch (SAUD diagnostic; SF_GPUTIME_OFF=1 disables) ===== */
static ID3D12QueryHeap* s_gt_heap = NULL; static ID3D12Resource* s_gt_rb = NULL;
static int s_gt_state = 0, s_gt_open = 0, s_gt_pending = 0;   /* pending: 2 = resolved in the list, 1 = submitted */
static double s_gt_submit = 0.0; static UINT64 s_gt_freq = 0;
static double s_gt_s_t0 = 0.0, s_gt_s_busy = 0.0, s_gt_s_lag = 0.0, s_gt_s_max = 0.0; static unsigned s_gt_s_n = 0;
static int gt_init(void)
{
    if (s_gt_state) return s_gt_state > 0;
    s_gt_state = -1;
    if (getenv("SF_GPUTIME_OFF") || !s_d3d.device || !s_d3d.cmd_queue) return 0;
    D3D12_QUERY_HEAP_DESC qd; memset(&qd, 0, sizeof qd); qd.Type = D3D12_QUERY_HEAP_TYPE_TIMESTAMP; qd.Count = 2;
    if (FAILED(s_d3d.device->lpVtbl->CreateQueryHeap(s_d3d.device, &qd, &IID_ID3D12QueryHeap, (void**)&s_gt_heap))) return 0;
    D3D12_HEAP_PROPERTIES hp; memset(&hp, 0, sizeof hp); hp.Type = D3D12_HEAP_TYPE_READBACK;
    D3D12_RESOURCE_DESC rd; memset(&rd, 0, sizeof rd);
    rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; rd.Width = 16; rd.Height = 1; rd.DepthOrArraySize = 1; rd.MipLevels = 1;
    rd.SampleDesc.Count = 1; rd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &rd,
            D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void**)&s_gt_rb))) return 0;
    if (FAILED(s_d3d.cmd_queue->lpVtbl->GetTimestampFrequency(s_d3d.cmd_queue, &s_gt_freq)) || !s_gt_freq) return 0;
    s_gt_state = 1;
    fprintf(stderr, "[sf-gputime] on: GPU timestamp per batch, %llu Hz (SF_GPUTIME_OFF=1 disables)%c", (unsigned long long)s_gt_freq, 10);
    return 1;
}
static void gt_begin(void)   /* right after the command list Reset */
{
    if (!gt_init()) return;
    s_d3d.cmd_list->lpVtbl->EndQuery(s_d3d.cmd_list, s_gt_heap, D3D12_QUERY_TYPE_TIMESTAMP, 0);
    s_gt_open = 1;
}
static void gt_end(void)     /* right before Close */
{
    if (!s_gt_open) return;
    s_d3d.cmd_list->lpVtbl->EndQuery(s_d3d.cmd_list, s_gt_heap, D3D12_QUERY_TYPE_TIMESTAMP, 1);
    s_d3d.cmd_list->lpVtbl->ResolveQueryData(s_d3d.cmd_list, s_gt_heap, D3D12_QUERY_TYPE_TIMESTAMP, 0, 2, s_gt_rb, 0);
    s_gt_open = 0; s_gt_pending = 2;
}
static void gt_submitted(void)   /* right after ExecuteCommandLists */
{
    if (s_gt_pending == 2) { s_gt_submit = perf_now(); s_gt_pending = 1; }
}
static void gt_collect(void)     /* after wait_for_gpu(): the previous batch has finished */
{
    if (s_gt_pending != 1) { s_gt_pending = 0; return; }
    s_gt_pending = 0;
    UINT64* p = NULL; D3D12_RANGE rr = {0, 16};
    if (FAILED(s_gt_rb->lpVtbl->Map(s_gt_rb, 0, &rr, (void**)&p)) || !p) return;
    UINT64 t0 = p[0], t1 = p[1];
    D3D12_RANGE wr = {0, 0}; s_gt_rb->lpVtbl->Unmap(s_gt_rb, 0, &wr);
    if (t1 < t0) return;
    UINT64 g = 0, c = 0; LARGE_INTEGER qf; QueryPerformanceFrequency(&qf);
    double lag = 0.0;
    if (SUCCEEDED(s_d3d.cmd_queue->lpVtbl->GetClockCalibration(s_d3d.cmd_queue, &g, &c)))
        lag = ((double)c / (double)qf.QuadPart + ((double)(INT64)(t0 - g)) / (double)s_gt_freq) - s_gt_submit;
    double busy = (double)(t1 - t0) / (double)s_gt_freq;
    ft_gpu_busy += busy; ft_gpu_lag += lag; ft_gpu_n++;
    s_gt_s_busy += busy; s_gt_s_lag += lag; s_gt_s_n++; if (busy > s_gt_s_max) s_gt_s_max = busy;
    double now = perf_now();
    if (s_gt_s_t0 <= 0.0) s_gt_s_t0 = now;
    else if (now - s_gt_s_t0 >= 1.0) {
        static int logoff = -1; if (logoff < 0) logoff = getenv("SF_GPUTIME_QUIET") ? 1 : 0;
        if (!logoff)
            fprintf(stderr, "[sf-gputime] %.2fs: batches=%u gpu_busy=%.1f ms/s (%.0f%%) per_batch=%.2f ms max=%.2f ms submit->start=%.2f ms%c",
                    now - s_gt_s_t0, s_gt_s_n, s_gt_s_busy * 1000.0 / (now - s_gt_s_t0), 100.0 * s_gt_s_busy / (now - s_gt_s_t0),
                    s_gt_s_n ? s_gt_s_busy * 1000.0 / s_gt_s_n : 0.0, s_gt_s_max * 1000.0, s_gt_s_n ? s_gt_s_lag * 1000.0 / s_gt_s_n : 0.0, 10);
        s_gt_s_t0 = now; s_gt_s_busy = s_gt_s_lag = s_gt_s_max = 0.0; s_gt_s_n = 0;
    }
}
/* ===== [sf-gputime] end ===== */

static u64 s_ring_inflight;   /* [sf-ring1802] defined below */
static void wait_for_gpu(void)
{
    u32 fi = s_d3d.frame_index;
    s_d3d.fence_values[fi]++;
    s_d3d.cmd_queue->lpVtbl->Signal(s_d3d.cmd_queue, s_d3d.fence, s_d3d.fence_values[fi]);

    if (s_d3d.fence->lpVtbl->GetCompletedValue(s_d3d.fence) < s_d3d.fence_values[fi]) {
        s_d3d.fence->lpVtbl->SetEventOnCompletion(
            s_d3d.fence, s_d3d.fence_values[fi], s_d3d.fence_event);
        /* Wait for as long as the device is alive. Callers reset the command allocator, rewrite the upload rings and
         * release evicted objects once this returns, so giving up on a GPU that is only slow (loaded, shared, a first
         * use cache flush) corrupts the command stream under a batch that is still running. The one wait that must be
         * given up on is a removed device (TDR): its fence never signals, and an INFINITE wait froze the whole
         * emulation (observed on LBP as a boot that died when the 2048x2048 offscreen RT was created, every guest
         * thread parked, because this runs on the vblank ticker that also drives the guest's vblank handlers, the
         * FIFO drain and the fence publication). A removed device is logged and carried on headless; every 2 s on a
         * live device a STUCK line says what is being waited for. */
        { double _t0 = perf_now();
          fence_wait_alive("wait_for_gpu", s_d3d.fence_values[fi]);
          { double _fd = perf_now() - _t0; s_pace_fence_wait_s += _fd; ft_fence_add(_fd); } }   /* [sf-pace1801] log-only; [sf-ft1810] */
    }
    s_ring_inflight = 0;   /* [sf-ring1802] the GPU is idle here */
}

static int s_sf_flushing;   /* [sf-ring1802] forward declaration (defined below) */
/* [sf-ring1802] fence of the newest flush batch the CPU did not wait for (0 = none in flight). */
static u64 s_ring_inflight = 0;   /* [sf-ring1802] declared above */
static int s_ring_old = -1;   /* FLUSH_WAIT_OLD=1: wait after every flush batch as before */
static unsigned long long s_ring_skipped = 0, s_ring_legacy_waits = 0, s_ring_legacy_free = 0;
static double s_ring_legacy_wait_s = 0.0;
static int sf_ring_flush_nowait(void)
{
    if (s_ring_old < 0) {
        s_ring_old = getenv("FLUSH_WAIT_OLD") ? atoi(getenv("FLUSH_WAIT_OLD")) : 0;
        printf("[sf-ring1802] flush batches %s\n", s_ring_old ? "wait for the GPU (FLUSH_WAIT_OLD=1)" : "do not wait (fenced segments)");
    }
    return !s_ring_old;
}
static void move_to_next_frame(void)
{
    u64 current_fence = s_d3d.fence_values[s_d3d.frame_index];
    s_d3d.cmd_queue->lpVtbl->Signal(s_d3d.cmd_queue, s_d3d.fence, current_fence);

    if (s_sf_flushing && sf_ring_flush_nowait()) {
        /* [sf-ring1802] A flush batch does not present, so frame_index stays and the old code
         * waited here for this very batch. Nothing the CPU writes before the next render_frame
         * needs it finished except the legacy VB (sf_ring_legacy_guard); the next render_frame
         * waits for it at its start before reusing the allocator and rings. */
        s_ring_inflight = current_fence;
        s_ring_skipped++;
        s_d3d.fence_values[s_d3d.frame_index] = current_fence + 1;
        return;
    }

    s_d3d.frame_index = (s_hd.on && s_t127_fg_owner) ? (s_d3d.frame_index + 1) % FRAME_COUNT   /* [saud-t127] game buffers only */
                                                    : s_d3d.swap_chain->lpVtbl->GetCurrentBackBufferIndex(s_d3d.swap_chain);

    if (s_d3d.fence->lpVtbl->GetCompletedValue(s_d3d.fence) < s_d3d.fence_values[s_d3d.frame_index]) {
        s_d3d.fence->lpVtbl->SetEventOnCompletion(
            s_d3d.fence, s_d3d.fence_values[s_d3d.frame_index], s_d3d.fence_event);
        /* This frame's allocator and rings are reset next: wait while the device is alive (see wait_for_gpu). */
        { double _t0 = perf_now();
          fence_wait_alive("move_to_next_frame", s_d3d.fence_values[s_d3d.frame_index]);
          { double _fd = perf_now() - _t0; s_pace_fence_wait_s += _fd; ft_fence_add(_fd); } }   /* [sf-pace1801] log-only; [sf-ft1810] */
    }

    s_d3d.fence_values[s_d3d.frame_index] = current_fence + 1;
}

/* ---------------------------------------------------------------------------
 * Render a frame (clear + present)
 * -----------------------------------------------------------------------*/

/* Write the mapped readback buffer (R8G8B8A8, row pitch = readback_pitch) out
 * as a 24-bit bottom-up BMP. Debug-only. */
/* Name prefix for the next readback dump: lets the same writer emit the
 * backbuffer and the screen-copy texture under different filenames. */
static const char* s_dump_name = NULL;

static void dump_backbuffer_bmp(void)
{
    if (!s_d3d.readback_buf) return;
    void* mapped = NULL;
    D3D12_RANGE rr = {0, (SIZE_T)s_d3d.readback_pitch * s_d3d.height};
    if (FAILED(s_d3d.readback_buf->lpVtbl->Map(s_d3d.readback_buf, 0, &rr, &mapped)) || !mapped)
        return;

    static int idx = 0;
    char path[512];
    const char* dir = getenv("CELLMARK_DUMP_DIR");   /* default: current dir */
    snprintf(path, sizeof(path), "%s%s%s_%03d.bmp",
             dir ? dir : "", dir ? "/" : "", s_dump_name ? s_dump_name : "frame", idx++);
    FILE* f = fopen(path, "wb");
    if (f) {
        u32 w = s_d3d.width, h = s_d3d.height;
        u32 padded = (w * 3 + 3) & ~3u;
        u32 imgsz  = padded * h;
        u32 filesz = 54 + imgsz;
        unsigned char hdr[54] = {0};
        hdr[0] = 'B'; hdr[1] = 'M';
        hdr[2]=filesz&0xFF; hdr[3]=(filesz>>8)&0xFF; hdr[4]=(filesz>>16)&0xFF; hdr[5]=(filesz>>24)&0xFF;
        hdr[10]=54; hdr[14]=40;
        hdr[18]=w&0xFF; hdr[19]=(w>>8)&0xFF; hdr[20]=(w>>16)&0xFF; hdr[21]=(w>>24)&0xFF;
        hdr[22]=h&0xFF; hdr[23]=(h>>8)&0xFF; hdr[24]=(h>>16)&0xFF; hdr[25]=(h>>24)&0xFF;
        hdr[26]=1; hdr[28]=24;
        hdr[34]=imgsz&0xFF; hdr[35]=(imgsz>>8)&0xFF; hdr[36]=(imgsz>>16)&0xFF; hdr[37]=(imgsz>>24)&0xFF;
        fwrite(hdr, 1, 54, f);
        unsigned char* row = (unsigned char*)malloc(padded);
        if (row) {
            memset(row, 0, padded);
            for (int y = (int)h - 1; y >= 0; y--) {   /* BMP is bottom-up */
                unsigned char* src = (unsigned char*)mapped + (u32)y * s_d3d.readback_pitch;
                for (u32 x = 0; x < w; x++) {
                    row[x*3+0] = src[x*4+2]; /* B */
                    row[x*3+1] = src[x*4+1]; /* G */
                    row[x*3+2] = src[x*4+0]; /* R */
                }
                fwrite(row, 1, padded, f);
            }
            free(row);
        }
        fclose(f);
        printf("[D3D12] dumped %s (%ux%u)\n", path, s_d3d.width, s_d3d.height);
    }
    D3D12_RANGE wr = {0, 0};
    s_d3d.readback_buf->lpVtbl->Unmap(s_d3d.readback_buf, 0, &wr);
}

/* ---------------------------------------------------------------------------
 * RSX frame capture ("rsxcap") -- a purpose-built GPU debugger. RSX_CAP=start
 * [:count[:stride]] snapshots whole frames to <RSX_CAP_DIR>/frame_NN/: a text
 * manifest of every op (in submission order, with full surface/shader/texture
 * state) plus a BMP of the backbuffer and every offscreen colour RT used that
 * frame. One frame, captured atomically -- no cross-frame guessing.
 * -----------------------------------------------------------------------*/

/* Shared 24-bit BMP writer for readbacks. R8G8B8A8_UNORM straight; the half/
 * float RT formats are |v|-tonemapped so signed/HDR data is visible. */
static void cap_write_bmp(const char* path, const void* mapped, u32 w, u32 h,
                          u32 pitch, u32 dxgi)
{
    FILE* f = fopen(path, "wb");
    if (!f) return;
    u32 rowb = (w * 3 + 3) & ~3u, datasz = rowb * h;
    u8 hdr[54] = {0};
    hdr[0] = 'B'; hdr[1] = 'M';
    *(u32*)(hdr+2) = 54 + datasz; *(u32*)(hdr+10) = 54; *(u32*)(hdr+14) = 40;
    *(int*)(hdr+18) = (int)w; *(int*)(hdr+22) = (int)h;
    *(u16*)(hdr+26) = 1; *(u16*)(hdr+28) = 24; *(u32*)(hdr+34) = datasz;
    fwrite(hdr, 1, 54, f);
    u8* line = (u8*)malloc(rowb);
    if (line) for (int y = (int)h - 1; y >= 0; y--) {   /* BMP is bottom-up */
        const u8* srow = (const u8*)mapped + (u64)y * pitch;
        memset(line, 0, rowb);
        for (u32 x = 0; x < w; x++) {
            float rv, gv, bv;
            if (dxgi == DXGI_FORMAT_R16G16B16A16_FLOAT) {
                const u16* hp = (const u16*)(srow + (u64)x * 8);
                float v[3];
                for (int c = 0; c < 3; c++) {
                    u16 hv = hp[c]; u32 s = (hv>>15)&1, e = (hv>>10)&0x1F, m = hv&0x3FF; float fv;
                    if (e == 0) fv = (float)m / 16777216.0f;
                    else { u32 fb = (s<<31)|((e-15+127)<<23)|(m<<13); memcpy(&fv,&fb,4); }
                    v[c] = fv;
                }
                rv = v[0]; gv = v[1]; bv = v[2];
            } else if (dxgi == DXGI_FORMAT_R32G32B32A32_FLOAT) {
                const float* fp = (const float*)(srow + (u64)x * 16);
                rv = fp[0]; gv = fp[1]; bv = fp[2];
            } else {
                const u8* p = srow + (u64)x * 4;
                rv = p[0]/255.0f; gv = p[1]/255.0f; bv = p[2]/255.0f;
            }
            float ar = rv<0?-rv:rv, ag = gv<0?-gv:gv, ab = bv<0?-bv:bv;
            if (ar>1) ar=1; if (ag>1) ag=1; if (ab>1) ab=1;
            line[x*3+0] = (u8)(ab*255.0f);
            line[x*3+1] = (u8)(ag*255.0f);
            line[x*3+2] = (u8)(ar*255.0f);
        }
        fwrite(line, 1, rowb, f);
    }
    free(line);
    fclose(f);
}

/* Copy one GPU resource into a fresh readback buffer and write it as a BMP.
 * Self-contained: waits, resets the frame command list, copies, executes,
 * waits, maps. `prior` is the resource's current tracked state (restored after
 * the copy so the caller's state tracking stays valid). */
static void cap_readback_write(ID3D12Resource* res, u32 w, u32 h, u32 dxgi,
                               D3D12_RESOURCE_STATES prior, u32 fi, const char* path)
{
    if (!res || !w || !h) return;
    u32 bpp = (dxgi == DXGI_FORMAT_R16G16B16A16_FLOAT) ? 8 :
              (dxgi == DXGI_FORMAT_R32G32B32A32_FLOAT) ? 16 : 4;
    u32 pitch = (w * bpp + 255) & ~255u;

    ID3D12Resource* rb = NULL;
    D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_READBACK;
    D3D12_RESOURCE_DESC rd = {0};
    rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    rd.Width = (u64)pitch * h; rd.Height = 1; rd.DepthOrArraySize = 1;
    rd.MipLevels = 1; rd.SampleDesc.Count = 1;
    rd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &rd,
            D3D12_RESOURCE_STATE_COPY_DEST, NULL,
            &IID_ID3D12Resource, (void**)&rb)) || !rb)
        return;

    wait_for_gpu();
    s_d3d.cmd_allocators[fi]->lpVtbl->Reset(s_d3d.cmd_allocators[fi]);
    s_d3d.cmd_list->lpVtbl->Reset(s_d3d.cmd_list, s_d3d.cmd_allocators[fi], NULL);

    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = res;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    if (prior != D3D12_RESOURCE_STATE_COPY_SOURCE) {
        b.Transition.StateBefore = prior;
        b.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    }

    D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
    dst.pResource = rb; dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    dst.PlacedFootprint.Footprint.Format = (DXGI_FORMAT)dxgi;
    dst.PlacedFootprint.Footprint.Width = w; dst.PlacedFootprint.Footprint.Height = h;
    dst.PlacedFootprint.Footprint.Depth = 1; dst.PlacedFootprint.Footprint.RowPitch = pitch;
    src.pResource = res; src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    src.SubresourceIndex = 0;
    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dst, 0, 0, 0, &src, NULL);
        /* TEXUP_DBG=1: texture uploads per second. A cache that misses every
         * draw re-uploads megabytes per frame, which is the kind of GPU work
         * that trips a 2-second TDR while looking like nothing in a draw count. */
        { static int td = -1; if (td < 0) td = getenv("TEXUP_DBG") ? 1 : 0;
          if (td) { static long long n = 0, bytes = 0; static clock_t t0 = 0;
              n++; bytes += (long long)pitch * h;
              const clock_t now = clock();
              if (!t0) t0 = now;
              if (now - t0 >= CLOCKS_PER_SEC) {
                  fprintf(stderr, "[TEXUP] %lld uploads/s, %.1f MB/s\n",
                          n, bytes / 1048576.0);
                  n = 0; bytes = 0; t0 = now; } } }

    if (prior != D3D12_RESOURCE_STATE_COPY_SOURCE) {
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
        b.Transition.StateAfter  = prior;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    }

    s_d3d.cmd_list->lpVtbl->Close(s_d3d.cmd_list);
    ID3D12CommandList* cl[] = { (ID3D12CommandList*)s_d3d.cmd_list };
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, cl);
    wait_for_gpu();

    void* mp = NULL; D3D12_RANGE rr = {0, (SIZE_T)pitch * h};
    if (SUCCEEDED(rb->lpVtbl->Map(rb, 0, &rr, &mp)) && mp) {
        cap_write_bmp(path, mp, w, h, pitch, dxgi);
        D3D12_RANGE wr = {0, 0};
        rb->lpVtbl->Unmap(rb, 0, &wr);
    }
    rb->lpVtbl->Release(rb);
}

/* [saud-capbatch] 2026-12-03 (diagnostic, RSX_CAP only): which batch of the captured frame this is. */
static u32 s_capb_batch = 0;
static int s_capb_flush = 0;
static void saud_capfp_write(FILE* mf, u32 slot);   /* [saud-capfp] defined after [saud-fpsnap] */
static void rsx_capture_frame(u32 fi, u32 ndraws, u32 capidx)
{
    char dir[300]; const char* base = getenv("RSX_CAP_DIR");
    if (!base || !*base) base = "rsxcap";
    CreateDirectoryA(base, NULL);
    snprintf(dir, sizeof dir, "%s/frame_%02u_b%u", base, capidx, s_capb_batch);
    CreateDirectoryA(dir, NULL);
    char path[512];

    /* Manifest: every op in submission order with full state. */
    snprintf(path, sizeof path, "%s/manifest.txt", dir);
    FILE* mf = fopen(path, "w");
    if (mf) {
        fprintf(mf, "frame_count=%llu draws=%u backbuffer=%ux%u batch=%u flush=%d\n",
                (unsigned long long)s_d3d.frame_count, ndraws, s_d3d.width, s_d3d.height,
                s_capb_batch, s_capb_flush);
        for (int i = 0; i < MAX_OFF_RTS; i++)
            if (s_d3d.off_rt[i].res && s_d3d.off_rt[i].used)
                fprintf(mf, "offrt[%d] off=0x%08X %ux%u dxgi=%u\n", i, s_d3d.off_rt[i].off,
                        s_d3d.off_rt[i].w, s_d3d.off_rt[i].h, s_d3d.off_rt[i].dxgi);
        fprintf(mf, "--- ops ---\n");
        for (u32 d = 0; d < ndraws && d < MAX_DRAWS; d++) {
            const D3D12DrawRecord* r = &s_d3d.draws[d];
            if (r->is_clear)
                fprintf(mf, "op%03u CLEAR rt=0x%08X mrt=0x%X/0x%X/0x%X cc=(%.3f,%.3f,%.3f,%.3f) mask=0x%X z=%.6f s=%u zeta=0x%X hz=%d nc=%d\n",   /* [saud-capclr] */
                        d, r->rt_off, r->rt_mrt[0], r->rt_mrt[1], r->rt_mrt[2],
                        r->cc[0], r->cc[1], r->cc[2], r->cc[3],
                        r->clear_mask, r->clear_z, (unsigned)r->clear_s, r->zeta_off, r->has_zeta, r->no_color);
            else {
                fprintf(mf, "op%03u DRAW  rt=0x%08X mrt=0x%X/0x%X/0x%X vp=%u,%u,%ux%u fp=0x%08X vs=%d "
                            "n=%u cmask=%X blend=%d bk=0x%X t0=0x%08X t1=0x%08X t2=0x%08X t3=0x%08X zs=0x%X a=0x%X z=0x%X hz=%d nc=%d\n",
                        d, r->rt_off, r->rt_mrt[0], r->rt_mrt[1], r->rt_mrt[2],
                        r->vp_x, r->vp_y, r->vp_w, r->vp_h,
                        r->fp_addr, r->vs_idx, r->vertex_count, r->cmask, r->blend, r->blend_key,
                        r->tex[0].raw, r->tex[1].raw, r->tex[2].raw, r->tex[3].raw, (unsigned)r->zs_key, (unsigned)r->alpha_ctl, r->zeta_off, r->has_zeta, r->no_color);
                fprintf(mf, "      zs64=0x%016llX\n", (unsigned long long)r->zs_key);   /* [saud-capclr] */
                for (int u = 0; u < 4; u++)
                    if (r->tex[u].set)
                        fprintf(mf, "      t%d off=0x%08X fmt=0x%02X (%s%s) %ux%u remap=0x%04X\n", u,
                                r->tex[u].off, r->tex[u].fmt,
                                (r->tex[u].fmt & 0x20) ? "LN" : "SZ",
                                (r->tex[u].fmt & 0x40) ? ",NR" : "",
                                r->tex[u].w, r->tex[u].h, r->tex[u].ctrl1 & 0xFFFF);
            }
        }
        /* Per-draw VP constant banks for the first few offscreen-RT geometry
         * draws: c[0..3] is the projection row-major for most CG VPs; also scan
         * for the largest non-zero slot so a mis-placed MVP is obvious. Records
         * live at slot==draw-index; parity is post-^1 here (capture is after the
         * frame's vp_parity flip), so read the other half. */
        if (s_d3d.vp_cb_mapped) {
            u32 par = (u32)(s_d3d.vp_parity ^ 1);
            fprintf(mf, "--- vp constants (first offscreen geometry draws) ---\n");
            int shown = 0;
            for (u32 d = 0; d < ndraws && d < MAX_DRAWS && shown < 4; d++) {
                const D3D12DrawRecord* r = &s_d3d.draws[d];
                if (r->is_clear || !r->rt_off) continue;
                const float* c = (const float*)((const char*)s_d3d.vp_cb_mapped
                    + ((u64)par * MAX_DRAWS + d) * VP_CB_STRIDE);
                int last_nz = -1; float maxabs = 0.0f;
                for (int i = 0; i < RSX_MAX_VERTEX_CONSTANTS * 4; i++) {
                    float a = c[i] < 0 ? -c[i] : c[i];
                    if (a > 1e-9f) last_nz = i;
                    if (a > maxabs) maxabs = a;
                }
                fprintf(mf, "op%03u vs=%d lastNZslot=%d maxabs=%.3f\n",
                        d, r->vs_idx, last_nz / 4, maxabs);
                if (shown == 0) {   /* full non-zero slot dump for the 1st draw */
                    for (int s = 0; s <= last_nz / 4; s++) {
                        const float* v = c + s * 4;
                        if ((v[0]||v[1]||v[2]||v[3]))
                            fprintf(mf, "   c[%3d] = %9.4f %9.4f %9.4f %9.4f\n",
                                    s, v[0], v[1], v[2], v[3]);
                    }
                }
                shown++;
            }
        }
        /* [saud-capbatch] the small passes (<= 256 vertices: full-screen quads, display passes), first draw of
         * each (vs, fp, target) combination: raster state, every non-zero constant, the first vertices' inputs. */
        if (s_d3d.vp_cb_mapped && s_d3d.vp_vb_mapped) {
            u32 par = (u32)(s_d3d.vp_parity ^ 1);
            fprintf(mf, "--- small passes (first draw of each vs/fp/target) ---\n");
            u32 seen[96][3]; int ns = 0;
            for (u32 d = 0; d < ndraws && d < MAX_DRAWS && ns < 96; d++) {
                const D3D12DrawRecord* r = &s_d3d.draws[d];
                if (r->is_clear || !r->is_vp || r->vertex_count > 256) continue;
                int f = 0;
                for (int q = 0; q < ns; q++)
                    if (seen[q][0] == (u32)r->vs_idx && seen[q][1] == r->fp_addr && seen[q][2] == r->rt_off) f = 1;
                if (f) continue;
                seen[ns][0] = (u32)r->vs_idx; seen[ns][1] = r->fp_addr; seen[ns][2] = r->rt_off; ns++;
                fprintf(mf, "op%03u vs=%d fp=0x%08X rt=0x%08X n=%u topo=%u indexed=%d ix=%u+%u cull=0x%X vp=%u,%u,%ux%u "
                            "sc=%u,%u,%ux%u winofs=0x%X shwin=0x%X clip=%g..%g texcc2d=0x%X rtwh=%ux%u fmt=0x%X\n",
                        d, r->vs_idx, r->fp_addr, r->rt_off, r->vertex_count, r->topology, r->indexed,
                        r->ib_first, r->index_count, r->cull, r->vp_x, r->vp_y, r->vp_w, r->vp_h,
                        r->sc_x, r->sc_y, r->sc_w, r->sc_h, r->winofs, r->shwin, r->cmin, r->cmax, r->texcc2d,
                        r->rt_w, r->rt_h, r->rt_fmt);
                const float* c = (const float*)((const char*)s_d3d.vp_cb_mapped
                    + ((u64)par * MAX_DRAWS + r->cb_slot) * VP_CB_STRIDE);
                for (int sl = 0; sl < RSX_MAX_VERTEX_CONSTANTS; sl++) {
                    const float* v = c + sl * 4;
                    if (v[0] || v[1] || v[2] || v[3])
                        fprintf(mf, "   c[%3d] = %11.5f %11.5f %11.5f %11.5f\n", sl, v[0], v[1], v[2], v[3]);
                }
                const float* vx = (const float*)((const char*)s_d3d.vp_vb_mapped
                    + (u64)par * MAX_VERTICES * 256u + r->vb_byte_offset);
                u32 nv = r->vertex_count < 8 ? r->vertex_count : 8;
                for (u32 k = 0; k < nv; k++)
                    for (int a = 0; a < 16; a++) {
                        const float* v = vx + k * 64 + a * 4;
                        if (v[0] == 0 && v[1] == 0 && v[2] == 0 && v[3] == 1) continue;
                        fprintf(mf, "   v%u.a%-2d = %11.5f %11.5f %11.5f %11.5f\n", k, a, v[0], v[1], v[2], v[3]);
                    }
                saud_capfp_write(mf, d);   /* [saud-capfp] */
            }
        }
        fclose(mf);
    }

    /* Backbuffer (in PRESENT state at capture time) + every used offscreen RT. */
    snprintf(path, sizeof path, "%s/backbuffer.bmp", dir);
    cap_readback_write(s_d3d.render_targets[fi], s_d3d.width, s_d3d.height,
                       DXGI_FORMAT_R8G8B8A8_UNORM, D3D12_RESOURCE_STATE_PRESENT, fi, path);
    for (int i = 0; i < MAX_OFF_RTS; i++) {
        OffRT* r = &s_d3d.off_rt[i];
        if (!r->res || !r->used) continue;
        snprintf(path, sizeof path, "%s/rt_%08X_%ux%u.bmp", dir, r->off, r->w, r->h);   /* [saud-opcap] size in the name */
        cap_readback_write(r->res, r->w, r->h, r->dxgi, r->st, fi, path);
    }
    for (int k = 0; k < s_ocr_n; k++)   /* [saud-opcap-rt] */
        if (s_ocr_res[k]) {
            snprintf(path, sizeof path, "%s/opcap_rt_%02d_op%04d_%ux%u.bmp", dir, k, s_ocr_op[k], s_ocr_w[k], s_ocr_h[k]);
            cap_readback_write(s_ocr_res[k], s_ocr_w[k], s_ocr_h[k], s_ocr_fmt[k], D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, fi, path);
        }
    for (int k = 0; k < 2; k++)   /* [saud-opcap] */
        if (s_oc_have[k] && s_oc_res[k]) {
            snprintf(path, sizeof path, "%s/opcap_%s_op%03d.bmp", dir, k ? "post" : "pre", s_oc_op);
            cap_readback_write(s_oc_res[k], s_d3d.width * RS(), s_d3d.height * RS(), DXGI_FORMAT_R8G8B8A8_UNORM,
                               D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, fi, path);
        }
    printf("[RSXCAP] frame %llu -> %s (%u ops)\n",
           (unsigned long long)s_d3d.frame_count, dir, ndraws);
}

/* Decompile the captured RSX vertex program to HLSL and build the VP PSO
 * (decompiled VS + atlas alpha-test PS). One-shot per program. */
static void compile_vp(void)
{
    extern int rsx_vp_decompile(const uint8_t*, u32, char*, u32);
    const rsx_state* st = s_d3d.current_rsx_state;
    if (!st || st->vp_ucode_bytes < 16 || !s_d3d.vp_root_sig) return;

    static char hlsl[64 * 1024];
    int ni = rsx_vp_decompile(st->vp_ucode, st->vp_ucode_bytes, hlsl, sizeof hlsl);
    /* Does this VP read vp_c[0..3]? Gates the garbage-projection fallback:
     * programs keeping their MVP elsewhere (gcm/cube: c[256..259]) must not
     * have c[0..3] stomped nor the viewport z-lane overridden. */
    s_d3d.vp_uses_c03 = (strstr(hlsl, "vp_c[0]") || strstr(hlsl, "vp_c[1]") ||
                         strstr(hlsl, "vp_c[2]") || strstr(hlsl, "vp_c[3]")) ? 1 : 0;
    if (ni <= 0) { printf("[VP] decompile failed (%d)\n", ni); s_d3d.vp_compiled_bytes = st->vp_ucode_bytes; return; }
    if (getenv("VP_DUMP")) {
        FILE* vf = fopen("vp_dump.hlsl", "w");
        if (vf) { fwrite(hlsl, 1, strlen(hlsl), vf); fclose(vf);
                  printf("[VP] dumped vp_dump.hlsl (%d instrs)\n", ni); }
        printf("[VPRAW] first 3 instrs (%u ucode bytes):\n", st->vp_ucode_bytes);
        for (u32 _q = 0; _q < 48 && _q < st->vp_ucode_bytes; _q += 16)
            printf("[VPRAW]  d0=%02X%02X%02X%02X d1=%02X%02X%02X%02X d2=%02X%02X%02X%02X d3=%02X%02X%02X%02X\n",
                st->vp_ucode[_q+0],st->vp_ucode[_q+1],st->vp_ucode[_q+2],st->vp_ucode[_q+3],
                st->vp_ucode[_q+4],st->vp_ucode[_q+5],st->vp_ucode[_q+6],st->vp_ucode[_q+7],
                st->vp_ucode[_q+8],st->vp_ucode[_q+9],st->vp_ucode[_q+10],st->vp_ucode[_q+11],
                st->vp_ucode[_q+12],st->vp_ucode[_q+13],st->vp_ucode[_q+14],st->vp_ucode[_q+15]);
    }

    /* Pixel shader mirrors dbgfont's FP: sample the atlas coverage at TEXCOORD0
     * (VP output o[7]), alpha-test at 0.5, output the vertex color (o[1]). */
    static const char ps[] =
        "Texture2D tex : register(t0); SamplerState smp : register(s0);\n"
        "struct PSIn{ float4 pos:SV_Position; float4 col0:COLOR0; float4 col1:COLOR1; float4 fog:FOG;\n"
        "  float4 t0:TEXCOORD0; float4 t1:TEXCOORD1; float4 t2:TEXCOORD2; float4 t3:TEXCOORD3;\n"
        "  float4 t4:TEXCOORD4; float4 t5:TEXCOORD5; float4 t6:TEXCOORD6; float4 t7:TEXCOORD7; };\n"
        "float4 main(PSIn i):SV_TARGET{ float cov = tex.Sample(smp, i.t0.xy).r;\n"
        "  if (cov <= 0.5) discard; return float4(i.col0.rgb, 1); }\n";

    ID3DBlob *vb=NULL,*pb=NULL,*e=NULL;
    HRESULT hr = D3DCompile(hlsl, strlen(hlsl), "vp", NULL, NULL, "main", "vs_5_0", 0, 0, &vb, &e);
    if (FAILED(hr)) { printf("[VP] VS compile FAIL: %s\n", e?(const char*)e->lpVtbl->GetBufferPointer(e):"?"); if(e)e->lpVtbl->Release(e); s_d3d.vp_compiled_bytes=st->vp_ucode_bytes; return; }
    hr = D3DCompile(ps, sizeof(ps)-1, "vpps", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &e);
    if (FAILED(hr)) { printf("[VP] PS compile FAIL: %s\n", e?(const char*)e->lpVtbl->GetBufferPointer(e):"?"); if(e)e->lpVtbl->Release(e); if(vb)vb->lpVtbl->Release(vb); s_d3d.vp_compiled_bytes=st->vp_ucode_bytes; return; }

    /* The decompiled VS declares inputs a0:ATTR0 .. a15:ATTR15 and the HLSL
     * compiler keeps whichever the program body reads. D3D12 requires EVERY VS
     * input to have a matching input-layout element (by semantic name+index),
     * so declare all 16 ATTR slots. (The old single "POSITION" element matched
     * NO VS input once the decompiler switched to ATTR semantics -> PSO failed
     * with E_INVALIDARG for every VP, blanking cellmark's text and vkcube.)
     * The VP path uploads only attrib0 to vp_vb (one float4/vertex), so every
     * slot reads that same float4 at offset 0; attributes other than position
     * therefore alias attrib0 for now (colours/uv wrong until the VP path
     * uploads multiple attributes), but geometry is correct and the PSO is
     * valid. */
    D3D12_INPUT_ELEMENT_DESC il[16];
    for (int _e = 0; _e < 16; _e++) {
        il[_e].SemanticName = "ATTR";
        il[_e].SemanticIndex = _e;
        il[_e].Format = DXGI_FORMAT_R32G32B32A32_FLOAT;
        il[_e].InputSlot = 0;
        /* 256-byte generic VP vertex: every ATTRi is a float4 slot at i*16
         * (read_vp_vertex converts each enabled RSX attrib by type; disabled
         * slots hold (0,0,0,1)). Covers tiny3d (a0/a3/a8), SDK gcm samples
         * (a0/a1/a2), dbgfont -- no aliasing. */
        il[_e].AlignedByteOffset = (UINT)(_e * 16);
        if (saud_vtxpack_on()) { il[_e].InputSlot = (UINT)_e; il[_e].AlignedByteOffset = 0; }   /* [saud-vtxpack] */
        il[_e].InputSlotClass = D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA;
        il[_e].InstanceDataStepRate = 0;
    }
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
    pd.pRootSignature = s_d3d.vp_root_sig;
    pd.VS.pShaderBytecode = vb->lpVtbl->GetBufferPointer(vb); pd.VS.BytecodeLength = vb->lpVtbl->GetBufferSize(vb);
    pd.PS.pShaderBytecode = pb->lpVtbl->GetBufferPointer(pb); pd.PS.BytecodeLength = pb->lpVtbl->GetBufferSize(pb);
    pd.InputLayout.pInputElementDescs = il; pd.InputLayout.NumElements = 16;
    pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = UINT_MAX;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = 1; pd.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
    pd.DSVFormat = DXGI_FORMAT_D24_UNORM_S8_UINT;
    /* Depth test ON (LESS_EQUAL, matching the guest's rsxtiny_DepthTestFunc 515 /
     * CELL_GCM_LEQUAL). Without it the cube's faces drew in submission order and
     * back faces overwrote the front -> you saw through the near face to the
     * darker interior. The depth buffer is bound + cleared to 1.0 each frame. */
    pd.DepthStencilState.DepthEnable = TRUE;
    pd.DepthStencilState.DepthWriteMask = D3D12_DEPTH_WRITE_MASK_ALL;
    pd.DepthStencilState.DepthFunc = D3D12_COMPARISON_FUNC_LESS_EQUAL;
    pd.DepthStencilState.StencilEnable = FALSE;
    pd.SampleDesc.Count = 1;
    hr = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(s_d3d.device, &pd, &IID_ID3D12PipelineState, (void**)&s_d3d.pipeline_state_vp);

    /* Second PSO: same VS but a COLOUR-only PS (no texture sample, no alpha
     * discard) for untextured 3D geometry (vkcube's cube). The atlas PS above
     * samples a texture and discards where coverage<=0.5, which blanks any draw
     * with no atlas bound. */
    {
        static const char ps_col[] =
            "struct PSIn{ float4 pos:SV_Position; float4 col0:COLOR0; float4 col1:COLOR1; float4 fog:FOG;\n"
            "  float4 t0:TEXCOORD0; float4 t1:TEXCOORD1; float4 t2:TEXCOORD2; float4 t3:TEXCOORD3;\n"
            "  float4 t4:TEXCOORD4; float4 t5:TEXCOORD5; float4 t6:TEXCOORD6; float4 t7:TEXCOORD7; };\n"
            "float4 main(PSIn i):SV_TARGET{ return float4(i.col0.rgb, 1); }\n";
        ID3DBlob *pcb=NULL,*ec=NULL;
        if (SUCCEEDED(D3DCompile(ps_col, sizeof(ps_col)-1, "vppsc", NULL, NULL,
                                 "main", "ps_5_0", 0, 0, &pcb, &ec)) && pcb) {
            pd.PS.pShaderBytecode = pcb->lpVtbl->GetBufferPointer(pcb);
            pd.PS.BytecodeLength  = pcb->lpVtbl->GetBufferSize(pcb);
            HRESULT hr2 = s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
                s_d3d.device, &pd, &IID_ID3D12PipelineState,
                (void**)&s_d3d.pipeline_state_vp_color);
            printf(SUCCEEDED(hr2) ? "[VP] colour pipeline ready\n"
                                  : "[VP] colour PSO FAIL (0x%08lX)\n", hr2);
            pcb->lpVtbl->Release(pcb);
        }
        if (ec) ec->lpVtbl->Release(ec);
    }
    /* Keep the VS bytecode for guest-FP PSO builds (vp_get_fp_pso); bump the
     * generation so cached FP PSOs built against the old VS are rebuilt. */
    if (s_d3d.vp_vs_blob) s_d3d.vp_vs_blob->lpVtbl->Release(s_d3d.vp_vs_blob);
    s_d3d.vp_vs_blob = vb;
    s_d3d.vp_gen++;
    pb->lpVtbl->Release(pb);
    s_d3d.vp_compiled_bytes = st->vp_ucode_bytes;
    if (SUCCEEDED(hr)) { s_d3d.vp_ready = 1; printf("[VP] pipeline ready (%d instrs)\n", ni); }
    else {
        printf("[VP] PSO creation FAIL (0x%08lX)\n", hr);
        /* Drain the debug layer's message queue to get the EXACT validation
         * reason (E_INVALIDARG is otherwise opaque). One-shot. */
        ID3D12InfoQueue* iq = NULL;
        if (SUCCEEDED(s_d3d.device->lpVtbl->QueryInterface(
                s_d3d.device, &IID_ID3D12InfoQueue, (void**)&iq)) && iq) {
            UINT64 n = iq->lpVtbl->GetNumStoredMessages(iq);
            for (UINT64 mi = 0; mi < n; mi++) {
                SIZE_T len = 0;
                iq->lpVtbl->GetMessage(iq, mi, NULL, &len);
                D3D12_MESSAGE* m = (D3D12_MESSAGE*)malloc(len);
                if (m && SUCCEEDED(iq->lpVtbl->GetMessage(iq, mi, m, &len)))
                    printf("[VP][DBG] %s\n", m->pDescription);
                free(m);
            }
            iq->lpVtbl->Release(iq);
        }
    }
}

/* Build (or fetch) a PSO pairing the current decompiled VS with the guest's
 * FRAGMENT program at fp_addr: read the FP ucode from guest memory, decompile
 * to HLSL (rsx_fp_decompiler), compile, and cache. This replaces the two
 * hardcoded pixel shaders for draws whose FP we can translate -- e.g.
 * gcm/cube's plasma FP `c = tex2D(t0, uv).x; out = (c, 0, c, 1)`. */
#include "rsx_fp_decompiler.h"

/* [saud-fpsnap] 2026-12-03 (SAUD runtime layer, generic): fragment program bytes as they were at draw time.
 *
 * A batch is recorded while the guest's command stream is processed and EXECUTED later (at the end of the frame),
 * and the pipeline for each draw was built from the fragment program bytes read from guest memory at EXECUTE time.
 * A title that writes its fragment programs into a ring in main memory (inFamous NPUA80480: fp 0x00BBF382..
 * 0x00BCE502 in one frame, other addresses the next) may already have written later programs over that memory by
 * then -- the guest only waits for the RSX to pass the draw, and this backend reports that at record time. The draw
 * then runs a program that is not its own. Now the bytes are copied when the draw is recorded (deduplicated per
 * batch) and the pipeline lookup and the decompiler read the copy. Constants were already captured at record time
 * (vp_record_cb). SAUD_FP_SNAP_OFF=1 = old behaviour; the record-vs-execute comparison is logged either way. */
#define SAUD_FS_ARENA   (8u << 20)
#define SAUD_FS_HT      8192u
#define SAUD_FS_PAD     32u
static u8  s_fs_arena[SAUD_FS_ARENA];
static u32 s_fs_used = 0, s_fs_gen = 0, s_fs_last = 0xFFFFFFFFu;
static u32 s_fs_ht_hash[SAUD_FS_HT], s_fs_ht_off[SAUD_FS_HT], s_fs_ht_len[SAUD_FS_HT], s_fs_ht_gen[SAUD_FS_HT];
static u32 s_fs_off[MAX_DRAWS], s_fs_len[MAX_DRAWS];   /* per record; len 0 = no copy */
static const u8* s_fs_src = NULL;                       /* set around vp_get_fp_pso for one draw */
static unsigned long long s_fs_rec = 0, s_fs_cmp = 0, s_fs_changed = 0, s_fs_used_n = 0, s_fs_full = 0, s_fs_batches = 0;
static int saud_fpsnap_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_FP_SNAP_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-fpsnap] fragment program bytes copied at draw-record time: %s%c",
                v ? "ON" : "OFF (SAUD_FP_SNAP_OFF=1, compiled from guest memory at execute time)", 10);
    }
    return v;
}
/* Start of one record's copy. A slot that does not grow means a new batch: the arena starts over. */
/* [saud-vtxopt] T-120: draw-record path speed-ups (MAIN-memory fetch plan, staged template, fpsnap repeat).
 * SAUD_VTXOPT_OFF=1 = old path. */
static int saud_vtxopt_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_VTXOPT_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-vtxopt] MAIN-memory vertex fetch plan + staged template + fragment-program copy reuse: %s%c",
                v ? "ON" : "OFF (SAUD_VTXOPT_OFF=1)", 10);
    }
    return v;
}
static const u8* s_fs_last_src = NULL;   /* [saud-vtxopt] the previous record's program and its copy */
static u32 s_fs_last_gen = 0xFFFFFFFFu, s_fs_last_off = 0, s_fs_last_n = 0;
static unsigned long long s_fs_fast = 0;
static void saud_fpsnap_clear(u32 slot)
{
    if (slot >= MAX_DRAWS) return;
    if (slot <= s_fs_last || s_fs_last == 0xFFFFFFFFu) {
        s_fs_used = 0; s_fs_gen++; s_fs_batches++;
        if ((s_fs_batches & 511u) == 0)
            fprintf(stderr, "[saud-fpsnap] batches=%llu records=%llu compared=%llu changed-before-execute=%llu "
                            "compiled-from-copy=%llu arena-full=%llu%c",
                    s_fs_batches, s_fs_rec, s_fs_cmp, s_fs_changed, s_fs_used_n, s_fs_full, 10);
    }
    s_fs_last = slot;
    s_fs_len[slot] = 0;
}
static void saud_fpsnap_record(u32 slot, const u8* src)
{
    if (slot >= MAX_DRAWS || !src) return;
    u32 n = rsx_fp_program_size(src, 4096);
    n = (n == 0 || n + SAUD_FS_PAD > 4096u) ? 4096u : n + SAUD_FS_PAD;
    /* [saud-vtxopt] same program as the previous record of this batch, byte for byte: reuse its copy */
    if (saud_vtxopt_on() && s_fs_last_gen == s_fs_gen && src == s_fs_last_src && n == s_fs_last_n &&
        memcmp(s_fs_arena + s_fs_last_off, src, n) == 0) {
        s_fs_off[slot] = s_fs_last_off; s_fs_len[slot] = n; s_fs_rec++; s_fs_fast++;
        return;
    }
    u32 h = 2166136261u;
    for (u32 i = 0; i < n; i++) { h ^= src[i]; h *= 16777619u; }
    u32 b = (h ^ (n * 0x9E3779B1u)) & (SAUD_FS_HT - 1u);
    for (u32 k = 0; k < 32u; k++, b = (b + 1u) & (SAUD_FS_HT - 1u)) {
        if (s_fs_ht_gen[b] != s_fs_gen) {   /* free slot of this batch: add the copy */
            if (s_fs_used + n + 4096u > SAUD_FS_ARENA) { s_fs_full++; return; }   /* readers may look 4096 bytes ahead */
            memcpy(s_fs_arena + s_fs_used, src, n);
            s_fs_ht_gen[b] = s_fs_gen; s_fs_ht_hash[b] = h; s_fs_ht_len[b] = n; s_fs_ht_off[b] = s_fs_used;
            s_fs_used += n;
            break;
        }
        if (s_fs_ht_hash[b] == h && s_fs_ht_len[b] == n &&
            memcmp(s_fs_arena + s_fs_ht_off[b], src, n) == 0) break;   /* same bytes already copied */
    }
    if (s_fs_ht_gen[b] != s_fs_gen || s_fs_ht_hash[b] != h) { s_fs_full++; return; }
    s_fs_off[slot] = s_fs_ht_off[b]; s_fs_len[slot] = n;
    s_fs_rec++;
    s_fs_last_src = src; s_fs_last_gen = s_fs_gen; s_fs_last_off = s_fs_ht_off[b]; s_fs_last_n = n;   /* [saud-vtxopt] */
}
/* [saud-capfp] 2026-12-03 (diagnostic, RSX_CAP only): the record-time fragment program bytes of one record, as
 * big-endian 32-bit words, 4 per line (one RSX fragment instruction or one inline constant per line). */
static void saud_capfp_write(FILE* mf, u32 slot)
{
    if (!mf || slot >= MAX_DRAWS || !s_fs_len[slot]) return;
    const u8* p = s_fs_arena + s_fs_off[slot];
    u32 n = rsx_fp_program_size(p, 4096);
    if (n == 0 || n > s_fs_len[slot]) n = s_fs_len[slot];
    fprintf(mf, "   fpbytes=%u\n", n);
    for (u32 i = 0; i + 16 <= n; i += 16)
        fprintf(mf, "   fp[%04u] = %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X\n", i / 16,
                p[i], p[i + 1], p[i + 2], p[i + 3], p[i + 4], p[i + 5], p[i + 6], p[i + 7],
                p[i + 8], p[i + 9], p[i + 10], p[i + 11], p[i + 12], p[i + 13], p[i + 14], p[i + 15]);
}
/* Before vp_get_fp_pso for record idx. cmp = 1 (once per record): compare the copy with guest memory now. */
static void saud_fpsnap_begin(u32 idx, const D3D12DrawRecord* dr, int cmp)
{
    s_fs_src = NULL;
    if (idx >= MAX_DRAWS || !dr || !dr->fp_addr || !s_fs_len[idx]) return;
    const int on = saud_fpsnap_on();
    const u8* snap = s_fs_arena + s_fs_off[idx];
    if (cmp) {
        extern uint8_t* vm_base;
        extern u32 cellGcmResolveLocated(int local, u32 offset);
        const u32 off = cellGcmResolveLocated((dr->fp_addr & 0x3u) == 1, dr->fp_addr & ~0x3u);
        if (vm_base && off != 0xFFFFFFFFu) {
            s_fs_cmp++;
            const u32 pn = rsx_fp_program_size(snap, 4096);
            const u32 cn = (pn && pn <= s_fs_len[idx]) ? pn : s_fs_len[idx];
            if (memcmp(vm_base + off, snap, cn) != 0) {
                s_fs_changed++;
                if (s_fs_changed <= 16)
                    fprintf(stderr, "[saud-fpsnap] #%llu op%u rt=0x%X fp=0x%X: the program bytes changed between "
                                    "record and execute (%u bytes compared) -> %s%c",
                            s_fs_changed, idx, dr->rt_off, dr->fp_addr, cn,
                            on ? "compiled from the record-time copy" : "compiled from guest memory (switch off)", 10);
            }
        }
    }
    if (on) { s_fs_src = snap; if (cmp) s_fs_used_n++; }
}

/* Hash + compile the CURRENT rsx_state vertex program into the VS cache;
 * returns the cache slot (or -1). Called at draw-record time so each draw
 * carries the VP that was loaded when it was submitted. */
static u32 vp_hash_ucode(const u8* p, u32 n)
{
    u32 h = 2166136261u;
    for (u32 i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h ? h : 1u;
}

/* SET_TRANSFORM_BRANCH_BITS (0x1FF8) for this program: the decompiler bakes
 * every BRB/CLB outcome into the HLSL (rsx_vp_decompiler.c s_vp_branch_bits),
 * so the bits the program tests are part of its identity. Only tested bits
 * count; a program with no BRB/CLB, or bits 0, keeps exactly the old key.
 * VP_BRANCH_BITS_OFF=1 restores the old behaviour (bits always 0). */
static u32 vp_branch_key_bits(const rsx_state* st, const u8* vuc, u32 vlen)
{
    extern u32 rsx_vp_branch_bits_mask(const u8*, u32);
    static int off = -1;
    if (off < 0) off = getenv("VP_BRANCH_BITS_OFF") ? 1 : 0;
    if (off || !st) return 0;
    return st->transform_branch_bits & rsx_vp_branch_bits_mask(vuc, vlen);
}

/* ---- [sf-vslin] straight-line rewrite of the decompiled vertex program (SF_VSLIN_OFF=1 = old behaviour).
 * The decompiler emits every guest VP as a program-counter dispatch loop:
 *   [loop] for (int _it = 0; _it < 16384 && _pc >= 0; _it++) { if (_pc == A) { BODY_A _pc = <t>; } if (_pc == B) {...} }
 * With the branch bits baked in, every _pc assignment of this title's programs is a constant ("_pc = 40;" or
 * "_pc = true ? 48 : 40;"), so the blocks that run, and their order, are fixed: block 0, then its target, ... until -1.
 * FXC spends 0.3-2.2 s per program on the loop (measured offline on the 29 cached programs: 16.5 s -> 4.6 s for the
 * 19 that qualify, bytecode 30-70 % smaller, 0 compile failures). This rewrite emits exactly that sequence of block
 * bodies, without the loop and the _pc assignments. It changes nothing and returns 0 unless ALL of these hold:
 * no call/return (_cs[_csp]), every block ends in exactly one constant assignment and has no other _pc use, every
 * target exists, no block is reached twice, and the result fits the buffer. */
static int sf_vslin_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_VSLIN_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 fprintf(stderr, "[sf-vslin] straight-line VS rewrite %s%c", v ? "ON" : "OFF (SF_VSLIN_OFF=1)", 10); }
    return v;
}
static const char* vl_brace(const char* s, const char* end)   /* *s == '{' -> matching '}' or NULL */
{
    int d = 0;
    for (; s < end; s++) { if (*s == '{') d++; else if (*s == '}') { if (--d == 0) return s; } }
    return NULL;
}
static int vl_target(const char* a, const char* end, int* tgt)   /* a -> text after "_pc = " */
{
    char* q; long v;
    if (!strncmp(a, "true ? ", 7) || !strncmp(a, "false ? ", 8)) {
        const int t = (a[0] == 't'); a += t ? 7 : 8;
        long x = strtol(a, &q, 10); if (q == a || strncmp(q, " : ", 3)) return 0; a = q + 3;
        long y = strtol(a, &q, 10); if (q == a) return 0; v = t ? x : y;
    } else { v = strtol(a, &q, 10); if (q == a) return 0; }
    if (*q != ';') return 0;
    for (q++; q < end; q++) if (*q != ' ' && *q != '\n' && *q != '\r' && *q != '\t') return 0;   /* nothing after it */
    *tgt = (int)v; return 1;
}
static int sf_vslin(char* hlsl, size_t cap)
{
    static const char hdr[] = "[loop] for (int _it = 0; _it < 16384 && _pc >= 0; _it++) {";
    static int n_ok = 0, n_no = 0;
    if (!sf_vslin_on()) return 0;
    char* h = strstr(hlsl, hdr);
    if (!h || strstr(hlsl, "_cs[_csp]")) { n_no++; return 0; }
    const char* lo = h + sizeof hdr - 2; const size_t len = strlen(hlsl); const char* end = hlsl + len;
    const char* hi = vl_brace(lo, end); if (!hi) { n_no++; return 0; }
    enum { MAXB = 512 };
    static int num[MAXB], tgt[MAXB]; static const char* bs[MAXB]; static const char* be[MAXB];
    int nb = 0; const char* p = lo + 1;
    for (;;) {
        while (p < hi && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (p >= hi) break;
        if (strncmp(p, "if (_pc == ", 11) || nb >= MAXB) { n_no++; return 0; }
        char* q; long b = strtol(p + 11, &q, 10); if (strncmp(q, ") {", 3)) { n_no++; return 0; }
        const char* ob = q + 2; const char* cb = vl_brace(ob, hi + 1); if (!cb) { n_no++; return 0; }
        const char* a = NULL; int uses = 0;                     /* the single "_pc" use must be the last statement */
        for (const char* s = ob; (s = strstr(s, "_pc")) && s < cb; s += 3) { uses++; a = s; }
        if (uses != 1 || strncmp(a, "_pc = ", 6) || !vl_target(a + 6, cb, &tgt[nb])) { n_no++; return 0; }
        num[nb] = (int)b; bs[nb] = ob + 1; be[nb] = a; nb++; p = cb + 1;
    }
    static char out[262144]; size_t o = 0; static unsigned char seen[MAXB];
    memset(seen, 0, sizeof seen);
#define VL_PUT(ptr, n) do { size_t _n = (size_t)(n); if (o + _n + 1 >= sizeof out) { n_no++; return 0; } memcpy(out + o, (ptr), _n); o += _n; } while (0)
    VL_PUT(hlsl, h - hlsl);
    { static const char open[] = "{ /* [sf-vslin] straight-line */\n"; VL_PUT(open, sizeof open - 1); }
    int pc = 0, steps = 0;
    while (pc >= 0) {
        int k = -1; for (int i = 0; i < nb; i++) if (num[i] == pc) { k = i; break; }
        if (k < 0 || seen[k] || ++steps > nb) { n_no++; return 0; }
        seen[k] = 1; VL_PUT(bs[k], be[k] - bs[k]); VL_PUT("\n", 1); pc = tgt[k];
    }
    { static const char close[] = "    }"; VL_PUT(close, sizeof close - 1); }
    VL_PUT(hi + 1, end - (hi + 1));
#undef VL_PUT
    if (o + 1 > cap) { n_no++; return 0; }
    memcpy(hlsl, out, o); hlsl[o] = 0; n_ok++;
    if (n_ok <= 8 || (n_ok % 50) == 0) fprintf(stderr, "[sf-vslin] rewrote VS (%d blocks run of %d): rewritten %d, kept %d%c", steps, nb, n_ok, n_no, 10);
    return 1;
}
/* ---- end [sf-vslin] */
static int vp_get_vs_impl(const rsx_state* st);
static int vp_get_vs(const rsx_state* st)   /* [sf-ft1810] timing wrapper */
{
    if (!ft_on()) return vp_get_vs_impl(st);
    double t0 = perf_now(); int r = vp_get_vs_impl(st); double d = perf_now() - t0;
    ft_vs += d; if (d > 0.001) { ft_vs_miss++; if (d > 0.003) { char w[24]; ft_wall_str(w, sizeof w);
        fprintf(stderr, "[sf-ft] %s vp_get_vs (vertex shader compile) %.1f ms%c", w, d * 1000.0, 10); } }
    return r;
}
static int vp_get_vs_impl(const rsx_state* st)
{
    extern int rsx_vp_decompile(const uint8_t*, u32, char*, u32);
    if (!st || st->vp_ucode_bytes < 16) return -1;
    /* Start at the instruction SET_TRANSFORM_PROGRAM_START selects, not at 0.
     * The microcode store holds every resident program -- this title keeps its
     * scene, fluid, caustics and droplet programs in it at once -- so
     * decompiling from 0 ran the scene's transform for every draw. That is why
     * the fluid's 114300 vertices rasterized nothing: they were being pushed
     * through the wrong program.
     * VP_START_OFF=1 restores the old always-from-zero behaviour. */
    u32 vstart = 0;
    { static int off = -1; if (off < 0) off = getenv("VP_START_OFF") ? 1 : 0;
      if (!off) vstart = st->transform_program_start * 16u; }
    if (vstart >= st->vp_ucode_bytes) vstart = 0;
    const u8* vuc = st->vp_ucode + vstart;
    u32 vlen = st->vp_ucode_bytes - vstart;
    /* [sf-memo] Same program as the previous draw? Exact check: identical program bytes (memcmp over the previous
     * program's length), same store position and size, same branch-bit register and same attribute key -- then the
     * program size, hash, branch key and cache slot are all the same as last time, so reuse the slot instead of
     * rescanning and re-hashing ~1 KB of microcode on every draw (measured: vp_get_vs_impl 9.3 % of the render thread
     * in crowded battles). SF_MEMO_OFF=1 = old behaviour. */
    static int memo_on = -1; if (memo_on < 0) { const char* e = getenv("SF_MEMO_OFF"); memo_on = (e && atoi(e)) ? 0 : 1; }
    static u8  m_code[8192]; static u32 m_len, m_bytes, m_start, m_bbreg, m_mk, m_hash; static int m_idx = -1;
    const u32 mk_now = memo_on ? sf1803_vs_key(st) : 0;
    if (memo_on && m_idx >= 0 && m_idx < s_d3d.vp_vs_n && s_d3d.vp_vs[m_idx].hash == m_hash &&
        m_bytes == st->vp_ucode_bytes && m_start == vstart && m_bbreg == st->transform_branch_bits && m_mk == mk_now &&
        m_len <= vlen && memcmp(vuc, m_code, m_len) == 0)
        return m_idx;
    /* Hash the program's own bytes, up to its end bit, not everything behind it in the store (as the Metal
     * backend does). A title that keeps several programs resident and uploads another one behind the program it
     * draws with changed that hash on every upload, so nearly every draw missed the cache and ran D3DCompile. */
    { extern u32 rsx_vp_program_size_instrs(const u8*, u32);
      const u32 instrs = rsx_vp_program_size_instrs(vuc, vlen);
      if (instrs) vlen = instrs * 16u; }
    u32 hash = vp_hash_ucode(vuc, vlen);
    const u32 ucode_hash = hash;
    const u32 vp_bb = vp_branch_key_bits(st, vuc, vlen);
    { const u32 mk = sf1803_vs_key(st);   /* [sf-attrmask1803] masks are part of the VS identity */
      if (mk) { for (int k = 0; k < 4; k++) { hash ^= (mk >> (8 * k)) & 0xFFu; hash *= 16777619u; } if (!hash) hash = 1u; } }
    if (vp_bb) {   /* fold the tested bits into the cache key (and the PSO's vs_hash) */
        for (int k = 0; k < 4; k++) { hash ^= (vp_bb >> (8 * k)) & 0xFFu; hash *= 16777619u; }
        if (!hash) hash = 1u;
    }
#define SF_MEMO_SET(idx_) do { if (memo_on && vlen <= sizeof m_code) { memcpy(m_code, vuc, vlen); m_len = vlen; \
        m_bytes = st->vp_ucode_bytes; m_start = vstart; m_bbreg = st->transform_branch_bits; m_mk = mk_now; \
        m_hash = hash; m_idx = (idx_); } else m_idx = -1; } while (0)
    for (int i = 0; i < s_d3d.vp_vs_n; i++)
        if (s_d3d.vp_vs[i].hash == hash) { SF_MEMO_SET(i); return i; }
    m_idx = -1;   /* a new program: the memo is set again once it is in the cache (next draw finds it above) */

    static char hlsl[262144];
    { extern void rsx_vp_set_branch_bits(u32); rsx_vp_set_branch_bits(vp_bb); }
    int ni = rsx_vp_decompile(vuc, vlen, hlsl, sizeof hlsl);
    { extern void rsx_vp_set_branch_bits(u32); rsx_vp_set_branch_bits(0); }   /* other callers stay at 0 */
    if (ni <= 0) return -1;
    if (vp_bb) { static int _b = 0; if (PS3_LOG_FIRST(_b, 16))
        fprintf(stderr, "[VPBB] vp 0x%08X branch bits 0x%08X -> key 0x%08X%c", ucode_hash, vp_bb, hash, 10); }
    if (getenv("VP_DUMP")) { static int _d=0; if (PS3_LOG_FIRST(_d, 4)) {
        FILE* f = fopen("vp2_dump.hlsl", _d==1 ? "w" : "a");
        if (f) { fprintf(f, "/* per-draw VS hash pending, %d instrs */%s%s", ni, hlsl, "\n"); fclose(f); } } }
    /* RSX_DBG_VP=<hex tex0 offset>: write the vertex program belonging to the draws
     * that bind that texture. vp2_dump.hlsl holds whichever four programs were
     * compiled first, which need not include the one under investigation -- and
     * reading the wrong program sends you chasing the wrong constants. */
    { static const char* dp = (const char*)1; static u32 wantp = 0; static int done = 0;
      if (dp == (const char*)1) { dp = getenv("RSX_DBG_VP");
                                  wantp = dp ? (u32)strtoul(dp, NULL, 16) : 0; }
      if (wantp && !done && s_d3d.cur_texs[0].raw == wantp) {
          done = 1;
          FILE* f = fopen("duck_vp.hlsl", "w");
          if (f) { fprintf(f, "/* duck VP, %d instrs, tex0=0x%X */%s", ni, wantp, hlsl);
                   fclose(f); }
          fprintf(stderr, "[DUCKVP] wrote duck_vp.hlsl (%d instrs)%c", ni, 10);
      } }
    /* VP_BYPASS=1: replace the guest transform with a direct map of attribute 0
     * into clip space. If geometry appears with this on, everything from the
     * input layout through raster/depth/present is sound and the fault is the
     * transform (constants or the decompiled program); if it stays blank, the
     * fault is upstream of the shader -- the attribute binding itself. Patched
     * in place, space-padded to the original length so offsets stay valid. */
    /* VP_W_ONE=1: keep the guest transform but force the clip-space w to 1.
     * Different from VP_BYPASS, which replaces the whole position: this tests
     * only the hypothesis that w is wrong. This title's VP ends
     *   { float4 _v = (float4)((vp_c[467]).xxxx); o[0].w = _v.w; }
     * with c467 = (-1, 1, 0, 0), so w = -1 and the clipper discards every
     * vertex. Patched in place, space-padded so offsets stay valid. */
    if (getenv("VP_W_ONE")) {
        static const char anchor[] = "o[0].w = _v.w;";
        static const char repl[]   = "o[0].w = 1.0;";
        char* at = hlsl;
        while ((at = strstr(at, anchor)) != NULL) {
            size_t n = sizeof(anchor) - 1, m = sizeof(repl) - 1;
            memcpy(at, repl, m);
            memset(at + m, ' ', n - m);
            at += n;
        }
    }
    if (getenv("VP_BYPASS")) {
        static const char anchor[] =
            "Out.pos = float4(_p.xyz * vp_posscale.xyz + _p.w * vp_posoffset.xyz, _p.w);";
        static const char repl[] = "Out.pos = float4(v[0].xy * 0.5, 0.5, 1.0);";
        char* at = hlsl;
        while ((at = strstr(at, anchor)) != NULL) {
            size_t n = sizeof(anchor) - 1, m = sizeof(repl) - 1;
            memcpy(at, repl, m);
            memset(at + m, ' ', n - m);
            at += n;
        }
    }
    sf1803_vs_patch(st, hlsl, sizeof hlsl);   /* [sf-attrmask1803] */
    sf_vslin(hlsl, sizeof hlsl);              /* [sf-vslin] default ON, SF_VSLIN_OFF=1 = old */
    ID3DBlob* vb = NULL; ID3DBlob* e = NULL;
    HRESULT hr = D3DCompile(hlsl, strlen(hlsl), "guest_vp2", NULL, NULL,
                            "main", "vs_5_0", 0, 0, &vb, &e);
    if (e) e->lpVtbl->Release(e);
    if (FAILED(hr) || !vb) {
        static int _e=0; if (PS3_LOG_FIRST(_e, 4)) printf("[VP] per-draw VS compile FAIL (hash=0x%08X)\n", hash);
        return -1;
    }
    int slot;
    if (s_d3d.vp_vs_n < VP_VS_CACHE) slot = s_d3d.vp_vs_n++;
    else {  /* evict slot 0 */
        if (s_d3d.vp_vs[0].vs) s_d3d.vp_vs[0].vs->lpVtbl->Release(s_d3d.vp_vs[0].vs);
        memmove(&s_d3d.vp_vs[0], &s_d3d.vp_vs[1], sizeof(VPVSEntry)*(VP_VS_CACHE-1));
        slot = VP_VS_CACHE - 1;
    }
    s_d3d.vp_vs[slot].hash = hash;
    s_d3d.vp_vs[slot].vs   = vb;
    /* [saud-capbatch] with RSX_CAP set, write each compiled vertex program (as compiled) to <RSX_CAP_DIR>/vs/. */
    if (getenv("RSX_CAP") && getenv("RSX_CAP_DIR")) {
        char vp_[600]; snprintf(vp_, sizeof vp_, "%s", getenv("RSX_CAP_DIR")); CreateDirectoryA(vp_, NULL);
        snprintf(vp_, sizeof vp_, "%s/vs", getenv("RSX_CAP_DIR")); CreateDirectoryA(vp_, NULL);
        snprintf(vp_, sizeof vp_, "%s/vs/vs_%03d_%08X.hlsl", getenv("RSX_CAP_DIR"), slot, hash);
        FILE* vf_ = fopen(vp_, "w");
        if (vf_) { fprintf(vf_, "/* slot %d hash 0x%08X instrs %d start %u bytes %u */\n%s", slot, hash, ni, vstart, vlen, hlsl);
                   fclose(vf_); }
    }
    s_d3d.vp_vs[slot].uses_c03 =
        (strstr(hlsl, "vp_c[0]") || strstr(hlsl, "vp_c[1]") ||
         strstr(hlsl, "vp_c[2]") || strstr(hlsl, "vp_c[3]")) ? 1 : 0;
    { static int _n=0; if (PS3_LOG_FIRST(_n, 6)) printf("[VP] per-draw VS cached (hash=0x%08X, %d instrs, slot %d)\n", hash, ni, slot); }
    /* Build the base VP pipeline here if it does not exist yet. render_frame's
     * trigger reads s_d3d.current_rsx_state, which by frame end no longer has
     * the microcode -- so for a title that only ever compiles per-draw VS the
     * base pipeline was never built, s_d3d.vp_ready stayed 0, and the VP draw
     * pass it gates dropped every recorded is_vp draw. Here we are at RECORD
     * time with a live state that definitely has microcode. */
    if (!s_d3d.vp_ready && st && st->vp_ucode_bytes >= 16) {
        const rsx_state* prev = s_d3d.current_rsx_state;
        s_d3d.current_rsx_state = st;
        compile_vp();
        s_d3d.current_rsx_state = prev;
    }
    return slot;
}

/* --- Guest blend state -> packed PSO key ----------------------------------
 * RSX blend factors/equation carry GL enums; each SFACTOR/DFACTOR/EQUATION
 * word packs (alpha<<16)|colour. The key packs D3D12 enums so the PSO cache
 * distinguishes real blend modes: bit0 enable, [5:1] srcC, [10:6] dstC,
 * [15:11] srcA, [20:16] dstA, [23:21] opC, [26:24] opA. DeferredShading's
 * light accumulation is additive (ONE,ONE) -- the old hardcoded straight-
 * alpha PSO turned each light pass into a screen-blanking flash. */
static u8 gl_blend_factor_d3d(u32 f, int is_alpha)
{
    switch (f & 0xFFFF) {
    case 0x0000: return D3D12_BLEND_ZERO;
    case 0x0001: return D3D12_BLEND_ONE;
    case 0x0300: return is_alpha ? D3D12_BLEND_SRC_ALPHA     : D3D12_BLEND_SRC_COLOR;
    case 0x0301: return is_alpha ? D3D12_BLEND_INV_SRC_ALPHA : D3D12_BLEND_INV_SRC_COLOR;
    case 0x0302: return D3D12_BLEND_SRC_ALPHA;
    case 0x0303: return D3D12_BLEND_INV_SRC_ALPHA;
    case 0x0304: return D3D12_BLEND_DEST_ALPHA;
    case 0x0305: return D3D12_BLEND_INV_DEST_ALPHA;
    case 0x0306: return is_alpha ? D3D12_BLEND_DEST_ALPHA     : D3D12_BLEND_DEST_COLOR;
    case 0x0307: return is_alpha ? D3D12_BLEND_INV_DEST_ALPHA : D3D12_BLEND_INV_DEST_COLOR;
    case 0x0308: return D3D12_BLEND_SRC_ALPHA_SAT;
    case 0x8001: return D3D12_BLEND_BLEND_FACTOR;       /* CONSTANT_COLOR   */
    case 0x8002: return D3D12_BLEND_INV_BLEND_FACTOR;
    case 0x8003: return D3D12_BLEND_BLEND_FACTOR;       /* CONSTANT_ALPHA ~ */
    case 0x8004: return D3D12_BLEND_INV_BLEND_FACTOR;
    default:     return D3D12_BLEND_ONE;
    }
}
static u8 gl_blend_op_d3d(u32 e)
{
    switch (e & 0xFFFF) {
    case 0x8007: return D3D12_BLEND_OP_MIN;
    case 0x8008: return D3D12_BLEND_OP_MAX;
    case 0x800A: return D3D12_BLEND_OP_SUBTRACT;
    case 0x800B: return D3D12_BLEND_OP_REV_SUBTRACT;
    default:     return D3D12_BLEND_OP_ADD;   /* 0x8006 FUNC_ADD / unset */
    }
}
/* Pack the guest's face-culling state for the PSO key.
 * bit0 = cull enabled, bit1 = cull FRONT (else BACK), bit2 = front face is CCW.
 * RSX/GL enums: CULL_FACE FRONT=0x0404 BACK=0x0405 FRONT_AND_BACK=0x0408;
 * FRONT_FACE CW=0x0900 CCW=0x0901. rsx_commands seeds cull_face/front_face with
 * plain 1/0 before any register arrives, so treat those defaults as BACK/CW. */
/* ============================================================== [sf-1806] */
extern volatile unsigned g_sf1806_point_size, g_sf1806_point_params, g_sf1806_point_sprite;
extern volatile unsigned g_sf1806_zcull_en, g_sf1806_zcull_ctl1, g_sf1806_zcull_toggles;
static unsigned long long s_sf1806_pt_draws, s_sf1806_pt_unrep;
static void sf1806_point_draw(u32 primitive, u32 count, int indexed)
{
    if (primitive != RSX_PRIMITIVE_POINTS) return;
    s_sf1806_pt_draws++;
    float sz; u32 raw = g_sf1806_point_size; memcpy(&sz, &raw, 4);
    const int exact = (sz == 1.0f) && !(g_sf1806_point_sprite & 1u) && !g_sf1806_point_params;
    static int n = 0;
    if (!exact) s_sf1806_pt_unrep++;
    if (n < 16 && (!exact || s_sf1806_pt_draws <= 2)) { n++;
        fprintf(stderr, "[sf-1806] POINTS draw #%llu (%s, %u verts): size %g params %u sprite 0x%08X -> %s%c",
                s_sf1806_pt_draws, indexed ? "indexed" : "arrays", count, (double)sz, g_sf1806_point_params, g_sf1806_point_sprite,
                exact ? "exact (D3D12 1-pixel point, no sprite coords)"
                      : "NOT representable: needs point-to-quad expansion, not built; drawn as 1-pixel points", 10); }
}
static void sf1806_report(void)
{
    static unsigned long long last; static int n = 0;
    const unsigned long long now = GetTickCount64();
    if (!last) last = now;
    if (now - last < 30000ull || n >= 40) return;
    last = now; n++;
    fprintf(stderr, "[sf-1806] state: zcull_en %u ctl1 0x%08X toggles %u | point draws %llu unrepresentable %llu%c",
            g_sf1806_zcull_en, g_sf1806_zcull_ctl1, g_sf1806_zcull_toggles, s_sf1806_pt_draws, s_sf1806_pt_unrep, 10);
}
/* ============================================================== [sf-1805] */
extern volatile unsigned g_sf1805_ctxdma[5], g_sf1805_shade, g_sf1805_blend_mrt, g_sf1805_poly_mode[2];
static int sf1805_sw(const char* name, int* cache)
{
    if (*cache < 0) { const char* e = getenv(name); *cache = !(e && *e && *e != '0');
        fprintf(stderr, "[sf-1805] %s -> %s%c", name, *cache ? "ON (1805)" : "OFF (1804 behaviour)", 10); }
    return *cache;
}
static int sf1805_ctxdma_on(void)   { static int v = -1; return sf1805_sw("RSX1805_CTXDMA_OFF", &v); }
static int sf1805_shade_on(void)    { static int v = -1; return sf1805_sw("RSX1805_SHADE_OFF", &v); }
static int sf1805_mrtblend_on(void) { static int v = -1; return sf1805_sw("RSX1805_MRTBLEND_OFF", &v); }
static int sf1805_fill_on(void)     { static int v = -1; return sf1805_sw("RSX1805_FILL_OFF", &v); }
/* Surface identity: a target the guest placed in main memory (DMA HOST_BUFFER 0xFEED0001) is a different
 * buffer from a local one at the same offset. Local surfaces keep their raw offset (no change for titles
 * that only use local memory); main-memory ones get bit 31 (RSX offsets are < 256 MB). */
#define SF1805_MAIN_TAG 0x80000000u
static u32 sf1805_surf_key(u32 raw, int which)
{
    if (!sf1805_ctxdma_on() || which < 0 || which > 4) return raw;
    const u32 dma = g_sf1805_ctxdma[which];
    if (dma == 0xFEED0001u) {
        static int n = 0; if (n < 8) { n++; fprintf(stderr, "[sf-1805] surface %d at 0x%08X is in MAIN memory (dma 0x%08X)%c", which, raw, dma, 10); }
        return raw | SF1805_MAIN_TAG;
    }
    return raw;
}
/* Rasterizer bits added to the cull key (so they are part of the PSO key):
 * bits 3-4 fill (0 solid, 1 wireframe), bit 5 flat shading. */
static u32 sf1805_raster_bits(u32 cullk)
{
    u32 k = 0;
    if (sf1805_fill_on()) {
        /* D3D12 has one fill mode for both faces: take the mode of the faces that survive culling. */
        const int cull_front = (cullk & 1u) && (cullk & 2u);
        const u32 m = g_sf1805_poly_mode[cull_front ? 1 : 0];
        if (m == 0x1B01u) k |= 1u << 3;
        { static int n = 0;
          if ((m == 0x1B00u || (!(cullk & 1u) && g_sf1805_poly_mode[0] != g_sf1805_poly_mode[1])) && n < 4) { n++;
              fprintf(stderr, "[sf-1805] polygon mode front 0x%X back 0x%X: %s%c", g_sf1805_poly_mode[0], g_sf1805_poly_mode[1],
                      m == 0x1B00u ? "POINT has no D3D12 fill mode, drawn solid" : "split front/back mode, using front", 10); } }
    }
    if (sf1805_shade_on() && g_sf1805_shade == 0x1D00u) k |= 1u << 5;
    return k;
}
/* BLEND_ENABLE_MRT bits 1..3 (targets B..D) -> blend key bits 27..29. */
static u32 sf1805_mrt_bits(void)
{
    if (!sf1805_mrtblend_on()) return 0;
    return ((g_sf1805_blend_mrt >> 1) & 7u) << 27;
}
/* ============================================================== [sf-1805] end */
static u32 rsx_cull_key(const rsx_state* st)
{
    if (!st) return 0;
    /* The front face counts with culling off too: two-sided stencil picks its
     * front and back state by it (shadow volumes are drawn unculled). */
    u32 k = st->front_face == 0x0901u ? 4u : 0u;                        /* CCW */
    if (st->cull_face_enable) {
        k |= 1u;
        if (st->cull_face == 0x0404u || st->cull_face == 0x0408u) k |= 2u;  /* FRONT */
    }
    return k | sf1805_raster_bits(k);   /* [sf-1805] fill mode / flat shading */
}

/* NV4097 texture wrap mode -> D3D12. */
static D3D12_TEXTURE_ADDRESS_MODE rsx_wrap(u32 w)
{
    switch (w & 0xFu) {
    case 2: return D3D12_TEXTURE_ADDRESS_MODE_MIRROR;
    case 3: case 5: return D3D12_TEXTURE_ADDRESS_MODE_CLAMP;    /* CLAMP_TO_EDGE, CLAMP */
    case 4: return D3D12_TEXTURE_ADDRESS_MODE_BORDER;
    case 6: case 7: case 8: return D3D12_TEXTURE_ADDRESS_MODE_MIRROR_ONCE;
    default: return D3D12_TEXTURE_ADDRESS_MODE_WRAP;            /* 1 = WRAP */
    }
}

/* Sampler from the guest's TEXTURE_ADDRESS (wrap S [3:0], T [11:8], R [19:16]),
 * TEXTURE_FILTER (LOD bias [12:0] signed x/256, min [18:16], mag [26:24]) and
 * TEXTURE_CONTROL0 (max anisotropy [6:4]) and BORDER_COLOR (ARGB). */
static void rsx_sampler_desc(const u32 k[4], D3D12_SAMPLER_DESC* s)
{
    const u32 addr = k[0], filter = k[1], ctrl0 = k[2], border = k[3];
    const u32 minf = (filter >> 16) & 7u, magf = (filter >> 24) & 7u;
    const int min_lin = minf == 2 || minf == 4 || minf == 6 || minf == 7;
    const int mip_lin = minf == 5 || minf == 6 || minf == 7;
    const int mag_lin = magf == 2 || magf == 4;
    static const u8 aniso[8] = { 1, 2, 4, 6, 8, 10, 12, 16 };
    const u32 af = (ctrl0 >> 8) & 0x1Fu;   /* [saud-t123-af] override level carried in the sampler key (0 = guest state) */
    memset(s, 0, sizeof *s);
    if (af >= 2 && min_lin && mag_lin) {   /* [saud-t123-af] */
        const u32 g = aniso[(ctrl0 >> 4) & 7u];
        s->Filter = D3D12_FILTER_ANISOTROPIC;
        s->MaxAnisotropy = g > af ? g : af;
    } else if (aniso[(ctrl0 >> 4) & 7u] > 1 && min_lin && mag_lin) {
        s->Filter = D3D12_FILTER_ANISOTROPIC;
        s->MaxAnisotropy = aniso[(ctrl0 >> 4) & 7u];
    } else {
        s->Filter = (D3D12_FILTER)((min_lin << 4) | (mag_lin << 2) | mip_lin);
        s->MaxAnisotropy = 1;
    }
    s->AddressU = rsx_wrap(addr);
    s->AddressV = rsx_wrap(addr >> 8);
    s->AddressW = rsx_wrap(addr >> 16);
    int bias = (int)(filter & 0x1FFFu);
    if (bias & 0x1000) bias -= 0x2000;
    s->MipLODBias = (float)bias / 256.0f;
    s->ComparisonFunc = D3D12_COMPARISON_FUNC_NEVER;
    s->BorderColor[0] = (float)((border >> 16) & 0xFFu) / 255.0f;
    s->BorderColor[1] = (float)((border >> 8) & 0xFFu) / 255.0f;
    s->BorderColor[2] = (float)(border & 0xFFu) / 255.0f;
    s->BorderColor[3] = (float)(border >> 24) / 255.0f;
    s->MinLOD = 0.0f;
    s->MaxLOD = D3D12_FLOAT32_MAX;
}

static void vp_sampler_write(u32 i, const D3D12_SAMPLER_DESC* s)
{
    D3D12_CPU_DESCRIPTOR_HANDLE h;
    s_d3d.samp_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.samp_heap, &h);
    h.ptr += (SIZE_T)i * s_d3d.samp_inc;
    s_d3d.device->lpVtbl->CreateSampler(s_d3d.device, s, h);
}

/* Descriptors 0 and 1: what the four static samplers were, for units the
 * guest gave no state (s0 point/clamp for the dbgfont atlas, else linear/wrap). */
static void vp_sampler_defaults(void)
{
    D3D12_SAMPLER_DESC s = {0};
    s.Filter = D3D12_FILTER_MIN_MAG_MIP_POINT;
    s.AddressU = s.AddressV = s.AddressW = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
    s.MaxAnisotropy = 1; s.MaxLOD = D3D12_FLOAT32_MAX;
    vp_sampler_write(0, &s);
    s.Filter = D3D12_FILTER_MIN_MAG_MIP_LINEAR;
    s.AddressU = s.AddressV = s.AddressW = D3D12_TEXTURE_ADDRESS_MODE_WRAP;
    vp_sampler_write(1, &s);
    s_d3d.samp_n = 2;
}

/* The descriptor index for a draw's unit: one per distinct guest state, made
 * on first use. A full heap falls back to the defaults. */
static int vp_sampler(const D3D12DrawRecord* dr, int u)
{
    if (!dr->tex[u].set) return u == 0 ? 0 : 1;
    const u32 k[4] = { dr->tex[u].addr & 0x000F0F0Fu, dr->tex[u].filter & 0x07071FFFu,
                       (dr->tex[u].ctrl0 & 0x70u) | ((u32)t123_af_level() << 8), dr->tex[u].border };   /* [saud-t123-af] */
    for (u32 i = 2; i < s_d3d.samp_n; i++)
        if (!memcmp(s_d3d.samp_key[i], k, sizeof k)) return (int)i;
    if (s_d3d.samp_n >= 2048) return u == 0 ? 0 : 1;
    const u32 i = s_d3d.samp_n++;
    memcpy(s_d3d.samp_key[i], k, sizeof k);
    D3D12_SAMPLER_DESC s;
    rsx_sampler_desc(k, &s);
    vp_sampler_write(i, &s);
    return (int)i;
}

/* NV4097 stencil op (GL enum) -> D3D12_STENCIL_OP - 1. */
static u32 rsx_stencil_op(u32 op)
{
    switch (op) {
    case 0x0000: return 1;   /* ZERO      */
    case 0x1E01: return 2;   /* REPLACE   */
    case 0x1E02: return 3;   /* INCR (saturating) */
    case 0x1E03: return 4;   /* DECR (saturating) */
    case 0x150A: return 5;   /* INVERT    */
    case 0x8507: return 6;   /* INCR_WRAP */
    case 0x8508: return 7;   /* DECR_WRAP */
    default:     return 0;   /* KEEP      */
    }
}

/* Guest depth/stencil state, packed as a PSO key. Comparison functions are
 * GL enums 0x200 NEVER .. 0x207 ALWAYS, so the low three bits are D3D12's
 * D3D12_COMPARISON_FUNC - 1. Fields that cannot matter are left zero (no
 * depth state with the test off, no stencil state with the test off), so the
 * same pipeline is not built twice.
 *   bit 0 depth test, 1 depth write, 2-4 depth func,
 *   5 stencil test, 6-8 front func, 9-17 front fail/zfail/zpass,
 *   18-20 back func, 21-29 back fail/zfail/zpass, 32-39 read mask, 40-47 write mask */
/* [sf-poly1800] Guest polygon offset -> PSO depth bias. Distinct (factor, units) pairs go in a
 * small table; zs_key bits 48-55 hold index+1 (0 = no offset), so the pair is part of the PSO key.
 * POLY_OFFSET_OFF=1: old behaviour (no bias). POLY_UNITS_SCALE=<f>: scale applied to units
 * (default 1: D24 UNORM r = 2^-24, the same unit as the guest value; VERIFY vs RPCS3). */
static u32 s_sf_pb_tab[255][2];
static int s_sf_pb_n = 0;
static u64 sf_poly_key(void)
{
    extern volatile unsigned g_sf_poly_fill, g_sf_poly_factor, g_sf_poly_units;
    static int off = -1; if (off < 0) off = getenv("POLY_OFFSET_OFF") ? 1 : 0;
    if (off || !g_sf_poly_fill) return 0;
    const u32 f = g_sf_poly_factor, u = g_sf_poly_units;
    if (!(f & 0x7FFFFFFFu) && !(u & 0x7FFFFFFFu)) return 0;
    for (int i = 0; i < s_sf_pb_n; i++)
        if (s_sf_pb_tab[i][0] == f && s_sf_pb_tab[i][1] == u) return (u64)(i + 1) << 48;
    if (s_sf_pb_n >= 255) return 0;
    s_sf_pb_tab[s_sf_pb_n][0] = f; s_sf_pb_tab[s_sf_pb_n][1] = u; s_sf_pb_n++;
    { float ff, uu; memcpy(&ff, &f, 4); memcpy(&uu, &u, 4);
      fprintf(stderr, "[sf-poly1800] offset pair %d: factor %g units %g%c", s_sf_pb_n, (double)ff, (double)uu, 10); }
    return (u64)s_sf_pb_n << 48;
}
static u64 rsx_zs_key(const rsx_state* st)
{
    if (!st) return 0;
    u64 k = sf_poly_key();
    if (st->depth_test_enable) {
        k |= 1u;
        if (st->depth_mask) k |= 2u;
        k |= (u64)(st->depth_func & 7u) << 2;
    }
    if (st->stencil_test_enable) {
        const int two = st->two_sided_stencil;
        k |= 1u << 5;
        k |= (u64)(st->stencil_func & 7u) << 6;
        k |= (u64)rsx_stencil_op(st->stencil_op_fail) << 9;
        k |= (u64)rsx_stencil_op(st->stencil_op_zfail) << 12;
        k |= (u64)rsx_stencil_op(st->stencil_op_zpass) << 15;
        k |= (u64)((two ? st->back_stencil_func : st->stencil_func) & 7u) << 18;
        k |= (u64)rsx_stencil_op(two ? st->back_stencil_op_fail : st->stencil_op_fail) << 21;
        k |= (u64)rsx_stencil_op(two ? st->back_stencil_op_zfail : st->stencil_op_zfail) << 24;
        k |= (u64)rsx_stencil_op(two ? st->back_stencil_op_zpass : st->stencil_op_zpass) << 27;
        k |= (u64)(st->stencil_mask & 0xFFu) << 32;
        k |= (u64)(st->stencil_write_mask & 0xFFu) << 40;
    }
    return k;
}

static u32 rsx_blend_key(const rsx_state* st, int enable)
{
    { static int _bd = -1; if (_bd < 0) _bd = getenv("BLENDDBG") ? 1 : 0;
      if (_bd) { static u32 seen[32]; static int ns=0;
        u32 sk = (enable?0x80000000u:0u) | (st ? (st->blend_sfactor & 0xFFFFu) : 0u);
        int f=0; for (int k2=0;k2<ns;k2++) if (seen[k2]==sk) f=1;
        if (!f && ns<32) { seen[ns++]=sk;
            fprintf(stderr, "[BLEND] enable=%d sfactor=0x%X dfactor=0x%X%c", enable,
                    st?st->blend_sfactor:0, st?st->blend_dfactor:0, 10); } } }
    const u32 _mrt = sf1805_mrt_bits();   /* [sf-1805] */
    if (!enable && !_mrt) return 0;
    /* Factors never programmed: keep the legacy straight-alpha behaviour
     * (dbgfont-style text enables blending without setting factors). */
    if (!st || (st->blend_sfactor == 0 && st->blend_dfactor == 0))
        return (enable ? 1u : 0u) | _mrt
             | ((u32)D3D12_BLEND_SRC_ALPHA     << 1)
             | ((u32)D3D12_BLEND_INV_SRC_ALPHA << 6)
             | ((u32)D3D12_BLEND_ONE           << 11)
             | ((u32)D3D12_BLEND_INV_SRC_ALPHA << 16)
             | ((u32)D3D12_BLEND_OP_ADD << 21) | ((u32)D3D12_BLEND_OP_ADD << 24);
    return (enable ? 1u : 0u) | _mrt
         | ((u32)gl_blend_factor_d3d(st->blend_sfactor,       0) << 1)
         | ((u32)gl_blend_factor_d3d(st->blend_dfactor,       0) << 6)
         | ((u32)gl_blend_factor_d3d(st->blend_sfactor >> 16, 1) << 11)
         | ((u32)gl_blend_factor_d3d(st->blend_dfactor >> 16, 1) << 16)
         | ((u32)gl_blend_op_d3d(st->blend_equation)       << 21)
         | ((u32)gl_blend_op_d3d(st->blend_equation >> 16) << 24);
}

/* Bound colour target count for a draw record: 1 (target A) + the contiguous
 * prefix of MRT B/C/D offsets. */
static int dr_num_rts(const D3D12DrawRecord* dr)
{
    if (dr->no_color) return 0;
    int n = 1;
    while (n < 4 && dr->rt_mrt[n - 1]) n++;
    return n;
}

/* Replace every occurrence of `find` with `repl` inside a NUL-terminated buffer,
 * shifting the tail. Used to retarget generated HLSL (2D sampler -> cube). */
static void hlsl_replace_all(char* buf, size_t cap, const char* find, const char* repl)
{
    size_t fl = strlen(find), rl = strlen(repl);
    if (!fl) return;
    char* at = buf;
    while ((at = strstr(at, find)) != NULL) {
        size_t used = strlen(buf) + 1;
        if (used + rl - fl > cap) return;
        memmove(at + rl, at + fl, used - (size_t)(at - buf) - fl);
        memcpy(at, repl, rl);
        at += rl;
    }
}

/* Which of a draw's texture units are cube textures, as a 4-bit mask. */
static u32 dr_cube_mask(const D3D12DrawRecord* dr)
{
    /* ON by default (RSX_CUBE_TEX=0 to disable). This was off while the cube path
     * cost 2262 PSO misses per 20 frames and 0.38 fps -- both caused by inline
     * fragment-program constants baking into the shader source. With those
     * constants hoisted into b1 the cube path costs 0 PSO misses, and with the
     * per-face stride fixed (each face is a whole mip pyramid, not one mip-0
     * image) all six faces decode as clean environment art. */
    static int en = -1;
    if (en < 0) { const char* e = getenv("RSX_CUBE_TEX"); en = e ? atoi(e) : 1; }
    if (!en) return 0;
    u32 m = 0;
    for (int u = 0; u < 4; u++) if (dr->tex[u].set && dr->tex[u].cube) m |= 1u << u;
    return m;
}

/* Which of a draw's texture units use unnormalized coordinates, with dimensions. */
static u32 dr_unnorm_units(const D3D12DrawRecord* dr, u32 dim[16][3])
{
    u32 mask = 0;
    for (int u = 0; u < (int)(sizeof(dr->tex) / sizeof(dr->tex[0])); u++) {
        dim[u][0] = dim[u][1] = dim[u][2] = 0;
        if (!dr->tex[u].set || !(dr->tex[u].fmt & 0x40) || !dr->tex[u].w || !dr->tex[u].h)
            continue;
        mask |= 1u << u;
        dim[u][0] = dr->tex[u].w;
        dim[u][1] = dr->tex[u].h;
        dim[u][2] = 1;
    }
    return mask;
}

static int off_ds_find(u32 off);

/* Which of a draw's units are depth-comparison (shadow) fetches. A depth
 * format (DEPTH24_D8 / DEPTH16, fixed or float) with an ADDRESS zfunc other
 * than never/always and no alpha-kill compares on the RSX; the comparison
 * layout itself is decoded by rsx_fp_shadow_desc_from_texture. Only units
 * that sample one of our depth surfaces are taken (they are bound through the
 * R24 view); a layout the decompiler cannot express (enabled == 2) keeps the
 * previous colour-copy behaviour and is logged. */
static u32 dr_shadow_units(const D3D12DrawRecord* dr, rsx_fp_shadow_desc out[16])
{
    memset(out, 0, sizeof(rsx_fp_shadow_desc) * 16);
    u32 mask = 0;
    for (u32 u = 0; u < 16; u++) {
        if (!dr->tex[u].set) continue;
        const u32 base = dr->tex[u].fmt & 0x9Fu;
        if (base < 0x90u || base > 0x93u) continue;
        rsx_fp_shadow_desc d;
        rsx_fp_shadow_desc_from_texture(&d, dr->tex[u].fmt, 2u, (u32)dr->tex[u].cube,
                                        dr->tex[u].mips, dr->tex[u].filter,
                                        dr->tex[u].addr, dr->tex[u].ctrl0);
        const int ds = off_ds_find(dr->tex[u].raw);
        /* Once per (unit, format, zfunc, layout): what the title asks for. */
        { static u32 seen[64]; static int ns = 0;
          const u32 k = (u << 24) | ((dr->tex[u].fmt & 0xFFu) << 16) |
                        (((dr->tex[u].addr >> 28) & 15u) << 8) | ((u32)d.enabled << 4) |
                        (ds >= 0 ? 1u : 0u);
          int known = 0;
          for (int i = 0; i < ns; i++) if (seen[i] == k) known = 1;
          if (!known && ns < 64) { seen[ns++] = k;
              fprintf(stderr, "[SHADOW] unit=%u fmt=0x%02X zfunc=%u compare=%s linear=%u"
                              " unnorm=%u raw=0x%X depth_surface=%s ctrl0=0x%08X%c",
                      u, dr->tex[u].fmt & 0xFFu, (dr->tex[u].addr >> 28) & 15u,
                      d.enabled == 1 ? "yes" : d.enabled == 2 ? "UNSUPPORTED-layout" : "no",
                      (u32)d.linear, (u32)d.unnormalized, dr->tex[u].raw,
                      ds >= 0 ? "yes" : "no", dr->tex[u].ctrl0, 10); } }
        if (d.enabled != 1 || ds < 0) continue;
        out[u] = d;
        mask |= 1u << u;
    }
    return mask;
}

/* [sf-gamma1801] RSX texture gamma: SET_TEXTURE_ADDRESS bits 20-23 (one per channel, 1=r 2=g 4=b 8=a)
 * ask the unit to decode sRGB->linear on fetch. The legacy path never passed them to the FP, while
 * 1798 added the SHADER_PACKER linear->sRGB encode on output: textures that should be decoded were
 * encoded a second time (washed-out, lifted blacks, low contrast). Units 0-4 carry their 4 gamma
 * bits in fp_ctrl bits 8-27 (host-only, part of the PSO key). TEX_GAMMA_OFF=1: old behaviour. */
#define SF_GAMMA_UNITS 5u
/* [sf-shlog1801] FNV-1a of one draw's whole VP constant bank (512 vec4). */
static u32 sf_cbhash(const char* cbp)
{
    u32 h = 2166136261u;
    for (u32 b = 0; b < 512u * 16u; b++) { h ^= (u8)cbp[b]; h *= 16777619u; }
    return h;
}
static int sf_gamma_fmt_ok(u32 fmt)
{
    const u32 b = fmt & 0x9Fu;
    return b == 0x81 || b == 0x85 || b == 0x86 || b == 0x87 || b == 0x88 || b == 0x8B || b == 0x9E;
}
static u32 s_sf_gamma_hi_units = 0;   /* gamma asked on units >= SF_GAMMA_UNITS (not applied, logged) */
static u32 sf_gamma_ctrl_bits(const D3D12DrawRecord* dr)
{
    static int off = -1; if (off < 0) off = getenv("TEX_GAMMA_OFF") ? 1 : 0;
    if (off || !dr) return 0;
    u32 bits = 0;
    for (u32 u = 0; u < 16; u++) {
        if (!dr->tex[u].set || !(dr->tex[u].ctrl0 & 0x80000000u)) continue;
        if (dr->shadow_mask & (1u << u)) continue;
        const u32 g = (dr->tex[u].addr >> 20) & 0xFu;
        if (!g || !sf_gamma_fmt_ok(dr->tex[u].fmt)) continue;
        if (u < SF_GAMMA_UNITS) bits |= g << (8u + 4u * u);
        else s_sf_gamma_hi_units |= 1u << u;
    }
    return bits;
}
/* Wrap every non-comparison fetch of a gamma unit: rsx_tex[u].Sample*(...) -> _sf_gamma_in(..., mask).
 * A _bx2 (EXP_TEX) fetch bypasses gamma as on the RSX (it is emitted inside _rsx_expand_input(). */
static int sf_apply_tex_gamma(char* hlsl, u32 cap, u32 ctrl)
{
    static char tmp[262144];
    static const char helper[] =
        "float4 _sf_gamma_in(float4 v, uint mask) {\n"
        "    float4 lo = v / 12.92;\n"
        "    float4 hi = pow(max((v + 0.055) / 1.055, (float4)0), (float4)2.4);\n"
        "    float4 d = float4(v.r > 0.04045 ? hi.r : lo.r, v.g > 0.04045 ? hi.g : lo.g,\n"
        "                      v.b > 0.04045 ? hi.b : lo.b, v.a > 0.04045 ? hi.a : lo.a);\n"
        "    return float4((mask & 1u) ? d.r : v.r, (mask & 2u) ? d.g : v.g,\n"
        "                  (mask & 4u) ? d.b : v.b, (mask & 8u) ? d.a : v.a);\n}\n";
    size_t len = strlen(hlsl), o = 0, i = 0; int wrapped = 0;
    if (len + sizeof(helper) + 64 >= sizeof(tmp)) return -1;
    o = sizeof(helper) - 1; memcpy(tmp, helper, o);
    while (i < len) {
        if (hlsl[i] == 'r' && !strncmp(hlsl + i, "rsx_tex", 7)) {
            size_t j = i + 7; int br = 0; u32 unit = 0; int nd = 0;
            if (hlsl[j] == '[') { br = 1; j++; }
            while (hlsl[j] >= '0' && hlsl[j] <= '9' && nd < 2) { unit = unit * 10 + (u32)(hlsl[j] - '0'); j++; nd++; }
            if (nd && br && hlsl[j] == ']') j++;
            else if (nd && br) nd = 0;
            if (nd && hlsl[j] == '.' && !strncmp(hlsl + j + 1, "Sample", 6) && unit < SF_GAMMA_UNITS) {
                const u32 g = (ctrl >> (8u + 4u * unit)) & 0xFu;
                const int bx2 = o >= 18 && !memcmp(tmp + o - 18, "_rsx_expand_input(", 18);
                size_t k = j + 1; while (k < len && hlsl[k] != '(') k++;
                if (g && !bx2 && k < len) {
                    int depth = 0; size_t e = k;
                    for (; e < len; e++) { if (hlsl[e] == '(') depth++; else if (hlsl[e] == ')') { if (--depth == 0) break; } }
                    if (e < len) {
                        const size_t n = e + 1 - i;
                        if (o + n + 40 >= sizeof(tmp)) return -1;
                        memcpy(tmp + o, "_sf_gamma_in(", 13); o += 13;
                        memcpy(tmp + o, hlsl + i, n); o += n;
                        o += (size_t)snprintf(tmp + o, sizeof(tmp) - o, ", %uu)", g);
                        i = e + 1; wrapped++;
                        continue;
                    }
                }
            }
        }
        if (o + 2 >= sizeof(tmp)) return -1;
        tmp[o++] = hlsl[i++];
    }
    if (!wrapped) return 0;
    if (o + 1 > cap) return -1;
    memcpy(hlsl, tmp, o); hlsl[o] = 0;
    return wrapped;
}

/* [sf-async] Settle an entry whose pipeline a worker builds. 1 = final (pso is the pipeline, or NULL when the
 * compile failed, which then behaves like the synchronous failure: fallback pixel shader); 0 = still pending.
 * Render thread only. */
static int sf_as_resolve(VPFPEntry* e)
{
    sf_as_job* j = e->as_job;
    if (!j) return 1;
    const LONG st = sf_as_wait(j);
    if (st < SF_AS_READY) return 0;
    e->pso = NULL;
    if (st == SF_AS_READY) {
        e->pso = j->pso; j->pso = NULL;
        if (e->pso) rdoc_name((ID3D12Object*)e->pso, "pso fp 0x%08X ucode %08X vs %d (async)", e->fp_addr, e->ucode_hash, e->vs_idx);
    }
    e->as_job = NULL;
    sf_as_unref(j);
    return 1;
}
static ID3D12PipelineState* vp_get_fp_pso_impl(int vs_idx, u32 fp_addr, u32 blend, int nrt,
                                          DXGI_FORMAT rtfmt, u32 ctrl, u32 cmask, u32 cull,
                                          u32 cube_mask, u32 unnorm_mask, const u32 unnorm_dim[16][3], u64 zs,
                                          u32 shadow_mask, const rsx_fp_shadow_desc shadow[16]);
static ID3D12PipelineState* vp_get_fp_pso(int vs_idx, u32 fp_addr, u32 blend, int nrt,
                                          DXGI_FORMAT rtfmt, u32 ctrl, u32 cmask, u32 cull,
                                          u32 cube_mask, u32 unnorm_mask, const u32 unnorm_dim[16][3], u64 zs,
                                          u32 shadow_mask, const rsx_fp_shadow_desc shadow[16])   /* [sf-ft1810] timing wrapper */
{
    if (!ft_on()) return vp_get_fp_pso_impl(vs_idx, fp_addr, blend, nrt, rtfmt, ctrl, cmask, cull, cube_mask, unnorm_mask, unnorm_dim, zs, shadow_mask, shadow);
    double t0 = perf_now();
    ID3D12PipelineState* r = vp_get_fp_pso_impl(vs_idx, fp_addr, blend, nrt, rtfmt, ctrl, cmask, cull, cube_mask, unnorm_mask, unnorm_dim, zs, shadow_mask, shadow);
    double d = perf_now() - t0;
    ft_fp += d; if (d > 0.001) { ft_fp_miss++; if (d > 0.003) { char w[24]; ft_wall_str(w, sizeof w);
        fprintf(stderr, "[sf-ft] %s vp_get_fp_pso (pixel shader/PSO compile) %.1f ms fp=0x%08X%c", w, d * 1000.0, fp_addr, 10); } }
    return r;
}
static ID3D12PipelineState* vp_get_fp_pso_impl(int vs_idx, u32 fp_addr, u32 blend, int nrt,
                                          DXGI_FORMAT rtfmt, u32 ctrl, u32 cmask, u32 cull,
                                          u32 cube_mask, u32 unnorm_mask, const u32 unnorm_dim[16][3], u64 zs,
                                          u32 shadow_mask, const rsx_fp_shadow_desc shadow[16])
{
    s_as_last_pending = 0;   /* [sf-async] */
    if (nrt < 0) nrt = 0; if (nrt > 4) nrt = 4;   /* 0: a depth-only pass */
    /* CMASK_FORCE (diagnostic) applies before the cache lookup, so the key matches what is stored. */
    { static int _cf0 = -1; if (_cf0 < 0) _cf0 = getenv("CMASK_FORCE") ? 1 : 0; if (_cf0) cmask = 0xFFFFu; }
    if (rtfmt == 0) rtfmt = DXGI_FORMAT_R8G8B8A8_UNORM;
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveOffset(u32);
    if (!fp_addr || !vm_base) return NULL;
    { static int _off=-1; if(_off<0)_off=getenv("FP_OFF")?1:0; if(_off) return NULL; }
    /* Resolve the VS: the draw's cached per-VP blob, else the primary. */
    ID3DBlob* vsb = NULL; u32 vs_hash = 0;
    if (vs_idx >= 0 && vs_idx < s_d3d.vp_vs_n) {
        vsb = s_d3d.vp_vs[vs_idx].vs; vs_hash = s_d3d.vp_vs[vs_idx].hash;
    }
    if (!vsb) { vsb = s_d3d.vp_vs_blob; vs_idx = -1; }
    if (!vsb) return NULL;

    /* SET_SHADER_PROGRAM low bits = location+1 (same as textures): 1 = LOCAL
     * (VRAM), 2 = MAIN (gcm/cube emits 0x00B90001 for its VRAM-resident FP). */
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    u32 off = cellGcmResolveLocated((fp_addr & 0x3u) == 1, fp_addr & ~0x3u);
    if (off == 0xFFFFFFFFu) return NULL;
    /* [saud-fpsnap] the record-time copy of this draw's program when there is one (s_fs_src). */
    const u8* fpsrc = s_fs_src ? s_fs_src : vm_base + off;

    /* Content hash: inline constants are patched in place per frame (wave's
     * stamp), so identity is the BYTES, not the address. */
    /* Hash the CODE, not the constants: with fp_k[] hoisted into the per-draw
     * constant buffer the compiled shader is invariant under constant changes,
     * so hashing them made the pipeline key move every draw. */
    u32 uhash;
    /* [sf-memo] Same fragment-program bytes as the previous draw (exact memcmp over the previous program's size)?
     * Then rsx_fp_program_size and rsx_fp_code_hash give the same results; reuse the hash (measured: both 7-8 % of
     * the render thread in crowded battles). The bytes include the inline constants, so a constant change simply
     * misses the memo and hashes normally. SF_MEMO_OFF=1 = old behaviour. */
    static int fmemo_on = -1; if (fmemo_on < 0) { const char* e = getenv("SF_MEMO_OFF"); fmemo_on = (e && atoi(e)) ? 0 : 1; }
    static u8 fm_code[4096]; static u32 fm_len = 0, fm_hash = 0;
    if (fmemo_on && fm_len && memcmp(fpsrc, fm_code, fm_len) == 0) { uhash = fm_hash; goto sf_fp_hashed; }
    {
        u32 usz = rsx_fp_program_size(fpsrc, 4096);
        if (usz == 0) usz = 64;
        s_perf_pso_hashbytes += (int)usz;
        static int consts_inline = -1;
        if (consts_inline < 0) { const char* e = getenv("FP_CONSTBUF");
                                 consts_inline = (e && e[0] == '0') ? 1 : 0; }
        if (consts_inline) {
            uhash = 2166136261u;
            const u8* up = fpsrc;
            for (u32 i = 0; i < usz; i++) { uhash ^= up[i]; uhash *= 16777619u; }
        } else {
            uhash = rsx_fp_code_hash(fpsrc, 4096);
        }
        /* [sf-memo] remember this program's bytes (only when its real end was found and the code-only hash is in
         * use; with FP_CONSTBUF=0 the hash depends on the same bytes anyway) */
        /* Extent = exactly the bytes rsx_fp_code_hash reads (same walk: 16-byte instructions, an inline constant
         * after a non-branch instruction with a CONST operand, stop after FP_END), plus every constant slot it
         * skipped -- i.e. all bytes up to where that walk stops. Equal bytes over this extent => equal hash. */
        { extern u32 rsx_fp_read_word(const u8*);
          const u8* u = fpsrc; u32 e = 0; int ended = 0;
          while (e + 16 <= 4096) {
              const u32 w0 = rsx_fp_read_word(u + e), w1 = rsx_fp_read_word(u + e + 4), w2 = rsx_fp_read_word(u + e + 8),
                        w3 = rsx_fp_read_word(u + e + 12);
              e += 16;
              const int k = !(w2 & (1u << 31)) && ((w1 & 3u) == 2u || (w2 & 3u) == 2u || (w3 & 3u) == 2u);
              if (k) e += 16;
              if (w0 & 1u) { ended = 1; break; }
          }
          if (e > 4096) e = 4096;
          if (fmemo_on && !consts_inline && ended && e <= sizeof fm_code) { memcpy(fm_code, u, e); fm_len = e; fm_hash = uhash; }
          else fm_len = 0; }
    }
sf_fp_hashed:

    s_perf_pso_calls++;
    /* Keyed on the code, not on where it lives. The compiled shader reads its
     * inline constants from the draw's own fp_addr (fp_k[], refilled per draw),
     * so a program's pipeline is the same wherever the title puts it. God of
     * War HD uploads its fragment programs into a ring every frame: keyed on the
     * address, every draw of every frame missed and went through a full
     * decompile + D3DCompile (179 draws -> seconds per frame on its menu). */
    for (int i = 0; i < s_d3d.vp_fp_n; i++)
        if (s_d3d.vp_fp[i].ucode_hash != uhash) continue;   /* cheap reject first */
        else if (s_d3d.vp_fp[i].vs_idx == vs_idx &&
            s_d3d.vp_fp[i].vs_hash == vs_hash &&
            (vs_idx >= 0 || s_d3d.vp_fp[i].gen == s_d3d.vp_gen) &&
            s_d3d.vp_fp[i].blend == blend && s_d3d.vp_fp[i].nrt == nrt &&
            s_d3d.vp_fp[i].rtfmt == (u32)rtfmt && s_d3d.vp_fp[i].ctrl == ctrl &&
            s_d3d.vp_fp[i].ucode_hash == uhash && s_d3d.vp_fp[i].cmask == cmask &&
            s_d3d.vp_fp[i].cull == cull &&
            s_d3d.vp_fp[i].cube_mask == cube_mask && s_d3d.vp_fp[i].zs == zs &&
            s_d3d.vp_fp[i].unnorm_mask == unnorm_mask &&
            (!unnorm_mask || memcmp(s_d3d.vp_fp[i].unnorm_dim, unnorm_dim, sizeof(s_d3d.vp_fp[i].unnorm_dim)) == 0) &&
            s_d3d.vp_fp[i].shadow_mask == shadow_mask && s_d3d.vp_fp[i].k1803 == s_sf1803_fpk &&
            (!shadow_mask || memcmp(s_d3d.vp_fp[i].shadow, shadow, sizeof(s_d3d.vp_fp[i].shadow)) == 0)) {
            if (s_d3d.vp_fp[i].as_job && !sf_as_resolve(&s_d3d.vp_fp[i])) { s_as_last_pending = 1; return NULL; }   /* [sf-async] */
            return s_d3d.vp_fp[i].pso;
        }
    s_perf_pso_miss++;      /* falls through to a full decompile + D3DCompile */
    /* PSOMISSDBG=1: on a miss, name the key field that differs from an existing
     * entry for the same program. "the cache misses" is not actionable; "it
     * misses on ucode_hash" is. */
    /* HASHDBG=1: how many DISTINCT ucode hashes each program produces. Inline
     * constants are patched into the shader bytes, so a program whose constants
     * animate yields a new hash -- and a new pipeline -- every time. */
    { static int hd = -1;
      if (hd < 0) { const char* e = getenv("HASHDBG"); hd = e ? atoi(e) : 0; }
      if (hd) { static u32 fps[32]; static u32 cnt[32]; static int nf = 0;
        int idx = -1;
        for (int i = 0; i < nf; i++) if (fps[i] == fp_addr) idx = i;
        if (idx < 0 && nf < 32) { idx = nf++; fps[idx] = fp_addr; cnt[idx] = 0; }
        if (idx >= 0) { cnt[idx]++;
          if ((cnt[idx] % 200) == 0)
            fprintf(stderr, "[HASHDBG] fp=0x%X has produced %u distinct compiles%c",
                    fp_addr, cnt[idx], 10); } } }
    { static int md = -1;
      if (md < 0) { const char* e = getenv("PSOMISSDBG"); md = e ? atoi(e) : 0; }
      if (md) { static int n = 0;
        for (int i = 0; i < s_d3d.vp_fp_n && n < 12; i++) {
            VPFPEntry* q = &s_d3d.vp_fp[i];
            if (q->fp_addr != fp_addr) continue;
            n++;
            fprintf(stderr, "[PSOMISS] fp=0x%X differs:%s%s%s%s%s%s%s%s%c", fp_addr,
                    q->vs_idx != vs_idx        ? " vs_idx"     : "",
                    q->vs_hash != vs_hash      ? " vs_hash"    : "",
                    (vs_idx < 0 && q->gen != s_d3d.vp_gen) ? " gen"        : "",
                    q->blend != blend          ? " blend"      : "",
                    q->nrt != nrt              ? " nrt"        : "",
                    q->rtfmt != (u32)rtfmt     ? " rtfmt"      : "",
                    q->ucode_hash != uhash     ? " ucode_hash" : "",
                    q->cube_mask != cube_mask  ? " cube_mask"  : "", 10);
            break;
        } } }
    /* CUBEKEYDBG=1: which (program, cube mask) pairs are being compiled. If one
     * program shows several masks, the mask is unstable and is the reason the
     * pipeline cache thrashes with cube support on. */
    { static int ck = -1;
      if (ck < 0) { const char* e = getenv("CUBEKEYDBG"); ck = e ? atoi(e) : 0; }
      if (ck) { static u32 seen[64][2]; static int ns = 0; int known = 0;
        for (int i = 0; i < ns; i++)
            if (seen[i][0] == fp_addr && seen[i][1] == cube_mask) known = 1;
        if (!known && ns < 64) { seen[ns][0] = fp_addr; seen[ns][1] = cube_mask; ns++;
            fprintf(stderr, "[CUBEKEY] fp=0x%X cube_mask=0x%X (distinct pairs=%d)%c",
                    fp_addr, cube_mask, ns, 10); } } }
    static char hlsl[RSX_FP_HLSL_BUFFER_SIZE];
    /* The third parameter is the SET_SHADER_CONTROL word; its 0x40 bit picks
     * the export registers (r0/r2/r3/r4 for 32-bit, h0/h4/h6/h8 for 16-bit).
     * Each draw records that bit (fp_ctrl, also part of the pipeline key), so
     * pass it rather than letting the decompiler guess from "was r0 written".
     * The guess fails on a program that uses r0 as a temp and exports through
     * h0: God of War HD's 2x-AA resolve computes (B-A)/2 in r0 and the average
     * in h0, and with r0 exported every 3D frame came out black. The depth
     * export bits come with it: the same resolve writes the scene depth it
     * reads from the AA depth surface into the resolved one, and without them
     * it wrote the quad's own depth there, so every depth-tested pass after it
     * (shadows, fog, rain, glows) was rejected.
     * RSX_FP_CTRL_AUTO=1 restores the guess. */
    static int ctrl_auto = -1;
    if (ctrl_auto < 0) ctrl_auto = getenv("RSX_FP_CTRL_AUTO") ? 1 : 0;
    u32 fp_ctrl = ctrl_auto ? RSX_FP_CTRL_AUTO : (ctrl & 0xFFu);   /* [sf-srgb1798][sf-gamma1801] strip host bits (guest bits are 0x4E) */
    /* Depth-comparison units: the RSX compares the fetched depth with the
     * coordinate's reference in the texture unit (ADDRESS zfunc), so the
     * program reads a 0/1 (or PCF) result. Without the comparison the shader
     * read raw depth bytes as its shadow term. */
    int n = 0;
    { /* [sf-fpbuf] buffered decompile: inline constants come from b1 fp_k[] (per draw), not literals */
      static int fb_on = -1; if (fb_on < 0) { const char* e = getenv("SF_FPBUF_OFF"); fb_on = (e && atoi(e)) ? 0 : 1;
          fprintf(stderr, "[sf-fpbuf] fragment constants from the per-draw buffer %s%c", fb_on ? "ON" : "OFF (SF_FPBUF_OFF)", 10); }
      u32 kc = 0;
      if (fb_on) {
          n = shadow_mask ? rsx_fp_decompile_buffered_shadow_ex(fpsrc, 4096, fp_ctrl, 0u, shadow, hlsl, sizeof(hlsl), &kc)
                          : rsx_fp_decompile_buffered_ex(fpsrc, 4096, fp_ctrl, 0u, hlsl, sizeof(hlsl), &kc);
          char* cb0 = (n > 0 && kc <= 64) ? strstr(hlsl, "cbuffer PSConstants : register(b1) {" ) : NULL;
          char* cb1 = cb0 ? strstr(cb0, "};\n") : NULL;
          if (cb1) {
              cb1 += 3;
              const u32 fpk = s_sf1803_fpk; const int bottom = (fpk & (1u << 23)) != 0;
              char nb[320]; const int k = snprintf(nb, sizeof nb,
                  "/*sfk*/cbuffer rsx_fpcb : register(b1) { float4 rsx_texscale_b1[4]; float4 rsx_alphatest; float4 fp_constants[64]; };\n"
                  "static const float4 fp_alpha = float4(0.0, %u.0, %s, 0.0);\n",
                  bottom ? ((fpk >> 10) & 0xFFFu) : 0u, (bottom && (fpk & (1u << 22))) ? "-0.5" : "0.0");
              const size_t len = strlen(hlsl), ol = (size_t)(cb1 - cb0);
              if (k > 0 && len - ol + (size_t)k + 1 < sizeof(hlsl)) { memmove(cb0 + k, cb1, len - (size_t)(cb1 - hlsl) + 1); memcpy(cb0, nb, (size_t)k); }
              else n = 0;
          } else n = 0;   /* > 64 constants or unexpected text: literal path below */
      }
      if (n <= 0)
          n = shadow_mask
              ? rsx_fp_decompile_shadow_ex(fpsrc, 4096, fp_ctrl, 0u, shadow, hlsl, sizeof(hlsl))
              : rsx_fp_decompile(fpsrc, 4096, fp_ctrl, hlsl, sizeof(hlsl));
    }
    if (n <= 0) { static int _e=0; if(PS3_LOG_FIRST(_e, 16)) printf("[FP] decompile fail (fp=0x%08X)\n", fp_addr); return NULL; }
    if (unnorm_mask) {
        rsx_fp_apply_unnorm_scale(hlsl, sizeof(hlsl), unnorm_mask, (const u32 (*)[3])unnorm_dim, cube_mask, 0);
    }
    if (ctrl & 0x0FFFFF00u) {   /* [sf-gamma1801] */
        const int gw = sf_apply_tex_gamma(hlsl, sizeof(hlsl), ctrl);
        static int _gn = 0;
        if (_gn < 24) { _gn++;
            fprintf(stderr, "[sf-gamma1801] fp=0x%08X gamma ctrl 0x%08X: %d fetch(es) decoded%s%c",
                    fp_addr, ctrl, gw, gw < 0 ? " FAILED" : "", 10); }
    }
    /* [sf-srgb1798] SHADER_PACKER sRGB output: encode RGB linear->sRGB as the ROP does. */
    if (ctrl & 0x80000000u) {
        const int sr = rsx_fp_apply_srgb_output(hlsl, sizeof(hlsl));
        static int _sn = 0;
        if (_sn < 24) { _sn++;
            fprintf(stderr, "[sf-srgb1798] fp=0x%08X srgb output %s (ctrl 0x%08X)%c",
                    fp_addr, sr == 1 ? "applied" : "FAILED", ctrl, 10); }
    }
    /* FP_LIST=1: every program the title actually compiles, with its size. A
     * fragment program that hangs the GPU shows up here as an implausible
     * instruction count long before it shows up as a TDR. */
    { static int fl = -1; if (fl < 0) fl = getenv("FP_LIST") ? 1 : 0;
      if (fl) fprintf(stderr, "[FPLIST] fp=0x%08X instrs=%d hlsl=%u bytes%c",
                      fp_addr, n, (unsigned)strlen(hlsl), 10); }
    /* FP_DUMP=<n>: the first n compiled programs (1 = the old default of 4). */
    if (getenv("FP_DUMP")) { static int _d=0, _cap=-1;
      if (_cap < 0) { _cap = atoi(getenv("FP_DUMP")); if (_cap <= 1) _cap = 4; }
      if (PS3_LOG_FIRST(_d, _cap)) {
        FILE* f = fopen("fp_dump.hlsl", _d==1 ? "w" : "a");
        if (f) {
            const u8* uc = fpsrc;
            fprintf(f, "/* fp_addr=0x%08X vmoff=0x%08X raw:", fp_addr, off);
            for (int _b = 0; _b < 32; _b++) fprintf(f, " %02X", uc[_b]);
            fprintf(f, " */\n%s\n", hlsl); fclose(f);
        } } }

    /* FP_PICK=<hex fp_addr>: write just that program, whatever order it compiles
     * in. fp_dump.hlsl keeps only the first four, same trap as vp2_dump.hlsl. */
    { static const char* fpk = (const char*)1; static u32 wantf = 0; static int done = 0;
      if (fpk == (const char*)1) { fpk = getenv("FP_PICK");
                                   wantf = fpk ? (u32)strtoul(fpk, NULL, 16) : 0; }
      if (wantf && !done && fp_addr == wantf) { done = 1;
          FILE* f = fopen("duck_fp.hlsl", "w");
          if (f) { fprintf(f, "/* fp_addr=0x%08X, %d instrs */%s", fp_addr, n, hlsl);
                   fclose(f); }
          fprintf(stderr, "[DUCKFP] wrote duck_fp.hlsl (fp=0x%08X, %d instrs)%c",
                  fp_addr, n, 10);
      } }

    /* Debug FP_ONE=<hex fp_addr>: force that program's colour output to
     * all-ones (e.g. wave's colour-detect -> full mask -> island borders
     * everywhere -> the water sim must visibly radiate if it works). */
    { const char* f1 = getenv("FP_ONE");
      if (f1 && (u32)strtoul(f1, NULL, 16) == fp_addr) {
          /* Match the assignment, not one exact spelling of it: the final
           * register is r[N] for some programs and h[N] for others, and the old
           * fixed "= r[0];" anchor silently did nothing for every h[] shader --
           * so this switch appeared to have no effect and was useless for
           * identifying which program draws what. Rewrite the expression with a
           * proper length-changing splice. */
          char* rp = strstr(hlsl, "_po.c0 = ");
          if (rp) {
              char* semi = strchr(rp, ';');
              if (semi) {
                  static const char rep[] = "_po.c0 = (1.0).xxxx";
                  size_t oldlen = (size_t)(semi - rp), newlen = sizeof(rep) - 1;
                  size_t tail = strlen(semi) + 1;
                  if ((rp - hlsl) + newlen + tail < sizeof(hlsl)) {
                      memmove(rp + newlen, semi, tail);
                      memcpy(rp, rep, newlen);
                  }
                  (void)oldlen;
              }
          }
      } }
    /* FP_TEX=1: make every program output its unit-0 texture sample verbatim.
     * Separates "the texture is wrong" from "the shading tints it" in one run,
     * without having to identify which program draws which surface first. */
    /* FP_SHOW=<hlsl expr>: replace a program's colour output with an arbitrary
     * expression (e.g. FP_SHOW=h[1]) so an intermediate register can be looked
     * at directly. Restrict with FP_TEX_FP=<hex>. Reading a 69-instruction
     * shader to guess which term carries a bad value is slower and less certain
     * than displaying the terms. */
    /* FP_KILL=<hex fp_addr>: make that program discard every fragment, so what
     * it covers becomes visible. Distinguishes "this surface shades black" from
     * "this surface is correct and something else is missing behind it". */
    { const char* kf = getenv("FP_KILL");
      if (kf && (u32)strtoul(kf, NULL, 16) == fp_addr) {
          char* rp = strstr(hlsl, "PSOut _po;");
          if (rp) {
              const char* ins = "discard; ";
              size_t nl = strlen(ins), tail = strlen(rp) + 1;
              if ((size_t)(rp - hlsl) + nl + tail < sizeof(hlsl)) {
                  memmove(rp + nl, rp, tail);
                  memcpy(rp, ins, nl);
                  fprintf(stderr, "[FPKILL] fp=0x%X discards%c", fp_addr, 10);
              }
          }
      } }
    { const char* sh = getenv("FP_SHOW");
      const char* only = getenv("FP_TEX_FP");
      if (sh && (!only || (u32)strtoul(only, NULL, 16) == fp_addr)) {
          char* rp = strstr(hlsl, "_po.c0 = ");
          if (rp) { char* semi = strchr(rp, ';');
            if (semi) {
                char rep[256];
                snprintf(rep, sizeof rep, "_po.c0 = float4((%s).xyz, 1.0)", sh);
                size_t newlen = strlen(rep), tail = strlen(semi) + 1;
                if ((size_t)(rp - hlsl) + newlen + tail < sizeof(hlsl)) {
                    memmove(rp + newlen, semi, tail);
                    memcpy(rp, rep, newlen);
                    fprintf(stderr, "[FPSHOW] fp=0x%X output replaced with %s%c",
                            fp_addr, sh, 10);
                }
            } }
      } }
    /* Retarget the samplers the guest bound as CUBE textures. The decompiler
     * always emits 2D samplers; a cube is sampled with a 3-component direction
     * and no texel-scale, and the emitted coordinate always ends in the fixed
     * tail ".xy * rsx_texscale[N].xy", so both edits are exact replacements. */
    if (cube_mask) {
        for (int _u = 0; _u < 4; _u++) {
            if (!(cube_mask & (1u << _u))) continue;
            char f1[64], r1[64], f2[64], r2[64];
            snprintf(f1, sizeof f1, "Texture2D    rsx_tex%d", _u);
            snprintf(r1, sizeof r1, "TextureCube  rsx_tex%d", _u);
            hlsl_replace_all(hlsl, sizeof hlsl, f1, r1);
            snprintf(f1, sizeof f1, "Texture2D rsx_tex%d", _u);
            snprintf(r1, sizeof r1, "TextureCube rsx_tex%d", _u);
            hlsl_replace_all(hlsl, sizeof hlsl, f1, r1);
            snprintf(f2, sizeof f2, ".xy * rsx_texscale[%d].xy", _u);
            snprintf(r2, sizeof r2, ".xyz");
            hlsl_replace_all(hlsl, sizeof hlsl, f2, r2);
        }
        { static int _n = 0; if (PS3_LOG_FIRST(_n, 4))
            fprintf(stderr, "[CUBE] fp=0x%X compiled with cube units mask 0x%X%c",
                    fp_addr, cube_mask, 10); }
    }
    /* FP_IDCOLOR=1: give every fragment program a distinct flat colour derived
     * from its address. One frame then shows which program paints which surface,
     * instead of one run per candidate to test them by elimination. */
    if (getenv("FP_IDCOLOR") && !strstr(hlsl, "_po.c0 = ")) {
        /* The current decompiler ends main with "float4 _o = r[0]; return ..."
         * (or per-target _oN for MRT), so the "_po.c0 =" splice below never
         * matched and the mode silently did nothing. Recolour the RGB just
         * before the final return; alpha is kept so alpha-tested cards keep
         * their shape. Diagnostic only. */
        u32 hsh = fp_addr * 2654435761u;
        hsh ^= hsh >> 13; hsh *= 0x5BD1E995u; hsh ^= hsh >> 15;
        float cr = (float)(((hsh >> 16) & 0x7F) | 0x80) / 255.0f;
        float cg = (float)(((hsh >>  8) & 0x7F) | 0x80) / 255.0f;
        float cb = (float)(((hsh      ) & 0x7F) | 0x80) / 255.0f;
        char* ret = NULL;
        for (char* q = strstr(hlsl, "    return "); q; q = strstr(q + 1, "    return ")) ret = q;
        const int mrt = strstr(hlsl, "struct PSOutput {") != NULL;
        char ins[128];
        int n = snprintf(ins, sizeof ins, "    %s.rgb = float3(%.3f,%.3f,%.3f);\n",
                         mrt ? "_out.t0" : "_o", cr, cg, cb);
        size_t len = strlen(hlsl);
        if (ret && n > 0 && len + (size_t)n + 1 < sizeof(hlsl)) {
            memmove(ret + n, ret, len - (size_t)(ret - hlsl) + 1);
            memcpy(ret, ins, (size_t)n);
            fprintf(stderr, "[FPID] fp=0x%X -> rgb(%.0f,%.0f,%.0f)%c", fp_addr, cr*255, cg*255, cb*255, 10);
        }
    }
    if (getenv("FP_IDCOLOR")) {
        char* rp = strstr(hlsl, "_po.c0 = ");
        if (rp) {
            char* semi = strchr(rp, ';');
            if (semi) {
                /* Mix properly: every fp address in a title tends to share low
                 * bits (they all end 0x01/0x81 here), so a single multiply left
                 * one channel constant across all programs and made distinct
                 * shaders look like the same colour. */
                u32 hsh = fp_addr * 2654435761u;
                hsh ^= hsh >> 13; hsh *= 0x5BD1E995u; hsh ^= hsh >> 15;
                /* Force the top bit on in each channel: a hash that happens to
                 * land near black is indistinguishable from "this surface was
                 * never painted", which is the exact question the mode exists
                 * to answer. */
                float cr = (float)(((hsh >> 16) & 0x7F) | 0x80) / 255.0f;
                float cg = (float)(((hsh >>  8) & 0x7F) | 0x80) / 255.0f;
                float cb = (float)(((hsh      ) & 0x7F) | 0x80) / 255.0f;
                char rep[128];
                snprintf(rep, sizeof rep, "_po.c0 = float4(%.3f,%.3f,%.3f,1.0)", cr, cg, cb);
                size_t newlen = strlen(rep), tail = strlen(semi) + 1;
                if ((size_t)(rp - hlsl) + newlen + tail < sizeof(hlsl)) {
                    memmove(rp + newlen, semi, tail);
                    memcpy(rp, rep, newlen);
                    fprintf(stderr, "[FPID] fp=0x%X -> rgb(%.0f,%.0f,%.0f)%c",
                            fp_addr, cr*255, cg*255, cb*255, 10);
                }
            }
        }
    }
    /* FP_TEX=<unit>: output that unit's sample verbatim. FP_TEX_FP=<hex> limits
     * it to one program, so one surface can be inspected without repainting the
     * whole scene. FP_TEX_UV=1 samples with the same texcoord the program uses
     * for that unit rather than tc0. */
    if (getenv("FP_TEX") && (!getenv("FP_TEX_FP") ||
        (u32)strtoul(getenv("FP_TEX_FP"), NULL, 16) == fp_addr)) {
        int _un = atoi(getenv("FP_TEX"));
        if (_un < 0 || _un > 3) _un = 0;
        char* rp = strstr(hlsl, "_po.c0 = ");
        if (rp) {
            char* semi = strchr(rp, ';');
            if (semi) {
                char rep[160];
                /* FP_TEX_UV=1: sample at a fixed centre UV instead of the
                 * interpolated texcoord. If the texture is populated but the
                 * texcoords never arrive, the normal path samples texel (0,0)
                 * -- usually black -- and looks exactly like an empty texture.
                 * This tells the two apart. */
                if (getenv("FP_TEX_UV"))
                    snprintf(rep, sizeof rep,
                             "_po.c0 = rsx_tex%d.Sample(rsx_samp%d, float2(0.5, 0.5))",
                             _un, _un);
                else
                snprintf(rep, sizeof rep,
                         "_po.c0 = rsx_tex%d.Sample(rsx_samp%d, input.tc0.xy * rsx_texscale[%d].xy)",
                         _un, _un, _un);
                size_t newlen = strlen(rep), tail = strlen(semi) + 1;
                fprintf(stderr, "[FP_TEX] program 0x%X rewritten to sample unit %d%c",
                        fp_addr, _un, 10);
                if ((size_t)(rp - hlsl) + newlen + tail < sizeof(hlsl)) {
                    memmove(rp + newlen, semi, tail);
                    memcpy(rp, rep, newlen);
                }
            }
        }
    }
    /* FP_FORCE=1: replace the translated body with solid magenta -- isolates
     * geometry/transform problems from texture/blend problems. */
    if (getenv("FP_FORCE")) {
        char* rp = strstr(hlsl, "return r[0];");
        if (rp) memcpy(rp, "return float4(1,0,1,1)", 23);
    }
    /* RSX fixed-function alpha test (SET_ALPHA_TEST_ENABLE/FUNC/REF). D3D12 has
     * none, so every guest program gets a dynamic test on its colour-0 alpha,
     * driven by the per-draw b1 slot that fpcb_write fills (x = enable,
     * y = ref/255, z = func & 7: NEVER LESS EQUAL LEQUAL GREATER NOTEQUAL
     * GEQUAL ALWAYS). The slot was written for every draw, but nothing read it:
     * Strikeforce's grass and tree cards (GREATER, ref 0x20) drew as solid
     * squares and its light shafts as opaque sheets. */
    if (!strstr(hlsl, "register(b1)") || strstr(hlsl, "/*sfk*/")) {   /* [sf-fpbuf] */
        char* mainp = strstr(hlsl, "float4 main(PSInput input)");
        const char* outa = "_o.a";
        if (!mainp) { mainp = strstr(hlsl, "struct PSOutput {"); outa = "_o0.a"; }
        char* ret = NULL;
        for (char* q = strstr(hlsl, "    return "); q; q = strstr(q + 1, "    return ")) ret = q;
        if (mainp && ret && ret > mainp && (outa[2] != '0' || strstr(hlsl, "float4 _o0 ="))) {
            static const char cb[] =
                "cbuffer rsx_fpcb : register(b1) { float4 rsx_texscale_b1[4]; float4 rsx_alphatest; };\n";
            char test[512];
            const int tn = snprintf(test, sizeof test,
                "    if (rsx_alphatest.x > 0.5) { const float _ra = %s, _rr = rsx_alphatest.y;"
                " const int _rf = (int)rsx_alphatest.z; bool _rp = true;"
                " if (_rf == 0) _rp = false; else if (_rf == 1) _rp = _ra < _rr;"
                " else if (_rf == 2) _rp = _ra == _rr; else if (_rf == 3) _rp = _ra <= _rr;"
                " else if (_rf == 4) _rp = _ra > _rr; else if (_rf == 5) _rp = _ra != _rr;"
                " else if (_rf == 6) _rp = _ra >= _rr; if (!_rp) discard; }\n", outa);
            const size_t len = strlen(hlsl), cbn = strstr(hlsl, "/*sfk*/") ? 0 : sizeof cb - 1;   /* [sf-fpbuf] b1 already declared */
            if (tn > 0 && len + cbn + (size_t)tn + 1 < sizeof(hlsl)) {
                const size_t a = (size_t)(mainp - hlsl), b = (size_t)(ret - hlsl);
                memmove(hlsl + b + cbn + tn, hlsl + b, len - b + 1);
                memcpy(hlsl + b + cbn, test, (size_t)tn);
                memmove(hlsl + a + cbn, hlsl + a, b - a);
                memcpy(hlsl + a, cb, cbn);
            }
        }
    }
    if (RS() > 1 && strstr(hlsl, "_rsx_wpos(input.position)")) {   /* [sf-rscale] WPOS counts guest pixels */
        static const char* const ents[] = { "main(PSInput input) : SV_TARGET {\n", "main(PSInput input) {\n" };
        char* body = NULL; for (int q = 0; q < 2 && !body; q++) { char* at = strstr(hlsl, ents[q]); if (at) body = at + strlen(ents[q]); }
        char line[96]; const int n = snprintf(line, sizeof line, "    input.position.xy = input.position.xy / %u.0;\n", RS());
        const size_t len = strlen(hlsl);
        if (body && n > 0 && len + (size_t)n + 1 < sizeof(hlsl)) { memmove(body + n, body, len - (size_t)(body - hlsl) + 1); memcpy(body, line, (size_t)n);
            static int _w = 0; if (_w < 8) { _w++; fprintf(stderr, "[sf-rscale] WPOS program 0x%08X: position / %u%c", fp_addr, RS(), 10); } }
    }
    sf1803_fp_patch(hlsl, sizeof(hlsl), s_sf1803_fpk);   /* [sf-texcc1803][sf-winorigin1803] */
    if (cull & 0x20u) {   /* [sf-1805] SHADE_MODEL FLAT: colours are not interpolated */
        const int had = strstr(hlsl, "float4 col0 : COLOR0; float4 col1 : COLOR1;") != NULL;
        hlsl_replace_all(hlsl, sizeof(hlsl), "float4 col0 : COLOR0; float4 col1 : COLOR1;",
                         "nointerpolation float4 col0 : COLOR0; nointerpolation float4 col1 : COLOR1;");
        static int n = 0; if (n < 8) { n++; fprintf(stderr, "[sf-1805] flat shading fp=0x%08X %s%c", fp_addr, had ? "applied" : "NOT applied (input layout differs)", 10); }
    }
    ID3DBlob* pb = NULL; ID3DBlob* e = NULL;
    const int as_on = sf_as_enabled();   /* [sf-async] */
    int as_defer = 0;
    HRESULT hr;
    if (as_on) {   /* [sf-async] cached bytecode only; a miss is compiled by a worker thread */
        hr = sf_sc_compile_ex(hlsl, strlen(hlsl), "guest_fp", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &e, 1);
        if (FAILED(hr) || !pb) {
            if (pb) { pb->lpVtbl->Release(pb); pb = NULL; }
            if (e) { e->lpVtbl->Release(e); e = NULL; }
            as_defer = 1; hr = S_OK;
        }
    } else
        hr = D3DCompile(hlsl, strlen(hlsl), "guest_fp", NULL, NULL,
                        "main", "ps_5_0", 0, 0, &pb, &e);
    if (!as_defer && (FAILED(hr) || !pb)) {
        static int _e2=0; if (PS3_LOG_FIRST(_e2, 16))
            printf("[FP] PS compile FAIL (fp=0x%08X): %s\n", fp_addr,
                   e ? (const char*)e->lpVtbl->GetBufferPointer(e) : "?");
        if (e) e->lpVtbl->Release(e);
        return NULL;
    }
    if (e) e->lpVtbl->Release(e);

    D3D12_INPUT_ELEMENT_DESC il[16];
    for (int _i = 0; _i < 16; _i++) {
        il[_i].SemanticName = "ATTR"; il[_i].SemanticIndex = _i;
        il[_i].Format = DXGI_FORMAT_R32G32B32A32_FLOAT; il[_i].InputSlot = 0;
        il[_i].AlignedByteOffset = (UINT)(_i * 16);
        if (saud_vtxpack_on()) { il[_i].InputSlot = (UINT)_i; il[_i].AlignedByteOffset = 0; }   /* [saud-vtxpack] */
        il[_i].InputSlotClass = D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA;
        il[_i].InstanceDataStepRate = 0;
    }
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
    pd.pRootSignature = s_d3d.vp_root_sig;
    pd.VS.pShaderBytecode = vsb->lpVtbl->GetBufferPointer(vsb);
    pd.VS.BytecodeLength  = vsb->lpVtbl->GetBufferSize(vsb);
    pd.PS.pShaderBytecode = pb ? pb->lpVtbl->GetBufferPointer(pb) : NULL;   /* [sf-async] NULL: the worker compiles it */
    pd.PS.BytecodeLength  = pb ? pb->lpVtbl->GetBufferSize(pb) : 0;
    pd.InputLayout.pInputElementDescs = il; pd.InputLayout.NumElements = 16;
    pd.RasterizerState.FillMode = (((cull >> 3) & 3u) == 1u) ? D3D12_FILL_MODE_WIREFRAME : D3D12_FILL_MODE_SOLID;   /* [sf-1805] */
    /* Guest face culling. CULL_OFF=1 forces double-sided, the old
     * unconditional behaviour -- geometry that vanishes under culling is a
     * winding/front-face problem, not a missing draw. */
    { static int _co = -1; if (_co < 0) _co = getenv("CULL_OFF") ? 1 : 0;
      pd.RasterizerState.CullMode = (!_co && (cull & 1u))
          ? ((cull & 2u) ? D3D12_CULL_MODE_FRONT : D3D12_CULL_MODE_BACK)
          : D3D12_CULL_MODE_NONE;
      /* CULL_FLIP=1: invert the front-face convention. Our VP path may hand
       * D3D the opposite winding from the guest's, in which case honouring
       * CULL_FACE culls exactly the faces it should keep. */
      static int _cfl = -1; if (_cfl < 0) _cfl = getenv("CULL_FLIP") ? 1 : 0;
      pd.RasterizerState.FrontCounterClockwise =
          (((cull & 4u) ? 1 : 0) ^ _cfl) ? TRUE : FALSE; }
    /* Blend per the guest's packed key (see rsx_blend_key): dbgfont text needs
     * straight alpha; demosaic's effect passes blend OFF; DeferredShading's
     * light accumulation is additive ONE,ONE. */
    pd.BlendState.RenderTarget[0].BlendEnable    = (blend & 1) ? TRUE : FALSE;
    pd.BlendState.RenderTarget[0].SrcBlend       = (blend & 0x38000001u) ? (D3D12_BLEND)((blend >> 1)  & 0x1F) : D3D12_BLEND_ONE;
    pd.BlendState.RenderTarget[0].DestBlend      = (blend & 0x38000001u) ? (D3D12_BLEND)((blend >> 6)  & 0x1F) : D3D12_BLEND_ZERO;
    pd.BlendState.RenderTarget[0].BlendOp        = (blend & 0x38000001u) ? (D3D12_BLEND_OP)((blend >> 21) & 0x7) : D3D12_BLEND_OP_ADD;
    pd.BlendState.RenderTarget[0].SrcBlendAlpha  = (blend & 0x38000001u) ? (D3D12_BLEND)((blend >> 11) & 0x1F) : D3D12_BLEND_ONE;
    pd.BlendState.RenderTarget[0].DestBlendAlpha = (blend & 0x38000001u) ? (D3D12_BLEND)((blend >> 16) & 0x1F) : D3D12_BLEND_ZERO;
    pd.BlendState.RenderTarget[0].BlendOpAlpha   = (blend & 0x38000001u) ? (D3D12_BLEND_OP)((blend >> 24) & 0x7) : D3D12_BLEND_OP_ADD;
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = UINT_MAX;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = (UINT)nrt;
    for (int _r = 0; _r < nrt; _r++) {
        pd.RTVFormats[_r] = rtfmt;
        /* Zero-init leaves RenderTargetWriteMask 0 on secondary targets --
         * every MRT-B write would be masked off. Mirror RT0's blend state. */
        pd.BlendState.RenderTarget[_r] = pd.BlendState.RenderTarget[0];
        /* [sf-1805] targets B..D blend only when BLEND_ENABLE_MRT says so (blend key bits 27..29). */
        if (_r > 0 && sf1805_mrtblend_on())
            pd.BlendState.RenderTarget[_r].BlendEnable = ((blend >> (26 + _r)) & 1u) ? TRUE : FALSE;
    }
    /* [sf-1805] without IndependentBlendEnable D3D12 applies RenderTarget[0] (blend AND write mask) to every target. */
    if (nrt > 1 && sf1805_mrtblend_on()) pd.BlendState.IndependentBlendEnable = TRUE;
    /* Guest colour write mask (RGBA nibble, already D3D-ordered). cmask is 0xF
     * by default (unset colour_mask register decodes to all-on); a literal 0
     * therefore means the guest EXPLICITLY masked every channel -- a depth-only
     * pass (e.g. DeferredShading's shadow-map generation). Honour it: forcing 0
     * back to 0xF splatters the depth pass's fragment colour onto the target. */
    /* CMASK_FORCE=1: ignore the guest colour mask (write RGBA on every draw).
     * A mis-decoded mask makes geometry rasterize correctly and write nothing,
     * which is indistinguishable from "the draw never happened". */
    { static int _cf = -1; if (_cf < 0) _cf = getenv("CMASK_FORCE") ? 1 : 0;
      if (_cf) cmask = 0xFFFFu; }
    for (int _r = 0; _r < nrt; _r++)
        pd.BlendState.RenderTarget[_r].RenderTargetWriteMask = (UINT8)((cmask >> (4 * _r)) & 0xF);
    pd.DSVFormat = DXGI_FORMAT_D24_UNORM_S8_UINT;
    /* Guest depth/stencil state (rsx_zs_key). This was a fixed LESS_EQUAL
     * depth test with writes and no stencil, whatever the title set: God of
     * War HD's stencil shadow volumes then marked nothing and its shadow pass,
     * a full-screen reverse-subtract quad meant only for the marked pixels,
     * darkened the whole frame. */
    {
        D3D12_DEPTH_STENCIL_DESC* ds = &pd.DepthStencilState;
        ds->DepthEnable    = (zs & 1u) ? TRUE : FALSE;
        ds->DepthWriteMask = (zs & 2u) ? D3D12_DEPTH_WRITE_MASK_ALL : D3D12_DEPTH_WRITE_MASK_ZERO;
        ds->DepthFunc      = (D3D12_COMPARISON_FUNC)(((zs >> 2) & 7u) + 1u);
        ds->StencilEnable  = (zs & (1u << 5)) ? TRUE : FALSE;
        ds->StencilReadMask  = (UINT8)(zs >> 32);
        ds->StencilWriteMask = (UINT8)(zs >> 40);
        ds->FrontFace.StencilFunc        = (D3D12_COMPARISON_FUNC)(((zs >> 6) & 7u) + 1u);
        ds->FrontFace.StencilFailOp      = (D3D12_STENCIL_OP)(((zs >> 9) & 7u) + 1u);
        ds->FrontFace.StencilDepthFailOp = (D3D12_STENCIL_OP)(((zs >> 12) & 7u) + 1u);
        ds->FrontFace.StencilPassOp      = (D3D12_STENCIL_OP)(((zs >> 15) & 7u) + 1u);
        ds->BackFace.StencilFunc         = (D3D12_COMPARISON_FUNC)(((zs >> 18) & 7u) + 1u);
        ds->BackFace.StencilFailOp       = (D3D12_STENCIL_OP)(((zs >> 21) & 7u) + 1u);
        ds->BackFace.StencilDepthFailOp  = (D3D12_STENCIL_OP)(((zs >> 24) & 7u) + 1u);
        ds->BackFace.StencilPassOp       = (D3D12_STENCIL_OP)(((zs >> 27) & 7u) + 1u);
    }
    { const u32 pi = (u32)((zs >> 48) & 0xFFu);   /* [sf-poly1800] guest polygon offset */
      if (pi && pi <= (u32)s_sf_pb_n) {
          static float scl = -1.0f;
          if (scl < 0.0f) { const char* e = getenv("POLY_UNITS_SCALE"); scl = e ? (float)atof(e) : 1.0f; if (scl < 0.0f) scl = 1.0f; }
          float ff, uu; memcpy(&ff, &s_sf_pb_tab[pi - 1][0], 4); memcpy(&uu, &s_sf_pb_tab[pi - 1][1], 4);
          const double ub = (double)uu * (double)scl;
          pd.RasterizerState.DepthBias = (INT)(ub > 2147483000.0 ? 2147483000.0 : ub < -2147483000.0 ? -2147483000.0 : ub);
          pd.RasterizerState.SlopeScaledDepthBias = ff;
          pd.RasterizerState.DepthBiasClamp = 0.0f;
          { static int _n = 0; if (PS3_LOG_FIRST(_n, 8))
              fprintf(stderr, "[sf-poly1800] PSO fp=0x%08X depth bias %d slope %g (pair %u)%c",
                      fp_addr, pd.RasterizerState.DepthBias, (double)ff, pi, 10); } } }
    /* DEPTH_OFF=1: drop the depth test for guest-FP draws, so submission order
     * alone decides what is on top. Paired with DRAW_LAST_TEX this puts one
     * object in front of everything and answers "is it merely occluded?" --
     * which reordering alone cannot, because a relocated draw still fails the
     * depth test against whatever is already in the buffer. Diagnostic. */
    { static int doff = -1;
      if (doff < 0) { const char* e = getenv("DEPTH_OFF"); doff = e ? atoi(e) : 0; }
      if (doff) { pd.DepthStencilState.DepthEnable = FALSE;
                  pd.DepthStencilState.DepthWriteMask = D3D12_DEPTH_WRITE_MASK_ZERO; } }
    pd.SampleDesc.Count = 1;

    ID3D12PipelineState* pso = NULL;
    sf_as_job* as_job = NULL;   /* [sf-async] */
    {   /* [sf-psolib] persistent pipeline library next to the shader cache (SF_PSOCACHE_OFF=1 = plain create) */
        static char lp[700]; static int lp_init = 0;
        if (!lp_init) { lp_init = 1; const char* d = sc_dir(); if (d && d[0]) snprintf(lp, sizeof lp, "%s\\sf_psolib_v1.bin", d); }
        if (as_on && !as_defer) {   /* [sf-async] both disk caches warm: load now (cheap); otherwise build in the background */
            hr = sfpso_load_only(s_d3d.device, lp[0] ? lp : NULL, &pd, &pso);
            if (FAILED(hr) || !pso) { if (pso) pso->lpVtbl->Release(pso); pso = NULL; as_defer = 1; }
            else s_as_sync_hits++;
        }
        if (as_defer) {
            as_job = sf_as_submit(s_d3d.device, lp[0] ? lp : NULL, &pd, hlsl, pb, fp_addr);
            hr = as_job ? S_OK : E_OUTOFMEMORY;
        } else if (!as_on)
            hr = sfpso_create(s_d3d.device, lp[0] ? lp : NULL, &pd, &pso, NULL);
    }
    if (pb) pb->lpVtbl->Release(pb);
    if (FAILED(hr)) {
        static int _e3=0; if (PS3_LOG_FIRST(_e3, 16)) printf("[FP] PSO FAIL (fp=0x%08X, 0x%08lX)\n", fp_addr, hr);
        return NULL;
    }
    if (pso) { static int _ok=0; if (PS3_LOG_FIRST(_ok, 32)) printf("[FP] guest FP pipeline ready (fp=0x%08X)\n", fp_addr); }
    if (pso) rdoc_name((ID3D12Object*)pso, "pso fp 0x%08X ucode %08X vs %d", fp_addr, uhash, vs_idx);

    /* insert (evict oldest when full) */
    if (s_d3d.vp_fp_n >= VP_FP_CACHE) {
        if (s_d3d.vp_fp[0].pso) s_d3d.vp_fp[0].pso->lpVtbl->Release(s_d3d.vp_fp[0].pso);
        if (s_d3d.vp_fp[0].as_job) { sf_as_unref(s_d3d.vp_fp[0].as_job); s_d3d.vp_fp[0].as_job = NULL; }   /* [sf-async] the worker keeps its own reference */
        memmove(&s_d3d.vp_fp[0], &s_d3d.vp_fp[1], sizeof(VPFPEntry) * (VP_FP_CACHE - 1));
        s_d3d.vp_fp_n = VP_FP_CACHE - 1;
    }
    s_d3d.vp_fp[s_d3d.vp_fp_n].fp_addr = fp_addr;
    s_d3d.vp_fp[s_d3d.vp_fp_n].vs_idx  = vs_idx;
    s_d3d.vp_fp[s_d3d.vp_fp_n].vs_hash = vs_hash;
    s_d3d.vp_fp[s_d3d.vp_fp_n].gen     = s_d3d.vp_gen;
    s_d3d.vp_fp[s_d3d.vp_fp_n].blend   = blend;
    s_d3d.vp_fp[s_d3d.vp_fp_n].nrt     = nrt;
    s_d3d.vp_fp[s_d3d.vp_fp_n].rtfmt   = (u32)rtfmt;
    s_d3d.vp_fp[s_d3d.vp_fp_n].ctrl    = ctrl;
    s_d3d.vp_fp[s_d3d.vp_fp_n].ucode_hash = uhash;
    s_d3d.vp_fp[s_d3d.vp_fp_n].cmask   = cmask;
    s_d3d.vp_fp[s_d3d.vp_fp_n].cull    = cull;
    s_d3d.vp_fp[s_d3d.vp_fp_n].cube_mask = cube_mask;
    s_d3d.vp_fp[s_d3d.vp_fp_n].unnorm_mask = unnorm_mask;
    if (unnorm_mask)
        memcpy(s_d3d.vp_fp[s_d3d.vp_fp_n].unnorm_dim, unnorm_dim, sizeof(s_d3d.vp_fp[s_d3d.vp_fp_n].unnorm_dim));
    else
        memset(s_d3d.vp_fp[s_d3d.vp_fp_n].unnorm_dim, 0, sizeof(s_d3d.vp_fp[s_d3d.vp_fp_n].unnorm_dim));
    s_d3d.vp_fp[s_d3d.vp_fp_n].zs      = zs;
    s_d3d.vp_fp[s_d3d.vp_fp_n].shadow_mask = shadow_mask;
    s_d3d.vp_fp[s_d3d.vp_fp_n].k1803 = s_sf1803_fpk;   /* [sf-1803] */
    if (shadow_mask)
        memcpy(s_d3d.vp_fp[s_d3d.vp_fp_n].shadow, shadow, sizeof(s_d3d.vp_fp[s_d3d.vp_fp_n].shadow));
    else
        memset(s_d3d.vp_fp[s_d3d.vp_fp_n].shadow, 0, sizeof(s_d3d.vp_fp[s_d3d.vp_fp_n].shadow));
    s_d3d.vp_fp[s_d3d.vp_fp_n].pso     = pso;
    s_d3d.vp_fp[s_d3d.vp_fp_n].as_job  = as_job;   /* [sf-async] */
    s_d3d.vp_fp_n++;
    if (as_job) {   /* [sf-async] give it what is left of this frame's wait budget, then report it as pending */
        VPFPEntry* ne = &s_d3d.vp_fp[s_d3d.vp_fp_n - 1];
        if (!sf_as_resolve(ne)) { s_as_last_pending = 1; return NULL; }
        return ne->pso;
    }
    return pso;
}

/* Upload the guest texture for a VP draw into a per-frame texture slot
 * (re-uploaded every frame: gcm/cube's plasma animates in guest memory).
 * Returns the slot index or -1. Must run while the command list is open,
 * before the draw passes. */
/* NV4097 TEXTURE_CONTROL1 component remap -> D3D12 Shader4ComponentMapping.
 * The crossbar decode itself is RSX semantics and lives in
 * rsx_texture_layout.c; all that is left here is packing the four selectors
 * into D3D12's word. Its force-zero/force-one encodings are 4 and 5, which is
 * what RSX_REMAP_ZERO/ONE already are, so the selectors pass straight through.
 *
 * out[] arrives in the crossbar's field order A,R,G,B; D3D12 wants
 * destR | destG<<3 | destB<<6 | destA<<9 | valid<<12. */
static u32 rsx_remap_to_d3d(u32 c1, u32 basef)
{
    u8 out[4];
    rsx_texture_component_remap(c1, basef, out);
    /* TEX_REMAP_ID=<n>: override the derived crossbar with a fixed mapping, to
     * test channel order directly. The resource holds the guest's A8R8G8B8
     * bytes straight through, so its components are (R=A, G=R, B=G, A=B) and
     * the shader needs destR=1, destG=2, destB=3, destA=0 to see real RGBA.
     *   1 = identity   2 = rotate (the ARGB fix)   3 = BGRA swap */
    { static int fixed = -1;
      if (fixed < 0) { const char* e = getenv("TEX_REMAP_ID"); fixed = e ? atoi(e) : 0; }
      if (fixed == 1) return 0u | (1u<<3) | (2u<<6) | (3u<<9) | (1u<<12);
      if (fixed == 2) return 1u | (2u<<3) | (3u<<6) | (0u<<9) | (1u<<12);
      if (fixed == 3) return 2u | (1u<<3) | (0u<<6) | (3u<<9) | (1u<<12); }
    /* D3D12 mapping: destR | destG<<3 | destB<<6 | destA<<9 | valid bit */
    { static int _rd = -1; if (_rd < 0) _rd = getenv("REMAPDBG") ? 1 : 0;
      if (_rd) { static u32 seen[32]; static int ns=0;
        u32 k = (basef << 16) | (c1 & 0xFFFFu); int f=0;
        for (int i2=0;i2<ns;i2++) if (seen[i2]==k) f=1;
        if (!f && ns<32) { seen[ns++]=k;
            fprintf(stderr, "[REMAP] basef=0x%02X c1=0x%04X -> destR=%u destG=%u destB=%u destA=%u%c",
                    basef, c1 & 0xFFFFu, out[1], out[2], out[3], out[0], 10); } } }
    return out[1] | (out[2] << 3) | (out[3] << 6) | (out[0] << 9) | (1u << 12);
}

/* Morton/Z-order texel offset for RSX swizzled textures (LN bit clear).
 * Interleaves x (even bit positions) and y (odd) until the smaller dimension's
 * bits run out, then the larger dimension's remaining bits ride above -- the
 * NV40 layout (matches RPCS3 convert_linear_swizzle). POT dims only, which is
 * what the hardware requires for swizzled textures. */

/* Sparse FNV-1a over a texture's source bytes -- enough to notice an animated
 * surface changing, cheap enough to run on every bind. Kept a function rather
 * than a statement-expression macro so the file still compiles under MSVC;
 * ps3recomp builds with clang-cl, but titles like Tokyo Jungle drive the build
 * through the Visual Studio generator. */
/* [sf-1804] CPU-written textures (the HLE movie player's frame buffers) carry a producer
 * generation: the player bumps it every time it writes a new frame into a buffer. The bind
 * path re-uploads such a texture when the generation moved, instead of trusting the sparse
 * 1024-sample checksum below -- a 1280x720 frame samples one word every 3600 bytes, so a
 * frame that differs only in small or dark regions (torch light, window glow, sparks) can
 * hash equal to the frame 4 buffers earlier and the GPU kept the OLD picture there.
 * MOVIETEX_OFF=1 restores the checksum-only rule. */
static struct { u32 lo, hi, gen; } s_sf1804_cpuw[16];
static u32 s_sf1804_slot_gen[VP_TEX_SLOTS];
static unsigned long long s_sf1804_reup = 0, s_sf1804_saved = 0;
static int sf1804_movietex_on(void)
{
    static int on = -1;
    if (on < 0) { const char* e = getenv("MOVIETEX_OFF"); on = !(e && *e && *e != '0');
                  fprintf(stderr, "[sf-1804] movie texture generation %s%c", on ? "ON" : "OFF (MOVIETEX_OFF)", 10); }
    return on;
}
void rsx_d3d12_cpu_texture_written(u32 ea, u32 bytes)
{
    for (int i = 0; i < 16; i++)
        if (s_sf1804_cpuw[i].hi && s_sf1804_cpuw[i].lo == ea) { s_sf1804_cpuw[i].gen++; if (!s_sf1804_cpuw[i].gen) s_sf1804_cpuw[i].gen = 1; return; }
    for (int i = 0; i < 16; i++)
        if (!s_sf1804_cpuw[i].hi) { s_sf1804_cpuw[i].lo = ea; s_sf1804_cpuw[i].hi = ea + bytes; s_sf1804_cpuw[i].gen = 1; return; }
}
static void sf1804_cpuw_forget(u32 ea)
{
    for (int i = 0; i < 16; i++) if (s_sf1804_cpuw[i].hi && s_sf1804_cpuw[i].lo == ea) s_sf1804_cpuw[i].lo = s_sf1804_cpuw[i].hi = s_sf1804_cpuw[i].gen = 0;
}
static u32 sf1804_cpugen(u32 off)
{
    for (int i = 0; i < 16; i++)
        if (s_sf1804_cpuw[i].hi && off >= s_sf1804_cpuw[i].lo && off < s_sf1804_cpuw[i].hi) return s_sf1804_cpuw[i].gen;
    return 0;
}
static u32 tex_csum(const u8* base, u32 nbytes)
{
    u32 h = 2166136261u;
    u32 step = nbytes > 4096u ? nbytes / 1024u : 4u;
    for (u32 i = 0; i + 3 < nbytes; i += step) {
        u32 w32; memcpy(&w32, base + i, sizeof w32);
        h ^= w32; h *= 16777619u;
    }
    return h;
}

/* The DXGI format a guest texture is uploaded as -- the DECODED image's, which
 * is not always the guest's: the packed 16-bit colour formats arrive unpacked
 * to RGBA8, and DEPTH24_D8 as a float. rsx_texture_layout.h says which class
 * each format byte lands in. The SRV over the upload must name the same one. */
static DXGI_FORMAT vp_tex_dxgi(u32 fmt)
{
    rsx_tex_layout tl;
    rsx_texture_layout(fmt, 4, 4, &tl);
    switch (tl.fmt) {
    case RSX_TEXFMT_R8G8B8A8:      return DXGI_FORMAT_R8G8B8A8_UNORM;
    case RSX_TEXFMT_R8G8:          return DXGI_FORMAT_R8G8_UNORM;
    case RSX_TEXFMT_BC1:           return DXGI_FORMAT_BC1_UNORM;
    case RSX_TEXFMT_BC2:           return DXGI_FORMAT_BC2_UNORM;
    case RSX_TEXFMT_BC3:           return DXGI_FORMAT_BC3_UNORM;
    case RSX_TEXFMT_R16:           return DXGI_FORMAT_R16_UNORM;
    case RSX_TEXFMT_R16G16:        return DXGI_FORMAT_R16G16_UNORM;
    case RSX_TEXFMT_R16G16F:       return DXGI_FORMAT_R16G16_FLOAT;
    case RSX_TEXFMT_R16G16B16A16F: return DXGI_FORMAT_R16G16B16A16_FLOAT;
    case RSX_TEXFMT_R32F:          return DXGI_FORMAT_R32_FLOAT;
    case RSX_TEXFMT_R32G32B32A32F: return DXGI_FORMAT_R32G32B32A32_FLOAT;
    default:                       return DXGI_FORMAT_R8_UNORM;
    }
}

/* [saud-texcache] T-116: slot index + same-guest-frame verification (SAUD_TEXCACHE_OFF=1 = old path). */
#define SAUD_TC_N 4096u
static short s_tc_idx[SAUD_TC_N];                         /* slot + 1, 0 = empty */
static unsigned long long s_tc_vframe[VP_TEX_SLOTS];      /* frame_count + 1 when the slot's bytes were verified */
static int saud_texcache_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SAUD_TEXCACHE_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 fprintf(stderr, "[saud-texcache] slot index + once-per-guest-frame texture checksum %s%c",
                         v ? "ON" : "OFF (SAUD_TEXCACHE_OFF=1)", 10); }
    return v;
}
static inline u32 saud_tc_hash(u32 k, u32 w, u32 h, u32 fmt, int cube, u32 pitch)
{
    u32 x = k * 2654435761u ^ (w * 40503u) ^ (h * 9973u) ^ (fmt << 20) ^ ((u32)cube << 31) ^ (pitch * 31u);
    x ^= x >> 15; x *= 0x2C1B3C6Du; x ^= x >> 12;
    return x & (SAUD_TC_N - 1u);
}
/* [saud-texperf] log-only counters (PERF=1). */
static unsigned long long s_tp_binds = 0, s_tp_usedhit = 0, s_tp_framehit = 0, s_tp_csum_n = 0, s_tp_csum_same = 0,
                          s_tp_up_n = 0, s_tp_idx_hit = 0;
static double s_tp_total = 0.0, s_tp_csum = 0.0, s_tp_up = 0.0, s_tp_up_t0 = 0.0;
static int vp_upload_tex_slot_impl(u32 off, u32 w, u32 h, u32 fmt, int cube, u32 mips, u32 pitch_arg);
static int vp_upload_tex_slot(u32 off, u32 w, u32 h, u32 fmt, int cube, u32 mips, u32 pitch_arg)
{
    if (!perf_on()) return vp_upload_tex_slot_impl(off, w, h, fmt, cube, mips, pitch_arg);
    const double t0 = perf_now();
    s_tp_up_t0 = 0.0; s_tp_binds++;
    const int r = vp_upload_tex_slot_impl(off, w, h, fmt, cube, mips, pitch_arg);
    const double t1 = perf_now();
    s_tp_total += t1 - t0;
    if (s_tp_up_t0 > 0.0) { s_tp_up += t1 - s_tp_up_t0; s_tp_up_n++; }
    return r;
}
static int vp_upload_tex_slot_impl(u32 off, u32 w, u32 h, u32 fmt, int cube, u32 mips, u32 pitch_arg)
{
    /* TEX_BUDGET=<n>: cap texture uploads per frame. Off by default -- it was
     * tried against the TDR and does not help, because PERF shows the upload
     * path costing 0.01s for 775 calls. Kept because it is the right lever if a
     * title ever does hit an upload-bound frame. */
    { static int budget = -1;
      if (budget < 0) { const char* e = getenv("TEX_BUDGET"); budget = e ? atoi(e) : 0; }
      if (budget > 0) {
          static u64 last_frame = ~0ull; static int used = 0;
          if (last_frame != (u64)s_d3d.frame_count) { last_frame = (u64)s_d3d.frame_count; used = 0; }
          if (++used > budget) return -1;   /* try again next frame */
      } }
    extern uint8_t* vm_base;

    if (!off || !w || !h || !vm_base || !s_d3d.srv_heap) return -1;
    /* Format classes (base = fmt & 0x9F). The LBP loading screen uses:
     * 0x85 A8R8G8B8 (swizzled UI art), 0x8B G8B8 (the 1024x2048 linear FONT
     * atlas -- without it no text renders at all), 0x86/87/88 DXT1/23/45
     * (512x512 detail/LUT layers bound at t1/t3 on every draw). */
    /* Format class, row sizes and swizzling are RSX semantics: rsx_texture_
     * layout.c owns them so the Metal backend can read a guest texture without
     * re-deriving any of it. Only the DXGI mapping below is ours. */
    rsx_tex_layout tl;
    rsx_texture_layout_pitched(fmt, w, h, pitch_arg, &tl);
    int argb = (tl.fmt == RSX_TEXFMT_R8G8B8A8);
    int dxt  = tl.compressed;
    /* Compressed rows are counted in blocks, so keep bpp at 1 for the byte
     * arithmetic the diagnostics below do. */
    u32 bpp = tl.compressed ? 1u : tl.bytes_per_texel;
    /* The DECODED image's format, which is not always the guest's: the packed
     * 16-bit colour formats arrive here unpacked to RGBA8, and DEPTH24_D8 as a
     * float. rsx_texture_layout.h says which class each format byte lands in. */
    DXGI_FORMAT dxfmt = vp_tex_dxgi(fmt);
    /* DXT data is stored as linear 4x4 block rows (compressed formats are
     * never Morton-swizzled on RSX). Row of blocks = (w/4)*blocksize. */
    u32 blkrow  = dxt ? tl.row_bytes : 0;
    u32 blkrows = dxt ? tl.rows      : 0;
    const u32 key_off = off;         /* lookup key: the offset as bound */
    /* Sparse checksum of a texture's source bytes -- enough to notice an
     * animated surface changing, cheap enough to run on every bind. */
    /* (portable helper tex_csum() -- see above; a statement-expression macro
     * here was a GCC/Clang extension MSVC rejects.) */
    #define TEX_CSUM(base, nbytes) tex_csum((base), (nbytes))
    int slot = -1, freeslot = -1;
    /* [saud-texcache] start the scan at the indexed slot when it holds exactly this texture (verified below by the
     * same field test as the scan): the first iteration then matches and returns or breaks. */
    const int tc_on = saud_texcache_on();
    const u32 tc_h = saud_tc_hash(key_off, w, h, fmt, cube, pitch_arg);
    int tc_start = 0;
    const int tc_lim = tc_on ? VP_TEX_SLOTS : 256;   /* [saud-texslots] slots in use */
    if (tc_on && s_tc_idx[tc_h] > 0 && s_tc_idx[tc_h] - 1 < tc_lim) {
        const int s0 = s_tc_idx[tc_h] - 1;
        const VPTexSlot* c0 = &s_d3d.vp_tex[s0];
        if (c0->res && c0->key == key_off && c0->w == w && c0->h == h && c0->fmt == fmt
            && c0->cube == cube && c0->pitch == pitch_arg) { tc_start = s0; s_tp_idx_hit++; }
    }
    for (int i = tc_start; i < tc_lim; i++) {
        VPTexSlot* c = &s_d3d.vp_tex[i];
        if (c->res && c->key == key_off && c->w == w && c->h == h && c->fmt == fmt
            && c->cube == cube && c->pitch == pitch_arg) {
            c->last_frame = s_d3d.frame_count;
            if (tc_on) s_tc_idx[tc_h] = (short)(i + 1);
            if (c->used) { s_tp_usedhit++; return i; }   /* already bound this batch */
            { static int nocache = -1;            /* TEX_NOCACHE=1: always re-upload */
              if (nocache < 0) { const char* e = getenv("TEX_NOCACHE");
                                 nocache = e ? atoi(e) : 0; }
              if (nocache) { slot = i; break; } }
            /* Held from an earlier frame: re-upload only if the guest bytes
             * changed. Most of this scene's textures are static, and converting
             * every one of them every frame was ~70% of the frame's CPU time. */
            /* [saud-texcache] verified (checksum or upload) earlier in this guest frame: a later flush batch of
             * the same frame does not checksum it again. The [sf-1804] producer generation still forces a redo. */
            if (tc_on && s_tc_vframe[i] == (unsigned long long)s_d3d.frame_count + 1ull) {
                int moved = 0;
                if (sf1804_movietex_on()) { u32 gq = sf1804_cpugen(c->off); if (gq && gq != s_sf1804_slot_gen[i]) moved = 1; }
                if (!moved) { c->used = 1; s_tp_framehit++; return i; }
            }
            u32 nb = dxt ? (blkrow * blkrows) : (w * h * bpp);
            const double tcs0 = perf_on() ? perf_now() : 0.0;
            u32 cs = TEX_CSUM(vm_base + c->off, nb);
            if (perf_on()) { s_tp_csum += perf_now() - tcs0; s_tp_csum_n++; if (cs == c->csum) s_tp_csum_same++; }
            /* [sf-1804] a CPU-written frame whose producer generation moved is new even if the sparse sum matches */
            if (sf1804_movietex_on()) { u32 gq = sf1804_cpugen(c->off);
                if (gq && gq != s_sf1804_slot_gen[i]) {
                    s_sf1804_reup++; if (cs == c->csum) s_sf1804_saved++;
                    if (s_sf1804_reup == 1 || s_sf1804_reup % 600 == 0)
                        fprintf(stderr, "[sf-1804] movie frame re-uploads %llu, of which checksum-equal (were shown stale before) %llu%c",
                                s_sf1804_reup, s_sf1804_saved, 10);
                    slot = i; break; } }
            if (cs == c->csum) { c->used = 1; s_tc_vframe[i] = (unsigned long long)s_d3d.frame_count + 1ull; return i; }
            slot = i; break;                      /* stale: fall through and redo */
        }
        /* A new texture takes an empty slot, else the one used least
         * recently. Taking the first slot not used this frame evicted
         * textures the next frame needed again. */
        if (!c->used && (freeslot < 0 ||
                         (s_d3d.vp_tex[freeslot].res &&
                          (!c->res || c->last_frame < s_d3d.vp_tex[freeslot].last_frame))))
            freeslot = i;
    }
    /* TEX_OFF_BIAS=1: sample the image one whole level-0 BELOW the bound offset.
     * Measured on the Rubber Ducky demo: at the bind offset every texture reads
     * as all-zero, while [off - w*h*bpp, off) holds the image (3800-4160 of 4298
     * sampled bytes non-zero, for four different textures at three sizes). So
     * the offset the guest programs points PAST level 0 rather than at it. */
    /* TEX_OFF_BIAS: 1 = one level-0 below the bound offset, 2 = one full MIP
     * CHAIN above it. The measured upload-to-bind deltas on the Rubber Ducky
     * demo are 0x2AAB00 for a 2MB level 0 and 0x555580 for a 4MB one -- both
     * exactly the mipmap pyramid total (L0 * 4/3), which is what the guest
     * reserves per texture. */
    { static int bias = -1;
      if (bias < 0) { const char* e = getenv("TEX_OFF_BIAS"); bias = e ? atoi(e) : 0; }
      if (bias == 1) { u32 sz = w * h * bpp; if (off > sz) off -= sz; }
      else if (bias >= 2) {
          u32 chain = 0;
          for (u32 mw = w, mh = h; mw && mh; mw >>= 1, mh >>= 1) {
              chain += mw * mh * bpp;
              if (mw == 1 && mh == 1) break;
          }
          /* bias 3: only shift when the bound offset really is empty, so a
           * texture that IS bound correctly keeps its own data. Applying the
           * chain unconditionally fixes the mis-bound majority but breaks any
           * correctly-bound minority, which shows up as objects going black. */
          int shift = 1;
          if (bias >= 3) {
              u32 nz = 0, sz = w * h * bpp;
              for (u32 i = 0; i < sz && i < 0x20000u; i += 97) if (vm_base[off + i]) nz++;
              shift = (nz == 0);
          }
          if (shift) off += chain;
      } }
    /* TEX_REMAP=1: if the bound offset holds nothing, look the image up by size
     * in the VRAM upload registry (cellGcmSys). For a title whose upload address
     * and SET_TEXTURE_OFFSET disagree this puts the real bytes under the sampler
     * without guessing a delta. */
    { static int remap = -1;
      if (remap < 0) { const char* e = getenv("TEX_REMAP"); remap = e ? atoi(e) : 0; }
      if (remap) {
        u32 nz = 0, sz = w * h * bpp;
        for (u32 i = 0; i < sz && i < 0x20000u; i += 97) if (vm_base[off + i]) nz++;
        if (!nz) {
            extern u32 rsx_find_vram_upload(u32);
            u32 alt = rsx_find_vram_upload(sz);
            if (alt) {
                static int _n = 0;
                if (PS3_LOG_FIRST(_n, 8)) fprintf(stderr, "[TEXREMAP] 0x%08X (%ux%u, %u bytes) -> 0x%08X%c",
                                      off, w, h, sz, alt, 10);
                off = alt;
            }
        } } }
    /* A stale cache entry (slot >= 0) re-uses its own slot; otherwise take a
     * free one. Without this the stale path fell through to freeslot and either
     * duplicated the texture into a second slot or bailed when none was free. */
    if (slot < 0 && freeslot < 0) return -1;      /* out of slots this frame */
    /* TEX_SRCDBG=<N>: is the guest memory this slot uploads FROM actually
     * populated? An empty source and a broken sampler both render flat. */
    { static int cap = -1, n = 0;
      if (cap < 0) { const char* e = getenv("TEX_SRCDBG"); cap = e ? atoi(e) : 0; }
      if (cap && n < cap) { n++;
        u32 nz = 0, tot = 0;
        for (u32 i = 0; i < w * h * bpp && i < 0x40000u; i += 61) { tot++; if (vm_base[off + i]) nz++; }
        /* Several of this title's textures are bound at EXACTLY the end address
         * of an upload, so also sample the block immediately BELOW the bind
         * offset: if that holds the image, the bind is one whole texture high. */
        u32 nzb = 0, totb = 0;
        { u32 sz = w * h * bpp; u32 base = (off > sz) ? off - sz : 0;
          for (u32 i = 0; i < sz && i < 0x40000u; i += 61) { totb++; if (vm_base[base + i]) nzb++; } }
        long nearest = 0; u32 found = 0;
        if (!nz) {   /* empty: where IS the data? scan out from the bind offset */
            for (long d = 0x1000; d <= 0x1000000 && !found; d += 0x1000) {
                for (int s = 0; s < 2 && !found; s++) {
                    long a = (long)off + (s ? -d : d);
                    if (a < 0x1000) continue;
                    u32 c = 0;
                    for (u32 i = 0; i < 0x1000u; i += 61) if (vm_base[a + i]) c++;
                    if (c > 8) { nearest = (s ? -d : d); found = c; }
                }
            }
        }
        fprintf(stderr, "[TEXSRC] off=0x%08X %ux%u fmt=0x%02X bpp=%u nonzero=%u/%u"
                        "%s%+ld (page nonzero=%u)\n",
                off, w, h, fmt, bpp, nz, tot,
                nz ? "" : "  nearest data at ", nz ? 0L : nearest, found);
        fprintf(stderr, "[TEXSRC]    block BELOW bind (off-%u): nonzero=%u/%u%c",
                w * h * bpp, nzb, totb, 10);
        /* Walk DOWN in 4KB steps to the first populated page whose predecessor
         * is empty: that is where this texture's data actually begins, and the
         * delta from the bound offset is the rule we are missing. */
        { u32 step = 0x1000, prev_pop = 0; long start_delta = 0;
          for (long d = 0; d >= -(long)(w * h * bpp) * 2; d -= step) {
              u32 a = (u32)((long)off + d); u32 pop = 0;
              if (a < 0x1000) break;
              for (u32 i = 0; i < step; i += 53) if (vm_base[a + i]) pop++;
              if (!pop && prev_pop) { start_delta = d + step; break; }
              prev_pop = pop;
          }
          fprintf(stderr, "[TEXSRC]    data starts at off%+ld (level0=%u bytes)%c",
                  start_delta, w * h * bpp, 10); } } }
    if (slot < 0) slot = freeslot;
    if (slot < 0) return -1;
    if (perf_on()) s_tp_up_t0 = perf_now();   /* [saud-texperf] upload part */
    VPTexSlot* t = &s_d3d.vp_tex[slot];
    t->last_frame = s_d3d.frame_count;
    t->pitch = pitch_arg;
    /* The upload buffer's rows hold the DECODED image, so they are sized from
     * dst_row_bytes -- w * bpp is the source row, which is narrower for any
     * format rsx_texture_decode unpacks. */
    u32 pitch = (tl.dst_row_bytes + 255) & ~255u;
    int fresh = 0;

    /* Also recreate when the CUBE-ness changes: a slot holding a 2D texture of
     * the same dimensions would otherwise be reused with 1 array slice while the
     * cube path copies 6 subresources and writes a 6x upload buffer -- which
     * crashes. */
    if (t->res && (t->w != w || t->h != h || t->fmt != fmt || t->cube != cube || t->pitch != pitch_arg)) {
        t->res->lpVtbl->Release(t->res); t->res = NULL;
        if (t->up) { t->up->lpVtbl->Release(t->up); t->up = NULL; }
    }
    if (!t->res) {
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
        D3D12_RESOURCE_DESC td = {0};
        td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
        td.Width = w; td.Height = h;
        td.DepthOrArraySize = cube ? 6 : 1;   /* cube = 6 array slices */
        td.MipLevels = 1;
        td.Format = dxfmt; td.SampleDesc.Count = 1;
        td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
        if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
                D3D12_RESOURCE_STATE_COPY_DEST, NULL,
                &IID_ID3D12Resource, (void**)&t->res)))
            return -1;
        fresh = 1;
    }
    /* Stage the decoded image in the ring, or in the slot's own upload
     * buffer when the ring is full or could not be made. */
    const u64 up_bytes = (u64)pitch * (dxt ? blkrows : h) * (cube ? 6 : 1);
    const u32 fi = s_d3d.frame_index;
    if (!s_d3d.tex_ring) {
        D3D12_HEAP_PROPERTIES hu = {0}; hu.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd = {0};
        bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        bd.Width = (u64)TEX_RING_PART * FRAME_COUNT;
        bd.Height = 1; bd.DepthOrArraySize = 1;
        bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        void* rp = NULL; D3D12_RANGE nr0 = {0, 0};
        if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(
                s_d3d.device, &hu, D3D12_HEAP_FLAG_NONE, &bd,
                D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.tex_ring))) {
            if (SUCCEEDED(s_d3d.tex_ring->lpVtbl->Map(s_d3d.tex_ring, 0, &nr0, &rp)) && rp)
                s_d3d.tex_ring_ptr = (u8*)rp;
            else { s_d3d.tex_ring->lpVtbl->Release(s_d3d.tex_ring); s_d3d.tex_ring = NULL; }
        }
    }
    ID3D12Resource* up_res = NULL;
    u64 up_base = 0;
    const u64 ring_at = (s_d3d.tex_ring_used[fi] + 511u) & ~(u64)511u;   /* placement alignment */
    if (s_d3d.tex_ring_ptr && ring_at + up_bytes <= TEX_RING_PART) {
        up_res = s_d3d.tex_ring;
        up_base = (u64)fi * TEX_RING_PART + ring_at;
        s_d3d.tex_ring_used[fi] = ring_at + up_bytes;
    } else {
        if (!t->up) {
            D3D12_HEAP_PROPERTIES hu = {0}; hu.Type = D3D12_HEAP_TYPE_UPLOAD;
            D3D12_RESOURCE_DESC bd = {0};
            bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
            bd.Width = up_bytes;
            bd.Height = 1; bd.DepthOrArraySize = 1;
            bd.MipLevels = 1; bd.SampleDesc.Count = 1; bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
            if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                    s_d3d.device, &hu, D3D12_HEAP_FLAG_NONE, &bd,
                    D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                    &IID_ID3D12Resource, (void**)&t->up)))
                return -1;
        }
        up_res = t->up;
    }
    rdoc_name((ID3D12Object*)t->res, "gtex 0x%08X fmt %02X %ux%u%s", off, fmt, w, h, cube ? " cube" : "");

    void* mapped = NULL; D3D12_RANGE nr = {0,0};
    if (up_res == s_d3d.tex_ring) mapped = s_d3d.tex_ring_ptr + up_base;
    else if (FAILED(t->up->lpVtbl->Map(t->up, 0, &nr, &mapped)) || !mapped) return -1;
    { static int _tp=0; if (env_str("RTT_DUMP", &s_env_rtt_dump) && PS3_LOG_FIRST(_tp, 6)) {
        const u8* sp = vm_base + off;
        fprintf(stderr, "[TEXUP] off=0x%X fmt=0x%X row0:", off, fmt);
        for (int _b=0;_b<8;_b++) fprintf(stderr, " %02X", sp[_b]);
        fprintf(stderr, "  row240:");
        for (int _b=0;_b<8;_b++) fprintf(stderr, " %02X", sp[240*w*bpp+_b]);
        fprintf(stderr, "  mid:");
        for (int _b=0;_b<8;_b++) fprintf(stderr, " %02X", sp[240*w*bpp+320*bpp+_b]);
        fprintf(stderr, "%s", "\n");
    } }
    /* Swizzled (LN bit 0x20 clear): texels live in Morton/Z-order, not rows.
     * Uploading them as linear rows produced the diagonal-stripe garbage on
     * LBP's loading screen (every texture there is 0x85 swizzled). POT dims
     * only -- the hardware requires that for swizzled textures anyway. */
    int swz = tl.swizzled;
    /* Cube textures store their 6 faces consecutively. Convert each into its own
     * slice of the upload buffer; the conversion below is unchanged and simply
     * runs once per face with off/mapped rebased. */
    const u32 _face_rows  = dxt ? blkrows : h;
    /* The face stride is NOT one mip-0 image: RSX stores each cube face as its
     * own complete mip pyramid, so face f starts a whole pyramid (128-byte
     * aligned) in. Assuming mip-0-sized strides made face 1 land inside face 0's
     * mip chain -- which is exactly what the dumps showed, every face after the
     * first a progressively smaller copy of the first. */
    u32 _face_bytes = dxt ? (blkrow * blkrows) : (w * h * bpp);
    if (cube) {
        u32 total = 0;
        for (u32 lw = w, lh = h, l = 0; l < (mips ? mips : 1u); l++) {
            total += dxt ? (((lw + 3) / 4) * (bpp == 8 ? 16u : 8u) * ((lh + 3) / 4))
                         : (lw * lh * bpp);
            if (lw > 1) lw >>= 1;
            if (lh > 1) lh >>= 1;
        }
        _face_bytes = (total + 127u) & ~127u;
    }
    const u32 _nfaces     = cube ? 6u : 1u;
    const u32 _off0 = off; u8* const _map0 = (u8*)mapped;
    for (u32 _f = 0; _f < _nfaces; _f++) {
    off    = _off0 + _f * _face_bytes;
    if (cube && getenv("CUBEDBG")) { u32 _s=0; const u8* _p = vm_base + off;
        for (u32 _i = 0; _i < _face_bytes; _i += 97) _s = _s*131 + _p[_i];
        fprintf(stderr, "[CUBEFACE] f=%u off=0x%X bytes=%u bpp=%u swz=%d csum=%08X%c",
                _f, off, _face_bytes, bpp, swz, _s, 10); }
    mapped = _map0 + (u64)_f * pitch * _face_rows;
    /* Pixel conversion -- deswizzle, channel order, block copy -- is RSX
     * semantics and lives in rsx_texture_layout.c, so a second backend gets
     * it by calling this rather than porting the loops again. */
    rsx_texture_decode(mapped, pitch, vm_base + off, w, h, &tl,
                       rsx_texture_argb_is_rgba());

    /* The diagnostics below only apply to the linear 8-bit case (Bink video
     * planes); they used to sit inside that branch of the conversion. */
    if (!tl.compressed && tl.bytes_per_texel == 1 && !tl.swizzled) {
        /* MOVIE_FIND=1: when a 640x360 movie plane uploads ZERO, scan a wide
         * guest window for the REAL frame (a 640-wide region with content) so
         * we learn where the video decode actually wrote vs where the texture
         * points -- ends the frame-buffer-address guessing. */
        if (getenv("MOVIE_FIND") && w == 640 && h == 360) {
            extern uint8_t* vm_base;
            const u8* here = vm_base + off;
            u32 hz = 0; for (u32 i=0;i<w*h;i+=137) if (here[i]) { hz=1; break; }
            static int _mf = 0;
            if (!hz && PS3_LOG_FIRST(_mf, 3)) {
                fprintf(stderr, "[movie-find] bound plane ea=0x%X is ZERO; full scan...\n", off);
                /* Scan FULL VRAM + main heap in 0x8000 steps for a 640x360
                 * content block -- NO early cap (the previous found<6 stopped in
                 * the low-VRAM display buffers before ever reaching the movie
                 * region ~0x40E80000). Report the near-plane hits explicitly so
                 * ring-desync (frame present at a DIFFERENT slot) is separable
                 * from decode-never-ran (region entirely zero). */
                struct { u32 lo, hi; const char* tag; } rng[] = {
                    {0x40000000u, 0x41000000u, "VRAM"}, {0x00100000u, 0x10000000u, "MAIN"},
                    {0x48000000u, 0x4A000000u, "BINK"} };  /* Bink working set (handle ~0x4849E760, SPU I/O 0x4847/0x4945) */
                u32 plane_lo = (off > 0x400000u) ? off - 0x400000u : 0;
                u32 plane_hi = off + 0x400000u;
                int found = 0, nearc = 0;
                for (int r = 0; r < (int)(sizeof(rng)/sizeof(rng[0])); r++) {
                    u32 best_a = 0, best_nz = 0; u32 best_span = 0;
                    for (u32 a = rng[r].lo; a + w*h < rng[r].hi; a += 0x8000) {
                        const u8* p = vm_base + a;
                        u32 nz = 0; u8 mn2 = 255, mx2 = 0;
                        for (u32 i = 0; i < w*h; i += 257) { u8 v = p[i]; if (v) nz++; if (v<mn2) mn2=v; if (v>mx2) mx2=v; }
                        u32 span = mx2 - mn2;
                        if (nz > best_nz) { best_nz = nz; best_a = a; best_span = span; }
                        if (nz > 400 && span > 60) {  /* looks like image content */
                            int isnear = (a >= plane_lo && a <= plane_hi);
                            if (isnear) nearc++;
                            if (found < 40)
                                fprintf(stderr, "[movie-find]   CONTENT @0x%08X (%s) nz=%u span=%u%s\n",
                                        a, rng[r].tag, nz, span, isnear ? " <== NEAR bound plane" : "");
                            found++;
                        }
                    }
                    /* Always report the densest block in this range even below the
                     * content threshold -- the MM intro fades in from black, so the
                     * real first frames are low-span and would otherwise be invisible. */
                    fprintf(stderr, "[movie-find]   %s best @0x%08X nz=%u span=%u%s\n",
                            rng[r].tag, best_a, best_nz, best_span,
                            (best_a >= plane_lo && best_a <= plane_hi) ? " <== NEAR bound plane" : "");
                    /* Dump the densest block as a 640x360 grayscale BMP so the
                     * "is this the decoded movie frame" question is answered by
                     * eye. One dump per range per process. */
                    if (best_nz > 400 && best_span > 40) {
                        static int _bd[4] = {0,0,0,0};
                        if (r < 4 && !_bd[r]) { _bd[r] = 1;
                            const u8* sp = vm_base + best_a;
                            char pn[128];
                            snprintf(pn, sizeof(pn), "binkscan_%s_%08X.bmp", rng[r].tag, best_a);
                            FILE* f = fopen(pn, "wb");
                            if (f) {
                                u32 rowb = w*3, rowp = (rowb+3)&~3u, fsz = 54 + rowp*h;
                                u8 hd[54] = {'B','M'};
                                hd[2]=(u8)fsz; hd[3]=(u8)(fsz>>8); hd[4]=(u8)(fsz>>16); hd[5]=(u8)(fsz>>24);
                                hd[10]=54; hd[14]=40;
                                hd[18]=(u8)w; hd[19]=(u8)(w>>8); hd[22]=(u8)h; hd[23]=(u8)(h>>8);
                                hd[26]=1; hd[28]=24;
                                fwrite(hd,1,54,f);
                                for (int y=(int)h-1; y>=0; y--) {
                                    const u8* srow = sp + (u64)y*w;
                                    for (u32 x=0;x<w;x++){ u8 px[3]; px[0]=px[1]=px[2]=srow[x]; fwrite(px,1,3,f); }
                                    { u8 z[3]={0,0,0}; fwrite(z,1,rowp-rowb,f); }
                                }
                                fclose(f);
                                fprintf(stderr, "[movie-find]   dumped %s\n", pn);
                            }
                        }
                    }
                }
                fprintf(stderr, "[movie-find]   total=%d near-plane=%d (window 0x%X..0x%X)\n",
                        found, nearc, plane_lo, plane_hi);
                if (!found) fprintf(stderr, "[movie-find]   no 640x360 content block (>thresh) found anywhere\n");
            }
        }
        /* TEX_SAVE=1: also dump wide B8 uploads (Bink video planes are B8 --
         * the Y plane IS the movie frame in grayscale) + a content stat, so
         * "is the decoder producing pixels" is answerable by looking at a BMP. */
        if (getenv("TEX_SAVE") && w >= 256) {
            static int _bs = 0;
            const u8* sp = vm_base + off;
            u32 nz = 0; u8 mn = 255, mx = 0;
            for (u32 i = 0; i < w * h; i += 17) {
                u8 v = sp[i]; if (v) nz++; if (v < mn) mn = v; if (v > mx) mx = v;
            }
            fprintf(stderr, "[TEXB8] off=0x%X %ux%u nz=%u/%u min=%u max=%u\n",
                    off, w, h, nz, (w * h) / 17, mn, mx);
            if (_bs < 8 && mx > mn) { _bs++;
                char pn[128];
                snprintf(pn, sizeof(pn), "texb8_%08X_%ux%u_%d.bmp", off, w, h, _bs);
                FILE* f = fopen(pn, "wb");
                if (f) {
                    u32 rowb = w * 3, rowp = (rowb + 3) & ~3u;
                    u32 fsz = 54 + rowp * h;
                    u8 hd[54] = {'B','M'};
                    hd[2]=(u8)fsz; hd[3]=(u8)(fsz>>8); hd[4]=(u8)(fsz>>16); hd[5]=(u8)(fsz>>24);
                    hd[10]=54; hd[14]=40;
                    hd[18]=(u8)w; hd[19]=(u8)(w>>8); hd[22]=(u8)h; hd[23]=(u8)(h>>8);
                    hd[26]=1; hd[28]=24;
                    fwrite(hd, 1, 54, f);
                    for (int y = (int)h - 1; y >= 0; y--) {
                        const u8* srow = sp + (u64)y * w;
                        for (u32 x = 0; x < w; x++) {
                            u8 px[3]; px[0]=px[1]=px[2]=srow[x];
                            fwrite(px, 1, 3, f);
                        }
                        { u8 z[3] = {0,0,0}; fwrite(z, 1, rowp - rowb, f); }
                    }
                    fclose(f);
                    fprintf(stderr, "[TEX_SAVE] %s\n", pn);
                }
            }
        }
    }
    /* TEX_SAVE=1: dump the first few converted ARGB uploads as BMPs (rgb +
     * alpha channel separately) -- ground-truth for "is the guest texture
     * wrong or is the sampling wrong" questions (wave's hue palette). */
    if (argb && _f + 1 == _nfaces && getenv("TEX_SAVE")) { static int _ts = 0; if (_ts < 8) { _ts++;
        /* For a cube, write every face: the point of the dump is to check the
         * assumed 6-face layout against the game's cubemap art. */
        for (u32 _face = 0; _face < _nfaces; _face++)
        for (int pass = 0; pass < 2; pass++) {
            char pn[128];
            if (_nfaces > 1)
                snprintf(pn, sizeof(pn), "cube_%08X_%ux%u_f%u_%s.bmp", _off0, w, h,
                         _face, pass ? "a" : "rgb");
            else
                snprintf(pn, sizeof(pn), "tex_%08X_%ux%u_%s.bmp", off, w, h,
                     pass ? "a" : "rgb");
            FILE* f = fopen(pn, "wb");
            if (f) {
                u32 rowb = w * 3, rowp = (rowb + 3) & ~3u;
                u32 fsz = 54 + rowp * h;
                u8 hd[54] = {'B','M'};
                hd[2]=(u8)fsz; hd[3]=(u8)(fsz>>8); hd[4]=(u8)(fsz>>16); hd[5]=(u8)(fsz>>24);
                hd[10]=54; hd[14]=40;
                hd[18]=(u8)w; hd[19]=(u8)(w>>8); hd[22]=(u8)h; hd[23]=(u8)(h>>8);
                hd[26]=1; hd[28]=24;
                fwrite(hd, 1, 54, f);
                for (int y = (int)h - 1; y >= 0; y--) {
                    const u8* srow = _map0 + (u64)_face * pitch * _face_rows
                                     + (u64)y * pitch;
                    for (u32 x = 0; x < w; x++) {
                        u8 px[3];
                        if (pass) { px[0]=px[1]=px[2]=srow[x*4+3]; }
                        else { px[0]=srow[x*4+2]; px[1]=srow[x*4+1]; px[2]=srow[x*4+0]; }
                        fwrite(px, 1, 3, f);
                    }
                    { u8 z[3] = {0,0,0}; fwrite(z, 1, rowp - rowb, f); }
                }
                fclose(f);
                fprintf(stderr, "[TEX_SAVE] %s\n", pn);
            }
        }
    } }
    /* TEX_AVGDBG=1: one line per distinct bound texture offset with its average
     * source colour. duck.tga is overwhelmingly yellow (avg ~243,191,23), so this
     * says whether the duck's image is bound at all -- and if it is, the duck is
     * being drawn somewhere and the question is where, not whether. */
    { static int avgd = -1;
      if (avgd < 0) { const char* e = getenv("TEX_AVGDBG"); avgd = e ? atoi(e) : 0; }
      if (avgd && !dxt && bpp == 4) {
        static u32 seen[64]; static int nseen = 0;
        int known = 0;
        for (int i2 = 0; i2 < nseen; i2++) if (seen[i2] == off) { known = 1; break; }
        if (!known && nseen < 64) {
            seen[nseen++] = off;
            /* Report the source as R,G,B,A -- the layout TEX_RGBA uploads (PSGL
             * writes GL_RGBA/UNSIGNED_INT_8_8_8_8, so bytes land R,G,B,A). Alpha
             * matters as much as colour here: a blended surface whose alpha is a
             * flat 255 renders opaque no matter how correct the blend state is. */
            u64 sr = 0, sg = 0, sb = 0, sa = 0; u32 cnt = 0, amin = 255, amax = 0;
            for (u32 i2 = 0; i2 + 3 < w * h * 4u; i2 += 4 * 37) {
                const u8* q = vm_base + off + i2;
                sr += q[0]; sg += q[1]; sb += q[2]; sa += q[3]; cnt++;
                if (q[3] < amin) amin = q[3];
                if (q[3] > amax) amax = q[3];
            }
            if (cnt) fprintf(stderr, "[TEXAVG] raw=0x%08X %4ux%-4u fmt=0x%02X"
                                     " avgRGBA=(%3u,%3u,%3u,%3u) alpha[%u..%u]%c",
                             key_off, w, h, fmt, (u32)(sr/cnt), (u32)(sg/cnt),
                             (u32)(sb/cnt), (u32)(sa/cnt), amin, amax, 10);
        }
      } }
    /* Content-identify the duck's texture so filters can say "duck". */
    if (!dxt && bpp == 4 && w == 512 && h == 512 && s_duck_raw != key_off) {
        u64 ar = 0, ag = 0, ab = 0; u32 n = 0;
        for (u32 i2 = 0; i2 + 3 < w * h * 4u; i2 += 4 * 211) {
            const u8* q = vm_base + off + i2;
            ar += q[0]; ag += q[1]; ab += q[2]; n++;
        }
        if (n && ar/n > 200 && ag/n > 140 && ab/n < 90) {
            s_duck_off = key_off;
            { static u32 last = 0; if (last != key_off) { last = key_off;
                fprintf(stderr, "[DUCKTEX] resolved=0x%08X identified by content%c", key_off, 10); } }
        }
    }
    /* TEX_HILITE=1: paint the duck's texture pure red. duck.tga is overwhelmingly
     * yellow (avg 243,191,23); with the R,G,B,A source order that is bytes
     * s[0] high, s[1] mid, s[2] low. Flooding it with an unmistakable colour
     * answers "where on screen is the duck drawn" directly, which neither the
     * vertex data nor a pixel count can. Diagnostic only. */
    { static int hil = -1;
      if (hil < 0) { const char* e = getenv("TEX_HILITE"); hil = e ? atoi(e) : 0; }
      if (hil && !dxt && bpp == 4 && w == 512 && h == 512) {
        u64 sr = 0, sg = 0, sb = 0; u32 cnt = 0;
        for (u32 i2 = 0; i2 + 3 < w * h * 4u; i2 += 4 * 37) {
            const u8* q = vm_base + off + i2;
            sr += q[0]; sg += q[1]; sb += q[2]; cnt++;
        }
        if (cnt) {
            u32 ar = (u32)(sr/cnt), ag = (u32)(sg/cnt), ab = (u32)(sb/cnt);
            if (ar > 200 && ag > 140 && ab < 90) {
                for (u32 y = 0; y < h; y++) {
                    u8* drow = (u8*)mapped + (u64)y * pitch;
                    for (u32 x = 0; x < w; x++) {
                        drow[x*4+0] = 0xFF; drow[x*4+1] = 0x00;
                        drow[x*4+2] = 0x00; drow[x*4+3] = 0xFF;
                    }
                }
                { static int _n = 0; if (PS3_LOG_FIRST(_n, 4))
                    fprintf(stderr, "[TEXHILITE] duck texture off=0x%08X avg=(%u,%u,%u) -> red%c",
                            off, ar, ag, ab, 10); }
            }
        }
      } }
    /* TEX_MARKEMPTY=1: paint any texture whose guest source is entirely zero a
     * flat magenta instead of uploading the empty bytes. An unresolved texture
     * and a legitimately black surface are indistinguishable on screen, so this
     * says WHICH geometry is missing its image -- diagnostic only. */
    { static int mark = -1;
      if (mark < 0) { const char* e = getenv("TEX_MARKEMPTY"); mark = e ? atoi(e) : 0; }
      if (mark && !dxt) {
        u32 nz = 0, sz = w * h * bpp;
        for (u32 i2 = 0; i2 < sz && i2 < 0x40000u; i2 += 61) if (vm_base[off + i2]) nz++;
        if (!nz) {
            for (u32 y = 0; y < h; y++) {
                u8* drow = (u8*)mapped + (u64)y * pitch;
                for (u32 x = 0; x < w; x++) {
                    /* Pure RED. Magenta collided with this title's wall tint,
                     * so the marker was indistinguishable from real geometry. */
                    drow[x*4+0] = 0xFF; drow[x*4+1] = 0x00;
                    drow[x*4+2] = 0x00; drow[x*4+3] = 0xFF;
                }
            }
            { static int _n = 0; if (PS3_LOG_FIRST(_n, 8))
                fprintf(stderr, "[TEXEMPTY] off=0x%08X %ux%u fmt=0x%02X -> magenta%c",
                        off, w, h, fmt, 10); }
        }
      } }
    }   /* end per-face conversion */
    off = _off0; mapped = _map0;
    if (up_res != s_d3d.tex_ring) t->up->lpVtbl->Unmap(t->up, 0, NULL);

    if (!fresh) {   /* reused resource: PSR -> COPY_DEST first */
        D3D12_RESOURCE_BARRIER b = {0};
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b.Transition.pResource = t->res;
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        b.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
        b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    }
    D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
    dst.pResource = t->res; dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    src.pResource = up_res; src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    src.PlacedFootprint.Footprint.Format   = dxfmt;
    src.PlacedFootprint.Footprint.Width    = w;
    src.PlacedFootprint.Footprint.Height   = h;
    src.PlacedFootprint.Footprint.Depth    = 1;
    src.PlacedFootprint.Footprint.RowPitch = pitch;
    for (u32 _f = 0; _f < _nfaces; _f++) {
        dst.SubresourceIndex        = _f;      /* cube face = array slice */
        src.PlacedFootprint.Offset  = up_base + (u64)_f * pitch * _face_rows;
        s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dst, 0, 0, 0, &src, NULL);
    }
    {
        D3D12_RESOURCE_BARRIER b = {0};
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b.Transition.pResource = t->res;
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
        b.Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    }

    t->off = off; t->key = key_off; t->w = w; t->h = h; t->fmt = fmt;
    t->cube = cube; t->used = 1;
    { u32 nb = dxt ? (blkrow * blkrows) : (w * h * bpp);
      t->csum = TEX_CSUM(vm_base + off, nb); }
    s_sf1804_slot_gen[slot] = sf1804_cpugen(off);   /* [sf-1804] */
    s_tc_vframe[slot] = (unsigned long long)s_d3d.frame_count + 1ull;   /* [saud-texcache] */
    if (tc_on) s_tc_idx[tc_h] = (short)(slot + 1);
    #undef TEX_CSUM
    return slot;
}

/* ---------------------------------------------------------------------------
 * Render-to-texture: offscreen RT pool.
 *
 * Draws/clears targeting a non-display surface (SET_SURFACE_COLOR_xOFFSET
 * not registered via cellGcmSetDisplayBuffer) render into a pooled RGBA8
 * texture keyed by the surface's resolved vm offset; a later draw binding a
 * texture at that offset samples the RT directly instead of guest memory.
 * RGBA8 for every RT (even half-float guest surfaces) keeps the existing
 * PSO/RTV formats -- values clamp to [0,1], which demosaic's RGB data fits.
 * -----------------------------------------------------------------------*/

/* Snapshot the VP constant bank + viewport epilogue for one draw into its
 * vp_cb slot. Runs at record time so every draw keeps the constants that
 * were live when the guest issued it. */
static void vp_record_cb_impl(u32 slot, int vs_idx, const D3D12DrawRecord* dr);
/* [saud-cbwc] T-121b: build the per-draw constant slot without reading the write-combined buffer back. */
static int saud_cbwc_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_CBWC_OFF");
        const char* t = getenv("SAUD_T121_OFF");
        v = ((e && atoi(e)) || (t && atoi(t))) ? 0 : 1;
        fprintf(stderr, "[saud-cbwc] per-draw constant slot written without upload-heap reads %s%c",
                v ? "ON" : "OFF (SAUD_CBWC_OFF=1 / SAUD_T121_OFF=1)", 10);
    }
    return v;
}
static void vp_record_cb(u32 slot, int vs_idx, const D3D12DrawRecord* dr)   /* [saud-t120prof] timing wrapper */
{
    if (!t120_prof_on()) { vp_record_cb_impl(slot, vs_idx, dr); return; }
    static u32 prev_fp = 0;
    if (dr && dr->fp_addr && dr->fp_addr == prev_fp) s_t120_fpk_same++;
    prev_fp = dr ? dr->fp_addr : 0;
    const double t0 = perf_now();
    vp_record_cb_impl(slot, vs_idx, dr);
    s_t120_cb += perf_now() - t0; s_t120_ncb++;
}
static void vp_record_cb_impl(u32 slot, int vs_idx, const D3D12DrawRecord* dr)
{
    const rsx_state* st = s_d3d.current_rsx_state;
    saud_fpsnap_clear(slot);   /* [saud-fpsnap] */
    if (!s_d3d.vp_cb_mapped || !st || slot >= MAX_DRAWS) return;
    /* FP texcoord scale (b1): 1/size for UNnormalized textures (fmt bit
     * 0x40 -- wave samples everything in texel space), 1.0 otherwise. */
    if (s_d3d.vp_fpcb_mapped) {
        float* ts = (float*)((char*)s_d3d.vp_fpcb_mapped
            + ((u64)s_d3d.vp_parity * MAX_DRAWS + slot) * VP_FPCB_STRIDE);
        for (int _u = 0; _u < 4; _u++) {
            float sx = 1.0f, sy = 1.0f;
            if (dr && dr->tex[_u].set && (dr->tex[_u].fmt & 0x40) &&
                dr->tex[_u].w && dr->tex[_u].h) {
                sx = 1.0f / (float)dr->tex[_u].w;
                sy = 1.0f / (float)dr->tex[_u].h;
            }
            ts[_u*4+0] = sx; ts[_u*4+1] = sy; ts[_u*4+2] = 0.0f; ts[_u*4+3] = 0.0f;
        }
        /* rsx_alphatest (b1[4]): x=enable, y=ref/255, z=func-0x200. D3D12
         * has no fixed alpha test; guest FPs discard on it dynamically
         * (wave's colour wheel is a disc via alpha test -- without it the
         * palette drew as an opaque square). */
        if (dr && !env_on("NO_ALPHATEST", &s_env_noalphatest)) {
            { static int _at = 0;
              if (((dr->alpha_ctl >> 16) & 1u) && PS3_LOG_FIRST(_at, 4))
                  printf("[ALPHATEST] enable func=%u ref=%u\n",
                         (dr->alpha_ctl >> 8) & 0xFFu, dr->alpha_ctl & 0xFFu); }
            ts[16] = (float)((dr->alpha_ctl >> 16) & 1u);
            ts[17] = (float)(dr->alpha_ctl & 0xFFu) / 255.0f;
            ts[18] = (float)((dr->alpha_ctl >> 8) & 0x07u);
            ts[19] = 0.0f;
        } else {
            ts[16] = 0.0f; ts[17] = 0.0f; ts[18] = 7.0f; ts[19] = 0.0f;
        }

        /* fp_k[]: the program's inline fragment constants, re-read from the
         * guest ucode every draw. The decompiler emits fp_k[i] lookups instead
         * of baking these in as literals, so the compiled shader no longer
         * changes when the title re-patches them -- which is what forced the
         * pipeline cache to key on a hash of the ucode bytes. */
        if (dr && dr->fp_addr) {
            extern uint8_t* vm_base;
            extern u32 cellGcmResolveLocated(int, u32);
            u32 foff = cellGcmResolveLocated((dr->fp_addr & 0x3u) == 1,
                                             dr->fp_addr & ~0x3u);
            if (vm_base && foff != 0xFFFFFFFFu)
            {   /* [sf-fpbuf] rsx_fp_collect_constants = the buffered decompiler's slot order */
                const double _t120k = t120_prof_on() ? perf_now() : 0.0;   /* [saud-t120prof] */
                static rsx_fp_constant_block kb; const int kn = rsx_fp_collect_constants(vm_base + foff, 4096, &kb);
                if (kn > 0) { const int m = kn < 64 ? kn : 64; memcpy(&ts[20], kb.values, (size_t)m * 16u); }
                else rsx_fp_extract_consts(vm_base + foff, 4096, &ts[20], 64);   /* fp_k[64] */
                if (t120_prof_on()) s_t120_fpk += perf_now() - _t120k;
                saud_fpsnap_record(slot, vm_base + foff);   /* [saud-fpsnap] */
            }
            /* FPK_DBG=1: the fragment constants as the shader will see them.
             * A program whose only output is fp_k[0].xxxx renders black if
             * those constants never arrive, which looks identical from the
             * outside to geometry that never rasterised. */
            { static int fk = -1; if (fk < 0) fk = getenv("FPK_DBG") ? 1 : 0;
              static int n = 0;
              if (fk && n < 12 && dr->fp_addr != 0x00EC2B02u) { n++;
                  fprintf(stderr, "[FPK] tex0=0x%08X fp=0x%08X k0=(%g %g %g %g)"
                                  " k1=(%g %g %g %g)%c",
                          dr->tex[0].raw, dr->fp_addr,
                          ts[20], ts[21], ts[22], ts[23],
                          ts[24], ts[25], ts[26], ts[27], 10);
                  const u32 raw = dr->fp_addr & ~0x3u;
                  const u32 ea_main  = cellGcmResolveLocated(0, raw);
                  const u32 ea_local = cellGcmResolveLocated(1, raw);
                  fprintf(stderr, "[FPK]   ucode main@0x%08X:", ea_main);
                  for (int b = 0; b < 48; b++) fprintf(stderr, "%s%02X", (b%16)?" ":"  |", vm_base[ea_main + b]);
                  fputc(10, stderr); }
              /* distinct fragment programs seen -- if every draw shares one,
               * SET_SHADER_PROGRAM is not being tracked per draw. */
              if (fk) { static u32 seen[16]; static int ns = 0; int f = 0;
                  for (int q = 0; q < ns; q++) if (seen[q] == dr->fp_addr) f = 1;
                  if (!f && ns < 16) { seen[ns++] = dr->fp_addr;
                      fprintf(stderr, "[FPK] distinct fp #%d = 0x%08X%c", ns, dr->fp_addr, 10); } } }
        }
    }
    char* dst = (char*)s_d3d.vp_cb_mapped
        + ((u64)s_d3d.vp_parity * MAX_DRAWS + slot) * VP_CB_STRIDE;
    { const double _t120c = t120_prof_on() ? perf_now() : 0.0;   /* [saud-t120prof] */
      memcpy(dst, st->vertex_constants, RSX_MAX_VERTEX_CONSTANTS * 16);
      if (t120_prof_on()) s_t120_cbcp += perf_now() - _t120c; }
    /* VP_MVP=<N>: the constant bank as the shader will see it, for the first N
     * draws. A snapshot taken from a stale rsx_state looks exactly like a broken
     * vertex program from the outside -- both give zero fragments. */
    { static int cap = -1, seen = 0;
      if (cap < 0) { const char* e = getenv("VP_MVP"); cap = e ? atoi(e) : 0; }
      if (cap && seen < cap) { seen++;
        const float* c = (const float*)dst;
        int last_nz = -1;
        for (int i = 0; i < RSX_MAX_VERTEX_CONSTANTS * 4; i++)
            if (c[i] > 1e-9f || c[i] < -1e-9f) last_nz = i / 4;
        fprintf(stderr, "[VPMVP] slot=%u lastNZ=c%d  c260=(%g %g %g %g) c467=(%g %g %g %g)\n",
                slot, last_nz,
                c[260*4+0], c[260*4+1], c[260*4+2], c[260*4+3],
                c[467*4+0], c[467*4+1], c[467*4+2], c[467*4+3]); } }
    /* RSX_DBG_CB=<hex tex0 offset>: the constants as they land in the per-draw
     * constant buffer for that texture's draws -- i.e. exactly what the shader
     * samples, not what the CPU-side rsx_state holds. Those two agreeing is an
     * assumption worth checking directly when a draw transforms to nothing. */
    const float* vpx_dbg = (const float*)(dst + RSX_MAX_VERTEX_CONSTANTS * 16);
    { static const char* dc = (const char*)1; static u32 wantc = 0; static int n = 0;
      if (dc == (const char*)1) { dc = getenv("RSX_DBG_CB");
                                  wantc = dc ? (u32)strtoul(dc, NULL, 16) : 0; }
      if (wantc && dr && dr->tex[0].raw == wantc && n < 4) { n++;
          const float* c = (const float*)dst;
          fprintf(stderr, "[DUCKCB] slot=%u vs_idx=%d posscale=(%g %g %g) posoffset=(%g %g %g)%c",
                  slot, vs_idx, vpx_dbg[0], vpx_dbg[1], vpx_dbg[2],
                  vpx_dbg[4], vpx_dbg[5], vpx_dbg[6], 10);
          for (int r = 256; r <= 259; r++)
              fprintf(stderr, "[DUCKCB]   c%d=(%g %g %g %g)%c", r,
                      c[r*4+0], c[r*4+1], c[r*4+2], c[r*4+3], 10);
      } }

    /* [sf] SF_CBDUMP=<hex tex0>: constants, viewport and vertex inputs of those draws. */
    { static const char* sc = (const char*)1; static u32 wt = 0; static int n = 0;
      if (sc == (const char*)1) { sc = getenv("SF_CBDUMP"); wt = sc ? (u32)strtoul(sc, NULL, 16) : 0; }
      if (wt && dr && dr->tex[0].raw == wt && n < 8) { n++;
        extern uint8_t* vm_base; extern u32 cellGcmResolveLocated(int, u32);
        const float* c = (const float*)dst; int shown = 0;
        fprintf(stderr, "[SFCB] slot=%u vs_idx=%d rt_off=0x%X vpS=(%g %g %g) vpO=(%g %g %g) clip=(%g %g)%c",
                slot, vs_idx, dr->rt_off, st->viewport_scale[0], st->viewport_scale[1], st->viewport_scale[2],
                st->viewport_offset[0], st->viewport_offset[1], st->viewport_offset[2],
                st->clip_min, st->clip_max, 10);
        for (int r = 0; r < RSX_MAX_VERTEX_CONSTANTS && shown < 48; r++) {
            const float* q = c + r*4;
            if (q[0]||q[1]||q[2]||q[3]) { shown++;
                fprintf(stderr, "[SFCB]  c%d=(%g %g %g %g)%c", r, q[0], q[1], q[2], q[3], 10); } }
        for (int i = 0; i < 16; i++) { const rsx_vertex_attrib* a = &st->vertex_attribs[i];
            if (!a->enabled) continue;
            u32 ao = a->offset & 0x7FFFFFFFu;
            u32 ea = (a->offset & 0x80000000u) ? cellGcmResolveLocated(0, ao) : cellGcmResolveLocated(1, ao);
            const u8* p = vm_base + ea; float f[4];
            for (int k = 0; k < 4; k++) { u32 w = ((u32)p[k*4]<<24)|((u32)p[k*4+1]<<16)|((u32)p[k*4+2]<<8)|p[k*4+3]; memcpy(&f[k], &w, 4); }
            fprintf(stderr, "[SFCB]  a%d off=0x%08X ea=0x%X stride=%u size=%u type=%u first=(%g %g %g %g) raw=%02X%02X%02X%02X%02X%02X%02X%02X%c",
                    i, a->offset, ea, a->stride, a->size, a->type, f[0], f[1], f[2], f[3],
                    p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7], 10); }
      } }
    /* Viewport epilogue (see the render_frame notes this logic came from):
     * x/y identity, z lane remaps GL clip z when the guest programs one. */
    float* const vpx_dst = (float*)(dst + RSX_MAX_VERTEX_CONSTANTS * 16);   /* [saud-cbwc] */
    float vpx_loc[8];
    const int cbwc = saud_cbwc_on();
    float* vpx = cbwc ? vpx_loc : vpx_dst;
    const float* vs_ = st->viewport_scale;
    const float* vo_ = st->viewport_offset;
    vpx[0] = vpx[1] = vpx[3] = 1.0f;
    vpx[4] = vpx[5] = vpx[7] = 0.0f;
    if (vs_[2] != 0.0f) { vpx[2] = vs_[2]; vpx[6] = vo_[2]; }
    else                { vpx[2] = 1.0f;   vpx[6] = 0.0f;   }
    sf1803_vpx(st, dr, vpx);   /* [sf-vpxform1803][sf-cliprange1803] */
    /* DBG_ZOOM=<k> with DBG_CENTER="cx,cy": a debug camera applied in CLIP space,
     * not a framebuffer crop -- the geometry is re-rasterized at full resolution.
     * The shader epilogue already computes
     *     pos.xyz = _p.xyz * vp_posscale + _p.w * vp_posoffset
     * so recentring NDC point c and magnifying by k is exactly
     *     pos.xy = _p.xy * k + _p.w * (-c * k).
     * Rubber Ducky frames its ducks near the bottom edge of the viewport and its
     * camera only moves from the analog sticks, so without this there is no way
     * to look at the subject of the demo. It changes the view, nothing else:
     * same draws, same transform, same textures. */
    { static int z = -1; static float k = 1.0f, cx = 0.0f, cy = 0.0f;
      if (z < 0) { const char* e = getenv("DBG_ZOOM");
                   k = e ? (float)atof(e) : 1.0f;
                   z = (e && k > 0.0f) ? 1 : 0;
                   const char* ce = getenv("DBG_CENTER");
                   if (ce) { double a = 0, b = 0; sscanf(ce, "%lf,%lf", &a, &b);
                             cx = (float)a; cy = (float)b; } }
      if (z) { float ux = cx, uy = cy;
               static int lock = -1;
               if (lock < 0) { const char* le = getenv("DBG_LOCK"); lock = le ? atoi(le) : 0; }
               if (lock && s_lock_valid) { ux = s_lock_x; uy = s_lock_y; }
               vpx[0] = k; vpx[1] = k; vpx[4] = -ux * k; vpx[5] = -uy * k; } }

    /* Fallback projection: only if explicitly requested via VP_FIXPROJ=1 or when
     * all 16 matrix elements are zero (uninitialized). Never clobber valid matrices
     * with negative elements (e.g. rotation/mirroring transforms where c00 <= 0). */
    int uses_c03 = (vs_idx >= 0 && vs_idx < s_d3d.vp_vs_n)
                       ? s_d3d.vp_vs[vs_idx].uses_c03 : s_d3d.vp_uses_c03;
    float* c = (float*)dst;
    int all_zero = 1;
    const float* c_src = cbwc ? (const float*)st->vertex_constants : c;   /* [saud-cbwc] same 16 floats, cached copy */
    for (int _i = 0; _i < 16; _i++) {
        if (c_src[_i] != 0.0f) { all_zero = 0; break; }
    }
    int garbage = (all_zero && uses_c03);
    /* VP_NOFIXPROJ=1 disables projection fallback override */
    if (env_on("VP_NOFIXPROJ", &s_env_vp_nofixproj)) garbage = 0;
    /* VP_FIXPROJ=1 forces fallback projection override */
    if (garbage || env_on("VP_FIXPROJ", &s_env_vp_fixproj)) {
        { static int _fb = 0; if (PS3_LOG_FIRST(_fb, 6))
            printf("[VPFB] fallback proj on draw slot %u (c00=%g vs_idx=%d)\n",
                   slot, c[0], vs_idx); }
        for (int _i = 0; _i < 16; _i++) c[_i] = 0.0f;
        c[0]=1.358f; c[5]=2.414f; c[11]=1.0f;
        c[10]=1.0f/99.0f; c[14]=-1.0f/99.0f;
        vpx[2] = 1.0f; vpx[6] = 0.0f;
    }
    if (cbwc) memcpy(vpx_dst, vpx_loc, sizeof vpx_loc);   /* [saud-cbwc] one sequential write of the epilogue */
}

/* NV4097_SET_COLOR_MASK_MRT (0x0370) -> D3D write-mask nibbles for targets 1-3
 * (bits 4..15 of dr->cmask). Per target the RSX nibble is bit0=A, 1=R, 2=G, 3=B.
 * Until the title writes 0x0370 the extra targets mirror target 0 (the old
 * behaviour), so titles that never set it are unchanged. */
static u32 sf_mrt_cmask(const rsx_state* st, u32 rt0)
{
    if (!st) return 0;
    u32 out = 0;
    for (int t = 1; t < 4; t++) {
        u32 m;
        if (!st->color_mask_mrt_set) m = rt0 & 0xFu;
        else {
            const u32 n = (st->color_mask_mrt >> (4 * t)) & 0xFu;
            m = ((n & 2u) ? 1u : 0u) | ((n & 4u) ? 2u : 0u) | ((n & 8u) ? 4u : 0u) | ((n & 1u) ? 8u : 0u);
        }
        out |= m << (4 * t);
    }
    return out;
}
/* The SET_SHADER_CONTROL bits a guest FP's translation depends on. */
#define FP_CTRL_BITS (CELL_GCM_SHADER_CONTROL_32_BITS_EXPORTS | CELL_GCM_SHADER_CONTROL_DEPTH_EXPORT)
/* [sf-srgb1798] host-only bit in the recorded fp_ctrl (never a guest SHADER_CONTROL bit):
 * this draw writes its colour through the RSX linear->sRGB packer. Part of the PSO key. */
#define FP_CTRL_SRGB_PACK 0x80000000u
static u32 rec_fp_ctrl(void)
{
    const rsx_state* st = s_d3d.current_rsx_state;
    if (!st) return CELL_GCM_SHADER_CONTROL_32_BITS_EXPORTS;
    u32 c = st->shader_control & FP_CTRL_BITS;
    { extern volatile unsigned g_sf_shader_packer;
      static int off = -1; if (off < 0) off = getenv("SRGB_PACK_OFF") ? 1 : 0;
      if (!off && rsx_fp_srgb_output_enabled(g_sf_shader_packer, st->shader_control,
                                             st->surface_format & 0x1Fu))
          c |= FP_CTRL_SRGB_PACK; }
    return c;
}

/* The draw's depth surface (none when the surface format has no depth), and
 * whether it is a depth-only pass: colour target NONE with a depth surface. */
static void rec_zeta(D3D12DrawRecord* dr)
{
    const rsx_state* st = s_d3d.current_rsx_state;
    dr->zeta_off = 0;
    dr->no_color = 0;
    dr->has_zeta = 0;
    if (!st || !((st->surface_format >> 5) & 7u)) return;
    /* [sf] Offset 0 is a valid depth surface: Strikeforce's scene depth lives at
     * local offset 0. Keying "has depth" on a non-zero offset sent the scene to the
     * shared depth buffer, which is cleared at every target switch and at every
     * batch start, so later draws (the sky dome) painted over the village. */
    dr->has_zeta = 1;
    dr->zeta_off = sf1805_surf_key(st->surface_zeta_offset, 4);   /* [sf-1805] */
    dr->no_color = st->color_target == 0;
}

/* Which offscreen surface (if any) does the current RSX state render to?
 * Returns 0 for a display buffer (backbuffer), else the surface's RAW RSX
 * offset. RTs are keyed by raw offset -- a texture bound at the same raw
 * offset is the same buffer (surface and texture registers share the offset
 * space; location bits differ but one title doesn't alias local vs main at
 * one offset), which sidesteps guessing the surface's context DMA location. */
static void sf_dg_rtoff(const rsx_state* st, u32 raw);   /* [sf-diag1796] log-only, defined below */
static u32 s_fx_rec_disp_raw = 0;   /* [sf-fix1797] display surface the guest last bound for drawing */
static u32 current_rt_off(u32* out_w, u32* out_h, u32 out_mrt[3])
{
    extern int cellGcmOffsetIsDisplay(u32 offset);
    const rsx_state* st = s_d3d.current_rsx_state;
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    if (out_mrt) out_mrt[0] = out_mrt[1] = out_mrt[2] = 0;
    if (!st) return 0;
    /* SET_SURFACE_COLOR_TARGET: 1 = A, 2 = B, 0x13 = MRT1 (A+B),
     * 0x17 = MRT2 (A+B+C), 0x1F = MRT3 (A+B+C+D). */
    int sel = (st->color_target == 2) ? 1 : 0;
    u32 raw = st->surface_color_offset[sel];
    if (out_mrt) {
        if (st->color_target >= 0x13) out_mrt[0] = st->surface_color_offset[1];
        if (st->color_target >= 0x17) out_mrt[1] = st->surface_color_offset[2];
        if (st->color_target >= 0x1F) out_mrt[2] = st->surface_color_offset[3];
    }
    { static int _rs = -1; if (_rs < 0) _rs = getenv("RT_SEQDBG") ? 1 : 0;
      static u32 _last = 0; static int _n2 = 0;
      if (_rs && st->surface_color_offset[0] != _last && _n2 < 400000) {
          _last = st->surface_color_offset[0]; _n2++;
          fprintf(stderr, "[RTSEQ] #%d -> 0x%X%c", _n2, _last, 10); } }
    { static int _ro = -1; if (_ro < 0) _ro = getenv("RT_OFFDBG") ? 1 : 0;
      static u32 _seen[32]; static int _ns = 0;
      if (_ro) { u32 _k = st->surface_color_offset[0] ^ (st->color_target << 24)
                        ^ (st->surface_clip_w << 8) ^ st->surface_format;
        int _f = 0; for (int _i = 0; _i < _ns; _i++) if (_seen[_i] == _k) _f = 1;
        if (!_f && _ns < 32) { _seen[_ns++] = _k;
        fprintf(stderr, "[RTOFF] fmt=0x%X tgt=0x%X off[0]=0x%X off[1]=0x%X zeta=0x%X clip=%ux%u disp=%d -> 0x%X\n",
                st->surface_format, st->color_target, st->surface_color_offset[0], st->surface_color_offset[1],
                st->surface_zeta_offset, st->surface_clip_w, st->surface_clip_h,
                cellGcmOffsetIsDisplay(raw), cellGcmOffsetIsDisplay(raw) ? 0 : raw); } } }
    sf_dg_rtoff(st, raw);   /* [sf-diag1796] log-only */
    if (cellGcmOffsetIsDisplay(raw)) { s_fx_rec_disp_raw = raw; return 0; }
    /* RT_DISPLAY_BY_SIZE=1: also treat a single-target surface whose clip
     * exactly matches the display resolution as the backbuffer.
     *
     * cellGcmSetDisplayBuffer only registers the buffers the FLIP may point at;
     * a guest is free to render into a different surface of the same size and
     * flip to it later (PSGL does). Matching offsets alone then classifies every
     * draw as offscreen, has_display stays 0, and render_frame() -- which is
     * what draws ALL recorded geometry -- is never called. The backbuffer shows
     * only the clear, which looks exactly like "nothing rasterizes". */
    { static int _bs = -1; if (_bs < 0) _bs = getenv("RT_DISPLAY_BY_SIZE") ? 1 : 0;
      if (_bs && st->color_target < 0x13 &&
          st->surface_clip_w == s_d3d.width && st->surface_clip_h == s_d3d.height)
          return 0; }
    /* Surface clip dims when sane; else the window size. Any size works --
     * passes draw normalized full-surface quads -- this only picks resolution. */
    u32 w = st->surface_clip_w, h = st->surface_clip_h;
    if (w < 16 || w > 2048 || h < 16 || h > 2048) { w = 0; h = 0; }
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (out_mrt) for (int _k = 0; _k < 3; _k++) if (out_mrt[_k]) out_mrt[_k] = sf1805_surf_key(out_mrt[_k], _k + 1);   /* [sf-1805] */
    return sf1805_surf_key(raw, sel);   /* [sf-1805] surface location is part of its identity */
}

/* RSX surface colour format (SET_SURFACE_FORMAT bits [4:0]) -> DXGI. Float
 * targets matter: wave's water height maps store SIGNED values (F_W16..),
 * demosaic's differential planes likewise -- RGBA8 clamps them to zero. */
static DXGI_FORMAT rsx_surface_dxgi(u32 fmt)
{
    switch (fmt & 0x1F) {
    case 0x0B: return DXGI_FORMAT_R16G16B16A16_FLOAT; /* F_W16Z16Y16X16 */
    case 0x0C: return DXGI_FORMAT_R32G32B32A32_FLOAT; /* F_W32Z32Y32X32 */
    case 0x0D: return DXGI_FORMAT_R32_FLOAT;          /* F_X32          */
    default:   return DXGI_FORMAT_R8G8B8A8_UNORM;
    }
}

/* Guest buffers whose pixels are produced by the CPU (the HLE movie player
 * writes each decoded frame into the buffers the game's graphics adapter
 * allocated). Such a texture is display-sized but is NOT a copy of the screen,
 * so the size-based SCREEN_AS_TEX substitution below must not replace it --
 * doing so bound the backbuffer copy instead of the movie frame (black). */
static struct { u32 lo, hi; } s_cpu_tex[16];
void rsx_d3d12_cpu_texture(u32 ea, u32 bytes, int add)
{
    if (!add) sf1804_cpuw_forget(ea);   /* [sf-1804] */
    for (int i = 0; i < 16; i++)
        if (s_cpu_tex[i].hi && s_cpu_tex[i].lo == ea) { s_cpu_tex[i].lo = s_cpu_tex[i].hi = 0; }
    if (!add || !ea || !bytes) return;
    for (int i = 0; i < 16; i++)
        if (!s_cpu_tex[i].hi) { s_cpu_tex[i].lo = ea; s_cpu_tex[i].hi = ea + bytes; return; }
}
static int cpu_tex_hit(u32 ea)
{
    for (int i = 0; i < 16; i++)
        if (s_cpu_tex[i].hi && ea >= s_cpu_tex[i].lo && ea < s_cpu_tex[i].hi) {
            static int _n = 0; if (_n < 4) { _n++;
                fprintf(stderr, "[CPUTEX] 0x%08X is a CPU-written buffer: sampled as guest data, not the screen copy%c", ea, 10); }
            return 1; }
    return 0;
}
static int off_rt_find(u32 off);
static int off_rt_find_tex(u32 off, u32 w, u32 h);
/* [saud-t122] T-122 texture-binding switches (read once). SAUD_T122_OFF=1 turns all four off. */
static int saud_t122_sw(const char* name, const char* tag, const char* what)
{
    const char* e = getenv(name);
    const char* t = getenv("SAUD_T122_OFF");
    const int v = ((e && atoi(e)) || (t && atoi(t))) ? 0 : 1;
    fprintf(stderr, "[%s] %s %s%c", tag, what, v ? "ON" : "OFF", 10);
    return v;
}
static int saud_t122_b1_on(void)
{ static int v = -1; if (v < 0) v = saud_t122_sw("SAUD_SCRTEX_ANYFMT", "saud-t122-b1", "SCREEN_AS_TEX limited to colour-surface formats"); return v; }
static int saud_t122_c2_on(void)
{ static int v = -1; if (v < 0) v = saud_t122_sw("SAUD_B8_REMAP_OFF", "saud-t122-c2", "B8 textures honour TEXTURE_CONTROL1"); return v; }
static int saud_t122_c3_on(void)
{ static int v = -1; if (v < 0) v = saud_t122_sw("SAUD_RT_REMAP_OFF", "saud-t122-c3", "render-target textures honour TEXTURE_CONTROL1"); return v; }
static int saud_t122_c1_on(void)
{ static int v = -1; if (v < 0) v = saud_t122_sw("SAUD_TEX_C1_OFF", "saud-t122-c1", "every texture bind recorded, undecoded formats get a null SRV"); return v; }
/* [saud-t122-b1] the display copy is an RGBA colour image: only a 4-channel colour format may stand for it. */
static int saud_t122_scrtex_fmt_ok(u32 fmt)
{
    const u32 b = fmt & 0x9Fu;
    if (!saud_t122_b1_on()) return 1;
    return b == 0x85u || b == 0x9Eu || b == 0x9Au || b == 0x9Bu;
}
/* [saud-t122-b1] 1 = a display-sized texture whose format cannot be the display copy: keep it as guest data. */
static unsigned long long s_t122_b1_skips = 0;
static int saud_t122_scrtex_skip(const D3D12DrawRecord* dr, int u)
{
    if (saud_t122_scrtex_fmt_ok(dr->tex[u].fmt)) return 0;
    s_t122_b1_skips++;
    if (s_t122_b1_skips <= 4 || (s_t122_b1_skips & 8191ull) == 0)
        fprintf(stderr, "[saud-t122-b1] #%llu unit %d fmt 0x%02X %ux%u raw=0x%08X fp=0x%X: display-sized but not a colour"
                        " surface format -> guest texture, not the backbuffer copy%c",
                s_t122_b1_skips, u, dr->tex[u].fmt, dr->tex[u].w, dr->tex[u].h, dr->tex[u].raw, dr->fp_addr, 10);
    return 1;
}
/* [saud-t122-c1] formats rsx_texture_layout decodes that the upload list did not include. */
static int saud_t122_c1_extra_fmt(u32 bf)
{
    return bf == 0x82u || bf == 0x83u || bf == 0x84u || bf == 0x97u || bf == 0x9Du || bf == 0x9Eu || bf == 0x9Bu;
}
/* ===========================================================================
 * [sf-diag1796] LOG-ONLY stage-3 diagnostics (stderr, capped). Nothing in this block changes what
 * is recorded, drawn or presented: it only reads state and prints. Armed (fresh caps) at the end of
 * a guest frame that was split by a VB flush or had > 1500 draws; re-armed at most 3 times, at
 * least 90 s apart. Tags: [DG1796] [DG-BATCH] [DG-CLEAR] [DG-DISP] [DG-UE] [DG-RTL] [DG-RTOFF]
 * [DG-NV3089] (cellGcmSys.c) and [sf-frame] (rsx_d3d12_backend_present).
 * ======================================================================== */
extern unsigned cellGcm_flip_request_count(void);
extern int cellGcmOffsetIsDisplay(u32 offset);
static int s_dg_arm = 0;                      /* arms so far, 0 = not armed yet */
static ULONGLONG s_dg_arm_t = 0;
static unsigned long long s_dg_batch_id = 0;  /* executed batches (render_frame calls) since boot */
static unsigned long long s_dg_frame_id = 0;  /* guest frames ended (non-flush batches) since boot */
static unsigned long long s_dg_frame_first_batch = 1;   /* batch id of the current frame's first batch */
static int s_dg_bif = 0;                      /* batch index within the guest frame being recorded */
static unsigned long long s_dg_cur_frame = 0, s_dg_cur_first = 1;
static int s_dg_cur_bif = 0;                  /* the same, for the batch executing now */
static u32 s_dg_frame_draws = 0;
static int s_dg_log_batch = 0, s_dg_frame_logged = 0, s_dg_split_logged = 0;
static int s_dg_ue_n = 0, s_dg_disp_n = 0, s_dg_rtl_n = 0, s_dg_rtl_pre = 0, s_dg_rtoff_ns = 0;
static u32 s_dg_rtoff_seen[64];
static unsigned long long s_dg_rt_lastw[MAX_OFF_RTS];   /* batch id that last drew into off_rt[slot] */
static int s_dg_nv_n = 0, s_dg_nv_pre = 0, s_dg_flips_logged = 0;
static int s_dg_call_flushed = 0;             /* sf_flush_if_full ran inside the current draw call */
static u32 s_dg_call_prim = 0, s_dg_call_first = 0, s_dg_call_count = 0, s_dg_call_indexed = 0;
static unsigned long long s_dg_lost_frames = 0, s_dg_dup_skips = 0;

static void sf_dg_arm_now(const char* why, u32 fdraws, int nb)
{
    s_dg_arm++; s_dg_arm_t = GetTickCount64();
    s_dg_ue_n = s_dg_disp_n = s_dg_rtl_n = s_dg_rtoff_ns = s_dg_nv_n = s_dg_flips_logged = 0;
    s_dg_split_logged = 0;
    fprintf(stderr, "[DG1796] ARM #%d by %s: frame=%llu draws_in_frame=%u batches=%d flipreq=%u%c",
            s_dg_arm, why, s_dg_frame_id, fdraws, nb, cellGcm_flip_request_count(), 10);
}
/* Called by cellGcmSys.c nv3089_blit (log-only): first 300 blits from boot, 500 after each arm. */
int sf_dg_nv_ok(void)
{
    if (s_dg_arm) { if (s_dg_nv_n < 500) { s_dg_nv_n++; return 1; } return 0; }
    if (s_dg_nv_pre < 300) { s_dg_nv_pre++; return 1; }
    return 0;
}
unsigned long long sf_dg_frame(void) { return s_dg_frame_id; }
int sf_dg_armno(void) { return s_dg_arm; }

/* render_frame entry: one call per executed batch. */
static void sf_dg_batch_begin(int flushing)
{
    s_dg_batch_id++;
    s_dg_cur_frame = s_dg_frame_id; s_dg_cur_bif = s_dg_bif; s_dg_cur_first = s_dg_frame_first_batch;
    const int split = flushing || s_dg_bif > 0;
    s_dg_log_batch = s_dg_arm && split && s_dg_split_logged < 3;
    if (s_dg_log_batch) {
        u32 nd = 0, nc = 0, no = 0;
        for (u32 i = 0; i < s_d3d.draw_count && i < MAX_DRAWS; i++) {
            if (s_d3d.draws[i].is_clear) nc++;
            else if (s_d3d.draws[i].rt_off == 0 && !s_d3d.draws[i].no_color) nd++;
            else no++;
        }
        s_dg_frame_logged = 1;
        fprintf(stderr, "[DG-BATCH] arm=%d frame=%llu batch=%d id=%llu flushing=%d records=%u display_draws=%u other_draws=%u recorded_clears=%u%c",
                s_dg_arm, s_dg_cur_frame, s_dg_cur_bif, s_dg_batch_id, flushing, s_d3d.draw_count, nd, no, nc, 10);
    }
    s_dg_frame_draws += s_d3d.draw_count;
    if (!flushing) {   /* the last batch of this guest frame */
        const u32 fd = s_dg_frame_draws; const int nb = s_dg_bif + 1;
        if (s_dg_frame_logged) { s_dg_split_logged++; s_dg_frame_logged = 0;
            fprintf(stderr, "[DG-BATCH] arm=%d frame=%llu END batches=%d draws=%u (split frames logged this arm: %d/3)%c",
                    s_dg_arm, s_dg_cur_frame, nb, fd, s_dg_split_logged, 10); }
        if ((nb > 1 || fd > 1500) &&
            (s_dg_arm == 0 || (s_dg_arm < 3 && GetTickCount64() - s_dg_arm_t >= 90000ull)))
            sf_dg_arm_now(nb > 1 ? "split frame (VB flush)" : "frame > 1500 draws", fd, nb);
        s_dg_frame_id++; s_dg_frame_draws = 0; s_dg_bif = 0; s_dg_frame_first_batch = s_dg_batch_id + 1;
    } else {
        s_dg_bif++;
    }
}

static const char* sf_dg_lastw_word(unsigned long long lw)
{
    if (!lw) return "never";
    if (lw == s_dg_batch_id) return "this-batch";
    if (lw >= s_dg_cur_first) return "earlier-batch-same-frame";
    return "previous-frame";
}

/* Per executed draw (render_frame op loop): note off_rt writes; in logged split frames list every
 * draw whose target is the display, with where each bound texture comes from. */
static void sf_dg_exec_draw(u32 d, const D3D12DrawRecord* dr, int want)
{
    if (dr->is_clear) return;
    if (want >= 0 && want < MAX_OFF_RTS) s_dg_rt_lastw[want] = s_dg_batch_id;
    if (!s_dg_log_batch || dr->rt_off != 0 || dr->no_color || s_dg_disp_n >= 800) return;
    s_dg_disp_n++;
    char b[1400];
    int o = snprintf(b, sizeof b, "[DG-DISP] arm=%d frame=%llu batch=%d op=%u verts=%u fp=0x%X vp=%u,%u %ux%u blend=%d cmask=0x%X:",
                     s_dg_arm, s_dg_cur_frame, s_dg_cur_bif, d, dr->vertex_count, dr->fp_addr,
                     dr->vp_x, dr->vp_y, dr->vp_w, dr->vp_h, (int)dr->blend, dr->cmask);
    int any = 0;
    for (int u = 0; u < 16 && o < 1300; u++) {
        if (!dr->tex[u].set) continue;
        any = 1;
        const int rt = dr->tex_rt[u];
        if (rt >= 0 && rt < MAX_OFF_RTS) {
            const unsigned long long lw = s_dg_rt_lastw[rt];
            o += snprintf(b + o, sizeof b - o, " t%d=offrt(raw=0x%X slot=%d rt_off=0x%X %ux%u dxgi=%u lastw=%llu %s)",
                          u, dr->tex[u].raw, rt, s_d3d.off_rt[rt].off, s_d3d.off_rt[rt].w, s_d3d.off_rt[rt].h,
                          s_d3d.off_rt[rt].dxgi, lw, sf_dg_lastw_word(lw));
        } else if (dr->tex_ds[u] >= 0) {
            o += snprintf(b + o, sizeof b - o, " t%d=depth(raw=0x%X ds=%d)", u, dr->tex[u].raw, dr->tex_ds[u]);
        } else {
            const char* src = cpu_tex_hit(dr->tex[u].off) ? "cpu-written"
                            : (s_screen_copy && dr->tex[u].w == s_d3d.width && dr->tex[u].h == s_d3d.height) ? "screen-copy"
                            : "guest-upload";
            o += snprintf(b + o, sizeof b - o, " t%d=%s(raw=0x%X off=0x%X %ux%u fmt=0x%X offrt_find=%d)",
                          u, src, dr->tex[u].raw, dr->tex[u].off, dr->tex[u].w, dr->tex[u].h, dr->tex[u].fmt,
                          off_rt_find_tex(dr->tex[u].raw, dr->tex[u].w, dr->tex[u].h));
        }
    }
    if (!any) o += snprintf(b + o, sizeof b - o, " (no textures)");
    fprintf(stderr, "%s%c", b, 10);
}

/* Each draw dropped as upload_empty after an arm (first 50). */
static void sf_dg_upload_empty(void)
{
    if (!s_dg_arm || s_dg_ue_n >= 50) return;
    s_dg_ue_n++;
    const rsx_state* st = s_d3d.current_rsx_state;
    u32 w = 0, h = 0, mrt[3];
    const u32 rt = current_rt_off(&w, &h, mrt);
    u32 am = 0, raw = 0; int disp = 0;
    if (st) {
        for (int i = 0; i < 16; i++) if (st->vertex_attribs[i].enabled) am |= 1u << i;
        raw = st->surface_color_offset[(st->color_target == 2) ? 1 : 0];
        disp = cellGcmOffsetIsDisplay(raw);
    }
    fprintf(stderr, "[DG-UE] arm=%d n=%d frame=%llu batch=%d prim=%u first=%u count=%u indexed=%u rt=0x%X (raw 0x%X) %ux%u is_display=%d"
                    " tex0=raw 0x%X off 0x%X %ux%u fmt 0x%X set %d attrmask=0x%04X fp=0x%X vpstart=%u"
                    " vb_used=%u/%u ib_used=%u records=%u flushed_this_call=%d%c",
            s_dg_arm, s_dg_ue_n, s_dg_frame_id, s_dg_bif, s_dg_call_prim, s_dg_call_first, s_dg_call_count,
            s_dg_call_indexed, rt, raw, w, h, disp,
            s_d3d.cur_texs[0].raw, s_d3d.cur_texs[0].off, s_d3d.cur_texs[0].w, s_d3d.cur_texs[0].h,
            s_d3d.cur_texs[0].fmt, (int)s_d3d.cur_texs[0].set, am, st ? st->shader_program : 0u,
            st ? st->transform_program_start : 0u,
            (unsigned)(s_d3d.vp_vb_offset / 256u), (unsigned)MAX_VERTICES, s_d3d.vp_ib_offset,
            s_d3d.draw_count, s_dg_call_flushed, 10);
}

/* off_rt lifecycle: RECREATE / EVICT from boot (100), plus CREATE after an arm (300 per arm). */
static void sf_dg_rtl(const char* kind, int slot, u32 ooff, u32 ow, u32 oh, u32 odx, u32 noff, u32 nw, u32 nh, u32 ndx)
{
    const int is_create = (kind[0] == 'C');
    if (s_dg_arm) { if (s_dg_rtl_n >= 300) return; s_dg_rtl_n++; }
    else { if (is_create || s_dg_rtl_pre >= 100) return; s_dg_rtl_pre++; }
    const unsigned long long lw = (slot >= 0 && slot < MAX_OFF_RTS) ? s_dg_rt_lastw[slot] : 0;
    fprintf(stderr, "[DG-RTL] arm=%d %s slot=%d old=0x%08X %ux%u dxgi=%u -> new=0x%08X %ux%u dxgi=%u frame=%llu batch=%d id=%llu records=%u slot_lastw=%llu %s%c",
            s_dg_arm, kind, slot, ooff, ow, oh, odx, noff, nw, nh, ndx, s_dg_cur_frame, s_dg_cur_bif,
            s_dg_batch_id, s_d3d.draw_count, lw, is_create ? "" : sf_dg_lastw_word(lw), 10);
}

/* Unique colour-surface setups after an arm (64 per arm), so the stage-3 surface moves show. */
static void sf_dg_rtoff(const rsx_state* st, u32 raw)
{
    if (!s_dg_arm || !st) return;
    const u32 k = st->surface_color_offset[0] ^ (st->color_target << 24) ^ (st->surface_clip_w << 8)
                ^ (st->surface_clip_h << 18) ^ st->surface_format ^ (st->surface_zeta_offset * 7u);
    for (int i = 0; i < s_dg_rtoff_ns; i++) if (s_dg_rtoff_seen[i] == k) return;
    if (s_dg_rtoff_ns >= 64) return;
    s_dg_rtoff_seen[s_dg_rtoff_ns++] = k;
    fprintf(stderr, "[DG-RTOFF] arm=%d frame=%llu batch=%d fmt=0x%X tgt=0x%X off=0x%X,0x%X,0x%X,0x%X zeta=0x%X clip=%ux%u display=%d%c",
            s_dg_arm, s_dg_frame_id, s_dg_bif, st->surface_format, st->color_target,
            st->surface_color_offset[0], st->surface_color_offset[1], st->surface_color_offset[2],
            st->surface_color_offset[3], st->surface_zeta_offset, st->surface_clip_w, st->surface_clip_h,
            cellGcmOffsetIsDisplay(raw), 10);
}
/* ======================================================================== [sf-diag1796] end */

/* [saud-rtalias] 2026-12-03 (SAUD runtime layer, generic): offscreen render targets keyed by
 * (offset, width, height, format), not by offset alone.
 *
 * Titles reuse one guest address for a chain of targets of different sizes inside one frame
 * (inFamous NPUA80480: 0x01AB8000 is 1280x720, then 1280x180, then 512x288, then 1280x720 again;
 * 0x021C0000 is 1280x720 and 256x256). With one slot per offset the per-batch pre-pass recreated
 * the slot once per size (a GPU wait each time) and every draw of the batch then rendered into
 * whichever size was created last, so the full-size passes were squeezed into a small target and
 * the small passes lost their contents: a stretched, garbled picture. Now each (offset, size,
 * format) has its own slot; a draw renders into the slot of its own size, a texture binds the slot
 * whose size matches the sampled texture, and a plain offset lookup returns the slot drawn into
 * most recently. SAUD_RT_ALIAS_OFF=1 restores the old one-slot-per-offset behaviour. */
static unsigned long long s_offrt_seq = 0;
static int saud_rt_alias_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_RT_ALIAS_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-rtalias] render targets keyed by (offset, size, format): %s%c",
                v ? "ON" : "OFF (SAUD_RT_ALIAS_OFF)", 10);
    }
    return v;
}
static int off_rt_off_match(u32 slot_off, u32 off)
{
    if (slot_off == off) return 1;
    /* [sf-1805] a texture names a raw offset: also match a main-memory surface at that offset */
    return sf1805_ctxdma_on() && !(off & SF1805_MAIN_TAG) && slot_off == (off | SF1805_MAIN_TAG);
}
/* The DXGI format off_rt_get gives a surface of this RSX colour format. */
static DXGI_FORMAT off_rt_want_dxgi(u32 rsx_fmt)
{
    DXGI_FORMAT f = rsx_surface_dxgi(rsx_fmt);
    static int f8 = -1;
    if (f8 < 0) { const char* e = getenv("RT_FORCE_RGBA8"); f8 = e ? atoi(e) : 0; }
    if (f8) f = DXGI_FORMAT_R8G8B8A8_UNORM;
    return f;
}

static int off_rt_find(u32 off)
{
    if (!off) return -1;
    if (!saud_rt_alias_on()) {
        for (int i = 0; i < MAX_OFF_RTS; i++)
            if (s_d3d.off_rt[i].res && s_d3d.off_rt[i].off == off) return i;
        if (sf1805_ctxdma_on() && !(off & SF1805_MAIN_TAG))
            for (int i = 0; i < MAX_OFF_RTS; i++)
                if (s_d3d.off_rt[i].res && s_d3d.off_rt[i].off == (off | SF1805_MAIN_TAG)) return i;
        return -1;
    }
    /* Several sizes may share the offset: the one drawn into last. An exact offset beats the
     * main-memory alias, as before. */
    int best = -1, pass;
    for (pass = 0; pass < 2 && best < 0; pass++)
        for (int i = 0; i < MAX_OFF_RTS; i++) {
            if (!s_d3d.off_rt[i].res) continue;
            const int m = pass == 0 ? (s_d3d.off_rt[i].off == off) : off_rt_off_match(s_d3d.off_rt[i].off, off);
            if (m && (best < 0 || s_d3d.off_rt[i].seq > s_d3d.off_rt[best].seq)) best = i;
        }
    return best;
}

/* The slot of exactly this surface (offset, size, DXGI format), or -1. */
static int off_rt_find_exact(u32 off, u32 w, u32 h, u32 dxgi)
{
    if (!off) return -1;
    for (int i = 0; i < MAX_OFF_RTS; i++)
        if (s_d3d.off_rt[i].res && s_d3d.off_rt[i].off == off &&
            s_d3d.off_rt[i].w == w && s_d3d.off_rt[i].h == h && s_d3d.off_rt[i].dxgi == dxgi) return i;
    return -1;
}

/* The slot a draw renders into: its own surface size and format (0 = the display size, as
 * off_rt_get assumes), else the plain offset lookup. */
static int off_rt_find_draw(u32 off, u32 w, u32 h, u32 rsx_fmt)
{
    if (!off) return -1;
    if (!saud_rt_alias_on()) return off_rt_find(off);
    if (!w) w = s_d3d.width;
    if (!h) h = s_d3d.height;
    const int s = off_rt_find_exact(off, w, h, (u32)off_rt_want_dxgi(rsx_fmt));
    return s >= 0 ? s : off_rt_find(off);
}

/* The slot a sampled texture reads: the surface at this offset whose size matches the texture
 * (the latest such one), else the plain offset lookup. */
static int off_rt_find_tex(u32 off, u32 w, u32 h)
{
    if (!off) return -1;
    if (!saud_rt_alias_on() || !w || !h) return off_rt_find(off);
    int best = -1;
    for (int i = 0; i < MAX_OFF_RTS; i++) {
        const OffRT* r = &s_d3d.off_rt[i];
        if (!r->res || !off_rt_off_match(r->off, off) || r->w != w || r->h != h) continue;
        if (best < 0 || r->seq > s_d3d.off_rt[best].seq) best = i;
    }
    return best >= 0 ? best : off_rt_find(off);
}

/* Ensure an RT resource exists for this surface; (re)creates the RTV at
 * rt_rtv_heap[i] and the SRV at srv_heap[RT_SRV_BASE+i]. */
static int off_rt_get(u32 off, u32 w, u32 h, u32 rsx_fmt)
{
    if (!off || !s_d3d.rt_rtv_heap || !s_d3d.srv_heap) return -1;
    if (!w) w = s_d3d.width;
    if (!h) h = s_d3d.height;
    DXGI_FORMAT want_fmt = rsx_surface_dxgi(rsx_fmt);
    /* RT_FORCE_RGBA8=1: allocate every offscreen target as R8G8B8A8 rather than
     * its native format. A title whose final composite reads a half-float
     * surface cannot be shown with a plain CopyTextureRegion, and giving it an
     * 8-bit target costs HDR precision but makes the composite a same-format
     * copy. A stopgap for looking at the frame, not a rendering fix. */
    { static int f8 = -1;
      if (f8 < 0) { const char* e = getenv("RT_FORCE_RGBA8"); f8 = e ? atoi(e) : 0; }
      if (f8) want_fmt = DXGI_FORMAT_R8G8B8A8_UNORM; }
    int slot = off_rt_find(off);
    /* [saud-rtalias] another size or format at the same offset gets its own slot; the slot of
     * this exact surface is reused as is (no recreate, no GPU wait). */
    if (saud_rt_alias_on() && slot >= 0) {
        const int ex = off_rt_find_exact(off, w, h, (u32)want_fmt);
        if (ex >= 0) { s_d3d.off_rt[ex].used = 1; return ex; }
        slot = -1;
    }
    if (slot >= 0) {
        OffRT* r = &s_d3d.off_rt[slot];
        if (r->w == w && r->h == h && r->dxgi == (u32)want_fmt) { r->used = 1; return slot; }
        /* The frame in flight still references this resource -- releasing it here
         * is "was deleted prior to closing the command list" (D3D12 message 921),
         * and every draw recorded against it silently lands nowhere while the
         * replacement reads back empty. Let the GPU finish first. Recreations are
         * rare (a surface changing size), so the stall costs nothing. */
        { static int _rl = -1; if (_rl < 0) _rl = getenv("SF_RTLIFE") ? 1 : 0;
          if (_rl) { static int _n = 0; if (_n++ < 200) fprintf(stderr, "[SFRTL] RECREATE off=0x%08X %ux%u dxgi=%u -> %ux%u dxgi=%u (draw_count=%u)%c", off, r->w, r->h, r->dxgi, w, h, (u32)want_fmt, s_d3d.draw_count, 10); } }
        sf_dg_rtl("RECREATE", slot, r->off, r->w, r->h, r->dxgi, off, w, h, (u32)want_fmt);   /* [sf-diag1796] */
        wait_for_gpu();
        r->res->lpVtbl->Release(r->res); r->res = NULL;   /* dims/format changed */
        if (r->up) { r->up->lpVtbl->Release(r->up); r->up = NULL; }
    } else {
        for (int i = 0; i < MAX_OFF_RTS; i++)
            if (!s_d3d.off_rt[i].res) { slot = i; break; }
        if (slot < 0) {   /* evict an entry not used this frame */
            for (int i = 0; i < MAX_OFF_RTS; i++)
                if (!s_d3d.off_rt[i].used) { slot = i; break; }
            { static int _rl = -1; if (_rl < 0) _rl = getenv("SF_RTLIFE") ? 1 : 0;
              if (_rl) { static int _n = 0; if (_n++ < 200) fprintf(stderr, "[SFRTL] EVICT slot=%d off=0x%08X for off=0x%08X (slot<0=%d)%c", slot, slot >= 0 ? s_d3d.off_rt[slot].off : 0u, off, slot < 0, 10); } }
            if (slot >= 0) sf_dg_rtl("EVICT", slot, s_d3d.off_rt[slot].off, s_d3d.off_rt[slot].w,
                                     s_d3d.off_rt[slot].h, s_d3d.off_rt[slot].dxgi, off, w, h, (u32)want_fmt);   /* [sf-diag1796] */
            else sf_dg_rtl("EVICT-FAIL", -1, 0, 0, 0, 0, off, w, h, (u32)want_fmt);
            if (slot < 0) return -1;
            wait_for_gpu();   /* same hazard as above: the frame may still use it */
            s_d3d.off_rt[slot].res->lpVtbl->Release(s_d3d.off_rt[slot].res);
            s_d3d.off_rt[slot].res = NULL;
            if (s_d3d.off_rt[slot].up) {
                s_d3d.off_rt[slot].up->lpVtbl->Release(s_d3d.off_rt[slot].up);
                s_d3d.off_rt[slot].up = NULL;
            }
        }
    }
    OffRT* r = &s_d3d.off_rt[slot];
    D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td = {0};
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    td.Width = w * RS(); td.Height = h * RS(); td.DepthOrArraySize = 1; td.MipLevels = 1;   /* [sf-rscale] */
    td.Format = want_fmt; td.SampleDesc.Count = 1;
    td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    td.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    D3D12_CLEAR_VALUE cv = {0};
    cv.Format = td.Format;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
            D3D12_RESOURCE_STATE_COPY_DEST, &cv,
            &IID_ID3D12Resource, (void**)&r->res)))
        return -1;
    r->off = off; r->w = w; r->h = h; r->dxgi = (u32)want_fmt;
    r->st = D3D12_RESOURCE_STATE_COPY_DEST;
    r->used = 1;
    r->seq = ++s_offrt_seq;   /* [saud-rtalias] */
    sf_dg_rtl("CREATE", slot, 0, 0, 0, 0, off, w, h, (u32)want_fmt);   /* [sf-diag1796] */
    s_dg_rt_lastw[slot] = 0;
    rdoc_name((ID3D12Object*)r->res, "rt 0x%08X %ux%u rsxfmt %02X", off, w, h, rsx_fmt);

    /* Populate the new RT from guest memory: titles CPU-initialise their
     * render-target buffers (wave fills the height fields with texels of
     * (0,0,0, 1.0f) -- the .w is 'inverse of mass'; from an all-zero GPU
     * resource the water simulation can never boot). Guest data is
     * big-endian and tightly packed. */
    {
        extern uint8_t* vm_base;
        extern u32 cellGcmResolveOffset(u32);
        u32 bpp = (want_fmt == DXGI_FORMAT_R16G16B16A16_FLOAT) ? 8u :
                  (want_fmt == DXGI_FORMAT_R32G32B32A32_FLOAT) ? 16u :
                  (want_fmt == DXGI_FORMAT_R32_FLOAT) ? 4u : 4u;
        u32 pitch = (w * bpp + 255) & ~255u;
        u32 src = cellGcmResolveOffset(off);
        if (RS() == 1 && vm_base && src != 0xFFFFFFFFu) {   /* [sf-rscale] scaled targets start cleared */
            D3D12_HEAP_PROPERTIES hu = {0}; hu.Type = D3D12_HEAP_TYPE_UPLOAD;
            D3D12_RESOURCE_DESC bd = {0};
            bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
            bd.Width = (u64)pitch * h; bd.Height = 1; bd.DepthOrArraySize = 1;
            bd.MipLevels = 1; bd.SampleDesc.Count = 1;
            bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
            if (SUCCEEDED(s_d3d.device->lpVtbl->CreateCommittedResource(
                    s_d3d.device, &hu, D3D12_HEAP_FLAG_NONE, &bd,
                    D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                    &IID_ID3D12Resource, (void**)&r->up))) {
                void* mp = NULL; D3D12_RANGE nr = {0,0};
                if (SUCCEEDED(r->up->lpVtbl->Map(r->up, 0, &nr, &mp)) && mp) {
                    const u8* sp = vm_base + src;
                    for (u32 y = 0; y < h; y++) {
                        const u8* srow = sp + (u64)y * w * bpp;
                        u8* drow = (u8*)mp + (u64)y * pitch;
                        if (want_fmt == DXGI_FORMAT_R8G8B8A8_UNORM) {
                            /* guest A8R8G8B8 (bytes A,R,G,B) -> R,G,B,A */
                            for (u32 x = 0; x < w; x++) {
                                drow[x*4+0] = srow[x*4+1];
                                drow[x*4+1] = srow[x*4+2];
                                drow[x*4+2] = srow[x*4+3];
                                drow[x*4+3] = srow[x*4+0];
                            }
                        } else if (want_fmt == DXGI_FORMAT_R16G16B16A16_FLOAT) {
                            for (u32 x = 0; x < w * 4; x++) {   /* u16 halves, BE */
                                drow[x*2+0] = srow[x*2+1];
                                drow[x*2+1] = srow[x*2+0];
                            }
                        } else {                                 /* u32 floats, BE */
                            u32 nw = (w * bpp) / 4;
                            for (u32 x = 0; x < nw; x++) {
                                drow[x*4+0] = srow[x*4+3];
                                drow[x*4+1] = srow[x*4+2];
                                drow[x*4+2] = srow[x*4+1];
                                drow[x*4+3] = srow[x*4+0];
                            }
                        }
                    }
                    r->up->lpVtbl->Unmap(r->up, 0, NULL);
                    D3D12_TEXTURE_COPY_LOCATION cdst = {0}, csrc = {0};
                    cdst.pResource = r->res;
                    cdst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
                    csrc.pResource = r->up;
                    csrc.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
                    csrc.PlacedFootprint.Footprint.Format   = want_fmt;
                    csrc.PlacedFootprint.Footprint.Width    = w;
                    csrc.PlacedFootprint.Footprint.Height   = h;
                    csrc.PlacedFootprint.Footprint.Depth    = 1;
                    csrc.PlacedFootprint.Footprint.RowPitch = pitch;
                    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &cdst, 0, 0, 0, &csrc, NULL);
                }
            }
        }
        {
            D3D12_RESOURCE_BARRIER b = {0};
            b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
            b.Transition.pResource   = r->res;
            b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
            b.Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
            b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
            s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
            r->st = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        }
    }

    D3D12_CPU_DESCRIPTOR_HANDLE rh;
    s_d3d.rt_rtv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.rt_rtv_heap, &rh);
    rh.ptr += (u64)slot * s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
        s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    s_d3d.device->lpVtbl->CreateRenderTargetView(s_d3d.device, r->res, NULL, rh);

    D3D12_SHADER_RESOURCE_VIEW_DESC sv = {0};
    sv.Format = td.Format;
    sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
    sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    sv.Texture2D.MipLevels = 1;
    D3D12_CPU_DESCRIPTOR_HANDLE sh;
    s_d3d.srv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &sh);
    sh.ptr += (u64)(RT_SRV_BASE + slot) * s_d3d.srv_inc;
    s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, r->res, &sv, sh);

    static int _log = 0;
    if (PS3_LOG_FIRST(_log, 8))
        printf("[D3D12] offscreen RT %d: off=0x%X %ux%u (render-to-texture)\n",
               slot, off, w, h);
    return slot;
}

static D3D12_CPU_DESCRIPTOR_HANDLE off_rt_rtv(int slot)
{
    D3D12_CPU_DESCRIPTOR_HANDLE rh;
    s_d3d.rt_rtv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.rt_rtv_heap, &rh);
    rh.ptr += (u64)slot * s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
        s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    return rh;
}

/* Write a texture SRV (or a null SRV when res == NULL) at an absolute SRV
 * heap slot. Used to fill per-draw t0-t3 descriptor windows. */
static void srv_write_ex(u32 heap_slot, ID3D12Resource* res, DXGI_FORMAT fmt,
                         UINT mapping, int cube)
{
    D3D12_SHADER_RESOURCE_VIEW_DESC sv = {0};
    sv.Format = fmt;
    sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
    sv.Shader4ComponentMapping = mapping;
    sv.Texture2D.MipLevels = 1;
    if (cube) {   /* must match the TextureCube declaration in the HLSL */
        sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURECUBE;
        sv.TextureCube.MipLevels = 1;
        sv.TextureCube.MostDetailedMip = 0;
        sv.TextureCube.ResourceMinLODClamp = 0.0f;
    }
    D3D12_CPU_DESCRIPTOR_HANDLE h;
    s_d3d.srv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &h);
    h.ptr += (u64)heap_slot * s_d3d.srv_inc;
    s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, res, &sv, h);
}

static void srv_write(u32 heap_slot, ID3D12Resource* res, DXGI_FORMAT fmt, UINT mapping)
{
    srv_write_ex(heap_slot, res, fmt, mapping, 0);
}

/* [sf-srvdedup] descriptor-table reuse for identical per-draw SRV sets (see fixN8_srv/patch_srvdedup.py). */
typedef struct { void* res; u32 fmt, map; u32 cube, pad; } SrvD;
static SrvD s_srvd[MAX_DRAWS][DRAW_SRV_STRIDE];
static u32 s_srv_src[MAX_DRAWS], s_srv_src_gen[MAX_DRAWS];
#define SRVDD_HT 1024u
static u32 s_srvdd_ht[SRVDD_HT], s_srvdd_ht_gen[SRVDD_HT], s_srvdd_gen = 1;
static int s_srvdd_on = -1;
static unsigned long long s_srvdd_hit, s_srvdd_miss;
static int srvdd_enabled(void)
{
    if (s_srvdd_on < 0) {
        const char* e = getenv("SF_SRVDEDUP_OFF"); s_srvdd_on = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[sf-srvdedup] descriptor-table reuse %s%c", s_srvdd_on ? "ON" : "OFF (SF_SRVDEDUP_OFF)", 10);
    }
    return s_srvdd_on;
}
static void srvdd_batch_begin(void) { if (++s_srvdd_gen == 0) s_srvdd_gen = 1; }
/* [saud-srvcache] T-120: per-batch memo of one texture unit's SRV resolution (SAUD_SRVCACHE_OFF=1 = old path).
 * Key = unit index, the unit's whole recorded texture state, its shadow-compare and cube bits and the
 * display-draw-prior flag. Everything else the resolution reads (render-target and depth tables, the screen copy,
 * captured sub-viewports, CPU-written ranges, guest bytes) is settled before the per-draw loop and does not change
 * inside it; a guest texture slot bound in this batch is never evicted in it (vp_upload_tex_slot takes only unused
 * slots). Valid for the current s_srvdd_gen (one batch). Units that take the [saud-disptex] path are never memoised. */
#define SAUD_SRVC_N 8192u
typedef struct { u32 gen, u, extra, pad; u32 tex[16]; SrvD sd; int rt, ds; } SaudSrvcEnt;
typedef char saud_srvc_key_fits[(sizeof(((D3D12DrawRecord*)0)->tex[0]) <= 16u * 4u) ? 1 : -1];
static SaudSrvcEnt s_srvc[SAUD_SRVC_N];
static SaudSrvcEnt s_srvc_key;               /* key of the unit being resolved (miss) */
static int s_srvc_pend = -1;                 /* bucket to fill after the unit is resolved, -1 = none */
static unsigned long long s_srvc_hit = 0, s_srvc_miss = 0;
static inline u32 saud_srvc_hash(const u32* w, u32 nw)
{
    u32 h = 2166136261u;
    for (u32 i = 0; i < nw; i++) { h ^= w[i]; h *= 16777619u; h ^= h >> 15; }
    return h;
}
static int saud_srvcache_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_SRVCACHE_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        /* exact per-call behaviour of these diagnostics needs the old path */
        if (getenv("TEX_BINDDBG") || getenv("TEX_BUDGET") || getenv("TEX_NOCACHE") || getenv("SUBVP_DBG")) v = 0;
        fprintf(stderr, "[saud-srvcache] per-batch texture-unit SRV memo %s%c",
                v ? "ON" : "OFF (SAUD_SRVCACHE_OFF=1 or a texture debug switch)", 10);
    }
    return v;
}
static void srv_stage(u32 heap_slot, ID3D12Resource* res, DXGI_FORMAT fmt, UINT mapping, int cube)
{
    if (!srvdd_enabled()) { srv_write_ex(heap_slot, res, fmt, mapping, cube); return; }
    const u32 rel = heap_slot - DRAW_SRV_BASE;
    SrvD* o = &s_srvd[rel / DRAW_SRV_STRIDE][rel % DRAW_SRV_STRIDE];
    o->res = (void*)res; o->fmt = (u32)fmt; o->map = (u32)mapping; o->cube = cube ? 1u : 0u; o->pad = 0;
}
static void srv_stage4(u32 heap_slot, ID3D12Resource* res, DXGI_FORMAT fmt, UINT mapping)
{
    srv_stage(heap_slot, res, fmt, mapping, 0);
}
static void srv_commit(u32 d)   /* after all 16 units of draw d are staged */
{
    s_srv_src[d] = d; s_srv_src_gen[d] = s_srvdd_gen;
    if (!srvdd_enabled()) return;
    const SrvD* cur = s_srvd[d];
    unsigned long long h = 1469598103934665603ull;
    for (int u = 0; u < DRAW_SRV_STRIDE; u++) {
        h ^= (unsigned long long)(uintptr_t)cur[u].res; h *= 1099511628211ull;
        h ^= (unsigned long long)cur[u].fmt | ((unsigned long long)cur[u].map << 16) | ((unsigned long long)cur[u].cube << 48);
        h *= 1099511628211ull;
    }
    const u32 b = (u32)(h ^ (h >> 31)) & (SRVDD_HT - 1u);
    if (s_srvdd_ht_gen[b] == s_srvdd_gen) {
        const u32 p = s_srvdd_ht[b];
        if (p < d && s_srv_src_gen[p] == s_srvdd_gen && s_srv_src[p] == p && !memcmp(s_srvd[p], cur, sizeof s_srvd[0])) {
            s_srv_src[d] = p; s_srvdd_hit++;
            if (((s_srvdd_hit + s_srvdd_miss) & 0xFFFFFull) == 0)   /* stats on hits too (n8 build printed only on a miss) */
                fprintf(stderr, "[sf-srvdedup] tables reused %llu, written %llu (%.1f%% reused)%c", s_srvdd_hit, s_srvdd_miss,
                        100.0 * (double)s_srvdd_hit / (double)(s_srvdd_hit + s_srvdd_miss), 10);
            return;
        }
    }
    for (int u = 0; u < DRAW_SRV_STRIDE; u++)
        srv_write_ex(DRAW_SRV_BASE + d * DRAW_SRV_STRIDE + (u32)u, (ID3D12Resource*)cur[u].res, (DXGI_FORMAT)cur[u].fmt,
                     (UINT)cur[u].map, (int)cur[u].cube);
    s_srvdd_ht[b] = d; s_srvdd_ht_gen[b] = s_srvdd_gen; s_srvdd_miss++;
    if (((s_srvdd_hit + s_srvdd_miss) & 0xFFFFFull) == 0)
        fprintf(stderr, "[sf-srvdedup] tables reused %llu, written %llu (%.1f%% reused)%c", s_srvdd_hit, s_srvdd_miss,
                100.0 * (double)s_srvdd_hit / (double)(s_srvdd_hit + s_srvdd_miss), 10);
}
static u32 srv_table_of(u32 d)   /* record time: the table this draw binds */
{
    return (d < MAX_DRAWS && s_srv_src_gen[d] == s_srvdd_gen) ? s_srv_src[d] : d;
}

static void off_rt_transition(int slot, D3D12_RESOURCE_STATES to)
{
    OffRT* r = &s_d3d.off_rt[slot];
    if (r->st == to) return;
    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource   = r->res;
    b.Transition.StateBefore = r->st;
    b.Transition.StateAfter  = to;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    r->st = to;
}

/* [saud-zlog] T-116 diagnostic (SAUD_ZLOG=<first frame>:<frames>): depth binds and depth clears of those frames. */
static int saud_zlog_on(void)
{
    static int init = 0; static unsigned long long f0 = 0, nf = 0;
    if (!init) { init = 1; const char* e = getenv("SAUD_ZLOG");
                 if (e) { f0 = strtoull(e, NULL, 10); const char* c = strchr(e, ':'); nf = c ? strtoull(c + 1, NULL, 10) : 1; }
                 if (e) fprintf(stderr, "[saud-zlog] diagnostic ON: frames %llu..%llu%c", f0, f0 + nf - 1, 10); }
    const unsigned long long fc = (unsigned long long)s_d3d.frame_count;
    return nf && fc >= f0 && fc < f0 + nf;
}

/* [saud-zclr] T-116: a guest depth clear reaches every depth slot of its zeta offset (SAUD_ZCLR_ALIAS_OFF=1 = old). */
static unsigned long long s_zclr_n = 0, s_zclr_slots = 0;
static int saud_zclr_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_ZCLR_ALIAS_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-zclr] a depth clear also clears the other depth slots of its offset: %s%c",
                v ? "ON" : "OFF (SAUD_ZCLR_ALIAS_OFF=1)", 10);
    }
    return v;
}

/* [saud-dbalias] 2026-12-03 (SAUD runtime layer, generic): depth surfaces keyed by
 * (offset, width, height, guest depth format), the same rule [saud-rtalias] applies to colour
 * targets. Before, one depth slot existed per offset: a pass of another size at the same offset
 * either grew it (GPU wait, contents lost) or used a larger surface than its colour target.
 * Now each (offset, size, format) has its own slot; a draw binds the slot of its own size, a
 * depth texture binds the slot whose size matches the texture (else the one bound most
 * recently), and a plain offset lookup returns the slot bound most recently.
 * SAUD_DB_ALIAS_OFF=1 restores the old one-slot-per-offset behaviour (6-slot pool). */
static unsigned long long s_offds_seq = 0;
static int saud_db_alias_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_DB_ALIAS_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-dbalias] depth buffers keyed by (offset, size, format): %s%c",
                v ? "ON" : "OFF (SAUD_DB_ALIAS_OFF)", 10);
    }
    return v;
}

/* [saud-dbalias-pure begin] slot choice over a plain key table (no D3D12 types; unit-tested
 * on its own by tests/test_runtime_dbalias.py). */
typedef struct {
    int                live;        /* the slot holds a resource */
    u32                off, w, h, zfmt;
    unsigned long long seq;         /* larger = bound more recently */
    u64                last_frame;  /* frame of the last pass that bound it */
} saud_ds_key;

/* The slot of exactly this depth surface, or -1. */
static int saud_ds_pick_exact(const saud_ds_key* k, int n, u32 off, u32 w, u32 h, u32 zfmt)
{
    for (int i = 0; i < n; i++)
        if (k[i].live && k[i].off == off && k[i].w == w && k[i].h == h && k[i].zfmt == zfmt) return i;
    return -1;
}

/* Of the slots at this offset, the one bound most recently, or -1. */
static int saud_ds_pick_latest(const saud_ds_key* k, int n, u32 off)
{
    int best = -1;
    for (int i = 0; i < n; i++)
        if (k[i].live && k[i].off == off && (best < 0 || k[i].seq > k[best].seq)) best = i;
    return best;
}

/* A depth surface read as a texture: the slot at this offset whose size matches the texture
 * (the latest such one), else the latest slot at the offset, else -1. */
static int saud_ds_pick_tex(const saud_ds_key* k, int n, u32 off, u32 w, u32 h)
{
    int best = -1;
    for (int i = 0; i < n; i++)
        if (k[i].live && k[i].off == off && w && h && k[i].w == w && k[i].h == h &&
            (best < 0 || k[i].seq > k[best].seq)) best = i;
    return best >= 0 ? best : saud_ds_pick_latest(k, n, off);
}

/* Where a new surface goes: a free slot, else the least recently bound slot no pass bound
 * this frame, else -1 (every slot is in use this frame). */
static int saud_ds_pick_victim(const saud_ds_key* k, int n, u64 frame)
{
    int best = -1;
    for (int i = 0; i < n; i++) {
        if (!k[i].live) return i;
        if (k[i].last_frame == frame) continue;
        if (best < 0 || k[i].seq < k[best].seq) best = i;
    }
    return best;
}
/* [saud-dbalias-pure end] */

static void off_ds_keys(saud_ds_key* k)
{
    for (int i = 0; i < MAX_OFF_DS; i++) {
        const OffDS* z = &s_d3d.off_ds[i];
        k[i].live = z->res != NULL;
        k[i].off = z->off; k[i].w = z->w; k[i].h = z->h; k[i].zfmt = z->zfmt;
        k[i].seq = z->seq; k[i].last_frame = z->last_frame;
    }
}

/* A depth surface by its zeta offset, offset 0 included (surface binding only;
 * texture lookups keep off_ds_find, where raw 0 means no texture). Several sizes
 * may share the offset ([saud-dbalias]): the one bound most recently. */
static int off_ds_find_z(u32 off)
{
    if (saud_db_alias_on()) {
        saud_ds_key k[MAX_OFF_DS];
        off_ds_keys(k);
        return saud_ds_pick_latest(k, MAX_OFF_DS, off);
    }
    for (int i = 0; i < MAX_OFF_DS; i++)
        if (s_d3d.off_ds[i].res && s_d3d.off_ds[i].off == off) return i;
    return -1;
}

/* [saud-dbalias] The depth slot a draw binds: its own surface size and depth format, else the
 * plain offset lookup. */
static int off_ds_find_draw(u32 off, u32 w, u32 h, u32 zfmt)
{
    if (!saud_db_alias_on()) return off_ds_find_z(off);
    saud_ds_key k[MAX_OFF_DS];
    off_ds_keys(k);
    const int i = saud_ds_pick_exact(k, MAX_OFF_DS, off, w, h, zfmt);
    return i >= 0 ? i : saud_ds_pick_latest(k, MAX_OFF_DS, off);
}

static int off_ds_find(u32 off)
{
    if (!off) return -1;
    for (int i = 0; i < MAX_OFF_DS; i++)
        if (s_d3d.off_ds[i].res && s_d3d.off_ds[i].off == off) return i;
    if (sf1805_ctxdma_on() && !(off & SF1805_MAIN_TAG))   /* [sf-1805] main-memory depth surface */
        for (int i = 0; i < MAX_OFF_DS; i++)
            if (s_d3d.off_ds[i].res && s_d3d.off_ds[i].off == (off | SF1805_MAIN_TAG)) return i;
    return -1;
}

/* [saud-dbalias] A depth surface sampled as a texture of size w x h (raw 0 = no texture). */
static int off_ds_find_tex(u32 off, u32 w, u32 h)
{
    if (!saud_db_alias_on()) return off_ds_find(off);
    if (!off) return -1;
    saud_ds_key k[MAX_OFF_DS];
    off_ds_keys(k);
    int i = saud_ds_pick_tex(k, MAX_OFF_DS, off, w, h);
    if (i < 0 && sf1805_ctxdma_on() && !(off & SF1805_MAIN_TAG))   /* [sf-1805] main-memory depth surface */
        i = saud_ds_pick_tex(k, MAX_OFF_DS, off | SF1805_MAIN_TAG, w, h);
    return i;
}

static D3D12_CPU_DESCRIPTOR_HANDLE off_ds_dsv(int i)
{
    D3D12_CPU_DESCRIPTOR_HANDLE h;
    s_d3d.ds_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.ds_heap, &h);
    h.ptr += (u64)i * s_d3d.device->lpVtbl->GetDescriptorHandleIncrementSize(
        s_d3d.device, D3D12_DESCRIPTOR_HEAP_TYPE_DSV);
    return h;
}

static void off_ds_transition(int i, D3D12_RESOURCE_STATES to)
{
    OffDS* z = &s_d3d.off_ds[i];
    if (z->st == to) return;
    D3D12_RESOURCE_BARRIER br = {0};
    br.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    br.Transition.pResource   = z->res;
    br.Transition.StateBefore = z->st;
    br.Transition.StateAfter  = to;
    br.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &br);
    z->st = to;
}

/* The depth surface at this zeta offset, made on first use at the size of the
 * pass that binds it. A larger pass on the same offset grows it (contents
 * lost); a smaller one uses it as it is, so passes of two sizes sharing one
 * depth surface do not recreate it every frame. With the pool full, an entry
 * no pass bound this frame makes way. */
static int off_ds_get(u32 off, u32 w, u32 h, u32 zfmt)
{
    if (!w || !h) return off_ds_find_z(off);
    int i;
    if (saud_db_alias_on()) {
        /* [saud-dbalias] another size or format at the same offset gets its own slot. */
        saud_ds_key k[MAX_OFF_DS];
        off_ds_keys(k);
        i = saud_ds_pick_exact(k, MAX_OFF_DS, off, w, h, zfmt);
        if (i >= 0) { s_d3d.off_ds[i].last_frame = s_d3d.frame_count; return i; }
        i = saud_ds_pick_victim(k, MAX_OFF_DS, s_d3d.frame_count);
        if (i < 0) return -1;
    } else {
    i = off_ds_find_z(off);
    if (i >= 0) {
        OffDS* z = &s_d3d.off_ds[i];
        z->last_frame = s_d3d.frame_count;
        if (w <= z->w && h <= z->h) return i;
        if (z->w > w) w = z->w;
        if (z->h > h) h = z->h;
    } else {
        for (i = 0; i < OLD_OFF_DS_POOL && s_d3d.off_ds[i].res; i++) {}
        if (i >= OLD_OFF_DS_POOL) {
            for (i = 0; i < OLD_OFF_DS_POOL && s_d3d.off_ds[i].last_frame == s_d3d.frame_count; i++) {}
            if (i >= OLD_OFF_DS_POOL) return -1;
        }
    }
    }
    if (s_d3d.off_ds[i].res) {
        /* An earlier frame may still reference it (see off_rt_get). */
        wait_for_gpu();
        s_d3d.off_ds[i].res->lpVtbl->Release(s_d3d.off_ds[i].res);
        s_d3d.off_ds[i].res = NULL;
    }
    if (!s_d3d.ds_heap) {
        D3D12_DESCRIPTOR_HEAP_DESC hd = {0};
        hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_DSV;
        hd.NumDescriptors = MAX_OFF_DS;
        if (FAILED(s_d3d.device->lpVtbl->CreateDescriptorHeap(
                s_d3d.device, &hd, &IID_ID3D12DescriptorHeap, (void**)&s_d3d.ds_heap)))
            return -1;
    }
    D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td = {0};
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    td.Width = w * RS(); td.Height = h * RS(); td.DepthOrArraySize = 1; td.MipLevels = 1;   /* [sf-rscale] */
    td.Format = DXGI_FORMAT_R24G8_TYPELESS; td.SampleDesc.Count = 1;
    td.Flags = D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL;
    D3D12_CLEAR_VALUE cv = {0};
    cv.Format = DXGI_FORMAT_D24_UNORM_S8_UINT;
    cv.DepthStencil.Depth = 1.0f;
    OffDS* z = &s_d3d.off_ds[i];
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td, D3D12_RESOURCE_STATE_DEPTH_WRITE, &cv,
            &IID_ID3D12Resource, (void**)&z->res)))
        return -1;
    z->off = off; z->w = w; z->h = h;
    z->zfmt = zfmt; z->seq = ++s_offds_seq;   /* [saud-dbalias] */
    z->st = D3D12_RESOURCE_STATE_DEPTH_WRITE;
    z->cleared = 0; z->gen = 0; z->conv_gen = 0xFFFFFFFFu;
    z->last_frame = s_d3d.frame_count;
    D3D12_DEPTH_STENCIL_VIEW_DESC dv = {0};
    dv.Format = DXGI_FORMAT_D24_UNORM_S8_UINT;
    dv.ViewDimension = D3D12_DSV_DIMENSION_TEXTURE2D;
    s_d3d.device->lpVtbl->CreateDepthStencilView(s_d3d.device, z->res, &dv, off_ds_dsv(i));
    D3D12_SHADER_RESOURCE_VIEW_DESC sv = {0};
    sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
    sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    sv.Texture2D.MipLevels = 1;
    D3D12_CPU_DESCRIPTOR_HANDLE sh;
    s_d3d.srv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &sh);
    sh.ptr += (u64)(DS_SRV_BASE + i * 2) * s_d3d.srv_inc;
    sv.Format = DXGI_FORMAT_R24_UNORM_X8_TYPELESS;
    s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, z->res, &sv, sh);
    sh.ptr += s_d3d.srv_inc;
    sv.Format = DXGI_FORMAT_X24_TYPELESS_G8_UINT;
    sv.Texture2D.PlaneSlice = 1;
    s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, z->res, &sv, sh);
    return i;
}

/* Pipeline for the colour copy of a depth surface: what a guest sampling the
 * surface as A8R8G8B8 reads. The D24S8 word sits big-endian in memory, depth in
 * the top 24 bits, so the bytes are A = depth[23:16], R = depth[15:8],
 * G = depth[7:0], B = stencil. */
static int dsconv_init(void)
{
    if (s_d3d.dsconv_pso) return 1;
    static int failed = 0;
    if (failed) return 0;
    failed = 1;
    static const char vs[] =
        "float4 main(uint id : SV_VertexID) : SV_Position {\n"
        "    float2 p = float2((id << 1) & 2, id & 2);\n"
        "    return float4(p * float2(2, -2) + float2(-1, 1), 0, 1);\n"
        "}\n";
    static const char ps[] =
        "Texture2D<float> dz : register(t0);\n"
        "Texture2D<uint2> dst : register(t1);\n"
        "float4 main(float4 pos : SV_Position) : SV_Target {\n"
        "    int3 p = int3(pos.xy, 0);\n"
        "    uint d = (uint)round(saturate(dz.Load(p)) * 16777215.0);\n"
        "    uint s = dst.Load(p).y;\n"
        "    return float4((d >> 8) & 255u, d & 255u, s & 255u, d >> 16) / 255.0;\n"
        "}\n";
    ID3DBlob *vb = NULL, *pb = NULL, *err = NULL;
    if (FAILED(D3DCompile(vs, sizeof vs - 1, "dsconv_vs", NULL, NULL, "main", "vs_5_0", 0, 0, &vb, &err)) ||
        FAILED(D3DCompile(ps, sizeof ps - 1, "dsconv_ps", NULL, NULL, "main", "ps_5_0", 0, 0, &pb, &err))) {
        printf("[D3D12] depth copy shader: %s%c", err ? (const char*)err->lpVtbl->GetBufferPointer(err) : "?", 10);
        return 0;
    }
    D3D12_DESCRIPTOR_RANGE rg = {0};
    rg.RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV;
    rg.NumDescriptors = 2;
    D3D12_ROOT_PARAMETER rp = {0};
    rp.ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
    rp.DescriptorTable.NumDescriptorRanges = 1;
    rp.DescriptorTable.pDescriptorRanges = &rg;
    rp.ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
    D3D12_ROOT_SIGNATURE_DESC rd = {0};
    rd.NumParameters = 1; rd.pParameters = &rp;
    ID3DBlob* sig = NULL;
    if (FAILED(D3D12SerializeRootSignature(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &sig, &err)) ||
        FAILED(s_d3d.device->lpVtbl->CreateRootSignature(s_d3d.device, 0, sig->lpVtbl->GetBufferPointer(sig),
               sig->lpVtbl->GetBufferSize(sig), &IID_ID3D12RootSignature, (void**)&s_d3d.dsconv_rs)))
        return 0;
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
    pd.pRootSignature = s_d3d.dsconv_rs;
    pd.VS.pShaderBytecode = vb->lpVtbl->GetBufferPointer(vb);
    pd.VS.BytecodeLength  = vb->lpVtbl->GetBufferSize(vb);
    pd.PS.pShaderBytecode = pb->lpVtbl->GetBufferPointer(pb);
    pd.PS.BytecodeLength  = pb->lpVtbl->GetBufferSize(pb);
    pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    pd.RasterizerState.DepthClipEnable = TRUE;
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = UINT_MAX;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = 1;
    pd.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
    pd.SampleDesc.Count = 1;
    if (FAILED(s_d3d.device->lpVtbl->CreateGraphicsPipelineState(
            s_d3d.device, &pd, &IID_ID3D12PipelineState, (void**)&s_d3d.dsconv_pso)))
        return 0;
    failed = 0;
    return 1;
}

/* Refresh the colour copy (offscreen RT `rt`) of depth surface `i`. Leaves
 * the guest path's root signature, heaps and targets unbound. */
static void ds_convert(int i, int rt)
{
    if (rt < 0 || !dsconv_init()) return;
    ID3D12GraphicsCommandList* cl = s_d3d.cmd_list;
    OffRT* r = &s_d3d.off_rt[rt];
    off_ds_transition(i, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE);
    off_rt_transition(rt, D3D12_RESOURCE_STATE_RENDER_TARGET);
    D3D12_CPU_DESCRIPTOR_HANDLE rh = off_rt_rtv(rt);
    cl->lpVtbl->OMSetRenderTargets(cl, 1, &rh, FALSE, NULL);
    D3D12_VIEWPORT vp = {0, 0, (float)(r->w * RS()), (float)(r->h * RS()), 0.0f, 1.0f};   /* [sf-rscale] */
    D3D12_RECT sc = {0, 0, (LONG)(r->w * RS()), (LONG)(r->h * RS())};
    cl->lpVtbl->RSSetViewports(cl, 1, &vp);
    cl->lpVtbl->RSSetScissorRects(cl, 1, &sc);
    cl->lpVtbl->SetGraphicsRootSignature(cl, s_d3d.dsconv_rs);
    cl->lpVtbl->SetPipelineState(cl, s_d3d.dsconv_pso);
    ID3D12DescriptorHeap* hp[] = { s_d3d.srv_heap };
    cl->lpVtbl->SetDescriptorHeaps(cl, 1, hp);
    D3D12_GPU_DESCRIPTOR_HANDLE gh;
    s_d3d.srv_heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &gh);
    gh.ptr += (u64)(DS_SRV_BASE + i * 2) * s_d3d.srv_inc;
    cl->lpVtbl->SetGraphicsRootDescriptorTable(cl, 0, gh);
    cl->lpVtbl->IASetPrimitiveTopology(cl, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    cl->lpVtbl->DrawInstanced(cl, 3, 1, 0, 0);
    off_ds_transition(i, D3D12_RESOURCE_STATE_DEPTH_WRITE);
    s_d3d.off_ds[i].conv_gen = s_d3d.off_ds[i].gen;
}

/* Set by the present entry point: 1 = this batch ends with a swapchain
 * Present, 0 = execute the recorded draws only. An OFFSCREEN-only batch (a
 * render-to-texture pass) must still run -- it is what fills the texture a
 * later batch samples -- but presenting it would show a half-built frame. */
static int s_present_this_frame = 1;

/* Resolve a DRAW_*_TEX value: a hex raw offset, or the literal "duck" for the
 * content-identified duck texture. */
static u32 draw_filter_tex(const char* e)
{
    if (!e) return 0;
    if (e[0] == 'd' && e[1] == 'u') return s_duck_raw;
    return (u32)strtoul(e, NULL, 16);
}

/* Copy the current backbuffer into s_screen_copy. Called mid-frame the moment
 * the reduced-viewport passes finish -- this title renders its reflection into
 * the TOP-LEFT REGION of the render target and the main scene then overwrites
 * it, so a snapshot taken at end of frame contains the scene, not the
 * reflection. Also called at end of frame as a fallback for frames with no
 * reduced-viewport pass. */
static void screen_copy_capture(u32 fi)
{
    static int en = -1;
    if (en < 0) { const char* e = getenv("SCREEN_AS_TEX"); en = e ? atoi(e) : 1; }
    if (!en || !s_d3d.device) return;
            if (!s_screen_copy) {
                D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
                D3D12_RESOURCE_DESC td = {0};
                td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
                td.Width = s_d3d.width * RS(); td.Height = s_d3d.height * RS();   /* [sf-rscale] */
                td.DepthOrArraySize = 1; td.MipLevels = 1;
                td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
                td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
                if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                        s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
                        D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL,
                        &IID_ID3D12Resource, (void**)&s_screen_copy)))
                    s_screen_copy = NULL;
            }
            if (s_screen_copy) {
                D3D12_RESOURCE_BARRIER bb[2] = {0};
                bb[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                bb[0].Transition.pResource   = s_d3d.render_targets[fi];
                bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
                bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
                bb[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                bb[1] = bb[0];
                bb[1].Transition.pResource   = s_screen_copy;
                bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
                bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
                s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);

                s_d3d.cmd_list->lpVtbl->CopyResource(s_d3d.cmd_list,
                    s_screen_copy, s_d3d.render_targets[fi]);

                bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
                bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
                bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
                bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
                s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);

                /* SCREENCOPY_DUMP=1: stage the captured image into the readback
                 * buffer so it can be written out and LOOKED AT. Claiming a
                 * capture happened is not the same as showing what is in it. */
                { static int sd = -1;
                  if (sd < 0) { const char* e = getenv("SCREENCOPY_DUMP"); sd = e ? atoi(e) : 0; }
                  if (sd && s_d3d.readback_buf) {
                      D3D12_RESOURCE_BARRIER t = {0};
                      t.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                      t.Transition.pResource   = s_screen_copy;
                      t.Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
                      t.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
                      t.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                      s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &t);

                      D3D12_TEXTURE_COPY_LOCATION cd = {0}, cs = {0};
                      cd.pResource = s_d3d.readback_buf;
                      cd.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
                      cd.PlacedFootprint.Footprint.Format   = DXGI_FORMAT_R8G8B8A8_UNORM;
                      cd.PlacedFootprint.Footprint.Width    = s_d3d.width;
                      cd.PlacedFootprint.Footprint.Height   = s_d3d.height;
                      cd.PlacedFootprint.Footprint.Depth    = 1;
                      cd.PlacedFootprint.Footprint.RowPitch = s_d3d.readback_pitch;
                      cs.pResource = s_screen_copy;
                      cs.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
                      s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &cd, 0, 0, 0, &cs, NULL);

                      t.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
                      t.Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
                      s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &t);
                      s_sc_dump_pending = 1;
                  } }
            }

}

/* [saud-disptex] the resource a display-buffer texture binds (display size, RGBA8, like the backbuffer). */
static ID3D12Resource* saud_disptex_res(void)
{
    if (s_dt_res || !s_d3d.device) return s_dt_res;
    D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td = {0};
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    td.Width = s_d3d.width * RS(); td.Height = s_d3d.height * RS();   /* same size as the backbuffer ([sf-rscale]) */
    td.DepthOrArraySize = 1; td.MipLevels = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
    td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
            D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL,
            &IID_ID3D12Resource, (void**)&s_dt_res))) {
        s_dt_res = NULL;
        fprintf(stderr, "[saud-disptex] resource create FAILED: the old binding is used%c", 10);
    }
    return s_dt_res;
}

/* [saud-disptex] copy the backbuffer as it is at this point of the op list (in RENDER_TARGET state inside the
 * draw loop) into s_dt_res, then hand both back to their usual states. */
static void saud_disptex_copy(u32 fi)
{
    if (!s_dt_res || !s_d3d.cmd_list || !s_d3d.render_targets[fi]) return;
    D3D12_RESOURCE_BARRIER bb[2] = {0};
    bb[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    bb[0].Transition.pResource   = s_d3d.render_targets[fi];
    bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
    bb[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    bb[1] = bb[0];
    bb[1].Transition.pResource   = s_dt_res;
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);
    s_d3d.cmd_list->lpVtbl->CopyResource(s_d3d.cmd_list, s_dt_res, s_d3d.render_targets[fi]);
    bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
    bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);
    s_dt_copies++;
}

/* [saud-t122-fb] switch: default ON, SAUD_FBCOPY_OFF=1 = old direct bind of the draw's own target. */
static int saud_fbcopy_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_FBCOPY_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-t122-fb] feedback copy for draws that sample their own colour target %s%c",
                v ? "ON" : "OFF (SAUD_FBCOPY_OFF=1)", 10);
    }
    return v;
}
/* [saud-t122-hdr] switch: default ON, SAUD_HDR_FIX_OFF=1 = old behaviour. */
static int saud_hdr_fix_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_HDR_FIX_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-t122-hdr] depth-as-colour conversion only when the depth write is newer than the colour "
                        "write %s%c", v ? "ON" : "OFF (SAUD_HDR_FIX_OFF=1)", 10);
    }
    return v;
}
/* [saud-t122-hdr] 1 = convert depth surface ds into colour slot rt now; 0 = the colour is newer, keep it. */
static int saud_dsconv_wanted(int ds, int rt, u32 op)
{
    if (!saud_hdr_fix_on() || ds < 0 || rt < 0) return 1;
    const int want = s_ds_wseq[ds] > s_rt_wseq[rt];
    if (want) s_dsc_done++; else s_dsc_skip++;
    if ((s_dsc_done + s_dsc_skip) <= 24 || ((s_dsc_done + s_dsc_skip) & 4095u) == 0)
        fprintf(stderr, "[saud-t122-hdr] frame=%llu op%u depth 0x%X (slot %d, write #%llu) vs colour 0x%X %ux%u (slot %d, write #%llu) -> %s "
                        "(converted=%llu kept-colour=%llu)%c",
                (unsigned long long)s_d3d.frame_count, op, s_d3d.off_ds[ds].off, ds, s_ds_wseq[ds],
                s_d3d.off_rt[rt].off, s_d3d.off_rt[rt].w, s_d3d.off_rt[rt].h, rt, s_rt_wseq[rt],
                want ? "convert depth" : "colour is newer: keep it", s_dsc_done, s_dsc_skip, 10);
    return want;
}

/* [saud-t122-fb] the scratch entry for a copy of off_rt[slot] (same size and format), or -1. */
static int saud_fb_scratch(int slot)
{
    if (slot < 0 || !s_d3d.off_rt[slot].res || !s_d3d.device) return -1;
    const OffRT* r = &s_d3d.off_rt[slot];
    const u32 w = r->w * RS(), h = r->h * RS(), f = r->dxgi;   /* the resource is RS() times the guest size ([sf-rscale]) */
    int k, empty = -1;
    for (k = 0; k < SAUD_FB_MAX; k++) {
        if (s_fb_res[k] && s_fb_w[k] == w && s_fb_h[k] == h && s_fb_fmt[k] == f) return k;
        if (!s_fb_res[k] && empty < 0) empty = k;
    }
    if (empty < 0) { s_fb_full++; return -1; }
    D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC td = {0};
    td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    td.Width = w; td.Height = h; td.DepthOrArraySize = 1; td.MipLevels = 1;
    td.Format = (DXGI_FORMAT)f; td.SampleDesc.Count = 1; td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
            D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL, &IID_ID3D12Resource, (void**)&s_fb_res[empty]))) {
        s_fb_res[empty] = NULL;
        fprintf(stderr, "[saud-t122-fb] scratch create FAILED (%ux%u fmt %u): the old binding is used%c", w, h, f, 10);
        return -1;
    }
    s_fb_w[empty] = w; s_fb_h[empty] = h; s_fb_fmt[empty] = f;
    fprintf(stderr, "[saud-t122-fb] scratch %d created %ux%u dxgi=%u%c", empty, w, h, f, 10);
    return empty;
}
/* [saud-t122-fb] 1 = off_rt slot rt is one of the colour targets record dr renders into. */
static int saud_fb_is_own(const D3D12DrawRecord* dr, int rt)
{
    if (rt < 0 || dr->no_color || !dr->rt_off) return 0;
    if (off_rt_find_draw(dr->rt_off, dr->rt_w, dr->rt_h, dr->rt_fmt) == rt) return 1;
    for (int m = 0; m < 3; m++)
        if (dr->rt_mrt[m] && off_rt_find_draw(dr->rt_mrt[m], dr->rt_w, dr->rt_h, dr->rt_fmt) == rt) return 1;
    return 0;
}
/* [saud-t122-fb] prepare pass: does unit u of record d sample the colour target (slot rt) the record renders into?
 * Then the record binds a scratch copy instead; returns the scratch entry, or -1 for the old binding. */
static int saud_fb_pick(u32 d, const D3D12DrawRecord* dr, int u, int rt)
{
    if (d >= MAX_DRAWS || rt < 0 || !saud_fbcopy_on() || dr->no_color || !dr->rt_off) return -1;
    if (!saud_fb_is_own(dr, rt)) return -1;
    /* The units the fragment program fetches from: the record-time copy, else guest memory now. */
    u32 units = 0xFFFFu;
    if (s_fs_len[d]) units = rsx_fp_texture_units(s_fs_arena + s_fs_off[d], s_fs_len[d]);
    else if (dr->fp_addr) {
        extern uint8_t* vm_base;
        extern u32 cellGcmResolveLocated(int local, u32 offset);
        const u32 off = cellGcmResolveLocated((dr->fp_addr & 0x3u) == 1, dr->fp_addr & ~0x3u);
        if (vm_base && off != 0xFFFFFFFFu) units = rsx_fp_texture_units(vm_base + off, 4096);
    }
    if (!(units & (1u << u))) { s_fb_unused++; return -1; }   /* bound, never fetched: no hazard */
    if (s_fb_src[d] >= 0 && s_fb_src[d] != rt) return -1;     /* one copied target per record */
    const int k = saud_fb_scratch(rt);
    if (k < 0) return -1;
    s_fb_src[d] = (short)rt; s_fb_dst[d] = (short)k;
    s_fb_binds++;
    s_srvc_pend = -1;   /* [saud-srvcache] this per-record result is not shared with other records */
    if (s_fb_binds <= 16 || (s_fb_binds & 4095u) == 0)
        fprintf(stderr, "[saud-t122-fb] #%llu op%u fp=0x%X unit %d samples its own target 0x%X (slot %d %ux%u) -> "
                        "scratch %d copy (copies=%llu unused-binds=%llu full=%llu)%c",
                s_fb_binds, d, dr->fp_addr, u, dr->rt_off, rt, s_d3d.off_rt[rt].w, s_d3d.off_rt[rt].h, k,
                s_fb_copies, s_fb_unused, s_fb_full, 10);
    return k;
}
/* [saud-t122-fb] replay: copy off_rt[slot] as drawn so far into scratch k, then restore both states. */
static void saud_fb_copy(int slot, int k)
{
    if (slot < 0 || k < 0 || k >= SAUD_FB_MAX || !s_fb_res[k] || !s_d3d.cmd_list) return;
    OffRT* r = &s_d3d.off_rt[slot];
    if (!r->res || s_fb_w[k] != r->w * RS() || s_fb_h[k] != r->h * RS() || s_fb_fmt[k] != r->dxgi) return;
    const D3D12_RESOURCE_STATES prev = r->st;
    off_rt_transition(slot, D3D12_RESOURCE_STATE_COPY_SOURCE);
    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource   = s_fb_res[k];
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    b.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    s_d3d.cmd_list->lpVtbl->CopyResource(s_d3d.cmd_list, s_fb_res[k], r->res);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    b.Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    off_rt_transition(slot, prev);
    s_fb_copies++;
}

/* [saud-opcap-rt] copy off_rt[slot] (any tracked state) into pool entry s_ocr_n. */
static void saud_ocr_copy(int slot, int op)
{
    if (s_ocr_n >= SAUD_OCR_MAX || slot < 0 || !s_d3d.off_rt[slot].res || !s_d3d.device) return;
    OffRT* r = &s_d3d.off_rt[slot];
    const int k = s_ocr_n;
    if (s_ocr_res[k] && (s_ocr_w[k] != r->w || s_ocr_h[k] != r->h || s_ocr_fmt[k] != r->dxgi)) {
        s_ocr_res[k]->lpVtbl->Release(s_ocr_res[k]); s_ocr_res[k] = NULL; }
    if (!s_ocr_res[k]) {
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
        D3D12_RESOURCE_DESC td = {0};
        td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
        td.Width = r->w; td.Height = r->h; td.DepthOrArraySize = 1; td.MipLevels = 1;
        td.Format = (DXGI_FORMAT)r->dxgi; td.SampleDesc.Count = 1; td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
        if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
                D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL, &IID_ID3D12Resource, (void**)&s_ocr_res[k]))) {
            s_ocr_res[k] = NULL; return; }
        s_ocr_w[k] = r->w; s_ocr_h[k] = r->h; s_ocr_fmt[k] = r->dxgi;
    }
    D3D12_RESOURCE_BARRIER bb[2] = {0};
    bb[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    bb[0].Transition.pResource = r->res; bb[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    bb[0].Transition.StateBefore = r->st; bb[0].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
    bb[1] = bb[0];
    bb[1].Transition.pResource = s_ocr_res[k];
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE; bb[1].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;
    const int n0 = (r->st == D3D12_RESOURCE_STATE_COPY_SOURCE) ? 1 : 0;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2 - n0, bb + n0);
    s_d3d.cmd_list->lpVtbl->CopyResource(s_d3d.cmd_list, s_ocr_res[k], r->res);
    bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE; bb[0].Transition.StateAfter = r->st;
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST; bb[1].Transition.StateAfter = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2 - n0, bb + n0);
    s_ocr_op[k] = op; s_ocr_n++;
}
/* [saud-opcap] copy the backbuffer (RENDER_TARGET inside the draw loop) into s_oc_res[k]. */
static void saud_opcap_copy(u32 fi, int k)
{
    if (!s_d3d.cmd_list || !s_d3d.render_targets[fi] || !s_d3d.device) return;
    if (!s_oc_res[k]) {
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_DEFAULT;
        D3D12_RESOURCE_DESC td = {0};
        td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
        td.Width = s_d3d.width * RS(); td.Height = s_d3d.height * RS();
        td.DepthOrArraySize = 1; td.MipLevels = 1;
        td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
        td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
        if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &td,
                D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL, &IID_ID3D12Resource, (void**)&s_oc_res[k]))) {
            s_oc_res[k] = NULL; return; }
    }
    D3D12_RESOURCE_BARRIER bb[2] = {0};
    bb[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    bb[0].Transition.pResource   = s_d3d.render_targets[fi];
    bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
    bb[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    bb[1] = bb[0];
    bb[1].Transition.pResource   = s_oc_res[k];
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);
    s_d3d.cmd_list->lpVtbl->CopyResource(s_d3d.cmd_list, s_oc_res[k], s_d3d.render_targets[fi]);
    bb[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
    bb[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    bb[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    bb[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, bb);
    s_oc_have[k] = 1;
}

/* rsx_topology -> D3D_PRIMITIVE_TOPOLOGY. Spelled out rather than relying on
 * the two enums happening to agree: the draw record carries the neutral value
 * so a second backend can read it, and this is the one place it becomes a D3D
 * one. */
static D3D12_PRIMITIVE_TOPOLOGY topo_to_d3d(u32 t)
{
    switch (t) {
    case RSX_TOPOLOGY_POINTS:         return D3D_PRIMITIVE_TOPOLOGY_POINTLIST;
    case RSX_TOPOLOGY_LINES:          return D3D_PRIMITIVE_TOPOLOGY_LINELIST;
    case RSX_TOPOLOGY_LINE_STRIP:     return D3D_PRIMITIVE_TOPOLOGY_LINESTRIP;
    case RSX_TOPOLOGY_TRIANGLE_STRIP: return D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP;
    case RSX_TOPOLOGY_TRIANGLES:      return D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST;
    default:                          return D3D_PRIMITIVE_TOPOLOGY_UNDEFINED;
    }
}

/* GCM_GUEST_FB=<off>,<w>,<h>,<pitch> -- present the guest display buffer.
 *
 * A title that composites its final image with the RSX 2D engine assembles it
 * in GUEST memory: nv3089_blit is a CPU copy and never touches D3D12, and the
 * draw pass below only runs when a recorded draw targets the display surface,
 * which for such a title never happens. The frame is finished, in the wrong
 * memory, and the swapchain shows only the clear. Copy it across.
 *
 * Off unless the offset and geometry are given, so nothing else changes. */
/* GPU-side composite of an offscreen RT onto the backbuffer.
 *
 * A title that finishes its frame with the RSX 2D engine blits a rendered
 * surface into the display buffer. That surface lives in guest RAM, which the
 * D3D12 path never writes -- the scene is on the GPU -- so the CPU copy in
 * nv3089_blit faithfully moves zeros. The backend already holds the same
 * surface as a texture, so do the composite here instead. Triggered from
 * cellGcmSys under GCM_COMPOSITE_RT. */
static u32 s_composite_src = 0;
static int s_last_drawn_slot = -1;
static u32 s_last_drawn_off  = 0;

void rsx_d3d12_composite_from_offscreen(u32 raw_off) { s_composite_src = raw_off; }

static void composite_present(u32 fi)
{
    u32 want = s_composite_src;
    s_composite_src = 0;
    if (!want) return;
    /* want == 2 means "whatever this frame's draws targeted" -- the one thing
     * guaranteed to hold geometry, and immune to the offset collision above. */
    int i;
    if (want == 2u) { i = s_last_drawn_slot; want = s_last_drawn_off; }
    else            { i = off_rt_find(want); }
    if (i < 0 || !s_d3d.off_rt[i].res) return;
    OffRT* r = &s_d3d.off_rt[i];
    /* Same-format copy only; a half-float source would need a converting draw. */
    if (r->dxgi != DXGI_FORMAT_R8G8B8A8_UNORM) {
        static int w1 = 0;
        if (PS3_LOG_FIRST(w1, 2))
            fprintf(stderr, "[COMPOSITE] RT 0x%08X is dxgi=%u, not R8G8B8A8 -- needs a draw%c",
                    want, r->dxgi, 10);
        return;
    }
    u32 cw = r->w < s_d3d.width  ? r->w : s_d3d.width;
    u32 ch = r->h < s_d3d.height ? r->h : s_d3d.height;
    if (!cw || !ch) return;
    { static int n = 0;
      if (PS3_LOG_FIRST(n, 3)) fprintf(stderr, "[COMPOSITE] RT 0x%08X %ux%u -> backbuffer%c",
                           want, cw, ch, 10); }

    D3D12_RESOURCE_BARRIER b[2] = {0};
    b[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b[0].Transition.pResource   = r->res;
    b[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b[0].Transition.StateBefore = r->st;
    b[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
    b[1] = b[0];
    b[1].Transition.pResource   = s_d3d.render_targets[fi];
    b[1].Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    b[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, b);

    D3D12_TEXTURE_COPY_LOCATION dl = {0}, sl = {0};
    dl.pResource = s_d3d.render_targets[fi];
    dl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; dl.SubresourceIndex = 0;
    sl.pResource = r->res;
    sl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; sl.SubresourceIndex = 0;
    D3D12_BOX box = {0};
    box.left = 0; box.top = 0; box.front = 0;
    box.right = cw * RS(); box.bottom = ch * RS(); box.back = 1;   /* [sf-rscale] */
    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dl, 0, 0, 0, &sl, &box);

    b[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
    b[0].Transition.StateAfter  = r->st;
    b[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    b[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 2, b);
}


static void guest_fb_present(u32 fi)
{
    static int inited = 0;
    static u32 off, gw, gh, gpitch, up_pitch;
    static ID3D12Resource* up = NULL;
    if (!inited) {
        inited = 1;
        const char* e = getenv("GCM_GUEST_FB");
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (!e || sscanf(e, "%i,%u,%u,%u", &a, &b, &c, &d) != 4 || !b || !c) return;
        off = a; gw = b; gh = c; gpitch = d;
        up_pitch = (gw * 4u + 255u) & ~255u;      /* D3D12 wants 256-byte rows */
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd = {0};
        bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        bd.Width  = (u64)up_pitch * gh; bd.Height = 1;
        bd.DepthOrArraySize = 1; bd.MipLevels = 1;
        bd.Format = DXGI_FORMAT_UNKNOWN; bd.SampleDesc.Count = 1;
        bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &bd,
                D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&up)))
            up = NULL;
        fprintf(stderr, "[GUESTFB] presenting guest 0x%08X %ux%u pitch %u -> backbuffer%c",
                off, gw, gh, gpitch, 10);
    }
    if (!up) return;
    { extern u8* vm_base;
      if (!vm_base) return;
      /* RSX local memory is mapped at guest 0xC0000000. */
      const u8* srow = vm_base + 0xC0000000u + off;
      void* m = NULL; D3D12_RANGE nr = {0, 0};
      if (FAILED(up->lpVtbl->Map(up, 0, &nr, &m)) || !m) return;
      for (u32 y = 0; y < gh; y++) {
          const u8* s = srow + (size_t)y * gpitch;
          u8* dp = (u8*)m + (size_t)y * up_pitch;
          for (u32 x = 0; x < gw; x++) {   /* guest B,G,R,A -> backbuffer R,G,B,A */
              dp[x*4+0] = s[x*4+2]; dp[x*4+1] = s[x*4+1];
              dp[x*4+2] = s[x*4+0]; dp[x*4+3] = 0xFF;
          }
      }
      D3D12_RANGE wr = {0, (SIZE_T)up_pitch * gh};
      up->lpVtbl->Unmap(up, 0, &wr); }

    D3D12_RESOURCE_BARRIER gb = {0};
    gb.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    gb.Transition.pResource   = s_d3d.render_targets[fi];
    gb.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    gb.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    gb.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &gb);

    D3D12_TEXTURE_COPY_LOCATION dl = {0}, sl = {0};
    dl.pResource = s_d3d.render_targets[fi];
    dl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; dl.SubresourceIndex = 0;
    sl.pResource = up; sl.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    sl.PlacedFootprint.Offset = 0;
    sl.PlacedFootprint.Footprint.Format   = DXGI_FORMAT_R8G8B8A8_UNORM;
    sl.PlacedFootprint.Footprint.Width    = gw;
    sl.PlacedFootprint.Footprint.Height   = gh;
    sl.PlacedFootprint.Footprint.Depth    = 1;
    sl.PlacedFootprint.Footprint.RowPitch = up_pitch;
    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dl, 0, 0, 0, &sl, NULL);

    gb.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    gb.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &gb);
}

/* SCANOUT_FB=0 disables. Automatic CPU-blit scanout fallback: when the frame
 * recorded no RSX work at all (s_dbg_last_draws == 0) but the flip names a
 * registered VRAM display buffer, the title renders on the CPU and writes its
 * display buffer straight into guest VRAM (TanakaDOOM-cGcm: software 320x200
 * renderer, zero RSX commands, ever). The normal path presents a never-rendered
 * surface = black. Copy the guest bytes to the backbuffer instead,
 * A,R,G,B -> R,G,B,A (the guest is big-endian; its 32-bit pixels land as
 * A,R,G,B bytes -- verified against RPCS3 on TanakaDOOM: byte-as-is reads
 * alpha as red, R/B swap reads blue as red). Skipped when
 * GCM_GUEST_FB is set (that debug path pins its own fixed offset). */
static void scanout_auto_present(u32 fi)
{
    static int on = -1;
    if (on < 0) {
        const char* e = getenv("SCANOUT_FB");
        on = !(e && e[0] == '0') && !getenv("GCM_GUEST_FB");
    }
    if (!on || s_dbg_last_draws != 0) return;
    /* The display-buffer registry that matters is cellGcmSys's own: the
     * ticker-driven backend path never brings the draw engine up, so the
     * engine's table stays empty. cellGcm tracks the buffer the current flip
     * names (updated on every SetFlip path). */
    extern int cellGcm_current_scanout(u32*, u32*, u32*, u32*);
    u32 off = 0, gpitch = 0, gw = 0, gh = 0;
    const int got = cellGcm_current_scanout(&off, &gpitch, &gw, &gh);
    { static int dbg = -1;
      if (dbg < 0) dbg = getenv("SCANOUT_FB_DBG") ? 1 : 0;
      if (dbg) { static int n = 0;
                 if (n < 12) { n++;
                     fprintf(stderr, "[scanout-fb] last_draws=%u got=%d "
                                     "off=0x%X pitch=%u %ux%u\n",
                             s_dbg_last_draws, got, off, gpitch, gw, gh); } } }
    if (!got || !gpitch || !gw || !gh)
        return;
    extern u8* vm_base;
    if (!vm_base) return;
    const u32 up_pitch = (gw * 4u + 255u) & ~255u;   /* 256-byte rows */
    static ID3D12Resource* up = NULL;
    static u32 up_w = 0, up_h = 0;
    if (!up || up_w != gw || up_h != gh) {
        if (up) { up->lpVtbl->Release(up); up = NULL; }
        D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC bd = {0};
        bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        bd.Width  = (u64)up_pitch * gh; bd.Height = 1;
        bd.DepthOrArraySize = 1; bd.MipLevels = 1;
        bd.Format = DXGI_FORMAT_UNKNOWN; bd.SampleDesc.Count = 1;
        bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        if (FAILED(s_d3d.device->lpVtbl->CreateCommittedResource(
                s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &bd,
                D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&up)))
            return;
        up_w = gw; up_h = gh;
    }
    /* RSX local memory is mapped at guest 0xC0000000. The guest is a
     * big-endian PPC title: its 32-bit pixels land as A,R,G,B bytes, so
     * route R,G,B to the backbuffer and force alpha (verified against
     * RPCS3: byte-as-is copy reads alpha as red; a R/B swap reads blue
     * as red -- TanakaDOOM title screen). */
    { const u8* srow = vm_base + 0xC0000000u + off;
      void* m = NULL; D3D12_RANGE nr = {0, 0};
      if (FAILED(up->lpVtbl->Map(up, 0, &nr, &m)) || !m) return;
      for (u32 y = 0; y < gh; y++) {
          const u8* s = srow + (size_t)y * gpitch;
          u8* dp = (u8*)m + (size_t)y * up_pitch;
          for (u32 x = 0; x < gw; x++) {
              dp[x*4+0] = s[x*4+1];
              dp[x*4+1] = s[x*4+2];
              dp[x*4+2] = s[x*4+3];
              dp[x*4+3] = 0xFF;
          }
      }
      D3D12_RANGE wr = {0, (SIZE_T)up_pitch * gh};
      up->lpVtbl->Unmap(up, 0, &wr); }

    D3D12_RESOURCE_BARRIER gb = {0};
    gb.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    gb.Transition.pResource   = s_d3d.render_targets[fi];
    gb.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    gb.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    gb.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_DEST;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &gb);

    D3D12_TEXTURE_COPY_LOCATION dl = {0}, sl = {0};
    dl.pResource = s_d3d.render_targets[fi];
    dl.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; dl.SubresourceIndex = 0;
    sl.pResource = up; sl.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    sl.PlacedFootprint.Offset = 0;
    sl.PlacedFootprint.Footprint.Format   = DXGI_FORMAT_R8G8B8A8_UNORM;
    sl.PlacedFootprint.Footprint.Width    = gw;
    sl.PlacedFootprint.Footprint.Height   = gh;
    sl.PlacedFootprint.Footprint.Depth    = 1;
    sl.PlacedFootprint.Footprint.RowPitch = up_pitch;
    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dl, 0, 0, 0, &sl, NULL);

    gb.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    gb.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &gb);
}

/* Draw accounting for the vtable path (diagnostic, opt-in). Every draw the
 * backend is handed and does not record, and every flip that does not render,
 * is counted by reason. D3D12_DROP_STATS_EVERY=<n> prints one line every n
 * flips when any count is nonzero, so unsupported input is visible instead of
 * silently skipped. Unset or 0: nothing is printed. */
enum { D3D12_DROP_NOT_READY, D3D12_DROP_BAD_COUNT, D3D12_DROP_NO_VP_RESOURCES,
       D3D12_DROP_PRIM_UNWIRED, D3D12_DROP_UPLOAD_EMPTY, D3D12_DROP_RECORDS_FULL,
       D3D12_DROP_REASONS };
static const char* const s_d3d12_drop_names[D3D12_DROP_REASONS] = {
    "not_ready", "bad_count", "no_vp_resources", "prim_unwired", "upload_empty", "records_full" };
static struct {
    u64 calls, drop[D3D12_DROP_REASONS];
    u64 vp_guest_fp, vp_fallback_ps;           /* VP-pass draws issued, by pixel shader */
    u64 flips, flips_rendered, flips_deferred; /* deferred: no draw targeted offset 0 */
    u64 deferred_with_display_draw;            /* ...although one targeted the flipped buffer */
    u32 last_display_offset;
} s_d3d12_stats;
#define D3D12_DROP(reason) do { s_d3d12_stats.drop[reason]++; return; } while (0)
static void d3d12_count_record(u32 emitted)
{
    if (!emitted) { s_d3d12_stats.drop[D3D12_DROP_UPLOAD_EMPTY]++; sf_dg_upload_empty(); }   /* [sf-diag1796] log */
    else if (s_d3d.draw_count >= MAX_DRAWS) s_d3d12_stats.drop[D3D12_DROP_RECORDS_FULL]++;
}
static void d3d12_print_stats(void)
{
    static long every = -1;
    if (every < 0) { const char* e = getenv("D3D12_DROP_STATS_EVERY"); every = e ? atol(e) : 0; }
    if (every <= 0 || s_d3d12_stats.flips % (u64)every) return;
    u64 dropped = 0;
    for (int i = 0; i < D3D12_DROP_REASONS; i++) dropped += s_d3d12_stats.drop[i];
    if (!dropped && !s_d3d12_stats.flips_deferred && !s_d3d12_stats.vp_fallback_ps) return;
    printf("[D3D12 drops] flips=%llu rendered=%llu deferred_no_offset0_draw=%llu"
           " (with_draw_to_flipped_buffer=%llu last_display_offset=0x%X) draw_calls=%llu",
           (unsigned long long)s_d3d12_stats.flips, (unsigned long long)s_d3d12_stats.flips_rendered,
           (unsigned long long)s_d3d12_stats.flips_deferred,
           (unsigned long long)s_d3d12_stats.deferred_with_display_draw,
           s_d3d12_stats.last_display_offset, (unsigned long long)s_d3d12_stats.calls);
    for (int i = 0; i < D3D12_DROP_REASONS; i++)
        printf(" %s=%llu", s_d3d12_drop_names[i], (unsigned long long)s_d3d12_stats.drop[i]);
    printf(" vp_guest_fp=%llu vp_fallback_ps=%llu\n", (unsigned long long)s_d3d12_stats.vp_guest_fp,
           (unsigned long long)s_d3d12_stats.vp_fallback_ps);
    fflush(stdout);
}

/* [sf] set while sf_flush_if_full executes a partial batch (diagnostics use it). */
static int s_sf_flushing = 0;   /* [sf-ring1802] also declared above */
static int s_sf_flushed_frame = 0;   /* a partial batch ran since the last full frame */
/* [sf-fix1795] The backbuffer is the guest display surface for the whole guest frame. A VB flush
 * (sf_flush_if_full) splits one frame into several executed batches; only the FIRST batch may
 * start with the backend frame-start clear. A later batch clears only if the guest issued a
 * display clear after the previous batch ran (d3d12_clear sets s_sf_disp_clear_pending), so the
 * guest's own clears still happen in order and earlier batches' display draws (the scene
 * composite) survive the split. The counters are log-only. */
static int s_sf_disp_clear_pending = 0;   /* a guest display clear arrived that no batch has applied */
static int s_sf_cont = 0;                /* the next batch continues a flushed guest frame */
static int s_sf_frame_disp = 0;          /* a flushed batch of this guest frame drew to the display */
static unsigned long long s_sf_flush_total = 0, s_sf_flush_win = 0, s_sf_flush_cur = 0, s_sf_flush_maxpf = 0;
static unsigned long long s_sf_flips_with_flush = 0, s_sf_clear_skipped = 0, s_sf_clear_pending_used = 0;
/* ===========================================================================
 * [sf-fix1797] NV3089 copy out of the display surface, on the GPU, in draw order.
 * Strikeforce stage 3 (burning village) copies the finished display buffer (0xD3B0000 /
 * 0xD750000, 1280x720, as a 1024- and a 256-wide strip, pitch 5120) into 0xB350000 right after
 * the scene composite, then draws a full-screen pass (blend off) that samples 0xB350000. Our
 * display surface lives only on the GPU, so the guest-memory copy moved zeros, and 0xB350000 was
 * bound to the end-of-previous-batch screen snapshot -- with the frame split by VB flushes that
 * snapshot is the bare clear, and the full-screen pass painted it over the scene (HUD drawn
 * after stayed). Here the copy is recorded as an ordered op and executed as CopyTextureRegion
 * from the live display surface into the off_rt at the destination, which the later draw then
 * samples like any render target. Only a 1:1 32-bit blit whose source is the display surface
 * currently being drawn is taken; anything else keeps the old path (guest copy only).
 * ======================================================================== */
static struct { u32 base, pitch, w, h; } s_fx_dst[8];
static int s_fx_ndst = 0;
static unsigned long long s_fx_copies = 0, s_fx_skips = 0, s_fx_lost_presented = 0;

int rsx_d3d12_nv3089_copy(u32 src_off, u32 src_pitch, u32 dst_off, u32 dst_pitch,
                          u32 out_x, u32 out_y, u32 w, u32 h)
{
    if (!s_d3d.initialized || !w || !h || !src_pitch || !dst_pitch) return 0;
    if (s_d3d.draw_count >= MAX_DRAWS - 2) { s_fx_skips++; return 0; }
    /* Source: a registered display buffer, the one the guest is drawing into right now. */
    const CellGcmDisplayInfo* di = NULL;
    for (u32 i = 0; i < 8; i++) {
        const CellGcmDisplayInfo* d = cellGcmGetDisplayBufferByFlipIndex(i);
        if (d && d->offset && d->pitch && src_off >= d->offset &&
            (unsigned long long)src_off < (unsigned long long)d->offset + (unsigned long long)d->pitch * d->height) { di = d; break; }
    }
    if (!di || di->pitch != src_pitch || di->offset != s_fx_rec_disp_raw ||
        di->width != s_d3d.width || di->height != s_d3d.height) { s_fx_skips++; return 0; }
    int disp_drawn = s_sf_frame_disp;
    for (u32 i = 0; i < s_d3d.draw_count && i < MAX_DRAWS && !disp_drawn; i++)
        if (!s_d3d.draws[i].is_clear && s_d3d.draws[i].rt_off == 0 && !s_d3d.draws[i].no_color) disp_drawn = 1;
    if (!disp_drawn) { s_fx_skips++; return 0; }   /* nothing drawn to it yet in this frame */
    const u32 srel = src_off - di->offset;
    const u32 sx = (srel % src_pitch) / 4u, sy = srel / src_pitch;
    /* Destination surface: the strip at +0x1000 belongs to the surface the first strip started. */
    int k = -1;
    for (int i = 0; i < s_fx_ndst; i++)
        if (s_fx_dst[i].pitch == dst_pitch && dst_off >= s_fx_dst[i].base &&
            (unsigned long long)dst_off < (unsigned long long)s_fx_dst[i].base + (unsigned long long)dst_pitch * s_fx_dst[i].h) { k = i; break; }
    if (k < 0) {
        if (s_fx_ndst >= 8 || dst_pitch % 4u || dst_pitch / 4u > 4096u) { s_fx_skips++; return 0; }
        k = s_fx_ndst++;
        s_fx_dst[k].base = dst_off; s_fx_dst[k].pitch = dst_pitch;
        s_fx_dst[k].w = dst_pitch / 4u; s_fx_dst[k].h = out_y + h;
        { static int n = 0; if (n++ < 8)
            fprintf(stderr, "[sf-fix1797] NV3089 destination surface 0x%08X %ux%u (pitch %u) from display 0x%08X%c",
                    dst_off, s_fx_dst[k].w, s_fx_dst[k].h, dst_pitch, di->offset, 10); }
    }
    if (out_y + h > s_fx_dst[k].h) s_fx_dst[k].h = out_y + h;
    const u32 drel = dst_off - s_fx_dst[k].base;
    D3D12DrawRecord* dr = &s_d3d.draws[s_d3d.draw_count];
    memset(dr, 0, sizeof(*dr));
    dr->is_vp = 1; dr->is_clear = 2; dr->tex_slot = -1;
    dr->rt_off = s_fx_dst[k].base; dr->rt_w = s_fx_dst[k].w; dr->rt_h = s_fx_dst[k].h;
    dr->rt_fmt = 0x08u;   /* A8R8G8B8 -> R8G8B8A8, the format of the display surface */
    dr->cp_sx = sx; dr->cp_sy = sy;
    dr->cp_dx = (drel % dst_pitch) / 4u + out_x; dr->cp_dy = drel / dst_pitch + out_y;
    dr->cp_w = w; dr->cp_h = h;
    s_d3d.draw_count++;
    s_fx_copies++;
    { static int n = 0; if (n++ < 6)
        fprintf(stderr, "[sf-fix1797] GPU copy recorded: display 0x%08X (%u,%u) -> 0x%08X (%u,%u) %ux%u at record %u%c",
                di->offset, sx, sy, s_fx_dst[k].base, dr->cp_dx, dr->cp_dy, w, h, s_d3d.draw_count - 1, 10); }
    return 1;
}

static void sf_fx_exec_copy(const D3D12DrawRecord* dr, u32 fi)
{
    const int slot = off_rt_find(dr->rt_off);
    if (slot < 0 || !s_d3d.off_rt[slot].res) return;
    OffRT* r = &s_d3d.off_rt[slot];
    if (r->dxgi != (u32)DXGI_FORMAT_R8G8B8A8_UNORM) return;
    if (dr->cp_dx >= r->w || dr->cp_dy >= r->h || dr->cp_sx >= s_d3d.width || dr->cp_sy >= s_d3d.height) return;
    u32 w = dr->cp_w, h = dr->cp_h;
    if (w > r->w - dr->cp_dx) w = r->w - dr->cp_dx;
    if (h > r->h - dr->cp_dy) h = r->h - dr->cp_dy;
    if (w > s_d3d.width - dr->cp_sx) w = s_d3d.width - dr->cp_sx;
    if (h > s_d3d.height - dr->cp_sy) h = s_d3d.height - dr->cp_sy;
    if (!w || !h) return;
    off_rt_transition(slot, D3D12_RESOURCE_STATE_COPY_DEST);
    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource   = s_d3d.render_targets[fi];
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    b.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
    dst.pResource = r->res;                  dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    src.pResource = s_d3d.render_targets[fi]; src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    D3D12_BOX box = { dr->cp_sx * RS(), dr->cp_sy * RS(), 0, (dr->cp_sx + w) * RS(), (dr->cp_sy + h) * RS(), 1 };   /* [sf-rscale] */
    s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dst, dr->cp_dx * RS(), dr->cp_dy * RS(), 0, &src, &box);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
    b.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &b);
    s_dg_rt_lastw[slot] = s_dg_batch_id;   /* diag: the copy wrote this RT in this batch */
    { static int n = 0; if (n++ < 6)
        fprintf(stderr, "[sf-fix1797] GPU copy executed: -> slot %d 0x%08X (%u,%u) %ux%u batch=%llu%c",
                slot, r->off, dr->cp_dx, dr->cp_dy, w, h, s_dg_batch_id, 10); }
}
/* ======================================================================== [sf-fix1797] end */

static void render_frame_impl(void);
static int s_sf_flushing;   /* [sf-ft1810] forward declaration (defined with the flush code, or by 1802's forward decl) */
static int s_sf_flushing_ft_get(void) { return s_sf_flushing; }
static void render_frame(void)   /* [sf-ft1810] timing wrapper */
{
    if (!ft_on()) { render_frame_impl(); return; }
    ft_batches++; if (s_sf_flushing_ft_get()) ft_flush++;
    ft_draws += s_d3d.draw_count; ft_vpverts += s_d3d.vp_vb_offset / (16u * 16u);
    double t0 = perf_now(); if (ft_wrap_t0 <= 0.0) ft_wrap_t0 = t0; double save_t0 = ft_wrap_t0; (void)save_t0;
    /* time between the last present and now is NOT render_frame time: only count from t0, except the post-present
     * remainder handled in ft_present_row (ft_wrap_t0 is reset there to the Present time). */
    ft_wrap_t0 = t0;
    render_frame_impl();
    double t1 = perf_now();
    ft_rf_acc += t1 - ft_wrap_t0;
    if (ft_in_draw) ft_draw_nested += t1 - t0;
    ft_wrap_t0 = t1;
}
/* [saud-srvcache] lookup before a unit is resolved; 1 = applied from the memo. */
static int saud_srvc_try(D3D12DrawRecord* dr, u32 d, int u)
{
    s_srvc_pend = -1;
    if (!dr->tex[u].set || !saud_srvcache_on() || !srvdd_enabled()) return 0;
    if (s_dt_prior[d] && (dr->tex[u].fmt & 0x9Fu) == 0x85u && dr->tex[u].w == s_d3d.width &&
        dr->tex[u].h == s_d3d.height && cellGcmOffsetIsDisplay(dr->tex[u].raw)) return 0;   /* [saud-disptex] path */
    SaudSrvcEnt* k = &s_srvc_key;
    memset(k, 0, sizeof *k);
    k->u = (u32)u;
    k->extra = ((dr->shadow_mask >> u) & 1u) | ((u32)(s_dt_prior[d] ? 1u : 0u) << 1) | (((dr_cube_mask(dr) >> u) & 1u) << 2);
    memcpy(k->tex, &dr->tex[u], sizeof dr->tex[u]);
    const u32 nw = 3u + (u32)(sizeof dr->tex[u] / 4u);
    const u32 b = saud_srvc_hash(&k->u, nw) & (SAUD_SRVC_N - 1u);
    const SaudSrvcEnt* e = &s_srvc[b];
    if (e->gen == s_srvdd_gen && e->u == k->u && e->extra == k->extra && !memcmp(e->tex, k->tex, sizeof dr->tex[u])) {
        if (e->rt >= 0 && saud_fbcopy_on() && saud_fb_is_own(dr, e->rt)) { s_srvc_pend = -1; return 0; }   /* [saud-t122-fb] */
        s_srvd[d][u] = e->sd;
        dr->tex_rt[u] = e->rt;
        dr->tex_ds[u] = e->ds;
        s_srvc_hit++;
        return 1;
    }
    s_srvc_pend = (int)b;
    return 0;
}
/* [saud-srvcache] after a unit was resolved the old way: remember the result for this batch. */
static void saud_srvc_after(const D3D12DrawRecord* dr, u32 d, int u)
{
    if (s_srvc_pend < 0) return;
    SaudSrvcEnt* e = &s_srvc[s_srvc_pend];
    *e = s_srvc_key;
    e->gen = s_srvdd_gen;
    e->sd = s_srvd[d][u];
    e->rt = dr->tex_rt[u];
    e->ds = dr->tex_ds[u];
    s_srvc_pend = -1;
    s_srvc_miss++;
    if ((s_srvc_miss & 0x3FFFFull) == 0)
        fprintf(stderr, "[saud-srvcache] unit resolutions reused %llu, resolved %llu (%.1f%% reused)%c", s_srvc_hit, s_srvc_miss,
                100.0 * (double)s_srvc_hit / (double)(s_srvc_hit + s_srvc_miss), 10);
}
static void render_frame_impl(void)
{
    double _rf0 = perf_on() ? perf_now() : 0.0;
    u32 fi = s_d3d.frame_index;

    /* Drain the GPU before touching shared upload resources (vp_vb vertices,
     * vp_cb constants, per-frame texture staging): the previous frame's draws
     * may still be reading them, and overwriting mid-flight tears geometry
     * (gcm/cube: triangles mixing stale and new vertices -> missing/sliver
     * polygons). These workloads are a few draws/frame, so full serialisation
     * costs little. */
    wait_for_gpu();
    gt_collect();   /* [sf-gputime] */
    sf_dg_batch_begin(s_sf_flushing);   /* [sf-diag1796] log-only batch/frame bookkeeping */
    rdoc_frame_begin(s_d3d.draw_count);

    /* Compile the real vertex program once its microcode is captured, and keep
     * the constant bank uploaded for the VS. */
    /* The base VP pipeline gates the ENTIRE vertex-program draw pass below
     * (`if (s_d3d.vp_ready ...)`). The old trigger also required the microcode
     * size to differ from the last compile, so a title whose first captured
     * program has the same byte count as vp_compiled_bytes never built the base
     * pipeline -- and then every is_vp draw record was silently dropped: draws
     * recorded, constants uploaded, per-draw VS compiled and cached, and not one
     * of them submitted. While !vp_ready there is nothing to be stale against,
     * so only the "have microcode" test belongs here. */
    if (s_d3d.current_rsx_state && !s_d3d.vp_ready &&
        s_d3d.current_rsx_state->vp_ucode_bytes >= 16)
        compile_vp();
    /* Per-draw VP constants are snapshotted at record time (vp_record_cb). */

    /* Lazily create the readback buffer the first time a dump is requested. */
    if (s_d3d.dump_frames_left > 0 && !s_d3d.readback_buf) {
        s_d3d.readback_pitch = (s_d3d.width * 4 + 255) & ~255u;
        D3D12_HEAP_PROPERTIES hp = {0};
        hp.Type = D3D12_HEAP_TYPE_READBACK;
        D3D12_RESOURCE_DESC rd = {0};
        rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        rd.Width = (u64)s_d3d.readback_pitch * s_d3d.height;
        rd.Height = 1; rd.DepthOrArraySize = 1; rd.MipLevels = 1;
        rd.SampleDesc.Count = 1;
        rd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &rd,
            D3D12_RESOURCE_STATE_COPY_DEST, NULL,
            &IID_ID3D12Resource, (void**)&s_d3d.readback_buf);
    }

    /* Reset command allocator and list */
    s_d3d.cmd_allocators[fi]->lpVtbl->Reset(s_d3d.cmd_allocators[fi]);
    s_d3d.cmd_list->lpVtbl->Reset(s_d3d.cmd_list, s_d3d.cmd_allocators[fi], NULL);
    s_d3d.tex_ring_used[fi] = 0;
    gt_begin();   /* [sf-gputime] */   /* this frame index's copies are done */

    /* Upload the bound font atlas into an R8_UNORM texture and create its SRV.
     * The atlas is a linear 8-bit coverage map, so a straight row copy (no
     * deswizzle) suffices. It is a DYNAMIC glyph cache -- the game rasterizes
     * new glyphs into it over time -- so re-upload whenever it is dirty (set on
     * every bind), not just once. Uploading only on first bind left every glyph
     * added after frame 1 sampling stale texels -> torn text. The backend is
     * synchronous (wait_for_gpu each frame), so recreating the resource per
     * dirty frame is safe. */
    if (s_d3d.tex_bound && (!s_d3d.tex_ready || s_d3d.tex_dirty) && s_d3d.srv_heap && s_d3d.pipeline_state_tex) {
        extern uint8_t* vm_base;
        u32 w = s_d3d.tex_w, h = s_d3d.tex_h;
        u32 pitch = (w + 255) & ~255u;   /* D3D12 requires 256-byte row pitch */

        if (s_d3d.tex_resource) { s_d3d.tex_resource->lpVtbl->Release(s_d3d.tex_resource); s_d3d.tex_resource = NULL; }
        if (s_d3d.tex_upload)   { s_d3d.tex_upload->lpVtbl->Release(s_d3d.tex_upload);     s_d3d.tex_upload = NULL; }

        D3D12_HEAP_PROPERTIES hp_def = {0}; hp_def.Type = D3D12_HEAP_TYPE_DEFAULT;
        D3D12_RESOURCE_DESC td = {0};
        td.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
        td.Width = w; td.Height = h; td.DepthOrArraySize = 1; td.MipLevels = 1;
        td.Format = DXGI_FORMAT_R8_UNORM; td.SampleDesc.Count = 1;
        td.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
        HRESULT thr = s_d3d.device->lpVtbl->CreateCommittedResource(
            s_d3d.device, &hp_def, D3D12_HEAP_FLAG_NONE, &td,
            D3D12_RESOURCE_STATE_COPY_DEST, NULL,
            &IID_ID3D12Resource, (void**)&s_d3d.tex_resource);

        D3D12_HEAP_PROPERTIES hp_up = {0}; hp_up.Type = D3D12_HEAP_TYPE_UPLOAD;
        D3D12_RESOURCE_DESC ud = {0};
        ud.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        ud.Width = (u64)pitch * h; ud.Height = 1; ud.DepthOrArraySize = 1; ud.MipLevels = 1;
        ud.SampleDesc.Count = 1; ud.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        if (SUCCEEDED(thr))
            thr = s_d3d.device->lpVtbl->CreateCommittedResource(
                s_d3d.device, &hp_up, D3D12_HEAP_FLAG_NONE, &ud,
                D3D12_RESOURCE_STATE_GENERIC_READ, NULL,
                &IID_ID3D12Resource, (void**)&s_d3d.tex_upload);

        if (SUCCEEDED(thr) && vm_base) {
            void* mapped = NULL;
            D3D12_RANGE nr = {0, 0};
            if (SUCCEEDED(s_d3d.tex_upload->lpVtbl->Map(s_d3d.tex_upload, 0, &nr, &mapped)) && mapped) {
                const u8* srcbase = vm_base + s_d3d.tex_src_offset;
                for (u32 y = 0; y < h; y++)
                    memcpy((u8*)mapped + (u64)y * pitch, srcbase + (u64)y * w, w);
                s_d3d.tex_upload->lpVtbl->Unmap(s_d3d.tex_upload, 0, NULL);

                D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
                dst.pResource = s_d3d.tex_resource;
                dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
                dst.SubresourceIndex = 0;
                src.pResource = s_d3d.tex_upload;
                src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
                src.PlacedFootprint.Offset = 0;
                src.PlacedFootprint.Footprint.Format   = DXGI_FORMAT_R8_UNORM;
                src.PlacedFootprint.Footprint.Width    = w;
                src.PlacedFootprint.Footprint.Height   = h;
                src.PlacedFootprint.Footprint.Depth    = 1;
                src.PlacedFootprint.Footprint.RowPitch = pitch;
                s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dst, 0, 0, 0, &src, NULL);

                D3D12_RESOURCE_BARRIER tb = {0};
                tb.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                tb.Transition.pResource   = s_d3d.tex_resource;
                tb.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
                tb.Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
                tb.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &tb);

                D3D12_SHADER_RESOURCE_VIEW_DESC sv = {0};
                sv.Format = DXGI_FORMAT_R8_UNORM;
                sv.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
                sv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
                sv.Texture2D.MipLevels = 1;
                D3D12_CPU_DESCRIPTOR_HANDLE sh;
                s_d3d.srv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &sh);
                s_d3d.device->lpVtbl->CreateShaderResourceView(s_d3d.device, s_d3d.tex_resource, &sv, sh);

                s_d3d.tex_ready = 1;
                s_d3d.tex_dirty = 0;   /* content now in sync with guest atlas */
                { static int _au = 0; if (PS3_LOG_FIRST(_au, 3))
                    printf("[D3D12] atlas uploaded (%ux%u R8) -> textured\n", w, h); }
            }
        }
    }

    /* Frames with no ops (init/boot presents) don't count against the cap --
     * PNG-decode-heavy titles burn hundreds of empty presents before the first
     * real draw. */
    if (env_str("RTT_DUMP", &s_env_rtt_dump) && s_d3d.draw_count > 0) { static int _f=0; int _cap = atoi(s_env_rtt_dump); if (_cap < 2) _cap = 14; if (PS3_LOG_FIRST(_f, _cap)) {
        fprintf(stderr, "[RTT] frame %d: %u ops\n", _f, s_d3d.draw_count);
        for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            D3D12DrawRecord* r = &s_d3d.draws[_d];
            fprintf(stderr, "[RTT]  op%02u %s rt=0x%X mrt=0x%X/0x%X/0x%X t0=0x%X fp=0x%X n=%u cmask=%X vp=%u,%u %ux%u blend=%d\n",
                _d, r->is_clear?"CLR ":(r->is_vp?"draw":"leg "), r->rt_off,
                r->rt_mrt[0], r->rt_mrt[1], r->rt_mrt[2],
                r->tex[0].raw, r->fp_addr, r->vertex_count,
                r->cmask, r->vp_x, r->vp_y, r->vp_w, r->vp_h, r->blend);
        }
    } }

    /* [sf] SF_RTT_GATE=<file>: while <file> exists, dump up to 2 whole frames (every op). */
    { static const char* g = (const char*)1; static int done = 0; static unsigned poll = 0; static int open_ = 0;
      if (g == (const char*)1) g = getenv("SF_RTT_GATE");
      if (g && done < 6 && s_d3d.draw_count > 0) {
        if ((poll++ & 15u) == 0) { FILE* f = fopen(g, "rb"); open_ = f != NULL; if (f) fclose(f); }
        if (open_) { done++;
          { extern u32 cellGcmGetCurrentDisplayBufferId(void); fprintf(stderr, "[SFRTT] frame: %u ops caller=%s%c", s_d3d.draw_count, __func__, 10); }
          for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            D3D12DrawRecord* r = &s_d3d.draws[_d];
            fprintf(stderr, "[SFRTT] op%04u %s rt=0x%X z=0x%X nc=%d t0=0x%X t1=0x%X t2=0x%X fp=0x%X n=%u cm=%X vp=%u,%u %ux%u bl=%d bk=0x%X zs=0x%llX%c",
                _d, r->is_clear ? "CLR " : (r->is_vp ? "draw" : "leg "), r->rt_off, r->zeta_off, r->no_color,
                r->tex[0].set ? r->tex[0].raw : 0, r->tex[1].set ? r->tex[1].raw : 0, r->tex[2].set ? r->tex[2].raw : 0,
                r->fp_addr, r->vertex_count, r->cmask, r->vp_x, r->vp_y, r->vp_w, r->vp_h, r->blend, r->blend_key,
                (unsigned long long)r->zs_key, 10);
          } } } }
    /* Debug: RTT_PASS=N shows pass N's output directly on screen (drops later
     * ops, retargets pass N to the backbuffer). */
    { const char* rp = env_str("RTT_PASS", &s_env_rtt_pass);
      if (rp) {
        int keep = atoi(rp), seen = 0; u32 cut = s_d3d.draw_count;
        int viewrt = getenv("RTT_VIEWRT") != NULL;
        for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            D3D12DrawRecord* r = &s_d3d.draws[_d];
            if (r->is_clear || !r->is_vp) continue;
            if (seen == keep) {
                /* Alone: retarget op N to the backbuffer. With RTT_VIEWRT:
                 * keep op N intact and pull the display composite forward so
                 * the chosen RT is shown as of this point in the chain. */
                if (!viewrt) { r->rt_off = 0; r->rt_mrt[0] = r->rt_mrt[1] = r->rt_mrt[2] = 0; }
                cut = _d + 1;
                break;
            }
            seen++;
        }
        if (viewrt) {
            for (u32 _j = cut; _j < s_d3d.draw_count && _j < MAX_DRAWS; _j++) {
                D3D12DrawRecord* r = &s_d3d.draws[_j];
                if (r->is_vp && !r->is_clear && r->rt_off == 0) {
                    if (cut < MAX_DRAWS) s_d3d.draws[cut++] = *r;
                    break;
                }
            }
        }
        s_d3d.draw_count = (cut < s_d3d.draw_count) ? cut : s_d3d.draw_count;
      } }

    /* DRAW_LIMIT=<N>: keep only the first N recorded ops this frame. The duck's
     * draws are ops 00..~03 of every frame, so a small limit shows the ducks
     * alone -- separating "the ducks never rasterize" from "later geometry is
     * painted over them". Diagnostic only. */
    { static int lim = -1;
      if (lim < 0) { const char* e = getenv("DRAW_LIMIT"); lim = e ? atoi(e) : 0; }
      if (lim > 0 && s_d3d.draw_count > (u32)lim) s_d3d.draw_count = (u32)lim; }

    /* DRAW_SKIP_TEX=<hex raw offset>: drop every op binding that texture on
     * unit 0. The ducks sit behind the water's slab geometry, so removing the
     * occluder is the way to see whether the duck itself renders. Diagnostic. */
    { static const char* sk = (const char*)1; static u32 want = 0;
      if (sk == (const char*)1) sk = getenv("DRAW_SKIP_TEX");
      want = draw_filter_tex(sk);
      if (want) {
        u32 keep = 0;
        for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            if (!s_d3d.draws[_d].is_clear && s_d3d.draws[_d].tex[0].raw == want) continue;
            if (keep != _d) s_d3d.draws[keep] = s_d3d.draws[_d];
            keep++;
        }
        s_d3d.draw_count = keep;
      } }

    /* DRAW_KEEP_TEX=<hex raw offset>: the inverse -- keep only the ops binding
     * that texture (plus clears). Isolates one object from everything drawn over
     * it, which is what finally shows the duck on its own. Diagnostic. */
    { static const char* kp = (const char*)1; static u32 want = 0;
      if (kp == (const char*)1) kp = getenv("DRAW_KEEP_TEX");
      want = draw_filter_tex(kp);
      /* DRAW_KEEP_NOCLEAR=1: also drop the clears. Keeping them preserves their
       * ORIGINAL position in the batch, so a clear that originally ran after the
       * kept draws still runs after them -- and wipes the very geometry being
       * isolated. That makes an object that renders fine look like it renders
       * nothing. */
      static int noclr = -1;
      if (noclr < 0) { const char* e = getenv("DRAW_KEEP_NOCLEAR"); noclr = e ? atoi(e) : 0; }
      /* DRAW_KEEP_BLEND=0|1: further restrict DRAW_KEEP_TEX to draws with that
       * blend flag. A mesh drawn twice -- once opaque, once blended -- is two
       * different passes (body vs reflection shell) that a texture filter alone
       * cannot separate. */
      static int kblend = -2;
      if (kblend == -2) { const char* e = getenv("DRAW_KEEP_BLEND");
                          kblend = e ? atoi(e) : -1; }
      if (want) {
        /* Emit the CLEARS FIRST, then the kept draws. Preserving the original
         * order means a clear that ran after them still runs after them and
         * wipes the isolated geometry; dropping the clears entirely (noclr)
         * leaves stale DEPTH that rejects most of its fragments. Neither shows
         * the object properly -- clear, then draw, does. */
        static D3D12DrawRecord kept[MAX_DRAWS];
        u32 nk = 0;
        if (!noclr)
            for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++)
                if (s_d3d.draws[_d].is_clear && nk < MAX_DRAWS) kept[nk++] = s_d3d.draws[_d];
        for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++)
            if (!s_d3d.draws[_d].is_clear && s_d3d.draws[_d].tex[0].raw == want
                && (kblend < 0 || s_d3d.draws[_d].blend == kblend)
                && nk < MAX_DRAWS)
                kept[nk++] = s_d3d.draws[_d];
        for (u32 _k = 0; _k < nk; _k++) s_d3d.draws[_k] = kept[_k];
        s_d3d.draw_count = nk;
      } }

    /* DRAW_LAST_TEX=<hex raw offset>: move the ops binding that texture to the
     * END of the batch so nothing is drawn over them. The duck's draws are ops
     * 00..03 of every frame and the tub wall is drawn afterwards across the same
     * screen area, so anything that defeats the depth sort hides the duck
     * completely. Reordering separates "occluded" from "not rendered". */
    { static const char* lt = (const char*)1; static u32 want = 0;
      if (lt == (const char*)1) lt = getenv("DRAW_LAST_TEX");
      want = draw_filter_tex(lt);
      if (want && s_d3d.draw_count > 1) {
        static D3D12DrawRecord moved[MAX_DRAWS];
        u32 nm = 0, keep = 0;
        for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            if (!s_d3d.draws[_d].is_clear && s_d3d.draws[_d].tex[0].raw == want) {
                if (nm < MAX_DRAWS) moved[nm++] = s_d3d.draws[_d];
                continue;
            }
            if (keep != _d) s_d3d.draws[keep] = s_d3d.draws[_d];
            keep++;
        }
        for (u32 _m = 0; _m < nm && keep < MAX_DRAWS; _m++)
            s_d3d.draws[keep++] = moved[_m];
        s_d3d.draw_count = keep;
      } }

    /* Render-to-texture pre-pass: make sure an offscreen RT resource exists for
     * every non-display surface targeted this frame (so draws binding it as a
     * texture can resolve to it below, whatever the op order). Depth surfaces
     * too, and the colour copy of each one a draw samples: both settle their
     * size here, before any draw's SRV window points at them. */
    for (int _i = 0; _i < MAX_OFF_RTS; _i++) s_d3d.off_rt[_i].used = 0;
    for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
        D3D12DrawRecord* dr = &s_d3d.draws[_d];
        if (dr->is_vp && dr->rt_off)
            off_rt_get(dr->rt_off, dr->rt_w, dr->rt_h, dr->rt_fmt);
        for (int _m = 0; _m < 3; _m++)
            if (dr->is_vp && dr->rt_mrt[_m])
                off_rt_get(dr->rt_mrt[_m], dr->rt_w, dr->rt_h, dr->rt_fmt);
        if (dr->is_vp && dr->has_zeta && (dr->rt_off || dr->no_color))
            off_ds_get(dr->zeta_off, dr->rt_w, dr->rt_h, (dr->rt_fmt >> 5) & 7u);   /* [saud-dbalias] */
        for (int _u = 0; _u < 16; _u++) dr->tex_ds[_u] = -1;   /* set below for draws */
    }
    for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
        const D3D12DrawRecord* dr = &s_d3d.draws[_d];
        for (int _u = 0; _u < 16 && dr->is_vp && !dr->is_clear; _u++) {
            const int ds = dr->tex[_u].set ? off_ds_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h) : -1;
            if (ds < 0) continue;
            s_d3d.off_ds[ds].last_frame = s_d3d.frame_count;
            off_rt_get(dr->tex[_u].raw, s_d3d.off_ds[ds].w, s_d3d.off_ds[ds].h, 0x08u);
        }
    }

    /* Per-frame VP textures + guest-FP pipelines: for each VP draw, upload the
     * texture it had bound at submit time into a slot (plasma animates, so
     * contents re-upload every frame) and pre-build its FP PSO.
     * A texture whose offset matches an offscreen RT samples the RT directly
     * (tex_slot 1000+idx) -- no guest-memory upload. */
    double _pre0 = perf_on() ? perf_now() : 0.0;
    for (int _i = 0; _i < VP_TEX_SLOTS; _i++) s_d3d.vp_tex[_i].used = 0;
    /* [saud-disptex] which records follow a display draw of this guest frame (this batch, or an earlier flushed
     * batch of the same frame: s_sf_frame_disp). */
    { int seen = s_sf_frame_disp;
      for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
          const D3D12DrawRecord* dr = &s_d3d.draws[_d];
          s_dt_prior[_d] = (unsigned char)seen;
          s_dt_need[_d] = 0;
          s_fb_src[_d] = -1; s_fb_dst[_d] = -1;   /* [saud-t122-fb] */
          if (dr->is_vp && !dr->is_clear && dr->rt_off == 0 && !dr->no_color) seen = 1;
      } }
    srvdd_batch_begin();   /* [sf-srvdedup] */
    for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
        D3D12DrawRecord* dr = &s_d3d.draws[_d];
        if (!dr->is_vp || dr->is_clear) continue;
        /* Debug: RTT_VIEWRT=<hex raw offset> makes display draws sample that
         * offscreen RT at t0 (the composite blit then shows it fullscreen). */
        { static const char* vr = (const char*)1;     /* hoisted: this runs per DRAW */
          if (vr == (const char*)1) vr = getenv("RTT_VIEWRT");
          if (vr && dr->rt_off == 0) {
              dr->tex[0].raw = (u32)strtoul(vr, NULL, 16);
              dr->tex[0].off = 0;
              dr->tex[0].set = 1;
          } }
        /* SCREENTEX=1: report draws that sample a DISPLAY-SIZED texture. On RSX
         * a title renders a reflection/refraction into a surface and then
         * samples it; our backend renders into a D3D backbuffer, so the guest
         * memory that sampler reads is never written and the texture comes back
         * empty. Finding which geometry does it is the first step to feeding it
         * the rendered image instead. */
        /* EMPTYTEX=1: which geometry binds a texture whose source is all zero.
         * An unresolved texture renders untextured, so this names the surfaces
         * affected instead of leaving it to guesswork. */
        { static int ed = -1;
          if (ed < 0) { const char* e = getenv("EMPTYTEX"); ed = e ? atoi(e) : 0; }
          extern uint8_t* vm_base;
          if (ed && vm_base) for (int _u = 0; _u < 16; _u++) {
              if (!dr->tex[_u].set || !dr->tex[_u].off) continue;
              u32 nz = 0, sz = dr->tex[_u].w * dr->tex[_u].h * 4u;
              for (u32 i2 = 0; i2 < sz && i2 < 0x20000u; i2 += 997)
                  if (vm_base[dr->tex[_u].off + i2]) { nz = 1; break; }
              if (!nz) {
                  static u32 seen[24]; static int ns = 0; int known = 0;
                  for (int k = 0; k < ns; k++) if (seen[k] == dr->fp_addr) known = 1;
                  if (!known && ns < 24) { seen[ns++] = dr->fp_addr;
                      /* Scan a window around the resolved address: if the pass
                       * that fills this surface ran but landed elsewhere, the
                       * data is nearby; if the whole window is zero it was never
                       * produced. */
                      /* Same offset through BOTH context DMAs: a texture the
                       * guest put in main memory but that we resolve as LOCAL
                       * reads as untouched VRAM, i.e. all zeros. */
                      { extern u32 cellGcmResolveLocated(int, u32);
                        u32 la = cellGcmResolveLocated(1, dr->tex[_u].raw);
                        u32 ma = cellGcmResolveLocated(0, dr->tex[_u].raw);
                        u32 ln = 0, mn = 0;
                        for (u32 i4 = 0; i4 < 0x20000u; i4 += 997) {
                            if (vm_base[la + i4]) ln++;
                            if (vm_base[ma + i4]) mn++;
                        }
                        fprintf(stderr, "[TEXLOC] raw=0x%08X LOCAL@0x%08X nz=%u  MAIN@0x%08X nz=%u%c",
                                dr->tex[_u].raw, la, ln, ma, mn, 10); }
                      { u32 base = dr->tex[_u].off & ~0xFFFFFu;
                        for (u32 w = 0; w < 0x400000u; w += 0x100000u) {
                            u32 nzc = 0;
                            for (u32 i3 = 0; i3 < 0x100000u; i3 += 1021)
                                if (vm_base[base + w + i3]) nzc++;
                            fprintf(stderr, "[EMPTYSCAN] 0x%08X..+1MB nonzero %u/1027%c",
                                    base + w, nzc, 10);
                        } }
                      fprintf(stderr, "[EMPTYTEX] fp=0x%X unit=%d raw=0x%08X res=0x%08X %ux%u"
                                      " fmt=0x%02X verts=%u vp=%u,%u %ux%u%c",
                              dr->fp_addr, _u, dr->tex[_u].raw, dr->tex[_u].off, dr->tex[_u].w,
                              dr->tex[_u].h, dr->tex[_u].fmt, dr->vertex_count,
                              dr->vp_x, dr->vp_y, dr->vp_w, dr->vp_h, 10); }
              }
          } }
        { static int sd = -1;
          if (sd < 0) { const char* e = getenv("SCREENTEX"); sd = e ? atoi(e) : 0; }
          if (sd) for (int _u = 0; _u < 16; _u++)
              if (dr->tex[_u].set && dr->tex[_u].w == s_d3d.width &&
                  dr->tex[_u].h == s_d3d.height) {
                  static u32 seen[16]; static int ns = 0; int known = 0;
                  for (int k = 0; k < ns; k++) if (seen[k] == dr->fp_addr) known = 1;
                  if (!known && ns < 16) { seen[ns++] = dr->fp_addr;
                      fprintf(stderr, "[SCREENTEX] unit=%d raw=0x%08X %ux%u fmt=0x%02X"
                                      " fp=0x%X verts=%u vp=%u,%u %ux%u%c",
                              _u, dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h,
                              dr->tex[_u].fmt, dr->fp_addr, dr->vertex_count,
                              dr->vp_x, dr->vp_y, dr->vp_w, dr->vp_h, 10); }
              } }
        /* Fill this draw's t0-t15 SRV window (DRAW_SRV_BASE + d*DRAW_SRV_STRIDE): each unit
         * resolves to an offscreen RT (sampled directly), an uploaded guest
         * texture, or a null SRV. */
        double _sv0 = perf_on() ? perf_now() : 0.0;
        dr->shadow_mask = dr_shadow_units(dr, dr->shadow);
        dr->fp_ctrl = (dr->fp_ctrl & ~0x0FFFFF00u) | sf_gamma_ctrl_bits(dr);   /* [sf-gamma1801] */
        for (int _u = 0; _u < DRAW_SRV_STRIDE; saud_srvc_after(dr, _d, _u), _u++) {   /* [saud-srvcache] */
            u32 wslot = DRAW_SRV_BASE + _d * DRAW_SRV_STRIDE + (u32)_u;
            dr->tex_rt[_u] = -1;
            if (saud_srvc_try(dr, _d, _u)) continue;   /* [saud-srvcache] resolved earlier in this batch */
            /* A depth surface read as a texture: its colour copy (made in the
             * RT pre-pass), refreshed from the depth buffer just before this
             * draw (ds_convert). */
            /* [saud-disptex] a display-buffer offset sampled at the display size after a display draw of this
             * frame: the backbuffer as of this draw (copied in op order), see s_dt_res. */
            if (dr->tex[_u].set && s_dt_prior[_d] && (dr->tex[_u].fmt & 0x9Fu) == 0x85u &&
                dr->tex[_u].w == s_d3d.width && dr->tex[_u].h == s_d3d.height &&
                cellGcmOffsetIsDisplay(dr->tex[_u].raw)) {
                const int on = saud_disptex_on();
                ID3D12Resource* dtr = on ? saud_disptex_res() : NULL;
                s_dt_seen++;
                if (s_dt_seen <= 24 || (s_dt_seen & 4095u) == 0) {
                    const u32 traw = dr->tex[_u].raw, tw = dr->tex[_u].w, th = dr->tex[_u].h;
                    const int ods = off_ds_find_tex(traw, tw, th);
                    const int ort = off_rt_find_tex(traw, tw, th);
                    const char* old = cpu_tex_hit(dr->tex[_u].off) ? "cpu-written guest memory" : "guest memory upload";
                    if (ods >= 0 && (dr->shadow_mask & (1u << _u))) old = "depth surface";
                    else if (ods >= 0 && off_rt_find_tex(traw, s_d3d.off_ds[ods].w, s_d3d.off_ds[ods].h) >= 0) old = "depth colour copy";
                    else if (s_screen_copy && ort < 0 && !cpu_tex_hit(dr->tex[_u].off)) old = "backbuffer copy of the END of the previous frame";
                    else if (ort >= 0) old = "offscreen render target";
                    fprintf(stderr, "[saud-disptex] #%llu op%u rt=0x%X fp=0x%X unit %d samples display buffer 0x%X %ux%u "
                                    "fmt 0x%02X after a display draw of this frame -> %s (old path: %s) binds=%llu copies=%llu%c",
                            s_dt_seen, _d, dr->rt_off, dr->fp_addr, _u, traw, tw, th, dr->tex[_u].fmt,
                            dtr ? "in-frame backbuffer copy" : "old path (switch off)", old,
                            s_dt_binds, s_dt_copies, 10);
                }
                if (dtr) {
                    s_dt_binds++;
                    s_dt_need[_d] = 1;
                    srv_stage4(wslot, dtr, DXGI_FORMAT_R8G8B8A8_UNORM, D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                    continue;
                }
            }
            if (dr->tex[_u].set) {
                const int ds = off_ds_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h);   /* [saud-dbalias] */
                const int crt = ds >= 0 ? off_rt_find_tex(dr->tex[_u].raw, s_d3d.off_ds[ds].w, s_d3d.off_ds[ds].h) : -1;
                { static int dbg = -1, n = 0;   /* [saud-t122-hdr] diagnostic: SAUD_HDR_DBG=<lines> -- how a sampled surface resolves */
                  if (dbg < 0) { const char* e = getenv("SAUD_HDR_DBG"); dbg = e ? atoi(e) : 0; }
                  if (dbg && n < dbg && (ds >= 0 || off_rt_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h) >= 0)) { n++;
                      const int own = (dr->rt_off && !dr->no_color) ? off_rt_find_draw(dr->rt_off, dr->rt_w, dr->rt_h, dr->rt_fmt) : -1;
                      fprintf(stderr, "[saud-t122-hdr-dbg] frame=%llu op%u rt=0x%X(slot %d) fp=0x%X unit %d raw=0x%X %ux%u fmt=0x%02X ds=%d%s crt=%d rt=%d shadow=%u%c",
                              (unsigned long long)s_d3d.frame_count, _d, dr->rt_off, own, dr->fp_addr, _u, dr->tex[_u].raw,
                              dr->tex[_u].w, dr->tex[_u].h, dr->tex[_u].fmt, ds, ds >= 0 ? "(depth alias)" : "", crt,
                              off_rt_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h), (dr->shadow_mask >> _u) & 1u, 10); } }
                /* A depth-comparison unit reads the depth itself: the R24 view
                 * of the surface, compared in the shader (dr_shadow_units). The
                 * colour copy stays for depth read as colour (0x85/0xA5...). */
                if (ds >= 0 && _u < 16 && (dr->shadow_mask & (1u << _u))) {
                    dr->tex_ds[_u] = ds;
                    srv_stage4(wslot, s_d3d.off_ds[ds].res, DXGI_FORMAT_R24_UNORM_X8_TYPELESS,
                              D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                    continue;
                }
                if (crt >= 0) {
                    dr->tex_rt[_u] = crt;
                    dr->tex_ds[_u] = ds;
                    { const int fk = saud_fb_pick(_d, dr, _u, crt);   /* [saud-t122-fb] own target: bind the copy */
                      if (fk >= 0) {
                          srv_stage4(wslot, s_fb_res[fk], (DXGI_FORMAT)s_d3d.off_rt[crt].dxgi,
                                    D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                          continue;
                      } }
                    srv_stage4(wslot, s_d3d.off_rt[crt].res, (DXGI_FORMAT)s_d3d.off_rt[crt].dxgi,
                              D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                    continue;
                }
            }
            /* Display-sized sampler source -> the rendered frame. */
            /* [sf] A texture that IS one of our offscreen RTs (Strikeforce samples its
             * 1280x720 scene RT 0x0B530000 for the bloom chain and the final composite)
             * must bind that RT, not the backbuffer copy -- skip to the off_rt lookup. */
            if (dr->tex[_u].set && s_screen_copy && off_rt_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h) < 0 &&
                !cpu_tex_hit(dr->tex[_u].off) &&
                dr->tex[_u].w == s_d3d.width && dr->tex[_u].h == s_d3d.height &&
                !saud_t122_scrtex_skip(dr, _u)) {
                static int en = -1;
                if (en < 0) { const char* e = getenv("SCREEN_AS_TEX"); en = e ? atoi(e) : 1; }
                if (en) {
                    { static int _n = 0; if (PS3_LOG_FIRST(_n, 3))
                        fprintf(stderr, "[SCREENTEX] bound frame copy at unit %d for"
                                        " fp=0x%X (%ux%u)%c", _u, dr->fp_addr,
                                dr->tex[_u].w, dr->tex[_u].h, 10); }
                    srv_stage4(wslot, s_screen_copy, DXGI_FORMAT_R8G8B8A8_UNORM,
                              D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                    continue;
                }
            }
            /* A sampler whose guest buffer was never written, at the size of a
             * reduced-viewport pass we captured: that pass IS its producer. */
            if (dr->tex[_u].set && dr->tex[_u].off && s_subvp_n) {
                int hit = -1;
                for (int i = 0; i < s_subvp_n; i++)
                    if (s_subvp[i].res && s_subvp[i].w == dr->tex[_u].w &&
                        s_subvp[i].h == dr->tex[_u].h) { hit = i; break; }
                if (hit >= 0) {
                    extern uint8_t* vm_base;
                    u32 nz = 0, sz = dr->tex[_u].w * dr->tex[_u].h * 4u;
                    for (u32 i5 = 0; i5 < sz && i5 < 0x20000u; i5 += 997)
                        if (vm_base[dr->tex[_u].off + i5]) { nz = 1; break; }
                    if (!nz) {
                        { static int _n = 0; if (getenv("SUBVP_DBG") && PS3_LOG_FIRST(_n, 8))
                            fprintf(stderr, "[SUBVP] unit %d fp=0x%X <- captured %ux%u%c",
                                    _u, dr->fp_addr, dr->tex[_u].w, dr->tex[_u].h, 10); }
                        srv_stage4(wslot, s_subvp[hit].res, DXGI_FORMAT_R8G8B8A8_UNORM,
                                  D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                        continue;
                    }
                }
            }
            if (dr->tex[_u].set) {
                int rt = off_rt_find_tex(dr->tex[_u].raw, dr->tex[_u].w, dr->tex[_u].h);
                if (rt >= 0) {
                    dr->tex_rt[_u] = rt;
                    { const int fk = saud_fb_pick(_d, dr, _u, rt);   /* [saud-t122-fb] own target: bind the copy */
                      if (fk >= 0) {
                          srv_stage4(wslot, s_fb_res[fk], (DXGI_FORMAT)s_d3d.off_rt[rt].dxgi,
                                    saud_t122_c3_on() ? rsx_remap_to_d3d(dr->tex[_u].ctrl1, dr->tex[_u].fmt & 0x9Fu)
                                                      : D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                          continue;
                      } }
                    /* [saud-t122-c3] the unit's TEXTURE_CONTROL1 crossbar (0xAAE4 = the identity = the old mapping) */
                    srv_stage4(wslot, s_d3d.off_rt[rt].res, (DXGI_FORMAT)s_d3d.off_rt[rt].dxgi,
                              saud_t122_c3_on() ? rsx_remap_to_d3d(dr->tex[_u].ctrl1, dr->tex[_u].fmt & 0x9Fu)
                                                : D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
                    continue;
                }
                u32 _bf = dr->tex[_u].fmt & 0x9F;
                /* The formats d3d12_bind_texture records. A half-float one
                 * that is not a render target found above is guest data too. */
                if (dr->tex[_u].off &&
                    (_bf == 0x81 || _bf == 0x85 || _bf == 0x8B ||
                     (_bf >= 0x86 && _bf <= 0x88) || _bf == 0x9A ||
                     _bf == 0x94 || _bf == 0x95 || _bf == 0x9C || _bf == 0x9F ||
                     (saud_t122_c1_on() && saud_t122_c1_extra_fmt(_bf)))) {   /* [saud-t122-c1] */
                    double _tt = perf_on() ? perf_now() : 0.0;
                    int _cube = dr->tex[_u].cube && (dr_cube_mask(dr) & (1u << _u));
                    int ts = vp_upload_tex_slot(dr->tex[_u].off, dr->tex[_u].w,
                                                dr->tex[_u].h, dr->tex[_u].fmt,
                                                _cube, dr->tex[_u].mips, dr->tex[_u].pitch);
                    if (perf_on()) { s_perf_tex += perf_now() - _tt; s_perf_ntex++;
                        s_perf_texbytes += (u64)dr->tex[_u].w * dr->tex[_u].h * 4u; }
                    /* Both forms of the offset are in hand here; the filters
                     * compare the BOUND one. */
                    if (s_duck_off && dr->tex[_u].off == s_duck_off)
                        s_duck_raw = dr->tex[_u].raw;
                    if (ts >= 0) {
                        /* The upload's own format: an X16 font atlas bound
                         * as R8 over an R16 resource sampled nothing. */
                        DXGI_FORMAT sf = vp_tex_dxgi(dr->tex[_u].fmt);
                        /* [saud-t122-c2] B8 through the crossbar too (0x1000 = every output from the byte = old) */
                        srv_stage(wslot, s_d3d.vp_tex[ts].res, sf,
                                  (_bf == 0x81 && !saud_t122_c2_on()) ? 0x1000
                                                : rsx_remap_to_d3d(dr->tex[_u].ctrl1, _bf),
                                  _cube);
                        continue;
                    }
                }
            }
            /* TEX_BINDDBG=<N>: a unit that ends up with a NULL SRV. The draw is
             * still recorded, lit and transformed -- it just samples nothing,
             * which renders as a solid black object. */
            if (dr->tex[_u].set && saud_t122_c1_on()) {   /* [saud-t122-c1] capped: which formats end up neutral */
                static u32 seen[16]; static int ns = 0; int known = 0;
                const u32 k = dr->tex[_u].fmt & 0xFFu;
                for (int i = 0; i < ns; i++) if (seen[i] == k) known = 1;
                if (!known && ns < 16) { seen[ns++] = k;
                    fprintf(stderr, "[saud-t122-c1] unit %d fmt 0x%02X %ux%u raw=0x%08X fp=0x%X: no decoder / no source ->"
                                    " neutral null SRV (reads 0), not the unit's previous texture%c",
                            _u, dr->tex[_u].fmt, dr->tex[_u].w, dr->tex[_u].h, dr->tex[_u].raw, dr->fp_addr, 10); }
            }
            { static int cap = -1, n = 0;
              if (cap < 0) { const char* e = getenv("TEX_BINDDBG"); cap = e ? atoi(e) : 0; }
              if (cap && n < cap && dr->tex[_u].set) { n++;
                fprintf(stderr, "[TEXBIND] null SRV unit=%d raw=0x%X off=0x%X %ux%u fmt=0x%02X%c",
                        _u, dr->tex[_u].raw, dr->tex[_u].off, dr->tex[_u].w,
                        dr->tex[_u].h, dr->tex[_u].fmt, 10); } }
            srv_stage4(wslot, NULL, DXGI_FORMAT_R8G8B8A8_UNORM,
                      D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING);
        }
        srv_commit(_d);   /* [sf-srvdedup] write or reuse this draw's table */
        if (perf_on()) s_perf_srv += perf_now() - _sv0;
        double _ps0 = perf_on() ? perf_now() : 0.0;
        u32 unnorm_dim[16][3];
        u32 unnorm_mask = dr_unnorm_units(dr, unnorm_dim);
        s_sf1803_fpk = dr->fpk1803;   /* [sf-1803] */
        saud_fpsnap_begin(_d, dr, 1);   /* [saud-fpsnap] */
        if (dr->fp_addr) vp_get_fp_pso(dr->vs_idx, dr->fp_addr, dr->blend_key,
                                       dr_num_rts(dr),
                                       dr->rt_off ? rsx_surface_dxgi(dr->rt_fmt)
                                                  : DXGI_FORMAT_R8G8B8A8_UNORM,
                                       dr->fp_ctrl, dr->cmask, dr->cull, dr_cube_mask(dr),
                                       unnorm_mask, unnorm_dim, dr->zs_key,
                                       dr->shadow_mask, dr->shadow);
        s_fs_src = NULL;   /* [saud-fpsnap] */
        if (perf_on()) s_perf_pso += perf_now() - _ps0;
    }

    /* [sf-shlog1801] SF_SHLOG=<max lines> (1 = 20000): one line per executed batch about the depth-only
     * (shadow-map) pass and the draws that compare against it, to sf_shadow1801.log in the cwd.
     * Log only: changes nothing. */
    { static int cap = -1; static int lines = 0; static FILE* lf = NULL;
      if (cap < 0) { const char* e = getenv("SF_SHLOG"); cap = e ? atoi(e) : 0; if (cap == 1) cap = 20000; }
      if (cap > 0 && lines < cap) {
        if (!lf) lf = fopen("sf_shadow1801.log", "a");
        if (lf) {
          u32 nc = 0, cf = 0xFFFFFFFFu, cl = 0, cverts = 0, ncl = 0, nr = 0, rf = 0xFFFFFFFFu, rl = 0, rbefore = 0;
          u32 zeta = 0, ccb0 = 0, ccb1 = 0, rcb0 = 0, rcb1 = 0, cvs = 0, bias_i = 0;
          u32 rvs[4] = {0}, rvn[4] = {0}; int ru = -1; const D3D12DrawRecord* r0 = NULL;
          float czs = 0, czo = 0, rzs = 0, rzo = 0;
          char clr[96]; int clrn = 0; clr[0] = 0; const char* lastc = NULL; const char* lastr = NULL;
          for (u32 _d = 0; _d < s_d3d.draw_count && _d < MAX_DRAWS; _d++) {
            const D3D12DrawRecord* dr = &s_d3d.draws[_d];
            if (!dr->is_vp) continue;
            const char* cb = s_d3d.vp_cb_mapped ? (const char*)s_d3d.vp_cb_mapped
                + ((u64)s_d3d.vp_parity * MAX_DRAWS + dr->cb_slot) * VP_CB_STRIDE : NULL;
            if (dr->has_zeta && dr->no_color && dr->zeta_off) {
              if (dr->is_clear) { ncl++; if (clrn < 80) clrn += snprintf(clr + clrn, sizeof(clr) - clrn, "%s%u", ncl > 1 ? "," : "", _d); continue; }
              if (dr->is_clear) continue;
              nc++; if (cf == 0xFFFFFFFFu) cf = _d; cl = _d; cverts += dr->vertex_count; zeta = dr->zeta_off;
              if (cb) { lastc = cb;
                        if (nc == 1) { ccb0 = sf_cbhash(cb); cvs = (dr->vs_idx >= 0 && dr->vs_idx < s_d3d.vp_vs_n) ? s_d3d.vp_vs[dr->vs_idx].hash : 0;
                                       bias_i = (u32)((dr->zs_key >> 48) & 0xFFu);
                                       const float* v = (const float*)(cb + 512 * 16); czs = v[2]; czo = v[6]; } }
              continue;
            }
            if (dr->is_clear || !dr->shadow_mask) continue;
            nr++; if (rf == 0xFFFFFFFFu) rf = _d; rl = _d; if (nc && _d < cl) rbefore++;
            if (!r0) { r0 = dr; for (int u = 0; u < 16; u++) if (dr->shadow_mask & (1u << u)) { ru = u; break; } }
            const u32 vh = (dr->vs_idx >= 0 && dr->vs_idx < s_d3d.vp_vs_n) ? s_d3d.vp_vs[dr->vs_idx].hash : 0;
            for (int q = 0; q < 4; q++) { if (rvs[q] == vh || !rvn[q]) { rvs[q] = vh; rvn[q]++; break; } }
            if (cb) { lastr = cb;
                      if (nr == 1) { rcb0 = sf_cbhash(cb); const float* v = (const float*)(cb + 512 * 16); rzs = v[2]; rzo = v[6]; } }
          }
          if (lastc) ccb1 = sf_cbhash(lastc);
          if (lastr) rcb1 = sf_cbhash(lastr);
          if (nc || nr || ncl) {
            float bu = 0, bf = 0;
            if (bias_i && bias_i <= (u32)s_sf_pb_n) { memcpy(&bf, &s_sf_pb_tab[bias_i - 1][0], 4); memcpy(&bu, &s_sf_pb_tab[bias_i - 1][1], 4); }
            fprintf(lf, "flip=%llu frame=%llu batch_flush=%d draws=%u zeta=0x%X cast=%u[%d..%u] cverts=%u clears=%u[%s] recv=%u[%d..%u] recv_before_last_cast=%u"
                        " cast_cb=%08X/%08X recv_cb=%08X/%08X cast_vs=%08X recv_vs=%08X:%u,%08X:%u,%08X:%u,%08X:%u"
                        " bias=%u(units %g raw %08X, slope %g) vpz cast=(%g,%g) recv=(%g,%g)",
                    (unsigned long long)s_d3d12_stats.flips, (unsigned long long)s_d3d.frame_count, s_sf_flushing, s_d3d.draw_count, zeta,
                    nc, nc ? (int)cf : -1, cl, cverts, ncl, clr, nr, nr ? (int)rf : -1, rl, rbefore,
                    ccb0, ccb1, rcb0, rcb1, cvs, rvs[0], rvn[0], rvs[1], rvn[1], rvs[2], rvn[2], rvs[3], rvn[3],
                    bias_i, (double)bu, bias_i ? s_sf_pb_tab[bias_i - 1][1] : 0u, (double)bf,
                    (double)czs, (double)czo, (double)rzs, (double)rzo);
            if (r0 && ru >= 0)
                fprintf(lf, " recv_unit=%d raw=0x%X fmt=0x%02X addr=0x%08X filter=0x%08X ctrl0=0x%08X border=0x%08X zfunc=%u lin=%u srv=R24_UNORM_X8 sampler=plain(cmp in shader)",
                        ru, r0->tex[ru].raw, r0->tex[ru].fmt, r0->tex[ru].addr, r0->tex[ru].filter, r0->tex[ru].ctrl0,
                        r0->tex[ru].border, (u32)r0->shadow[ru].func, (u32)r0->shadow[ru].linear);
            fputc(10, lf);
            if (++lines % 50 == 0) fflush(lf);
          }
        } } }

    /* Transition render target to RENDER_TARGET state */
    D3D12_RESOURCE_BARRIER barrier = {0};
    barrier.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    barrier.Transition.pResource = s_d3d.render_targets[fi];
    barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
    barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
    barrier.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &barrier);

    /* Get RTV handle for current frame */
    D3D12_CPU_DESCRIPTOR_HANDLE rtv_handle;
    s_d3d.rtv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.rtv_heap, &rtv_handle);
    rtv_handle.ptr += fi * s_d3d.rtv_descriptor_size;

    /* Get DSV handle (single depth buffer shared across frames) */
    D3D12_CPU_DESCRIPTOR_HANDLE dsv_handle;
    s_d3d.dsv_heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(s_d3d.dsv_heap, &dsv_handle);

    if (perf_on()) s_perf_pre += perf_now() - _pre0;
    /* Set render target + depth */
    s_d3d.cmd_list->lpVtbl->OMSetRenderTargets(s_d3d.cmd_list, 1, &rtv_handle, FALSE, &dsv_handle);

    /* Clear color and depth -- [sf-fix1795] only at the start of a guest frame (no partial
     * batch of this frame has executed yet), or when the guest display-cleared since the last
     * batch. A batch that continues a flushed frame keeps the surface and the shared depth. */
    if (s_dg_log_batch)   /* [sf-diag1796] */
        fprintf(stderr, "[DG-CLEAR] arm=%d frame=%llu batch=%d cont=%d pending=%d -> %s%c", s_dg_arm, s_dg_cur_frame,
                s_dg_cur_bif, s_sf_cont, s_sf_disp_clear_pending,
                (!s_sf_cont || s_sf_disp_clear_pending) ? "CLEAR backbuffer+depth" : "keep (skip clear)", 10);
    if (!s_sf_cont || s_sf_disp_clear_pending) {
        if (s_sf_cont) s_sf_clear_pending_used++;
        s_d3d.cmd_list->lpVtbl->ClearRenderTargetView(
            s_d3d.cmd_list, rtv_handle, s_d3d.clear_color, 0, NULL);
        s_d3d.cmd_list->lpVtbl->ClearDepthStencilView(
            s_d3d.cmd_list, dsv_handle,
            D3D12_CLEAR_FLAG_DEPTH | D3D12_CLEAR_FLAG_STENCIL,
            1.0f, 0, 0, NULL);
    } else {
        s_sf_clear_skipped++;
    }
    s_sf_disp_clear_pending = 0;
    s_sf_cont = s_sf_flushing;             /* a flush batch: the guest frame goes on */
    if (!s_sf_flushing) s_sf_frame_disp = 0;

    /* Set viewport and scissor */
    D3D12_VIEWPORT viewport = {0, 0, (float)(s_d3d.width * RS()), (float)(s_d3d.height * RS()), 0.0f, 1.0f};   /* [sf-rscale] */
    D3D12_RECT scissor = {0, 0, (LONG)(s_d3d.width * RS()), (LONG)(s_d3d.height * RS())};
    s_d3d.cmd_list->lpVtbl->RSSetViewports(s_d3d.cmd_list, 1, &viewport);
    s_d3d.cmd_list->lpVtbl->RSSetScissorRects(s_d3d.cmd_list, 1, &scissor);

    /* Bind pipeline state and push MVP if anything to draw */
    if (s_d3d.pipeline_ready && s_d3d.draw_count > 0) {
        s_d3d.cmd_list->lpVtbl->SetGraphicsRootSignature(s_d3d.cmd_list, s_d3d.root_signature);
        s_d3d.cmd_list->lpVtbl->IASetVertexBuffers(s_d3d.cmd_list, 0, 1, &s_d3d.vb_view);

        /* Make the atlas SRV heap current and bind its table (t0) for textured
         * draws. Safe to set even if no draw is textured. */
        if (s_d3d.tex_ready && s_d3d.srv_heap) {
            ID3D12DescriptorHeap* heaps[] = { s_d3d.srv_heap };
            s_d3d.cmd_list->lpVtbl->SetDescriptorHeaps(s_d3d.cmd_list, 1, heaps);
            D3D12_GPU_DESCRIPTOR_HANDLE gh;
            s_d3d.srv_heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &gh);
            s_d3d.cmd_list->lpVtbl->SetGraphicsRootDescriptorTable(s_d3d.cmd_list, 1, gh);
        }

        /* Push the MVP matrix from RSX vertex constants slots 0..3.
         * If the game hasn't written any constants (e.g. placeholder data
         * already in clip space), fall back to identity. */
        float mvp[16];
        const rsx_state* st = s_d3d.current_rsx_state;
        int have_mvp = 0;
        if (st) {
            for (u32 r = 0; r < 4; r++) {
                for (u32 c = 0; c < 4; c++) {
                    float v = st->vertex_constants[r][c];
                    mvp[r * 4 + c] = v;
                    if (v != 0.0f) have_mvp = 1;
                }
            }
        }
        if (!have_mvp) {
            memset(mvp, 0, sizeof(mvp));
            mvp[0] = mvp[5] = mvp[10] = mvp[15] = 1.0f; /* identity */
        }
        s_d3d.cmd_list->lpVtbl->SetGraphicsRoot32BitConstants(
            s_d3d.cmd_list, 0 /*root param 0*/, 16, mvp, 0);

        /* D3D12_IQ=1: dump exactly what the GPU is about to see -- the MVP root
         * constants and the first uploaded host vertices. The legacy path draws
         * with no validation errors yet produces zero pixels, so the geometry
         * must be degenerate/off-screen post-VS. */
        { static int _vd = -1;
          if (_vd < 0) { const char* e = getenv("D3D12_IQ"); _vd = e ? 1 : 0; }
          static int _n = 0;
          if (_vd && _n < 3) {
            _n++;
            fprintf(stderr, "[D3D12-DBG] have_mvp=%d draw_count=%u vb_offset=%u\n",
                    have_mvp, s_d3d.draw_count, s_d3d.vb_offset);
            fprintf(stderr, "[D3D12-DBG] mvp rows: [%.2f %.2f %.2f %.2f][%.2f %.2f %.2f %.2f]"
                            "[%.2f %.2f %.2f %.2f][%.2f %.2f %.2f %.2f]\n",
                    mvp[0],mvp[1],mvp[2],mvp[3], mvp[4],mvp[5],mvp[6],mvp[7],
                    mvp[8],mvp[9],mvp[10],mvp[11], mvp[12],mvp[13],mvp[14],mvp[15]);
            if (s_d3d.vb_mapped) {
                /* host vertex = 9 floats (pos3 + col4 + uv2), VERTEX_STRIDE=36 */
                const float* bv = (const float*)s_d3d.vb_mapped;
                for (int k = 0; k < 3; k++) {
                    const float* v = bv + k * 9;
                    fprintf(stderr, "[D3D12-DBG]  hostvert[%d] pos=(%.3f,%.3f,%.3f) col=(%.2f,%.2f,%.2f,%.2f)\n",
                            k, v[0], v[1], v[2], v[3], v[4], v[5], v[6]);
                }
            }
            for (u32 d = 0; d < s_d3d.draw_count && d < 3; d++) {
                const D3D12DrawRecord* dr = &s_d3d.draws[d];
                fprintf(stderr, "[D3D12-DBG]  draw[%u] is_vp=%d is_clear=%d topo=%u cnt=%u vbofs=%u startv=%u rt=%u\n",
                        d, dr->is_vp, dr->is_clear, dr->topology, dr->vertex_count,
                        dr->vb_byte_offset, dr->vb_byte_offset / VERTEX_STRIDE, dr->rt_off);
            }
            fflush(stderr);
          } }

        /* Replay each recorded draw with its own primitive topology and
         * the matching PSO class (triangle / line / point). The PSO class
         * must match the topology or D3D12 rejects the draw. */
        u32 last_topo = 0xFFFFFFFFu;
        ID3D12PipelineState* last_pso = NULL;
        u32 draws = s_d3d.draw_count;
        if (draws > MAX_DRAWS) draws = MAX_DRAWS;
        for (u32 d = 0; d < draws; d++) {
            const D3D12DrawRecord* dr = &s_d3d.draws[d];
            if (dr->is_vp) continue; /* drawn by the VP pass below */

            /* Select PSO: textured triangles (dbgfont) use the atlas PSO;
             * otherwise pick by topology class. */
            ID3D12PipelineState* target_pso = s_d3d.pipeline_state; /* default triangle */
            if (dr->textured && s_d3d.tex_ready && s_d3d.pipeline_state_tex) {
                target_pso = s_d3d.pipeline_state_tex;
            } else if (dr->topology == RSX_TOPOLOGY_POINTS) {
                target_pso = s_d3d.pipeline_state_points
                             ? s_d3d.pipeline_state_points : s_d3d.pipeline_state;
            } else if (dr->topology == RSX_TOPOLOGY_LINES ||
                       dr->topology == RSX_TOPOLOGY_LINE_STRIP) {
                target_pso = s_d3d.pipeline_state_lines
                             ? s_d3d.pipeline_state_lines : s_d3d.pipeline_state;
            }
            if (target_pso != last_pso) {
                s_d3d.cmd_list->lpVtbl->SetPipelineState(s_d3d.cmd_list, target_pso);
                last_pso = target_pso;
            }
            if (dr->topology != last_topo) {
                s_d3d.cmd_list->lpVtbl->IASetPrimitiveTopology(s_d3d.cmd_list, topo_to_d3d(dr->topology));
                last_topo = dr->topology;
            }
            u32 start_vert = dr->vb_byte_offset / VERTEX_STRIDE;
            s_d3d.cmd_list->lpVtbl->DrawInstanced(
                s_d3d.cmd_list, dr->vertex_count, 1, start_vert, 0);
        }
    }

    /* VP pass: real decompiled vertex program + atlas alpha-test PS. Feeds raw
     * float4 attrib0 from vp_vb and the vp_c[] constant bank. */
    if (s_d3d.vp_ready && s_d3d.draw_count > 0) {
        int any = 0;
        for (u32 d = 0; d < s_d3d.draw_count && d < MAX_DRAWS; d++)
            if (s_d3d.draws[d].is_vp) { any = 1; break; }
        /* Textured geometry (dbgfont atlas) uses the sampling PS; untextured 3D
         * (vkcube) uses the colour-only PS. Fall back to whichever exists. */
        ID3D12PipelineState* vpso =
            (s_d3d.tex_ready && s_d3d.pipeline_state_vp) ? s_d3d.pipeline_state_vp
                                                         : s_d3d.pipeline_state_vp_color;
        if (!vpso) vpso = s_d3d.pipeline_state_vp;
        { static int cap = -1, n = 0;
          if (cap < 0) { const char* e = getenv("VP_SUBMIT"); cap = e ? atoi(e) : 0; }
          if (cap && n < cap) { n++;
            u32 nvp = 0, nclr = 0;
            for (u32 d2 = 0; d2 < s_d3d.draw_count && d2 < MAX_DRAWS; d2++) {
                if (s_d3d.draws[d2].is_vp)    nvp++;
                if (s_d3d.draws[d2].is_clear) nclr++;
            }
            fprintf(stderr, "[VPPASS] records=%u is_vp=%u clears=%u any=%d vpso=%p rootsig=%p\n",
                    s_d3d.draw_count, nvp, nclr, any,
                    (void*)vpso, (void*)s_d3d.vp_root_sig); } }
        if (any && vpso) {
            s_d3d.cmd_list->lpVtbl->SetGraphicsRootSignature(s_d3d.cmd_list, s_d3d.vp_root_sig);
            s_d3d.cmd_list->lpVtbl->SetPipelineState(s_d3d.cmd_list, vpso);
            s_d3d.cmd_list->lpVtbl->IASetPrimitiveTopology(s_d3d.cmd_list, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            s_d3d.cmd_list->lpVtbl->SetGraphicsRootConstantBufferView(s_d3d.cmd_list, 0,
                s_d3d.vp_cb->lpVtbl->GetGPUVirtualAddress(s_d3d.vp_cb));
            ID3D12DescriptorHeap* heaps[] = { s_d3d.srv_heap, s_d3d.samp_heap };
            s_d3d.cmd_list->lpVtbl->SetDescriptorHeaps(s_d3d.cmd_list, s_d3d.samp_heap ? 2 : 1, heaps);
            D3D12_GPU_DESCRIPTOR_HANDLE gh;
            s_d3d.srv_heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &gh);
            s_d3d.cmd_list->lpVtbl->SetGraphicsRootDescriptorTable(s_d3d.cmd_list, 1, gh);
            int samp_bound[16];
            for (int _s = 0; _s < 16; _s++) samp_bound[_s] = -1;
            D3D12_VERTEX_BUFFER_VIEW vbv;
            vbv.BufferLocation = s_d3d.vp_vb->lpVtbl->GetGPUVirtualAddress(s_d3d.vp_vb)
                               + (u64)s_d3d.vp_parity * MAX_VERTICES * 256;
            vbv.SizeInBytes    = MAX_VERTICES * 256;
            vbv.StrideInBytes  = 256;   /* 16 float4 attrib slots */
            /* [saud-vtxpack] per-slot layout: slot i of a 256-byte record = view at base + 16*i, stride 256 */
            const int pk_layout = saud_vtxpack_on();
            D3D12_VERTEX_BUFFER_VIEW pk_classic[16], pk_cur[16];
            int pk_bound = 0;   /* 0 = classic views bound, 1 = a packed record's views */
            if (pk_layout) {
                for (int _i = 0; _i < 16; _i++) {
                    pk_classic[_i].BufferLocation = vbv.BufferLocation + (u64)_i * 16u;
                    pk_classic[_i].SizeInBytes = vbv.SizeInBytes - (UINT)_i * 16u;
                    pk_classic[_i].StrideInBytes = 256;
                }
                s_d3d.cmd_list->lpVtbl->IASetVertexBuffers(s_d3d.cmd_list, 0, 16, pk_classic);
            } else
            s_d3d.cmd_list->lpVtbl->IASetVertexBuffers(s_d3d.cmd_list, 0, 1, &vbv);
            D3D12_GPU_DESCRIPTOR_HANDLE gh_base;
            s_d3d.srv_heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_d3d.srv_heap, &gh_base);
            int cur_rt = -1;                       /* target A: -1 = backbuffer */
            int ib_bound = 0;                      /* vp_ib bound for indexed records */
            float vp_last_w = 0, vp_last_h = 0;    /* for DRAWARGS */
            float dvp_x = 0, dvp_y = 0, dvp_w = 0, dvp_h = 0;  /* per-draw, for DRAWARGS */
            int cur_m[3] = {-1, -1, -1};           /* MRT B/C/D: -1 = unbound   */
            int cur_z = -1, cur_nc = 0, force_rebind = 0;   /* OffDS bound (-1 = shared buffer) */
            D3D12_CPU_DESCRIPTOR_HANDLE cur_dsv = dsv_handle;
            double _rec0 = perf_on() ? perf_now() : 0.0;
            int seen_small_vp = 0, captured = 0;
            int dt_dirty = 1;   /* [saud-disptex] the backbuffer changed since the last in-frame copy */
            s_oc_op = -1; s_oc_have[0] = s_oc_have[1] = 0;   /* [saud-opcap] */
            s_ocr_n = 0; s_ocr_pend_slot = -1;   /* [saud-opcap-rt] */
            for (u32 d = 0; d < s_d3d.draw_count && d < MAX_DRAWS; d++) {
                const D3D12DrawRecord* dr = &s_d3d.draws[d];
                if (s_oc_op >= 0 && (int)d == s_oc_op + 1 && !s_oc_have[1]) { saud_opcap_copy(fi, 1); force_rebind = 1; }   /* [saud-opcap] after */
                if (s_ocr_pend_slot >= 0) { saud_ocr_copy(s_ocr_pend_slot, s_ocr_pend_op); s_ocr_pend_slot = -1; force_rebind = 1; }   /* [saud-opcap-rt] after the previous draw */
                if (saud_opcap_rt() && dr->is_vp && !dr->is_clear && !dr->no_color && (dr->rt_off & 0x0FFFFFFFu) == saud_opcap_rt()) {
                    s_ocr_pend_slot = off_rt_find_draw(dr->rt_off, dr->rt_w, dr->rt_h, dr->rt_fmt); s_ocr_pend_op = (int)d; }
                if (s_oc_op < 0 && saud_opcap_fp() && dr->is_vp && !dr->is_clear && dr->rt_off == 0 && !dr->no_color &&
                    dr->fp_addr == saud_opcap_fp()) {   /* [saud-opcap] before */
                    saud_opcap_copy(fi, 0); s_oc_op = (int)d; force_rebind = 1;
                    { static int n = 0; if (n < 60) { n++;
                        char b[700]; int o = snprintf(b, sizeof b, "[saud-opcap] frame=%llu op%u fp=0x%08X vs=%d n=%u blend=%d bk=0x%X cmask=0x%X:",
                                                      (unsigned long long)s_d3d.frame_count, d, dr->fp_addr, dr->vs_idx, dr->vertex_count,
                                                      dr->blend, dr->blend_key, dr->cmask);
                        for (int u = 0; u < 4 && o < 640; u++) if (dr->tex[u].set) {
                            const int rt = dr->tex_rt[u];
                            o += snprintf(b + o, sizeof b - o, " t%d raw=0x%X %ux%u fmt=0x%02X -> %s", u, dr->tex[u].raw, dr->tex[u].w, dr->tex[u].h,
                                          dr->tex[u].fmt, rt >= 0 ? "offrt" : "upload/null");
                            if (rt >= 0) o += snprintf(b + o, sizeof b - o, "[%d] 0x%X %ux%u", rt, s_d3d.off_rt[rt].off, s_d3d.off_rt[rt].w, s_d3d.off_rt[rt].h);
                        }
                        fprintf(stderr, "%s%c", b, 10); } }
                }
                if (!dr->is_vp) continue;
                for (int _u = 0; _u < 16; _u++) {
                    const int ds = dr->tex_ds[_u];
                    if (ds < 0 || ds == cur_z || s_d3d.off_ds[ds].conv_gen == s_d3d.off_ds[ds].gen)
                        continue;
                    if (dr->tex_rt[_u] < 0) continue;   /* shadow unit: reads the depth itself, no colour copy */
                    if (!saud_dsconv_wanted(ds, dr->tex_rt[_u], d)) {   /* [saud-t122-hdr] colour written after the depth */
                        s_d3d.off_ds[ds].conv_gen = s_d3d.off_ds[ds].gen;
                        continue;
                    }
                    ds_convert(ds, dr->tex_rt[_u]);
                    s_d3d.cmd_list->lpVtbl->SetGraphicsRootSignature(s_d3d.cmd_list, s_d3d.vp_root_sig);
                    { ID3D12DescriptorHeap* hp2[] = { s_d3d.srv_heap, s_d3d.samp_heap };
                      s_d3d.cmd_list->lpVtbl->SetDescriptorHeaps(s_d3d.cmd_list, s_d3d.samp_heap ? 2 : 1, hp2); }
                    for (int _s = 0; _s < 16; _s++) samp_bound[_s] = -1;
                    force_rebind = 1;
                }
                /* The reduced-viewport passes (this title's reflection, drawn
                 * into a region of the same target) finish here -- snapshot
                 * before the full-screen scene overwrites them. */
                if (!dr->is_clear) {
                    if (dr->vp_w && dr->vp_w < s_d3d.width) {
                        seen_small_vp = 1;
                        subvp_note(dr->vp_x, dr->vp_y, dr->vp_w, dr->vp_h);
                    }
                    else if (seen_small_vp && !captured &&
                             dr->vp_w == s_d3d.width && dr->rt_off == 0) {
                        captured = 1;
                        screen_copy_capture(fi);
                        subvp_capture(fi);
                        s_d3d.cmd_list->lpVtbl->OMSetRenderTargets(
                            s_d3d.cmd_list, 1, &rtv_handle, FALSE, &dsv_handle);
                    }
                }
                /* [saud-disptex] this record samples the display buffer: copy the backbuffer as drawn so far. */
                if (s_dt_need[d] && !dr->is_clear && dt_dirty) {
                    saud_disptex_copy(fi);
                    dt_dirty = 0;
                    force_rebind = 1;
                }
                if (!dr->is_clear && dr->rt_off == 0 && !dr->no_color) dt_dirty = 1;
                if (dr->is_clear == 2) {   /* [sf-fix1797] in-order GPU copy (NV3089 out of the display) */
                    sf_fx_exec_copy(dr, fi);
                    force_rebind = 1;
                    continue;
                }
                /* Render-to-texture: retarget when this op's surfaces differ.
                 * A pass with a depth surface binds its OffDS; one without
                 * shares a single depth buffer, cleared per switch. */
                int want  = (dr->rt_off && !dr->no_color) ? off_rt_find_draw(dr->rt_off, dr->rt_w, dr->rt_h, dr->rt_fmt) : -1;
                if (want >= 0) s_d3d.off_rt[want].seq = ++s_offrt_seq;   /* [saud-rtalias] drawn into last */
                /* Remember where geometry actually went: off_rt_find() matches
                 * on offset alone and slots share offsets at different sizes,
                 * so the composite cannot just look the source up by address. */
                if (want >= 0) { s_last_drawn_slot = want; s_last_drawn_off = dr->rt_off; }
                sf_dg_exec_draw(d, dr, want);   /* [sf-diag1796] log-only */
                int wantm[3];
                for (int _m = 0; _m < 3; _m++)
                    wantm[_m] = (dr->rt_mrt[_m] && !dr->no_color) ? off_rt_find_draw(dr->rt_mrt[_m], dr->rt_w, dr->rt_h, dr->rt_fmt) : -1;
                if (want >= 0) s_rt_wseq[want] = ++s_wseq;   /* [saud-t122-hdr] colour write order */
                for (int _m = 0; _m < 3; _m++) if (wantm[_m] >= 0) s_rt_wseq[wantm[_m]] = ++s_wseq;
                /* The draw's own depth surface, or the shared buffer for a pass
                 * without one (and for display targets, as before). */
                const int wantz = (dr->has_zeta && (want >= 0 || dr->no_color))
                                ? off_ds_find_draw(dr->zeta_off, dr->rt_w, dr->rt_h, (dr->rt_fmt >> 5) & 7u) : -1;
                if (wantz >= 0 && saud_db_alias_on()) s_d3d.off_ds[wantz].seq = ++s_offds_seq;   /* [saud-dbalias] bound last */
                if (want != cur_rt || wantm[0] != cur_m[0] ||
                    wantm[1] != cur_m[1] || wantm[2] != cur_m[2] ||
                    wantz != cur_z || dr->no_color != cur_nc || force_rebind) {
                    D3D12_CPU_DESCRIPTOR_HANDLE rh[4];
                    UINT nrt = 1;
                    rh[0] = rtv_handle;
                    D3D12_VIEWPORT vp = {0, 0, (float)s_d3d.width, (float)s_d3d.height, 0.0f, 1.0f};
                    if (want >= 0) {
                        off_rt_transition(want, D3D12_RESOURCE_STATE_RENDER_TARGET);
                        rh[0] = off_rt_rtv(want);
                        vp.Width  = (float)s_d3d.off_rt[want].w;
                        vp.Height = (float)s_d3d.off_rt[want].h;
                    }
                    for (int _m = 0; _m < 3 && wantm[_m] >= 0; _m++) {
                        off_rt_transition(wantm[_m], D3D12_RESOURCE_STATE_RENDER_TARGET);
                        rh[nrt++] = off_rt_rtv(wantm[_m]);
                    }
                    cur_dsv = dsv_handle;
                    if (wantz >= 0) {
                        off_ds_transition(wantz, D3D12_RESOURCE_STATE_DEPTH_WRITE);
                        cur_dsv = off_ds_dsv(wantz);
                        if (dr->no_color) {
                            vp.Width  = (float)s_d3d.off_ds[wantz].w;
                            vp.Height = (float)s_d3d.off_ds[wantz].h;
                        }
                    }
                    vp.Width *= (float)RS(); vp.Height *= (float)RS();   /* [sf-rscale] */
                    D3D12_RECT sc = {0, 0, (LONG)vp.Width, (LONG)vp.Height};
                    vp_last_w = vp.Width; vp_last_h = vp.Height;
                    s_d3d.cmd_list->lpVtbl->OMSetRenderTargets(s_d3d.cmd_list, dr->no_color ? 0 : nrt,
                                                               dr->no_color ? NULL : rh, FALSE, &cur_dsv);
                    s_d3d.cmd_list->lpVtbl->RSSetViewports(s_d3d.cmd_list, 1, &vp);
                    s_d3d.cmd_list->lpVtbl->RSSetScissorRects(s_d3d.cmd_list, 1, &sc);
                    if (wantz >= 0) {
                        /* A depth surface keeps its contents across passes; the
                         * guest clears it when it wants it cleared. */
                        if (!s_d3d.off_ds[wantz].cleared) {
                            s_d3d.cmd_list->lpVtbl->ClearDepthStencilView(s_d3d.cmd_list, cur_dsv,
                                D3D12_CLEAR_FLAG_DEPTH | D3D12_CLEAR_FLAG_STENCIL, 1.0f, 0, 0, NULL);
                            s_d3d.off_ds[wantz].cleared = 1;
                            s_d3d.off_ds[wantz].gen++;
                        }
                    } else if (!force_rebind) {
                        s_d3d.cmd_list->lpVtbl->ClearDepthStencilView(s_d3d.cmd_list, dsv_handle,
                            D3D12_CLEAR_FLAG_DEPTH | D3D12_CLEAR_FLAG_STENCIL, 1.0f, 0, 0, NULL);
                    }
                    /* SF_SWLOG=1: every target switch of the batches around a flush (diagnostic). */
                    { static int swl = -1; static int nb = 0; static u32 lastfc = 0xFFFFFFFFu;
                      if (swl < 0) { const char* e = getenv("SF_SWLOG"); swl = e ? atoi(e) : 0; }
                      if (swl && (s_sf_flushing || s_sf_flushed_frame) && nb < 6) {
                          if (lastfc != (u32)(uintptr_t)&s_d3d.draws[0] + s_d3d.frame_count * 2u + (u32)s_sf_flushing) { lastfc = (u32)(uintptr_t)&s_d3d.draws[0] + s_d3d.frame_count * 2u + (u32)s_sf_flushing; nb++;
                              fprintf(stderr, "[SFSW] ---- batch flushing=%d draws=%u frame=%u%c", s_sf_flushing, s_d3d.draw_count, s_d3d.frame_count, 10); }
                          if (nb <= 6) fprintf(stderr, "[SFSW] op%04u rt=0x%08X want=%d zeta=0x%08X wantz=%d nc=%d cur_z(old)=%d clr=%d%c",
                              d, dr->rt_off, want, dr->zeta_off, wantz, dr->no_color, cur_z, wantz < 0 && !force_rebind, 10); } }
                    cur_z = wantz; cur_nc = dr->no_color; force_rebind = 0;
                    if (saud_zlog_on())   /* [saud-zlog] */
                        fprintf(stderr, "[saud-zlog] f%llu op%u bind rt=0x%X want=%d zeta=0x%X hz=%d nc=%d slot=%d %ux%u zf=%u cleared=%d gen=%u zs=0x%llX%c",
                                (unsigned long long)s_d3d.frame_count, d, dr->rt_off, want, dr->zeta_off, dr->has_zeta, dr->no_color, wantz,
                                wantz >= 0 ? s_d3d.off_ds[wantz].w : 0u, wantz >= 0 ? s_d3d.off_ds[wantz].h : 0u,
                                wantz >= 0 ? s_d3d.off_ds[wantz].zfmt : 0u, wantz >= 0 ? s_d3d.off_ds[wantz].cleared : -1,
                                wantz >= 0 ? (unsigned)s_d3d.off_ds[wantz].gen : 0u, (unsigned long long)dr->zs_key, 10);
                    /* RT_CLEARDBG=2: magenta-clear the surface the DRAWS bind,
                     * at the moment they bind it. The guest's own clears may go
                     * to a different surface entirely (they do here: clears to
                     * 0xAB0000, draws to 0x1BE0000), so clearing on the clear
                     * path tests the wrong target. Anything not magenta
                     * afterwards was rasterised. */
                    { static int cd2 = -1;
                      if (cd2 < 0) { const char* e = getenv("RT_CLEARDBG"); cd2 = e ? atoi(e) : 0; }
                      if (cd2 >= 2 && want >= 0) {
                          const float mag[4] = {1.0f, 0.0f, 1.0f, 1.0f};
                          s_d3d.cmd_list->lpVtbl->ClearRenderTargetView(
                              s_d3d.cmd_list, off_rt_rtv(want), mag, 0, NULL);
                      } }
                    /* VP_TESTTRI=1: our own triangle, through the game's exact
                     * pipeline -- same vpso, same root signature, same vertex
                     * buffer, same RTV just bound. Written at vertex 1000 so it
                     * cannot collide with the guest's data. Pair with
                     * VP_BYPASS=1 so the shader is a trivial passthrough.
                     *
                     * If this renders, the GPU does read vp_vb and the fault is
                     * in the guest draws' own state. If it does not, nothing
                     * this backend draws reaches a render target at all. */
                    { static int tt = -1;
                      if (tt < 0) { const char* e = getenv("VP_TESTTRI"); tt = e ? atoi(e) : 0; }
                      if (tt && want >= 0 && s_d3d.vp_vb_mapped) {
                          float* vtx = (float*)((char*)s_d3d.vp_vb_mapped
                              + (u64)s_d3d.vp_parity * MAX_VERTICES * 256u
                              + (u64)1000 * 256u);
                          static const float tri[3][4] = {
                              {-2.0f, -2.0f, 0.0f, 1.0f},
                              { 2.0f, -2.0f, 0.0f, 1.0f},
                              { 0.0f,  2.0f, 0.0f, 1.0f} };
                          for (int _v = 0; _v < 3; _v++) {
                              float* dstv = vtx + (size_t)_v * (256u / 4u);
                              dstv[0] = tri[_v][0]; dstv[1] = tri[_v][1];
                              dstv[2] = tri[_v][2]; dstv[3] = tri[_v][3];
                          }
                          s_d3d.cmd_list->lpVtbl->DrawInstanced(s_d3d.cmd_list, 3, 1, 1000, 0);
                          { static int _n = 0;
                            if (PS3_LOG_FIRST(_n, 3)) fprintf(stderr, "[TESTTRI] issued on rt=%d off=0x%08X%c",
                                                  want, s_d3d.off_rt[want].off, 10); }
                      } }
                    cur_rt = want;
                    for (int _m = 0; _m < 3; _m++) cur_m[_m] = wantm[_m];
                }
                if (dr->is_clear) {
                    D3D12_CPU_DESCRIPTOR_HANDLE rh =
                        (cur_rt >= 0) ? off_rt_rtv(cur_rt) : rtv_handle;
                    /* RT_CLEARDBG=1: clear offscreen targets to magenta rather
                     * than the guest colour. "0.000% nonzero" cannot tell an
                     * untouched surface from one written black, and that
                     * ambiguity invalidates every read of an offscreen target.
                     * If the surface comes back magenta the clears land and the
                     * draws are writing black; if it stays black, nothing
                     * reaches it at all. */
                    /* Depth/stencil part: one depth buffer serves every
                     * target, and it is reset whenever the pass switches
                     * targets; a clear inside a pass has to land here. */
                    if (dr->clear_mask & 0x3u) {
                        D3D12_CLEAR_FLAGS zf = (D3D12_CLEAR_FLAGS)
                            (((dr->clear_mask & 0x1u) ? D3D12_CLEAR_FLAG_DEPTH : 0) |
                             ((dr->clear_mask & 0x2u) ? D3D12_CLEAR_FLAG_STENCIL : 0));
                        s_d3d.cmd_list->lpVtbl->ClearDepthStencilView(s_d3d.cmd_list, cur_dsv,
                            zf, dr->clear_z, dr->clear_s, 0, NULL);
                        if (cur_z >= 0) { s_d3d.off_ds[cur_z].cleared = 1; s_d3d.off_ds[cur_z].gen++; }
                        if (cur_z >= 0) s_ds_wseq[cur_z] = ++s_wseq;   /* [saud-t122-hdr] guest depth clear */
                        if (saud_zclr_on() && dr->has_zeta) {   /* [saud-zclr] the other slots of this offset */
                            int nz = 0;
                            for (int zi = 0; zi < MAX_OFF_DS; zi++) {
                                OffDS* zs = &s_d3d.off_ds[zi];
                                if (zi == cur_z || !zs->res || zs->off != dr->zeta_off) continue;
                                off_ds_transition(zi, D3D12_RESOURCE_STATE_DEPTH_WRITE);
                                D3D12_RECT zr = {0, 0, (LONG)(dr->rt_w * RS()), (LONG)(dr->rt_h * RS())};
                                const int part = dr->rt_w && dr->rt_h && (zs->w > dr->rt_w || zs->h > dr->rt_h);
                                s_d3d.cmd_list->lpVtbl->ClearDepthStencilView(s_d3d.cmd_list, off_ds_dsv(zi), zf,
                                    dr->clear_z, dr->clear_s, part ? 1u : 0u, part ? &zr : NULL);
                                zs->cleared = 1; zs->gen++; nz++; s_ds_wseq[zi] = ++s_wseq;
                            }
                            if (nz) {
                                s_zclr_n++; s_zclr_slots += (unsigned long long)nz;
                                if (s_zclr_n <= 4 || (s_zclr_n & 4095u) == 0)
                                    fprintf(stderr, "[saud-zclr] #%llu op%u depth clear of zeta 0x%X (colour target 0x%X, landed on slot %d) "
                                                    "also cleared %d other slot(s) of that offset; slots cleared so far %llu%c",
                                            s_zclr_n, d, dr->zeta_off, dr->rt_off, cur_z, nz, s_zclr_slots, 10);
                            }
                        }
                        if (saud_zlog_on())   /* [saud-zlog] */
                            fprintf(stderr, "[saud-zlog] f%llu op%u depth-clear mask=0x%X z=%f rt=0x%X zeta=0x%X -> slot=%d%c",
                                    (unsigned long long)s_d3d.frame_count, d, dr->clear_mask, dr->clear_z, dr->rt_off, dr->zeta_off, cur_z, 10);
                    }
                    if (!(dr->clear_mask & 0xF0u) || dr->no_color)
                        continue;
                    { static int cd = -1;
                      if (cd < 0) { const char* e = getenv("RT_CLEARDBG"); cd = e ? atoi(e) : 0; }
                      if (cd && cur_rt >= 0) {
                          const float mag[4] = {1.0f, 0.0f, 1.0f, 1.0f};
                          s_d3d.cmd_list->lpVtbl->ClearRenderTargetView(s_d3d.cmd_list, rh, mag, 0, NULL);
                      } else
                          s_d3d.cmd_list->lpVtbl->ClearRenderTargetView(s_d3d.cmd_list, rh, dr->cc, 0, NULL); }
                    for (int _m = 0; _m < 3; _m++)
                        if (cur_m[_m] >= 0) {
                            D3D12_CPU_DESCRIPTOR_HANDLE rhm = off_rt_rtv(cur_m[_m]);
                            s_d3d.cmd_list->lpVtbl->ClearRenderTargetView(s_d3d.cmd_list, rhm, dr->cc, 0, NULL);
                        }
                    continue;
                }
                /* Per-draw pipeline: prefer the guest's own compiled FP; fall
                 * back to the hardcoded atlas/colour PS pair. */
                u32 unnorm_dim[16][3];
                u32 unnorm_mask = dr_unnorm_units(dr, unnorm_dim);
                s_sf1803_fpk = dr->fpk1803;   /* [sf-1803] */
                saud_fpsnap_begin(d, dr, 0);   /* [saud-fpsnap] */
                ID3D12PipelineState* dpso =
                    dr->fp_addr ? vp_get_fp_pso(dr->vs_idx, dr->fp_addr, dr->blend_key,
                                                dr_num_rts(dr),
                                                dr->rt_off ? rsx_surface_dxgi(dr->rt_fmt)
                                                           : DXGI_FORMAT_R8G8B8A8_UNORM,
                                                dr->fp_ctrl, dr->cmask, dr->cull,
                                                dr_cube_mask(dr),
                                                unnorm_mask, unnorm_dim, dr->zs_key,
                                                dr->shadow_mask, dr->shadow) : NULL;
                s_fs_src = NULL;   /* [saud-fpsnap] */
                /* [sf-async] pipeline still compiling on a worker: skip this draw for now (it is drawn as soon as the
                 * pipeline is ready, normally the next frame) instead of drawing it with a pixel shader that is not
                 * its own. PS3_ASYNC_SHADERS_FALLBACK=1 draws it with the fallback pixel shader instead. */
                if (!dpso && dr->fp_addr && s_as_last_pending && !s_as_fallback) { s_as_skipped++; continue; }
                if (dpso) s_d3d12_stats.vp_guest_fp++;
                else s_d3d12_stats.vp_fallback_ps++;   /* no guest FP, or its PSO failed */
                s_d3d.cmd_list->lpVtbl->SetPipelineState(s_d3d.cmd_list,
                                                         dpso ? dpso : vpso);
                s_d3d.cmd_list->lpVtbl->OMSetStencilRef(s_d3d.cmd_list, dr->stencil_ref & 0xFFu);
                if (cur_z >= 0 && (dr->zs_key & (2u | (1u << 5)))) { s_d3d.off_ds[cur_z].gen++; s_ds_wseq[cur_z] = ++s_wseq; }
                /* Per-draw viewport: the guest rect when sane, else the
                 * full target. Scissor tracks the same rect. */
                {
                    float tw = (cur_rt >= 0) ? (float)s_d3d.off_rt[cur_rt].w : (float)s_d3d.width;
                    float th = (cur_rt >= 0) ? (float)s_d3d.off_rt[cur_rt].h : (float)s_d3d.height;
                    if (cur_nc && cur_z >= 0) {
                        tw = (float)s_d3d.off_ds[cur_z].w;
                        th = (float)s_d3d.off_ds[cur_z].h;
                    }
                    D3D12_VIEWPORT dvp = {0, 0, tw, th, 0.0f, 1.0f};
                    int _sf_guest = 0;
                    if (dr->vp_w >= 2 && dr->vp_h >= 2 &&
                        (float)(dr->vp_x + dr->vp_w) <= tw + 0.5f &&
                        (float)(dr->vp_y + dr->vp_h) <= th + 0.5f) {
                        dvp.TopLeftX = (float)dr->vp_x;
                        dvp.TopLeftY = (float)dr->vp_y;
                        dvp.Width    = (float)dr->vp_w;
                        dvp.Height   = (float)dr->vp_h;
                        _sf_guest = 1;
                    }
                    D3D12_RECT dsc = {(LONG)dvp.TopLeftX, (LONG)dvp.TopLeftY,
                                      (LONG)(dvp.TopLeftX + dvp.Width),
                                      (LONG)(dvp.TopLeftY + dvp.Height)};
                    sf1803_fix_rect(dr, _sf_guest, tw, th, &dvp, &dsc);   /* [sf-scissor1803] */
                    dvp_x = dvp.TopLeftX; dvp_y = dvp.TopLeftY;
                    dvp_w = dvp.Width;    dvp_h = dvp.Height;
                    if (RS() > 1) { const float k = (float)RS();   /* [sf-rscale] guest units -> native pixels */
                        dvp.TopLeftX *= k; dvp.TopLeftY *= k; dvp.Width *= k; dvp.Height *= k;
                        dsc.left *= (LONG)RS(); dsc.top *= (LONG)RS(); dsc.right *= (LONG)RS(); dsc.bottom *= (LONG)RS(); }
                    s_d3d.cmd_list->lpVtbl->RSSetViewports(s_d3d.cmd_list, 1, &dvp);
                    s_d3d.cmd_list->lpVtbl->RSSetScissorRects(s_d3d.cmd_list, 1, &dsc);
                }
                if (s_fb_src[d] >= 0) saud_fb_copy(s_fb_src[d], s_fb_dst[d]);   /* [saud-t122-fb] before the draw */
                /* Per-draw textures: bind this draw's t0-t3 SRV window.
                 * Any sampled offscreen RT transitions to PSR first (never
                 * one of the currently-bound colour targets). */
                for (int _u = 0; _u < 16; _u++) {
                    int rt = dr->tex_rt[_u];
                    if (rt >= 0 && rt != cur_rt &&
                        rt != cur_m[0] && rt != cur_m[1] && rt != cur_m[2])
                        off_rt_transition(rt, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE);
                }
                /* Depth-comparison units read the depth surface through its
                 * R24 view: read-only depth + shader resource for this draw.
                 * The surface goes back to DEPTH_WRITE when a pass binds it. */
                for (int _u = 0; _u < 16 && dr->shadow_mask; _u++) {
                    if (!(dr->shadow_mask & (1u << _u))) continue;
                    const int ds = dr->tex_ds[_u];
                    if (ds < 0) continue;
                    if (ds == cur_z) {   /* sampling the bound depth target: not legal as an SRV */
                        static int _n = 0;
                        if (PS3_LOG_FIRST(_n, 8))
                            fprintf(stderr, "[SHADOW] draw %u unit %d samples the bound depth surface %d%c",
                                    d, _u, ds, 10);
                        continue;
                    }
                    off_ds_transition(ds, (D3D12_RESOURCE_STATES)(D3D12_RESOURCE_STATE_DEPTH_READ |
                                          D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE));
                }
                D3D12_GPU_DESCRIPTOR_HANDLE gh = gh_base;
                gh.ptr += (u64)(DRAW_SRV_BASE + srv_table_of(d) * DRAW_SRV_STRIDE) * s_d3d.srv_inc;   /* [sf-srvdedup] */
                s_d3d.cmd_list->lpVtbl->SetGraphicsRootDescriptorTable(s_d3d.cmd_list, 1, gh);
                if (s_d3d.samp_heap) {
                    D3D12_GPU_DESCRIPTOR_HANDLE sb;
                    s_d3d.samp_heap->lpVtbl->GetGPUDescriptorHandleForHeapStart(s_d3d.samp_heap, &sb);
                    for (int _u = 0; _u < 16; _u++) {
                        const int si = vp_sampler(dr, _u);
                        if (si == samp_bound[_u]) continue;
                        samp_bound[_u] = si;
                        D3D12_GPU_DESCRIPTOR_HANDLE sh = sb;
                        sh.ptr += (u64)si * s_d3d.samp_inc;
                        s_d3d.cmd_list->lpVtbl->SetGraphicsRootDescriptorTable(s_d3d.cmd_list, 3 + _u, sh);
                    }
                }
                /* Per-draw constants: this draw's vp_cb + FP texscale slots. */
                s_d3d.cmd_list->lpVtbl->SetGraphicsRootConstantBufferView(s_d3d.cmd_list, 0,
                    s_d3d.vp_cb->lpVtbl->GetGPUVirtualAddress(s_d3d.vp_cb)
                    + ((u64)s_d3d.vp_parity * MAX_DRAWS + dr->cb_slot) * VP_CB_STRIDE);
                if (s_d3d.vp_fpcb)
                    s_d3d.cmd_list->lpVtbl->SetGraphicsRootConstantBufferView(s_d3d.cmd_list, 2,
                        s_d3d.vp_fpcb->lpVtbl->GetGPUVirtualAddress(s_d3d.vp_fpcb)
                        + ((u64)s_d3d.vp_parity * MAX_DRAWS + dr->cb_slot) * VP_FPCB_STRIDE);
                /* DRAWARGS=<N>: the arguments actually handed to the GPU, plus
                 * the target they are aimed at. A zero vertex count, or a start
                 * vertex past the buffer, rasterises nothing while every other
                 * check upstream still says the draw is fine. */
                { static int dcap = -1, dn = 0;
                  if (dcap < 0) { const char* e = getenv("DRAWARGS"); dcap = e ? atoi(e) : 0; }
                  /* [sf] DRAWARGS_SKIP=<n>: skip the first n draws (log a late scene). */
                  static long long dskip = -1, dseen = 0; if (dskip < 0) { const char* e2 = getenv("DRAWARGS_SKIP"); dskip = e2 ? _atoi64(e2) : 0; }
                  if (dcap && dseen++ >= dskip && dn < dcap) { dn++;
                      D3D12_CPU_DESCRIPTOR_HANDLE _rh =
                          (cur_rt >= 0) ? off_rt_rtv(cur_rt) : rtv_handle;
                      fprintf(stderr, "[DRAWARGS] verts=%u start=%u rt=%d rec=0x%08X bound=0x%08X"
                              " tex0=0x%08X texrt=%d dvp=%.0f,%.0f %.0fx%.0f%c",
                              dr->vertex_count, dr->vb_byte_offset / 256, cur_rt,
                              dr->rt_off,
                              (cur_rt >= 0) ? s_d3d.off_rt[cur_rt].off : 0u,
                              dr->tex[0].raw, dr->tex_rt[0],
                              (double)dvp_x, (double)dvp_y,
                              (double)dvp_w, (double)dvp_h, 10); } }
                /* RT_REBIND=1: re-issue OMSetRenderTargets immediately before
                 * every draw instead of only when the target changes. A clear
                 * proves the RTV descriptor is good but not that the binding is
                 * still live at draw time -- ClearRenderTargetView writes
                 * through the descriptor and never consults the OM. If anything
                 * between the retarget and here drops the binding, this restores
                 * it. */
                { static int rb = -1;
                  if (rb < 0) { const char* e = getenv("RT_REBIND"); rb = e ? atoi(e) : 0; }
                  if (rb) {
                      D3D12_CPU_DESCRIPTOR_HANDLE brh[4];
                      UINT bn = 1;
                      brh[0] = (cur_rt >= 0) ? off_rt_rtv(cur_rt) : rtv_handle;
                      for (int _m = 0; _m < 3; _m++)
                          if (cur_m[_m] >= 0) brh[bn++] = off_rt_rtv(cur_m[_m]);
                      s_d3d.cmd_list->lpVtbl->OMSetRenderTargets(
                          s_d3d.cmd_list, bn, brh, FALSE, &cur_dsv);
                  } }
                int pk_this = 0;   /* [saud-vtxpack] */
                if (pk_layout) {
                    const SaudPkRec* _pr = (d < MAX_DRAWS) ? &s_pk_rec[d] : NULL;
                    if (dr->indexed && _pr && _pr->gen == s_pk_gen && _pr->vbo == dr->vb_byte_offset &&
                        _pr->ibf == dr->ib_first && _pr->stride) {
                        D3D12_VERTEX_BUFFER_VIEW v[16];
                        u32 k = 0;
                        const UINT span = dr->vertex_count * _pr->stride;
                        for (int _i = 0; _i < 16; _i++) {
                            if ((_pr->mask >> _i) & 1u) {
                                v[_i].BufferLocation = vbv.BufferLocation + _pr->vbo + (u64)k * 16u;
                                v[_i].SizeInBytes = span > k * 16u ? span - k * 16u : 16u;
                                v[_i].StrideInBytes = _pr->stride;
                                k++;
                            } else {   /* constant register: every vertex reads the template entry */
                                v[_i].BufferLocation = vbv.BufferLocation + _pr->cofs + (u64)_i * 16u;
                                v[_i].SizeInBytes = 16u;
                                v[_i].StrideInBytes = 0;
                            }
                        }
                        if (pk_bound != 1 || memcmp(v, pk_cur, sizeof v) != 0) {
                            s_d3d.cmd_list->lpVtbl->IASetVertexBuffers(s_d3d.cmd_list, 0, 16, v);
                            memcpy(pk_cur, v, sizeof v);
                            pk_bound = 1;
                        }
                        pk_this = 1;
                    } else if (pk_bound) {
                        s_d3d.cmd_list->lpVtbl->IASetVertexBuffers(s_d3d.cmd_list, 0, 16, pk_classic);
                        pk_bound = 0;
                    }
                }
                if (dr->indexed) {
                    if (!ib_bound) {
                        D3D12_INDEX_BUFFER_VIEW ibv;
                        ibv.BufferLocation = s_d3d.vp_ib->lpVtbl->GetGPUVirtualAddress(s_d3d.vp_ib)
                                           + (u64)s_d3d.vp_parity * VP_MAX_INDICES * 4;
                        ibv.SizeInBytes = VP_MAX_INDICES * 4;
                        ibv.Format = DXGI_FORMAT_R32_UINT;
                        s_d3d.cmd_list->lpVtbl->IASetIndexBuffer(s_d3d.cmd_list, &ibv);
                        ib_bound = 1;
                    }
                    s_d3d.cmd_list->lpVtbl->DrawIndexedInstanced(s_d3d.cmd_list,
                        dr->index_count, 1, dr->ib_first, pk_this ? 0 : (INT)(dr->vb_byte_offset / 256), 0);   /* [saud-vtxpack] */
                } else
                s_d3d.cmd_list->lpVtbl->DrawInstanced(s_d3d.cmd_list,
                    dr->vertex_count, 1, dr->vb_byte_offset / 256, 0);
                /* VP_SUBMIT=<N>: prove the VP pass actually reaches the GPU.
                 * "records exist" and "draws were submitted" are different
                 * claims, and every blank-output investigation conflates them. */
                { static int cap = -1, n = 0;
                  if (cap < 0) { const char* e = getenv("VP_SUBMIT"); cap = e ? atoi(e) : 0; }
                  if (cap && n < cap) { n++;
                    fprintf(stderr, "[VPSUBMIT] draw[%u] verts=%u pso=%s vp=%ux%u tex0=0x%X(set=%d) tex1=0x%X slot=%d fp=0x%X%c",
                            d, dr->vertex_count, dpso ? "guest-fp" : "fallback",
                            dr->vp_w, dr->vp_h, dr->tex[0].raw, dr->tex[0].set,
                            dr->tex[1].raw, dr->tex_slot, dr->fp_addr, 10);
                    fprintf(stderr, "            vs_idx=%d cb_slot=%u vbofs=%u cull=%u blend=%d%c",
                            dr->vs_idx, dr->cb_slot, dr->vb_byte_offset / 256,
                            dr->cull, dr->blend, 10); } }
            }
            if (perf_on()) s_perf_gpu += perf_now() - _rec0;   /* reuse: record time */
            /* Leave the backbuffer bound for the dump/present epilogue. */
            if (cur_rt >= 0) {
                s_d3d.cmd_list->lpVtbl->OMSetRenderTargets(s_d3d.cmd_list, 1, &rtv_handle, FALSE, &dsv_handle);
                D3D12_VIEWPORT vp = {0, 0, (float)(s_d3d.width * RS()), (float)(s_d3d.height * RS()), 0.0f, 1.0f};   /* [sf-rscale] */
                D3D12_RECT sc = {0, 0, (LONG)(s_d3d.width * RS()), (LONG)(s_d3d.height * RS())};
                s_d3d.cmd_list->lpVtbl->RSSetViewports(s_d3d.cmd_list, 1, &vp);
                s_d3d.cmd_list->lpVtbl->RSSetScissorRects(s_d3d.cmd_list, 1, &sc);
            }
        }
    }

    if (perf_on()) s_perf_rf += perf_now() - _rf0;
    /* MEMPEEK=<hex addr>:<n>: n big-endian floats at a guest address each frame,
     * with a min/max so a buffer of constants is distinguishable from real data. */
    { const char* mp = env_str("MEMPEEK", &s_env_mempeek);
      if (mp) { extern uint8_t* vm_base; static int _n = 0;
        u32 addr = 0; int cnt = 8; sscanf(mp, "%x:%d", &addr, &cnt);
        if (vm_base && addr && PS3_LOG_FIRST(_n, 6)) {
            float lo = 1e30f, hi = -1e30f; u32 nz = 0;
            for (int i = 0; i < cnt; i++) {
                const u8* q = vm_base + addr + i * 4;
                u32 bits = ((u32)q[0]<<24)|((u32)q[1]<<16)|((u32)q[2]<<8)|q[3];
                float f; memcpy(&f, &bits, 4);
                if (f == f && f < 1e30f && f > -1e30f) { if (f < lo) lo = f; if (f > hi) hi = f; }
                if (bits) nz++;
            }
            fprintf(stderr, "[MEMPEEK] 0x%08X n=%d nonzero=%u range[%g..%g]%c",
                    addr, cnt, nz, lo, hi, 10);
        } } }
    /* VRAMSCAN=1: which 64 KB blocks of guest memory change between frames.
     * "nothing writes the buffer we read" is only half an answer -- this says
     * where the producer IS writing, so the two can be matched up. */
    { static int vs = -1; if (vs < 0) vs = getenv("VRAMSCAN") ? 1 : 0;
      if (vs) { extern uint8_t* vm_base;
        static u32 prev[512]; static int have = 0; static int reported = 0;
        u32 base = 0xC6000000u; u32 nblk = 512;          /* 32 MB window */
        const char* bs = getenv("VRAMSCAN_BASE");
        if (bs) base = (u32)strtoul(bs, NULL, 0);
        if (vm_base && reported < 6) {
            u32 changed = 0; char list[512]; int ln = 0;
            for (u32 b = 0; b < nblk; b++) {
                const u8* p = vm_base + base + b * 0x10000u;
                u32 h = 2166136261u;
                for (u32 i = 0; i < 0x10000u; i += 61) h = (h ^ p[i]) * 16777619u;
                if (have && h != prev[b]) { changed++;
                    if (ln < 400) ln += snprintf(list + ln, sizeof(list) - ln,
                                                 " +0x%X", b * 0x10000u); }
                prev[b] = h;
            }
            if (have && changed) { reported++;
                fprintf(stderr, "[VRAMSCAN] base=0x%08X %u/512 blocks changed:%s%c",
                        base, changed, list, 10); }
            have = 1;
        } } }
    /* FRAME_BUDGET=1: geometry a frame asked for vs what the batch can hold.
     * Reported from render_frame so it works under RSX_ACCUM_FRAME too -- it
     * used to live in the clear-boundary present path, which accum bypasses, so
     * it silently produced nothing in exactly the configuration being used. */
    { static int fb = -1;
      if (fb < 0) { const char* e = getenv("FRAME_BUDGET"); fb = e ? atoi(e) : 0; }
      if (fb && s_req_draws) { static int n = 0; if (PS3_LOG_FIRST(n, 40))
        fprintf(stderr, "[BUDGET] frame: requested %llu verts / %llu draws, "
                        "buffer holds %u verts, %llu draws truncated%c",
                (unsigned long long)s_req_verts, (unsigned long long)s_req_draws,
                MAX_VERTICES, (unsigned long long)s_drop_draws, 10); }
      s_req_verts = 0; s_req_draws = 0; s_drop_draws = 0; }
    if (perf_on()) {
        static double s_t_prev = 0.0; static int s_n = 0;
        double now = perf_now();
        if (s_t_prev > 0.0) s_perf_frame += now - s_t_prev;
        s_t_prev = now;
        if (++s_n % 20 == 0) {
            double fr = s_perf_frame > 0 ? s_perf_frame : 1;
            fprintf(stderr, "[PERF] %.2f fps | tex %.2fs (%.0f%%, %d calls) | vtx %.2fs"
                            " (%.0f%%, %.0fk verts) | render_frame %.2fs (%.0f%%)"
                            " | prepass %.2fs (%.0f%%) [srv %.2fs %.0f%% | pso %.2fs %.0f%% %d calls %d MISS %dKB hashed] | guest %.2fs (%.0f%%)%c",
                    20.0 / fr,
                    s_perf_tex, 100.0 * s_perf_tex / fr, s_perf_ntex,
                    s_perf_vtx, 100.0 * s_perf_vtx / fr,
                    (double)s_perf_nverts / 1000.0,
                    s_perf_rf, 100.0 * s_perf_rf / fr,
                    s_perf_pre, 100.0 * s_perf_pre / fr,
                    s_perf_srv, 100.0 * s_perf_srv / fr,
                    s_perf_pso, 100.0 * s_perf_pso / fr,
                    s_perf_pso_calls, s_perf_pso_miss, s_perf_pso_hashbytes / 1024,
                    fr - s_perf_rf, 100.0 * (fr - s_perf_rf) / fr, 10);
            { static unsigned long long fc_prev = 0;   /* [saud-texperf] log-only */
              const unsigned long long fc = (unsigned long long)s_d3d.frame_count;
              fprintf(stderr, "[saud-texperf] frames=%llu binds=%llu idx_hit=%llu used_hit=%llu same_frame_hit=%llu"
                              " csum=%llu (%.1f ms, unchanged %llu) uploads=%llu (%.1f ms) lookup+other=%.1f ms total=%.1f ms texcache=%s%c",
                      fc - fc_prev, s_tp_binds, s_tp_idx_hit, s_tp_usedhit, s_tp_framehit, s_tp_csum_n, s_tp_csum * 1000.0,
                      s_tp_csum_same, s_tp_up_n, s_tp_up * 1000.0, (s_tp_total - s_tp_csum - s_tp_up) * 1000.0,
                      s_tp_total * 1000.0, saud_texcache_on() ? "ON" : "OFF", 10);
              fc_prev = fc;
              s_tp_binds = s_tp_idx_hit = s_tp_usedhit = s_tp_framehit = s_tp_csum_n = s_tp_csum_same = s_tp_up_n = 0;
              s_tp_total = s_tp_csum = s_tp_up = 0.0; }
            ft_perf_flush();   /* [sf-ft1810] */
            s_perf_frame = 0.0; s_perf_tex = 0.0; s_perf_vtx = 0.0; s_perf_rf = 0.0;
            s_perf_gpu = 0.0; s_perf_pre = 0.0; s_perf_srv = 0.0; s_perf_pso = 0.0;
            s_perf_pso_calls = 0; s_perf_pso_miss = 0; s_perf_pso_hashbytes = 0;
            s_perf_ntex = 0; s_perf_texbytes = 0; s_perf_nverts = 0;
        }
    }
    { static int dt = -1;
      if (dt < 0) { const char* e = getenv("RSX_DBG_TRACK"); dt = e ? atoi(e) : 0; }
      if (dt) { static int fr = 0; fr++;
        if (s_lock_n)
            fprintf(stderr, "[RSX_DBG_TRACK] frame %d: %u duck draws, ndc=(%.3f,%.3f)%c",
                    fr, s_lock_n, (float)(s_lock_sx/s_lock_n), (float)(s_lock_sy/s_lock_n), 10);
        else if (fr % 20 == 0)
            fprintf(stderr, "[RSX_DBG_TRACK] frame %d: NO duck draws%c", fr, 10);
      } }
    if (s_lock_n) {                       /* publish this frame's centroid */
        s_lock_x = (float)(s_lock_sx / s_lock_n);
        s_lock_y = (float)(s_lock_sy / s_lock_n);
        s_lock_valid = 1;
        s_lock_sx = s_lock_sy = 0.0; s_lock_n = 0;
    }
    s_dbg_last_draws = s_d3d.draw_count;
    s_d3d.vb_offset  = 0; /* reset for next frame */
    s_d3d.vp_vb_offset = 0;
    s_d3d.vp_ib_offset = 0;
    s_t120_batch++;   /* [saud-t120prof] */
    s_pk_gen++;       /* [saud-vtxpack] side-table entries of the old batch are now stale */
    for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++) s_d3d.draws[_i].indexed = 0;
    s_ix_run_valid = 0;
    s_d3d.draw_count = 0;
    s_d3d.vp_parity ^= 1;  /* next frame's records go to the other half */

    /* Debug: RTT_SAVERT=<hex raw offset>[:frame] copies that offscreen RT
     * into a readback buffer this frame and writes rt_save.bmp (half-float
     * RTs are tonemapped |v| -> byte). */
    static ID3D12Resource* s_rtsave_buf = NULL;
    static u32 s_rtsave_state = 0;   /* 1 = copy queued this frame */
    static u32 s_rtsave_w, s_rtsave_h, s_rtsave_pitch, s_rtsave_dxgi;
    { const char* sv = env_str("RTT_SAVERT", &s_env_rtt_savert);
      static int _done = 0;
      static u32 _skip = 0xFFFFFFFFu;
      if (_skip == 0xFFFFFFFFu) { const char* sk = getenv("RTT_SAVERT_SKIP");
          _skip = sk ? (u32)strtoul(sk, NULL, 0) : 0; }   /* frame 60 is far too
          early for a title that takes a minute to reach its menu */
      /* RTT_SAVERT_AFTER=<seconds> triggers on wall time instead of a frame
       * count. This title runs its menu at a few frames a second, so a frame
       * number is not a usable way to say "once it has settled". */
      static u32 _after = 0xFFFFFFFFu;
      if (_after == 0xFFFFFFFFu) { const char* sa = getenv("RTT_SAVERT_AFTER");
          _after = sa ? (u32)strtoul(sa, NULL, 0) : 0; }
      static clock_t _t0 = 0;
      if (!_t0) _t0 = clock();
      const int _due = _after
          ? ((u32)((clock() - _t0) / CLOCKS_PER_SEC) >= _after)
          : (s_d3d.frame_count > 60 + _skip);
      { static int _p1 = 0;
        if (sv && _due && !_p1) { _p1 = 1;
            printf("[RTT_SAVERT] due: want=0x%lX found_rt=%d frame=%u\n",
                   strtoul(sv, NULL, 16), off_rt_find((u32)strtoul(sv, NULL, 16)),
                   (unsigned)s_d3d.frame_count); fflush(stdout); } }
      /* SF_SAVERT_FLUSH=1: save at the end of a partial (flush) batch; =2: at the end of
       * the full batch that follows one. Diagnostic only. */
      int _sfok = 1;
      { static int sfm = -1; if (sfm < 0) { const char* e = getenv("SF_SAVERT_FLUSH"); sfm = e ? atoi(e) : 0; }
        if (sfm == 1 && !s_sf_flushing) _sfok = 0;
        if (sfm == 2 && (s_sf_flushing || !s_sf_flushed_frame)) _sfok = 0; }
      if (!s_sf_flushing) s_sf_flushed_frame = 0;
      if (sv && !_done && _due && _sfok) {
        int rt = off_rt_find((u32)strtoul(sv, NULL, 16));
        fprintf(stderr, "[RTT_SAVERT] rt=%d res=%p\n", rt, rt >= 0 ? (void*)s_d3d.off_rt[rt].res : NULL);
        if (rt >= 0 && s_d3d.off_rt[rt].res) {
            OffRT* r = &s_d3d.off_rt[rt];
            u32 bpp = (r->dxgi == DXGI_FORMAT_R16G16B16A16_FLOAT) ? 8 :
                      (r->dxgi == DXGI_FORMAT_R32G32B32A32_FLOAT) ? 16 : 4;
            u32 pitch = (r->w * bpp + 255) & ~255u;
            fprintf(stderr, "[RTT_SAVERT] rt=%d w=%u h=%u bpp=%u pitch=%u dxgi=%d bytes=%llu\n",
                    rt, r->w, r->h, bpp, pitch, (int)r->dxgi,
                    (unsigned long long)((u64)pitch * r->h));
            if (!s_rtsave_buf) {
                D3D12_HEAP_PROPERTIES hp = {0}; hp.Type = D3D12_HEAP_TYPE_READBACK;
                D3D12_RESOURCE_DESC rd = {0};
                rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
                rd.Width = (u64)pitch * r->h; rd.Height = 1; rd.DepthOrArraySize = 1;
                rd.MipLevels = 1; rd.SampleDesc.Count = 1;
                rd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
                s_d3d.device->lpVtbl->CreateCommittedResource(
                    s_d3d.device, &hp, D3D12_HEAP_FLAG_NONE, &rd,
                    D3D12_RESOURCE_STATE_COPY_DEST, NULL,
                    &IID_ID3D12Resource, (void**)&s_rtsave_buf);
            }
            if (!s_rtsave_buf) fprintf(stderr, "[RTT_SAVERT] readback buffer alloc FAILED\n");
            if (s_rtsave_buf) {
                off_rt_transition(rt, D3D12_RESOURCE_STATE_COPY_SOURCE);
                D3D12_TEXTURE_COPY_LOCATION cdst = {0}, csrc = {0};
                cdst.pResource = s_rtsave_buf;
                cdst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
                cdst.PlacedFootprint.Footprint.Format   = (DXGI_FORMAT)r->dxgi;
                cdst.PlacedFootprint.Footprint.Width    = r->w;
                cdst.PlacedFootprint.Footprint.Height   = r->h;
                cdst.PlacedFootprint.Footprint.Depth    = 1;
                cdst.PlacedFootprint.Footprint.RowPitch = pitch;
                csrc.pResource = r->res;
                csrc.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
                s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &cdst, 0, 0, 0, &csrc, NULL);
                off_rt_transition(rt, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE);
                s_rtsave_state = 1;
                s_rtsave_w = r->w; s_rtsave_h = r->h;
                s_rtsave_pitch = pitch; s_rtsave_dxgi = r->dxgi;
                fprintf(stderr, "[RTT_SAVERT] copy queued: rt=%d %ux%u pitch=%u\n",
                        rt, r->w, r->h, pitch);
                _done = 1;
            }
        }
      } }

    /* CELLMARK_DUMP_MINDRAWS=<N>: only consider frames carrying at least N draw
     * records. Most render_frame calls come from the guest flip with a batch the
     * clear boundary already drained, so they present an empty backbuffer -- and
     * sampling those wastes every dump on a black image while the frames that do
     * hold the scene go uncaptured. */
    { static int mind = -1;
      if (mind < 0) { const char* e = getenv("CELLMARK_DUMP_MINDRAWS");
                      mind = e ? atoi(e) : 0; }
      /* draw_count is already reset by here; s_dbg_last_draws holds the
       * count this frame actually rendered. */
      if (mind > 0 && s_dbg_last_draws < (u32)mind) goto skip_dump_consider; }
    if (s_d3d.dump_skip_left > 0 && s_d3d.dump_frames_left > 0) s_d3d.dump_skip_left--;
skip_dump_consider: ;
    guest_fb_present(fi);
    scanout_auto_present(fi);
    composite_present(fi);
    int dumping = (s_d3d.dump_frames_left > 0 && s_d3d.readback_buf
                   && s_d3d.dump_skip_left == 0);
    { static int mind2 = -1;
      if (mind2 < 0) { const char* e = getenv("CELLMARK_DUMP_MINDRAWS");
                       mind2 = e ? atoi(e) : 0; }
      if (mind2 > 0 && s_dbg_last_draws < (u32)mind2) dumping = 0; }
    /* CELLMARK_DUMP_EVERY=N: after each dump, skip N-1 frames -- samples the whole
     * run instead of one contiguous window, so a short burst of real content
     * can't fall between the dumped frames. */
    if (dumping) {
        static int s_every = -1;
        if (s_every < 0) { const char* e = getenv("CELLMARK_DUMP_EVERY");
                           s_every = e ? atoi(e) : 0; }
        if (s_every > 1) s_d3d.dump_skip_left = s_every - 1;
        rdoc_request();
    }
    if (dumping) {
        /* RT -> COPY_SOURCE, copy into the readback buffer, then -> PRESENT. */
        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &barrier);

        D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
        dst.pResource = s_d3d.readback_buf;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        dst.PlacedFootprint.Offset = 0;
        dst.PlacedFootprint.Footprint.Format   = DXGI_FORMAT_R8G8B8A8_UNORM;
        dst.PlacedFootprint.Footprint.Width    = s_d3d.width;
        dst.PlacedFootprint.Footprint.Height   = s_d3d.height;
        dst.PlacedFootprint.Footprint.Depth    = 1;
        dst.PlacedFootprint.Footprint.RowPitch = s_d3d.readback_pitch;
        src.pResource = s_d3d.render_targets[fi];
        src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        src.SubresourceIndex = 0;
        s_d3d.cmd_list->lpVtbl->CopyTextureRegion(s_d3d.cmd_list, &dst, 0, 0, 0, &src, NULL);

        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
        barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_PRESENT;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &barrier);
    } else {
        /* End-of-frame fallback snapshot: used when the frame never contained a
         * reduced-viewport pass to capture mid-frame. */
        screen_copy_capture(fi);
        /* Transition render target to PRESENT state */
        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        s_d3d.cmd_list->lpVtbl->ResourceBarrier(s_d3d.cmd_list, 1, &barrier);
    }

    /* Close and execute */
    gt_end();   /* [sf-gputime] */
    s_d3d.cmd_list->lpVtbl->Close(s_d3d.cmd_list);
    ID3D12CommandList* cmd_lists[] = {(ID3D12CommandList*)s_d3d.cmd_list};
    s_d3d.cmd_queue->lpVtbl->ExecuteCommandLists(s_d3d.cmd_queue, 1, cmd_lists);
    gt_submitted();   /* [sf-gputime] */

    /* D3D12_IQ=1: drain the debug layer's message queue after submitting the
     * frame. The legacy (is_vp=0) DrawInstanced path silently produced ZERO
     * pixels in flOw's render injection while ClearRenderTargetView worked, and
     * every input (verts, offsets, layout, MVP, PSO, root sig, depth, cull) was
     * verified correct -- so the only remaining explanation is a validation
     * error the debug layer is swallowing. Off unless the env var is set. */
    { static int _iq = -1;
      if (_iq < 0) { const char* e = getenv("D3D12_IQ"); _iq = e ? 1 : 0; }
      if (_iq && s_d3d.device) {
        ID3D12InfoQueue* iq = NULL;
        if (SUCCEEDED(s_d3d.device->lpVtbl->QueryInterface(
                s_d3d.device, &IID_ID3D12InfoQueue, (void**)&iq)) && iq) {
            UINT64 n = iq->lpVtbl->GetNumStoredMessages(iq);
            static int _printed = 0;
            for (UINT64 mi = 0; mi < n && _printed < 80; mi++) {
                SIZE_T len = 0;
                iq->lpVtbl->GetMessage(iq, mi, NULL, &len);
                D3D12_MESSAGE* m = (D3D12_MESSAGE*)malloc(len);
                if (m && SUCCEEDED(iq->lpVtbl->GetMessage(iq, mi, m, &len))) {
                    fprintf(stderr, "[D3D12-IQ][sev=%d id=%d] %s\n",
                            (int)m->Severity, (int)m->ID, m->pDescription);
                    _printed++;
                }
                free(m);
            }
            if (n) iq->lpVtbl->ClearStoredMessages(iq);
            iq->lpVtbl->Release(iq);
            fflush(stderr);
        }
      } }

    if (s_sc_dump_pending) {
        s_sc_dump_pending = 0;
        wait_for_gpu();
        s_dump_name = "screencopy";
        dump_backbuffer_bmp();
        s_dump_name = NULL;
    }
    if (dumping) {
        wait_for_gpu();            /* ensure the copy finished before mapping */
        dump_backbuffer_bmp();
        s_d3d.dump_frames_left--;
    }

    if (s_rtsave_state) {
        fprintf(stderr, "[RTT_SAVERT] writing rt_save.bmp %ux%u\n", s_rtsave_w, s_rtsave_h);
        if (!dumping) { double _g = perf_on() ? perf_now() : 0.0;
                        wait_for_gpu();
                        if (perf_on()) s_perf_gpu += perf_now() - _g; }
        void* mp = NULL; D3D12_RANGE rr = {0, (SIZE_T)s_rtsave_pitch * s_rtsave_h};
        if (SUCCEEDED(s_rtsave_buf->lpVtbl->Map(s_rtsave_buf, 0, &rr, &mp)) && mp) {
            FILE* f = fopen("rt_save.bmp", "wb");
            if (f) {
                u32 w = s_rtsave_w, h = s_rtsave_h;
                u32 rowb = (w * 3 + 3) & ~3u;
                u32 datasz = rowb * h;
                u8 hdr[54] = {0};
                hdr[0]='B'; hdr[1]='M';
                *(u32*)(hdr+2) = 54 + datasz; *(u32*)(hdr+10) = 54;
                *(u32*)(hdr+14) = 40; *(int*)(hdr+18) = (int)w; *(int*)(hdr+22) = (int)h;
                *(u16*)(hdr+26) = 1; *(u16*)(hdr+28) = 24; *(u32*)(hdr+34) = datasz;
                fwrite(hdr, 1, 54, f);
                u8* line = (u8*)malloc(rowb);
                for (int y = (int)h - 1; y >= 0; y--) {
                    const u8* srow = (const u8*)mp + (u64)y * s_rtsave_pitch;
                    memset(line, 0, rowb);
                    for (u32 x = 0; x < w; x++) {
                        float rv, gv, bv;
                        if (s_rtsave_dxgi == DXGI_FORMAT_R16G16B16A16_FLOAT) {
                            const u16* hp16 = (const u16*)(srow + (u64)x * 8);
                            /* crude half->float: sign|exp|mant */
                            float v[3];
                            for (int c2 = 0; c2 < 3; c2++) {
                                u16 hv = hp16[c2];
                                u32 sign = (hv >> 15) & 1, exp = (hv >> 10) & 0x1F, man = hv & 0x3FF;
                                float fv;
                                if (exp == 0) fv = (float)man / 16777216.0f;
                                else { u32 fb = (sign << 31) | ((exp - 15 + 127) << 23) | (man << 13);
                                       memcpy(&fv, &fb, 4); }
                                v[c2] = fv;
                            }
                            rv = v[0]; gv = v[1]; bv = v[2];
                        } else if (s_rtsave_dxgi == DXGI_FORMAT_R32G32B32A32_FLOAT) {
                            const float* fp32 = (const float*)(srow + (u64)x * 16);
                            rv = fp32[0]; gv = fp32[1]; bv = fp32[2];
                        } else {
                            const u8* p8 = srow + (u64)x * 4;
                            rv = p8[0] / 255.0f; gv = p8[1] / 255.0f; bv = p8[2] / 255.0f;
                        }
                        /* RTT_SAVEA=1: show the alpha lane in RED (gates
                         * like wave's mask.w live there). */
                        if (getenv("RTT_SAVEA")) {
                            float av;
                            if (s_rtsave_dxgi == DXGI_FORMAT_R16G16B16A16_FLOAT) {
                                const u16* hp16 = (const u16*)(srow + (u64)x * 8);
                                u16 hv = hp16[3];
                                u32 sign = (hv >> 15) & 1, exp = (hv >> 10) & 0x1F, man = hv & 0x3FF;
                                if (exp == 0) av = (float)man / 16777216.0f;
                                else { u32 fb = (sign << 31) | ((exp - 15 + 127) << 23) | (man << 13);
                                       memcpy(&av, &fb, 4); }
                            } else if (s_rtsave_dxgi == DXGI_FORMAT_R32G32B32A32_FLOAT) {
                                av = ((const float*)(srow + (u64)x * 16))[3];
                            } else {
                                av = (srow + (u64)x * 4)[3] / 255.0f;
                            }
                            rv = av;
                        }
                        /* |v| tonemap so signed heights are visible */
                        float ar = rv < 0 ? -rv : rv, ag = gv < 0 ? -gv : gv, ab = bv < 0 ? -bv : bv;
                        if (ar > 1) ar = 1; if (ag > 1) ag = 1; if (ab > 1) ab = 1;
                        line[x*3+0] = (u8)(ab * 255.0f);
                        line[x*3+1] = (u8)(ag * 255.0f);
                        line[x*3+2] = (u8)(ar * 255.0f);
                    }
                    fwrite(line, 1, rowb, f);
                }
                free(line);
                fclose(f);
                printf("[D3D12] wrote rt_save.bmp (%ux%u dxgi=%u)\n", w, h, s_rtsave_dxgi);
            }
            s_rtsave_buf->lpVtbl->Unmap(s_rtsave_buf, 0, NULL);
        }
        s_rtsave_state = 0;
    }

    /* rsxcap: snapshot whole frames (backbuffer + every offscreen RT + a draw
     * manifest) at RSX_CAP=start[:count[:stride]] frame_counts. Runs before the
     * present transition would matter -- the backbuffer is in PRESENT here and
     * is restored to PRESENT after each readback. */
    { const char* cap = env_str("RSX_CAP", &s_env_rsx_cap);
      if (cap) {
        static int s_cap_parsed = 0;
        static u32 s_cap_start = 0, s_cap_count = 1, s_cap_stride = 1, s_cap_done = 0;
        if (!s_cap_parsed) {
            s_cap_parsed = 1;
            u32 a = 0, b = 1, c = 1;
            int n = sscanf(cap, "%u:%u:%u", &a, &b, &c);
            s_cap_start  = (n >= 1 && a) ? a : 200;
            s_cap_count  = (n >= 2 && b) ? b : 1;
            s_cap_stride = (n >= 3 && c) ? c : 1;
        }
        if (s_cap_done < s_cap_count) {
            /* [saud-capbatch] a frame can be several batches (mid-frame buffer flushes); once a frame is chosen,
             * write every batch of it and count the capture done only after its last (non-flush) batch. */
            static int s_capb_open = 0;
            u32 target = s_cap_start + s_cap_done * s_cap_stride;
            if (s_capb_open || (s_d3d.frame_count >= target && s_dbg_last_draws > 0)) {
                if (!s_capb_open) { s_capb_open = 1; s_capb_batch = 0; }
                s_capb_flush = s_sf_flushing;
                rsx_capture_frame(fi, s_dbg_last_draws, s_cap_done);
                s_capb_batch++;
                if (!s_sf_flushing) { s_capb_open = 0; s_cap_done++; }
            }
        }
      } }

    /* Present, on the vblank unless D3D12_VSYNC=0: that one is for measuring a
     * title past the display's rate. Skipped for an offscreen-only batch. */
    s_pace_batches++;                                   /* [sf-pace1801] log-only */
    if (s_sf_flushing) s_pace_flush_batches++;
    else if (!s_present_this_frame) s_pace_nopresent_batches++;
    if (s_present_this_frame) {
        t123_shot_capture(fi);            /* [saud-t123-shot] F12, the game image before any overlay */
        t127_game_tick();                 /* [saud-t127] real game frames per second */
        if (s_hd.on && s_t127_fg_target > 0) t127_fg_push(fi);   /* [saud-t127] the finished game frame -> frame-generation history */
        AcquireSRWLockExclusive(&s_t127_pres_lock);
        if (!s_t127_fg_owner) {           /* [saud-t127] frame generation off: the render thread presents, as before */
        if (s_hd.on) t127_hdr_poll();
        const u32 dfi = s_hd.on ? t126_present_prepare(fi) : fi;   /* [saud-t126] live swap-chain resize at a safe point */
        if (s_hd.on) hidpi_upscale(fi, dfi);   /* [sf-hidpi 1794] game buffer -> swap-chain buffer */
        t123_menu_present(dfi);           /* [saud-t123-menu] F10 panel over the finished image */
        t126_hud_present(dfi);            /* [saud-t126-hud] FPS counter, top-left */
        t127_hdr_encode(dfi);             /* [saud-t127] HDR10: compose buffer -> swap chain (no-op in SDR) */
        /* [sf-pace1801] FPS_CAP: hold this present to the even grid if it came early. */
        { const double per = pace_cap_period_us();
          if (per > 0.0) {
              double now = perf_now() * 1000000.0;
              if (s_pace_cap_grid > 0.0) {
                  double target = s_pace_cap_grid + per;
                  if (now < target && target - now <= per) {
                      pace_be_sleep_us(target - now);
                      s_pace_cap_waits++; s_pace_cap_wait_s += (target - now) / 1000000.0;
                      s_pace_cap_grid = target;
                  } else {
                      s_pace_cap_grid = (now - target < per * 0.5) ? target : now;   /* keep the grid when barely late */
                  }
              } else s_pace_cap_grid = now;
          } }
        { double _p0 = perf_now();
        if (!d3d12_vsync_off())
            s_d3d.swap_chain->lpVtbl->Present(s_d3d.swap_chain, 1, 0);
        else
            s_d3d.swap_chain->lpVtbl->Present(s_d3d.swap_chain, 0,
                                              s_d3d.tearing ? DXGI_PRESENT_ALLOW_TEARING : 0);
          double _p1 = perf_now();
          s_pace_present_s += _p1 - _p0;
          /* [sf-pace1801] LOG-ONLY present-to-present histogram. */
          if (s_pace_last_present > 0.0) {
              double iv = (_p1 - s_pace_last_present) * 1000.0;
              int k = iv < 12 ? 0 : iv < 20 ? 1 : iv < 28 ? 2 : iv < 36 ? 3 : iv < 50 ? 4 : iv < 100 ? 5 : iv < 250 ? 6 : 7;
              s_pace_hist[k]++; s_pace_n++; s_pace_sum_iv += iv;
              if (iv > 33.4) s_pace_over33++;
              if (iv > s_pace_max_iv) s_pace_max_iv = iv;
          } else s_pace_win_t0 = _p1;
          s_pace_last_present = _p1;
          ft_present_row(_p1, _p1 - _p0);   /* [sf-ft1810] one row per real present */
          if (s_pace_n >= 300) {
              static int logoff = -1; if (logoff < 0) logoff = getenv("PACE_LOG_OFF") ? 1 : 0;
              double dt = _p1 - s_pace_win_t0;
              if (!logoff)
                  fprintf(stderr, "[sf-pace1801] presents=%llu in %.2fs = %.2f game fps | interval ms <12:%llu 12-20:%llu 20-28:%llu 28-36:%llu 36-50:%llu 50-100:%llu 100-250:%llu >=250:%llu | over33=%llu avg=%.2f max=%.1f"
                                  " | batches=%llu flush=%llu nopresent=%llu | fence_wait=%.1fms/frame present_call=%.1fms/frame cap_waits=%llu (%.1fms total)%c",
                          s_pace_n, dt, dt > 0 ? s_pace_n / dt : 0.0,
                          s_pace_hist[0], s_pace_hist[1], s_pace_hist[2], s_pace_hist[3], s_pace_hist[4], s_pace_hist[5], s_pace_hist[6], s_pace_hist[7],
                          s_pace_over33, s_pace_sum_iv / (double)s_pace_n, s_pace_max_iv,
                          s_pace_batches, s_pace_flush_batches, s_pace_nopresent_batches,
                          s_pace_fence_wait_s * 1000.0 / (double)s_pace_n, s_pace_present_s * 1000.0 / (double)s_pace_n,
                          s_pace_cap_waits, s_pace_cap_wait_s * 1000.0, 10);
              if (!logoff)   /* [sf-ring1802] log-only */
                  fprintf(stderr, "[sf-ring1802] mode=%s flush_batches_not_waited=%llu legacy_vb_waits=%llu (%.1fms total) legacy_vb_already_free=%llu%c",
                          s_ring_old > 0 ? "OLD" : "ring", s_ring_skipped, s_ring_legacy_waits,
                          s_ring_legacy_wait_s * 1000.0, s_ring_legacy_free, 10);
              s_ring_skipped = s_ring_legacy_waits = s_ring_legacy_free = 0; s_ring_legacy_wait_s = 0.0;
              memset(s_pace_hist, 0, sizeof s_pace_hist);
              s_pace_n = s_pace_over33 = s_pace_batches = s_pace_flush_batches = s_pace_nopresent_batches = s_pace_cap_waits = 0;
              s_pace_fence_wait_s = s_pace_present_s = s_pace_cap_wait_s = 0.0;
              s_pace_max_iv = s_pace_sum_iv = 0.0; s_pace_win_t0 = _p1;
          } }
        }   /* [saud-t127] end of the render-thread present */
        ReleaseSRWLockExclusive(&s_t127_pres_lock);
    }
    rdoc_frame_end();

    move_to_next_frame();

    /* [sf-fix1795] a flush batch is part of the same guest frame: it neither presents nor
     * counts as a frame (fps, per-frame pool eviction protection keyed on frame_count). */
    if (!s_sf_flushing) s_d3d.frame_count++;

    /* RPCS3-style titlebar stats, refreshed once a second: presented FPS,
     * draw count of the last frame, and the backbuffer size. */
    {
        static ULONGLONG s_tt0 = 0;
        static u64 s_tframes = 0;
        static u64 s_tbatches = 0;
        static int s_told = -1;   /* [sf-pace1801] FPS_TITLE_OLD=1: count every batch as before */
        if (s_told < 0) s_told = getenv("FPS_TITLE_OLD") ? 1 : 0;
        s_tbatches++;
        if (s_told || (s_present_this_frame && !s_sf_flushing)) s_tframes++;
        ULONGLONG tnow = GetTickCount64();
        if (s_tt0 == 0) s_tt0 = tnow;
        if (tnow - s_tt0 >= 1000 && s_d3d.hwnd) {
            extern char g_rsx_title_base[128];
            char tb[256];
            if (s_told)
                snprintf(tb, sizeof(tb), "%s | FPS: %.2f | draws: %u | %ux%u",
                         g_rsx_title_base,
                         s_tframes * 1000.0 / (double)(tnow - s_tt0),
                         s_dbg_last_draws, s_d3d.width, s_d3d.height);
            else   /* [sf-pace1801] FPS = frames the game actually showed; batches = GPU submits incl. VB flushes */
                snprintf(tb, sizeof(tb), "%s | FPS: %.2f | batches: %.0f | draws: %u | %ux%u",
                         g_rsx_title_base,
                         s_tframes * 1000.0 / (double)(tnow - s_tt0),
                         s_tbatches * 1000.0 / (double)(tnow - s_tt0),
                         s_dbg_last_draws, s_d3d.width, s_d3d.height);
            SetWindowTextA(s_d3d.hwnd, tb);
            s_tframes = 0; s_tbatches = 0;
            s_tt0 = tnow;
        }
    }
}

/* ---------------------------------------------------------------------------
 * RSX backend callbacks
 * -----------------------------------------------------------------------*/

static int d3d12_init(void* ud, u32 width, u32 height)
{
    (void)ud;
    printf("[D3D12] Backend init(%ux%u)\n", width, height);
    return 0;
}

static void d3d12_shutdown(void* ud)
{
    (void)ud;
    printf("[D3D12] Backend shutdown\n");
}

static void d3d12_begin_frame(void* ud)
{
    (void)ud;
}

/* Diagnosis-only draw bisection (T-13). Draws are numbered per presented frame
 * in the order the guest issues them (each draw_arrays / draw_indexed call).
 *   DRAW_RANGE=a-b   drop draws a..b of every frame (inclusive)
 *   DRAW_LIST=<sec>  once the process is <sec> seconds old, print one line per
 *                    draw for two whole frames (index, fp, vp slot, target, prim,
 *                    count, depth/cull/blend/zclip state) so a range found by
 *                    bisection maps to concrete draws. */
static u32 s_sf_fdraw = 0;      /* draw index within the current frame */
static int s_sf_force_attr = 0; /* DRAW_ATTRS: dump this draw's attributes in vp_attrs_dbg */
/* ---- FACES_CTL=<file>: live diagnostic control (Salem, faces work 2026-11-26).
 * Diagnostic only: nothing happens unless the env var is set. The file is read
 * every 10 frames and then emptied (same handshake as PAD_FILE). Commands, one
 * per line:
 *   skip a-b[,c-d...]  skip those draw indices (diagnostic bisect; never a fix)
 *   skip none          clear the skip list
 *   list               list every draw of the next frame ([FCL] lines, stderr)
 *   deep a-b           with list: also dump attributes, 4 fetched vertices,
 *                      the VP HLSL and the non-zero VP constants of those draws */
extern int rsx_vp_decompile(const uint8_t*, u32, char*, u32);
static int  s_fc_on = -1;
static char s_fc_path[512];
static long s_fc_rr[16][2];
static int  s_fc_nr = 0, s_fc_list_pending = 0, s_fc_listing = 0;
static long s_fc_da = -1, s_fc_db = -1;
static unsigned s_fc_frames = 0, s_fc_listed_frame = 0;

static void faces_ctl_parse_ranges(const char* e)
{
    s_fc_nr = 0;
    while (e && *e && s_fc_nr < 16) {
        while (*e == ' ' || *e == ',') e++;
        char* q; long a = strtol(e, &q, 0); long b = a;
        if (q == e) break;
        if (*q == '-') b = strtol(q + 1, &q, 0);
        s_fc_rr[s_fc_nr][0] = a; s_fc_rr[s_fc_nr][1] = b; s_fc_nr++;
        e = q;
    }
}

static void faces_ctl_frame(void)
{
    if (s_fc_on < 0) {
        const char* e = getenv("FACES_CTL");
        s_fc_on = (e && *e) ? 1 : 0;
        if (s_fc_on) { strncpy(s_fc_path, e, sizeof s_fc_path - 1); s_fc_path[sizeof s_fc_path - 1] = 0;
                       fprintf(stderr, "[FCL] control file %s%c", s_fc_path, 10); }
    }
    if (!s_fc_on) return;
    s_fc_frames++;
    if (s_fc_listing) { s_fc_listing = 0; fprintf(stderr, "[FCL] ---- end of listed frame %u%c", s_fc_listed_frame, 10); fflush(stderr); }
    if (s_fc_list_pending) { s_fc_list_pending = 0; s_fc_listing = 1; s_fc_listed_frame = s_fc_frames;
                             fprintf(stderr, "[FCL] ---- listing frame %u%c", s_fc_frames, 10); }
    if (s_fc_frames % 10) return;
    FILE* f = fopen(s_fc_path, "rb");
    if (!f) return;
    char line[256]; int any = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "skip none", 9)) { s_fc_nr = 0; any = 1; fprintf(stderr, "[FCL] skip cleared%c", 10); }
        else if (!strncmp(line, "skip ", 5)) { faces_ctl_parse_ranges(line + 5); any = 1;
            fprintf(stderr, "[FCL] skip %d range(s):", s_fc_nr);
            for (int i = 0; i < s_fc_nr; i++) fprintf(stderr, " %ld-%ld", s_fc_rr[i][0], s_fc_rr[i][1]);
            fprintf(stderr, "%c", 10); }
        else if (!strncmp(line, "list", 4)) { s_fc_list_pending = 1; any = 1; }
        else if (!strncmp(line, "deep ", 5)) { char* q; s_fc_da = strtol(line + 5, &q, 0); s_fc_db = s_fc_da;
            if (*q == '-') s_fc_db = strtol(q + 1, 0, 0); s_fc_list_pending = 1; any = 1; }
    }
    fclose(f);
    if (any) { FILE* w = fopen(s_fc_path, "wb"); if (w) fclose(w); fflush(stderr); }
}

static void faces_ctl_deep(const rsx_state* st, u32 idx)
{
    fprintf(stderr, "[FCD] #%u divider_op=0x%08X%c", idx, st->frequency_divider_op, 10);
    for (int i = 0; i < 16; i++) {
        const rsx_vertex_attrib* a = &st->vertex_attribs[i];
        if (!a->enabled) continue;
        fprintf(stderr, "[FCD] #%u a%d fmt=0x%08X off=0x%08X stride=%u size=%u type=%u freq=%u :", idx, i,
                a->format, a->offset, a->stride, a->size, a->type, a->frequency);
        for (u32 v = 0; v < 4; v++) {
            float o[4] = {0, 0, 0, 0};
            rsx_fetch_attrib(st, i, v, o);
            fprintf(stderr, " (%g %g %g %g)", o[0], o[1], o[2], o[3]);
        }
        fprintf(stderr, "%c", 10);
    }
    u32 vstart = st->transform_program_start * 16u;
    if (vstart >= st->vp_ucode_bytes) vstart = 0;
    const u8* vuc = st->vp_ucode + vstart;
    u32 vlen = st->vp_ucode_bytes - vstart;
    { extern u32 rsx_vp_program_size_instrs(const u8*, u32);
      const u32 ins = rsx_vp_program_size_instrs(vuc, vlen); if (ins) vlen = ins * 16u; }
    const u32 h = vp_hash_ucode(vuc, vlen);
    const u32 bb = vp_branch_key_bits(st, vuc, vlen);
    char fn[64];
    if (bb) snprintf(fn, sizeof fn, "faces_vp_%08X_b%X.hlsl", h, bb);
    else    snprintf(fn, sizeof fn, "faces_vp_%08X.hlsl", h);
    FILE* t = fopen(fn, "rb");
    if (t) fclose(t);
    else {
        static char hl[262144];
        { extern void rsx_vp_set_branch_bits(u32); rsx_vp_set_branch_bits(bb); }
        const int ni = rsx_vp_decompile(vuc, vlen, hl, sizeof hl);
        { extern void rsx_vp_set_branch_bits(u32); rsx_vp_set_branch_bits(0); }
        FILE* f = fopen(fn, "w");
        if (f) {
            fprintf(f, "/* vp hash 0x%08X start %u, %d instrs, branch bits 0x%08X (0x1FF8 = 0x%08X), raw ucode:\n",
                    h, st->transform_program_start, ni, bb, st->transform_branch_bits);
            for (u32 k = 0; k + 16 <= vlen; k += 16) {
                fprintf(f, "  %3u:", k / 16);
                for (u32 j = 0; j < 16; j++) fprintf(f, " %02X", vuc[k + j]);
                fprintf(f, "\n");
            }
            fprintf(f, "*/\n%s\n", ni > 0 ? hl : "/* decompile failed */");
            fclose(f);
        }
    }
    snprintf(fn, sizeof fn, "faces_c_f%u_d%u.txt", s_fc_listed_frame, idx);
    FILE* f = fopen(fn, "w");
    if (f) {
        fprintf(f, "# draw %u vp 0x%08X fp 0x%08X: non-zero vertex constants\n", idx, h, st->shader_program);
        for (int r = 0; r < RSX_MAX_VERTEX_CONSTANTS; r++) {
            const float* c = st->vertex_constants[r];
            if (c[0] == 0.0f && c[1] == 0.0f && c[2] == 0.0f && c[3] == 0.0f) continue;
            fprintf(f, "c%d %.7g %.7g %.7g %.7g\n", r, c[0], c[1], c[2], c[3]);
        }
        fclose(f);
    }
    fprintf(stderr, "[FCD] #%u vp=0x%08X files %s, faces_vp_%08X.hlsl%c", idx, h, fn, h, 10);
}

/* Returns 0 when the draw is to be skipped. */
static int faces_ctl_draw(u32 idx, u32 primitive, u32 count, int indexed)
{
    if (s_fc_on <= 0) return 1;
    const rsx_state* st = s_d3d.current_rsx_state;
    if (s_fc_listing && st) {
        u32 vstart = st->transform_program_start * 16u;
        if (vstart >= st->vp_ucode_bytes) vstart = 0;
        u32 vlen = st->vp_ucode_bytes - vstart;
        { extern u32 rsx_vp_program_size_instrs(const u8*, u32);
          const u32 ins = rsx_vp_program_size_instrs(st->vp_ucode + vstart, vlen); if (ins) vlen = ins * 16u; }
        const u32 h = vp_hash_ucode(st->vp_ucode + vstart, vlen);
        u32 amask = 0;
        for (int i = 0; i < 16; i++) if (st->vertex_attribs[i].enabled) amask |= 1u << i;
        fprintf(stderr, "[FCL] #%u %s prim=%u n=%u fp=0x%08X vp=0x%08X/%u rt=0x%08X z=0x%08X dt=%d df=0x%X dm=%d cull=%d bl=%d at=%d am=0x%04X",
                idx, indexed ? "IDX" : "ARR", primitive, count, st->shader_program, h, st->transform_program_start,
                st->surface_color_offset[0], st->surface_zeta_offset, st->depth_test_enable, st->depth_func,
                st->depth_mask, st->cull_face_enable, st->blend_enable, st->alpha_test_enable, amask);
        for (int u = 0; u < 8; u++) {
            const rsx_texture_state* t = &st->textures[u];
            if (!(t->control0 & 0x80000000u)) continue;
            fprintf(stderr, " t%d=%08X/f%02X/%ux%u/r%08X", u, t->offset, (t->format >> 8) & 0xFF,
                    (t->image_rect >> 16) & 0xFFFF, t->image_rect & 0xFFFF, t->control1);
        }
        fprintf(stderr, "%c", 10);
        if (s_fc_da >= 0 && (long)idx >= s_fc_da && (long)idx <= s_fc_db) faces_ctl_deep(st, idx);
    }
    for (int i = 0; i < s_fc_nr; i++) if ((long)idx >= s_fc_rr[i][0] && (long)idx <= s_fc_rr[i][1]) return 0;
    return 1;
}
/* ---- end FACES_CTL */
static void sf_draw_gate_frame(void);
static int s_sf_list_frames = 0; /* frames left to list (-1 = not started) */
/* ---- [sf-1810scoped] EXPERIMENT, default OFF (SF_ATTR1_SCOPED=1 enables).
 * Rigid shadow casters are drawn with the skinning vertex program: attribute 1 (blend weight) and attribute 7 (bone ids)
 * are disabled, c467.x == 0 selects the constant bone ids c466 = (0,3,6,9), and the program blends
 * v1.x * M[c466.x] + (1 - v1.x) * M[c466.y]. The port feeds a disabled attribute the reset value (0,0,0,1), i.e. weight 0
 * for the model matrix, so the caster lands outside the light volume. This rule feeds weight x = 1 ONLY when ALL hold:
 *   attribute 1 and 7 arrays are disabled, c467.x == 0, c466.y != 0, and the bound vertex program really reads
 *   v[1], v[7], c466 and c467 (decided once per program from its decompiled text).  Every other draw is untouched. */
static unsigned s_sf1810_serial;
static int sf1810_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_ATTR1_SCOPED"); v = (e && *e && *e != '0') ? 1 : 0;
                 if (v) fprintf(stderr, "[sf1810] SF_ATTR1_SCOPED=1: scoped attribute-1 weight rule active%c", 10); }
    return v;
}
static int sf1810_vp_skin(const rsx_state* st)
{
    extern int rsx_vp_decompile(const uint8_t*, u32, char*, u32);
    extern u32 rsx_vp_program_size_instrs(const u8*, u32);
    extern void rsx_vp_set_branch_bits(u32);
    static struct { u32 h; int f; } tab[256]; static int n;
    if (!st || st->vp_ucode_bytes < 16) return 0;
    u32 vstart = st->transform_program_start * 16u;
    if (vstart >= st->vp_ucode_bytes) vstart = 0;
    const u8* vuc = st->vp_ucode + vstart;
    u32 vlen = st->vp_ucode_bytes - vstart;
    { const u32 ins = rsx_vp_program_size_instrs(vuc, vlen); if (ins) vlen = ins * 16u; }
    u32 h = vp_hash_ucode(vuc, vlen);
    const u32 bb = vp_branch_key_bits(st, vuc, vlen);
    h ^= bb * 2654435761u; if (!h) h = 1u;
    for (int i = 0; i < n; i++) if (tab[i].h == h) return tab[i].f;
    static char buf[262144];
    rsx_vp_set_branch_bits(bb);
    const int ni = rsx_vp_decompile(vuc, vlen, buf, sizeof buf);
    rsx_vp_set_branch_bits(0);
    int f = 0;
    if (ni > 0) f = strstr(buf, "(v[1])") && strstr(buf, "(v[7])") && strstr(buf, "vp_c[466]") && strstr(buf, "vp_c[467]");
    if (n < 256) { tab[n].h = h; tab[n].f = f; n++; }
    fprintf(stderr, "[sf1810] vp 0x%08X bits 0x%X: skinning-with-fallback=%d%c", h, bb, f, 10);
    return f;
}
static int sf1810_apply(const rsx_state* st)
{
    if (!sf1810_on() || !st) return 0;
    if (st->vertex_attribs[1].enabled || st->vertex_attribs[7].enabled) return 0;
    if (st->vertex_constants[467][0] != 0.0f || st->vertex_constants[466][1] == 0.0f) return 0;
    static unsigned memo_serial = ~0u; static int memo;
    if (memo_serial != s_sf1810_serial) {
        memo_serial = s_sf1810_serial; memo = sf1810_vp_skin(st);
        static unsigned applied, seen;
        seen++; if (memo) applied++;
        if ((seen & 0x3FFF) == 1) fprintf(stderr, "[sf1810] candidate draws %u, rule applied %u%c", seen, applied, 10);
    }
    return memo;
}
static int s_sf1810_force;   /* [sf-1810scoped] per-draw decision, read in read_vp_vertex */
static int sf_draw_gate(u32 primitive, u32 count, int indexed)
{
    s_sf1810_serial++;
    s_sf1810_force = sf1810_apply(s_d3d.current_rsx_state);
    static int init = 0; static long rr[16][2]; static int nr = 0; static int list_at = -1;
    static long aa = -1, ab = -1;
    { extern unsigned cellGcm_flip_request_count(void); static unsigned last_fc = 0xFFFFFFFFu;
      unsigned fc = cellGcm_flip_request_count(); if (fc != last_fc) { last_fc = fc; sf_draw_gate_frame(); } }
    u32 idx = s_sf_fdraw++;
    { extern void rsx_census_draw(unsigned); rsx_census_draw(idx); }   /* RSX_CENSUS (log-only) */
    if (!init) { init = 1;
        /* DRAW_RANGE=a-b[,c-d...] (up to 16 ranges); DRAW_ATTRS=a-b dumps the
         * vertex attributes of those draws during the DRAW_LIST frames. */
        const char* e = getenv("DRAW_RANGE");
        while (e && *e && nr < 16) { char* q; long a = strtol(e, &q, 0); long b = a; if (q == e) break;
            if (*q == '-') b = strtol(q + 1, &q, 0); rr[nr][0] = a; rr[nr][1] = b; nr++; e = (*q == ',') ? q + 1 : q; if (!*e || q == e) break; }
        { const char* d = getenv("DRAW_ATTRS"); if (d) { char* q; aa = strtol(d, &q, 0); ab = aa; if (*q == '-') ab = strtol(q + 1, 0, 0); } }
        const char* l = getenv("DRAW_LIST"); list_at = l ? atoi(l) : -1; s_sf_list_frames = l ? -1 : 0; }
    if (list_at >= 0 && s_sf_list_frames > 0) {
        const rsx_state* st = s_d3d.current_rsx_state;
        if (st) printf("[DRAWLIST] #%u %s prim=%u n=%u fp=0x%08X vpstart=%u rt=0x%08X z=0x%08X(%d) vp=%ux%u+%u+%u clip=%.3f..%.3f dt=%d df=0x%X dm=%d cull=%d/0x%X ff=0x%X bl=%d at=%d cm=0x%X\n",
                       idx, indexed ? "IDX" : "ARR", primitive, count, st->shader_program, st->transform_program_start,
                       st->surface_color_offset[0], st->surface_zeta_offset, 0,
                       st->viewport_w, st->viewport_h, st->viewport_x, st->viewport_y, st->clip_min, st->clip_max,
                       st->depth_test_enable, st->depth_func, st->depth_mask, st->cull_face_enable, st->cull_face, st->front_face,
                       st->blend_enable, st->alpha_test_enable, st->color_mask);
    }
    s_sf_force_attr = (aa >= 0 && s_sf_list_frames > 0 && (long)idx >= aa && (long)idx <= ab) ? (int)idx + 1 : 0;
    if (!faces_ctl_draw(idx, primitive, count, indexed)) return 0;
    for (int i = 0; i < nr; i++) if ((long)idx >= rr[i][0] && (long)idx <= rr[i][1]) return 0;
    return 1;
}
static void sf_draw_gate_frame(void)
{
    sfpso_save(3000);   /* [sf-psolib] persist new pipelines at most every 3 s */
    sf_as_frame();      /* [sf-async] refill the per-frame wait budget */
    { extern void rsx_census_frame(void); rsx_census_frame(); }   /* RSX_CENSUS (log-only) */
    faces_ctl_frame();
    static int list_at = -2;
    if (list_at == -2) { const char* l = getenv("DRAW_LIST"); list_at = l ? atoi(l) : -1; }
    if (list_at >= 0) {
        if (s_sf_list_frames > 0) { printf("[DRAWLIST] ---- frame end, %u draws\n", s_sf_fdraw); s_sf_list_frames--; if (!s_sf_list_frames) s_sf_list_frames = -2; fflush(stdout); }
        else if (s_sf_list_frames == -1 && (int)(clock() / CLOCKS_PER_SEC) >= list_at) s_sf_list_frames = 2;
    }
    s_sf_fdraw = 0;
}

static void d3d12_end_frame(void* ud)
{
    (void)ud;
}

static u32 s_dbg_clears_since_present = 0;   /* CELLMARK_BLINKDBG */
static u32 s_clear_presents = 0;   /* presents issued at clear (frame boundary) */
static unsigned s_last_clear_boundary_flip = 0;
static unsigned s_last_clear_presented_flip = 0;

/* FRAME_BUDGET=1: how much geometry a guest frame actually asks for, versus
 * what the per-frame vertex buffer can hold. A frame that overflows is silently
 * truncated -- the tail of the scene never renders -- which reads as "the object
 * is missing" rather than "the batch is too small". */

static int blink_dbg(void)
{
    static int v = -1;
    if (v < 0) v = getenv("CELLMARK_BLINKDBG") ? 1 : 0;
    return v;
}

static void d3d12_present(void* ud, u32 buffer_id)
{
    (void)ud;
    s_d3d.present_buffer_id = buffer_id & 7u;

    if (blink_dbg())
        printf("[PRESENT] draws=%u clears_since_last=%u\n",
               s_d3d.draw_count, s_dbg_clears_since_present);
    s_dbg_clears_since_present = 0;

    /* An accumulated batch with draws but NONE targeting a display buffer is
     * offscreen pass work only (demosaic flips once per effect pass): showing
     * it would strobe the bare backbuffer clear. Keep accumulating -- the
     * composite draw that targets the display presents the whole chain, in
     * order, in one command list. Empty batches still present (boot/idle). */
    int flip_has_display = (s_d3d.draw_count == 0);
    for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++)
        if (!s_d3d.draws[_i].is_clear && s_d3d.draws[_i].rt_off == 0 && !s_d3d.draws[_i].no_color) {
            flip_has_display = 1;
            break;
        }
    if (s_sf_frame_disp) flip_has_display = 1;   /* [sf-fix1795] the composite ran in an earlier flushed batch */

    s_d3d12_stats.flips++;
    {
        const CellGcmDisplayInfo* di = cellGcmGetDisplayBufferByFlipIndex(buffer_id);
        s_d3d12_stats.last_display_offset = di ? di->offset : 0;
    }
    /* [sf-fix1795] log-only per-flip frame accounting: one [sf-frame] summary per 300 flips;
     * SF_FRAMELOG=<n> also prints the first n flips one line each. */
    {
        static long framelog = -1; static unsigned long long fl_n = 0;
        if (framelog < 0) { const char* e = getenv("SF_FRAMELOG"); framelog = e ? atol(e) : 0; }
        if (s_sf_flush_cur) {
            s_sf_flips_with_flush++;
            if (s_sf_flush_cur > s_sf_flush_maxpf) s_sf_flush_maxpf = s_sf_flush_cur;
        }
        if (framelog > 0 && fl_n < (unsigned long long)framelog) {
            fl_n++;
            fprintf(stderr, "[sf-frame] flip=%llu disp_off=0x%X draws=%u sfflush=%llu has_display=%d%c",
                    (unsigned long long)s_d3d12_stats.flips, s_d3d12_stats.last_display_offset,
                    s_d3d.draw_count, s_sf_flush_cur, flip_has_display, 10);
        }
        s_sf_flush_cur = 0;
        if ((s_d3d12_stats.flips % 300u) == 0) {
            fprintf(stderr, "[sf-frame] flips=%llu rendered=%llu disp_off=0x%X last_draws=%u pending_draws=%u"
                            " sfflush_total=%llu sfflush_last300=%llu flips_with_flush=%llu max_flush_per_flip=%llu"
                            " clears_skipped=%llu clears_by_guest_after_flush=%llu%c",
                    (unsigned long long)s_d3d12_stats.flips, (unsigned long long)s_d3d12_stats.flips_rendered,
                    s_d3d12_stats.last_display_offset, s_dbg_last_draws, s_d3d.draw_count,
                    s_sf_flush_total, s_sf_flush_win, s_sf_flips_with_flush, s_sf_flush_maxpf,
                    s_sf_clear_skipped, s_sf_clear_pending_used, 10);
            s_sf_flush_win = 0;
        }
    }
    if (s_d3d.initialized && flip_has_display) {
        s_d3d12_stats.flips_rendered++;
        render_frame();
    } else if (s_d3d.initialized) {
        s_d3d12_stats.flips_deferred++;
        for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++)
            if (!s_d3d.draws[_i].is_clear && s_d3d12_stats.last_display_offset &&
                s_d3d.draws[_i].rt_off == s_d3d12_stats.last_display_offset) {
                s_d3d12_stats.deferred_with_display_draw++;
                break;
            }
    }
    d3d12_print_stats();

    /* FPS tracking */
    ULONGLONG now = GetTickCount64();
    if (now - s_d3d.last_fps_time >= 1000) {
        static u64 s_last_fps_frame = 0;
        s_d3d.fps = (u32)(s_d3d.frame_count - s_last_fps_frame);
        s_last_fps_frame = s_d3d.frame_count;
        s_d3d.last_fps_time = now;
    }
}

static void d3d12_clear(void* ud, u32 flags, u32 color, float depth, u8 stencil)
{
    (void)ud;

    /* Convert RSX ARGB u32 to float[4] RGBA */
    float cc[4];
    cc[0] = ((color >> 16) & 0xFF) / 255.0f; /* R */
    cc[1] = ((color >> 8) & 0xFF) / 255.0f;  /* G */
    cc[2] = (color & 0xFF) / 255.0f;          /* B */
    cc[3] = ((color >> 24) & 0xFF) / 255.0f;  /* A */
    /* CLEAR_RGB=r,g,b: override the guest clear colour. Black holes (geometry
     * that never rasterized) and black pixels a shader really wrote look
     * identical against a black clear; this separates them in one run. */
    { static int _cinit = 0; static float _co[3]; static int _con = 0;
      if (!_cinit) { _cinit = 1; const char* e = getenv("CLEAR_RGB");
          if (e && sscanf(e, "%f,%f,%f", &_co[0], &_co[1], &_co[2]) == 3) _con = 1; }
      if (_con) { cc[0] = _co[0]; cc[1] = _co[1]; cc[2] = _co[2]; } }

    u32 rt_w = 0, rt_h = 0, mrt[3] = {0, 0, 0};
    u32 rt = current_rt_off(&rt_w, &rt_h, mrt);

    /* An OFFSCREEN clear is just an ordered op in the current frame's pass
     * chain (demosaic clears each effect pass's surface) -- record it, don't
     * touch the frame boundary. So is a clear with no colour bits, wherever
     * it lands: God of War HD clears depth (mask 0x1/0x3) between compositing
     * its scene into the final surface and drawing the HUD over it, and
     * clearing colour there wiped the scene -- the menu came out black. It is
     * not a frame boundary either. */
    /* [sf] A clear while the colour target is NONE (a depth-only pass, e.g. Strikeforce's
     * 1024x1024 shadow map at colour offset 0) touches no colour surface: it is never a
     * display clear, so it must not be taken as a frame boundary. */
    const int sf_clr_depth_only = s_d3d.current_rsx_state && s_d3d.current_rsx_state->color_target == 0;
    if (rt != 0 || !(flags & 0xF0u) || sf_clr_depth_only) {
        if (s_d3d.draw_count < MAX_DRAWS) {
            D3D12DrawRecord* dr = &s_d3d.draws[s_d3d.draw_count++];
            memset(dr, 0, sizeof(*dr));
            dr->is_vp = 1; dr->is_clear = 1; dr->tex_slot = -1;
            dr->rt_off = rt; memcpy(dr->rt_mrt, mrt, sizeof(mrt));
            rec_zeta(dr);
            dr->rt_w = rt_w; dr->rt_h = rt_h;
            dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
            memcpy(dr->cc, cc, sizeof(cc));
            dr->clear_mask = flags;
            dr->clear_z = depth;
            dr->clear_s = stencil;
        }
        return;
    }

    memcpy(s_d3d.clear_color, cc, sizeof(cc));
    s_sf_disp_clear_pending = 1;   /* [sf-fix1795] applied by the next batch even if it continues a flushed frame */

    /* A DISPLAY clear marks the start of a new visible frame. If a completed
     * frame is still accumulated (the drain gulped across a frame boundary --
     * guaranteed at the FIFO ring wrap, where rest-of-frame-N + clear-N+1
     * arrive in one batch), PRESENT it now instead of discarding it. Only a
     * batch that actually contains DISPLAY draws is a completed frame: a
     * batch of offscreen pass work (render-to-texture) must keep accumulating
     * until its composite draw arrives, or the screen strobes intermediates. */
    int have_display_draws = 0;
    for (u32 i = 0; i < s_d3d.draw_count && i < MAX_DRAWS; i++)
        if (!s_d3d.draws[i].is_clear && s_d3d.draws[i].rt_off == 0 && !s_d3d.draws[i].no_color) {
            have_display_draws = 1;
            break;
        }
    if (s_sf_frame_disp) have_display_draws = 1;   /* [sf-fix1795] an earlier flushed batch drew the display */
    if (!have_display_draws)
        return;   /* keep accumulating the in-progress frame */

    /* A title that DOUBLE-BUFFERS the display (DeferredShading clears both
     * 0x0 and 0x440000 per frame, plus a HUD pass) issues several display
     * clears per real frame -- treating each as a boundary presented the
     * 1-2-draw intermediates, strobing black between the full 146-draw
     * frames. Anchor the boundary to the FLIP instead: only present once a
     * cellGcmSetFlip has landed since the last present. Titles that flip once
     * per frame (wave/cellmark/gcmcube) are unaffected -- their single
     * display clear still follows their single flip. Fall back to the old
     * clear-only heuristic for titles that never flip (fc stays 0). */
    static u32 s_frame_draws_max = 0;   /* running max frame size (typical full frame) */
    if (s_d3d.draw_count > s_frame_draws_max) s_frame_draws_max = s_d3d.draw_count;
    {
        extern unsigned cellGcm_flip_request_count(void);
        unsigned fc = cellGcm_flip_request_count();
        if (fc != 0) {
            if (fc == s_last_clear_boundary_flip)
                return;   /* no flip since last present -> not a real boundary */
            /* A double-buffered title issues several display clears per flip
             * (DeferredShading: clear back-buffer, HUD pass, ...). They can
             * arrive in either order, so a small batch here may be an
             * intermediate that precedes the full frame's clear. Don't present
             * (or consume the flip) until the batch is a substantial fraction
             * of a full frame -- keep accumulating so the complete frame lands
             * in one present. Gauged against the running MAX frame size (not
             * the last, which a leaked tiny batch would poison), so it
             * self-scales per title with no fixed threshold. */
            if (s_frame_draws_max > 16 && s_d3d.draw_count < s_frame_draws_max / 4) {
                /* A second flip with the batch still small, though, is not an
                 * intermediate: the title's frames have become small. God of
                 * War HD plays a movie inside the game as one quad a frame
                 * after hundreds of draws of game, and holding those back until
                 * a quarter of the game's size had piled up presented one frame
                 * every four seconds or so while the movie's sound played on.
                 * Take the new size as the title's frame size. */
                if (fc - s_last_clear_boundary_flip < 2u)
                    return;   /* intermediate: keep accumulating, flip stays pending */
                s_frame_draws_max = s_d3d.draw_count;
            }
            s_last_clear_boundary_flip = fc;
        }
    }

    /* RSX_ACCUM_FRAME=1: never present at a clear boundary, so every draw in a
     * guest frame accumulates into one image. A title that clears several times
     * per frame (render-to-texture passes) otherwise gets presented mid-scene,
     * and each captured frame holds only a slice of the geometry -- the floor in
     * one, a wall in the next -- which makes a single model impossible to see. */
    { static int accum = -1;
      if (accum < 0) { const char* e = getenv("RSX_ACCUM_FRAME"); accum = e ? atoi(e) : 0; }
      if (accum) return; }
    if (s_d3d.initialized) {
        if (blink_dbg())
            printf("[CLEAR] presenting %u accumulated draws at frame boundary\n",
                   s_d3d.draw_count);
        s_sf_disp_clear_pending = 0;   /* [sf-fix1795] this clear starts the NEXT frame; the present must not apply it */
        render_frame();
        s_clear_presents++;
        s_last_clear_presented_flip = s_last_clear_boundary_flip;
    }
    s_dbg_clears_since_present++;
    for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++) s_d3d.draws[_i].indexed = 0;
    s_ix_run_valid = 0;
    s_d3d.draw_count   = 0;
    s_d3d.vb_offset    = 0;
    s_d3d.vp_vb_offset = 0;
    s_d3d.vp_ib_offset = 0;
    s_t120_batch++;   /* [saud-t120prof] */
    s_pk_gen++;       /* [saud-vtxpack] side-table entries of the old batch are now stale */
}

static void d3d12_set_render_target(void* ud, const rsx_state* state)
{
    (void)ud;
    s_d3d.current_rsx_state = state;
    /* Log only the first few; set_render_target is called every frame and
     * floods the log otherwise. */
    static int s_count = 0;
    if (s_count < 5) {
        printf("[D3D12] set_render_target(%ux%u)\n",
               state->surface_clip_w, state->surface_clip_h);
        s_count++;
    }
}

static void d3d12_set_viewport(void* ud, const rsx_state* state)
{
    (void)ud;
    /* TODO: update D3D12 viewport from RSX state */
    (void)state;
}

/* Our host vertex layout for the fallback path: position (xyz) + color (rgba)
 * + texcoord (uv), 36 bytes. (The real VP path feeds raw float4 attrib0.) */
typedef struct { float x, y, z; float r, g, b, a; float u, v; } BasicVertex;


/* Read one RSX vertex (by absolute vertex index) from guest memory into our
 * host layout. Position is attrib 0 (float3+), color is attrib 3 (ubyte4 or
 * float4); missing attribs default to opaque white. RSX stores each 32-bit
 * component big-endian, so every lane is byte-swapped. */
static void read_rsx_vertex(const rsx_state* state, u32 vindex, BasicVertex* out)
{
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveOffset(u32);

    out->x = out->y = out->z = 0.0f;
    out->r = out->g = out->b = out->a = 1.0f;
    out->u = out->v = 0.0f;
    if (!state || !vm_base) return;

    const rsx_vertex_attrib* pos = &state->vertex_attribs[0];
    if (pos->enabled && pos->type == 2 /* float */ && pos->size >= 2) {
        u8* src = vm_base + cellGcmResolveOffset(pos->offset + vindex * pos->stride);
        out->x = rsx_rd_bef(src);
        out->y = rsx_rd_bef(src + 4);
        if (pos->size >= 3) out->z = rsx_rd_bef(src + 8);

        /* dbgfont (and similar 2D overlays) store screen positions biased far
         * outside clip space; their vertex program folds them back to clip
         * space using transform constants we don't execute. When a position is
         * well outside NDC, recover the fractional part as a normalized [0,1]
         * screen coord and map it to NDC (screen Y-down -> clip Y-up). In this
         * layout the attribute is [posX, posY, U, V] (size 4), so the last two
         * components are the atlas texcoords, not depth.
         * TODO: execute the real vertex-program / RSX viewport transform so
         * this is not needed. */
        if (out->x > 2.0f || out->x < -2.0f || out->y > 2.0f || out->y < -2.0f) {
            float sx = out->x - floorf(out->x);
            float sy = out->y - floorf(out->y);
            out->x = sx * 2.0f - 1.0f;
            out->y = 1.0f - sy * 2.0f;
            out->z = 0.0f;
            if (pos->size >= 4) {
                out->u = rsx_rd_bef(src + 8);   /* U */
                out->v = rsx_rd_bef(src + 12);  /* V */
            }
        }
    }

    const rsx_vertex_attrib* col = &state->vertex_attribs[3];
    if (col->enabled && col->size >= 3) {
        u8* src = vm_base + cellGcmResolveOffset(col->offset + vindex * col->stride);
        if (col->type == 4 /* ubyte */) {
            out->r = src[0] / 255.0f;
            out->g = src[1] / 255.0f;
            out->b = src[2] / 255.0f;
            out->a = (col->size >= 4) ? src[3] / 255.0f : 1.0f;
        } else if (col->type == 2 /* float */) {
            u32 fr, fg, fb, fa;
            memcpy(&fr, src,     4); fr = ((fr>>24)&0xFF)|((fr>>8)&0xFF00)|((fr<<8)&0xFF0000)|((fr<<24)&0xFF000000);
            memcpy(&fg, src + 4, 4); fg = ((fg>>24)&0xFF)|((fg>>8)&0xFF00)|((fg<<8)&0xFF0000)|((fg<<24)&0xFF000000);
            memcpy(&fb, src + 8, 4); fb = ((fb>>24)&0xFF)|((fb>>8)&0xFF00)|((fb<<8)&0xFF0000)|((fb<<24)&0xFF000000);
            memcpy(&out->r, &fr, 4); memcpy(&out->g, &fg, 4); memcpy(&out->b, &fb, 4);
            if (col->size >= 4) {
                memcpy(&fa, src + 12, 4); fa = ((fa>>24)&0xFF)|((fa>>8)&0xFF00)|((fa<<8)&0xFF0000)|((fa<<24)&0xFF000000);
                memcpy(&out->a, &fa, 4);
            }
        }
    }
}

/* Upload `count` sequential vertices [first, first+count). Returns the count
 * actually written (clamped to the remaining per-frame buffer). */
/* [sf-ring1802] The legacy VB has no parity halves: before the CPU writes into it, make sure the last
 * flush batch that was not waited for has finished (it may still read the old contents). */
static void sf_ring_legacy_guard(void)
{
    if (!s_ring_inflight) return;
    if (s_d3d.fence->lpVtbl->GetCompletedValue(s_d3d.fence) >= s_ring_inflight) {
        s_ring_inflight = 0; s_ring_legacy_free++; return;
    }
    double t0 = perf_now();
    s_d3d.fence->lpVtbl->SetEventOnCompletion(s_d3d.fence, s_ring_inflight, s_d3d.fence_event);
    fence_wait_alive("sf_ring_legacy_guard", s_ring_inflight);
    s_ring_legacy_wait_s += perf_now() - t0; ft_fence_add(perf_now() - t0);   /* [sf-ft1810] */
    s_ring_legacy_waits++;
    s_ring_inflight = 0;
}
static u32 upload_vertices_from_rsx(u32 first, u32 count)
{
    sf_ring_legacy_guard();
    BasicVertex* verts = (BasicVertex*)((u8*)s_d3d.vb_mapped + s_d3d.vb_offset);
    u32 max_verts = (MAX_VERTICES * VERTEX_STRIDE - s_d3d.vb_offset) / sizeof(BasicVertex);
    if (count > max_verts) count = max_verts;
    const rsx_state* state = s_d3d.current_rsx_state;
    for (u32 i = 0; i < count; i++)
        read_rsx_vertex(state, first + i, &verts[i]);
    s_d3d.vb_offset += count * sizeof(BasicVertex);
    return count;
}

/* Upload RSX QUADS (prim 8) as a triangle list: each 4-vertex quad v0..v3
 * (perimeter winding) splits into triangles (v0,v1,v2) and (v0,v2,v3).
 * D3D12 has no quad topology, so this expansion is how quads render at all.
 * Returns the number of triangle-list vertices emitted (6 per quad). */
static u32 upload_quads_from_rsx(u32 first, u32 count)
{
    sf_ring_legacy_guard();   /* [sf-ring1802] */
    const rsx_state* state = s_d3d.current_rsx_state;
    u32 quads = count / 4;
    u32 max_verts = (MAX_VERTICES * VERTEX_STRIDE - s_d3d.vb_offset) / sizeof(BasicVertex);
    if (quads * 6 > max_verts) quads = max_verts / 6;
    BasicVertex* verts = (BasicVertex*)((u8*)s_d3d.vb_mapped + s_d3d.vb_offset);
    u32 o = 0;
    for (u32 q = 0; q < quads; q++) {
        BasicVertex c[4];
        for (u32 k = 0; k < 4; k++)
            read_rsx_vertex(state, first + q * 4 + k, &c[k]);
        verts[o++] = c[0]; verts[o++] = c[1]; verts[o++] = c[2];
        verts[o++] = c[0]; verts[o++] = c[2]; verts[o++] = c[3];
    }
    s_d3d.vb_offset += o * sizeof(BasicVertex);
    return o;
}

/* Upload RSX QUADS as raw float4 attrib0 (byte-swapped) into vp_vb, expanded
 * to a triangle list (6 verts/quad). The decompiled vertex shader does the
 * transform. Returns emitted vertex count. */
/* Generic VP vertex: all 16 RSX vertex attributes, each converted to a float4
 * slot -- 256 bytes/vertex, input layout ATTRi @ i*16. Apps place attributes at
 * arbitrary indices (tiny3d: pos=a0 colour=a3 tex=a8; SDK gcm samples: pos=a0
 * colour=a1 tex=a2; dbgfont: a0..a2), so a hardcoded pos+colour pair can't
 * cover them: every enabled attrib is fetched from guest memory and converted
 * by its RSX type; disabled slots read (0,0,0,1). */
typedef struct { float v[4]; } VPSlot;
#define VP_VERT_STRIDE (16 * sizeof(VPSlot))   /* 256 */


void rsx_vtx_pos_dbg(const rsx_state* state, const float* v, u32 n);

/* Fill all 16 attribute slots for one vertex. The per-attribute work lives in
 * rsx_vertex_fetch.c so the Metal and null backends read guest vertices the
 * same way this one does, rather than each porting the logic again. */
/* VTX_STATS=1: every 5 s, what the vertex path is given and what it does with
 * it -- draws by primitive, index references against distinct vertices, the
 * conversions actually run, vertices written, attribute formats, and the time
 * the indexed uploads take. */
static int s_vs_on = -1;
static struct {
    unsigned long long draws_idx[11], draws_arr[11], refs_idx, refs_arr, uniq, range, conv, out;
    unsigned long long attr[8][5], nattr[17], freq, wide;
    long long t_up, t0;
} s_vs;
static u32* s_vs_stamp;
static u32 s_vs_gen;
static int vs_on(void) { if (s_vs_on < 0) s_vs_on = getenv("VTX_STATS") ? 1 : 0; return s_vs_on; }
static long long vs_now(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return t.QuadPart; }
static u32 read_guest_index(const rsx_state* st, u32 k);
static void vs_attrs(const rsx_state* st)
{
    int n = 0;
    for (int i = 0; i < 16; i++) {
        const rsx_vertex_attrib* a = &st->vertex_attribs[i];
        if (!a->enabled || !a->stride) continue;
        n++;
        u32 sz = a->size ? a->size : 4; if (sz > 4) sz = 4;
        s_vs.attr[a->type & 7][sz]++;
        if (a->frequency > 1) s_vs.freq++;
    }
    s_vs.nattr[n]++;
}
static void vs_report(void)
{
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    const long long now = vs_now();
    if (!s_vs.t0) { s_vs.t0 = now; return; }
    if (now - s_vs.t0 < 5 * f.QuadPart) return;
    const double sec = (double)(now - s_vs.t0) / (double)f.QuadPart;
    fprintf(stderr, "[vtx-stats] %.1f s; indexed draws/s:", sec);
    for (int p = 0; p < 11; p++) if (s_vs.draws_idx[p]) fprintf(stderr, " prim%d=%.0f", p, s_vs.draws_idx[p] / sec);
    fprintf(stderr, "; array draws/s:");
    for (int p = 0; p < 11; p++) if (s_vs.draws_arr[p]) fprintf(stderr, " prim%d=%.0f", p, s_vs.draws_arr[p] / sec);
    fprintf(stderr, "%c", 10);
    fprintf(stderr, "[vtx-stats]   per s: index refs %.0f, distinct %.0f, index range %.0f, array verts %.0f,"
                    " conversions %.0f, vertices written %.0f; indexed upload %.1f ms/s%c",
            s_vs.refs_idx / sec, s_vs.uniq / sec, s_vs.range / sec, s_vs.refs_arr / sec,
            s_vs.conv / sec, s_vs.out / sec, 1000.0 * (double)s_vs.t_up / (double)f.QuadPart / sec, 10);
    fprintf(stderr, "[vtx-stats]   attributes (type x size, per s):");
    for (int t = 0; t < 8; t++) for (int z = 0; z < 5; z++)
        if (s_vs.attr[t][z]) fprintf(stderr, " t%dx%d=%.0f", t, z, s_vs.attr[t][z] / sec);
    fprintf(stderr, "; draws by enabled count:");
    for (int k = 0; k < 17; k++) if (s_vs.nattr[k]) fprintf(stderr, " %d:%.0f", k, s_vs.nattr[k] / sec);
    fprintf(stderr, "; freq-divided %.0f, indices >= 2^20 %.0f%c", s_vs.freq / sec, s_vs.wide / sec, 10);
    memset(&s_vs, 0, sizeof s_vs);
    s_vs.t0 = now;
}
static long long vs_begin_indexed(const rsx_state* st, u32 prim, u32 first, u32 count)
{
    if (!vs_on() || !st) return 0;
    vs_report();
    if (prim < 11) s_vs.draws_idx[prim]++;
    s_vs.refs_idx += count;
    vs_attrs(st);
    if (!s_vs_stamp) s_vs_stamp = (u32*)calloc(1u << 20, sizeof(u32));
    if (!s_vs_stamp) return 0;
    if (++s_vs_gen == 0) { memset(s_vs_stamp, 0, (1u << 20) * sizeof(u32)); s_vs_gen = 1; }
    u32 lo = 0xFFFFFFFFu, hi = 0, uq = 0;
    for (u32 k = 0; k < count; k++) {
        const u32 ix = read_guest_index(st, first + k);
        if (ix < lo) lo = ix;
        if (ix > hi) hi = ix;
        if (ix < (1u << 20)) { if (s_vs_stamp[ix] != s_vs_gen) { s_vs_stamp[ix] = s_vs_gen; uq++; } }
        else s_vs.wide++;
    }
    s_vs.uniq += uq;
    if (count) s_vs.range += hi - lo + 1;
    return vs_now();
}
static void vs_end(long long t0, u32 emitted)
{
    if (!t0) return;
    s_vs.t_up += vs_now() - t0;
    s_vs.out += emitted;
}
static void vs_arrays(const rsx_state* st, u32 prim, u32 count)
{
    if (!vs_on() || !st) return;
    vs_report();
    if (prim < 11) s_vs.draws_arr[prim]++;
    s_vs.refs_arr += count;
    vs_attrs(st);
}

/* [saud-immdraw] immediate-mode vertex streams of the draw being recorded ([nverts][16][4] floats, set only
 * inside saud_imm_draw_cb). read_vp_vertex reads them instead of the guest arrays; vf_plan stays off. */
static const float* s_imm_src = NULL;
static u32 s_imm_src_n = 0;

static void read_vp_vertex(const rsx_state* state, u32 vi, VPSlot* out16)
{
    if (s_imm_src) {   /* [saud-immdraw] */
        const u32 k = vi < s_imm_src_n ? vi : s_imm_src_n - 1;
        for (int i = 0; i < 16; i++) memcpy(out16[i].v, s_imm_src + ((size_t)k * 16u + (size_t)i) * 4u, 4 * sizeof(float));
        if (s_sf1810_force) out16[1].v[0] = 1.0f;
        return;
    }
    if (s_vs_on > 0) s_vs.conv++;
    for (int i = 0; i < 16; i++) {
        rsx_fetch_attrib(state, i, vi, out16[i].v);
        if (i == 0) {
            const rsx_vertex_attrib* a = &state->vertex_attribs[0];
            u32 n = a->size ? a->size : 4; if (n > 4) n = 4;
            rsx_vtx_pos_dbg(state, out16[0].v, n);
        }
    }
    if (s_sf1810_force) out16[1].v[0] = 1.0f;   /* [sf-1810scoped] default OFF; decided once per draw in sf_draw_gate */
}

/* [sf-vfetch] Per-draw vertex fetch plan (SF_VFETCH_OFF=1 = read_vp_vertex for every vertex).
 * read_vp_vertex calls rsx_fetch_attrib for all 16 slots of every vertex: each call re-resolves the array's guest
 * address and re-dispatches on its format, and the 10-14 disabled slots just copy the constant register. Measured
 * 2026-11-29 in crowded battles: rsx_fetch_attrib = 29 % of the render thread. The plan does that work once per draw:
 * a 16-slot template holds what every disabled slot reads (vertex_data4f, plus the [sf-1810scoped] weight), and each
 * enabled array gets its host base pointer and format. Per vertex: copy the template, then decode only the enabled
 * arrays with exactly rsx_fetch_attrib's rules. Used only when every enabled array is in LOCAL memory (a linear
 * mapping: cellGcmResolveLocated(1, off) = localAddress + off) with a plain (non-instanced) frequency, and no vertex
 * debug switch (VTX_POS / VTX_STATS) is on; anything else keeps read_vp_vertex. */
typedef struct { const u8* base; u32 stride, n, type; int slot;
                 int main; u32 aoff, pg; const u8* pgbase; } VFAttr;   /* [saud-vtxopt] main/aoff/pg/pgbase: MAIN arrays */
static struct { int ok; int ne; VFAttr a[16]; VPSlot tmpl[16]; VPSlot stage[16]; } s_vf;
/* [saud-vtxopt] host address of element vi of a MAIN-memory array. cellGcmResolveLocated(0, off) is linear inside a
 * 1 MB page of `off` (IO table entries are whole 1 MB pages; the local fallback is localAddress + offset), so the page
 * start is resolved once and the in-page offset added: the same address rsx_fetch_attrib computes for every vertex. */
static inline const u8* saud_vf_main_ptr(VFAttr* f, u32 vi)
{
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    const u32 off = f->aoff + vi * f->stride;
    const u32 pg = off >> 20;
    if (pg != f->pg || !f->pgbase) { f->pg = pg; f->pgbase = vm_base + cellGcmResolveLocated(0, pg << 20); }
    return f->pgbase + (off & 0xFFFFFu);
}
static int vf_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_VFETCH_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 if (getenv("VTX_POS") || getenv("VTX_STATS")) v = 0;
                 fprintf(stderr, "[sf-vfetch] per-draw vertex fetch plan %s%c", v ? "ON" : "OFF", 10); }
    return v;
}
static int vf_plan(const rsx_state* st)
{
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    s_vf.ok = 0;
    if (!vf_on() || !st || !vm_base) return 0;
    if (s_imm_src) return 0;   /* [saud-immdraw] immediate streams: read_vp_vertex */
    int ne = 0;
    for (int i = 0; i < 16; i++) {
        s_vf.tmpl[i].v[0] = st->vertex_data4f[i][0]; s_vf.tmpl[i].v[1] = st->vertex_data4f[i][1];
        s_vf.tmpl[i].v[2] = st->vertex_data4f[i][2]; s_vf.tmpl[i].v[3] = st->vertex_data4f[i][3];
        const rsx_vertex_attrib* a = &st->vertex_attribs[i];
        if (!a->enabled || a->stride == 0) continue;                       /* constant slot (same test as rsx_fetch_attrib) */
        const int is_main = (a->offset & 0x80000000u) != 0;
        if (is_main && !saud_vtxopt_on()) return 0;                       /* MAIN memory: IO-mapped pages, keep the old path */
        { const u32 fq = a->frequency, md = (st->frequency_divider_op >> i) & 1u;   /* = rsx_vertex_freq_plain() */
          if (!(fq == 0 || (fq == 1 && !md))) return 0; }
        VFAttr* f = &s_vf.a[ne++];
        f->main = is_main; f->aoff = a->offset & 0x7FFFFFFFu; f->pg = 0xFFFFFFFFu; f->pgbase = NULL;   /* [saud-vtxopt] */
        f->base = is_main ? NULL : vm_base + cellGcmResolveLocated(1, a->offset & 0x7FFFFFFFu);
        f->stride = a->stride; f->type = a->type; f->slot = i;
        u32 n = a->size ? a->size : 4; if (n > 4) n = 4; f->n = n;
    }
    if (s_sf1810_force) s_vf.tmpl[1].v[0] = 1.0f;                          /* rule only fires with attribute 1 disabled */
    memcpy(s_vf.stage, s_vf.tmpl, sizeof s_vf.tmpl);                      /* [saud-vtxopt] staged once per draw */
    s_vf.ne = ne; s_vf.ok = 1;
    return 1;
}
static inline float vf_bef(const u8* p) { u32 w; memcpy(&w, p, 4);
    w = ((w >> 24) & 0xFFu) | ((w >> 8) & 0xFF00u) | ((w << 8) & 0xFF0000u) | ((w << 24) & 0xFF000000u);
    float f; memcpy(&f, &w, 4); return f; }
static inline float vf_half(const u8* p) { const u16 h = (u16)((p[0] << 8) | p[1]);
    const u32 sgn = (h >> 15) & 1u, ex = (h >> 10) & 0x1Fu, man = h & 0x3FFu; u32 f;
    if (ex == 0) f = sgn << 31; else if (ex == 31) f = (sgn << 31) | 0x7F800000u | (man << 13);
    else f = (sgn << 31) | ((ex - 15u + 127u) << 23) | (man << 13);
    float o; memcpy(&o, &f, 4); return o; }
static void vf_decode(u32 vi, VPSlot* out16);
static void vf_read(u32 vi, VPSlot* out16)
{
    memcpy(out16, s_vf.tmpl, sizeof s_vf.tmpl);
    vf_decode(vi, out16);
}
/* [saud-vtxopt] every enabled slot writes all four lanes, so s_vf.stage keeps the template in the other slots across
 * the vertices of a draw: decode into it and copy the 256 bytes out once. */
static inline void vf_read_staged(u32 vi, VPSlot* dst)
{
    vf_decode(vi, s_vf.stage);
    memcpy(dst, s_vf.stage, sizeof s_vf.stage);
}
static void vf_decode(u32 vi, VPSlot* out16)
{
    for (int k = 0; k < s_vf.ne; k++) {
        VFAttr* f = &s_vf.a[k];
        const u8* p = f->main ? saud_vf_main_ptr(f, vi) : f->base + (size_t)vi * f->stride;
        float* out = out16[f->slot].v; u32 n = f->n;
        switch (f->type) {
        case 2: for (u32 c = 0; c < n; c++) out[c] = vf_bef(p + c * 4); break;
        case 3: for (u32 c = 0; c < n; c++) out[c] = vf_half(p + c * 2); break;
        case 4: for (u32 c = 0; c < n; c++) out[c] = p[c] / 255.0f; break;
        case 1: for (u32 c = 0; c < n; c++) { s16 s = (s16)((p[c*2] << 8) | p[c*2+1]); out[c] = (float)s / 32767.0f; } break;
        case 5: for (u32 c = 0; c < n; c++) out[c] = (float)(s16)((p[c*2] << 8) | p[c*2+1]); break;
        case 6: { const u32 w = ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
                  s32 x = (s32)(w & 0x7FF);          if (x & 0x400) x -= 0x800;
                  s32 y = (s32)((w >> 11) & 0x7FF); if (y & 0x400) y -= 0x800;
                  s32 z = (s32)((w >> 22) & 0x3FF); if (z & 0x200) z -= 0x400;
                  out[0] = (float)x / 1023.0f; out[1] = (float)y / 1023.0f; out[2] = (float)z / 511.0f; out[3] = 1.0f; n = 4; } break;
        case 7: for (u32 c = 0; c < n; c++) out[c] = (float)p[c]; break;
        default: for (u32 c = 0; c < n; c++) out[c] = vf_bef(p + c * 4); break;
        }
        if (n < 4) out[3] = 1.0f;
        if (n < 3) out[2] = 0.0f;
        if (n < 2) out[1] = 0.0f;
    }
}

/* [saud-t128-vf] Packed-record vertex decode (clean-room, MIT). The [saud-vtxpack] path used to decode every enabled
 * attribute into the 16-slot stage, gather the enabled slots into a compact record and copy that out: the gather and the
 * scalar per-component switch were ~25 % of the render thread in gameplay. This decodes straight into the compact record
 * (record k = attribute k of the fetch plan, the same order the gather used) with SSE4.1, bit-identical to vf_decode:
 *  - the defaults for missing components stay (x, 0, 0, 1) -> blend with (0,0,0,1);
 *  - unsigned/signed normalised formats divide (not multiply by a reciprocal), as vf_decode does;
 *  - half floats follow vf_half exactly (exponent 0 -> signed zero, exponent 31 -> inf/nan with the mantissa kept).
 * Guest memory is read with exact-size loads only (no over-read past the attribute). SAUD_T128_VF_OFF=1 = old path. */
#include <smmintrin.h>
static int s_t128_vf = -1;
static int t128_vf_on(void)
{
    if (s_t128_vf < 0) { const char* e = getenv("SAUD_T128_VF_OFF"); s_t128_vf = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-t128-vf] SIMD packed vertex decode %s%c", s_t128_vf ? "ON" : "OFF", 10); }
    return s_t128_vf;
}
static inline __m128i t128_load_n(const u8* p, u32 bytes)   /* exact-size load of 1..16 bytes */
{
    switch (bytes) {
    case 16: return _mm_loadu_si128((const __m128i*)p);
    case 12: { long long a; int b; memcpy(&a, p, 8); memcpy(&b, p + 8, 4); return _mm_insert_epi32(_mm_cvtsi64_si128(a), b, 2); }
    case 8:  { long long a; memcpy(&a, p, 8); return _mm_cvtsi64_si128(a); }
    case 6:  { int a; unsigned short b; memcpy(&a, p, 4); memcpy(&b, p + 4, 2); return _mm_insert_epi16(_mm_cvtsi32_si128(a), b, 2); }
    case 4:  { int a; memcpy(&a, p, 4); return _mm_cvtsi32_si128(a); }
    case 3:  { int a = p[0] | (p[1] << 8) | (p[2] << 16); return _mm_cvtsi32_si128(a); }
    case 2:  { unsigned short a; memcpy(&a, p, 2); return _mm_cvtsi32_si128(a); }
    case 1:  return _mm_cvtsi32_si128(p[0]);
    default: { u8 t[16] = {0}; memcpy(t, p, bytes); return _mm_loadu_si128((const __m128i*)t); }
    }
}
static inline __m128 t128_fill(__m128 v, u32 n)   /* components >= n read (0, 0, 1) like vf_decode */
{
    static const float d[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
    const __m128 dv = _mm_loadu_ps(d);
    switch (n) {
    case 1: return _mm_blend_ps(v, dv, 0xE);
    case 2: return _mm_blend_ps(v, dv, 0xC);
    case 3: return _mm_blend_ps(v, dv, 0x8);
    default: return v;
    }
}
static inline __m128 t128_half4(__m128i h)   /* 4 x u16 (already host order, zero-extended to 32 bit) -> float, vf_half rules */
{
    const __m128i sgn = _mm_slli_epi32(_mm_and_si128(h, _mm_set1_epi32(0x8000)), 16);
    const __m128i ex  = _mm_and_si128(_mm_srli_epi32(h, 10), _mm_set1_epi32(0x1F));
    const __m128i man = _mm_slli_epi32(_mm_and_si128(h, _mm_set1_epi32(0x3FF)), 13);
    const __m128i norm = _mm_or_si128(sgn, _mm_or_si128(_mm_slli_epi32(_mm_add_epi32(ex, _mm_set1_epi32(112)), 23), man));
    const __m128i infn = _mm_or_si128(sgn, _mm_or_si128(_mm_set1_epi32(0x7F800000), man));
    const __m128i is0  = _mm_cmpeq_epi32(ex, _mm_setzero_si128());
    const __m128i is31 = _mm_cmpeq_epi32(ex, _mm_set1_epi32(31));
    __m128i r = _mm_blendv_epi8(norm, infn, is31);
    r = _mm_blendv_epi8(r, sgn, is0);
    return _mm_castsi128_ps(r);
}
/* decode vertex vi into rec[0..ne-1] (16 bytes each) */
static inline void vf_decode_pk(u32 vi, VPSlot* rec)
{
    const __m128i bs32 = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    const __m128i bs16 = _mm_setr_epi8(1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 13, 12, 15, 14);
    for (int k = 0; k < s_vf.ne; k++) {
        VFAttr* f = &s_vf.a[k];
        const u8* p = f->main ? saud_vf_main_ptr(f, vi) : f->base + (size_t)vi * f->stride;
        const u32 n = f->n;
        __m128 v;
        switch (f->type) {
        case 3: {   /* half float, big-endian */
            __m128i h = _mm_shuffle_epi8(t128_load_n(p, n * 2u), bs16);
            v = t128_fill(t128_half4(_mm_cvtepu16_epi32(h)), n); break; }
        case 4:     /* unsigned byte normalised */
            v = t128_fill(_mm_div_ps(_mm_cvtepi32_ps(_mm_cvtepu8_epi32(t128_load_n(p, n))), _mm_set1_ps(255.0f)), n); break;
        case 1: {   /* signed short normalised, big-endian */
            __m128i s = _mm_shuffle_epi8(t128_load_n(p, n * 2u), bs16);
            v = t128_fill(_mm_div_ps(_mm_cvtepi32_ps(_mm_cvtepi16_epi32(s)), _mm_set1_ps(32767.0f)), n); break; }
        case 5: {   /* signed short, big-endian */
            __m128i s = _mm_shuffle_epi8(t128_load_n(p, n * 2u), bs16);
            v = t128_fill(_mm_cvtepi32_ps(_mm_cvtepi16_epi32(s)), n); break; }
        case 7:     /* unsigned byte */
            v = t128_fill(_mm_cvtepi32_ps(_mm_cvtepu8_epi32(t128_load_n(p, n))), n); break;
        case 6: {   /* CMP 11:11:10, scalar exactly as vf_decode */
            float o[4]; const u32 w = ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
            s32 x = (s32)(w & 0x7FF);          if (x & 0x400) x -= 0x800;
            s32 y = (s32)((w >> 11) & 0x7FF); if (y & 0x400) y -= 0x800;
            s32 z = (s32)((w >> 22) & 0x3FF); if (z & 0x200) z -= 0x400;
            o[0] = (float)x / 1023.0f; o[1] = (float)y / 1023.0f; o[2] = (float)z / 511.0f; o[3] = 1.0f;
            v = _mm_loadu_ps(o); break; }
        default:    /* 2 = float, and unknown types read as float, big-endian */
            v = t128_fill(_mm_castsi128_ps(_mm_shuffle_epi8(t128_load_n(p, n * 4u), bs32)), n); break;
        }
        _mm_storeu_ps(rec[k].v, v);
    }
}

/* [sf-wcfix] vb is upload-heap (write-combined) memory: build the 256-byte vertex in cached stack memory, then one
 * sequential copy. vf_read writes a template and then overwrites slots; read_vp_vertex writes slot by slot -- both
 * defeat write-combining when aimed at the mapped buffer. Bytes written are identical. SF_WCFIX_OFF=1 = old path. */
static int wcfix_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_WCFIX_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 fprintf(stderr, "[sf-wcfix] staged vertex writes %s%c", v ? "ON" : "OFF", 10); }
    return v;
}
static inline void vtx_out(int vfast, const rsx_state* st, u32 vi, VPSlot* dst)
{
    s_t120_nvtx++;   /* [saud-t120prof] */
    if (!wcfix_on()) { if (vfast) vf_read(vi, dst); else read_vp_vertex(st, vi, dst); return; }
    if (vfast && saud_vtxopt_on()) { vf_read_staged(vi, dst); return; }   /* [saud-vtxopt] */
    VPSlot tmp[16];
    if (vfast) vf_read(vi, tmp); else read_vp_vertex(st, vi, tmp);
    memcpy(dst, tmp, sizeof tmp);
}

/* Per-draw vertex cache for the paths that expand one guest vertex into
 * several output vertices: indexed lists (shared vertices), strips and fans
 * (each vertex in up to three triangles) and indexed quads. Fetching all 16
 * attributes of a vertex costs far more than copying its 256 converted bytes,
 * and God of War HD's gameplay frames expand ~370k vertices through these
 * paths; converting each one every time it was referenced was a third of the
 * frame. Direct-mapped on the low index bits (meshes reference nearby
 * indices), and dropped at every draw because attribute state and the guest
 * arrays may change between draws. VTX_NOCACHE=1 disables it. */
#define VC_BITS 13
#define VC_N (1u << VC_BITS)
static VPSlot (*s_vc)[16];
static u32 s_vc_tag[VC_N], s_vc_gen[VC_N], s_vc_cur;

static void vc_begin_draw(void)
{
    static int on = -1;
    if (on < 0) on = getenv("VTX_NOCACHE") ? 0 : 1;
    if (!on) return;
    if (!s_vc) s_vc = malloc(sizeof(*s_vc) * VC_N);
    if (++s_vc_cur == 0) { memset(s_vc_gen, 0, sizeof s_vc_gen); s_vc_cur = 1; }
}

static void read_vp_vertex_cached(const rsx_state* state, u32 vi, VPSlot* out16)
{
    if (!s_vc || !s_vc_cur) { read_vp_vertex(state, vi, out16); return; }
    { static unsigned seen = 0;   /* [sf-vtxinv1803] INVALIDATE_VERTEX_(CACHE_)FILE: drop cached vertices */
      if (g_sf_vtx_inval != seen && !sf1803_off("VTXINV_OFF", &s_off_vtxinv)) {
          seen = g_sf_vtx_inval;
          if (++s_vc_cur == 0) { memset(s_vc_gen, 0, sizeof s_vc_gen); s_vc_cur = 1; } } }
    u32 h = vi & (VC_N - 1);
    if (s_vc_gen[h] != s_vc_cur || s_vc_tag[h] != vi) {
        read_vp_vertex(state, vi, s_vc[h]);
        s_vc_gen[h] = s_vc_cur;
        s_vc_tag[h] = vi;
    }
    memcpy(out16, s_vc[h], sizeof(VPSlot) * 16);
    /* VTX_CACHE_CHECK=1: also refetch on every lookup and count differences
     * (validation for a new title; the refetch costs what the cache saves). */
    { static int chk = -1; if (chk < 0) chk = getenv("VTX_CACHE_CHECK") ? 1 : 0;
      if (chk) { static unsigned long long hits, bad; VPSlot fresh[16];
        read_vp_vertex(state, vi, fresh); hits++;
        if (memcmp(fresh, s_vc[h], sizeof fresh)) bad++;
        if ((hits & 0xFFFFF) == 0)
            fprintf(stderr, "[vtx-cache-check] %llu lookups, %llu mismatches\n", hits, bad); } }
}

/* VTX_POS=<N>: print the first fetched position of the first N draws. A guest
 * vertex array that resolves to the wrong memory reads as garbage/denormals, and
 * that is indistinguishable from "the shader is wrong" without seeing the input. */
void rsx_vtx_pos_dbg(const rsx_state* state, const float* v, u32 n)
{
    static int cap = -1, seen = 0;
    if (cap < 0) { const char* e = getenv("VTX_POS"); cap = e ? atoi(e) : 0; }
    if (!cap || seen >= cap) return;
    seen++;
    const rsx_vertex_attrib* a = &state->vertex_attribs[0];
    fprintf(stderr, "[VTXPOS] a0 off=0x%X stride=%u size=%u type=%u -> (%g, %g, %g, %g)\n",
            a->offset, a->stride, a->size, a->type,
            v[0], v[1], v[2], v[3]);   /* all four: masking by `size` hid whether w survived */
}

static void vp_attrs_dbg(const rsx_state* state)
{
    const int forced = s_sf_force_attr; s_sf_force_attr = 0;
    if (!forced && !env_on("VP_ATTRS", &s_env_vp_attrs)) return;
    if (forced) { fprintf(stderr, "[VPATTR] === draw #%d fp=0x%X vpstart=%u prim=%u%c", forced - 1, state->shader_program, state->transform_program_start, state->primitive_type, 10);
        goto print_attrs; }
    /* VP_ATTRS_FP=<hex shader_program>: dump only the draws that use one
     * fragment program. Without it the first six draws are whatever the frame
     * happens to start with, which is never the mesh being investigated. */
    { static const char* e = (const char*)1; static u32 want = 0;
      if (e == (const char*)1) { e = getenv("VP_ATTRS_FP");
          want = e ? (u32)strtoul(e, NULL, 0) : 0; }
      if (want && (!state || state->shader_program != want)) return; }
    /* Dedupe by the set of enabled attributes rather than printing the first
     * few draws: one fragment program can be used by meshes with different
     * vertex layouts, and a mesh missing an attribute takes the constant
     * register instead -- which is exactly the case worth seeing. */
    { u32 mask = 0;
      for (int i = 0; i < 16; i++) if (state->vertex_attribs[i].enabled) mask |= 1u << i;
      static u32 seen[16]; static int ns = 0;
      for (int i = 0; i < ns; i++) if (seen[i] == mask) return;
      if (ns >= 16) return;
      seen[ns++] = mask; }
    fprintf(stderr, "[VPATTR] --- fp=0x%X ---%c", state->shader_program, 10);
print_attrs:
    fprintf(stderr, "[VPATTR] divider_op=0x%08X\n", state->frequency_divider_op);
    for (int i = 0; i < 16; i++) {
        const rsx_vertex_attrib* a = &state->vertex_attribs[i];
        if (a->enabled) fprintf(stderr, "[VPATTR] a%d off=0x%X stride=%u size=%u type=%u freq=%u fmt=0x%08X\n",
                                i, a->offset, a->stride, a->size, a->type, a->frequency, a->format);
    }
    /* VP_ATTRS_DUMP=<attr>:<n>: read n entries of that attribute straight out of
     * guest memory. Answers "did the guest write these values, or did our fetch
     * mangle them" without inferring it from the rendered image. */
    { const char* e = getenv("VP_ATTRS_DUMP"); if (!e) return;
      int ai = 0, cnt = 8; sscanf(e, "%d:%d", &ai, &cnt);
      const rsx_vertex_attrib* a = &state->vertex_attribs[ai];
      if (!a->enabled || !a->stride) return;
      extern uint8_t* vm_base;
      extern u32 cellGcmResolveLocated(int, u32);
      u32 nbad = 0, nzero = 0;
      for (int v = 0; v < cnt; v++) {
          u32 aoff = (a->offset & 0x7FFFFFFFu) + (u32)v * a->stride;
          const u8* q = vm_base + ((a->offset & 0x80000000u)
                        ? cellGcmResolveLocated(0, aoff) : cellGcmResolveLocated(1, aoff));
          /* Also read the same offset through the OTHER context-DMA. An array
           * the guest put in main memory but whose offset we resolve as LOCAL
           * reads as untouched VRAM, i.e. all zeros -- indistinguishable from
           * "the producer never ran". */
          if (v == 0) {
              u32 la = cellGcmResolveLocated(1, aoff), ma = cellGcmResolveLocated(0, aoff);
              const u8* lp = vm_base + la; const u8* mp = vm_base + ma;
              const u8* rp = vm_base + (a->offset & 0x7FFFFFFFu);   /* raw, unresolved */
              fprintf(stderr, "[VPDUMP] a%d off=0x%X  LOCAL@0x%X=(%g,%g,%g)  MAIN@0x%X=(%g,%g,%g)"
                              "  RAW@0x%X=(%g,%g,%g)%c",
                      ai, aoff, la, rsx_rd_bef(lp), rsx_rd_bef(lp+4), rsx_rd_bef(lp+8),
                      ma, rsx_rd_bef(mp), rsx_rd_bef(mp+4), rsx_rd_bef(mp+8),
                      (a->offset & 0x7FFFFFFFu), rsx_rd_bef(rp), rsx_rd_bef(rp+4), rsx_rd_bef(rp+8), 10);
          }
          u32 nc = a->size ? a->size : 3; if (nc > 3) nc = 3;
          float f[3] = {0,0,0};
          for (u32 k = 0; k < nc; k++) f[k] = rsx_rd_bef(q + k * 4);
          if (v < 12)
              fprintf(stderr, "[VPDUMP] a%d[%d] = (%g, %g, %g)%c", ai, v, f[0], f[1], f[2], 10);
          int allz = 1; for (u32 k = 0; k < nc; k++) if (f[k] != 0.f) allz = 0;
          if (allz) nzero++;
          else if (f[2] < -0.9f && f[0] > -0.1f && f[0] < 0.1f) nbad++;
      }
      fprintf(stderr, "[VPDUMP] a%d over %d verts: %u zero, %u near (0,0,-1)%c",
              ai, cnt, nzero, nbad, 10);
      /* How many entries differ from the first? An all-identical position array
       * is a degenerate mesh: it rasterizes nothing, which looks the same as
       * "the draw never happened". */
      { float f0[3]; u32 o0 = (a->offset & 0x7FFFFFFFu);
        const u8* q0 = vm_base + ((a->offset & 0x80000000u)
                       ? cellGcmResolveLocated(0, o0) : cellGcmResolveLocated(1, o0));
        for (int k = 0; k < 3; k++) f0[k] = rsx_rd_bef(q0 + k * 4);
        u32 diff = 0;
        for (int v = 1; v < cnt; v++) {
            u32 ao = o0 + (u32)v * a->stride;
            const u8* q = vm_base + ((a->offset & 0x80000000u)
                          ? cellGcmResolveLocated(0, ao) : cellGcmResolveLocated(1, ao));
            for (int k = 0; k < 3; k++)
                if (rsx_rd_bef(q + k * 4) != f0[k]) { diff++; break; }
        }
        fprintf(stderr, "[VPDUMP] a%d: %u/%d entries differ from entry 0 (%g,%g,%g)%c",
                ai, diff, cnt, f0[0], f0[1], f0[2], 10);
        /* Extent: an isosurface with little fluid is a speck, and a speck that
         * rasterizes nothing is correct, not a bug. */
        { float lo[3] = {1e30f,1e30f,1e30f}, hi[3] = {-1e30f,-1e30f,-1e30f};
          for (int v = 0; v < cnt; v++) {
              u32 ao = o0 + (u32)v * a->stride;
              const u8* q = vm_base + ((a->offset & 0x80000000u)
                            ? cellGcmResolveLocated(0, ao) : cellGcmResolveLocated(1, ao));
              for (int k = 0; k < 3; k++) { float f = rsx_rd_bef(q + k * 4);
                  if (f < lo[k]) lo[k] = f; if (f > hi[k]) hi[k] = f; } }
          u32 nnan = 0, nfin = 0;
          for (int v = 0; v < cnt; v++) {
              u32 ao = o0 + (u32)v * a->stride;
              const u8* q = vm_base + ((a->offset & 0x80000000u)
                            ? cellGcmResolveLocated(0, ao) : cellGcmResolveLocated(1, ao));
              int bad = 0;
              for (int k = 0; k < 3; k++) { float f = rsx_rd_bef(q + k * 4);
                  if (!(f == f) || f > 1e30f || f < -1e30f) bad = 1; }
              if (bad) nnan++; else nfin++;
          }
          fprintf(stderr, "[VPDUMP] a%d extent x[%g..%g] y[%g..%g] z[%g..%g]"
                          "  finite=%u nan/inf=%u%c",
                  ai, lo[0], hi[0], lo[1], hi[1], lo[2], hi[2], nfin, nnan, 10); } } }
}

static u32 upload_quads_vp(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled && !s_imm_src) return 0;   /* [saud-immdraw] */
    vp_attrs_dbg(state);
    u32 quads = count / 4;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (quads * 6 > maxv) quads = maxv / 6;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    for (u32 q = 0; q < quads; q++) {
        VPSlot c[4][16];
        for (u32 k = 0; k < 4; k++)
            read_vp_vertex(state, first + q*4 + k, c[k]);
        /* quad -> two triangles (perimeter winding) */
        static const int idx[6] = {0,1,2, 0,2,3};
        for (int t = 0; t < 6; t++) { memcpy(&out[o*16], c[idx[t]], sizeof(c[0])); o++; }
        if (env_on("VTX_DUMP", &s_env_vtx_dump)) { static int _n=0; if (PS3_LOG_FIRST(_n, 4)) {
            FILE* f = fopen("vtx_dump.txt", _n==1 ? "w" : "a");
            if (f) { for (u32 k = 0; k < 4; k++)
                fprintf(f, "q%02d v%u a0=(%.3f,%.3f,%.3f,%.3f) a8=(%.3f,%.3f)\n", _n, k,
                    c[k][0].v[0],c[k][0].v[1],c[k][0].v[2],c[k][0].v[3],
                    c[k][8].v[0],c[k][8].v[1]);
              fclose(f); } } }
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

/* Straight triangle-list upload through the VP path (gcm/cube's cube draws
 * TRIANGLES, prim 5 -- no expansion needed). */
static u32 upload_tris_vp(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    s_req_verts += count; s_req_draws++;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled && !s_imm_src) return 0;   /* [saud-immdraw] */
    vp_attrs_dbg(state);
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (count > maxv) { s_drop_draws++;
        { static int _n = 0; if (getenv("VBFULL") && PS3_LOG_FIRST(_n, 12))
            fprintf(stderr, "[VBFULL] fp=0x%X wanted %u verts, room for %u%c",
                    state->shader_program, count, maxv, 10); }
        count = maxv - (maxv % 3); }
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    { double _tv = perf_on() ? perf_now() : 0.0;
      for (u32 k = 0; k < count; k++)
          vtx_out(0, state, first + k, &out[k*16]);   /* [sf-wcfix] */
      if (perf_on()) { s_perf_vtx += perf_now() - _tv; s_perf_nverts += count; } }
    /* IDXDBG=<hex shader_program>: vertex range for that program's draws. */
    { static const char* ie = (const char*)1; static u32 iw = 0;
      if (ie == (const char*)1) { ie = getenv("IDXDBG");
          iw = ie ? (u32)strtoul(ie, NULL, 16) : 0; }
      if (iw && state->shader_program == iw) { static int _n = 0; if (PS3_LOG_FIRST(_n, 12))
          fprintf(stderr, "[IDXDBG] tris first=%u count=%u a0off=0x%X stride=%u%c",
                  first, count, state->vertex_attribs[0].offset,
                  state->vertex_attribs[0].stride, 10); } }
    /* RSX_DBG_VTX=<hex tex0 offset>: dump attribute-0 positions for the draws that
     * bind that texture. The duck's texture resolves and its 9960 draws all
     * target the backbuffer, yet none of its texels reach the screen -- so the
     * question is whether its vertices are where they should be. */
    { static const char* dv = (const char*)1; static u32 want = 0; static int n = 0;
      if (dv == (const char*)1) { dv = getenv("RSX_DBG_VTX");
                                  want = dv ? (u32)strtoul(dv, NULL, 16) : 0; }
      if (want && s_d3d.cur_texs[0].raw == want && n < 6) { n++;
        fprintf(stderr, "[DUCKVTX] first=%u count=%u", first, count);
        for (u32 k = 0; k < count && k < 4; k++)
            fprintf(stderr, "  v%u=(%.2f,%.2f,%.2f)", k,
                    out[k*16].v[0], out[k*16].v[1], out[k*16].v[2]);
        { int lo = -1, hi = -1, nz = 0;
          for (int r = 0; r < RSX_MAX_VERTEX_CONSTANTS; r++) {
              const float* m = state->vertex_constants[r];
              if (m[0] || m[1] || m[2] || m[3]) { if (lo < 0) lo = r; hi = r; nz++; }
          }
          fprintf(stderr, "  | constants: %d non-zero, slots %d..%d", nz, lo, hi); }
        fprintf(stderr, "%c", 10);
      } }
    if (env_on("VTX_DUMP", &s_env_vtx_dump) && state->surface_color_offset[0] == 0xCC0000) {
        static int _n=0; if (PS3_LOG_FIRST(_n, 1)) {
        FILE* f = fopen("vtx_dump.txt", "w");
        if (f) { fprintf(f, "G-buffer draw surf0=0x%X count=%u first=%u\n",
                         state->surface_color_offset[0], count, first);
          for (u32 k = 0; k < count && k < 30; k++)
            fprintf(f, "v%02u a0=(%.3f,%.3f,%.3f) a2=(%.3f,%.3f,%.3f) a9=(%.4f,%.4f,%.4f,%.4f)\n", k,
                out[k*16].v[0],out[k*16].v[1],out[k*16].v[2],
                out[k*16+2].v[0],out[k*16+2].v[1],out[k*16+2].v[2],
                out[k*16+9].v[0],out[k*16+9].v[1],out[k*16+9].v[2],out[k*16+9].v[3]);
          fclose(f); } } }
    s_d3d.vp_vb_offset += count * VP_VERT_STRIDE;
    return count;
}

/* Non-indexed TRIANGLE_STRIP (fan=0) / TRIANGLE_FAN (fan=1) through the VP
 * path, expanded to a triangle list. LBP's Bink movie draws its YUV quad as a
 * non-indexed 4-vertex strip (prim 6); without this it fell to the fixed-
 * function fallback with is_vp=0 (no vertex-program transform -> the quad
 * collapsed to a line) and textured=0 (the Y/U/V planes never sampled). */
/* One TRIANGLE_STRIP/FAN stream may arrive as several DRAW_ARRAYS or
 * DRAW_INDEX_ARRAY words (at most 256 each) inside one BEGIN/END. RSX
 * assembles them as a single primitive, so the run state (the last two
 * vertices, the fan pivot and the triangle parity) carries from one word to
 * the next when the ranges are contiguous. Restarting per word dropped the
 * two triangles at every boundary, leaving cracks across the terrain. */
static struct { int valid; int indexed; u32 epoch, prim, next_first, n, a, b; } s_strip_run;
static void strip_run_begin(const rsx_state* state, u32 prim, int indexed, u32 first)
{
    if (!(s_strip_run.valid && s_strip_run.indexed == indexed &&
          s_strip_run.epoch == state->begin_epoch && s_strip_run.prim == prim &&
          s_strip_run.next_first == first))
        s_strip_run.n = 0;
    s_strip_run.valid = 1; s_strip_run.indexed = indexed;
    s_strip_run.epoch = state->begin_epoch; s_strip_run.prim = prim;
}
/* Feed one vertex index into the run; returns 1 and fills tri[] when it
 * completes a triangle. Odd strip triangles swap two vertices, as before:
 * guest culling is honoured, and without the swap every second triangle is
 * back-facing (God of War HD's fullscreen 4-index quads lost a half). */
static int strip_run_push(int fan, u32 ix, u32 tri[3])
{
    int out = 0;
    const u32 n = s_strip_run.n;
    if (n >= 2) {
        if (fan) { tri[0] = s_strip_run.a; tri[1] = s_strip_run.b; tri[2] = ix; }
        else if (((n - 2) & 1) == 0) { tri[0] = s_strip_run.a; tri[1] = s_strip_run.b; tri[2] = ix; }
        else { tri[0] = s_strip_run.a; tri[1] = ix; tri[2] = s_strip_run.b; }
        out = 1;
    }
    if (n == 0) s_strip_run.a = ix;
    else if (n == 1) s_strip_run.b = ix;
    else if (fan) s_strip_run.b = ix;
    else { s_strip_run.a = s_strip_run.b; s_strip_run.b = ix; }
    s_strip_run.n = n + 1;
    return out;
}

static u32 upload_strip_vp(const rsx_state* state, u32 first, u32 count, int fan)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled && !s_imm_src) return 0;   /* [saud-immdraw] */
    /* The stream continues across contiguous DRAW_ARRAYS words of one
     * BEGIN/END (see strip_run_begin). */
    const u32 prim = fan ? RSX_PRIMITIVE_TRIANGLE_FAN : RSX_PRIMITIVE_TRIANGLE_STRIP;
    strip_run_begin(state, prim, 0, first);
    s_strip_run.next_first = first + count;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    vc_begin_draw();
    for (u32 k = 0; k < count; k++) {
        u32 tri[3];
        if (!strip_run_push(fan, first + k, tri)) continue;
        if (o + 3 > maxv) break;
        read_vp_vertex_cached(state, tri[0], &out[o*16]); o++;
        read_vp_vertex_cached(state, tri[1], &out[o*16]); o++;
        read_vp_vertex_cached(state, tri[2], &out[o*16]); o++;
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

static u32 upload_quad_strip_vp(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled && !s_imm_src) return 0;   /* [saud-immdraw] */
    if (count < 4) return 0;
    u32 quads = (count - 2) / 2;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (quads * 6 > maxv) quads = maxv / 6;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    for (u32 q = 0; q < quads; q++) {
        u32 b = first + q * 2;
        VPSlot v0[16], v1[16], v2[16], v3[16];
        read_vp_vertex(state, b + 0, v0);
        read_vp_vertex(state, b + 1, v1);
        read_vp_vertex(state, b + 2, v2);
        read_vp_vertex(state, b + 3, v3);
        memcpy(&out[(o + 0)*16], v0, sizeof(v0));
        memcpy(&out[(o + 1)*16], v1, sizeof(v1));
        memcpy(&out[(o + 2)*16], v3, sizeof(v3));
        memcpy(&out[(o + 3)*16], v0, sizeof(v0));
        memcpy(&out[(o + 4)*16], v3, sizeof(v3));
        memcpy(&out[(o + 5)*16], v2, sizeof(v2));
        o += 6;
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

/* Fetch index k from the guest index array (SET_INDEX_ARRAY_ADDRESS/_DMA:
 * dma [3:0] = location (0 local, 1 main), [7:4] = type (0 u32, 1 u16)).
 * Indices are big-endian in guest memory. */
static u32 read_guest_index(const rsx_state* st, u32 k)
{
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    int local = ((st->index_array_dma & 0xF) == 0);
    u32 base = cellGcmResolveLocated(local, st->index_array_offset);
    const u8* p = vm_base + base;
    if (((st->index_array_dma >> 4) & 0xF) == 1) {
        p += (u64)k * 2;
        return ((u32)p[0] << 8) | p[1];
    }
    p += (u64)k * 4;
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

/* Indexed variants of the VP-path uploads. */
static u32 upload_quads_vp_indexed(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled) return 0;
    u32 quads = count / 4;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (quads * 6 > maxv) quads = maxv / 6;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    vc_begin_draw();
    for (u32 q = 0; q < quads; q++) {
        VPSlot c[4][16];
        for (u32 k = 0; k < 4; k++)
            read_vp_vertex_cached(state, read_guest_index(state, first + q*4 + k), c[k]);
        static const int idx[6] = {0,1,2, 0,2,3};
        for (int t = 0; t < 6; t++) { memcpy(&out[o*16], c[idx[t]], sizeof(c[0])); o++; }
        if (env_on("VTX_DUMP", &s_env_vtx_dump)) { static int _n=0; if (PS3_LOG_FIRST(_n, 6)) {
            FILE* f = fopen("vtx_dump.txt", _n==1 ? "w" : "a");
            if (f) {
                const float* vs_ = state->viewport_scale;
                const float* vo_ = state->viewport_offset;
                fprintf(f, "iq%02d vp_scale=(%.1f,%.1f,%.3f) vp_off=(%.1f,%.1f,%.3f)\n", _n,
                        vs_[0], vs_[1], vs_[2], vo_[0], vo_[1], vo_[2]);
                for (int _c = 464; _c <= 467; _c++)
                    fprintf(f, "  c[%d]=(%.3f,%.3f,%.3f,%.3f)\n", _c,
                            state->vertex_constants[_c][0], state->vertex_constants[_c][1],
                            state->vertex_constants[_c][2], state->vertex_constants[_c][3]);
                for (u32 k = 0; k < 4; k++)
                    fprintf(f, "  v%u i%u a0=(%.3f,%.3f,%.3f,%.3f) a8=(%.3f,%.3f)\n", k,
                        read_guest_index(state, first + q*4 + k),
                        c[k][0].v[0],c[k][0].v[1],c[k][0].v[2],c[k][0].v[3],
                        c[k][8].v[0],c[k][8].v[1]);
                fclose(f);
            } } }
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

/* Indexed TRIANGLES without the list expansion: each distinct vertex of the
 * draw is converted once, straight into the vertex buffer, and the draw keeps
 * its indices (DrawIndexedInstanced). The expansion wrote 256 bytes per index
 * reference; God of War HD gameplay makes 6.4M references a second to 2.0M
 * distinct vertices, and that copy was most of the drain. A run continues
 * across the BEGIN/END batches the list path merges (count need not be a
 * multiple of 3): the batches share the run's vertices and append indices.
 * VTX_LIST=1 goes back to the expansion. */
static u32* s_ix_stamp;   /* guest index -> generation that converted it */
static u32* s_ix_slot;    /* guest index -> vertex within the run        */
static u32  s_ix_gen, s_ix_vbase, s_ix_nverts;

static int ix_on(void)
{
    static int on = -1;
    if (on < 0) on = getenv("VTX_LIST") ? 0 : 1;
    return on;
}

/* May this batch extend the indexed run of the previous record? Mirrors the
 * list path's merge test, plus the run's own buffers lining up. */
static int ix_can_continue(u32 first)
{
    if (!s_ix_run_valid || !s_d3d.merge_prev_draw || s_d3d.draw_count == 0) return 0;
    const D3D12DrawRecord* pv = &s_d3d.draws[s_d3d.draw_count - 1];
    const rsx_state* st = s_d3d.current_rsx_state;
    return pv->indexed && s_d3d.merge_first_end == first &&
           pv->fp_addr == (st ? st->shader_program : 0) &&
           pv->begin_epoch == (st ? st->begin_epoch : 0) &&
           pv->ib_first + pv->index_count == s_d3d.vp_ib_offset &&
           (s_pk_run ? (pv->vb_byte_offset == s_pk_vofs &&   /* [saud-vtxpack] */
                        s_d3d.vp_vb_offset == saud_pk_align256(s_pk_vofs + s_ix_nverts * s_pk_stride))
                     : (pv->vb_byte_offset == s_ix_vbase * VP_VERT_STRIDE &&
                        s_d3d.vp_vb_offset == (s_ix_vbase + s_ix_nverts) * VP_VERT_STRIDE));
}


/* [saud-t120prof] repeat probe: does this indexed draw repeat an earlier draw of the same batch exactly? */
static inline unsigned long long t120_mix(unsigned long long h, unsigned long long w)
{ h ^= w; h *= 0x9E3779B97F4A7C15ull; return h ^ (h >> 29); }
static unsigned long long t120_hash_bytes(unsigned long long h, const u8* p, size_t n)
{
    size_t i = 0;
    for (; i + 8 <= n; i += 8) { unsigned long long w; memcpy(&w, p + i, 8); h = t120_mix(h, w); }
    for (; i < n; i++) h = t120_mix(h, p[i]);
    return t120_mix(h, (unsigned long long)n);
}
#define T120_HT 4096u
static unsigned long long s_t120_hk[T120_HT], s_t120_ha[T120_HT];
static unsigned s_t120_hg[T120_HT], s_t120_hga[T120_HT];
static int t120_probe(const rsx_state* st, u32 first, u32 count)   /* bit0 exact repeat, bit1 same addresses */
{
    static int probe = -1;
    if (probe < 0) { const char* e = getenv("SAUD_T120PROBE"); probe = (e && atoi(e)) ? 1 : 0; }
    if (!probe || !t120_prof_on() || !st) return 0;
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    const double t0 = perf_now();
    const int local = ((st->index_array_dma & 0xF) == 0);
    const u8* ip = vm_base + cellGcmResolveLocated(local, st->index_array_offset);
    const int sixteen = (((st->index_array_dma >> 4) & 0xF) == 1);
    unsigned long long ha = 1469598103934665603ull;
    ha = t120_mix(ha, st->index_array_offset); ha = t120_mix(ha, st->index_array_dma);
    ha = t120_mix(ha, first); ha = t120_mix(ha, count); ha = t120_mix(ha, st->frequency_divider_op);
    for (int i = 0; i < 16; i++) {
        const rsx_vertex_attrib* a = &st->vertex_attribs[i];
        ha = t120_mix(ha, ((unsigned long long)a->enabled << 40) | ((unsigned long long)a->type << 32) |
                          ((unsigned long long)a->size << 24) | a->stride);
        ha = t120_mix(ha, ((unsigned long long)a->frequency << 32) | a->offset);
        ha = t120_hash_bytes(ha, (const u8*)st->vertex_data4f[i], 16);
    }
    u32 mn = 0xFFFFFFFFu, mx = 0;
    for (u32 k = 0; k < count; k++) {
        const u32 kk = first + k;
        const u32 ix = sixteen ? (((u32)ip[kk * 2] << 8) | ip[kk * 2 + 1])
                               : (((u32)ip[kk * 4] << 24) | ((u32)ip[kk * 4 + 1] << 16) | ((u32)ip[kk * 4 + 2] << 8) | ip[kk * 4 + 3]);
        if (ix < mn) mn = ix;
        if (ix > mx) mx = ix;
    }
    int r = 0;
    if (!count || mx - mn >= (1u << 20)) { s_t120_pr_skip++; s_t120_probe += perf_now() - t0; return 0; }
    const size_t isz = sixteen ? 2u : 4u;
    unsigned long long hf = t120_hash_bytes(ha, ip + (size_t)first * isz, (size_t)count * isz);
    s_t120_pr_bytes += (size_t)count * isz;
    for (int i = 0; i < 16; i++) {
        const rsx_vertex_attrib* a = &st->vertex_attribs[i];
        if (!a->enabled || a->stride == 0) continue;
        if (a->offset & 0x80000000u) { s_t120_pr_skip++; s_t120_probe += perf_now() - t0; return 0; }
        u32 n = a->size ? a->size : 4; if (n > 4) n = 4;
        const u32 eb = a->type == 6 ? 4u : n * (a->type == 2 ? 4u : (a->type == 4 || a->type == 7) ? 1u : 2u);
        const u8* b = vm_base + cellGcmResolveLocated(1, a->offset & 0x7FFFFFFFu);
        const size_t nb = (size_t)(mx - mn) * a->stride + eb;
        hf = t120_hash_bytes(hf, b + (size_t)mn * a->stride, nb);
        s_t120_pr_bytes += nb;
    }
    const u32 bf = (u32)(hf ^ (hf >> 32)) & (T120_HT - 1u), ba = (u32)(ha ^ (ha >> 32)) & (T120_HT - 1u);
    if (s_t120_hg[bf] == s_t120_batch && s_t120_hk[bf] == hf) r |= 1;
    if (s_t120_hga[ba] == s_t120_batch && s_t120_ha[ba] == ha) r |= 2;
    s_t120_hg[bf] = s_t120_batch; s_t120_hk[bf] = hf; s_t120_hga[ba] = s_t120_batch; s_t120_ha[ba] = ha;
    s_t120_pr_draws++;
    s_t120_probe += perf_now() - t0;
    return r;
}
/* [saud-t124-reuse] T-124 (2026-12-04). Measured in inFamous heavy frames (T-124 Phase 1): about 71 % of the vertices
 * the indexed-triangle path decodes are exact repeats of vertices already decoded earlier in the same frame (same
 * guest address, same layout, identical decoded record), and about 71 % of the probed draws repeat an earlier draw of
 * the same batch byte for byte (the same mesh drawn again by another pass). Such a call does not need to walk its
 * indices, decode its vertices or write anything: the records and indices the earlier call wrote are still in this
 * batch's vertex and index buffers (both are append-only until the batch is reset, and every reset bumps s_pk_gen).
 * Key = 128-bit hash (two independent 64-bit lanes) of everything the decode reads or depends on: the fetch plan
 * (slot, format, size, stride, host base or MAIN offset and the resolved MAIN pages), the 16-slot constant template,
 * the packed/classic choice and slot mask, the index array (location, format, first, count and its raw bytes) and
 * the raw guest bytes of every enabled array over the draw's index span [min, max]. A hit re-points the draw record
 * at the earlier call's records and indices (ib_first = that call's first index), so the GPU reads bit-identical
 * input. Only fetch-plan draws (vf_plan) are keyed; RSX_CAP / VP_TESTTRI / VTX_DUMP turn it off.
 * [saud-t123-t124def] T-123 (2026-12-04): OFF by default (2 of 4 cached 45 s runs showed dark diagonal beams that never
 * appear without it). SAUD_T124_REUSE_ON=1 opts in; SAUD_T124_OFF=1 (master switch) or SAUD_T124_REUSE_OFF=1 still force
 * the old path for every call, also over SAUD_T124_REUSE_ON=1. */
static int saud_t124_reuse_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* m = getenv("SAUD_T124_OFF"); const char* e = getenv("SAUD_T124_REUSE_OFF");
        const char* on = getenv("SAUD_T124_REUSE_ON");   /* [saud-t123-t124def] opt-in */
        v = ((m && atoi(m)) || (e && atoi(e))) ? 0 : ((on && atoi(on)) ? 1 : 0);
        if (getenv("RSX_CAP") || getenv("VP_TESTTRI") || getenv("VTX_DUMP")) v = 0;
        fprintf(stderr, "[saud-t124-reuse] exact repeat reuse of indexed-triangle vertex records %s%c",
                v ? "ON (SAUD_T124_REUSE_ON=1)" : "OFF (default; SAUD_T124_REUSE_ON=1 = opt in; SAUD_T124_OFF=1 / SAUD_T124_REUSE_OFF=1 or RSX_CAP / VP_TESTTRI / VTX_DUMP force off)", 10);
    }
    return v;
}
typedef struct { unsigned long long k0, k1; u32 gen, pk, vofs, stride, cofs, mask, vbase, nverts, ibf, count; } T124Ent;
#define T124_RB 14
static T124Ent s_t124_tab[1u << T124_RB];
#define T124_K1 0x9E3779B97F4A7C15ull
#define T124_K2 0xC2B2AE3D27D4EB4Full
static inline void t124_w(unsigned long long* a, unsigned long long* b, unsigned long long w)
{
    unsigned long long x = (*a ^ w) * T124_K1; *a = x ^ (x >> 29);
    unsigned long long y = (*b + w) * T124_K2; *b = y ^ (y >> 31) ^ (y << 7);
}
static void t124_bytes(unsigned long long* a, unsigned long long* b, const u8* p, size_t n)
{
    unsigned long long x = *a, y = *b; size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        unsigned long long w; memcpy(&w, p + i, 8);
        x = (x ^ w) * T124_K1; x ^= x >> 29;
        y = (y + w) * T124_K2; y ^= (y >> 31) ^ (y << 7);
    }
    if (i < n) { unsigned long long w = 0; memcpy(&w, p + i, n - i); x = (x ^ w) * T124_K1; x ^= x >> 29; y = (y + w) * T124_K2; y ^= (y >> 31) ^ (y << 7); }
    *a = x; *b = y;
    t124_w(a, b, (unsigned long long)n);
}
/* element bytes vf_decode reads for one vertex of an array */
static inline u32 t124_elem_bytes(u32 type, u32 n)
{
    if (type == 6) return 4u;
    if (type == 4 || type == 7) return n;
    if (type == 1 || type == 3 || type == 5) return 2u * n;
    return 4u * n;   /* 2 and every other type: big-endian float32 */
}
typedef struct { const u8* p; size_t n; } T124Rng;
static int t124_rng_cmp(const void* x, const void* y)
{
    const T124Rng* a = (const T124Rng*)x; const T124Rng* b = (const T124Rng*)y;
    return a->p < b->p ? -1 : (a->p > b->p ? 1 : 0);
}
/* 1 = key computed into k[0..1]; 0 = this call is not keyed (it takes the normal path). Needs a vf_plan of this draw. */
static int t124_key(const rsx_state* st, u32 first, u32 count, int pk, u32 pmask, unsigned long long* k)
{
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    if (!s_vf.ok || !count || !vm_base) return 0;
    const int local = ((st->index_array_dma & 0xF) == 0);
    const u8* ip = vm_base + cellGcmResolveLocated(local, st->index_array_offset);
    const int sixteen = (((st->index_array_dma >> 4) & 0xF) == 1);
    u32 mn = 0xFFFFFFFFu, mx = 0;
    if (sixteen) {
        const u8* q = ip + (size_t)first * 2u;
        for (u32 i = 0; i < count; i++) { const u32 ix = ((u32)q[2u * i] << 8) | q[2u * i + 1u]; mn = ix < mn ? ix : mn; mx = ix > mx ? ix : mx; }
    } else {
        const u8* q = ip + (size_t)first * 4u;
        for (u32 i = 0; i < count; i++) {
            const u32 ix = ((u32)q[4u * i] << 24) | ((u32)q[4u * i + 1u] << 16) | ((u32)q[4u * i + 2u] << 8) | q[4u * i + 3u];
            mn = ix < mn ? ix : mn; mx = ix > mx ? ix : mx; }
    }
    if (mx >= (1u << 20)) return 0;   /* the run would be abandoned anyway */
    unsigned long long a = 0x243F6A8885A308D3ull, b = 0x13198A2E03707344ull;
    t124_w(&a, &b, ((unsigned long long)st->index_array_offset << 32) | st->index_array_dma);
    t124_w(&a, &b, ((unsigned long long)first << 32) | count);
    t124_w(&a, &b, ((unsigned long long)(u32)pk << 48) | ((unsigned long long)(u32)s_vf.ne << 32) | pmask);
    t124_w(&a, &b, ((unsigned long long)st->frequency_divider_op << 32) | (u32)sixteen);
    t124_bytes(&a, &b, (const u8*)s_vf.tmpl, sizeof s_vf.tmpl);
    T124Rng r[64]; int nr = 0;
    for (int j = 0; j < s_vf.ne; j++) {
        const VFAttr* f = &s_vf.a[j];
        t124_w(&a, &b, ((unsigned long long)(u32)f->slot << 56) | ((unsigned long long)f->type << 48) |
                       ((unsigned long long)f->n << 40) | ((unsigned long long)(u32)f->main << 32) | f->stride);
        t124_w(&a, &b, f->main ? (unsigned long long)f->aoff : (unsigned long long)(uintptr_t)f->base);
        const unsigned long long len = (unsigned long long)(mx - mn) * f->stride + t124_elem_bytes(f->type, f->n);
        if (!f->main) {
            if (nr >= 64) return 0;
            r[nr].p = f->base + (size_t)mn * f->stride; r[nr].n = (size_t)len; nr++;
        } else {
            unsigned long long off = (unsigned long long)f->aoff + (unsigned long long)mn * f->stride;
            const unsigned long long end = off + len;
            if (end > 0xFFFFFFFFull) return 0;
            while (off < end) {
                const unsigned long long pe = ((off >> 20) + 1ull) << 20;
                const unsigned long long ce = end < pe ? end : pe;
                const u8* pg = vm_base + cellGcmResolveLocated(0, (u32)((off >> 20) << 20));
                if (nr >= 64) return 0;
                r[nr].p = pg + (off & 0xFFFFFull); r[nr].n = (size_t)(ce - off); nr++;
                t124_w(&a, &b, (unsigned long long)(uintptr_t)pg);
                off = ce;
            }
        }
    }
    /* union of the byte ranges: interleaved arrays share one buffer, so hash each guest byte once */
    qsort(r, (size_t)nr, sizeof r[0], t124_rng_cmp);
    int w = 0;
    for (int i = 0; i < nr; i++) {
        if (w && r[i].p <= r[w - 1].p + r[w - 1].n) {
            const u8* e = r[i].p + r[i].n;
            if (e > r[w - 1].p + r[w - 1].n) r[w - 1].n = (size_t)(e - r[w - 1].p);
        } else r[w++] = r[i];
    }
    const size_t isz = sixteen ? 2u : 4u;
    t124_bytes(&a, &b, ip + (size_t)first * isz, (size_t)count * isz);
    s_t124_hbytes += (size_t)count * isz;
    for (int i = 0; i < w; i++) {
        t124_w(&a, &b, (unsigned long long)(uintptr_t)r[i].p);
        t124_bytes(&a, &b, r[i].p, r[i].n);
        s_t124_hbytes += r[i].n;
    }
    k[0] = a; k[1] = b;
    return 1;
}
static inline T124Ent* t124_slot(const unsigned long long* k)
{
    return &s_t124_tab[(u32)((k[0] ^ (k[1] >> 17)) & ((1u << T124_RB) - 1u))];
}

/* Returns the number of indices written; 0 means "use the list path". */
static u32 upload_tris_vp_ix(const rsx_state* state, u32 first, u32 count, int* pcont)
{
    int cont = *pcont;   /* [saud-vtxpack] may be cleared below: the batch then starts a new run */
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    if (!state || !vm_base || !s_d3d.vp_vb_mapped || !s_d3d.vp_ib_mapped) return 0;
    if (!state->vertex_attribs[0].enabled || !count) return 0;
    if (s_d3d.vp_ib_offset + count > VP_MAX_INDICES) return 0;
    if (!s_ix_stamp) {
        s_ix_stamp = (u32*)calloc(1u << 20, sizeof(u32));
        s_ix_slot  = (u32*)malloc((1u << 20) * sizeof(u32));
        if (!s_ix_stamp || !s_ix_slot) return 0;
    }
    const int vfast = vf_plan(state);   /* [sf-vfetch] */
    /* [saud-vtxpack] pack when the fetch plan covers the draw and leaves at least one slot constant */
    int pk = 0; u32 pmask = 0;
    if (vfast && saud_vtxpack_on() && s_vf.ne > 0 && s_vf.ne < 16) {
        pk = 1;
        for (int _k = 0; _k < s_vf.ne; _k++) pmask |= 1u << s_vf.a[_k].slot;
    }
    if (cont && (pk != s_pk_run ||
                 (pk && (pmask != s_pk_mask || memcmp(s_pk_tmpl, s_vf.tmpl, sizeof s_pk_tmpl) != 0)))) {
        cont = 0; *pcont = 0;   /* different record layout: this batch starts its own run */
    }
    unsigned long long _rk[2] = {0, 0}; int _rkey = 0;   /* [saud-t124-reuse] */
    s_t124_hit = 0;
    if (vfast && saud_t124_reuse_on()) {
        s_t124_calls++;
        _rkey = t124_key(state, first, count, pk, pmask, _rk);
        if (_rkey) {
            s_t124_keyed++;
            const T124Ent* e = t124_slot(_rk);
            if (e->gen == s_pk_gen && e->k0 == _rk[0] && e->k1 == _rk[1] && e->count == count && e->pk == (u32)pk) {
                /* the earlier call's records and indices are still in this batch: point the draw at them */
                s_pk_run = (int)e->pk; s_pk_vofs = e->vofs; s_pk_stride = e->stride; s_pk_cofs = e->cofs; s_pk_mask = e->mask;
                s_ix_vbase = e->vbase; s_ix_nverts = e->nverts;
                s_t124_hit = 1; s_t124_hit_ibf = e->ibf;
                s_ix_run_valid = 0;   /* nothing may be appended to the reused range */
                /* [saud-t124-merge] consecutive hits that replay consecutive calls of one earlier run extend the
                 * previous record (same merge rules as ix_can_continue, plus: the reused indices follow the
                 * record's indices and the record reads the same vertex range with the same layout) */
                int _mg = 0;
                if (s_d3d.merge_prev_draw && s_d3d.draw_count > 0 && s_d3d.merge_first_end == first) {
                    const D3D12DrawRecord* pv = &s_d3d.draws[s_d3d.draw_count - 1];
                    const SaudPkRec* pr = &s_pk_rec[s_d3d.draw_count - 1];
                    _mg = pv->indexed && pv->fp_addr == state->shader_program && pv->begin_epoch == state->begin_epoch &&
                          pv->ib_first + pv->index_count == e->ibf &&
                          (e->pk ? (pr->gen == s_pk_gen && pr->vbo == e->vofs && pr->ibf == pv->ib_first &&
                                    pv->vb_byte_offset == e->vofs && pr->stride == e->stride && pr->cofs == e->cofs && pr->mask == e->mask)
                                 : (pr->gen != s_pk_gen && pv->vb_byte_offset == e->vbase * VP_VERT_STRIDE));
                    if (_mg && pv->vertex_count > s_ix_nverts) s_ix_nverts = pv->vertex_count;
                }
                if (_mg) s_t124_merged++;
                *pcont = _mg;
                s_t124_hits++; s_t124_hit_refs += count; s_t124_hit_verts += e->nverts;
                return count;
            }
        }
    }
    u8* const vbytes = (u8*)s_d3d.vp_vb_mapped + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE;
    const u32 vb_cap = MAX_VERTICES * VP_VERT_STRIDE;
    if (!cont) {
        if (++s_ix_gen == 0) { memset(s_ix_stamp, 0, (1u << 20) * sizeof(u32)); s_ix_gen = 1; }
        s_ix_vbase  = s_d3d.vp_vb_offset / VP_VERT_STRIDE;
        s_ix_nverts = 0;
        s_pk_run = pk;
        if (pk) {   /* [saud-vtxpack] the run's constant template, then its compact records */
            if (s_d3d.vp_vb_offset + 256u + 256u + (u32)s_vf.ne * 16u > vb_cap) { s_ix_run_valid = 0; s_pk_run = 0; return 0; }
            s_pk_stride = (u32)s_vf.ne * 16u;
            s_pk_mask = pmask;
            memcpy(s_pk_tmpl, s_vf.tmpl, sizeof s_pk_tmpl);
            s_pk_cofs = s_d3d.vp_vb_offset;
            memcpy(vbytes + s_pk_cofs, s_vf.tmpl, 256u);
            s_pk_vofs = s_pk_cofs + 256u;
            s_pk_runs++;
        }
    }
    VPSlot* vb = (VPSlot*)vbytes;
    u32* ib = (u32*)s_d3d.vp_ib_mapped + (u64)s_d3d.vp_parity * VP_MAX_INDICES + s_d3d.vp_ib_offset;
    const int local = ((state->index_array_dma & 0xF) == 0);
    const u8* ip = vm_base + cellGcmResolveLocated(local, state->index_array_offset);
    const int sixteen = (((state->index_array_dma >> 4) & 0xF) == 1);
    const int _t120r = cont ? 0 : t120_probe(state, first, count);   /* [saud-t120prof] */
    u32 n = s_ix_nverts;
    const int _t124 = t124p_on() && t120_prof_on();   /* [saud-t124prof] */
    const unsigned long long _t124f = _t124 ? __rdtsc() : 0; u32 _t124mn = 0xFFFFFFFFu, _t124mx = 0;
    unsigned long long _t124lk = 0;
    if (_t124) { _t124lk = 0xCBF29CE484222325ull ^ ((unsigned long long)s_pk_run << 1) ^ vfast;
        for (int _k = 0; vfast && _k < s_vf.ne; _k++) _t124lk = (_t124lk ^ (((unsigned long long)s_vf.a[_k].slot << 40) |
            ((unsigned long long)s_vf.a[_k].type << 32) | ((unsigned long long)s_vf.a[_k].n << 24) | s_vf.a[_k].stride)) * 0x100000001B3ull; }
    for (u32 k = 0; k < count; k++) {
        const u32 kk = first + k;
        const u32 ix = sixteen ? (((u32)ip[kk * 2] << 8) | ip[kk * 2 + 1])
                               : (((u32)ip[kk * 4] << 24) | ((u32)ip[kk * 4 + 1] << 16) |
                                  ((u32)ip[kk * 4 + 2] << 8) | ip[kk * 4 + 3]);
        if (ix >= (1u << 20) ||
            (s_pk_run ? ((unsigned long long)s_pk_vofs + (unsigned long long)(n + 1u) * s_pk_stride + 255u > vb_cap)
                      : (s_ix_vbase + n >= MAX_VERTICES))) {
            /* Out of range for the tables, or the buffer is full: abandon the
             * run; nothing of it is published, the list path takes the draw. */
            s_ix_run_valid = 0;
            s_pk_run = 0;   /* [saud-vtxpack] vp_vb_offset was not moved, so the list path starts where this run did */
            if (++s_ix_gen == 0) { memset(s_ix_stamp, 0, (1u << 20) * sizeof(u32)); s_ix_gen = 1; }
            return 0;
        }
        if (_t124) { if (ix < _t124mn) _t124mn = ix; if (ix > _t124mx) _t124mx = ix; }
        if (s_ix_stamp[ix] != s_ix_gen) {
            s_ix_stamp[ix] = s_ix_gen;
            s_ix_slot[ix] = n;
            const unsigned long long _t124d = _t124 ? __rdtsc() : 0;   /* [saud-t124prof] */
            if (s_pk_run) {   /* [saud-vtxpack] decode in cached memory, one sequential copy of the enabled slots */
                VPSlot tmp[16];
                s_t120_nvtx++;
                if (t128_vf_on()) vf_decode_pk(ix, tmp);   /* [saud-t128-vf] straight into the compact record */
                else {
                vf_decode(ix, s_vf.stage);
                for (int _k = 0; _k < s_vf.ne; _k++) tmp[_k] = s_vf.stage[s_vf.a[_k].slot];
                }
                memcpy(vbytes + s_pk_vofs + (u64)n * s_pk_stride, tmp, s_pk_stride);
            } else
            vtx_out(vfast, state, ix, &vb[(u64)(s_ix_vbase + n) * 16]);   /* [sf-vfetch][sf-wcfix] */
            if (_t124) {   /* [saud-t124prof] */
                s_t124_dec_tsc += __rdtsc() - _t124d;
                if (vfast) {
                    const VFAttr* _f0 = &s_vf.a[0];
                    const unsigned long long _ad = s_vf.ne ? (unsigned long long)(uintptr_t)(_f0->main ? (const u8*)(uintptr_t)(_f0->aoff + ix * _f0->stride) : _f0->base + (size_t)ix * _f0->stride) : ix;
                    for (int _k = 0; _k < s_vf.ne; _k++) { const u32 _ty = s_vf.a[_k].type & 7u, _sz = s_vf.a[_k].n & 7u; if (_sz <= 4) s_t124_fmt[_ty][_sz]++; }
                    if (s_t124p >= 2) { const unsigned long long _tn0 = __rdtsc();
                    VPSlot _rec[16]; for (int _k = 0; _k < s_vf.ne; _k++) _rec[_k] = s_vf.stage[s_vf.a[_k].slot];
                    t124p_note(_ad ^ _t124lk, _rec, (size_t)s_vf.ne * sizeof(VPSlot));
                    s_t124_note_tsc += __rdtsc() - _tn0; }
                } else s_t124_slow++;
            }
            n++;
        }
        ib[k] = s_ix_slot[ix];
    }
    if (_t124) { s_t124_fn_tsc += __rdtsc() - _t124f; s_t124_refs += count; s_t124_uniq += n - s_ix_nverts;
                 if (!cont) s_t124_runs++; if (count) s_t124_span += _t124mx - _t124mn + 1; }
    if (!cont && t120_prof_on()) { s_t120_pr_verts += n - s_ix_nverts;   /* [saud-t120prof] */
        if (_t120r & 1) { s_t120_pr_hit++; s_t120_pr_hitv += n - s_ix_nverts; }
        if (_t120r & 2) { s_t120_pr_ahit++; s_t120_pr_ahitv += n - s_ix_nverts; } }
    if (s_pk_run) {   /* [saud-vtxpack] keep vp_vb_offset 256-aligned for the other paths (they address in 256-byte units) */
        s_pk_vtx += n - s_ix_nverts;
        s_pk_bytes += (unsigned long long)(n - s_ix_nverts) * s_pk_stride;
        s_d3d.vp_vb_offset = saud_pk_align256(s_pk_vofs + n * s_pk_stride);
    } else
    s_d3d.vp_vb_offset += (n - s_ix_nverts) * VP_VERT_STRIDE;
    s_ix_nverts = n;
    s_d3d.vp_ib_offset += count;
    s_ix_run_valid = 1;
    if (_rkey) {   /* [saud-t124-reuse] remember where this call's records and indices are */
        T124Ent* e = t124_slot(_rk);
        e->k0 = _rk[0]; e->k1 = _rk[1]; e->gen = s_pk_gen; e->pk = (u32)s_pk_run;
        e->vofs = s_pk_vofs; e->stride = s_pk_stride; e->cofs = s_pk_cofs; e->mask = s_pk_mask;
        e->vbase = s_ix_vbase; e->nverts = n; e->ibf = s_d3d.vp_ib_offset - count; e->count = count;
    }
    return count;
}

static u32 upload_tris_vp_indexed(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    s_req_verts += count; s_req_draws++;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled) return 0;
    vp_attrs_dbg(state);
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (count > maxv) { s_drop_draws++;
        { static int _n = 0; if (getenv("VBFULL") && PS3_LOG_FIRST(_n, 12))
            fprintf(stderr, "[VBFULL] fp=0x%X wanted %u verts, room for %u%c",
                    state->shader_program, count, maxv, 10); }
        count = maxv - (maxv % 3); }
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    { double _tv = perf_on() ? perf_now() : 0.0;
      vc_begin_draw();
      for (u32 k = 0; k < count; k++)
          read_vp_vertex_cached(state, read_guest_index(state, first + k), &out[k*16]);
      if (perf_on()) { s_perf_vtx += perf_now() - _tv; s_perf_nverts += count; } }
    /* IDXDBG=<hex shader_program>: index range for that program's draws. An
     * index past the vertex array reads unmapped guest memory as zero, which
     * shows up as a spike triangle with a zero texcoord, not as a missing draw. */
    { static const char* ie = (const char*)1; static u32 iw = 0;
      if (ie == (const char*)1) { ie = getenv("IDXDBG");
          iw = ie ? (u32)strtoul(ie, NULL, 16) : 0; }
      if (iw && state->shader_program == iw) { static int _n = 0; if (PS3_LOG_FIRST(_n, 12)) {
          u32 lo = 0xFFFFFFFFu, hi = 0;
          for (u32 k = 0; k < count; k++) { u32 ix = read_guest_index(state, first + k);
              if (ix < lo) lo = ix; if (ix > hi) hi = ix; }
          fprintf(stderr, "[IDXDBG] first=%u count=%u idx=[%u..%u] dma=0x%X a0off=0x%X stride=%u%c",
                  first, count, lo, hi, state->index_array_dma,
                  state->vertex_attribs[0].offset, state->vertex_attribs[0].stride, 10); } } }
    /* DBG_LOCK tracking: projected centroid of this mesh, updated every draw. */
    { static const char* dl = (const char*)1; static u32 wantl = 0; static int mvpb = 256;
      if (dl == (const char*)1) { dl = getenv("RSX_DBG_VTX");
                                  wantl = dl ? (u32)strtoul(dl, NULL, 16) : 0;
                                  const char* mb = getenv("MVP_BASE");
                                  if (mb) mvpb = atoi(mb); }
      /* RSX_DBG_TRACK=1 tracks the content-identified duck without needing its
       * offset passed in (VRAM offsets move between runs). Re-read every call:
       * s_duck_raw is filled by the texture upload, which happens AFTER the
       * first draws, so caching it once left the tracker watching offset 0. */
      { static int dtrk = -1;
        if (dtrk < 0) { const char* e = getenv("RSX_DBG_TRACK"); dtrk = e ? atoi(e) : 0; }
        if (dtrk && s_duck_raw) wantl = s_duck_raw; }
      /* RSX_DBG_PICK=<first>: track ONLY the draw with that starting index. The
       * mesh is one big vertex buffer sliced into 256-index chunks, so averaging
       * across all of them converges on the centre of the whole field -- which is
       * where there is nothing in particular. A single slice is a stable target
       * and can be magnified without drifting off it. */
      static int pick = -1, pick_read = 0;
      if (!pick_read) { const char* e = getenv("RSX_DBG_PICK"); pick = e ? atoi(e) : -2; pick_read = 1; }
      if (wantl && s_d3d.cur_texs[0].raw == wantl && count
          && (pick == -2 || (int)first == pick)) {
          double sx = 0, sy = 0, sz = 0;
          for (u32 k = 0; k < count; k++) {
              sx += out[k*16].v[0]; sy += out[k*16].v[1]; sz += out[k*16].v[2];
          }
          float v[4] = { (float)(sx/count), (float)(sy/count), (float)(sz/count), 1.0f };
          float clip[4];
          for (int r = 0; r < 4; r++) {
              const float* m = state->vertex_constants[mvpb + r];
              clip[r] = m[0]*v[0] + m[1]*v[1] + m[2]*v[2] + m[3]*v[3];
          }
          if (clip[3] > 1e-6f) {
              float nx = clip[0]/clip[3], ny = clip[1]/clip[3];
              if (nx > -2.0f && nx < 2.0f && ny > -2.0f && ny < 2.0f) {
                  s_lock_sx += nx; s_lock_sy += ny; s_lock_n++;
                  if (!s_lock_valid) {        /* seed so frame 1 is usable */
                      s_lock_x = nx; s_lock_y = ny; s_lock_valid = 1;
                  }
              }
          }
      } }
    /* RSX_DBG_SCALE=<f>: multiply attribute-0 positions for the draws binding
     * RSX_DBG_VTX's texture. The duck's object-space bbox is ~0.2 units and its
     * draws rasterize only a few dozen pixels per frame -- sub-pixel. Growing it
     * about its own origin tests the rest of the chain (index buffer, texture,
     * per-draw transform): if a duck-shaped, duck-coloured object appears, only
     * the scale is wrong. Diagnostic. */
    { static const char* ds = (const char*)1; static float sc = 0.0f;
      if (ds == (const char*)1) { ds = getenv("RSX_DBG_SCALE");
                                  sc = ds ? (float)atof(ds) : 0.0f; }
      static const char* dv2 = (const char*)1; static u32 want2 = 0;
      if (dv2 == (const char*)1) { dv2 = getenv("RSX_DBG_VTX");
                                   want2 = dv2 ? (u32)strtoul(dv2, NULL, 16) : 0; }
      if (sc > 0.0f && want2 && s_d3d.cur_texs[0].raw == want2 && count) {
        /* Magnify about a FIXED point captured from the first tracked draw, not
         * about each chunk's own centre -- recentring per chunk would stack every
         * chunk of the mesh on top of the others. Combined with VP_BYPASS (which
         * maps attribute 0 straight to clip space) this renders the mesh's real
         * geometry and texture at a readable size. */
        /* RSX_DBG_RECENTER=1: recentre EVERY chunk on its own centroid, overlaying
         * them. If each chunk is one instance of the same mesh they align into a
         * single silhouette; if they are arbitrary slices of one big mesh they
         * smear. Either way the answer is visible at a glance. */
        static int recen = -1;
        if (recen < 0) { const char* e = getenv("RSX_DBG_RECENTER"); recen = e ? atoi(e) : 0; }
        static int have_c = 0; static float ox = 0, oy = 0, oz = 0;
        if (!have_c || recen) {
            double sx = 0, sy = 0, sz = 0;
            for (u32 k = 0; k < count; k++) {
                sx += out[k*16].v[0]; sy += out[k*16].v[1]; sz += out[k*16].v[2];
            }
            ox = (float)(sx/count); oy = (float)(sy/count); oz = (float)(sz/count);
            have_c = 1;
        }
        for (u32 k = 0; k < count; k++) {
            /* RSX_DBG_SHIFT="dx,dy": nudge after scaling. VP_BYPASS applies the
             * guest's posoffset, so a recentred mesh does not land at screen
             * centre -- without this the magnified geometry sits clipped against
             * the top edge. */
            static int shf = -1; static float dx = 0.0f, dy = 0.0f;
            if (shf < 0) { const char* e = getenv("RSX_DBG_SHIFT");
                           if (e) { double a=0,b=0; sscanf(e, "%lf,%lf", &a, &b);
                                    dx = (float)a; dy = (float)b; }
                           shf = 1; }
            out[k*16].v[0] = (out[k*16].v[0] - ox) * sc + dx;
            out[k*16].v[1] = (out[k*16].v[1] - oy) * sc + dy;
            /* Leave z alone: under VP_BYPASS the object z maps straight to clip
             * z, so scaling it walks the geometry out of the depth range and
             * everything clips away. */
            (void)oz;
        }
      } }
    /* RSX_DBG_VTX=<hex tex0 offset>: attribute-0 positions for the draws binding
     * that texture (see upload_tris_vp). The duck's meshes are indexed, so this
     * is the copy that actually fires for it. */
    { static const char* dv = (const char*)1; static u32 want = 0; static int n = 0;
      if (dv == (const char*)1) { dv = getenv("RSX_DBG_VTX");
                                  want = dv ? (u32)strtoul(dv, NULL, 16) : 0; }
      if (want && s_d3d.cur_texs[0].raw == want && n < 8) { n++;
        float mnx=1e30f,mny=1e30f,mnz=1e30f,mxx=-1e30f,mxy=-1e30f,mxz=-1e30f;
        for (u32 k = 0; k < count; k++) {
            float x=out[k*16].v[0], y=out[k*16].v[1], z=out[k*16].v[2];
            if (x<mnx)mnx=x; if (y<mny)mny=y; if (z<mnz)mnz=z;
            if (x>mxx)mxx=x; if (y>mxy)mxy=y; if (z>mxz)mxz=z;
        }
        const rsx_vertex_attrib* _a3 = &state->vertex_attribs[3];
        fprintf(stderr, "[DUCKVTX] a3(en=%d type=%u size=%u stride=%u off=0x%08X freq=%u)"
                        " -> col0 v0=(%.3f %.3f %.3f %.3f)%c",
                _a3->enabled, _a3->type, _a3->size, _a3->stride, _a3->offset,
                _a3->frequency,
                out[3].v[0], out[3].v[1], out[3].v[2], out[3].v[3], 10);
        const rsx_vertex_attrib* _a0 = &state->vertex_attribs[0];
        fprintf(stderr, "[DUCKVTX] first=%u count=%u a0(type=%u size=%u stride=%u off=0x%08X)"
                        " obj-bbox x[%.3f,%.3f] y[%.3f,%.3f] z[%.3f,%.3f]%c",
                first, count, _a0->type, _a0->size, _a0->stride, _a0->offset,
                mnx,mxx, mny,mxy, mnz,mxz, 10);
        /* Project the object-space bbox corners through the first four transform
         * constants (the conventional MVP rows) and report NDC. Sub-pixel output
         * with correct vertices means the placement transform is the problem, and
         * the NDC extent says by how much. */
        { float cx=(mnx+mxx)*0.5f, cy=(mny+mxy)*0.5f, cz=(mnz+mxz)*0.5f;
          /* This title's Cg programs keep their MVP at c[256..259], not c[0..3]
           * (see the vp_uses_c03 note); projecting through c0 reported zeros. */
          static int MVP = -1;
          if (MVP < 0) { const char* e = getenv("MVP_BASE"); MVP = e ? atoi(e) : 256; }
          float v[4] = { cx, cy, cz, 1.0f };
          float clip[4];
          for (int r = 0; r < 4; r++) {
              const float* m = state->vertex_constants[MVP + r];
              clip[r] = m[0]*v[0] + m[1]*v[1] + m[2]*v[2] + m[3]*v[3];
          }
          float ex[4];
          { float e[4] = { mxx-cx, mxy-cy, mxz-cz, 0.0f };
            for (int r = 0; r < 4; r++) {
                const float* m = state->vertex_constants[MVP + r];
                ex[r] = m[0]*e[0] + m[1]*e[1] + m[2]*e[2];
            } }
          { int lo = -1, hi = -1, nz = 0;
            for (int r = 0; r < RSX_MAX_VERTEX_CONSTANTS; r++) {
                const float* m = state->vertex_constants[r];
                if (m[0] || m[1] || m[2] || m[3]) { if (lo < 0) lo = r; hi = r; nz++; }
            }
            fprintf(stderr, "[DUCKVTX]   constants: %d non-zero, slots %d..%d;", nz, lo, hi);
            for (int r = (lo < 0 ? 0 : lo); r < (lo < 0 ? 0 : lo) + 4 && r < RSX_MAX_VERTEX_CONSTANTS; r++)
                fprintf(stderr, " c%d=(%.3f %.3f %.3f %.3f)", r,
                        state->vertex_constants[r][0], state->vertex_constants[r][1],
                        state->vertex_constants[r][2], state->vertex_constants[r][3]);
            fprintf(stderr, "%c", 10); }
          fprintf(stderr, "[DUCKVTX]   mvp0=(%.3f %.3f %.3f %.3f) clip=(%.3f %.3f %.3f w=%.3f)",
                  state->vertex_constants[MVP][0], state->vertex_constants[MVP][1],
                  state->vertex_constants[MVP][2], state->vertex_constants[MVP][3],
                  clip[0], clip[1], clip[2], clip[3]);
          if (clip[3] > 1e-6f)
              fprintf(stderr, " ndc=(%.4f %.4f) half-extent-px=(%.2f %.2f)",
                      clip[0]/clip[3], clip[1]/clip[3],
                      ex[0]/clip[3]*640.0f, ex[1]/clip[3]*360.0f);
          fprintf(stderr, "%c", 10); }
      } }
    /* IDX_DBG=<N>: the first indices and the position they resolve to. An index
     * buffer read with the wrong element size or base yields huge indices and
     * degenerate triangles -- an INDEXED mesh vanishes while non-indexed
     * geometry in the same scene renders fine. */
    { static int cap = -1, n = 0;
      if (cap < 0) { const char* e = getenv("IDX_DBG"); cap = e ? atoi(e) : 0; }
      if (cap && n < cap && count >= 3) { n++;
        extern u32 cellGcmResolveOffset(u32);
        const rsx_vertex_attrib* a0 = &state->vertex_attribs[0];
        u32 vbase = cellGcmResolveOffset(a0->offset & 0x7FFFFFFFu);
        u32 nz = 0; for (u32 q = 0; q < 0x1000u; q += 29) if (vm_base[vbase + q]) nz++;
        fprintf(stderr, "[IDX] idxoff=0x%X idx: %u %u %u | a0 off=0x%08X(->0x%08X nz=%u/142)"
                        " stride=%u size=%u type=%u  pos0=(%g %g %g)%c",
                state->index_array_offset,
                read_guest_index(state, first), read_guest_index(state, first+1),
                read_guest_index(state, first+2),
                a0->offset, vbase, nz, a0->stride, a0->size, a0->type,
                out[0].v[0], out[0].v[1], out[0].v[2], 10); } }
    s_d3d.vp_vb_offset += count * VP_VERT_STRIDE;
    return count;
}

/* Indexed TRIANGLE_STRIP / TRIANGLE_FAN, expanded CPU-side into a triangle
 * list (the whole VP path draws lists). DeferredShading's spline tube meshes
 * -- the octopus tentacles -- are indexed strips. Primitive restart
 * (SET_RESTART_INDEX_ENABLE/_INDEX) ends the run at the sentinel with no
 * connecting triangle; RPCS3's rule applies: a 16-bit index buffer disables
 * restart when the sentinel does not fit in 16 bits. Dynasty Warriors:
 * Strikeforce draws its village and terrain as 0xFFFF-cut strips; reading the
 * sentinel as vertex 65535 produced the giant garbage triangles. */
static u32 upload_strip_vp_indexed(const rsx_state* state, u32 first, u32 count, int fan)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled) return 0;
    const u32 prim = fan ? RSX_PRIMITIVE_TRIANGLE_FAN : RSX_PRIMITIVE_TRIANGLE_STRIP;
    strip_run_begin(state, prim, 1, first);
    s_strip_run.next_first = first + count;
    const int is_u32 = ((state->index_array_dma >> 4) & 0xF) != 1;
    const int rs_on = state->restart_index_enable &&
                      (is_u32 || state->restart_index <= 0xFFFFu);
    const u32 rs_ix = state->restart_index;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    vc_begin_draw();
    for (u32 k = 0; k < count; k++) {
        const u32 ix = read_guest_index(state, first + k);
        if (rs_on && ix == rs_ix) { s_strip_run.n = 0; continue; }
        u32 tri[3];
        if (!strip_run_push(fan, ix, tri)) continue;
        if (o + 3 > maxv) break;
        read_vp_vertex_cached(state, tri[0], &out[o*16]); o++;
        read_vp_vertex_cached(state, tri[1], &out[o*16]); o++;
        read_vp_vertex_cached(state, tri[2], &out[o*16]); o++;
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

/* [sf-stripix] Indexed TRIANGLE_STRIP / TRIANGLE_FAN / POLYGON without the corner-by-corner expansion
 * (SF_STRIPIX_OFF=1 = upload_strip_vp_indexed above). Same triangles, same order, same winding: the stream goes
 * through the very same strip_run_begin/strip_run_push (restart sentinel included), but each distinct guest vertex
 * is converted ONCE into the vertex buffer and the triangle corners become 32-bit indices (DrawIndexedInstanced),
 * as upload_tris_vp_ix does for TRIANGLES. Measured 2026-11-29: a crowded battle frame converted 3.2 M vertices
 * x 256 B (~820 MB) with 66 ms of draw callbacks; most of this title's draws are indexed strips.
 * Returns the number of indices written; 0 = nothing published, the caller uses the expansion (the strip run
 * state is restored so the fallback sees exactly what it would have seen). */
static int sf_stripix_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_STRIPIX_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 fprintf(stderr, "[sf-stripix] indexed strips/fans %s%c", v ? "ON" : "OFF (SF_STRIPIX_OFF=1)", 10); }
    return v;
}
static unsigned long long s_stripix_draws, s_stripix_idx, s_stripix_verts, s_stripix_fallback;
static u32 upload_strip_vp_ix(const rsx_state* state, u32 first, u32 count, int fan)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped || !s_d3d.vp_ib_mapped) return 0;
    if (!state->vertex_attribs[0].enabled || !count) return 0;
    if ((unsigned long long)s_d3d.vp_ib_offset + 3ull * count > VP_MAX_INDICES) { s_stripix_fallback++; return 0; }
    if (!s_ix_stamp) {
        s_ix_stamp = (u32*)calloc(1u << 20, sizeof(u32));
        s_ix_slot  = (u32*)malloc((1u << 20) * sizeof(u32));
        if (!s_ix_stamp || !s_ix_slot) return 0;
    }
    const u32 prim = fan ? RSX_PRIMITIVE_TRIANGLE_FAN : RSX_PRIMITIVE_TRIANGLE_STRIP;
    const __typeof__(s_strip_run) saved = s_strip_run;           /* restored if we give the draw back */
    strip_run_begin(state, prim, 1, first);
    s_strip_run.next_first = first + count;
    const int is_u32 = ((state->index_array_dma >> 4) & 0xF) != 1;
    const int rs_on = state->restart_index_enable && (is_u32 || state->restart_index <= 0xFFFFu);
    const u32 rs_ix = state->restart_index;
    if (++s_ix_gen == 0) { memset(s_ix_stamp, 0, (1u << 20) * sizeof(u32)); s_ix_gen = 1; }
    const u32 vbase = s_d3d.vp_vb_offset / VP_VERT_STRIDE;
    VPSlot* vb = (VPSlot*)((u8*)s_d3d.vp_vb_mapped + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE);
    u32* ib = (u32*)s_d3d.vp_ib_mapped + (u64)s_d3d.vp_parity * VP_MAX_INDICES + s_d3d.vp_ib_offset;
    const int vfast = vf_plan(state);   /* [sf-vfetch] */
    u32 n = 0, o = 0;
    for (u32 k = 0; k < count; k++) {
        const u32 ix = read_guest_index(state, first + k);
        if (rs_on && ix == rs_ix) { s_strip_run.n = 0; continue; }
        u32 tri[3];
        if (!strip_run_push(fan, ix, tri)) continue;
        for (int c = 0; c < 3; c++) {
            const u32 g = tri[c];
            if (g >= (1u << 20) || vbase + n >= MAX_VERTICES) {    /* out of table range or buffer full: give it back */
                s_strip_run = saved; s_stripix_fallback++;
                if (++s_ix_gen == 0) { memset(s_ix_stamp, 0, (1u << 20) * sizeof(u32)); s_ix_gen = 1; }
                return 0;
            }
            if (s_ix_stamp[g] != s_ix_gen) {
                s_ix_stamp[g] = s_ix_gen; s_ix_slot[g] = n;
                vtx_out(vfast, state, g, &vb[(u64)(vbase + n) * 16]);   /* [sf-vfetch][sf-wcfix] */
                n++;
            }
            ib[o++] = s_ix_slot[g];
        }
    }
    if (!o) { s_strip_run = saved; return 0; }                    /* no triangle: let the old path decide */
    s_ix_vbase = vbase; s_ix_nverts = n;                          /* the record below reads these, like the TRIANGLES run */
    s_d3d.vp_vb_offset += n * VP_VERT_STRIDE;
    s_d3d.vp_ib_offset += o;
    s_ix_run_valid = 0;                                           /* never merged into a following TRIANGLES run */
    s_stripix_draws++; s_stripix_idx += o; s_stripix_verts += n;
    if (s_stripix_draws == 1 || (s_stripix_draws % 500000ull) == 0)
        fprintf(stderr, "[sf-stripix] draws %llu, indices %llu, converted vertices %llu (the expansion converts one per index), fallbacks %llu%c",
                s_stripix_draws, s_stripix_idx, s_stripix_verts, s_stripix_fallback, 10);
    return o;
}

static u32 upload_quad_strip_vp_indexed(const rsx_state* state, u32 first, u32 count)
{
    extern uint8_t* vm_base;
    if (!state || !vm_base || !s_d3d.vp_vb_mapped) return 0;
    if (!state->vertex_attribs[0].enabled) return 0;
    if (count < 4) return 0;
    u32 quads = (count - 2) / 2;
    u32 maxv = (MAX_VERTICES * VP_VERT_STRIDE - s_d3d.vp_vb_offset) / VP_VERT_STRIDE;
    if (quads * 6 > maxv) quads = maxv / 6;
    VPSlot* out = (VPSlot*)((u8*)s_d3d.vp_vb_mapped
        + (u64)s_d3d.vp_parity * MAX_VERTICES * VP_VERT_STRIDE + s_d3d.vp_vb_offset);
    u32 o = 0;
    for (u32 q = 0; q < quads; q++) {
        u32 b = first + q * 2;
        VPSlot v0[16], v1[16], v2[16], v3[16];
        read_vp_vertex(state, read_guest_index(state, b + 0), v0);
        read_vp_vertex(state, read_guest_index(state, b + 1), v1);
        read_vp_vertex(state, read_guest_index(state, b + 2), v2);
        read_vp_vertex(state, read_guest_index(state, b + 3), v3);
        memcpy(&out[(o + 0)*16], v0, sizeof(v0));
        memcpy(&out[(o + 1)*16], v1, sizeof(v1));
        memcpy(&out[(o + 2)*16], v3, sizeof(v3));
        memcpy(&out[(o + 3)*16], v0, sizeof(v0));
        memcpy(&out[(o + 4)*16], v3, sizeof(v3));
        memcpy(&out[(o + 5)*16], v2, sizeof(v2));
        o += 6;
    }
    s_d3d.vp_vb_offset += o * VP_VERT_STRIDE;
    return o;
}

/* [sf] Vertex-buffer flush. The per-frame VP vertex buffer holds MAX_VERTICES; a frame
 * that needs more (Strikeforce in-stage: a ~260k-vertex shadow pass plus the scene) used
 * to have every later draw dropped (upload_empty): the rest of the scene, the bloom chain,
 * the composite and the HUD. Instead, execute the batch recorded so far -- in order,
 * without presenting -- and keep recording the same frame into the other buffer half.
 * Render targets and depth surfaces live on the GPU and persist across the split. */
static void sf_flush_if_full(u32 count)
{
    static int busy = 0;
    if (busy || !s_d3d.initialized || s_d3d.draw_count == 0) return;
    const unsigned long long need = (unsigned long long)count * 3u + 16u;
    const unsigned long long used = s_d3d.vp_vb_offset / VP_VERT_STRIDE;
    if (used + need <= MAX_VERTICES &&
        (unsigned long long)s_d3d.vp_ib_offset + (unsigned long long)count * 3u <= VP_MAX_INDICES &&
        s_d3d.draw_count < MAX_DRAWS - 1) return;
    busy = 1;
    s_sf_flush_total++; s_sf_flush_win++; s_sf_flush_cur++;   /* [sf-fix1795] counted; totals in [sf-frame] */
    { static int n = 0; if ((PS3_LOG_FIRST(n, 4)) || (s_sf_flush_total % 2000u) == 0)
        fprintf(stderr, "[SF-FLUSH] buffers full at %u draws (%llu verts, %u indices): executing the batch so far, frame continues%c",
                s_d3d.draw_count, used, s_d3d.vp_ib_offset, 10); }
    const int keep_present = s_present_this_frame;
    s_present_this_frame = 0;
    s_sf_flushing = 1;
    for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++)   /* [sf-fix1795] */
        if (!s_d3d.draws[_i].is_clear && s_d3d.draws[_i].rt_off == 0 && !s_d3d.draws[_i].no_color) {
            s_sf_frame_disp = 1;
            break;
        }
    render_frame();
    s_sf_flushing = 0;
    s_dg_call_flushed = 1;   /* [sf-diag1796] */
    s_sf_flushed_frame = 1;
    s_present_this_frame = keep_present;
    busy = 0;
}
static void d3d12_draw_arrays_impl(void* ud, u32 primitive, u32 first, u32 count);
static void d3d12_draw_arrays(void* ud, u32 primitive, u32 first, u32 count)   /* [sf-ft1810] timing wrapper */
{
    if (!ft_on()) { d3d12_draw_arrays_impl(ud, primitive, first, count); return; }
    double t0 = perf_now(), n0 = ft_draw_nested; ft_in_draw++;
    d3d12_draw_arrays_impl(ud, primitive, first, count);
    ft_in_draw--; ft_draw += (perf_now() - t0) - (ft_draw_nested - n0);
}
/* [saud-immdraw] hook called by rsx_commands at BEGIN_END(0) of an immediate-mode BEGIN/END: records the draw
 * through the normal array path, the vertex fetch reading the immediate streams. */
static void saud_imm_draw_cb(void* ud, u32 prim, const float* verts, u32 n)
{
    if (!verts || !n) return;
    s_imm_src = verts; s_imm_src_n = n;
    s_d3d.merge_prev_draw = 0;
    d3d12_draw_arrays(ud, prim, 0, n);
    s_d3d.merge_prev_draw = 0;
    s_imm_src = NULL; s_imm_src_n = 0;
}
static void d3d12_draw_arrays_impl(void* ud, u32 primitive, u32 first, u32 count)
{
    /* RSX_LIVE_FEED_DBG=1: pair with the [feed] method counts so "the FIFO
     * carries no draw batches" can be checked against "the backend is told
     * to draw" in the same run. */
    { static int dbg = -1; if (dbg < 0) dbg = getenv("RSX_LIVE_FEED_DBG") ? 1 : 0;
      if (dbg) { static long long n = 0;
          if (((++n) % 20000) == 0)
              printf("[backend] arrays callbacks=%lld (prim=%u count=%u)\n", n, primitive, count), fflush(stdout); } }
    (void)ud;
    s_d3d12_stats.calls++;
    /* Log the first 20 calls in detail, then every 1000th to show liveness
     * without flooding. */
    static u64 s_total = 0;
    if (s_total < 20 || (s_total % 1000) == 0) {
        printf("[D3D12] draw_arrays #%llu prim=%u first=%u count=%u\n",
               (unsigned long long)s_total, primitive, first, count);
    }
    s_total++;
    s_dg_call_prim = primitive; s_dg_call_first = first; s_dg_call_count = count; s_dg_call_indexed = 0; s_dg_call_flushed = 0;   /* [sf-diag1796] */
    sf1806_point_draw(primitive, count, 0); sf1806_report();
    if (!sf_draw_gate(primitive, count, 0)) return;

    if (!s_d3d.pipeline_ready || !s_d3d.vb_mapped) D3D12_DROP(D3D12_DROP_NOT_READY);
    if (count == 0 || count > MAX_VERTICES) D3D12_DROP(D3D12_DROP_BAD_COUNT);
    sf_flush_if_full(count);
    /* SF_ATTRSIG=1: each distinct (fp, primitive, attribute layout) once, with the
     * first position fetched (diagnostic). */
    { static int sg = -1; if (sg < 0) { const char* _e = getenv("SF_ATTRSIG"); sg = _e ? atoi(_e) : 0; }
      const rsx_state* st = s_d3d.current_rsx_state;
      if (sg && st && (int)(clock() / CLOCKS_PER_SEC) >= sg) { static u32 seen[256]; static int ns = 0;
        u32 h = st->surface_color_offset[0] * 31u + primitive * 7919u + (count > 6 ? 1u : 0u);
        for (int i = 0; i < 16; i++) if (st->vertex_attribs[i].enabled)
            h = h * 131u + (u32)i * 7u + st->vertex_attribs[i].type * 17u + st->vertex_attribs[i].size * 3u + st->vertex_attribs[i].stride;
        int f = 0; for (int i = 0; i < ns; i++) if (seen[i] == h) { f = 1; break; }
        if (!f && ns < 256) { seen[ns++] = h;
          char buf[600]; int o = snprintf(buf, sizeof buf, "[SFSIG] fp=0x%08X prim=%u first=%u count=%u rt=0x%X:", st->shader_program, primitive, first, count, st->surface_color_offset[0]);
          for (int i = 0; i < 16 && o < 560; i++) { const rsx_vertex_attrib* a = &st->vertex_attribs[i];
            if (a->enabled) o += snprintf(buf + o, sizeof buf - o, " a%d(t%u s%u st%u off%X)", i, a->type, a->size, a->stride, a->offset); }
          fprintf(stderr, "%s%c", buf, 10); } } }
    vs_arrays(s_d3d.current_rsx_state, primitive, count);

    /* QUADS (prim 8) have no D3D12 topology; expand to a triangle list.
     * dbgfont draws all text as quads. Prefer the real vertex-program path
     * (exact position + texcoord): upload raw float4 attrib0 into vp_vb and
     * mark the draw is_vp; render_frame compiles the VP and draws it. Fall
     * back to the frac-approximation textured path if VP resources are absent. */
    if (primitive == RSX_PRIMITIVE_QUADS) {
        /* Prefer the real vertex-program path whenever VP resources exist --
         * NOT only when a texture is bound. Requiring tex_bound routed vkcube's
         * UNtextured cube to the fixed-function fallback, which never applies the
         * VP's MVP transform, so the cube was drawn in object space and clipped
         * off-screen. Untextured VP draws now render via the colour PSO. */
        if (s_d3d.vp_vb_mapped && s_d3d.vp_root_sig) {
            u32 rec = s_d3d.vp_vb_offset;
            const double _t120q = t120_prof_on() ? perf_now() : 0.0;   /* [saud-t120prof] */
            u32 emitted = upload_quads_vp(s_d3d.current_rsx_state, first, count);
            if (t120_prof_on()) { s_t120_exp += perf_now() - _t120q; s_t120_path[3]++; }
            d3d12_count_record(emitted);
            if (emitted && s_d3d.draw_count < MAX_DRAWS) {
                D3D12DrawRecord* dr = &s_d3d.draws[s_d3d.draw_count];
                dr->vb_byte_offset = rec;
                dr->vertex_count   = emitted;
                dr->topology       = RSX_TOPOLOGY_TRIANGLES;
                dr->textured       = s_d3d.tex_bound;
                dr->is_vp          = 1;
                dr->fp_addr = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->shader_program : 0;
                dr->fp_ctrl = rec_fp_ctrl();
                dr->cull = rsx_cull_key(s_d3d.current_rsx_state); dr->zs_key = rsx_zs_key(s_d3d.current_rsx_state); dr->stencil_ref = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->stencil_ref : 0;
        dr->begin_epoch = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->begin_epoch : 0;
            dr->begin_epoch = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->begin_epoch : 0;
                dr->cmask = 0xF;
                if (s_d3d.current_rsx_state) {
                    u32 _cm = s_d3d.current_rsx_state->color_mask;
                    { static int _cl = -1; static u32 _sk[48]; static int _sn = 0; if (_cl < 0) _cl = getenv("SF_CMLOG") ? 1 : 0;
                      if (_cl) { const rsx_state* _s = s_d3d.current_rsx_state; u32 _k = _cm ^ (_s->surface_color_offset[0] * 2654435761u) ^ (_s->color_target << 3);
                        int _f = 0; for (int _i = 0; _i < _sn; _i++) if (_sk[_i] == _k) _f = 1;
                        if (!_f && _sn < 48) { _sk[_sn++] = _k; fprintf(stderr, "[SFCM] cm=0x%08X surf0=0x%X tgt=0x%X%c", _cm, _s->surface_color_offset[0], _s->color_target, 10); } } }
                    dr->cmask = ((_cm & 0x00010000) ? 1u : 0u)   /* R */
                              | ((_cm & 0x00000100) ? 2u : 0u)   /* G */
                              | ((_cm & 0x00000001) ? 4u : 0u)   /* B */
                              | ((_cm & 0x01000000) ? 8u : 0u);  /* A */
                    dr->cmask |= sf_mrt_cmask(s_d3d.current_rsx_state, dr->cmask);
                }
                dr->alpha_ctl = 0;
                if (s_d3d.current_rsx_state)
                    dr->alpha_ctl = ((s_d3d.current_rsx_state->alpha_test_enable ? 1u : 0u) << 16)
                                  | ((s_d3d.current_rsx_state->alpha_func & 0xFFu) << 8)
                                  | (s_d3d.current_rsx_state->alpha_ref & 0xFFu);
                for (int _u = 0; _u < 16; _u++) {
                    dr->tex[_u].off = s_d3d.cur_texs[_u].off;
                    dr->tex[_u].raw = s_d3d.cur_texs[_u].raw;
                    dr->tex[_u].w   = s_d3d.cur_texs[_u].w;
                    dr->tex[_u].h   = s_d3d.cur_texs[_u].h;
                    dr->tex[_u].fmt = s_d3d.cur_texs[_u].fmt;
                    dr->tex[_u].ctrl1 = s_d3d.cur_texs[_u].ctrl1;
                    dr->tex[_u].cube  = s_d3d.cur_texs[_u].cube;
                    dr->tex[_u].mips  = s_d3d.cur_texs[_u].mips;
                    dr->tex[_u].pitch = s_d3d.cur_texs[_u].pitch;
                    dr->tex[_u].addr = s_d3d.cur_texs[_u].addr;
                    dr->tex[_u].filter = s_d3d.cur_texs[_u].filter;
                    dr->tex[_u].ctrl0 = s_d3d.cur_texs[_u].ctrl0;
                    dr->tex[_u].border = s_d3d.cur_texs[_u].border;
                    dr->tex[_u].set = s_d3d.cur_texs[_u].set;
                    dr->tex_rt[_u]  = -1;
                }
                dr->tex_slot = -1;
                dr->vs_idx = vp_get_vs(s_d3d.current_rsx_state);
                dr->is_clear = 0;
                dr->blend = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->blend_enable : 1;
                dr->blend_key = rsx_blend_key(s_d3d.current_rsx_state, dr->blend);
                if (getenv("BLENDDBG")) { static u32 seen[32]; static int ns=0;
                    u32 k = (dr->blend ? 0x80000000u : 0u) | dr->blend_key;
                    int f=0; for (int i=0;i<ns;i++) if (seen[i]==k) f=1;
                    if (!f && ns<32) { seen[ns++]=k;
                        fprintf(stderr, "[BLEND] enable=%d key=0x%X%c",
                                dr->blend, dr->blend_key, 10); } }
                dr->rt_off = current_rt_off(&dr->rt_w, &dr->rt_h, dr->rt_mrt); rec_zeta(dr);
                dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
                if (s_d3d.current_rsx_state) {
                    dr->vp_x = s_d3d.current_rsx_state->viewport_x;
                    dr->vp_y = s_d3d.current_rsx_state->viewport_y;
                    dr->vp_w = s_d3d.current_rsx_state->viewport_w;
                    dr->vp_h = s_d3d.current_rsx_state->viewport_h;
                } else { dr->vp_x = dr->vp_y = dr->vp_w = dr->vp_h = 0; }
        sf1803_rec(dr);   /* [sf-1803] */
                dr->cb_slot = s_d3d.draw_count;
                vp_record_cb(s_d3d.draw_count, dr->vs_idx, dr);
                s_d3d.draw_count++;
            }
            return;
        }
        u32 record_offset = s_d3d.vb_offset;
        u32 emitted = upload_quads_from_rsx(first, count);
        if (emitted == 0) { sf_dg_upload_empty(); D3D12_DROP(D3D12_DROP_UPLOAD_EMPTY); }   /* [sf-diag1796] log */
        if (s_d3d.draw_count < MAX_DRAWS) {
            s_d3d.draws[s_d3d.draw_count].vb_byte_offset = record_offset;
            s_d3d.draws[s_d3d.draw_count].vertex_count   = emitted;
            s_d3d.draws[s_d3d.draw_count].topology       = RSX_TOPOLOGY_TRIANGLES;
            s_d3d.draws[s_d3d.draw_count].textured       = s_d3d.tex_bound;
            s_d3d.draws[s_d3d.draw_count].is_vp          = 0;
            s_d3d.draws[s_d3d.draw_count].is_clear       = 0;
            s_d3d.draws[s_d3d.draw_count].rt_off         = 0;
            s_d3d.draw_count++;
        }
        return;
    }

    /* TRIANGLES (prim 5): same VP-path preference as quads -- the guest's
     * vertex program does the MVP transform (gcm/cube draws its cube this way);
     * the fixed-function fallback below applies no transform, so 3D geometry
     * ends up in object space (invisible/garbage). */
    /* Route TRIANGLES/STRIP/FAN through the VP path (sagemono: LBP draws
     * non-indexed strips/fans), but ONLY when the guest ACTUALLY HAS a vertex
     * program (flOw). The VP path transforms via the guest's VP microcode; with
     * no microcode loaded it transforms nothing and the draw silently produces
     * zero pixels (it also uploads to vp_vb, leaving the fixed-function vb empty).
     * Geometry already in clip space with no VP -- flOw's injected scene -- must
     * go down the fixed-function passthrough below instead. */
    if ((primitive == RSX_PRIMITIVE_TRIANGLES || primitive == RSX_PRIMITIVE_TRIANGLE_STRIP
         || primitive == RSX_PRIMITIVE_TRIANGLE_FAN || primitive == RSX_PRIMITIVE_POLYGON
         || primitive == RSX_PRIMITIVE_QUAD_STRIP) &&
        s_d3d.vp_vb_mapped && s_d3d.vp_root_sig &&
        s_d3d.current_rsx_state && s_d3d.current_rsx_state->vp_ucode_bytes >= 16) {
        u32 rec = s_d3d.vp_vb_offset;
        u32 emitted = 0;
        const double _t120a = t120_prof_on() ? perf_now() : 0.0;   /* [saud-t120prof] */
        if (primitive == RSX_PRIMITIVE_TRIANGLES)
            emitted = upload_tris_vp(s_d3d.current_rsx_state, first, count);
        else if (primitive == RSX_PRIMITIVE_QUAD_STRIP)
            emitted = upload_quad_strip_vp(s_d3d.current_rsx_state, first, count);
        else
            emitted = upload_strip_vp(s_d3d.current_rsx_state, first, count,
                                      primitive == RSX_PRIMITIVE_TRIANGLE_FAN || primitive == RSX_PRIMITIVE_POLYGON);
        if (t120_prof_on()) { s_t120_exp += perf_now() - _t120a; s_t120_path[3]++; }
        /* RSX splits one primitive stream across several DRAW_ARRAYS entries
         * inside a single BEGIN/END (each carries at most 256 vertices), and the
         * hardware concatenates them before assembling primitives. Recording a
         * draw per batch instead regroups the triangles: this title's tub mesh
         * arrives as 128 then 256,256,..., neither a multiple of 3, so every
         * batch after the first was assembled one vertex out of phase -- which
         * rendered as spike triangles with a zero texcoord along the tub rim.
         * The batches land contiguously in the vertex buffer, so extending the
         * previous record is all that is needed to restore the stream. */
        if (emitted && s_d3d.merge_prev_draw && s_d3d.draw_count > 0 &&
            s_d3d.merge_first_end == first) {
            D3D12DrawRecord* pv = &s_d3d.draws[s_d3d.draw_count - 1];
            u32 fpnow = s_d3d.current_rsx_state
                        ? s_d3d.current_rsx_state->shader_program : 0;
            if (pv->is_vp && !pv->indexed && pv->topology == RSX_TOPOLOGY_TRIANGLES &&
                pv->fp_addr == fpnow && primitive == RSX_PRIMITIVE_TRIANGLES &&
                pv->begin_epoch == (s_d3d.current_rsx_state
                                    ? s_d3d.current_rsx_state->begin_epoch : 0) &&
                pv->vb_byte_offset + pv->vertex_count * VP_VERT_STRIDE == rec) {
                pv->vertex_count += emitted;
                s_d3d.merge_first_end = first + count;
                return;
            }
        }
        d3d12_count_record(emitted);
        if (emitted && s_d3d.draw_count < MAX_DRAWS) {
            D3D12DrawRecord* dr = &s_d3d.draws[s_d3d.draw_count];
            dr->vb_byte_offset = rec;
            dr->vertex_count   = emitted;
            dr->topology       = RSX_TOPOLOGY_TRIANGLES;
            dr->textured       = s_d3d.tex_bound;
            dr->is_vp          = 1;
            dr->fp_addr = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->shader_program : 0;
            dr->fp_ctrl = rec_fp_ctrl();
            dr->cull = rsx_cull_key(s_d3d.current_rsx_state); dr->zs_key = rsx_zs_key(s_d3d.current_rsx_state); dr->stencil_ref = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->stencil_ref : 0;
        dr->begin_epoch = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->begin_epoch : 0;
            dr->begin_epoch = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->begin_epoch : 0;
            dr->cmask = 0xF;
            if (s_d3d.current_rsx_state) {
                u32 _cm = s_d3d.current_rsx_state->color_mask;
                { static int _cl = -1; static u32 _sk[64]; static int _sn = 0; if (_cl < 0) _cl = getenv("SF_CMLOG") ? 1 : 0; if (_cl) { const rsx_state* _s = s_d3d.current_rsx_state; u32 _k = _cm ^ (_s->surface_color_offset[0] * 2654435761u) ^ (_s->color_target << 3); static u32 _cnt[64]; int _f = -1; for (int _i = 0; _i < _sn; _i++) if (_sk[_i] == _k) _f = _i; if (_f >= 0 && ++_cnt[_f] == 200000u) fprintf(stderr, "[SFCMC] cm=0x%08X surf0=0x%X tgt=0x%X reached 200000%c", _cm, _s->surface_color_offset[0], _s->color_target, 10); if (_f < 0 && _sn < 64) { _sk[_sn++] = _k; fprintf(stderr, "[SFCM%d] cm=0x%08X surf0=0x%X tgt=0x%X fp=0x%X%c", 2, _cm, _s->surface_color_offset[0], _s->color_target, _s->shader_program, 10); } } }
                dr->cmask = ((_cm & 0x00010000) ? 1u : 0u)   /* R */
                          | ((_cm & 0x00000100) ? 2u : 0u)   /* G */
                          | ((_cm & 0x00000001) ? 4u : 0u)   /* B */
                          | ((_cm & 0x01000000) ? 8u : 0u);  /* A */
                        dr->cmask |= sf_mrt_cmask(s_d3d.current_rsx_state, dr->cmask);
            }
            dr->alpha_ctl = 0;
            if (s_d3d.current_rsx_state)
                dr->alpha_ctl = ((s_d3d.current_rsx_state->alpha_test_enable ? 1u : 0u) << 16)
                              | ((s_d3d.current_rsx_state->alpha_func & 0xFFu) << 8)
                              | (s_d3d.current_rsx_state->alpha_ref & 0xFFu);
            for (int _u = 0; _u < 16; _u++) {
                dr->tex[_u].off = s_d3d.cur_texs[_u].off;
                dr->tex[_u].raw = s_d3d.cur_texs[_u].raw;
                dr->tex[_u].w   = s_d3d.cur_texs[_u].w;
                dr->tex[_u].h   = s_d3d.cur_texs[_u].h;
                dr->tex[_u].fmt = s_d3d.cur_texs[_u].fmt;
                dr->tex[_u].ctrl1 = s_d3d.cur_texs[_u].ctrl1;
                dr->tex[_u].cube  = s_d3d.cur_texs[_u].cube;
                dr->tex[_u].mips  = s_d3d.cur_texs[_u].mips;
                dr->tex[_u].pitch = s_d3d.cur_texs[_u].pitch;
                dr->tex[_u].addr = s_d3d.cur_texs[_u].addr;
                dr->tex[_u].filter = s_d3d.cur_texs[_u].filter;
                dr->tex[_u].ctrl0 = s_d3d.cur_texs[_u].ctrl0;
                dr->tex[_u].border = s_d3d.cur_texs[_u].border;
                dr->tex[_u].set = s_d3d.cur_texs[_u].set;
                dr->tex_rt[_u]  = -1;
            }
            dr->tex_slot = -1;
            dr->vs_idx = vp_get_vs(s_d3d.current_rsx_state);
            dr->is_clear = 0;
            dr->blend = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->blend_enable : 1;
            dr->blend_key = rsx_blend_key(s_d3d.current_rsx_state, dr->blend);
            dr->rt_off = current_rt_off(&dr->rt_w, &dr->rt_h, dr->rt_mrt); rec_zeta(dr);
            dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
            if (s_d3d.current_rsx_state) {
                dr->vp_x = s_d3d.current_rsx_state->viewport_x;
                dr->vp_y = s_d3d.current_rsx_state->viewport_y;
                dr->vp_w = s_d3d.current_rsx_state->viewport_w;
                dr->vp_h = s_d3d.current_rsx_state->viewport_h;
            } else { dr->vp_x = dr->vp_y = dr->vp_w = dr->vp_h = 0; }
        sf1803_rec(dr);   /* [sf-1803] */
            dr->cb_slot = s_d3d.draw_count;
                vp_record_cb(s_d3d.draw_count, dr->vs_idx, dr);
            s_d3d.draw_count++;
            /* Anchor for merging the next DRAW_ARRAYS batch of this stream. */
            s_d3d.merge_prev_draw  = (primitive == RSX_PRIMITIVE_TRIANGLES);
            s_d3d.merge_first_end  = first + count;
        }
        return;
    }
    s_d3d.merge_prev_draw = 0;   /* any other primitive breaks the stream */

    u32 topo = (u32)rsx_primitive_topology(primitive);
    if (topo == RSX_TOPOLOGY_UNSUPPORTED) {
        /* Other primitives still needing index-buffer conversion
         * (line loops, triangle fans) — skip rather than draw wrong. */
        static int s_skipped_nontri = 0;
        if (s_skipped_nontri < 3) {
            printf("[D3D12] draw_arrays: skipping prim=%u (needs index conversion)\n",
                   primitive);
            s_skipped_nontri++;
        }
        return;
    }

    u32 record_offset = s_d3d.vb_offset;
    u32 actual_count  = upload_vertices_from_rsx(first, count);
    if (actual_count == 0) return;

    if (s_d3d.draw_count < MAX_DRAWS) {
        s_d3d.draws[s_d3d.draw_count].vb_byte_offset = record_offset;
        s_d3d.draws[s_d3d.draw_count].vertex_count   = actual_count;
        s_d3d.draws[s_d3d.draw_count].topology       = topo;
        s_d3d.draws[s_d3d.draw_count].textured       = 0;
        s_d3d.draws[s_d3d.draw_count].is_vp          = 0;
        s_d3d.draws[s_d3d.draw_count].is_clear       = 0;
        s_d3d.draws[s_d3d.draw_count].rt_off         = 0;
        s_d3d.draw_count++;
    }
}

static void d3d12_draw_indexed_impl(void* ud, u32 primitive, u32 first, u32 count);
static void d3d12_draw_indexed(void* ud, u32 primitive, u32 first, u32 count)   /* [sf-ft1810] timing wrapper */
{
    if (!ft_on()) { d3d12_draw_indexed_impl(ud, primitive, first, count); return; }
    double t0 = perf_now(), n0 = ft_draw_nested; ft_in_draw++;
    d3d12_draw_indexed_impl(ud, primitive, first, count);
    ft_in_draw--; ft_draw += (perf_now() - t0) - (ft_draw_nested - n0);
}
static void d3d12_draw_indexed_impl(void* ud, u32 primitive, u32 first, u32 count)
{
    /* RSX_LIVE_FEED_DBG=1: pair with the [feed] method counts so "the FIFO
     * carries no draw batches" can be checked against "the backend is told
     * to draw" in the same run. */
    { static int dbg = -1; if (dbg < 0) dbg = getenv("RSX_LIVE_FEED_DBG") ? 1 : 0;
      if (dbg) { static long long n = 0;
          if (((++n) % 20000) == 0)
              printf("[backend] indexed callbacks=%lld (prim=%u count=%u)\n", n, primitive, count), fflush(stdout); } }
    (void)ud;
    static int log_count = 0;
    if (log_count < 8) {
        printf("[D3D12] draw_indexed(prim=%u, first=%u, count=%u)\n",
               primitive, first, count);
        log_count++;
    }
    s_d3d12_stats.calls++;
    s_dg_call_prim = primitive; s_dg_call_first = first; s_dg_call_count = count; s_dg_call_indexed = 1; s_dg_call_flushed = 0;   /* [sf-diag1796] */
    sf1806_point_draw(primitive, count, 1); sf1806_report();
    if (!sf_draw_gate(primitive, count, 1)) return;
    if (!s_d3d.pipeline_ready) D3D12_DROP(D3D12_DROP_NOT_READY);
    if (count == 0 || count > MAX_VERTICES) D3D12_DROP(D3D12_DROP_BAD_COUNT);
    if (!s_d3d.vp_vb_mapped || !s_d3d.vp_root_sig) D3D12_DROP(D3D12_DROP_NO_VP_RESOURCES);
    sf_flush_if_full(count);
    { static int sg = -1; if (sg < 0) { const char* _e = getenv("SF_ATTRSIG"); sg = _e ? atoi(_e) : 0; }
      const rsx_state* st = s_d3d.current_rsx_state;
      if (sg && st && (int)(clock() / CLOCKS_PER_SEC) >= sg) { static u32 seen[256]; static int ns = 0;
        u32 h = 0x9E37u + st->surface_color_offset[0] * 31u + primitive * 7919u + (count > 6 ? 1u : 0u) + st->index_array_dma * 13u;
        for (int i = 0; i < 16; i++) if (st->vertex_attribs[i].enabled)
            h = h * 131u + (u32)i * 7u + st->vertex_attribs[i].type * 17u + st->vertex_attribs[i].size * 3u + st->vertex_attribs[i].stride;
        int f = 0; for (int i = 0; i < ns; i++) if (seen[i] == h) { f = 1; break; }
        if (!f && ns < 256) { seen[ns++] = h;
          u32 nres = 0, mx = 0; for (u32 k = 0; k < count; k++) { u32 ix = read_guest_index(st, first + k); if (ix == 0xFFFFu || ix == 0xFFFFFFFFu) nres++; else if (ix > mx) mx = ix; }
          char buf[640]; int o = snprintf(buf, sizeof buf, "[SFSIGI] fp=0x%08X prim=%u first=%u count=%u rt=0x%X dma=0x%X ep=%u maxix=%u nres=%u:", st->shader_program, primitive, first, count, st->surface_color_offset[0], st->index_array_dma, st->begin_epoch, mx, nres);
          for (int i = 0; i < 16 && o < 600; i++) { const rsx_vertex_attrib* a = &st->vertex_attribs[i];
            if (a->enabled) o += snprintf(buf + o, sizeof buf - o, " a%d(t%u s%u st%u off%X)", i, a->type, a->size, a->stride, a->offset); }
          fprintf(stderr, "%s%c", buf, 10); } } }

    /* Expand through the VP path (indices resolved CPU-side): QUADS -> two
     * triangles per quad, TRIANGLES straight through, STRIP/FAN -> triangle
     * list. Other primitives are skipped rather than drawn wrong. */
    u32 emitted = 0;
    u32 rec = s_d3d.vp_vb_offset;
    const double _t120e = t120_prof_on() ? perf_now() : 0.0;   /* [saud-t120prof] */
    const long long vs_t0 = vs_begin_indexed(s_d3d.current_rsx_state, primitive, first, count);
    int ix_used = 0, ix_cont = 0;
    const u32 ib0 = s_d3d.vp_ib_offset;
    s_t124_hit = 0;   /* [saud-t124-reuse] set only by upload_tris_vp_ix */
    if (primitive == RSX_PRIMITIVE_TRIANGLES && ix_on()) {
        ix_cont = ix_can_continue(first);
        emitted = upload_tris_vp_ix(s_d3d.current_rsx_state, first, count, &ix_cont);   /* [saud-vtxpack] may clear ix_cont */
        ix_used = emitted != 0;
    }
    else if ((primitive == RSX_PRIMITIVE_TRIANGLE_STRIP || primitive == RSX_PRIMITIVE_TRIANGLE_FAN ||
              primitive == RSX_PRIMITIVE_POLYGON) && ix_on() && sf_stripix_on()) {   /* [sf-stripix] */
        emitted = upload_strip_vp_ix(s_d3d.current_rsx_state, first, count,
                                     primitive != RSX_PRIMITIVE_TRIANGLE_STRIP);
        ix_used = emitted != 0;
    }
    if (ix_used) { /* the indexed run took it */ }
    else if (primitive == RSX_PRIMITIVE_QUADS)        emitted = upload_quads_vp_indexed(s_d3d.current_rsx_state, first, count);
    else if (primitive == RSX_PRIMITIVE_TRIANGLES)    emitted = upload_tris_vp_indexed(s_d3d.current_rsx_state, first, count);
    else if (primitive == RSX_PRIMITIVE_TRIANGLE_STRIP) emitted = upload_strip_vp_indexed(s_d3d.current_rsx_state, first, count, 0);
    else if (primitive == RSX_PRIMITIVE_TRIANGLE_FAN ||
             primitive == RSX_PRIMITIVE_POLYGON)        emitted = upload_strip_vp_indexed(s_d3d.current_rsx_state, first, count, 1);
    else if (primitive == RSX_PRIMITIVE_QUAD_STRIP)     emitted = upload_quad_strip_vp_indexed(s_d3d.current_rsx_state, first, count);
    else {
        static int _skip = 0;
        if (PS3_LOG_FIRST(_skip, 3))
            printf("[D3D12] draw_indexed: skipping prim=%u (not wired)\n", primitive);
        D3D12_DROP(D3D12_DROP_PRIM_UNWIRED);
    }
    vs_end(vs_t0, emitted);
    if (t120_prof_on()) { s_t120_exp += perf_now() - _t120e; s_t120_path[ix_used ? (primitive == RSX_PRIMITIVE_TRIANGLES ? 0 : 1) : 2]++; }
    if (ix_used && ix_cont) {          /* a batch of the previous record's run */
        D3D12DrawRecord* pv = &s_d3d.draws[s_d3d.draw_count - 1];
        pv->index_count += emitted;
        pv->vertex_count = s_ix_nverts;
        s_d3d.merge_first_end = first + count;
        return;
    }
    /* Same BEGIN/END batch concatenation as the non-indexed path: this title's
     * fluid arrives as ~3000 DRAW_INDEX_ARRAY batches of 256, and 256 is not a
     * multiple of 3, so every batch after the first assembled out of phase. */
    if (emitted && !ix_used && s_d3d.merge_prev_draw && s_d3d.draw_count > 0 &&
        s_d3d.merge_first_end == first && primitive == RSX_PRIMITIVE_TRIANGLES &&
        !s_d3d.draws[s_d3d.draw_count - 1].indexed) {
        D3D12DrawRecord* pv = &s_d3d.draws[s_d3d.draw_count - 1];
        u32 fpnow = s_d3d.current_rsx_state
                    ? s_d3d.current_rsx_state->shader_program : 0;
        if (pv->is_vp && pv->topology == RSX_TOPOLOGY_TRIANGLES &&
            pv->fp_addr == fpnow &&
            pv->begin_epoch == (s_d3d.current_rsx_state
                                ? s_d3d.current_rsx_state->begin_epoch : 0) &&
            pv->vb_byte_offset + pv->vertex_count * VP_VERT_STRIDE == rec) {
            pv->vertex_count += emitted;
            s_d3d.merge_first_end = first + count;
            return;
        }
    }
    d3d12_count_record(emitted);
    if (emitted && s_d3d.draw_count < MAX_DRAWS) {
        D3D12DrawRecord* dr = &s_d3d.draws[s_d3d.draw_count];
        dr->vb_byte_offset = rec;
        dr->vertex_count   = emitted;
        dr->indexed        = ix_used;
        if (ix_used) {
            dr->vb_byte_offset = s_ix_vbase * VP_VERT_STRIDE;
            dr->vertex_count   = s_ix_nverts;
            dr->ib_first       = s_t124_hit ? s_t124_hit_ibf : ib0;   /* [saud-t124-reuse] */
            dr->index_count    = emitted;
        }
        { SaudPkRec* _pr = &s_pk_rec[s_d3d.draw_count];   /* [saud-vtxpack] */
          if (ix_used && primitive == RSX_PRIMITIVE_TRIANGLES && s_pk_run) {
              dr->vb_byte_offset = s_pk_vofs;
              _pr->gen = s_pk_gen; _pr->vbo = s_pk_vofs; _pr->ibf = s_t124_hit ? s_t124_hit_ibf : ib0;   /* [saud-t124-reuse] */
              _pr->stride = s_pk_stride; _pr->cofs = s_pk_cofs; _pr->mask = s_pk_mask;
          } else _pr->gen = 0; }
        dr->topology       = RSX_TOPOLOGY_TRIANGLES;
        dr->textured       = s_d3d.tex_bound;
        dr->is_vp          = 1;
        dr->fp_addr = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->shader_program : 0;
        dr->fp_ctrl = rec_fp_ctrl();
        dr->cull = rsx_cull_key(s_d3d.current_rsx_state); dr->zs_key = rsx_zs_key(s_d3d.current_rsx_state); dr->stencil_ref = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->stencil_ref : 0;
        dr->begin_epoch = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->begin_epoch : 0;
        dr->cmask = 0xF;
        if (s_d3d.current_rsx_state) {
            u32 _cm = s_d3d.current_rsx_state->color_mask;
            { static int _cl = -1; static u32 _sk[64]; static int _sn = 0; if (_cl < 0) _cl = getenv("SF_CMLOG") ? 1 : 0; if (_cl) { const rsx_state* _s = s_d3d.current_rsx_state; u32 _k = _cm ^ (_s->surface_color_offset[0] * 2654435761u) ^ (_s->color_target << 3); static u32 _cnt[64]; int _f = -1; for (int _i = 0; _i < _sn; _i++) if (_sk[_i] == _k) _f = _i; if (_f >= 0 && ++_cnt[_f] == 200000u) fprintf(stderr, "[SFCMC] cm=0x%08X surf0=0x%X tgt=0x%X reached 200000%c", _cm, _s->surface_color_offset[0], _s->color_target, 10); if (_f < 0 && _sn < 64) { _sk[_sn++] = _k; fprintf(stderr, "[SFCM%d] cm=0x%08X surf0=0x%X tgt=0x%X fp=0x%X%c", 3, _cm, _s->surface_color_offset[0], _s->color_target, _s->shader_program, 10); } } }
            dr->cmask = ((_cm & 0x00010000) ? 1u : 0u)   /* R */
                      | ((_cm & 0x00000100) ? 2u : 0u)   /* G */
                      | ((_cm & 0x00000001) ? 4u : 0u)   /* B */
                      | ((_cm & 0x01000000) ? 8u : 0u);  /* A */
                    dr->cmask |= sf_mrt_cmask(s_d3d.current_rsx_state, dr->cmask);
        }
        dr->alpha_ctl = 0;
        if (s_d3d.current_rsx_state)
            dr->alpha_ctl = ((s_d3d.current_rsx_state->alpha_test_enable ? 1u : 0u) << 16)
                          | ((s_d3d.current_rsx_state->alpha_func & 0xFFu) << 8)
                          | (s_d3d.current_rsx_state->alpha_ref & 0xFFu);
        for (int _u = 0; _u < 16; _u++) {
            dr->tex[_u].off = s_d3d.cur_texs[_u].off;
            dr->tex[_u].raw = s_d3d.cur_texs[_u].raw;
            dr->tex[_u].w   = s_d3d.cur_texs[_u].w;
            dr->tex[_u].h   = s_d3d.cur_texs[_u].h;
            dr->tex[_u].fmt = s_d3d.cur_texs[_u].fmt;
            dr->tex[_u].ctrl1 = s_d3d.cur_texs[_u].ctrl1;
            dr->tex[_u].cube  = s_d3d.cur_texs[_u].cube;
            dr->tex[_u].mips  = s_d3d.cur_texs[_u].mips;
            dr->tex[_u].pitch = s_d3d.cur_texs[_u].pitch;
            dr->tex[_u].addr = s_d3d.cur_texs[_u].addr;
            dr->tex[_u].filter = s_d3d.cur_texs[_u].filter;
            dr->tex[_u].ctrl0 = s_d3d.cur_texs[_u].ctrl0;
            dr->tex[_u].border = s_d3d.cur_texs[_u].border;
            dr->tex[_u].set = s_d3d.cur_texs[_u].set;
            dr->tex_rt[_u]  = -1;
        }
        dr->tex_slot = -1;
        dr->vs_idx = vp_get_vs(s_d3d.current_rsx_state);
        dr->is_clear = 0;
        dr->blend = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->blend_enable : 1;
        dr->blend_key = rsx_blend_key(s_d3d.current_rsx_state, dr->blend);
        dr->rt_off = current_rt_off(&dr->rt_w, &dr->rt_h, dr->rt_mrt); rec_zeta(dr);
        dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
        if (s_d3d.current_rsx_state) {
            dr->vp_x = s_d3d.current_rsx_state->viewport_x;
            dr->vp_y = s_d3d.current_rsx_state->viewport_y;
            dr->vp_w = s_d3d.current_rsx_state->viewport_w;
            dr->vp_h = s_d3d.current_rsx_state->viewport_h;
        } else { dr->vp_x = dr->vp_y = dr->vp_w = dr->vp_h = 0; }
        sf1803_rec(dr);   /* [sf-1803] */
        dr->cb_slot = s_d3d.draw_count;
                vp_record_cb(s_d3d.draw_count, dr->vs_idx, dr);
        s_d3d.draw_count++;
        /* Anchor for merging the next batch of this indexed stream. */
        s_d3d.merge_prev_draw = (primitive == RSX_PRIMITIVE_TRIANGLES);
        s_d3d.merge_first_end = first + count;
    }
}

static void d3d12_bind_texture(void* ud, u32 unit, const rsx_texture_state* tex)
{
    (void)ud;
    extern uint8_t* vm_base;
    extern u32 cellGcmResolveOffset(u32);

    u32 width  = (tex->image_rect >> 16) & 0xFFFF;
    u32 height = tex->image_rect & 0xFFFF;
    u32 format = (tex->format >> 8) & 0xFF;
    u32 offset = tex->offset;
    /* TEXFMT_ALL=1: every distinct texture a draw binds, whatever its format.
     * TEXFMTDBG logs only the formats this backend binds; a format it drops
     * (the draw then samples nothing) never shows up there. */
    { static int ta = -1;
      if (ta < 0) ta = getenv("TEXFMT_ALL") ? 1 : 0;
      if (ta) {
          static u32 seen[256]; static int ns = 0; int known = 0;
          const u32 key = offset ^ (format << 24) ^ unit;
          for (int k = 0; k < ns; k++) if (seen[k] == key) known = 1;
          if (!known && ns < 256) { seen[ns++] = key;
              fprintf(stderr, "[TEXFMT_ALL] unit=%u fmt=0x%02X %ux%u pitch=%u off=0x%08X "
                              "remap=0x%08X ctrl0=0x%08X filter=0x%08X%c",
                      unit, format, (tex->image_rect >> 16) & 0xFFFF, tex->image_rect & 0xFFFF,
                      tex->control3 & 0xFFFFF, offset, tex->control1, tex->control0, tex->filter, 10); }
      } }
    /* CUBEDBG=1: NV4097_SET_TEXTURE_FORMAT bit 2 is the cubemap flag, and the
     * line above throws it away with the rest of the low byte. Nothing in this
     * backend handles cube textures, so a cubemap bound for an environment
     * reflection is sampled as a plain 2D image -- which is what the chrome
     * faucet's black patches and banded escutcheons look like. */
    { static int cd = -1;
      if (cd < 0) { const char* e = getenv("CUBEDBG"); cd = e ? atoi(e) : 0; }
      if (cd && (tex->format & 4)) {
          static u32 seen[8]; static int ns = 0; int known = 0;
          for (int k = 0; k < ns; k++) if (seen[k] == offset) known = 1;
          if (!known && ns < 8) { seen[ns++] = offset;
              fprintf(stderr, "[CUBE] unit=%u offset=0x%08X %ux%u fmt=0x%02X"
                              " raw_format=0x%08X (cubemap bit SET)%c",
                      unit, offset, width, height, format, tex->format, 10); }
      } }

    static int log_count = 0;
    if (log_count < 10) {
        printf("[D3D12] bind_texture(unit=%u, offset=0x%X, fmt=0x%02X, %ux%u)\n",
               unit, offset, format, width, height);
        log_count++;
    }
    /* MOVIE_BIND=1: trace movie-plane binds (640x360 Y / 320x180 U/V) with the
     * resolved EA + a content probe -- used to diagnose the Bink frame-buffer
     * ring mismatch (the draw binds a cleared buffer 0x4D80 before the one the
     * decoder actually fills). */
    if (env_on("MOVIE_BIND", &s_env_movie_bind) &&
        ((width == 640 && height == 360) || (width == 320 && height == 180))) {
        extern u32 cellGcmResolveLocated(int local, u32 offset);
        static int _mv = 0; if (PS3_LOG_FIRST(_mv, 24)) {
            /* Resolve the SAME raw offset both ways -- as LOCAL (VRAM) and as MAIN
             * (IO-mapped) -- and count nonzero bytes over the whole plane for each.
             * If the plane the game declares (loc bits fmt&3) is zero but the OTHER
             * pool has content, the decoder wrote to a different memory space than
             * our texture resolve picked (the local-vs-main mismatch). */
            u32 loc = tex->format & 3;               /* 1=LOCAL, 2=MAIN */
            u32 ea_loc  = cellGcmResolveLocated(1, offset);
            u32 ea_main = cellGcmResolveLocated(0, offset);
            u32 plane = width * height;
            u32 nz_loc = 0, nz_main = 0;
            if (vm_base) for (u32 i = 0; i < plane; i += 137) {
                if (vm_base[ea_loc  + i]) nz_loc++;
                if (vm_base[ea_main + i]) nz_main++;
            }
            fprintf(stderr, "[mv-bind] unit=%u fmt=0x%02X loc=%u %ux%u off=0x%X | LOCAL ea=0x%08X nz=%u | MAIN ea=0x%08X nz=%u\n",
                    unit, format, loc, width, height, offset,
                    ea_loc, nz_loc, ea_main, nz_main);
        }
    }

    /* [saud-t122-c1] a zero-size bind unbinds the unit instead of leaving the previous texture in it */
    if (vm_base && (width == 0 || height == 0) && unit < 16 && saud_t122_c1_on()) s_d3d.cur_texs[unit].set = 0;
    if (!vm_base || width == 0 || height == 0) return;

    /* Record the currently-bound atlas so subsequent quad draws sample it. The
     * actual GPU upload happens in render_frame (we have no open command list
     * here). Only the 8-bit single-channel font atlas (B8, RSX fmt base 0x81 /
     * as-seen 0xA1 with the LN flag) is wired up so far; other formats fall
     * back to untextured. */
    u32 base_fmt = format & 0x9F;   /* strip LN(0x20)/UN(0x40) flags */
    /* VP path: record the latest bound texture (any supported format) so draws
     * can carry it per-draw. Location bits (format[1:0]): 1 = LOCAL, 2 = MAIN. */
    extern u32 cellGcmResolveLocated(int local, u32 offset);
    if (unit < 16 &&
        (base_fmt == 0x81 /* B8 */ || base_fmt == 0x85 /* A8R8G8B8 */ ||
         base_fmt == 0x8B /* G8B8: LBP's font atlas */ ||
         (base_fmt >= 0x86 && base_fmt <= 0x88) /* DXT1/23/45 */ ||
         base_fmt == 0x9A /* W16Z16Y16X16 half-float: RTT intermediates */ ||
         /* One- and two-channel 16/32-bit formats rsx_texture_layout already
          * decodes: X16 (God of War: Ascension's 256x256 font atlas -- without
          * it every glyph drew as a solid quad), Y16_X16, X32_FLOAT and
          * Y16_X16_FLOAT (its post-process intermediates). */
         base_fmt == 0x94 || base_fmt == 0x95 || base_fmt == 0x9C || base_fmt == 0x9F ||
         /* DEPTH24_D8 / DEPTH16 (+_FLOAT): a shadow map. Not recorded, the unit
          * got a NULL SRV and every shadow fetch read 0 -- the whole scene
          * shaded as in shadow (dark faces, near-black buildings). */
         (base_fmt >= 0x90 && base_fmt <= 0x93) ||
         /* [saud-t122-c1] any other format is recorded too: the draw then uploads it when rsx_texture_layout decodes
          * it, or binds a null SRV, instead of sampling whatever texture the unit held before. */
         saud_t122_c1_on())) {
        /* TEX_RESOLVE_AUTO=1: resolve through the page tables (local-page map
         * then IO table) instead of trusting the format's location bits. A
         * texture the guest built in main memory but tagged local resolves to
         * untouched VRAM and samples as all-zero -- geometry renders, flat. */
        { static int _ra = -1; if (_ra < 0) _ra = getenv("TEX_RESOLVE_AUTO") ? 1 : 0;
          extern u32 cellGcmResolveIO(u32);
          u32 _r = 0;
          if (_ra) _r = cellGcmResolveIO(offset);          /* IO table first */
          if (!_r) _r = cellGcmResolveLocated((tex->format & 3) == 1, offset);
          /* TEX_PROBE=1: the location bits are not always right. This title
           * binds its menu textures with a location that resolves into main
           * memory, where the bytes are all zero, while the same raw offset
           * resolved as LOCAL lands on real data -- so 100k menu draws sample
           * black and the menu never appears. When the chosen resolution is
           * empty over a sample and the other one is not, take the other. */
          { static int _tp = -1;
            if (_tp < 0) _tp = getenv("TEX_PROBE") ? 1 : 0;
            if (_tp && vm_base && _r) {
                u32 alt = cellGcmResolveLocated((tex->format & 3) != 1, offset);
                if (alt && alt != _r && alt < 0xE0000000u && _r < 0xE0000000u) {
                    u32 span = width * height / 2;
                    if (span > 4096) span = 4096;
                    u32 nz_r = 0, nz_a = 0;
                    for (u32 i = 0; i < span; i += 7) {
                        if (vm_base[_r  + i]) nz_r++;
                        if (vm_base[alt + i]) nz_a++;
                    }
                    if (nz_r == 0 && nz_a > 0) {
                        static u32 seen[32]; static int ns = 0; int known = 0;
                        for (int k = 0; k < ns; k++) if (seen[k] == offset) known = 1;
                        if (!known && ns < 32) { seen[ns++] = offset;
                            fprintf(stderr, "[TEX_PROBE] 0x%08X: %s empty, using %s"
                                            " (%u non-zero)%c", offset,
                                    ((tex->format & 3) == 1) ? "local" : "main",
                                    ((tex->format & 3) == 1) ? "main" : "local",
                                    nz_a, 10); }
                        _r = alt;
                    }
                }
            } }
          s_d3d.cur_texs[unit].off = _r; }
        s_d3d.cur_texs[unit].raw = offset;
        s_d3d.cur_texs[unit].w = width; s_d3d.cur_texs[unit].h = height;
        s_d3d.cur_texs[unit].fmt = format;   /* full byte: LN(0x20)/UN(0x40) kept */
        s_d3d.cur_texs[unit].ctrl1 = tex->control1;
        s_d3d.cur_texs[unit].cube  = (tex->format & 4) ? 1 : 0;
        s_d3d.cur_texs[unit].mips  = (tex->format >> 16) & 0xFFFFu;
        s_d3d.cur_texs[unit].pitch = tex->control3 & 0xFFFFFu;
        s_d3d.cur_texs[unit].addr   = tex->address;
        s_d3d.cur_texs[unit].filter = tex->filter;
        s_d3d.cur_texs[unit].ctrl0  = tex->control0;
        s_d3d.cur_texs[unit].border = tex->border_color;
        if (env_str("TEXFMTDBG", &s_env_texfmtdbg)) { static u32 seen[64]; static int ns=0;
            u32 k = (unit<<24) | (((tex->format>>8) & 0xFFu)<<16) | (width & 0xFFFFu);
            int f=0; for (int i=0;i<ns;i++) if (seen[i]==k) f=1;
            if (!f && ns < 64) { seen[ns++]=k;
                fprintf(stderr, "[TEXFMT] unit=%u fmt=0x%02X %ux%u mips=%u cube=%d off=0x%X%c",
                        unit, (tex->format >> 8) & 0xFFu, width, height,
                        (tex->format>>16)&0xFFFFu, (tex->format&4)?1:0, offset, 10); } }
        s_d3d.cur_texs[unit].set = 1;
    }
    if (base_fmt == 0x81 /* B8 */) {
        s_d3d.tex_src_offset = cellGcmResolveLocated((tex->format & 3) == 1, offset);
        if (s_d3d.tex_w != width || s_d3d.tex_h != height) {
            /* dims changed -> resource must be (re)created in render_frame */
            s_d3d.tex_ready = 0;
        }
        s_d3d.tex_w     = width;
        s_d3d.tex_h     = height;
        s_d3d.tex_bound = 1;
        s_d3d.tex_dirty = 1;
    } else {
        s_d3d.tex_bound = 0;
    }
}

static void d3d12_set_vertex_attribs(void* ud, const rsx_state* state)
{
    (void)ud;
    s_d3d.current_rsx_state = state;

    /* Log enabled vertex attributes for debugging. RSX_VTXDBG=<N> raises the
     * cap: the fixed 5 were all consumed by boot-time setup, so the layouts the
     * real draws use were never printed. */
    static int log_count = 0, log_cap = -1;
    if (log_cap < 0) { const char* e = getenv("RSX_VTXDBG"); log_cap = e ? atoi(e) : 5; }
    if (log_count < log_cap) {
        printf("[D3D12] set_vertex_attribs:\n");
        for (int i = 0; i < 16; i++) {
            const rsx_vertex_attrib* a = &state->vertex_attribs[i];
            if (a->enabled) {
                const char* type_name = "?";
                switch (a->type) {
                case 1: type_name = "snorm16"; break;
                case 2: type_name = "float32"; break;
                case 3: type_name = "float16"; break;
                case 4: type_name = "ubyte"; break;
                case 5: type_name = "s16"; break;
                case 7: type_name = "ubyte256"; break;
                }
                printf("  attrib[%d]: %s x%u, stride=%u, offset=0x%X\n",
                       i, type_name, a->size, a->stride, a->offset);
            }
        }
        log_count++;
    }
}

static void d3d12_set_shader(void* ud, const rsx_state* state)
{
    (void)ud;
    s_d3d.current_rsx_state = state;

    static int log_count = 0;
    if (log_count < 5) {
        printf("[D3D12] set_shader: fp_addr=0x%08X, vp_load=%u, output_mask=0x%08X\n",
               state->fragment_program_addr, state->transform_program_load,
               state->vertex_attrib_output_mask);
        log_count++;
    }

    /* TODO: Look up or compile a PSO matching this shader combination.
     * For now we use the basic vertex-colored PSO for everything. */
}

static void d3d12_set_blend(void* ud, const rsx_state* state)
{
    (void)ud;
    /* TODO: modify PSO blend state or use dynamic state.
     * D3D12 requires PSO recreation for blend state changes,
     * so we'd need a PSO cache keyed by blend configuration. */
    static int log_count = 0;
    if (log_count < 5) {
        printf("[D3D12] set_blend(enable=%d, sfactor=0x%X, dfactor=0x%X)\n",
               state->blend_enable, state->blend_sfactor, state->blend_dfactor);
        log_count++;
    }
}

static void d3d12_set_depth_stencil(void* ud, const rsx_state* state)
{
    (void)ud;
    static int log_count = 0;
    if (log_count < 5) {
        printf("[D3D12] set_depth_stencil(depth=%d, stencil=%d, func=0x%X)\n",
               state->depth_test_enable, state->stencil_test_enable,
               state->depth_func);
        log_count++;
    }
}

/* ---------------------------------------------------------------------------
 * Backend registration
 * -----------------------------------------------------------------------*/

static rsx_backend s_d3d12_backend = {0};

/* ---------------------------------------------------------------------------
 * Public API
 * -----------------------------------------------------------------------*/

int rsx_d3d12_backend_init(u32 width, u32 height, const char* title)
{
    /* PS3RECOMP_RSX_PRESENT_THREAD has no half here: say so once and present
     * as always. */
    if (rsx_present_thread_requested()) rsx_present_thread_unsupported("d3d12", NULL);
    memset(&s_d3d, 0, sizeof(s_d3d));
    s_d3d.width = width;
    s_d3d.height = height;
    s_d3d.clear_color[0] = 0.0f;
    s_d3d.clear_color[1] = 0.0f;
    s_d3d.clear_color[2] = 0.1f;
    s_d3d.clear_color[3] = 1.0f;

    /* Debug: dump the first N presented frames to BMP if CELLMARK_DUMP is set
     * (its numeric value when > 1, else 24). */
    {
        const char* dv = getenv("CELLMARK_DUMP");
        int n = dv ? atoi(dv) : 0;
        s_d3d.dump_frames_left = dv ? (n > 1 ? n : 24) : 0;
        /* CELLMARK_DUMP_SKIP=N: ignore the first N presents before dumping.
         * The opening frames are the loading screen; the interesting content
         * only appears once the sim SPUs have advanced the scene. */
        { const char* sv = getenv("CELLMARK_DUMP_SKIP");
          s_d3d.dump_skip_left = sv ? atoi(sv) : 0; }
    }

    t123_settings_load();         /* [saud-t123-ini] before any switch below is read */
    hidpi_setup(width, height);   /* [sf-hidpi 1794] no-op unless SF_HIDPI=1 */

    /* Create window */
    {
        extern char g_rsx_title_base[128];
        snprintf(g_rsx_title_base, sizeof(g_rsx_title_base), "%s",
                 title ? title : "ps3recomp");
    }
    s_d3d.hwnd = create_window(width, height, title);
    if (!s_d3d.hwnd) {
        printf("[D3D12] ERROR: Window creation failed\n");
        return -1;
    }

    /* Initialize D3D12 */
    if (init_d3d12(width, height) != 0) {
        printf("[D3D12] ERROR: D3D12 initialization failed\n");
        return -1;
    }

    if (s_hd.on) hidpi_log_window();   /* [sf-hidpi 1794] */

    /* Set up backend callbacks */
    s_d3d12_backend.userdata          = &s_d3d;
    s_d3d12_backend.init              = d3d12_init;
    s_d3d12_backend.shutdown          = d3d12_shutdown;
    s_d3d12_backend.begin_frame       = d3d12_begin_frame;
    s_d3d12_backend.end_frame         = d3d12_end_frame;
    s_d3d12_backend.present           = d3d12_present;
    s_d3d12_backend.clear             = d3d12_clear;
    s_d3d12_backend.set_render_target = d3d12_set_render_target;
    s_d3d12_backend.set_viewport      = d3d12_set_viewport;
    s_d3d12_backend.set_blend         = d3d12_set_blend;
    s_d3d12_backend.set_depth_stencil = d3d12_set_depth_stencil;
    s_d3d12_backend.set_shader        = d3d12_set_shader;
    s_d3d12_backend.set_vertex_attribs = d3d12_set_vertex_attribs;
    s_d3d12_backend.draw_arrays       = d3d12_draw_arrays;
    { extern void (*g_saud_imm_draw)(void*, u32, const float*, u32); g_saud_imm_draw = saud_imm_draw_cb; }   /* [saud-immdraw] */
    s_d3d12_backend.draw_indexed      = d3d12_draw_indexed;
    s_d3d12_backend.bind_texture      = d3d12_bind_texture;

    rsx_set_backend(&s_d3d12_backend);

    s_d3d.initialized = 1;
    s_d3d.last_fps_time = GetTickCount64();

    printf("[D3D12] Backend ready: %ux%u\n", width, height);
    return 0;
}

void rsx_d3d12_backend_shutdown(void)
{
    if (!s_d3d.initialized) return;

    t127_stop();   /* [saud-t127] the frame-generation thread stops presenting first */
    wait_for_gpu();

    /* Release D3D12 resources */
    if (s_d3d.vertex_buffer) {
        s_d3d.vertex_buffer->lpVtbl->Unmap(s_d3d.vertex_buffer, 0, NULL);
        s_d3d.vertex_buffer->lpVtbl->Release(s_d3d.vertex_buffer);
    }
    if (s_d3d.pipeline_state)        s_d3d.pipeline_state->lpVtbl->Release(s_d3d.pipeline_state);
    if (s_d3d.pipeline_state_lines)  s_d3d.pipeline_state_lines->lpVtbl->Release(s_d3d.pipeline_state_lines);
    if (s_d3d.pipeline_state_points) s_d3d.pipeline_state_points->lpVtbl->Release(s_d3d.pipeline_state_points);
    if (s_d3d.depth_buffer) s_d3d.depth_buffer->lpVtbl->Release(s_d3d.depth_buffer);
    if (s_d3d.dsv_heap)     s_d3d.dsv_heap->lpVtbl->Release(s_d3d.dsv_heap);
    if (s_d3d.root_signature) s_d3d.root_signature->lpVtbl->Release(s_d3d.root_signature);
    if (s_d3d.fence) s_d3d.fence->lpVtbl->Release(s_d3d.fence);
    if (s_d3d.fence_event) CloseHandle(s_d3d.fence_event);
    if (s_d3d.cmd_list) s_d3d.cmd_list->lpVtbl->Release(s_d3d.cmd_list);
    if (s_d3d.tex_ring) s_d3d.tex_ring->lpVtbl->Release(s_d3d.tex_ring);
    for (u32 i = 0; i < FRAME_COUNT; i++) {
        if (s_d3d.cmd_allocators[i]) s_d3d.cmd_allocators[i]->lpVtbl->Release(s_d3d.cmd_allocators[i]);
        if (s_d3d.render_targets[i]) s_d3d.render_targets[i]->lpVtbl->Release(s_d3d.render_targets[i]);
    }
    if (s_d3d.rtv_heap) s_d3d.rtv_heap->lpVtbl->Release(s_d3d.rtv_heap);
    if (s_d3d.swap_chain) s_d3d.swap_chain->lpVtbl->Release(s_d3d.swap_chain);
    if (s_d3d.cmd_queue) s_d3d.cmd_queue->lpVtbl->Release(s_d3d.cmd_queue);
    if (s_d3d.device) s_d3d.device->lpVtbl->Release(s_d3d.device);

    if (s_d3d.hwnd) DestroyWindow(s_d3d.hwnd);

    rsx_set_backend(NULL);
    s_d3d.initialized = 0;

    printf("[D3D12] Backend shut down\n");
}

int rsx_d3d12_backend_pump_messages(void)
{
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        if (msg.message == WM_QUIT) return -1;
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return s_d3d.window_closed ? -1 : 0;
}

void rsx_d3d12_backend_present(void)
{
    if (blink_dbg())
        printf("[PRESENT] draws=%u clears_since_last=%u clear_presents=%u\n",
               s_d3d.draw_count, s_dbg_clears_since_present, s_clear_presents);
    s_dbg_clears_since_present = 0;

    /* A clear boundary may have already rendered this exact guest flip. Skip
     * only that duplicate. A lifetime `s_clear_presents > 0` gate permanently
     * disabled flip presentation when a later title phase stopped issuing
     * display clears, so records accumulated to MAX_DRAWS and were truncated. */
    {
        extern unsigned cellGcm_flip_request_count(void);
        if (rsx_present_flip_already_rendered(
                s_clear_presents, s_last_clear_presented_flip,
                cellGcm_flip_request_count())) {
            s_dg_dup_skips++;   /* [sf-diag1796] counted only */
            return;
        }
    }

    /* Same display gate as d3d12_present: a batch of offscreen pass work only
     * (render-to-texture) keeps accumulating until its composite arrives.
     * Empty batches present only until the first real frame -- after that an
     * empty present is a flip/drain race and wipes the screen for a frame
     * (wave: black flashes and layout flicker between frames). */
    static int s_seen_content = 0;
    int has_display = (s_d3d.draw_count == 0 && !s_seen_content);
    for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++)
        if (!s_d3d.draws[_i].is_clear && s_d3d.draws[_i].rt_off == 0 && !s_d3d.draws[_i].no_color) {
            has_display = 1;
            break;
        }
    /* The guest-framebuffer present needs the pass to run at all. */
    { static int gfb = -1;
      if (gfb < 0) { const char* e = getenv("GCM_GUEST_FB"); gfb = e ? 1 : 0; }
      if (gfb) has_display = 1; }
    /* [sf] SF_COMPOSITE=<hex RT offset | 2>: GPU-copy that off_rt to the backbuffer each frame (diagnostic). */
    { static const char* _sc = (const char*)1; if (_sc == (const char*)1) _sc = getenv("SF_COMPOSITE");
      if (_sc) s_composite_src = (u32)strtoul(_sc, NULL, 16); }
    if (s_composite_src) has_display = 1;
    /* [sf-fix1797] The display draws of this guest frame may have run in an earlier batch that a
     * VB flush executed (sf_flush_if_full); the flip completes that frame, so present it. */
    if (!has_display && s_sf_frame_disp) { has_display = 1; s_dg_lost_frames++; }
    if (has_display && s_d3d.draw_count > 0) s_seen_content = 1;
    /* The same accounting as d3d12_present: this ticker is the present many
     * titles reach. A title that renders only to offscreen surfaces had
     * every flip skipped here with nothing logged. */
    s_d3d12_stats.flips++;
    {
        const CellGcmDisplayInfo* di = cellGcmGetDisplayBufferByFlipIndex(cellGcmGetCurrentDisplayBufferId());
        s_d3d12_stats.last_display_offset = di ? di->offset : 0;
    }
    /* [sf-diag1796] LOG-ONLY per-flip accounting on the live flip path. lost = a flip whose last
     * batch has no display draw although an earlier flushed batch of the frame drew the display
     * (that frame renders without a present). Summary every 300 flips; one line per flip for the
     * first 60 flips after each arm, and for the first SF_FRAMELOG=<n> flips. */
    {
        static long framelog = -1; static unsigned long long fl_n = 0;
        if (framelog < 0) { const char* e = getenv("SF_FRAMELOG"); framelog = e ? atol(e) : 0; }
        const int lost = (!has_display && s_sf_frame_disp && s_d3d.draw_count) ? 1 : 0;
        if (lost) s_dg_lost_frames++;
        if (s_sf_flush_cur) {
            s_sf_flips_with_flush++;
            if (s_sf_flush_cur > s_sf_flush_maxpf) s_sf_flush_maxpf = s_sf_flush_cur;
        }
        if ((framelog > 0 && fl_n < (unsigned long long)framelog) || (s_dg_arm && s_dg_flips_logged < 60)) {
            fl_n++; if (s_dg_arm) s_dg_flips_logged++;
            fprintf(stderr, "[sf-frame] flip=%llu arm=%d disp_off=0x%X records=%u sfflush=%llu has_display=%d earlier_batch_display=%d lost=%d frame=%llu batches_so_far=%d%c",
                    (unsigned long long)s_d3d12_stats.flips, s_dg_arm, s_d3d12_stats.last_display_offset,
                    s_d3d.draw_count, s_sf_flush_cur, has_display, s_sf_frame_disp, lost, s_dg_frame_id, s_dg_bif, 10);
        }
        s_sf_flush_cur = 0;
        if ((s_d3d12_stats.flips % 300u) == 0) {
            fprintf(stderr, "[sf-frame] flips=%llu rendered=%llu disp_off=0x%X last_draws=%u pending_draws=%u"
                            " sfflush_total=%llu sfflush_last300=%llu flips_with_flush=%llu max_flush_per_flip=%llu"
                            " clears_skipped=%llu clears_by_guest_after_flush=%llu lost_frames=%llu dup_flip_skips=%llu"
                            " guest_frames=%llu batches=%llu arm=%d nv_gpu_copies=%llu nv_skipped=%llu%c",
                    (unsigned long long)s_d3d12_stats.flips, (unsigned long long)s_d3d12_stats.flips_rendered,
                    s_d3d12_stats.last_display_offset, s_dbg_last_draws, s_d3d.draw_count,
                    s_sf_flush_total, s_sf_flush_win, s_sf_flips_with_flush, s_sf_flush_maxpf,
                    s_sf_clear_skipped, s_sf_clear_pending_used, s_dg_lost_frames, s_dg_dup_skips,
                    s_dg_frame_id, s_dg_batch_id, s_dg_arm, s_fx_copies, s_fx_skips, 10);
            s_sf_flush_win = 0;
        }
    }
    if (s_d3d.initialized && has_display) s_d3d12_stats.flips_rendered++;
    else if (s_d3d.initialized && s_d3d.draw_count) {
        s_d3d12_stats.flips_deferred++;
        for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++)
            if (!s_d3d.draws[_i].is_clear && s_d3d12_stats.last_display_offset &&
                s_d3d.draws[_i].rt_off == s_d3d12_stats.last_display_offset) {
                s_d3d12_stats.deferred_with_display_draw++;
                break;
            }
    }
    d3d12_print_stats();

    /* VP_SUBMIT=<N>: has_display gates render_frame() entirely, so a batch whose
     * records all target an OFFSCREEN rt (rt_off != 0) presents without ever
     * running the draw pass -- the backbuffer then shows only the clear, which
     * reads as "nothing rasterizes" from every downstream check. */
    { static int cap = -1, n = 0;
      if (cap < 0) { const char* e = getenv("VP_SUBMIT"); cap = e ? atoi(e) : 0; }
      if (cap && n < cap && s_d3d.draw_count) { n++;
        u32 onscreen = 0, offscreen = 0, clears = 0;
        for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++) {
            if (s_d3d.draws[_i].is_clear) { clears++; continue; }
            if (s_d3d.draws[_i].rt_off) offscreen++; else onscreen++;
        }
        { /* Which surfaces the batch's draws actually target -- "offscreen=57"
           * does not say whether they all go to one RT or scatter. */
          u32 offs[8]; u32 cnt[8]; int nd = 0;
          for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++) {
              if (s_d3d.draws[_i].is_clear) continue;
              u32 o = s_d3d.draws[_i].rt_off; int f = -1;
              for (int _j = 0; _j < nd; _j++) if (offs[_j] == o) { f = _j; break; }
              if (f < 0) { if (nd < 8) { offs[nd] = o; cnt[nd] = 1; nd++; } }
              else cnt[f]++;
          }
          { u32 vp = 0, novp = 0;
            for (u32 _i = 0; _i < s_d3d.draw_count && _i < MAX_DRAWS; _i++) {
                if (s_d3d.draws[_i].is_clear) continue;
                if (s_d3d.draws[_i].is_vp) vp++; else novp++;
            }
            /* The execution loop skips anything without is_vp, so a batch full
             * of !is_vp records is counted, gated and then never drawn. */
            fprintf(stderr, "[PRESENTGATE] is_vp=%u not_vp=%u%c", vp, novp, 10); }
          fprintf(stderr, "[PRESENTGATE] targets:");
          for (int _j = 0; _j < nd; _j++)
              fprintf(stderr, " 0x%08X x%u", offs[_j], cnt[_j]);
          fprintf(stderr, "%c", 10); }
        fprintf(stderr, "[PRESENTGATE] records=%u onscreen=%u offscreen=%u clears=%u"
                        " has_display=%d seen_content=%d -> render_frame=%s\n",
                s_d3d.draw_count, onscreen, offscreen, clears, has_display,
                s_seen_content, (s_d3d.initialized && has_display) ? "YES" : "SKIPPED"); } }

    /* Execute the batch whenever it has draws. Gating the whole call on
     * has_display meant a render-to-texture pass -- every draw targeting an
     * offscreen surface -- was DISCARDED rather than deferred, so the texture
     * it produces was never written and whatever sampled it later read an
     * empty resource. Only the Present needs onscreen content. */
    if (s_d3d.initialized && (has_display || s_d3d.draw_count > 0)) {
        { extern void rsx_reset_upload_claims(void);
          static int remap = -1;
          if (remap < 0) { const char* e = getenv("TEX_REMAP"); remap = e ? atoi(e) : 0; }
          if (remap) rsx_reset_upload_claims(); }
        s_present_this_frame = has_display;
        render_frame();
        s_present_this_frame = 1;
    }
}

#else /* !_WIN32 */

#include <ps3emu/ps3types.h>   /* u32 (header includes above are inside the _WIN32 guard) */
#include <stdio.h>

/* Stub for non-Windows — D3D12 is Windows-only */
int rsx_d3d12_backend_init(u32 w, u32 h, const char* t)
{
    (void)w; (void)h; (void)t;
    printf("[D3D12] Not available on this platform (use Vulkan backend)\n");
    return -1;
}
void rsx_d3d12_backend_shutdown(void) {}
int rsx_d3d12_backend_pump_messages(void) { return 0; }
void rsx_d3d12_backend_present(void) {}

#endif /* _WIN32 */
