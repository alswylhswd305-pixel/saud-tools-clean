/* sf_pso_library.c -- see sf_pso_library.h. Original code for this project (no third-party source).
 * [sf-async] 2026-12-02: thread-safe. The library, its counters and its file are guarded by one SRW lock; the
 * expensive driver compile (CreateGraphicsPipelineState) runs outside the lock so shader worker threads compile in
 * parallel. ID3D12PipelineLibrary is internally synchronised except for concurrent loads of the same pipeline,
 * which the lock rules out. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "sf_pso_library.h"

static int s_on = -1;                       /* -1 unknown, 0 off, 1 on (read and written under s_lock) */
static SRWLOCK s_lock = SRWLOCK_INIT;       /* [sf-async] guards everything below */
static ID3D12PipelineLibrary* s_lib;
static void* s_blob;                        /* must outlive the library (D3D12 rule) */
static char  s_path[600];
static unsigned s_added, s_saved_added;
static ULONGLONG s_last_save;
static unsigned long long s_hits, s_miss, s_stores, s_store_fail;
static double s_hit_ms, s_miss_ms;

static unsigned long long fnv(unsigned long long h, const void* p, size_t n)
{
    const unsigned char* b = (const unsigned char*)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 1099511628211ull; }
    return h;
}
static double now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

/* Name = hash of everything that defines the pipeline, by value: shader bytecode, input layout (semantic strings
 * included) and every non-pointer field of the description. Identical descriptions give identical names in any
 * session; D3D12 re-checks the full description on load, so a name collision can only cause a fallback. */
static void pso_name(const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd, wchar_t out[40])
{
    D3D12_GRAPHICS_PIPELINE_STATE_DESC c;
    memset(&c, 0, sizeof c);
    c.StreamOutput.RasterizedStream = pd->StreamOutput.RasterizedStream;
    c.BlendState = pd->BlendState; c.SampleMask = pd->SampleMask; c.RasterizerState = pd->RasterizerState;
    c.DepthStencilState = pd->DepthStencilState; c.IBStripCutValue = pd->IBStripCutValue;
    c.PrimitiveTopologyType = pd->PrimitiveTopologyType; c.NumRenderTargets = pd->NumRenderTargets;
    memcpy(c.RTVFormats, pd->RTVFormats, sizeof c.RTVFormats); c.DSVFormat = pd->DSVFormat;
    c.SampleDesc = pd->SampleDesc; c.NodeMask = pd->NodeMask; c.Flags = pd->Flags;
    unsigned long long h = 1469598103934665603ull;
    static const char ver[] = "sfpso v1";
    h = fnv(h, ver, sizeof ver);
    h = fnv(h, &c.BlendState, sizeof c.BlendState);         /* field by field: no padding of the outer struct */
    h = fnv(h, &c.SampleMask, sizeof c.SampleMask);
    h = fnv(h, &c.RasterizerState, sizeof c.RasterizerState);
    h = fnv(h, &c.DepthStencilState, sizeof c.DepthStencilState);
    h = fnv(h, &c.IBStripCutValue, sizeof c.IBStripCutValue);
    h = fnv(h, &c.PrimitiveTopologyType, sizeof c.PrimitiveTopologyType);
    h = fnv(h, &c.NumRenderTargets, sizeof c.NumRenderTargets);
    h = fnv(h, c.RTVFormats, sizeof c.RTVFormats);
    h = fnv(h, &c.DSVFormat, sizeof c.DSVFormat);
    h = fnv(h, &c.SampleDesc, sizeof c.SampleDesc);
    h = fnv(h, &c.NodeMask, sizeof c.NodeMask);
    h = fnv(h, &c.Flags, sizeof c.Flags);
    const D3D12_SHADER_BYTECODE* sh[5] = { &pd->VS, &pd->PS, &pd->DS, &pd->HS, &pd->GS };
    for (int i = 0; i < 5; i++) {
        h = fnv(h, &sh[i]->BytecodeLength, sizeof sh[i]->BytecodeLength);
        if (sh[i]->pShaderBytecode && sh[i]->BytecodeLength) h = fnv(h, sh[i]->pShaderBytecode, sh[i]->BytecodeLength);
    }
    h = fnv(h, &pd->InputLayout.NumElements, sizeof pd->InputLayout.NumElements);
    for (UINT i = 0; i < pd->InputLayout.NumElements; i++) {
        const D3D12_INPUT_ELEMENT_DESC* e = &pd->InputLayout.pInputElementDescs[i];
        if (e->SemanticName) h = fnv(h, e->SemanticName, strlen(e->SemanticName) + 1);
        UINT v[6] = { e->SemanticIndex, (UINT)e->Format, e->InputSlot, e->AlignedByteOffset,
                      (UINT)e->InputSlotClass, e->InstanceDataStepRate };
        h = fnv(h, v, sizeof v);
    }
    swprintf(out, 40, L"sfpso_%016llx", h);
}

/* Called with s_lock held exclusively. */
static void lib_init(ID3D12Device* dev, const char* path)
{
    const char* off = getenv("SF_PSOCACHE_OFF");
    s_on = (off && atoi(off)) || !path || !*path ? 0 : 1;
    if (!s_on) { fprintf(stderr, "[sf-psolib] OFF%c", 10); return; }
    ID3D12Device1* d1 = NULL;
    if (FAILED(dev->lpVtbl->QueryInterface(dev, &IID_ID3D12Device1, (void**)&d1)) || !d1) {
        s_on = 0; fprintf(stderr, "[sf-psolib] ID3D12Device1 not available: OFF%c", 10); return;
    }
    snprintf(s_path, sizeof s_path, "%s", path);
    size_t sz = 0;
    FILE* f = fopen(s_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
        if (n > 0 && (s_blob = malloc((size_t)n)) && fread(s_blob, 1, (size_t)n, f) == (size_t)n) sz = (size_t)n;
        fclose(f);
    }
    double t0 = now_ms();
    HRESULT hr = E_FAIL;
    if (sz) hr = d1->lpVtbl->CreatePipelineLibrary(d1, s_blob, sz, &IID_ID3D12PipelineLibrary, (void**)&s_lib);
    if (FAILED(hr) || !s_lib) {
        if (sz) fprintf(stderr, "[sf-psolib] stored library rejected (hr 0x%08lX: other driver/GPU or damaged): starting empty%c", (unsigned long)hr, 10);
        free(s_blob); s_blob = NULL; sz = 0;
        hr = d1->lpVtbl->CreatePipelineLibrary(d1, NULL, 0, &IID_ID3D12PipelineLibrary, (void**)&s_lib);
    }
    d1->lpVtbl->Release(d1);
    if (FAILED(hr) || !s_lib) { s_on = 0; fprintf(stderr, "[sf-psolib] CreatePipelineLibrary failed 0x%08lX: OFF%c", (unsigned long)hr, 10); return; }
    s_last_save = GetTickCount64();
    fprintf(stderr, "[sf-psolib] ON: %s (%zu bytes loaded in %.1f ms, thread-safe)%c", s_path, sz, now_ms() - t0, 10);
}

/* Called with s_lock held exclusively and s_on == 1. */
static HRESULT lib_load_locked(const wchar_t* name, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                               ID3D12PipelineState** out)
{
    double t0 = now_ms();
    HRESULT hr = s_lib->lpVtbl->LoadGraphicsPipeline(s_lib, name, pd, &IID_ID3D12PipelineState, (void**)out);
    if (SUCCEEDED(hr) && *out) {
        s_hits++; s_hit_ms += now_ms() - t0;
        if (s_hits <= 3 || (s_hits % 500) == 0)
            fprintf(stderr, "[sf-psolib] hit (hits %llu %.1f ms total, misses %llu %.1f ms total)%c", s_hits, s_hit_ms, s_miss, s_miss_ms, 10);
        return hr;
    }
    *out = NULL;
    return SUCCEEDED(hr) ? E_FAIL : hr;
}

HRESULT sfpso_create(ID3D12Device* dev, const char* path, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                     ID3D12PipelineState** out, int* from_cache)
{
    if (from_cache) *from_cache = 0;
    *out = NULL;
    wchar_t name[40]; pso_name(pd, name);
    AcquireSRWLockExclusive(&s_lock);
    if (s_on < 0) lib_init(dev, path);
    if (!s_on) {
        ReleaseSRWLockExclusive(&s_lock);
        return dev->lpVtbl->CreateGraphicsPipelineState(dev, pd, &IID_ID3D12PipelineState, (void**)out);
    }
    double t0 = now_ms();
    HRESULT hr = lib_load_locked(name, pd, out);
    if (SUCCEEDED(hr)) { if (from_cache) *from_cache = 1; ReleaseSRWLockExclusive(&s_lock); return hr; }
    ReleaseSRWLockExclusive(&s_lock);
    /* The driver compile: unlocked, so several worker threads can run it at once (the device is free-threaded). */
    hr = dev->lpVtbl->CreateGraphicsPipelineState(dev, pd, &IID_ID3D12PipelineState, (void**)out);
    AcquireSRWLockExclusive(&s_lock);
    s_miss++; s_miss_ms += now_ms() - t0;
    if (SUCCEEDED(hr) && *out) {
        /* Two threads may have built the same pipeline: the second store fails harmlessly (name exists). */
        if (SUCCEEDED(s_lib->lpVtbl->StorePipeline(s_lib, name, *out))) { s_stores++; s_added++; }
        else s_store_fail++;
    }
    if (s_miss <= 3 || (s_miss % 100) == 0)
        fprintf(stderr, "[sf-psolib] miss -> created (misses %llu %.1f ms total, stored %llu, store failures %llu)%c",
                s_miss, s_miss_ms, s_stores, s_store_fail, 10);
    ReleaseSRWLockExclusive(&s_lock);
    return hr;
}

HRESULT sfpso_load_only(ID3D12Device* dev, const char* path, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                        ID3D12PipelineState** out)
{
    *out = NULL;
    wchar_t name[40]; pso_name(pd, name);
    AcquireSRWLockExclusive(&s_lock);
    if (s_on < 0) lib_init(dev, path);
    HRESULT hr = s_on == 1 ? lib_load_locked(name, pd, out) : E_FAIL;
    ReleaseSRWLockExclusive(&s_lock);
    return hr;
}

void sfpso_save(unsigned min_interval_ms)
{
    AcquireSRWLockExclusive(&s_lock);
    if (s_on != 1 || !s_lib || s_added == s_saved_added) { ReleaseSRWLockExclusive(&s_lock); return; }
    ULONGLONG t = GetTickCount64();
    if (min_interval_ms && t - s_last_save < min_interval_ms) { ReleaseSRWLockExclusive(&s_lock); return; }
    s_last_save = t;
    const unsigned added = s_added;
    SIZE_T n = s_lib->lpVtbl->GetSerializedSize(s_lib);
    void* buf = n ? malloc(n) : NULL;
    double t0 = now_ms();
    const int ok = buf && SUCCEEDED(s_lib->lpVtbl->Serialize(s_lib, buf, n));
    ReleaseSRWLockExclusive(&s_lock);   /* the file write below does not block worker threads */
    if (ok) {
        char tmp[620]; snprintf(tmp, sizeof tmp, "%s.tmp", s_path);
        FILE* f = fopen(tmp, "wb");
        if (f) {
            const size_t w = fwrite(buf, 1, n, f); fclose(f);
            if (w == n && MoveFileExA(tmp, s_path, MOVEFILE_REPLACE_EXISTING)) {
                AcquireSRWLockExclusive(&s_lock);
                if (added > s_saved_added) s_saved_added = added;
                ReleaseSRWLockExclusive(&s_lock);
                fprintf(stderr, "[sf-psolib] saved %zu bytes (%u pipelines added this session) in %.1f ms%c",
                        (size_t)n, added, now_ms() - t0, 10);
            }
        }
    }
    free(buf);
}
