/* sf_pso_library -- persistent Direct3D 12 graphics pipeline cache (SAUD framework component, game-independent).
 *
 * Wraps CreateGraphicsPipelineState with an ID3D12PipelineLibrary that is loaded from and saved to one file, so a
 * pipeline (shaders + all fixed-function state) that was created in any earlier session is loaded instead of being
 * compiled by the driver again. Correctness is delegated to D3D12 itself: LoadGraphicsPipeline only returns a pipeline
 * whose stored description matches the one requested; anything else falls back to a normal creation. If the file was
 * written by another driver or GPU, CreatePipelineLibrary rejects it and an empty library is used (never an error).
 *
 * Environment: SF_PSOCACHE_OFF=1 disables it (plain CreateGraphicsPipelineState). The file path is given by the caller.
 * No game knowledge: callers pass a fully built D3D12_GRAPHICS_PIPELINE_STATE_DESC.
 * [sf-async] 2026-12-02: every function is thread-safe (shader worker threads call sfpso_create concurrently with
 * the render thread); the driver compile itself runs outside the internal lock.
 */
#ifndef SF_PSO_LIBRARY_H
#define SF_PSO_LIBRARY_H
#include <d3d12.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Create (or load) a graphics pipeline. path: library file (created if missing); NULL = no persistence.
 * *from_cache (optional) = 1 when it came from the library. Returns the same HRESULT contract as
 * ID3D12Device::CreateGraphicsPipelineState. */
HRESULT sfpso_create(ID3D12Device* dev, const char* path, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                     ID3D12PipelineState** out, int* from_cache);
/* [sf-async] Load only: S_OK + *out when the library already holds this pipeline, otherwise a failure HRESULT and
 * *out = NULL. Never compiles, so it is cheap enough for the render thread. */
HRESULT sfpso_load_only(ID3D12Device* dev, const char* path, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pd,
                        ID3D12PipelineState** out);
/* Write the library to its file if pipelines were added since the last save and at least min_interval_ms passed
 * (0 = now). Safe to call every frame; writes to <path>.tmp and renames it over <path>. */
void sfpso_save(unsigned min_interval_ms);
#ifdef __cplusplus
}
#endif
#endif
