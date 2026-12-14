/*
 * ps3recomp - cellAudio HLE implementation
 *
 * Real audio mixing and output. A background mixing thread reads audio data
 * from each active port's buffer in guest memory, mixes them, and outputs
 * to the host audio device.
 *
 * Backend selection:
 *   - Windows default: WASAPI (via mmdeviceapi)
 *   - Everywhere else / if PS3RECOMP_AUDIO_USE_SDL2 defined: SDL2 audio
 *
 * Define PS3RECOMP_AUDIO_USE_SDL2 to force SDL2 backend on Windows.
 *
 * SAUD runtime layer object saud_cellAudio.obj (SAUD Audio Tool, 2026-12-02). Built from a COPY of
 * sfauto/fixAudioFollow/src/cellAudio.c (sha256 c3e61a98..., the source of runtime_layer/cellAudio.obj, which stays
 * linked as the fallback object). Kept unchanged: [sf-audiofollow] (SF_AUDIO_FOLLOW_OFF), [sf-mixpace1805]
 * (SF_MIXPACE_OFF), [sf-timer1805] (SF_TIMERRES_OFF), [sf-mix1801] (SF_DOWNMIX_OLD). Added:
 *   [sf-1814]       device queue cap (knowledge/strikeforce/diffs/fix__sf-1814__cellAudio.c.diff), SAUD default
 *                   target 20 ms (sf-1814: 16; see SAUD_AUDIO_TARGET_DEFAULT_MS), buffer target + 10 ms.
 *                   SF_AUDIOLAT1814_OFF=1 = old 60 ms buffer; SF_AUDIO_TARGET_MS=8..60.
 *   [saud-audio]    one notify slot per key (SetNotifyEventQueue after CreateNotifyEventQueue used to add a second
 *                   one = two audio events per block); SAUD_NOTIFY_DEDUP_OFF=1 = old.
 *   [saud-audio]    AUDIO_RATE=1 measurement line: device queue (padding) min/avg/max in ms, stream latency, device
 *                   period, port ring lead (blocks written ahead of the read cursor), holes, underruns. Log only.
 *   [saud-movietap] host-side movie sound tap: the HLE movie player hands the PCM it serves to the game
 *                   (saud_audio_tap_push); it is mixed ONLY while every guest port is silent during a movie, and
 *                   stops for the rest of that movie the moment the game's own output becomes audible, so a movie
 *                   is never heard twice. SAUD_MOVIE_TAP=0 turns it off.
 *   [saud-drift]    (2026-12-04) mixpace drift correction: holds the device queue at its start level instead of
 *                   letting it drain to empty (device clock faster than QPC, or a pacer stall).
 *                   SAUD_AUDIO_DRIFT_OFF=1 = old.
 */

#include "<HOME>/Documents/Codex/ps3recomp-v020-test/ps3recomp/runtime/memory/vm.h"   /* vm_commit */
#include "cellAudio.h"
#include "audio_pace.h"
#include "<HOME>/Documents/Codex/ps3recomp-v020-test/ps3recomp/runtime/ppu/ppu_memory.h"   /* vm_base, vm_read64, vm_write32 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <math.h>
#include "ps3emu/log_first.h"
#include "ps3emu/thread_name.h"

/* Event-queue push/lookup (runtime/syscalls/sys_event.c). Forward-declared
 * rather than including sys_event.h to avoid pulling PPU context/syscall
 * table types into the HLE audio module. */
extern int      sys_event_queue_push_by_id(uint32_t queue_id,
                                            uint64_t source, uint64_t data1,
                                            uint64_t data2,  uint64_t data3);
extern uint32_t sys_event_find_queue_by_key(uint64_t key);
extern uint32_t sys_event_queue_create_direct(uint64_t key, int32_t size);

/* ---------------------------------------------------------------------------
 * Backend selection
 * -----------------------------------------------------------------------*/

#if defined(PS3RECOMP_AUDIO_USE_SDL2)
  #define AUDIO_BACKEND_SDL2    1
  #define AUDIO_BACKEND_WASAPI  0
#elif defined(_WIN32)
  #define AUDIO_BACKEND_SDL2    0
  #define AUDIO_BACKEND_WASAPI  1
#else
  #define AUDIO_BACKEND_SDL2    1
  #define AUDIO_BACKEND_WASAPI  0
#endif

#if AUDIO_BACKEND_WASAPI
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <mmdeviceapi.h>
  #include <audioclient.h>
  #include <process.h>

  /* Define WASAPI COM GUIDs (avoids needing uuid.lib linkage for these) */
  #ifdef __cplusplus
    #define GUID_SECT
  #else
    #define GUID_SECT
  #endif
  #ifndef DEFINE_AUDIO_GUID
    #ifdef INITGUID
      #define DEFINE_AUDIO_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
              const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }
    #else
      #define DEFINE_AUDIO_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
              const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }
    #endif
  #endif
  DEFINE_AUDIO_GUID(ps3r_CLSID_MMDeviceEnumerator, 0xBCDE0395,0xE52F,0x467C,0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E);
  DEFINE_AUDIO_GUID(ps3r_IID_IMMDeviceEnumerator,  0xA95664D2,0x9614,0x4F35,0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6);
  DEFINE_AUDIO_GUID(ps3r_IID_IAudioClient,         0x1CB9AD4C,0xDBFA,0x4c32,0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2);
  DEFINE_AUDIO_GUID(ps3r_IID_IAudioRenderClient,   0xF294ACFC,0x3146,0x4483,0xA7,0xBF,0xAD,0xDC,0xA7,0xC2,0x60,0xE2);

  /* Map to the names used in the code */
  #define IID_IMMDeviceEnumerator  ps3r_IID_IMMDeviceEnumerator
  #define CLSID_MMDeviceEnumerator ps3r_CLSID_MMDeviceEnumerator
  #define IID_IAudioClient         ps3r_IID_IAudioClient
  #define IID_IAudioRenderClient   ps3r_IID_IAudioRenderClient
#endif

#if AUDIO_BACKEND_SDL2
  #include <SDL2/SDL.h>
#endif

/* Portable threading */
#ifdef _WIN32
  #include <windows.h>
  typedef HANDLE thread_t;
  typedef CRITICAL_SECTION mutex_t;
  #define mutex_init(m)    InitializeCriticalSection(m)
  #define mutex_destroy(m) DeleteCriticalSection(m)
  #define mutex_lock(m)    EnterCriticalSection(m)
  #define mutex_unlock(m)  LeaveCriticalSection(m)
#else
  #include <pthread.h>
  #include <unistd.h>
  #include <time.h>
  #include <errno.h>   /* EINTR from clock_nanosleep */
  typedef pthread_t thread_t;
  typedef pthread_mutex_t mutex_t;
  #define mutex_init(m)    pthread_mutex_init(m, NULL)
  #define mutex_destroy(m) pthread_mutex_destroy(m)
  #define mutex_lock(m)    pthread_mutex_lock(m)
  #define mutex_unlock(m)  pthread_mutex_unlock(m)
#endif

/* ---------------------------------------------------------------------------
 * Internal state
 * -----------------------------------------------------------------------*/

/* Per-port audio buffer allocated on the host side.
 * In a full emulator these would be in guest VM memory; here we allocate
 * host buffers and expose their addresses through portAddr/readIndexAddr. */
#define AUDIO_PORT_BUF_MAX  (CELL_AUDIO_BLOCK_32 * CELL_AUDIO_BLOCK_SAMPLES * CELL_AUDIO_PORT_8CH)

typedef struct {
    int                  in_use;
    int                  running;
    CellAudioPortParam   param;
    float*               buffer;        /* host audio buffer (float samples) */
    u32                  buf_size;       /* buffer size in bytes */
    u64                  read_index;     /* current read position (block index) */
    u64                  write_index;    /* where the game is writing */
    /* For address reporting to guest */
    u64                  port_addr;      /* guest-visible buffer address */
    u64                  read_idx_addr;  /* guest-visible read index address */
} AudioPortSlot;

static int            s_audio_initialized = 0;
static AudioPortSlot  s_ports[CELL_AUDIO_PORT_MAX];

/* Event queue notification */
typedef struct {
    int  in_use;
    u64  key;
} AudioNotifySlot;
static AudioNotifySlot s_notify_queues[CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES];

/* Timestamp anchor for cellAudioGetPortTimestamp (microseconds, set at init) */
static u64            s_audio_start_us = 0;

/* Mixing thread */
static unsigned long long g_audio_dropped;   /* frames the device had no room for */
#ifdef _WIN32
static unsigned g_audio_holes[CELL_AUDIO_PORT_MAX];   /* AUDIO_RATE: empty blocks right after a block with sound */
/* [saud-audio] AUDIO_RATE measurement, reset every report (5 s): device queue depth sampled before each block goes in,
 * blocks the guest had written ahead of the read cursor (ring lead), blocks submitted on an almost empty queue. */
static double   s_sa_qsum;
static unsigned s_sa_qmin = 0xFFFFFFFFu, s_sa_qmax, s_sa_qn, s_sa_low;
static double   s_sa_lead_sum;
static unsigned s_sa_lead_n, s_sa_lead1;
#endif
/* [saud-audio] notify events pushed and blocks notified (notify_per_block; 1.00 is right). */
static unsigned s_sa_npush, s_sa_nblk;
static volatile int  s_mix_thread_running = 0;
static thread_t      s_mix_thread;
#ifndef _WIN32
/* Is s_mix_thread a thread that exists and has not been joined? The Win32
 * branch asks that of the HANDLE itself, which it nulls after closing;
 * pthread_t has no such value, so carry the flag. */
static int           s_mix_thread_live = 0;
#endif
static mutex_t       s_audio_mutex;

/* Output mix buffer (stereo, one block worth) */
static float s_mix_buffer[CELL_AUDIO_BLOCK_SAMPLES * 2];

/* ---------------------------------------------------------------------------
 * Host audio output backend
 * -----------------------------------------------------------------------*/

#if AUDIO_BACKEND_SDL2

static SDL_AudioDeviceID s_sdl_audio_dev = 0;

static int audio_backend_init(void)
{
    if (SDL_WasInit(SDL_INIT_AUDIO) == 0) {
        if (SDL_InitSubSystem(SDL_INIT_AUDIO) < 0) {
            printf("[cellAudio] SDL audio init failed: %s\n", SDL_GetError());
            return -1;
        }
    }

    SDL_AudioSpec want, have;
    memset(&want, 0, sizeof(want));
    want.freq     = CELL_AUDIO_SAMPLE_RATE;
    want.format   = AUDIO_F32SYS;
    want.channels = 2;
    want.samples  = CELL_AUDIO_BLOCK_SAMPLES;
    want.callback = NULL; /* We'll use SDL_QueueAudio */

    s_sdl_audio_dev = SDL_OpenAudioDevice(NULL, 0, &want, &have, 0);
    if (s_sdl_audio_dev == 0) {
        printf("[cellAudio] SDL_OpenAudioDevice failed: %s\n", SDL_GetError());
        return -1;
    }

    SDL_PauseAudioDevice(s_sdl_audio_dev, 0); /* Start playback */
    return 0;
}

static void audio_backend_shutdown(void)
{
    if (s_sdl_audio_dev) {
        SDL_CloseAudioDevice(s_sdl_audio_dev);
        s_sdl_audio_dev = 0;
    }
}

static void audio_backend_submit(const float* stereo_samples, u32 num_samples)
{
    if (s_sdl_audio_dev) {
        SDL_QueueAudio(s_sdl_audio_dev, stereo_samples,
                       num_samples * 2 * sizeof(float));
    }
}

/* SDL queues without bound: keep about four blocks ahead of the device. */
static int audio_backend_room(void)
{
    if (!s_sdl_audio_dev) return -1;
    return SDL_GetQueuedAudioSize(s_sdl_audio_dev) / (2 * sizeof(float)) <
           CELL_AUDIO_BLOCK_SAMPLES * 4 ? CELL_AUDIO_BLOCK_SAMPLES : 0;
}

static void audio_backend_wait(void) { SDL_Delay(1); }

static u32 audio_backend_queued_samples(void)
{
    if (s_sdl_audio_dev) {
        return SDL_GetQueuedAudioSize(s_sdl_audio_dev) / (2 * sizeof(float));
    }
    return 0;
}

#endif /* AUDIO_BACKEND_SDL2 */

#if AUDIO_BACKEND_WASAPI

static IAudioClient*        s_wasapi_client = NULL;
static IAudioRenderClient*  s_wasapi_render = NULL;
static HANDLE               s_wasapi_event  = NULL;
static UINT32               s_wasapi_buf_frames = 0;
static WCHAR                s_dev_id[256];      /* [sf-audiofollow] endpoint id of the open stream */
/* [sf-1814] device queue cap: the PS3 has no queue behind the 8-block port ring; keep ~16 ms here, not 60.
 * SF_AUDIOLAT1814_OFF=1: old 60 ms buffer filled to the top. SF_AUDIO_TARGET_MS overrides the cap (8..60). */
static UINT32               s_sf1814_cap = 0;
/* SAUD 2026-12-02: default queue target 20 ms (sf-1814 used 16). The queue measured just before each block goes in moves
 * between cap - period - block and cap - block; with a 10 ms device period and 5.33 ms blocks a 16 ms cap leaves a
 * 0.67 ms floor (SW3Z: queue min 0.7 ms, 3965 of 76873 blocks under 1.3 ms). 20 ms leaves ~4.7 ms for scheduling
 * jitter. SF_AUDIO_TARGET_MS=8..60 still overrides it. */
#define SAUD_AUDIO_TARGET_DEFAULT_MS 20
static int sf1814_lat_on(void) { static int v = -1; if (v < 0) { const char* e = getenv("SF_AUDIOLAT1814_OFF"); v = !(e && *e && *e != '0'); } return v; }
/* [saud-audio] what the open stream really does (measured, for AUDIO_RATE and cellAudioOut's latency answer) */
static double               s_saud_period_ms = 0.0, s_saud_stream_lat_ms = 0.0;

static int audio_backend_init(void)
{
    HRESULT hr;

    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != S_FALSE && hr != RPC_E_CHANGED_MODE) {
        printf("[cellAudio] CoInitializeEx failed: 0x%08lX\n", hr);
        return -1;
    }

    IMMDeviceEnumerator* enumerator = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                          &IID_IMMDeviceEnumerator, (void**)&enumerator);
    if (FAILED(hr)) {
        printf("[cellAudio] Failed to create device enumerator: 0x%08lX\n", hr);
        return -1;
    }

    IMMDevice* device = NULL;
    hr = enumerator->lpVtbl->GetDefaultAudioEndpoint(enumerator, eRender,
                                                      eConsole, &device);
    enumerator->lpVtbl->Release(enumerator);
    if (FAILED(hr)) {
        printf("[cellAudio] Failed to get default audio endpoint: 0x%08lX\n", hr);
        return -1;
    }

    { LPWSTR id = NULL;   /* [sf-audiofollow] remember which endpoint we opened */
      if (SUCCEEDED(device->lpVtbl->GetId(device, &id)) && id) { wcsncpy(s_dev_id, id, 255); s_dev_id[255] = 0; CoTaskMemFree(id); }
      else s_dev_id[0] = 0; }
    hr = device->lpVtbl->Activate(device, &IID_IAudioClient, CLSCTX_ALL,
                                   NULL, (void**)&s_wasapi_client);
    device->lpVtbl->Release(device);
    if (FAILED(hr)) {
        printf("[cellAudio] Failed to activate audio client: 0x%08lX\n", hr);
        return -1;
    }

    WAVEFORMATEX wfx;
    wfx.wFormatTag      = WAVE_FORMAT_IEEE_FLOAT;
    wfx.nChannels       = 2;
    wfx.nSamplesPerSec  = CELL_AUDIO_SAMPLE_RATE;
    wfx.wBitsPerSample  = 32;
    wfx.nBlockAlign     = wfx.nChannels * (wfx.wBitsPerSample / 8);
    wfx.nAvgBytesPerSec = wfx.nSamplesPerSec * wfx.nBlockAlign;
    wfx.cbSize          = 0;

    /* Event-driven, 60 ms by default (PS3_AUDIO_BUF_MS). The old 20 ms ran
     * dry whenever the mixing thread lost the CPU for a moment -- with every
     * core busy running SPU/PPU code that was often, and each time is an
     * audible stutter (Bink cutscenes most of all). */
    REFERENCE_TIME buf_duration = sf1814_lat_on() ? 200000 : 600000; /* [sf-1814] 20 ms (old 60 ms) in 100 ns units */
    { /* SAUD: a queue target above 16 ms needs a buffer that can hold it: target + 10 ms (one device period). */
      const char* e = getenv("SF_AUDIO_TARGET_MS"); int t = e ? atoi(e) : SAUD_AUDIO_TARGET_DEFAULT_MS;
      if (t < 8 || t > 60) t = SAUD_AUDIO_TARGET_DEFAULT_MS;
      if (sf1814_lat_on() && t > 16) buf_duration = (REFERENCE_TIME)(t + 10) * 10000; }
    { const char* e = getenv("PS3_AUDIO_BUF_MS"); const int ms = e ? atoi(e) : 0;
      if (ms >= 10 && ms <= 500) buf_duration = (REFERENCE_TIME)ms * 10000; }
    s_wasapi_event = CreateEventW(NULL, FALSE, FALSE, NULL);

    /* Shared mode only takes the device's own mix format unless the stream
     * asks the audio engine to convert: on a device not running 48 kHz stereo
     * float (a 44.1 kHz or 5.1 output) Initialize failed with
     * AUDCLNT_E_UNSUPPORTED_FORMAT and every title ran silent. */
#ifndef AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
#define AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM      0x80000000
#endif
#ifndef AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
#define AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY 0x08000000
#endif
    const DWORD convert = AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    hr = s_wasapi_client->lpVtbl->Initialize(
        s_wasapi_client,
        AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK | convert,
        buf_duration, 0, &wfx, NULL);

    if (FAILED(hr)) {
        /* Fallback: try without event callback */
        hr = s_wasapi_client->lpVtbl->Initialize(
            s_wasapi_client,
            AUDCLNT_SHAREMODE_SHARED,
            convert, buf_duration, 0, &wfx, NULL);
        if (FAILED(hr)) {
            printf("[cellAudio] WASAPI Initialize failed: 0x%08lX\n", hr);
            s_wasapi_client->lpVtbl->Release(s_wasapi_client);
            s_wasapi_client = NULL;
            CloseHandle(s_wasapi_event);
            s_wasapi_event = NULL;
            return -1;
        }
        CloseHandle(s_wasapi_event);
        s_wasapi_event = NULL;
    } else {
        s_wasapi_client->lpVtbl->SetEventHandle(s_wasapi_client, s_wasapi_event);
    }

    s_wasapi_client->lpVtbl->GetBufferSize(s_wasapi_client, &s_wasapi_buf_frames);
    { REFERENCE_TIME per_def = 0, per_min = 0, lat = 0; s_wasapi_client->lpVtbl->GetDevicePeriod(s_wasapi_client, &per_def, &per_min);
      s_wasapi_client->lpVtbl->GetStreamLatency(s_wasapi_client, &lat);
      UINT32 cap = s_wasapi_buf_frames;
      if (sf1814_lat_on()) { const char* e = getenv("SF_AUDIO_TARGET_MS"); int ms = e ? atoi(e) : SAUD_AUDIO_TARGET_DEFAULT_MS; if (ms < 8 || ms > 60) ms = SAUD_AUDIO_TARGET_DEFAULT_MS;
          UINT32 want = (UINT32)ms * 48u; const UINT32 per = (UINT32)(per_def * 48 / 10000);
          if (want < per + 256u) want = per + 256u;   /* one device period plus one block */
          if (want < cap) cap = want; }
      s_sf1814_cap = cap;
      s_saud_period_ms = per_def / 10000.0; s_saud_stream_lat_ms = lat / 10000.0;
      fprintf(stderr, "[sf-1814] audio device buffer %u frames, period %.2f ms, queue cap %u frames (%.1f ms), stream latency %.2f ms%s%c",
              s_wasapi_buf_frames, per_def / 10000.0, cap, cap / 48.0, lat / 10000.0, sf1814_lat_on() ? "" : " (SF_AUDIOLAT1814_OFF)", 10); }

    hr = s_wasapi_client->lpVtbl->GetService(
        s_wasapi_client, &IID_IAudioRenderClient, (void**)&s_wasapi_render);
    if (FAILED(hr)) {
        printf("[cellAudio] Failed to get render client: 0x%08lX\n", hr);
        s_wasapi_client->lpVtbl->Release(s_wasapi_client);
        s_wasapi_client = NULL;
        return -1;
    }

    s_wasapi_client->lpVtbl->Start(s_wasapi_client);
    return 0;
}

static void audio_backend_shutdown(void)
{
    if (s_wasapi_client) {
        s_wasapi_client->lpVtbl->Stop(s_wasapi_client);
    }
    if (s_wasapi_render) {
        s_wasapi_render->lpVtbl->Release(s_wasapi_render);
        s_wasapi_render = NULL;
    }
    if (s_wasapi_client) {
        s_wasapi_client->lpVtbl->Release(s_wasapi_client);
        s_wasapi_client = NULL;
    }
    if (s_wasapi_event) {
        CloseHandle(s_wasapi_event);
        s_wasapi_event = NULL;
    }
}

static void audio_backend_submit(const float* stereo_samples, u32 num_samples)
{
    if (!s_wasapi_render) return;

    UINT32 padding = 0;
    s_wasapi_client->lpVtbl->GetCurrentPadding(s_wasapi_client, &padding);

    UINT32 available = s_wasapi_buf_frames - padding;
    if (num_samples > available) {
        g_audio_dropped += num_samples - available;
        num_samples = available;
    }
    if (num_samples == 0) return;

    BYTE* buf = NULL;
    HRESULT hr = s_wasapi_render->lpVtbl->GetBuffer(s_wasapi_render, num_samples, &buf);
    if (SUCCEEDED(hr) && buf) {
        /* PS3_MUTE=1: silence at the device, nothing else changes -- the
         * title still gets a working cellAudio and the device still paces
         * it, unlike PS3_NO_AUDIO, which sends the title down its no-audio
         * path. For unattended runs. */
        static int mute = -1;
        if (mute < 0) mute = getenv("PS3_MUTE") ? 1 : 0;
        memcpy(buf, stereo_samples, num_samples * 2 * sizeof(float));
        s_wasapi_render->lpVtbl->ReleaseBuffer(s_wasapi_render, num_samples,
                                               mute ? AUDCLNT_BUFFERFLAGS_SILENT : 0);
    }
}

/* Frames the device can take right now; -1 with no device open. */
/* [sf-audiofollow] Follow the Windows default output device (SF_AUDIO_FOLLOW_OFF=1 = old behaviour).
 * The stream is opened on the default endpoint once. When that endpoint goes away (Bluetooth earbuds switched off:
 * GetCurrentPadding -> AUDCLNT_E_DEVICE_INVALIDATED 0x88890004, seen in candidate_g8_20261129-021820) the old code
 * paced on the clock forever and the game stayed silent for the rest of the session. Now, on the mixer thread
 * (the only thread that touches the device): if the stream failed, or the default endpoint id changed (earbuds
 * connected or removed), close it and reopen on the current default; retried every 500 ms while no device works. */
static int audio_follow_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_AUDIO_FOLLOW_OFF"); v = (e && atoi(e)) ? 0 : 1;
                 fprintf(stderr, "[sf-audiofollow] follow default audio device %s%c", v ? "ON" : "OFF", 10); }
    return v;
}
static void audio_follow_reopen(const char* why)
{
    audio_backend_shutdown();
    const int rc = audio_backend_init();
    fprintf(stderr, "[sf-audiofollow] %s: reopened default device -> %s%c", why, rc == 0 ? "OK" : "no device yet (will retry)", 10);
    fflush(stderr);
}
static int audio_follow_default_changed(void)
{
    IMMDeviceEnumerator* en = NULL; IMMDevice* d = NULL; LPWSTR id = NULL; int changed = 0;
    if (FAILED(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void**)&en)) || !en) return 0;
    if (SUCCEEDED(en->lpVtbl->GetDefaultAudioEndpoint(en, eRender, eConsole, &d)) && d) {
        if (SUCCEEDED(d->lpVtbl->GetId(d, &id)) && id) { changed = wcscmp(id, s_dev_id) != 0; CoTaskMemFree(id); }
        d->lpVtbl->Release(d);
    }
    en->lpVtbl->Release(en);
    return changed;
}
static int audio_backend_room(void)
{
    if (audio_follow_on()) {
        static ULONGLONG last_try = 0, last_check = 0;
        const ULONGLONG now = GetTickCount64();
        if (!s_wasapi_client) {                                  /* lost earlier and not reopened yet */
            if (now - last_try >= 500) { last_try = now; audio_follow_reopen("no stream"); }
            if (!s_wasapi_client) return -1;
        } else if (now - last_check >= 1000) {                   /* default device switched (earbuds on/off) */
            last_check = now;
            if (audio_follow_default_changed()) { last_try = now; audio_follow_reopen("default device changed"); if (!s_wasapi_client) return -1; }
        }
    }
    if (!s_wasapi_client) return -1;
    UINT32 padding = 0;
    const HRESULT hr = s_wasapi_client->lpVtbl->GetCurrentPadding(s_wasapi_client, &padding);
    if (FAILED(hr) && audio_follow_on()) {                       /* device invalidated: reopen now */
        fprintf(stderr, "[sf-audiofollow] stream failed 0x%08lX%c", (unsigned long)hr, 10);
        audio_follow_reopen("stream failed");
        return -1;                                               /* this block paces on the clock; next call uses the new stream */
    }
    if (FAILED(hr)) {
        /* Device gone (AUDCLNT_E_DEVICE_INVALIDATED on a default-device
         * change, sleep, ...): pace on the clock rather than spin. */
        static int _n = 0; if (PS3_LOG_FIRST(_n, 4))
            fprintf(stderr, "[cellAudio] GetCurrentPadding failed 0x%08lX -- clock pacing%c", (unsigned long)hr, 10);
        return -1;
    }
    {   /* [sf-1814] room under the queue cap, not under the whole device buffer (SF_AUDIOLAT1814_OFF: cap = buffer) */
        const UINT32 cap = s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames;
        return padding >= cap ? 0 : (int)(cap - padding);
    }
}

/* [saud-audio] one queue-depth sample per block, taken right before the block is submitted (AUDIO_RATE only). */
static void saud_audio_measure_queue(void)
{
    if (!s_wasapi_client) return;
    UINT32 pad = 0;
    if (FAILED(s_wasapi_client->lpVtbl->GetCurrentPadding(s_wasapi_client, &pad))) return;
    s_sa_qsum += pad; s_sa_qn++;
    if (pad < s_sa_qmin) s_sa_qmin = pad;
    if (pad > s_sa_qmax) s_sa_qmax = pad;
    if (pad < CELL_AUDIO_BLOCK_SAMPLES / 4) s_sa_low++;      /* under 1.3 ms queued: the device is about to run dry */
}

/* Block until the device has consumed some of its buffer. */
static void audio_backend_wait(void)
{
    if (s_wasapi_event) WaitForSingleObject(s_wasapi_event, 10);
    else Sleep(1);
}


#endif /* AUDIO_BACKEND_WASAPI */

/* ---------------------------------------------------------------------------
 * Mixing
 * -----------------------------------------------------------------------*/

/* Guest PCM is BIG-ENDIAN float32; the port buffer is a raw vm_base view, so
 * every sample must be byte-swapped before use. Reading it as a host float
 * turned the whole mix into denormal noise -- silence after clipping (LBP
 * had a verified end-to-end pipeline with no audible output). */
static inline float ld_be_f32(const float* p)
{
    u32 v;
    memcpy(&v, p, 4);
    v = (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
    float f;
    memcpy(&f, &v, 4);
    return f;
}

/* Mix one block from all active ports into s_mix_buffer (stereo float) */
/* [sf-mix1801] switches and clip counter (1801_audio). */
static int sf_downmix_old(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SF_DOWNMIX_OLD");
        v = (e && e[0] == '1') ? 1 : 0;
        fprintf(stderr, "[sf-mix1801] SF_DOWNMIX_OLD=%d (%s)\n", v,
                v ? "old 7.1 downmix (gain up to 3.0)" : "new 7.1 downmix: front .7071, C .5, surround .5, back .5, no LFE");
        fflush(stderr);
    }
    return v;
}
static void sf_clip_note(u32 nclip)
{
    static unsigned long long blocks, clipped, clip_blocks, last_blocks, last_clipped;
    blocks++;
    if (nclip) { clipped += nclip; clip_blocks++; }
    /* 48000/256 = 187.5 blocks per second; report about every 10 s. */
    if (blocks - last_blocks >= 1875) {
        fprintf(stderr, "[sf-mix1801] clip: last10s=%llu samples, total=%llu samples in %llu of %llu blocks (downmix_old=%d)\n",
                clipped - last_clipped, clipped, clip_blocks, blocks, sf_downmix_old());
        fflush(stderr);
        last_blocks = blocks; last_clipped = clipped;
    }
}

/* ====================================================================== [saud-movietap]
 * The HLE movie player (cellSail sound adapter) hands every block of movie PCM it serves to the game to
 * saud_audio_tap_push() as well, already folded to stereo. The game is meant to play that PCM through its own
 * audio engine; when that route produces nothing (SW3Z: the movie stream never reaches the port), the movie is
 * silent. Rule, per movie (session):
 *   - the tap mixes only while a movie is running (pushes within the last 250 ms),
 *   - only once the game's own output (every port, measured BEFORE the tap is added) has been silent (peak under
 *     1e-3) for the last 24 blocks (128 ms) while the movie PCM itself was audible (peak >= 0.01) in at least 12 of
 *     them: real movie sound the game did not play (a silent stream or a game route that is merely starting never
 *     turns it on),
 *   - and it stops for the rest of that movie the moment the game's own output turns audible (3 of the last 4
 *     blocks), so a movie the game does play is never heard twice.
 * Playback keeps ~2 blocks behind the newest pushed PCM (the game reads its movie sound a few blocks ahead of the
 * picture, as the game's own route would). SAUD_MOVIE_TAP=0: observe only (movie windows and the game's own output are
 * still logged, with block numbers = [audio-peak] block# = index+1 in the AUDIO_WAV dump; nothing is ever mixed).
 * Windows mix thread only. */
static unsigned s_saud_blocks;                     /* blocks mixed so far (same count as [audio-peak] block#) */
#ifdef _WIN32
#define SAUD_TAP_FRAMES 32768u                     /* 0.68 s of stereo at 48 kHz */
static SRWLOCK            s_tap_lock = SRWLOCK_INIT;
static float              s_tap_ring[SAUD_TAP_FRAMES * 2];
static unsigned long long s_tap_w, s_tap_r;        /* stereo frames pushed / consumed */
static ULONGLONG          s_tap_last_push_ms;
static unsigned           s_tap_push_session, s_tap_session;
static int                s_tap_on, s_tap_veto;
static unsigned long long s_tap_hist;              /* bit per block: game output audible */
static unsigned long long s_tap_ahist;             /* bit per block: the movie PCM due this block is audible */
static unsigned           s_tap_blocks, s_tap_mixed, s_tap_short, s_tap_loud_total;
static int saud_tap_mode(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SAUD_MOVIE_TAP"); v = (e && *e == '0') ? 0 : 1;
        fprintf(stderr, "[saud-movietap] %s%c", v ? "auto: movie sound mixed only while the game's own output is silent during a movie"
                                                  : "observe only (SAUD_MOVIE_TAP=0): movie windows logged, nothing mixed", 10); fflush(stderr); }
    return v;
}
/* stereo: interleaved host float L/R, frames: stereo frames; session: changes when a new movie starts */
void saud_audio_tap_push(unsigned session, const float* stereo, int frames)
{
    if (!stereo || frames <= 0) return;
    (void)saud_tap_mode();
    if (frames > (int)SAUD_TAP_FRAMES) frames = (int)SAUD_TAP_FRAMES;
    AcquireSRWLockExclusive(&s_tap_lock);
    if (session != s_tap_push_session) { s_tap_push_session = session; s_tap_r = s_tap_w; }
    for (int i = 0; i < frames; i++) {
        const unsigned idx = (unsigned)(s_tap_w % SAUD_TAP_FRAMES);
        s_tap_ring[idx * 2 + 0] = stereo[i * 2 + 0];
        s_tap_ring[idx * 2 + 1] = stereo[i * 2 + 1];
        s_tap_w++;
    }
    if (s_tap_w - s_tap_r > SAUD_TAP_FRAMES) s_tap_r = s_tap_w - SAUD_TAP_FRAMES;
    s_tap_last_push_ms = GetTickCount64();
    ReleaseSRWLockExclusive(&s_tap_lock);
}
static unsigned saud_tap_popcount(unsigned long long h, int nbits)
{
    unsigned n = 0; for (int i = 0; i < nbits; i++) n += (unsigned)((h >> i) & 1ull); return n;
}
static void saud_tap_summary(const char* why)
{
    if (s_tap_blocks)
        fprintf(stderr, "[saud-movietap] movie session %u %s at block#%u: %u blocks, game output audible in %u, tap mixed %u blocks (%.2f s), tap short %u, %s%c",
                s_tap_session, why, s_saud_blocks, s_tap_blocks, s_tap_loud_total, s_tap_mixed, s_tap_mixed * 256.0 / 48000.0, s_tap_short,
                !saud_tap_mode() ? "observe only" : s_tap_veto ? "stopped: the game plays this movie itself"
                                 : (s_tap_mixed ? "game route silent: host tap played it" : "tap not needed"), 10);
    s_tap_on = 0; s_tap_veto = 0; s_tap_hist = 0; s_tap_ahist = 0; s_tap_blocks = s_tap_mixed = s_tap_short = s_tap_loud_total = 0;
}
static void saud_tap_mix(void)
{
    float gpk = 0.0f;                              /* the game's own output this block, before the tap */
    for (u32 i = 0; i < CELL_AUDIO_BLOCK_SAMPLES * 2; i++) { const float a = s_mix_buffer[i] < 0 ? -s_mix_buffer[i] : s_mix_buffer[i]; if (a > gpk) gpk = a; }
    AcquireSRWLockExclusive(&s_tap_lock);
    const ULONGLONG now = GetTickCount64();
    const int movie = s_tap_last_push_ms && now - s_tap_last_push_ms < 250;
    if (!movie) {
        if (s_tap_blocks) saud_tap_summary("ended");
        s_tap_r = s_tap_w;
        ReleaseSRWLockExclusive(&s_tap_lock);
        return;
    }
    if (s_tap_push_session != s_tap_session || !s_tap_blocks) {
        if (s_tap_blocks) saud_tap_summary("replaced");
        s_tap_session = s_tap_push_session;
        fprintf(stderr, "[saud-movietap] movie session %u: first PCM at block#%u%c", s_tap_session, s_saud_blocks, 10);
    }
    s_tap_blocks++;
    s_tap_hist = (s_tap_hist << 1) | (gpk >= 1e-3f ? 1ull : 0ull);
    if (gpk >= 1e-3f) s_tap_loud_total++;
    {   /* the movie PCM this block would play (the read cursor sits ~2 blocks behind the newest push) */
        float tpk = 0.0f;
        u32 have = (u32)(s_tap_w - s_tap_r); if (have > CELL_AUDIO_BLOCK_SAMPLES) have = CELL_AUDIO_BLOCK_SAMPLES;
        for (u32 i = 0; i < have * 2; i++) {
            const float a = s_tap_ring[(unsigned)(((s_tap_r + i / 2) % SAUD_TAP_FRAMES) * 2 + (i & 1))];
            const float b = a < 0 ? -a : a; if (b > tpk) tpk = b; }
        s_tap_ahist = (s_tap_ahist << 1) | (tpk >= 0.01f ? 1ull : 0ull);
    }
    const unsigned loud4  = saud_tap_popcount(s_tap_hist, 4);
    const unsigned loud24 = saud_tap_popcount(s_tap_hist, 24);
    const unsigned pcm24  = saud_tap_popcount(s_tap_ahist, 24);
    if (!saud_tap_mode()) { if (s_tap_w - s_tap_r > 2u * CELL_AUDIO_BLOCK_SAMPLES) s_tap_r = s_tap_w - 2u * CELL_AUDIO_BLOCK_SAMPLES;
                            ReleaseSRWLockExclusive(&s_tap_lock); return; }
    if (!s_tap_on && !s_tap_veto && s_tap_loud_total >= 24) {
        /* the game played 24+ blocks of this movie itself: its route works; a later silence is the game's own (a skipped
         * or faded movie), so the tap never starts for the rest of this movie */
        s_tap_veto = 1;
        fprintf(stderr, "[saud-movietap] movie session %u: the game plays this movie itself (%u audible blocks) -- tap not needed%c",
                s_tap_session, s_tap_loud_total, 10);
    }
    if (s_tap_on && loud4 >= 3) {
        s_tap_on = 0; s_tap_veto = 1;
        fprintf(stderr, "[saud-movietap] movie session %u: the game's own output is audible (peak %.4f) -- tap stopped for this movie%c", s_tap_session, gpk, 10);
    } else if (!s_tap_on && !s_tap_veto && s_tap_blocks >= 24 && loud24 == 0 && pcm24 >= 12) {
        s_tap_on = 1;
        if (s_tap_w - s_tap_r > 2u * CELL_AUDIO_BLOCK_SAMPLES) s_tap_r = s_tap_w - 2u * CELL_AUDIO_BLOCK_SAMPLES;
        fprintf(stderr, "[saud-movietap] movie session %u: game output silent for 24 blocks while the movie PCM was audible in %u of them "
                        "(%u blocks into the movie) -- host tap on%c", s_tap_session, pcm24, s_tap_blocks, 10);
    }
    if (s_tap_on) {
        if (s_tap_w - s_tap_r > 8u * CELL_AUDIO_BLOCK_SAMPLES) s_tap_r = s_tap_w - 2u * CELL_AUDIO_BLOCK_SAMPLES;  /* keep in step */
        u32 have = (u32)(s_tap_w - s_tap_r); if (have > CELL_AUDIO_BLOCK_SAMPLES) have = CELL_AUDIO_BLOCK_SAMPLES;
        for (u32 s = 0; s < have; s++) {
            const unsigned idx = (unsigned)((s_tap_r + s) % SAUD_TAP_FRAMES);
            s_mix_buffer[s * 2 + 0] += s_tap_ring[idx * 2 + 0];
            s_mix_buffer[s * 2 + 1] += s_tap_ring[idx * 2 + 1];
        }
        s_tap_r += have;
        if (have < CELL_AUDIO_BLOCK_SAMPLES) s_tap_short++;
        s_tap_mixed++;
    } else if (s_tap_w - s_tap_r > 2u * CELL_AUDIO_BLOCK_SAMPLES) s_tap_r = s_tap_w - 2u * CELL_AUDIO_BLOCK_SAMPLES;
    ReleaseSRWLockExclusive(&s_tap_lock);
}
static int saud_tap_active(void) { return s_tap_on; }
#else
void saud_audio_tap_push(unsigned session, const float* stereo, int frames) { (void)session; (void)stereo; (void)frames; }
#endif

/* [saud-audio] what the host really adds after the port ring, in ms: the device queue cap plus the stream latency the
 * audio engine reports. For cellAudioOutGetDeviceInfo's latency. 0 when no device is open. */
int saud_audio_host_latency_ms(void)
{
#if AUDIO_BACKEND_WASAPI
    if (s_wasapi_client && s_wasapi_buf_frames) {
        const UINT32 cap = s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames;
        return (int)(cap / 48.0 + s_saud_stream_lat_ms + 0.5);
    }
#endif
    return 0;
}

static void audio_mix_one_block(void)
{
    s_saud_blocks++;
    memset(s_mix_buffer, 0, sizeof(s_mix_buffer));

    mutex_lock(&s_audio_mutex);

    for (int p = 0; p < CELL_AUDIO_PORT_MAX; p++) {
        AudioPortSlot* port = &s_ports[p];
        /* Diagnostic: a port that HOLDS PCM but was never started is inaudible
         * by design -- flag it once so "no PortStart" vs "no data" is decidable
         * from the log (LBP's Bink movie audio port sat exactly there). */
        if (port->in_use && !port->running && port->buffer) {
            static u8 warned[CELL_AUDIO_PORT_MAX];
            if (!warned[p]) {
                u32 probe = (u32)(port->param.nBlock * CELL_AUDIO_BLOCK_SAMPLES *
                                  port->param.nChannel);
                int nz = 0;
                for (u32 s = 0; s < probe; s += 64) if (port->buffer[s] != 0.0f) { nz = 1; break; }
                if (nz) {
                    warned[p] = 1;
                    fprintf(stderr, "[cellAudio] port %d HAS DATA but never started"
                            " -- game withheld PortStart\n", p);
                }
            }
        }
        if (!port->in_use || !port->running || !port->buffer)
            continue;

        u32 nch    = (u32)port->param.nChannel;
        u32 nblock = (u32)port->param.nBlock;
        float level = port->param.level;
        if (level <= 0.0f) level = 1.0f;
        if (level > 1.0f) level = 1.0f;

        /* Read one block at the current read_index */
        u32 block_idx = (u32)(port->read_index % nblock);
        u32 block_offset = block_idx * CELL_AUDIO_BLOCK_SAMPLES * nch;
        float* src = port->buffer + block_offset;

        /* AUDIO_PEAK diag: which blocks of this port's WHOLE ring hold data,
         * vs which block the read cursor is on -- distinguishes "writer never
         * writes" from "writer and reader cycle out of phase". */
        { static int s_pk = -1; if (s_pk < 0) s_pk = getenv("AUDIO_PEAK") ? 1 : 0;
          if (s_pk) { static _Thread_local unsigned _c;
            if ((++_c % 400) == 0) {
                char map[36]; u32 b;
                for (b = 0; b < nblock && b < 32; b++) {
                    const float* bp = port->buffer + b * CELL_AUDIO_BLOCK_SAMPLES * nch;
                    int nz = 0;
                    for (u32 s2 = 0; s2 < CELL_AUDIO_BLOCK_SAMPLES * nch; s2 += 16)
                        if (bp[s2] != 0.0f) { nz = 1; break; }
                    map[b] = nz ? '#' : '.';
                }
                map[b] = 0;
                fprintf(stderr, "[audio-ring] port %d ridx=%llu blk=%u ring=[%s]\n",
                        p, (unsigned long long)port->read_index, block_idx, map);
            } } }

#ifdef _WIN32   /* reported by the Windows mix thread's AUDIO_RATE */
        /* AUDIO_RATE: a block with nothing in it right after one with sound is a hole, the guest's audio engine late
         * with it (what the mix then plays is a click or a gap, whatever the device does). */
        { static int hole_on = -1; static u32 prev_nz[CELL_AUDIO_PORT_MAX];
          if (hole_on < 0) hole_on = getenv("AUDIO_RATE") ? 1 : 0;
          if (hole_on) { int nz = 0;
            for (u32 s2 = 0; s2 < CELL_AUDIO_BLOCK_SAMPLES * nch; s2 += 2) if (src[s2] != 0.0f) { nz = 1; break; }
            if (!nz && prev_nz[p]) g_audio_holes[p]++;
            prev_nz[p] = nz;
            /* [saud-audio] ring lead: how many blocks from the read cursor on hold data. 1 = the guest wrote this block
             * and nothing after it (one period of margin); 0 is a hole. Only blocks with sound are counted. */
            if (nz) { u32 lead = 1;
                for (u32 k = 1; k < nblock; k++) {
                    const float* bp = port->buffer + ((block_idx + k) % nblock) * CELL_AUDIO_BLOCK_SAMPLES * nch;
                    int nz2 = 0;
                    for (u32 s2 = 0; s2 < CELL_AUDIO_BLOCK_SAMPLES * nch; s2 += 2) if (bp[s2] != 0.0f) { nz2 = 1; break; }
                    if (!nz2) break;
                    lead++;
                }
                s_sa_lead_sum += lead; s_sa_lead_n++; if (lead == 1) s_sa_lead1++; } } }
#endif

        for (u32 s = 0; s < CELL_AUDIO_BLOCK_SAMPLES; s++) {
            float left, right;
            if (nch >= 2) {
                left  = ld_be_f32(&src[s * nch + 0]) * level;
                right = ld_be_f32(&src[s * nch + 1]) * level;
            } else {
                /* Mono: duplicate to both channels */
                left = right = ld_be_f32(&src[s]) * level;
            }

            /* If 7.1, mix center and other channels into stereo */
            if (nch == 8 && sf_downmix_old()) {
                float center = ld_be_f32(&src[s * 8 + 2]) * level * 0.707f;
                float lfe    = ld_be_f32(&src[s * 8 + 3]) * level * 0.5f;
                float rl     = ld_be_f32(&src[s * 8 + 4]) * level * 0.5f;
                float rr     = ld_be_f32(&src[s * 8 + 5]) * level * 0.5f;
                float sl     = ld_be_f32(&src[s * 8 + 6]) * level * 0.3f;
                float sr     = ld_be_f32(&src[s * 8 + 7]) * level * 0.3f;
                left  += center + lfe + rl + sl;
                right += center + lfe + rr + sr;
            } else if (nch == 8) {
                /* [sf-mix1801] 7.1 -> stereo with headroom: the old sum had a
                 * worst-case gain of 3.0 per side and clipped hard (25,687
                 * clipped samples in the audA meter run). Standard downmix
                 * weights: front 0.7071, centre 0.5, surround 0.5, back 0.5,
                 * LFE not folded in. Own code; SF_DOWNMIX_OLD=1 restores. */
                float fl = left * 0.7071f, fr = right * 0.7071f;
                float center = ld_be_f32(&src[s * 8 + 2]) * level * 0.5f;
                float rl     = ld_be_f32(&src[s * 8 + 4]) * level * 0.5f;
                float rr     = ld_be_f32(&src[s * 8 + 5]) * level * 0.5f;
                float sl     = ld_be_f32(&src[s * 8 + 6]) * level * 0.5f;
                float sr     = ld_be_f32(&src[s * 8 + 7]) * level * 0.5f;
                left  = fl + center + rl + sl;
                right = fr + center + rr + sr;
            }

            s_mix_buffer[s * 2 + 0] += left;
            s_mix_buffer[s * 2 + 1] += right;
        }

        /* Firmware clears a ring-buffer block after consuming it. Besides
         * preventing stale PCM from replaying when a producer stalls, the
         * cleared block is an observable consumption signal for producers. */
        memset(src, 0, CELL_AUDIO_BLOCK_SAMPLES * nch * sizeof(float));

        /* Keep the monotonic counter for tags/timestamps, but publish the
         * ring slot to the guest. SurMixer multiplies this value by the block
         * size directly; an unbounded counter walks beyond the audio buffer. */
        port->read_index++;
        if (port->read_idx_addr)
            vm_write64((u32)port->read_idx_addr, port->read_index % nblock);
    }

    mutex_unlock(&s_audio_mutex);

#ifdef _WIN32
    saud_tap_mix();     /* [saud-movietap] movie sound only while every guest port is silent during a movie */
#endif

    /* Clip to [-1.0, 1.0] (kept as a guard) and count clipped samples. */
    { u32 nclip = 0;
    for (u32 i = 0; i < CELL_AUDIO_BLOCK_SAMPLES * 2; i++) {
        if (s_mix_buffer[i] > 1.0f) { s_mix_buffer[i] = 1.0f; nclip++; }
        if (s_mix_buffer[i] < -1.0f) { s_mix_buffer[i] = -1.0f; nclip++; }
    }
    sf_clip_note(nclip); }
}

/* ---------------------------------------------------------------------------
 * Mixing thread
 * -----------------------------------------------------------------------*/

static void audio_notify_event_queues(void)
{
    /* Push the audio-period event (data1 = CELL_AUDIO_EVENT_MIX = 0) to each
     * registered notify queue, so the game's audio loop (blocked on
     * sys_event_queue_receive) wakes once per block and writes the next one.
     * Resolve the queue by its ipc_key (set via cellAudioSetNotifyEventQueue). */
    for (int i = 0; i < CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES; i++) {
        if (!s_notify_queues[i].in_use) continue;
        uint32_t qid = sys_event_find_queue_by_key(s_notify_queues[i].key);
        if (qid) {
            sys_event_queue_push_by_id(qid, s_notify_queues[i].key,
                                       0 /*CELL_AUDIO_EVENT_MIX*/, 0, 0);
            s_sa_npush++;
        }
    }
    s_sa_nblk++;
}

/* The loudest sample of the block just mixed (AUDIO_PEAK). */
static float audio_mix_peak(void)
{
    float pk = 0.0f;
    for (u32 i = 0; i < CELL_AUDIO_BLOCK_SAMPLES * 2; i++) {
        const float a = s_mix_buffer[i] < 0 ? -s_mix_buffer[i] : s_mix_buffer[i];
        if (a > pk) pk = a;
    }
    return pk;
}

/* AUDIO_WAV=<file>: append the final mix as raw f32le stereo 48 kHz
 * (ffmpeg -f f32le -ar 48000 -ac 2 -i <file>). */
static void audio_dump_mix(void)
{
    static FILE* wf = (FILE*)-1;
    if (wf == (FILE*)-1) { const char* e = getenv("AUDIO_WAV"); wf = e ? fopen(e, "wb") : NULL; }
    if (wf) fwrite(s_mix_buffer, sizeof(float), CELL_AUDIO_BLOCK_SAMPLES * 2, wf);
}

#ifdef _WIN32
/* ====================================================================== [sf-mixpace1805] */
static int sf1805_mixpace_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SF_MIXPACE_OFF"); v = !(e && *e && *e != '0');
        fprintf(stderr, "[sf-mixpace1805] %s%c", v ? "ON: one block per 256/48000 s on QPC, device queue behind it"
                                                    : "OFF (SF_MIXPACE_OFF): device-paced mixing (1804)", 10); fflush(stderr); }
    return v;
}
static HANDLE s_sf1805_timer;
static void sf1805_wait_until(long long due, const LARGE_INTEGER* qf)
{
    for (;;) {
        LARGE_INTEGER now; QueryPerformanceCounter(&now);
        const long long rem = due - now.QuadPart;
        if (rem <= 0) return;
        const long long rem_100ns = rem * 10000000LL / qf->QuadPart;
        if (rem_100ns > 12000) {   /* > 1.2 ms: sleep most of it on a high-resolution timer */
            if (!s_sf1805_timer) {
                s_sf1805_timer = CreateWaitableTimerExW(NULL, NULL, 0x00000002 /*CREATE_WAITABLE_TIMER_HIGH_RESOLUTION*/, TIMER_ALL_ACCESS);
                if (!s_sf1805_timer) s_sf1805_timer = CreateWaitableTimerW(NULL, FALSE, NULL);
            }
            LARGE_INTEGER dt; dt.QuadPart = -(rem_100ns - 8000);   /* wake ~0.8 ms early */
            if (s_sf1805_timer && SetWaitableTimer(s_sf1805_timer, &dt, 0, NULL, NULL, FALSE))
                WaitForSingleObject(s_sf1805_timer, 50);
            else Sleep(1);
        } else {
            YieldProcessor(); SwitchToThread();
        }
    }
}
/* [sf-timer1805] Every guest timed wait (sys_lwcond_wait / event queue / usleep timeouts) maps to a Win32
 * wait in ms, which the default 15.625 ms system tick rounds up: KslAt3Decoder's 5 ms lwcond timeout took
 * ~24 ms, so the BGM ATRAC decoder looped ~42x/s where the stream needs ~47 frames/s (silence holes).
 * The PS3 kernel's timeouts are microsecond-accurate. Ask for the finest timer resolution while the game
 * runs (NtSetTimerResolution 0.5 ms, else timeBeginPeriod(1)). SF_TIMERRES_OFF=1: leave the tick alone. */
static void sf1805_timer_resolution(void)
{
    static int done = 0; if (done) return; done = 1;
    const char* e = getenv("SF_TIMERRES_OFF");
    if (e && *e && *e != '0') { fprintf(stderr, "[sf-timer1805] OFF (SF_TIMERRES_OFF): system tick unchanged%c", 10); return; }
    typedef LONG (WINAPI *nt_set_fn)(ULONG, BOOLEAN, PULONG);
    typedef LONG (WINAPI *nt_query_fn)(PULONG, PULONG, PULONG);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    nt_set_fn set = nt ? (nt_set_fn)(void*)GetProcAddress(nt, "NtSetTimerResolution") : NULL;
    nt_query_fn qry = nt ? (nt_query_fn)(void*)GetProcAddress(nt, "NtQueryTimerResolution") : NULL;
    ULONG mn = 0, mx = 0, cur0 = 0, cur = 0;
    if (qry) qry(&mn, &mx, &cur0);
    LONG st = -1;
    if (set) st = set(mx ? mx : 5000, TRUE, &cur);
    if (st != 0) {   /* fall back to winmm */
        HMODULE wm = LoadLibraryW(L"winmm.dll");
        typedef UINT (WINAPI *tbp_fn)(UINT);
        tbp_fn tbp = wm ? (tbp_fn)(void*)GetProcAddress(wm, "timeBeginPeriod") : NULL;
        if (tbp) tbp(1);
        fprintf(stderr, "[sf-timer1805] NtSetTimerResolution failed (0x%lX), timeBeginPeriod(1) %s%c", (unsigned long)st, tbp ? "set" : "unavailable", 10);
    } else
        fprintf(stderr, "[sf-timer1805] timer resolution %.3f ms -> %.3f ms (finest %.3f ms)%c", cur0 / 10000.0, cur / 10000.0, mx / 10000.0, 10);
    fflush(stderr);
}
/* ---- SF_MIXWATCH diagnostic ---- */
static volatile LONG64 s_sf1805_tag_ms;      /* GetTickCount64 of the last cellAudioGetPortBlockTag */
static volatile DWORD  s_sf1805_tag_tid;     /* host thread id that made it */
static void sf1805_note_tag_caller(void)
{
    s_sf1805_tag_tid = GetCurrentThreadId();
    InterlockedExchange64(&s_sf1805_tag_ms, (LONG64)GetTickCount64());
}
static unsigned __stdcall sf1805_mixwatch(void* arg)
{
    (void)arg;
    const uintptr_t img = (uintptr_t)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(img + ((const IMAGE_DOS_HEADER*)img)->e_lfanew);
    const uintptr_t img_end = img + nt->OptionalHeader.SizeOfImage;
    int samples = 0; ULONGLONG stall_from = 0;
    fprintf(stderr, "[sf-mixwatch] armed (image 0x%llX size 0x%lX)%c", (unsigned long long)img, (unsigned long)(img_end - img), 10);
    for (;;) {
        Sleep(500);
        const LONG64 last = s_sf1805_tag_ms; const DWORD tid = s_sf1805_tag_tid;
        if (!last || !tid) continue;
        const ULONGLONG now = GetTickCount64();
        if (now - (ULONGLONG)last < 1500) { if (stall_from) { fprintf(stderr, "[sf-mixwatch] mixer resumed after %llu ms%c", now - stall_from, 10); stall_from = 0; } continue; }
        if (!stall_from) { stall_from = (ULONGLONG)last; fprintf(stderr, "[sf-mixwatch] mixer thread %lu made no GetPortBlockTag for %llu ms%c", (unsigned long)tid, now - (ULONGLONG)last, 10); }
        if (samples >= 12) continue;
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!th) continue;
        static uintptr_t cand[64]; int nc = 0; CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        int ok = 0;
        if (SuspendThread(th) != (DWORD)-1) {
            if (GetThreadContext(th, &c)) {
                ok = 1;
                /* own-process stack, read while stopped: no allocation, no locks, bounded */
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery((void*)(uintptr_t)c.Rsp, &mbi, sizeof mbi)) {
                    const uintptr_t lo = (uintptr_t)c.Rsp & ~(uintptr_t)7, hi = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
                    for (uintptr_t a = lo; a + 8 <= hi && a < lo + 0x20000 && nc < 64; a += 8) {
                        const uintptr_t v = *(const uintptr_t*)a;
                        if (v > img + 0x1000 && v < img_end) cand[nc++] = v - img;
                    }
                }
            }
            ResumeThread(th);
        }
        CloseHandle(th);
        if (!ok) continue;
        samples++;
        char modname[MAX_PATH] = "?"; HMODULE m = NULL;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(uintptr_t)c.Rip, &m) && m)
            GetModuleFileNameA(m, modname, sizeof modname);
        const char* base = strrchr(modname, 92); base = base ? base + 1 : modname;
        fprintf(stderr, "[sf-mixwatch] sample %d stalled %llu ms: rip=%s+0x%llX rsp=0x%llX ret-candidates(exe-rel):", samples,
                GetTickCount64() - stall_from, base, (unsigned long long)(c.Rip - (uintptr_t)m), (unsigned long long)c.Rsp);
        for (int i = 0; i < nc; i++) fprintf(stderr, " %llX", (unsigned long long)cand[i]);
        fprintf(stderr, "%c", 10); fflush(stderr);
        Sleep(1500);
    }
    return 0;
}
/* SF_THREADWATCH=name1,name2 (diagnostic, log only): every 10 s after 60 s, sample each host thread whose
 * description contains one of the names (ps3_thread_name gives "ppu <guest name>"): RIP + exe-relative
 * return-address candidates. Identical samples over minutes = that guest thread is stuck there. */
#include <tlhelp32.h>
static void sf1805_sample_thread(DWORD tid, const char* label, uintptr_t img, uintptr_t img_end)
{
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) return;
    static uintptr_t cand[48]; int nc = 0; CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    int ok = 0;
    if (SuspendThread(th) != (DWORD)-1) {
        if (GetThreadContext(th, &c)) {
            ok = 1;
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((void*)(uintptr_t)c.Rsp, &mbi, sizeof mbi)) {
                const uintptr_t lo = (uintptr_t)c.Rsp & ~(uintptr_t)7, hi = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
                for (uintptr_t a = lo; a + 8 <= hi && a < lo + 0x20000 && nc < 48; a += 8) {
                    const uintptr_t v = *(const uintptr_t*)a;
                    if (v > img + 0x1000 && v < img_end) cand[nc++] = v - img;
                }
            }
        }
        ResumeThread(th);
    }
    CloseHandle(th);
    if (!ok) return;
    char modname[MAX_PATH] = "?"; HMODULE m = NULL;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(uintptr_t)c.Rip, &m) && m)
        GetModuleFileNameA(m, modname, sizeof modname);
    const char* base = strrchr(modname, 92); base = base ? base + 1 : modname;
    fprintf(stderr, "[sf-threadwatch] %s host=%lu t=%llus rip=%s+0x%llX cand:", label, (unsigned long)tid,
            (unsigned long long)(GetTickCount64() / 1000ull), base, (unsigned long long)(c.Rip - (uintptr_t)m));
    for (int i = 0; i < nc; i++) fprintf(stderr, " %llX", (unsigned long long)cand[i]);
    fprintf(stderr, "%c", 10); fflush(stderr);
}
static unsigned __stdcall sf1805_threadwatch(void* arg)
{
    const char* names = (const char*)arg;
    const uintptr_t img = (uintptr_t)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(img + ((const IMAGE_DOS_HEADER*)img)->e_lfanew);
    const uintptr_t img_end = img + nt->OptionalHeader.SizeOfImage;
    typedef HRESULT (WINAPI *gtd_fn)(HANDLE, PWSTR*);
    gtd_fn gtd = (gtd_fn)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetThreadDescription");
    fprintf(stderr, "[sf-threadwatch] armed for \"%s\"%s%c", names, gtd ? "" : " (no GetThreadDescription: disabled)", 10);
    if (!gtd) return 0;
    Sleep(60000);
    for (int round = 0; round < 90; round++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te; te.dwSize = sizeof te;
            const DWORD pid = GetCurrentProcessId();
            if (Thread32First(snap, &te)) do {
                if (te.th32OwnerProcessID != pid) continue;
                HANDLE th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                if (!th) continue;
                PWSTR d = NULL; char nm[128] = "";
                if (SUCCEEDED(gtd(th, &d)) && d) { WideCharToMultiByte(CP_UTF8, 0, d, -1, nm, sizeof nm, NULL, NULL); LocalFree(d); }
                CloseHandle(th);
                if (!nm[0]) continue;
                /* match any comma-separated name */
                const char* p = names; int hit = 0;
                while (*p && !hit) { const char* q = strpbrk(p, ",;"); size_t n = q ? (size_t)(q - p) : strlen(p);
                    char one[64]; if (n >= sizeof one) n = sizeof one - 1; memcpy(one, p, n); one[n] = 0;
                    if (n && strstr(nm, one)) hit = 1; p = q ? q + 1 : p + n; }
                if (hit) sf1805_sample_thread(te.th32ThreadID, nm, img, img_end);
            } while (Thread32Next(snap, &te));
            CloseHandle(snap);
        }
        Sleep(10000);
    }
    return 0;
}
static void sf1805_mixwatch_start(void)
{
    { const char* tw = getenv("SF_THREADWATCH");
      if (tw && *tw) { HANDLE h2 = (HANDLE)_beginthreadex(NULL, 0, sf1805_threadwatch, (void*)tw, 0, NULL); if (h2) CloseHandle(h2); } }
    const char* e = getenv("SF_MIXWATCH");
    if (!(e && *e == '1')) return;
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, sf1805_mixwatch, NULL, 0, NULL);
    if (h) CloseHandle(h);
}
/* ====================================================================== [sf-mixpace1805] end */
#if AUDIO_BACKEND_WASAPI
/* [saud-drift] (SAUD, 2026-12-04) drift correction for [sf-mixpace1805]. The pacer runs on QPC, the device on
 * its own sample clock. Measured on SW3Z (runs 20261202-175640, 20261204-225900, 20261204-233103): the sound card ran
 * ~12 ppm faster, the device queue drained 10.0 -> 4.7 ms over ~7 min, and a single pacer stall (a "late" slip
 * re-anchors the cadence and never refills) dropped it 3.4 ms at once. The old catch-up only acts once the queue
 * is <= half a block, so from then on 6-13% of blocks went in on a nearly empty queue (low_queue). Here: the queue
 * level of the first ~5.5 s of steady output is the target; while the 32-block average sits more than 0.5 ms under
 * it, each block comes 1/32 block (0.17 ms) early -- about 3% faster for a few blocks, never a burst.
 * Upward only: a slower device already waits at the cap (device-full). SAUD_AUDIO_DRIFT_OFF=1 = old behaviour. */
static int saud_drift_on(void)
{
    static int v = -1;
    if (v < 0) { const char* e = getenv("SAUD_AUDIO_DRIFT_OFF"); v = !(e && *e && *e != '0');
        fprintf(stderr, "[saud-drift] %s%c", v ? "ON: the pacer refills the device queue to its start level, 1/32 block per block (SAUD_AUDIO_DRIFT_OFF=1 = old)"
                                               : "OFF (SAUD_AUDIO_DRIFT_OFF=1): catch-up only when the queue is nearly empty", 10); fflush(stderr); }
    return v;
}
static unsigned long long s_drift_nudges;
static double s_drift_target_ms = -1.0, s_drift_avg_ms;
static void saud_drift_step(int room, unsigned long long blocks, LARGE_INTEGER* q0, long long per)
{
    enum { WIN = 32, CAL_FROM = 64, CAL_N = 1024 };
    static UINT32 ring[WIN]; static unsigned ri, rn; static unsigned long long sum, cal_sum, cal_n;
    const UINT32 cap = s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames;
    if (room < 0 || !cap) return;
    const UINT32 q = (UINT32)room >= cap ? 0 : cap - (UINT32)room;      /* frames queued at the device */
    if (rn == WIN) sum -= ring[ri]; else rn++;
    ring[ri] = q; sum += q; ri = (ri + 1) % WIN;
    s_drift_avg_ms = (double)sum / rn / 48.0;
    if (s_drift_target_ms < 0) {                                           /* calibrate once */
        if (blocks >= CAL_FROM) { cal_sum += q; cal_n++; }
        if (cal_n >= CAL_N) {
            double b = (double)cal_sum / (double)cal_n;
            if (b < cap * 0.25) b = cap * 0.25;
            if (b > cap * 0.75) b = cap * 0.75;
            s_drift_target_ms = b / 48.0;
            fprintf(stderr, "[saud-drift] target queue %.1f ms (measured over %llu blocks, cap %.1f ms)%c",
                    s_drift_target_ms, cal_n, cap / 48.0, 10); fflush(stderr);
        }
        return;
    }
    if (rn == WIN && s_drift_avg_ms < s_drift_target_ms - 0.5) { q0->QuadPart -= per / 32; s_drift_nudges++; }
}
#endif
static unsigned long long g_audio_underruns;
static unsigned __stdcall audio_mix_thread_func(void* arg)
{
    (void)arg;
    ps3_thread_name("audio mix");
    printf("[cellAudio] Mixing thread started\n");

    /* The device deadline is every few ms and the guest threads keep every
     * core busy: run this one ahead of them (MMCSS "Pro Audio" when the
     * service is there, the highest normal priority anyway). avrt.dll is
     * loaded by hand so the runtime does not need avrt.lib to link. */
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    { HMODULE avrt = LoadLibraryW(L"avrt.dll");
      typedef HANDLE (WINAPI *set_mm_fn)(LPCWSTR, LPDWORD);
      set_mm_fn set_mm = avrt ? (set_mm_fn)(void*)GetProcAddress(avrt, "AvSetMmThreadCharacteristicsW") : NULL;
      DWORD task = 0;
      if (set_mm && !set_mm(L"Pro Audio", &task))
          fprintf(stderr, "[cellAudio] MMCSS Pro Audio unavailable (%lu)%c", (unsigned long)GetLastError(), 10); }

    /* Pace to the device clock. The PS3 consumes one block every 5.33 ms;
     * the old Sleep(2)/Sleep(5) loop keyed on a queue depth the 1056-frame
     * WASAPI buffer can never reach, so it mixed ~225 blocks/s and the device
     * dropped the surplus: 20% of the audio thrown away, and a guest mixer
     * (GH3's FMOD) that could not keep ahead of the read index played gaps.
     * With no device, pace on the performance counter instead. */
    LARGE_INTEGER qf, q0; QueryPerformanceFrequency(&qf); QueryPerformanceCounter(&q0);
    unsigned long long blocks = 0;
    sf1805_mixwatch_start();
    const int pace1805 = sf1805_mixpace_on();
    unsigned long long slip_full = 0, slip_empty = 0, slip_late = 0;
#if AUDIO_BACKEND_WASAPI
    /* [sf-mixpace1805] the device pulls in ~10 ms periods while blocks arrive every 5.33 ms: start the queue
     * ~12.5 ms deep (silence) so a pull never finds it short of one period. */
    if (pace1805 && s_wasapi_render && s_wasapi_buf_frames > 3 * CELL_AUDIO_BLOCK_SAMPLES) {
        static float zero[CELL_AUDIO_BLOCK_SAMPLES * 2];
        for (int i = 0; i < 2; i++) audio_backend_submit(zero, CELL_AUDIO_BLOCK_SAMPLES);
        audio_backend_submit(zero, CELL_AUDIO_BLOCK_SAMPLES / 2);
    }
#endif
    while (s_mix_thread_running) {
        if (pace1805) {
            /* [sf-mixpace1805] the block clock is the PS3's: one block every 256/48000 s. */
            const long long per = (long long)CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE;
            int room = audio_backend_room();
#if AUDIO_BACKEND_WASAPI
            if (saud_drift_on()) saud_drift_step(room, blocks, &q0, per);   /* [saud-drift] may move q0 earlier */
#endif
            const long long due = q0.QuadPart + (long long)(blocks * CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE);
            const int nearly_empty = room >= 0
#if AUDIO_BACKEND_WASAPI
                && (UINT32)room + CELL_AUDIO_BLOCK_SAMPLES / 2 >= (s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames)
#endif
                ;
            if (nearly_empty && blocks > 64) {          /* device clock faster than QPC: take this block now */
                LARGE_INTEGER now; QueryPerformanceCounter(&now);
                if (now.QuadPart < due) { q0.QuadPart -= due - now.QuadPart; slip_empty++; }
            } else sf1805_wait_until(due, &qf);
            room = audio_backend_room();
            if (room >= 0 && room < CELL_AUDIO_BLOCK_SAMPLES) {   /* device clock slower: wait for it, then re-anchor */
                ULONGLONG t0w = GetTickCount64();
                while (s_mix_thread_running && room >= 0 && room < CELL_AUDIO_BLOCK_SAMPLES && GetTickCount64() - t0w < 100) {
                    audio_backend_wait(); room = audio_backend_room(); }
                slip_full++;
            }
            { LARGE_INTEGER now; QueryPerformanceCounter(&now);
              const long long due2 = q0.QuadPart + (long long)(blocks * CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE);
              /* more than one block late (a slip above, a stall, a debugger): continue the cadence from now,
               * never burst blocks to catch up -- a burst is exactly what made the guest skip blocks */
              if (now.QuadPart - due2 > per) { q0.QuadPart = now.QuadPart - (long long)(blocks * CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE); slip_late++; } }
            { static ULONGLONG t_rep; const ULONGLONG tn = GetTickCount64();
              if (!t_rep) t_rep = tn;
              if (tn - t_rep >= 10000) { t_rep = tn;
                  fprintf(stderr, "[sf-mixpace1805] blocks %llu slips: device-full %llu device-empty %llu late %llu%c",
                          blocks, slip_full, slip_empty, slip_late, 10);
#if AUDIO_BACKEND_WASAPI
                  if (saud_drift_on())
                      fprintf(stderr, "[saud-drift] nudges %llu (%.1f ms caught up) queue avg %.1f ms target %.1f ms%c",
                              s_drift_nudges, s_drift_nudges * (1000.0 * CELL_AUDIO_BLOCK_SAMPLES / CELL_AUDIO_SAMPLE_RATE) / 32.0,
                              s_drift_avg_ms, s_drift_target_ms, 10);
#endif
              } }
            goto sf1805_mix;
        }
        {
        const int room = audio_backend_room();
        if (room >= 0 && room < CELL_AUDIO_BLOCK_SAMPLES) { audio_backend_wait(); continue; }
#if AUDIO_BACKEND_WASAPI
        /* Device queue under half a block: it is about to play silence (an
         * audible click/stutter). AUDIO_RATE reports how often. */
        if (room >= 0 && blocks > 64 &&
            (UINT32)room + CELL_AUDIO_BLOCK_SAMPLES / 2 >= (s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames)) g_audio_underruns++;
#endif
        if (room < 0) {
            LARGE_INTEGER now; QueryPerformanceCounter(&now);
            const long long due = q0.QuadPart +
                (long long)(blocks * CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE);
            if (now.QuadPart < due) { Sleep(1); continue; }
            /* More than 50 ms behind (device just went away, a debugger
             * stop): drop the backlog instead of mixing it in a burst. */
            if (now.QuadPart - due > qf.QuadPart / 20)
                q0.QuadPart = now.QuadPart -
                    (long long)(blocks * CELL_AUDIO_BLOCK_SAMPLES * qf.QuadPart / CELL_AUDIO_SAMPLE_RATE);
        }
        }
sf1805_mix:
        blocks++;
        /* Mix and submit one block */
        audio_mix_one_block();
        /* AUDIO_PEAK=1: report the mixed block's peak amplitude periodically so
         * "is any port producing sound" is answerable (LBP Bink movie audio). */
        { static int _ap = -1; if (_ap < 0) _ap = getenv("AUDIO_PEAK") ? 1 : 0;
          if (_ap) { static unsigned _n = 0; const float pk = audio_mix_peak();
            if ((++_n % 200) == 0 || (pk > 0.001f && _n < 40))
                fprintf(stderr, "[audio-peak] block#%u peak=%.4f\n", _n, pk); } }
        audio_dump_mix();
#if AUDIO_BACKEND_WASAPI
        { static int on_q = -1; if (on_q < 0) on_q = getenv("AUDIO_RATE") ? 1 : 0;
          if (on_q) saud_audio_measure_queue(); }   /* [saud-audio] queue depth this block lands on */
#endif
        audio_backend_submit(s_mix_buffer, CELL_AUDIO_BLOCK_SAMPLES);
        /* AUDIO_RATE=1: blocks mixed vs real time, and frames dropped. */
        { static int on = -1; if (on < 0) on = getenv("AUDIO_RATE") ? 1 : 0;
          if (on) { static ULONGLONG t0; static unsigned n, z; static unsigned long long d0, u0;
            ULONGLONG now = GetTickCount64(); if (!t0) t0 = now; n++;
            if (now - t0 >= 5000) {
                /* [saud-audio] measured latency and margins, same 5 s window as [audio-rate] (read by saud.audio_tool) */
#if AUDIO_BACKEND_WASAPI
                const double qavg = s_sa_qn ? s_sa_qsum / s_sa_qn / 48.0 : 0.0;
                const UINT32 cap = s_sf1814_cap ? s_sf1814_cap : s_wasapi_buf_frames;
                fprintf(stderr, "[saud-audio] queue_ms min %.1f avg %.1f max %.1f cap_ms %.1f buffer_ms %.1f period_ms %.2f stream_latency_ms %.2f"
                                " est_output_latency_ms %.1f low_queue %u ring_lead_avg %.2f lead1_pct %.0f notify_per_block %.2f tap %s%c",
                        s_sa_qn ? s_sa_qmin / 48.0 : 0.0, qavg, s_sa_qmax / 48.0, cap / 48.0, s_wasapi_buf_frames / 48.0,
                        s_saud_period_ms, s_saud_stream_lat_ms, qavg + s_saud_stream_lat_ms, s_sa_low,
                        s_sa_lead_n ? s_sa_lead_sum / s_sa_lead_n : 0.0, s_sa_lead_n ? 100.0 * s_sa_lead1 / s_sa_lead_n : 0.0,
                        s_sa_nblk ? (double)s_sa_npush / s_sa_nblk : 0.0,
                        saud_tap_active() ? "on" : "off", 10);
#endif
                s_sa_qsum = 0; s_sa_qmin = 0xFFFFFFFFu; s_sa_qmax = s_sa_qn = s_sa_low = 0;
                s_sa_lead_sum = 0; s_sa_lead_n = s_sa_lead1 = 0; s_sa_npush = s_sa_nblk = 0; }
            { int nz = 0; for (u32 i = 0; i < CELL_AUDIO_BLOCK_SAMPLES * 2; i++) if (s_mix_buffer[i] != 0.0f) { nz = 1; break; }
              if (!nz) z++; }
            if (now - t0 >= 5000) {
                fprintf(stderr, "[audio-rate] %.1f blocks/s (real time 187.5), silent %.1f%%, dropped %.0f frames/s, underruns %llu, device buf %u, holes %u+%u%c",
                        n * 1000.0 / (now - t0), n ? 100.0 * z / n : 0.0, (g_audio_dropped - d0) * 1000.0 / (now - t0),
                        g_audio_underruns - u0,
                #if AUDIO_BACKEND_WASAPI
                        (unsigned)s_wasapi_buf_frames, g_audio_holes[0], g_audio_holes[1], 10);
#else
                        0u, g_audio_holes[0], g_audio_holes[1], 10);
#endif
                g_audio_holes[0] = g_audio_holes[1] = 0;
                n = z = 0; d0 = g_audio_dropped; u0 = g_audio_underruns; t0 = now; } } }

        /* Notify event queues */
        audio_notify_event_queues();
    }

    printf("[cellAudio] Mixing thread stopped\n");
    return 0;
}
#else
static void* audio_mix_thread_func(void* arg)
{
    (void)arg;
    printf("[cellAudio] Mixing thread started\n");

    /* One block per guest audio period on the monotonic clock, the device's
     * queue only guarding against the drift between its clock and ours
     * (audio_pace.h). A fixed sleep after each block left the rate to the
     * sleep's overshoot (197 blocks/s on Linux against the PS3's 187.5);
     * pacing on the queue alone turned the guest's events into pairs on a
     * device that pulls two blocks at once. */
    const uint64_t ns_per_second = 1000000000ull;
    struct timespec clock;
    clock_gettime(CLOCK_MONOTONIC, &clock);
    uint64_t now_ns = (uint64_t)clock.tv_sec * ns_per_second + (uint64_t)clock.tv_nsec;

    audio_pace_state pacer;
    audio_pace_init(&pacer, now_ns);

    unsigned long blocks = 0; float peak = 0.0f;
    while (s_mix_thread_running) {
        clock_gettime(CLOCK_MONOTONIC, &clock);
        now_ns = (uint64_t)clock.tv_sec * ns_per_second + (uint64_t)clock.tv_nsec;

        /* room() answers -1 while no device is open; the queue only guards the
         * drift of a device that is. */
        const int has_device = audio_backend_room() >= 0;
        const u32 queued_blocks = has_device
            ? audio_backend_queued_samples() / CELL_AUDIO_BLOCK_SAMPLES : 0;

        const audio_pace_decision dec = audio_pace_decide(&pacer, now_ns, queued_blocks, has_device != 0);

        if (dec.action == AUDIO_PACE_ACTION_SLEEP) {
#if defined(__linux__)
            const struct timespec deadline = { (time_t)(dec.deadline_ns / ns_per_second),
                                               (long)(dec.deadline_ns % ns_per_second) };
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL) == EINTR) {}
#else
            /* macOS has no clock_nanosleep and coalesces its timers, so this
             * sleeps the remaining time; the cadence is held by the deadline
             * arithmetic, not by the sleep's precision. */
            const struct timespec remain = { (time_t)(dec.sleep_ns / ns_per_second),
                                             (long)(dec.sleep_ns % ns_per_second) };
            nanosleep(&remain, NULL);
#endif
            continue;
        }
        if (dec.action == AUDIO_PACE_ACTION_SKIP) continue;   /* the queue is at HI */

        audio_mix_one_block();
        audio_dump_mix();
        audio_backend_submit(s_mix_buffer, CELL_AUDIO_BLOCK_SAMPLES);
        audio_notify_event_queues();
        /* AUDIO_PEAK=1: the loudest sample of every second of mixed output (187.5 blocks of 256). */
        { static int pk_on = -1; if (pk_on < 0) pk_on = getenv("AUDIO_PEAK") ? 1 : 0;
          if (pk_on) {
              const float pk = audio_mix_peak(); if (pk > peak) peak = pk;
              if (++blocks % 188 == 0) { fprintf(stderr, "[audio-peak] %lu s: peak %.4f\n", blocks / 188, peak); peak = 0.0f; }
          } }
    }

    printf("[cellAudio] Mixing thread stopped\n");
    return NULL;
}
#endif

static int audio_start_mix_thread(void)
{
    s_mix_thread_running = 1;

#ifdef _WIN32
    s_mix_thread = (HANDLE)_beginthreadex(NULL, 0, audio_mix_thread_func,
                                           NULL, 0, NULL);
    if (!s_mix_thread) {
        s_mix_thread_running = 0;
        return -1;
    }
#else
    if (pthread_create(&s_mix_thread, NULL, audio_mix_thread_func, NULL) != 0) {
        s_mix_thread_running = 0;
        return -1;
    }
    s_mix_thread_live = 1;
#endif
    return 0;
}

static void audio_stop_mix_thread(void)
{
    s_mix_thread_running = 0;
#ifdef _WIN32
    if (s_mix_thread) {
        WaitForSingleObject(s_mix_thread, 2000);
        CloseHandle(s_mix_thread);
        s_mix_thread = NULL;
    }
#else
    /* Same guard. Init leaves s_audio_initialized set even when the mixing
     * thread failed to start ("continuing silently" -- a title without audio
     * still runs), so Quit reaches here with s_mix_thread never assigned.
     * pthread_t has no null value to test, and joining an unset one, or
     * joining the same one twice, is undefined rather than an error the way
     * WaitForSingleObject on a null HANDLE is. */
    if (s_mix_thread_live) {
        pthread_join(s_mix_thread, NULL);
        s_mix_thread_live = 0;
    }
#endif
}

/* ---------------------------------------------------------------------------
 * API implementations
 * -----------------------------------------------------------------------*/

s32 cellAudioInit(void)
{
    /* PS3_NO_AUDIO=1: report that the audio library is unavailable. Middleware
     * that drives its mixer through SPU jobs will otherwise block the whole boot
     * waiting on work we cannot yet complete; failing here lets a title take its
     * silent path and keep going. Diagnostic first, workaround second. */
    if (getenv("PS3_NO_AUDIO")) {
        printf("[cellAudio] PS3_NO_AUDIO -- reporting audio unavailable\n");
        return (s32)CELL_AUDIO_ERROR_NOT_INIT;
    }
    printf("[cellAudio] Init()\n");
#ifdef _WIN32
    sf1805_timer_resolution();   /* [sf-timer1805] */
#endif

    if (s_audio_initialized)
        return CELL_AUDIO_ERROR_ALREADY_INIT;

    memset(s_ports, 0, sizeof(s_ports));
    memset(s_notify_queues, 0, sizeof(s_notify_queues));
    mutex_init(&s_audio_mutex);

    if (audio_backend_init() < 0) {
        printf("[cellAudio] WARNING: Audio backend init failed, continuing silently\n");
        /* Don't fail -- games should still run without audio */
    }


#ifdef _WIN32
    { LARGE_INTEGER f, c;
      QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
      s_audio_start_us = (u64)(c.QuadPart / f.QuadPart) * 1000000ULL +
          (u64)(c.QuadPart % f.QuadPart) * 1000000ULL / (u64)f.QuadPart; }
#else
    { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
      s_audio_start_us = (u64)ts.tv_sec * 1000000ULL + (u64)ts.tv_nsec / 1000ULL; }
#endif
    if (audio_start_mix_thread() < 0) {
        printf("[cellAudio] WARNING: Could not start mixing thread\n");
    }

    s_audio_initialized = 1;
    return CELL_OK;
}

s32 cellAudioQuit(void)
{
    printf("[cellAudio] Quit()\n");

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    audio_stop_mix_thread();
    audio_backend_shutdown();

    /* Port buffers live in the guest vm_base arena (bump-allocated, not host
     * malloc) -- just drop the references; never free() them. */
    for (int i = 0; i < CELL_AUDIO_PORT_MAX; i++) {
        s_ports[i].buffer = NULL;
        s_ports[i].in_use = 0;
        s_ports[i].running = 0;
    }

    mutex_destroy(&s_audio_mutex);
    s_audio_initialized = 0;
    return CELL_OK;
}

s32 cellAudioPortOpen(const CellAudioPortParam* param, u32* portNum)
{
    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    /* param / portNum are GUEST addresses; translate, and read the BE u64 param
     * fields via vm_read64 (a raw param->nChannel faults / is host-endian). */
    uint32_t param_ea   = (uint32_t)(uintptr_t)param;
    uint32_t portNum_ea = (uint32_t)(uintptr_t)portNum;
    if (!param_ea || !portNum_ea)
        return CELL_AUDIO_ERROR_PARAM;

    u64 nch  = vm_read64(param_ea + 0);   /* nChannel */
    u64 nblk = vm_read64(param_ea + 8);   /* nBlock   */
    printf("[cellAudio] PortOpen(nChannel=%llu, nBlock=%llu)\n",
           (unsigned long long)nch, (unsigned long long)nblk);

    if (nch != CELL_AUDIO_PORT_2CH && nch != CELL_AUDIO_PORT_8CH)
        return CELL_AUDIO_ERROR_PARAM;
    if (nblk != CELL_AUDIO_BLOCK_8 && nblk != CELL_AUDIO_BLOCK_16 && nblk != CELL_AUDIO_BLOCK_32)
        return CELL_AUDIO_ERROR_PARAM;

    mutex_lock(&s_audio_mutex);

    /* Find a free port slot */
    s32 found = -1;
    for (u32 i = 0; i < CELL_AUDIO_PORT_MAX; i++) {
        if (!s_ports[i].in_use) {
            found = (s32)i;
            break;
        }
    }

    if (found < 0) {
        mutex_unlock(&s_audio_mutex);
        return CELL_AUDIO_ERROR_PORT_FULL;
    }

    AudioPortSlot* port = &s_ports[found];
    port->in_use  = 1;
    port->running = 0;
    /* Store the decoded (host-endian) param values, not the raw BE guest bytes. */
    memset(&port->param, 0, sizeof(port->param));
    port->param.nChannel = nch;
    port->param.nBlock   = nblk;
    port->read_index  = 0;
    port->write_index = 0;

    /* Allocate the audio buffer in GUEST memory so portAddr/readIndexAddr are
     * real guest addresses (the game's mixer -- FMOD here -- writes PCM there
     * and validates them as 1 MB-aligned guest pointers; a host pointer trips
     * its "invalid parameter" check). Bump from a free main-memory window; the
     * host-side `buffer` is just the vm_base view of the same bytes. */
    u32 buf_samples = (u32)(nblk * CELL_AUDIO_BLOCK_SAMPLES * nch);
    port->buf_size = buf_samples * (u32)sizeof(float);

    /* Each port reuses its own two pages in the runtime-owned audio window. */
    _Static_assert(CELL_AUDIO_PORT_MAX * VM_AUDIO_PORT_SIZE <= VM_AUDIO_SIZE,
                   "Audio port storage exceeds its reserved VM window");
    u32 guest_buf = VM_AUDIO_BASE + (u32)found * VM_AUDIO_PORT_SIZE;
    u32 guest_ridx = guest_buf + 0x100000u;
    if (vm_commit(guest_buf, VM_AUDIO_PORT_SIZE) != CELL_OK) {
        port->in_use = 0;
        mutex_unlock(&s_audio_mutex);
        return CELL_AUDIO_ERROR_AUDIOSYSTEM;
    }

    port->buffer = (float*)(vm_base + guest_buf);     /* host view of guest buffer */
    memset(port->buffer, 0, port->buf_size);
    vm_write64(guest_ridx, 0);                        /* read index counter (u64, see below) */

    port->port_addr     = guest_buf;
    port->read_idx_addr = guest_ridx;

    vm_write32(portNum_ea, (u32)found);   /* guest out-param */

    mutex_unlock(&s_audio_mutex);
    return CELL_OK;
}

s32 cellAudioPortClose(u32 portNum)
{
    printf("[cellAudio] PortClose(port=%u)\n", portNum);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    if (portNum >= CELL_AUDIO_PORT_MAX)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;

    mutex_lock(&s_audio_mutex);

    if (!s_ports[portNum].in_use) {
        mutex_unlock(&s_audio_mutex);
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;
    }

    /* buffer points INTO the guest vm_base arena (reserved per port in PortOpen),
     * not a host malloc -- do NOT free() it (that corrupts the host heap).
     * The guest window is reclaimed wholesale when vm_base is released. */
    s_ports[portNum].buffer = NULL;

    s_ports[portNum].in_use  = 0;
    s_ports[portNum].running = 0;

    mutex_unlock(&s_audio_mutex);
    return CELL_OK;
}

s32 cellAudioPortStart(u32 portNum)
{
    printf("[cellAudio] PortStart(port=%u)\n", portNum);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    if (portNum >= CELL_AUDIO_PORT_MAX || !s_ports[portNum].in_use)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;

    if (s_ports[portNum].running)
        return CELL_AUDIO_ERROR_PORT_ALREADY_RUN;

    mutex_lock(&s_audio_mutex);
    s_ports[portNum].running = 1;
    mutex_unlock(&s_audio_mutex);

    return CELL_OK;
}

s32 cellAudioPortStop(u32 portNum)
{
    printf("[cellAudio] PortStop(port=%u)\n", portNum);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    if (portNum >= CELL_AUDIO_PORT_MAX || !s_ports[portNum].in_use)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;

    if (!s_ports[portNum].running)
        return CELL_AUDIO_ERROR_PORT_NOT_RUN;

    mutex_lock(&s_audio_mutex);
    s_ports[portNum].running = 0;
    mutex_unlock(&s_audio_mutex);

    return CELL_OK;
}

s32 cellAudioGetPortBlockTag(u32 portNum, u64 blockNo, u64* tag)
{
    uint32_t tag_ea = (uint32_t)(uintptr_t)tag;
    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;
    if (portNum >= CELL_AUDIO_PORT_MAX)
        return CELL_AUDIO_ERROR_PARAM;
    if (!s_ports[portNum].in_use)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;
    if (!tag_ea)
        return CELL_AUDIO_ERROR_PARAM;
#ifdef _WIN32
    sf1805_note_tag_caller();   /* [sf-mixpace1805] SF_MIXWATCH progress mark */
#endif

    mutex_lock(&s_audio_mutex);
    AudioPortSlot* port = &s_ports[portNum];
    u64 nblk = port->param.nBlock ? port->param.nBlock : 1;
    if (blockNo >= nblk) {
        mutex_unlock(&s_audio_mutex);
        return CELL_AUDIO_ERROR_PARAM;
    }
    u64 t = port->read_index + blockNo - (port->read_index % nblk);
    if (blockNo < port->read_index % nblk) t += nblk;
    mutex_unlock(&s_audio_mutex);

    vm_write64(tag_ea, t);
    return CELL_OK;
}

s32 cellAudioGetPortTimestamp(u32 portNum, u64 tag, u64* stamp)
{
    uint32_t stamp_ea = (uint32_t)(uintptr_t)stamp;
    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;
    if (portNum >= CELL_AUDIO_PORT_MAX)
        return CELL_AUDIO_ERROR_PARAM;
    if (!s_ports[portNum].in_use)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;
    if (!stamp_ea)
        return CELL_AUDIO_ERROR_PARAM;

    mutex_lock(&s_audio_mutex);
    u64 global_counter = s_ports[portNum].read_index;
    mutex_unlock(&s_audio_mutex);
    if (tag > global_counter)
        return CELL_AUDIO_ERROR_TAG_NOT_FOUND;

    u64 t = s_audio_start_us + tag * 256000000ULL / 48000ULL;
    vm_write64(stamp_ea, t);
    return CELL_OK;
}

/* cellAudioCreateNotifyEventQueue(sys_event_queue_t* id, u64* key)
 *
 * Creates the queue the game will block on for audio-period events, and
 * registers it for notification in one step -- the game never calls
 * SetNotifyEventQueue for this one.
 *
 * This was missing entirely. YDKJ imports it, got the unimplemented-NID path,
 * and then blocked on an id nothing had created: sys_event_queue_receive
 * answered CELL_ESRCH every time and the title logged 1.7 MILLION
 * "ERROR - LIBAUDIO DROPOUT" lines in a 60 s run.
 *
 * Both params are GUEST addresses and both are big-endian out-values; the id
 * is 32-bit and the key 64-bit, so they cannot be written with a plain store. */
s32 cellAudioCreateNotifyEventQueue(u32* id, u64* key)
{
    uint32_t id_ea  = (uint32_t)(uintptr_t)id;
    uint32_t key_ea = (uint32_t)(uintptr_t)key;

    printf("[cellAudio] CreateNotifyEventQueue(id_ea=0x%08X key_ea=0x%08X)\n",
           id_ea, key_ea);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;
    if (!id_ea || !key_ea)
        return CELL_AUDIO_ERROR_PARAM;

    /* A distinct key per queue: the notify path resolves queues BY KEY, and the
     * game creates its other queues with key 0, so reusing 0 here would make
     * find_queue_by_key ambiguous and post audio events to whichever matched. */
    static uint64_t s_next_key = 0x8000000000000001ull;
    uint64_t k = s_next_key++;

    uint32_t qid = sys_event_queue_create_direct(k, 8);
    if (!qid)
        return CELL_AUDIO_ERROR_EVENT_QUEUE;

    mutex_lock(&s_audio_mutex);
    int slot = -1;
    for (int i = 0; i < CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES; i++) {
        if (!s_notify_queues[i].in_use) { slot = i; break; }
    }
    if (slot < 0) { mutex_unlock(&s_audio_mutex); return CELL_AUDIO_ERROR_PARAM; }
    s_notify_queues[slot].in_use = 1;
    s_notify_queues[slot].key    = k;
    mutex_unlock(&s_audio_mutex);

    vm_write32(id_ea, qid);
    vm_write64(key_ea, k);
    printf("[cellAudio] CreateNotifyEventQueue -> id=%u key=0x%llX\n",
           qid, (unsigned long long)k);
    return CELL_OK;
}

s32 cellAudioSetNotifyEventQueue(u64 key)
{
    printf("[cellAudio] SetNotifyEventQueue(key=0x%llX)\n",
           (unsigned long long)key);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    mutex_lock(&s_audio_mutex);

    /* SAUD: CreateNotifyEventQueue above already registers its key. A game that
     * then calls SetNotifyEventQueue with that same key (the documented
     * sequence) got a second slot, so audio_notify_event_queues pushed TWO
     * events per mixed block. The guest audio thread then ran twice per block:
     * it wrote two port blocks into one slot (draining its producer twice as
     * fast -> ~half the blocks zero = stutter) and polled movie audio twice
     * (every other poll refused -> movie voice torn down -> silent cutscenes).
     * One registration per key. SAUD_NOTIFY_DEDUP_OFF=1 restores the old way. */
    {
        const char* off = getenv("SAUD_NOTIFY_DEDUP_OFF");
        if (!(off && *off && *off != '0')) {
            for (int i = 0; i < CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES; i++) {
                if (s_notify_queues[i].in_use && s_notify_queues[i].key == key) {
                    mutex_unlock(&s_audio_mutex);
                    printf("[saud-audio] notify queue key 0x%llX already registered "
                           "(slot %d): not adding a second slot, one audio event per block\n",
                           (unsigned long long)key, i);
                    fflush(stdout);
                    return CELL_OK;
                }
            }
        }
    }

    for (int i = 0; i < CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES; i++) {
        if (!s_notify_queues[i].in_use) {
            s_notify_queues[i].in_use = 1;
            s_notify_queues[i].key = key;
            mutex_unlock(&s_audio_mutex);
            return CELL_OK;
        }
    }

    mutex_unlock(&s_audio_mutex);
    return CELL_AUDIO_ERROR_PARAM; /* no free slots */
}

s32 cellAudioRemoveNotifyEventQueue(u64 key)
{
    printf("[cellAudio] RemoveNotifyEventQueue(key=0x%llX)\n",
           (unsigned long long)key);

    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    mutex_lock(&s_audio_mutex);

    for (int i = 0; i < CELL_AUDIO_MAX_NOTIFY_EVENT_QUEUES; i++) {
        if (s_notify_queues[i].in_use && s_notify_queues[i].key == key) {
            s_notify_queues[i].in_use = 0;
            mutex_unlock(&s_audio_mutex);
            return CELL_OK;
        }
    }

    mutex_unlock(&s_audio_mutex);
    return CELL_AUDIO_ERROR_PARAM;
}

s32 cellAudioGetPortConfig(u32 portNum, CellAudioPortConfig* config)
{
    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    if (portNum >= CELL_AUDIO_PORT_MAX || !s_ports[portNum].in_use)
        return CELL_AUDIO_ERROR_PORT_NOT_OPEN;

    if (!config)
        return CELL_AUDIO_ERROR_PARAM;

    /* `config` is a GUEST address; write the BE struct field-by-field at its
     * guest offsets (8-byte aligned u64s). */
    uint32_t cfg = (uint32_t)(uintptr_t)config;
    if (!cfg)
        return CELL_AUDIO_ERROR_PARAM;

    mutex_lock(&s_audio_mutex);
    AudioPortSlot* port = &s_ports[portNum];

    /* CellAudioPortConfig (cell/audio.h). sys_addr_t is uintptr_t, which on the
     * 32-bit PPU ABI is FOUR bytes -- not eight. Writing the two sys_addr_t
     * fields as u64 shifted every field past it and left the game reading the
     * high (zero) half of readIndexAddr as its pointer:
     *   sys_addr_t readIndexAddr;  u32 @  0
     *   uint32_t   status;         u32 @  4
     *   uint64_t   nChannel;       u64 @  8
     *   uint64_t   nBlock;         u64 @ 16
     *   uint32_t   portSize;       u32 @ 24
     *   sys_addr_t portAddr;       u32 @ 28      -> 32 bytes */
    vm_write32(cfg +  0, (u32)port->read_idx_addr);                          /* readIndexAddr */
    vm_write32(cfg +  4, port->running ? CELL_AUDIO_STATUS_RUN
                                       : CELL_AUDIO_STATUS_READY);           /* status */
    vm_write64(cfg +  8, port->param.nChannel);                             /* nChannel */
    vm_write64(cfg + 16, port->param.nBlock);                               /* nBlock */
    vm_write32(cfg + 24, port->buf_size);                                   /* portSize */
    vm_write32(cfg + 28, (u32)port->port_addr);                             /* portAddr */

    { static int _n = 0; if (PS3_LOG_FIRST(_n, 24))
        fprintf(stderr, "[cellAudio] GetPortConfig(port=%u) status=%s bufEA=0x%08X ridxEA=0x%08X\n",
                portNum, port->running ? "RUN" : "READY",
                (u32)port->port_addr, (u32)port->read_idx_addr); }

    mutex_unlock(&s_audio_mutex);
    return CELL_OK;
}

s32 cellAudioPortGetStatus(u32 portNum, u32* status)
{
    if (!s_audio_initialized)
        return CELL_AUDIO_ERROR_NOT_INIT;

    if (portNum >= CELL_AUDIO_PORT_MAX || !status)
        return CELL_AUDIO_ERROR_PARAM;

    if (!s_ports[portNum].in_use) {
        vm_write32((u32)(uintptr_t)status, CELL_AUDIO_STATUS_CLOSE);
    } else if (s_ports[portNum].running) {
        vm_write32((u32)(uintptr_t)status, CELL_AUDIO_STATUS_RUN);
    } else {
        vm_write32((u32)(uintptr_t)status, CELL_AUDIO_STATUS_READY);
    }

    return CELL_OK;
}

s32 cellAudioSetPersonalDevice(s32 iPersonalStream, s32 iDevice)
{
    (void)iPersonalStream;
    (void)iDevice;
    printf("[cellAudio] SetPersonalDevice(stream=%d, device=%d) - stub\n",
           iPersonalStream, iDevice);
    return CELL_OK;
}

s32 cellAudioUnsetPersonalDevice(s32 iPersonalStream)
{
    (void)iPersonalStream;
    printf("[cellAudio] UnsetPersonalDevice(stream=%d) - stub\n", iPersonalStream);
    return CELL_OK;
}
