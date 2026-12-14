/* ---------------------------------------------------------------------------------------------------------------
 * saud_movie_skip.inc -- SAUD generic engine feature (any title that plays RAD Bink movies): "Skip Cutscenes".
 * Always compiled (hle_pack/generic/). Own code, written from the public Bink SDK struct description and from the
 * observed behaviour of the lifted inFamous player loop; no RPCS3/GPL code, no byte patches copied from anywhere.
 *
 * Why this is not a video-decoder HLE hook: a title that links Bink statically (inFamous NPUA80480 does: "Not a Bink
 * file", "Bink IO Thread", "Bink Audio Thread", ps3/bink.spu.elf inside the EBOOT) decodes on its own PPU/SPU threads and
 * imports NO cellVdec / cellDmux / cellPamf / cellSail / cellAdec function (EBOOT.imports.json: cellSpurs, cellGcmSys,
 * cellSysutil, sysPrxForUser, sys_net, sys_io, sys_fs, sceNpTrophy, cellAudio, cellGame, cellNetCtl, sceNp,
 * cellSysmodule). There is no firmware decoder call to end a stream at. So the engine ends the movie the way the
 * player itself ends it: the Bink handle (HBINK) public header is
 *     +0x00 Width  +0x04 Height  +0x08 Frames  +0x0C FrameNum  +0x10 LastFrameNum  +0x14 FrameRate  +0x18 FrameRateDiv
 * (big-endian u32 in guest RAM) and the lifted SP Movie Player loop (inFamous 0x00188160 / 0x001881C4: lwz FrameNum,
 * 0xC(bink); lwz Frames, 0x8(bink); cmplw; blt = keep playing, else leave) stops when FrameNum >= Frames. Skipping =
 * store Frames into FrameNum of a live full-screen movie, so the game's own end-of-movie path (close, resume the
 * game) runs. Nothing is faked, nothing in the lifted code is touched.
 *
 * How the live handle is found (no hook, no per-game address): a background thread scans the committed guest pages
 * [0x10000, 0x40000000) for a plausible header (width/height in range, Frames >= 2, FrameNum and LastFrameNum <= Frames,
 * duration >= min seconds) and only acts on one whose FrameNum ADVANCES between two reads (a playing movie). A stale
 * header in freed memory never advances, so it is never written to. Small movies (in-world TV screens 128x96 and UI
 * clips 256x144 in inFamous) are below the width limit and are never skipped.
 *
 * Settings (default OFF; nothing is scanned while off):
 *   SAUD_SKIP_CUTSCENES=1            1 = skip every full-screen movie as soon as it plays; 0 = off. Also read from
 *                                    saud_settings.ini next to the exe (the ini wins over the environment, like the
 *                                    other saved menu settings). F10 row "Skip Cutscenes" flips it live.
 *   SAUD_SKIP_CUTSCENES_MIN_WIDTH=640   movies narrower than this are not cutscenes
 *   SAUD_SKIP_CUTSCENES_MIN_SEC=3       movies shorter than this are left alone
 *   SAUD_MOVIE_SKIP_OFF=1            do not even start the watcher thread
 * Honest limits: this only knows Bink (HBINK layout). A looping movie never reaches Frames, so after 3 tries it is left
 * alone. A game that uses a movie as a loading screen waits for its load anyway (its own logic). Not verified for any
 * title other than inFamous, and for inFamous the in-game run is reported in build_t130/INTEGRATION_T130.md.
 *
 * Exports (extern "C", for the F10 menu): saud_movie_skip_get(), saud_movie_skip_set(int), saud_movie_skip_count().
 * -------------------------------------------------------------------------------------------------------------*/
#include <atomic>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif
extern "C" uint8_t* vm_base;

namespace saud_skipmov {

static const uint32_t kScanLo = 0x00010000u, kScanHi = 0x40000000u;
struct Cfg {
    std::atomic<int> enabled{0};
    uint32_t min_w = 640, min_h = 360;
    double   min_sec = 3.0;
    uint32_t scan_ms = 1500, sample_ms = 120, verify_ms = 2000;
};
static Cfg g_cfg;
static std::atomic<unsigned> g_skipped{0};

struct Cand { uint32_t ea, w, h, n, cur, last, fr, fd; };

static inline uint32_t be32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return _byteswap_ulong(v); }
static inline void put_be32(uint8_t* p, uint32_t v) { v = _byteswap_ulong(v); memcpy(p, &v, 4); }

/* header test on 28 bytes of guest memory (already byte-swapped by be32) */
static bool header_ok(const uint8_t* p, Cand& c)
{
    const uint32_t w = be32(p), h = be32(p + 4), n = be32(p + 8), cur = be32(p + 12), last = be32(p + 16);
    if (w < g_cfg.min_w || w > 8192u || h < g_cfg.min_h || h > 4320u) return false;
    if (n < 2u || n > 1000000u || cur > n || last > n) return false;
    const uint32_t fr = be32(p + 20), fd = be32(p + 24);
    double fps = (fr > 0 && fd > 0) ? (double)fr / (double)fd : 30.0;
    if (fps < 5.0 || fps > 150.0) fps = 30.0;
    if ((double)n / fps < g_cfg.min_sec) return false;
    c.w = w; c.h = h; c.n = n; c.cur = cur; c.last = last; c.fr = fr; c.fd = fd;
    return true;
}

#ifdef _WIN32
/* one committed region; SEH guards against a page that is decommitted between VirtualQuery and the read */
static size_t scan_region(const uint8_t* host, uint32_t ea0, size_t len, Cand* out, size_t room)
{
    size_t found = 0;
    __try {
        const uint8_t* p = host;
        const uint8_t* end = host + len - 28;
        const uint32_t wmin = g_cfg.min_w;
        for (; p <= end; p += 4) {
            const uint32_t w = be32(p);
            if (w < wmin || w > 8192u) continue;
            Cand c;
            if (header_ok(p, c)) {
                c.ea = ea0 + (uint32_t)(p - host);
                if (found < room) out[found] = c;
                found++;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return found;
}
static bool read_header(uint32_t ea, Cand& c)
{
    if (!vm_base || ea < kScanLo || ea > kScanHi - 28) return false;
    bool ok = false;
    __try { ok = header_ok(vm_base + ea, c); if (ok) c.ea = ea; } __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    return ok;
}
static bool store_frame_num(uint32_t ea, uint32_t v)
{
    bool ok = true;
    __try { uint32_t be = _byteswap_ulong(v); _InterlockedExchange((volatile long*)(vm_base + ea + 12), (long)be); }
    __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    return ok;
}
/* all plausible headers in committed, readable guest pages */
static size_t scan_all(std::vector<Cand>& out, uint32_t* scanned_bytes)
{
    out.clear(); if (!vm_base) return 0;
    uint64_t ea = kScanLo; uint32_t total = 0;
    while (ea < kScanHi) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(vm_base + ea, &mbi, sizeof mbi)) break;
        const uint8_t* rb = (const uint8_t*)mbi.BaseAddress; const uint8_t* want = vm_base + ea;
        uint64_t rend = (uint64_t)(rb - vm_base) + mbi.RegionSize;       /* guest address of the region end */
        if (rend > kScanHi) rend = kScanHi;
        const bool readable = mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
                              (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                              PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
        if (readable && rend > ea + 28) {
            Cand tmp[16];
            size_t k = scan_region(want, (uint32_t)ea, (size_t)(rend - ea), tmp, 16);
            total += (uint32_t)(rend - ea);
            for (size_t i = 0; i < k && i < 16 && out.size() < 64; i++) out.push_back(tmp[i]);
        }
        if (rend <= ea) break;
        ea = (rend + 3) & ~3ull;
    }
    if (scanned_bytes) *scanned_bytes = total;
    return out.size();
}
#endif

/* ---- state machine: tick(now_ms) does at most one small step and returns how long the thread may sleep (ms) ---- */
enum St { IDLE, SAMPLING, VERIFY };
struct Black { uint32_t ea; uint32_t until; };
struct Machine {
    St st = IDLE; uint32_t next = 0; std::vector<Cand> cands; Cand tgt{}; int writes = 0; uint32_t t_skip = 0, deadline = 0, last_scan_ms = 0;
    std::vector<Black> black;
    uint32_t scans = 0, scanned_mb = 0;
};
static Machine g_m;

static bool blacklisted(uint32_t ea, uint32_t now)
{
    for (const Black& b : g_m.black) if (b.ea == ea && (int32_t)(b.until - now) > 0) return true;
    return false;
}
static void blacklist(uint32_t ea, uint32_t now, uint32_t ms) { g_m.black.push_back({ ea, now + ms }); if (g_m.black.size() > 64) g_m.black.erase(g_m.black.begin()); }

static uint32_t tick(uint32_t now)
{
#ifdef _WIN32
    Machine& m = g_m;
    if (!g_cfg.enabled.load()) { m.st = IDLE; m.next = now; return 250; }
    switch (m.st) {
    case IDLE: {
        if ((int32_t)(now - m.next) < 0) { uint32_t d = m.next - now; return d > 250 ? 250 : d; }
        uint32_t bytes = 0; scan_all(m.cands, &bytes); m.scans++; m.scanned_mb = bytes >> 20; m.last_scan_ms = now;
        for (size_t i = 0; i < m.cands.size();) if (blacklisted(m.cands[i].ea, now)) m.cands.erase(m.cands.begin() + i); else i++;
        if (m.cands.empty()) { m.next = now + g_cfg.scan_ms; return 250; }
        m.st = SAMPLING; m.next = now + g_cfg.sample_ms; return g_cfg.sample_ms;
    }
    case SAMPLING: {
        if ((int32_t)(now - m.next) < 0) return m.next - now;
        for (const Cand& a : m.cands) {
            Cand b;
            if (!read_header(a.ea, b) || b.w != a.w || b.h != a.h || b.n != a.n) continue;
            if (b.cur > a.cur) {                                  /* FrameNum advanced: a movie that is playing right now */
                fprintf(stderr, "[saud-skipmov] playing movie at guest 0x%08X: %ux%u, %u frames (%.1f s), frame %u -> %u; skipping (store Frames into FrameNum)\n",
                        b.ea, b.w, b.h, b.n, (b.fr && b.fd) ? (double)b.n * b.fd / b.fr : 0.0, a.cur, b.cur);
                if (b.cur < b.n) store_frame_num(b.ea, b.n);
                m.tgt = b; m.writes = 1; m.t_skip = now; m.deadline = now + g_cfg.verify_ms; m.st = VERIFY; m.next = now + 20;
                g_skipped++;
                return 20;
            }
        }
        m.st = IDLE; m.next = now + g_cfg.scan_ms; return 250;      /* nothing advanced: stale headers or a paused movie */
    }
    case VERIFY: {
        if ((int32_t)(now - m.next) < 0) return m.next - now;
        Cand c;
        if (!read_header(m.tgt.ea, c) || c.w != m.tgt.w || c.h != m.tgt.h || c.n != m.tgt.n) {
            fprintf(stderr, "[saud-skipmov] movie handle gone %u ms after the skip: the game ended the movie itself\n", now - m.t_skip);
            m.st = IDLE; m.next = now + 500; return 250;
        }
        if (c.cur >= c.n) {
            if ((int32_t)(now - m.deadline) >= 0) {
                fprintf(stderr, "[saud-skipmov] header still at the last frame after %u ms (freed or kept): leaving guest 0x%08X alone for 10 s\n", now - m.t_skip, m.tgt.ea);
                blacklist(m.tgt.ea, now, 10000); m.st = IDLE; m.next = now + 500; return 250;
            }
            m.next = now + 20; return 20;
        }
        if (m.writes < 3) { store_frame_num(m.tgt.ea, c.n); m.writes++; m.next = now + 40; return 40; }
        fprintf(stderr, "[saud-skipmov] guest 0x%08X went back to frame %u of %u after %d tries (a looping movie?): not skippable, left alone for 60 s\n", m.tgt.ea, c.cur, c.n, m.writes);
        blacklist(m.tgt.ea, now, 60000); m.st = IDLE; m.next = now + 500; return 250;
    }
    }
#else
    (void)now;
#endif
    return 250;
}

#ifdef _WIN32
static DWORD WINAPI thread_main(LPVOID)
{
    for (;;) { const uint32_t d = tick((uint32_t)GetTickCount()); Sleep(d < 5 ? 5 : d > 250 ? 250 : d); }
    return 0;
}
static bool ini_value(const char* key, char* out, size_t n)
{
    { const char* off = getenv("SAUD_SETTINGS_OFF"); if (off && atoi(off)) return false; }
    char path[MAX_PATH]; DWORD k = GetModuleFileNameA(NULL, path, (DWORD)sizeof path);
    while (k && path[k - 1] != '\\' && path[k - 1] != '/') k--;
    path[k] = 0; strncat(path, "saud_settings.ini", sizeof path - strlen(path) - 1);
    FILE* f = fopen(path, "r"); if (!f) return false;
    char line[256]; bool got = false; const size_t kl = strlen(key);
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, kl) != 0 || line[kl] != '=') continue;
        char* v = line + kl + 1; size_t L = strlen(v); while (L && (v[L - 1] == '\n' || v[L - 1] == '\r' || v[L - 1] == ' ')) v[--L] = 0;
        strncpy(out, v, n - 1); out[n - 1] = 0; got = true;
    }
    fclose(f); return got;
}
#endif
static void load_cfg(void)
{
    const char* e;
    int on = 0;
    if ((e = getenv("SAUD_SKIP_CUTSCENES")) != nullptr) on = atoi(e) != 0;
#ifdef _WIN32
    char v[64];
    if (ini_value("SAUD_SKIP_CUTSCENES", v, sizeof v)) on = atoi(v) != 0;
#endif
    g_cfg.enabled.store(on);
    if ((e = getenv("SAUD_SKIP_CUTSCENES_MIN_WIDTH")) != nullptr && atoi(e) > 0) g_cfg.min_w = (uint32_t)atoi(e);
    if ((e = getenv("SAUD_SKIP_CUTSCENES_MIN_SEC")) != nullptr && atof(e) >= 0.0) g_cfg.min_sec = atof(e);
}
} /* namespace saud_skipmov */

extern "C" int saud_movie_skip_get(void) { return saud_skipmov::g_cfg.enabled.load(); }
extern "C" void saud_movie_skip_set(int on)
{
    saud_skipmov::g_cfg.enabled.store(on ? 1 : 0);
    fprintf(stderr, "[saud-skipmov] Skip Cutscenes now %s (live)\n", on ? "on" : "off");
}
extern "C" unsigned saud_movie_skip_count(void) { return saud_skipmov::g_skipped.load(); }

static void saud_register_generic_movie_skip(void)
{
    { const char* e = getenv("SAUD_MOVIE_SKIP_OFF"); if (e && e[0] == '1') return; }
    saud_skipmov::load_cfg();
#ifdef _WIN32
    static bool started = false;
    if (started) return;
    started = true;
    HANDLE th = CreateThread(NULL, 256 * 1024, saud_skipmov::thread_main, NULL, 0, NULL);
    if (th) CloseHandle(th);
    fprintf(stderr, "[saud-skipmov] Skip Cutscenes %s (SAUD_SKIP_CUTSCENES; min width %u, min %.1f s); watcher %s\n",
            saud_skipmov::g_cfg.enabled.load() ? "ON" : "off", saud_skipmov::g_cfg.min_w, saud_skipmov::g_cfg.min_sec, th ? "started (idle while off)" : "NOT started");
#endif
}
