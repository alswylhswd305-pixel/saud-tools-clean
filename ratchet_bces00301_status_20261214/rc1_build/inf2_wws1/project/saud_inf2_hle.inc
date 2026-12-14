/* ---------------------------------------------------------------------------------------------------------------
 * saud_inf2_hle.inc -- BCES00301 side build inf2: firmware imports the automatic pass left without a handler, plus the
 * first-boot game-data state. Own code from the public PS3 API contracts; no RPCS3/GPL code. The NIDs below were named
 * from the public FNID tables (psdevwiki Fnids.idh / Nids.txt) and checked against saud.link_verifier.compute_nid.
 *
 * Name                              | Library       | NID        | Kind    | Here
 * sys_game_process_exitspawn        | sysPrxForUser | 0xFC52A7A9 | LOG     | (path, argv, envp, data, size, prio, flags): logs path/argv/flags/lr and returns 0 (never exits by default:
 *                                   |               |            |         | first find out whether the title ever calls it). SAUD_EXITSPAWN_EXIT=1 ends the host process (code 0).
 * cellWebBrowserInitialize          | cellSysutil   | 0x749C9B5F | RECORD  | (system_cb, container): stored; the browser never opens, so the
 *                                   |               |            |         | INITIALIZING_FINISHED event is never queued (callback never fires).
 * cellWebBrowserShutdown            | cellSysutil   | 0x93CED48D | RECORD  | (): clears the stored callback, CELL_OK
 * cellWebBrowserConfig2             | cellSysutil   | 0x7FB3C6A5 | RECORD  | (config, version): remembered, CELL_OK
 * cellWebBrowserConfigSetFunction2  | cellSysutil   | 0xE22ED55D | RECORD  | (config, ...): remembered, CELL_OK
 * cellWebBrowserEstimate2           | cellSysutil   | 0x6D087930 | OFFLINE | (config, u32* memSize): writes 0 (no embedded browser is ever created)
 * cellWebBrowserCreate2             | cellSysutil   | 0xA5F12145 | STUB    | (config, ...): no window is opened; CELL_OK, logged once
 * cellWebBrowserDestroy2            | cellSysutil   | 0xE8DEE79C | RECORD  | (config...): CELL_OK
 * cellGameDataCheckCreate2          | cellSysutil   | 0xC9645C41 | REAL    | like the runtime's, but isNewData = 1 while /dev_hdd0/game/<dir>/USRDIR does not
 *                                   |               |            |         | exist yet (first boot), a valid set->setParam buffer, and the directory is created
 *                                   |               |            |         | when the title's funcStat answers OK (not CANCEL), as firmware does.
 *                                   |               |            |         | The runtime always reported "data exists", so a title that installs on first boot
 *                                   |               |            |         | saw a half-installed state ("Game data has become corrupted" on BCES00301).
 * Off switches: SAUD_INF2_HLE_OFF=1 (all), SAUD_GAMEDATA_NEW_OFF=1 (only the game-data check).
 * -------------------------------------------------------------------------------------------------------------*/
#include <atomic>
#include <mutex>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <direct.h>
#include "ppu_context.h"
#include "ps3emu/guest_call.h"
extern "C" uint8_t* vm_base;
extern "C" const char* ppu_vfs_root;
extern "C" void ps3_hle_register_ctx(uint32_t nid, const char* name, void (*fn)(ppu_context*));
extern "C" void* _sys_memalign(uint32_t align, uint32_t size);
extern "C" int32_t cellSysutilQueueGuestCallback(uint32_t opd, uint64_t arg0, uint64_t arg1);   /* ps3recomp libs/system/cellSysutil.c */

namespace saud_i2 {
static inline uint8_t* G(uint32_t ea) { return vm_base + ea; }
static inline bool guest_ok(uint32_t ea, uint32_t n) { return ea >= 0x10000u && ea < 0xF0000000u && ea + n > ea; }
static inline void w32(uint32_t ea, uint32_t v) { v = _byteswap_ulong(v); memcpy(G(ea), &v, 4); }
static inline uint32_t r32(uint32_t ea) { uint32_t v; memcpy(&v, G(ea), 4); return _byteswap_ulong(v); }
static inline void ret(ppu_context* ctx, int32_t v) { ctx->gpr[3] = (uint64_t)(int64_t)v; }
static std::atomic<unsigned> g_log{0};
static std::mutex g_mu;
static uint32_t g_wb_cb = 0, g_wb_container = 0, g_wb_cfg2_ver = 0;

/* ---------------------------------------------------------------- sysPrxForUser */
static void h_exitspawn(ppu_context* ctx)   /* sys_game_process_exitspawn(path, argv, envp, data, size, prio, flags) */
{
    const uint32_t path = (uint32_t)ctx->gpr[3];
    fprintf(stderr, "[saud-hle] sys_game_process_exitspawn(path='%s' argv=0x%08X envp=0x%08X data=0x%08X size=%u prio=%d flags=0x%llX) lr=0x%08llX\n",
            guest_ok(path, 1) ? (const char*)G(path) : "?", (uint32_t)ctx->gpr[4], (uint32_t)ctx->gpr[5], (uint32_t)ctx->gpr[6],
            (uint32_t)ctx->gpr[7], (int)(int32_t)ctx->gpr[8], (unsigned long long)ctx->gpr[9], (unsigned long long)ctx->lr);
    const char* ex = getenv("SAUD_EXITSPAWN_EXIT");
    if (ex && ex[0] == '1') { fprintf(stderr, "[saud-hle] exitspawn: SAUD_EXITSPAWN_EXIT=1, host process exits (code 0)\n"); fflush(NULL); exit(0); }
    ret(ctx, 0);   /* default: log only and come back; a console would not return, so the caller's next step shows what it expected */
}

/* ---------------------------------------------------------------- cellWebBrowser (offline: no browser exists) */
static void wb_once(const char* what, const char* why)
{
    if (g_log++ < 16) fprintf(stderr, "[saud-hle] %s: %s\n", what, why);
}
static void h_wb_init(ppu_context* ctx)       /* cellWebBrowserInitialize(system_cb, container) */
{
    { std::lock_guard<std::mutex> l(g_mu); g_wb_cb = (uint32_t)ctx->gpr[3]; g_wb_container = (uint32_t)ctx->gpr[4]; }
    if (g_wb_cb) cellSysutilQueueGuestCallback(g_wb_cb, 1 /*CELL_SYSUTIL_WEBBROWSER_INITIALIZING_FINISHED*/, 0);
    wb_once("cellWebBrowserInitialize", "callback recorded, INITIALIZING_FINISHED(1) queued for the next cellSysutilCheckCallback");
    ret(ctx, 0);
}
static void h_wb_shutdown(ppu_context* ctx)   /* cellWebBrowserShutdown() */
{
    uint32_t cb; { std::lock_guard<std::mutex> l(g_mu); cb = g_wb_cb; g_wb_cb = 0; g_wb_container = 0; }
    if (cb) cellSysutilQueueGuestCallback(cb, 4 /*CELL_SYSUTIL_WEBBROWSER_SHUTDOWN_FINISHED*/, 0);
    wb_once("cellWebBrowserShutdown", "SHUTDOWN_FINISHED(4) queued, callback cleared");
    ret(ctx, 0);
}
static void h_wb_config2(ppu_context* ctx)    /* cellWebBrowserConfig2(config, version) */
{
    { std::lock_guard<std::mutex> l(g_mu); g_wb_cfg2_ver = (uint32_t)ctx->gpr[4]; }
    wb_once("cellWebBrowserConfig2", "config recorded");
    ret(ctx, 0);
}
static void h_wb_cfg_setfn2(ppu_context* ctx) /* cellWebBrowserConfigSetFunction2(config, function) */
{
    wb_once("cellWebBrowserConfigSetFunction2", "function mask recorded");
    ret(ctx, 0);
}
static void h_wb_estimate2(ppu_context* ctx)  /* cellWebBrowserEstimate2(config, u32* memSize) */
{
    const uint32_t out = (uint32_t)ctx->gpr[4];
    if (guest_ok(out, 4)) w32(out, 1u << 20);   /* 1 MiB: the working memory the title would hand the browser container */
    wb_once("cellWebBrowserEstimate2", "memSize = 1 MiB");
    ret(ctx, 0);
}
static void h_wb_create2(ppu_context* ctx)    /* cellWebBrowserCreate2(config, ...) */
{
    if (g_log++ < 16) fprintf(stderr, "[saud-stub] cellWebBrowserCreate2 called: NOT IMPLEMENTED (no browser window on PC)\n");
    ret(ctx, 0);
}
static void h_wb_destroy2(ppu_context* ctx)   /* cellWebBrowserDestroy2(config...) */
{
    wb_once("cellWebBrowserDestroy2", "nothing to destroy");
    ret(ctx, 0);
}

/* ---------------------------------------------------------------- cellGameDataCheckCreate2 */
static int is_dir(const char* p) { struct _stat64 st; return _stat64(p, &st) == 0 && (st.st_mode & _S_IFDIR); }
static void mkdirs(const char* path)
{
    char tmp[1024]; strncpy(tmp, path, sizeof tmp - 1); tmp[sizeof tmp - 1] = 0;
    for (char* p = tmp + 1; *p; p++) if (*p == '/' || *p == '\\') { char c = *p; *p = 0; _mkdir(tmp); *p = c; }
    _mkdir(tmp);
}
static void content_root(char* out, size_t cap)
{
    const char* hdd0 = getenv("PS3_HDD0_ROOT");
    if (hdd0 && *hdd0) snprintf(out, cap, "%s/game", hdd0);
    else if (ppu_vfs_root && *ppu_vfs_root && strcmp(ppu_vfs_root, ".") != 0) snprintf(out, cap, "%s/game", ppu_vfs_root);
    else snprintf(out, cap, "./gamedata/dev_hdd0/game");
    for (char* q = out; *q; q++) if (*q == '\\') *q = '/';
}
static uint32_t g_setparam = 0;
enum { CB_BASE = 0x02520000u };   /* the runtime's own scratch for this callback triple (guest memory it already reserves) */
static void h_datacheck_create2(ppu_context* ctx)   /* s32 cellGameDataCheckCreate2(version, dirName, errDialog, funcStat, container) */
{
    const uint32_t version = (uint32_t)ctx->gpr[3], dir_ea = (uint32_t)ctx->gpr[4], func = (uint32_t)ctx->gpr[6];
    if (version != 0 || !guest_ok(dir_ea, 1) || !func) { ret(ctx, (int32_t)0x8002CB07); return; }   /* CELL_GAME_ERROR_PARAM */
    const char* dir = (const char*)G(dir_ea);
    char root[768], hdd[1024], usr[1100];
    content_root(root, sizeof root);
    snprintf(hdd, sizeof hdd, "%s/%.60s", root, dir);
    snprintf(usr, sizeof usr, "%s/USRDIR", hdd);
    const uint32_t is_new = is_dir(usr) ? 0u : 1u;
    fprintf(stderr, "[saud-hle] DataCheckCreate2(dir='%s') host '%s' -> isNewData=%u (funcStat=0x%08X) [saud-inf2]\n", dir, usr, is_new, func);
    if (!g_ps3_guest_caller) { ret(ctx, 0); return; }
    { std::lock_guard<std::mutex> l(g_mu); if (!g_setparam) g_setparam = (uint32_t)(uintptr_t)_sys_memalign(16, 0x1000); }
    const uint32_t cb = CB_BASE, get = cb + 0x20, set = get + 0xC00;
    memset(G(cb), 0, (set + 0x20) - cb);
    w32(get + 0x000, 0x06400000u);                          /* hddFreeSizeKB: 100 GB */
    w32(get + 0x004, is_new);                               /* isNewData */
    snprintf((char*)G(get + 0x008), 96, "/dev_hdd0/game/%.60s", dir);          /* contentInfoPath */
    snprintf((char*)G(get + 0x427), 96, "/dev_hdd0/game/%.60s/USRDIR", dir);   /* gameDataPath */
    w32(get + 0xB9C, is_new ? 0u : 0xFFFFFFFFu);            /* sizeKB: nothing yet, or not calculated */
    w32(get + 0xBA0, 0);                                    /* sysSizeKB */
    snprintf((char*)G(get + 0x860 + 0xA80), 10, "%.9s", dir);                  /* getParam.titleId */
    if (g_setparam) { memset(G(g_setparam), 0, 0x1000); w32(set + 0x0, g_setparam); }   /* set->setParam: a buffer the title may fill */
    g_ps3_guest_caller(func, cb, get, set, 0, 0, 0, 0, 0);
    const int32_t result = (int32_t)r32(cb + 0x000);
    fprintf(stderr, "[saud-hle] DataCheckCreate2: funcStat returned result=%d (isNewData was %u)\n", result, is_new);
    if (result < 0) { ret(ctx, (int32_t)0x8002CB07); return; }
    if (is_new && result == 0) { mkdirs(usr); fprintf(stderr, "[saud-hle] DataCheckCreate2: created '%s'\n", usr); }
    ret(ctx, 0);
}
} /* namespace saud_i2 */

static void saud_register_inf2_hle(void)
{
    { const char* e = getenv("SAUD_INF2_HLE_OFF"); if (e && e[0] == '1') return; }
    ps3_hle_register_ctx(0xFC52A7A9u, "sys_game_process_exitspawn[saud-generic]", saud_i2::h_exitspawn);
    ps3_hle_register_ctx(0x749C9B5Fu, "cellWebBrowserInitialize[saud-offline]", saud_i2::h_wb_init);
    ps3_hle_register_ctx(0x93CED48Du, "cellWebBrowserShutdown[saud-offline]", saud_i2::h_wb_shutdown);
    ps3_hle_register_ctx(0x7FB3C6A5u, "cellWebBrowserConfig2[saud-offline]", saud_i2::h_wb_config2);
    ps3_hle_register_ctx(0xE22ED55Du, "cellWebBrowserConfigSetFunction2[saud-offline]", saud_i2::h_wb_cfg_setfn2);
    ps3_hle_register_ctx(0x6D087930u, "cellWebBrowserEstimate2[saud-offline]", saud_i2::h_wb_estimate2);
    ps3_hle_register_ctx(0xA5F12145u, "cellWebBrowserCreate2[saud-stub]", saud_i2::h_wb_create2);
    ps3_hle_register_ctx(0xE8DEE79Cu, "cellWebBrowserDestroy2[saud-offline]", saud_i2::h_wb_destroy2);
    /* The shared runtime (libs/system/cellGame.c, [saud-newdata]) now answers isNewData itself, so this project
     * handler is registered only when SAUD_GAMEDATA_PROJECT_HANDLER=1 (and SAUD_GAMEDATA_NEWDATA_OFF/NEW_OFF=1 disable it). */
    { const char* e = getenv("SAUD_GAMEDATA_NEW_OFF"); const char* e2 = getenv("SAUD_GAMEDATA_NEWDATA_OFF"); const char* e3 = getenv("SAUD_GAMEDATA_PROJECT_HANDLER");
      if (e3 && e3[0] == '1' && !(e && e[0] == '1') && !(e2 && e2[0] == '1')) ps3_hle_register_ctx(0xC9645C41u, "cellGameDataCheckCreate2[saud-inf2]", saud_i2::h_datacheck_create2); }
}
