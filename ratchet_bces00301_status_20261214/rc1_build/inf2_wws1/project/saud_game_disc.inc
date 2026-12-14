/* ---------------------------------------------------------------------------------------------------------------
 * saud_game_disc.inc -- SAUD generic HLE: disc change callbacks (any title). Always compiled (hle_pack/generic/).
 * Own code from the public cellGame API contract; no RPCS3/GPL code. NIDs checked against the name hash.
 *
 * Name                                   | NID        | Here
 * cellGameRegisterDiscChangeCallback     | 0xF8115D69 | s32 (CellGameDiscEjectCallback eject, CellGameDiscInsertCallback
 *                                        |            | insert): callbacks stored, CELL_OK. The PC build never ejects or
 *                                        |            | inserts a disc, so they are never called (as on a console where
 *                                        |            | the disc stays in). Before: unresolved, faked CELL_ERROR_ERROR.
 * cellGameUnregisterDiscChangeCallback   | 0x21FC0C71 | s32 (void): callbacks cleared, CELL_OK
 *
 * Off switch: SAUD_GAME_DISC_OFF=1.
 * -------------------------------------------------------------------------------------------------------------*/
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include "ppu_context.h"
extern "C" void ps3_hle_register_ctx(uint32_t nid, const char* name, void (*fn)(ppu_context*));

namespace saud_disc {
static std::atomic<uint32_t> g_eject{0}, g_insert{0};
static std::atomic<unsigned> g_log{0};
static void hle_register(ppu_context* ctx)
{
    g_eject = (uint32_t)ctx->gpr[3]; g_insert = (uint32_t)ctx->gpr[4];
    if (g_log++ < 4)
        fprintf(stderr, "[saud-hle] cellGameRegisterDiscChangeCallback(eject=0x%08X insert=0x%08X) -> CELL_OK (no disc changes on PC)\n",
                (uint32_t)g_eject, (uint32_t)g_insert);
    ctx->gpr[3] = 0;
}
static void hle_unregister(ppu_context* ctx)
{
    g_eject = 0; g_insert = 0;
    if (g_log++ < 4) fprintf(stderr, "[saud-hle] cellGameUnregisterDiscChangeCallback() -> CELL_OK\n");
    ctx->gpr[3] = 0;
}
} /* namespace saud_disc */

static void saud_register_generic_game_disc(void)
{
    { const char* e = getenv("SAUD_GAME_DISC_OFF"); if (e && e[0] == '1') return; }
    ps3_hle_register_ctx(0xF8115D69u, "cellGameRegisterDiscChangeCallback[saud-generic]", saud_disc::hle_register);
    ps3_hle_register_ctx(0x21FC0C71u, "cellGameUnregisterDiscChangeCallback[saud-generic]", saud_disc::hle_unregister);
}
