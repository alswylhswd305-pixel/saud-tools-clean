/*
 * ps3recomp - RSX Command Buffer Processor
 *
 * Parses NV47xx GPU methods from the command buffer and updates RSX state.
 * Dispatches to the registered graphics backend for actual rendering.
 *
 * Command buffer format (NV47xx FIFO):
 *   Each command is a 32-bit header followed by N data words.
 *   Header format: [31:29] type | [28:18] count | [17:13] subchannel | [12:2] method | [1:0] flags
 *
 *   Type 0 (increasing): method, method+4, method+8, ... for each data word
 *   Type 2 (non-increasing): same method repeated for each data word
 *   Type 1 (jump): jump to address in data
 *   Type 3 (call/return): call/return from subroutine
 */

#include "rsx_commands.h"
#include "ps3emu/milestone.h"   /* ps3_ms -- boot milestone log */
#include <stdio.h>
#include <stdlib.h>   /* getenv -- an implicit decl returns int, truncating the pointer */
#include <string.h>
#include "../../runtime/memory/vm.h"    /* VM_HLE_INJECT_BASE */
#include "ps3emu/log_first.h"
/* SAUD runtime layer copy (T-115, 2026-12-03) of sfauto/fix1806/src/rsx_commands.c with [saud-immdraw]:
 * immediate-mode vertex data inside BEGIN/END is drawn (SAUD_IMM_DRAW_OFF=1 = old behaviour). */

/* PS3RECOMP_RSX_RELEASE_LINE_WAKE=1 (opt-in): after an NV4097 semaphore
 * release into main memory (context DMA 0xFEED0001), call this hook with the
 * 128-byte line the value landed in. A title can signal a SPURS ready count or
 * workload flag from its command stream that way; the store is a host write,
 * so nothing that waits on that line is woken, and the SPURS coordinator only
 * sees it on its next timed pass. cellSpurs installs its line wake here, the
 * same wake an SPU commit to the line gets. Unset, the hook is never called. */
void (*g_rsx_main_release_hook)(uint32_t line) = 0;
static int rsx_release_line_wake(void)
{
    static int on = -1;
    if (on < 0) {
        const char* e = getenv("PS3RECOMP_RSX_RELEASE_LINE_WAKE");
        on = e && !strcmp(e, "1");
    }
    return on;
}

/* ---------------------------------------------------------------------------
 * Global backend
 * -----------------------------------------------------------------------*/

static rsx_backend* s_backend = NULL;

/* Last NV406E_SET_REFERENCE value seen in the FIFO. The title writes a
 * reference then spins on the GCM control register's `ref` field until the RSX
 * reports it as reached; cellGcmSys mirrors this into the guest control
 * register after each drain so those waits (cellGcmFinish / wait-label) unblock. */
u32 g_rsx_last_reference = 0;

void rsx_set_backend(rsx_backend* backend)
{
    s_backend = backend;
}

rsx_backend* rsx_get_backend(void)
{
    return s_backend;
}

/* ---------------------------------------------------------------------------
 * State initialization
 * -----------------------------------------------------------------------*/

void rsx_state_init(rsx_state* state)
{
    memset(state, 0, sizeof(rsx_state));
    /* RSX reset value for the constant vertex attributes is (0,0,0,1); a zeroed
     * struct would leave w at 0. */
    for (int _i = 0; _i < RSX_MAX_VERTEX_ATTRIBS; _i++)
        state->vertex_data4f[_i][3] = 1.0f;

    /* Default viewport */
    state->viewport_w = 1280;
    state->viewport_h = 720;
    state->clip_min = 0.0f;
    state->clip_max = 1.0f;

    /* Default scissor */
    state->scissor_w = 4096;
    state->scissor_h = 4096;

    /* Default depth */
    state->depth_func = 1; /* LESS */
    state->depth_mask = 1;

    /* Default cull */
    state->cull_face = 1; /* BACK */
    state->front_face = 0x0901; /* CCW, RSX reset value (libgcm init/reset); titles that never write SET_FRONT_FACE rely on it */

    /* Colour target A, as libgcm sets up. With 0 (NONE) a title that never
     * writes the register would look like it draws depth only. */
    state->color_target = 1;

    /* Default color mask: all channels writable (A|R|G|B) */
    state->color_mask = 0x01010101;

    /* Default stencil: sensible initial values */
    state->stencil_func = 0x0207; /* ALWAYS */
    state->stencil_ref = 0;
    state->stencil_mask = 0xFF;
    state->stencil_op_fail = 0x1E00;  /* KEEP */
    state->stencil_op_zfail = 0x1E00; /* KEEP */
    state->stencil_op_zpass = 0x1E00; /* KEEP */
    state->stencil_write_mask = 0xFF;
    state->back_stencil_func = 0x0207;
    state->back_stencil_mask = 0xFF;
    state->back_stencil_write_mask = 0xFF;
    state->back_stencil_op_fail = 0x1E00;
    state->back_stencil_op_zfail = 0x1E00;
    state->back_stencil_op_zpass = 0x1E00;

    /* Default alpha test */
    state->alpha_func = 0x0207; /* ALWAYS */
    state->alpha_ref = 0;

    /* Default shader control: 32-bit colour exports (r0..) -- matches every
     * title that never programs the register. */
    state->shader_control = CELL_GCM_SHADER_CONTROL_32_BITS_EXPORTS;

    /* Mark everything dirty */
    state->surface_dirty = 1;
    state->viewport_dirty = 1;
    state->blend_dirty = 1;
    state->depth_dirty = 1;
    state->stencil_dirty = 1;
    state->texture_dirty = 1;
    state->vertex_dirty = 1;
    state->color_mask_dirty = 1;
    state->alpha_dirty = 1;
    state->shader_dirty = 1;
}

/* ---------------------------------------------------------------------------
 * Method processing
 * -----------------------------------------------------------------------*/

static int process_surface_method(rsx_state* state, u32 method, u32 data)
{
    switch (method) {
    case NV4097_SET_SURFACE_FORMAT:
        state->surface_format = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_CLIP_HORIZONTAL:
        state->surface_clip_x = data & 0xFFFF;
        state->surface_clip_w = (data >> 16) & 0xFFFF;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_CLIP_VERTICAL:
        state->surface_clip_y = data & 0xFFFF;
        state->surface_clip_h = (data >> 16) & 0xFFFF;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_COLOR_AOFFSET:
        state->surface_color_offset[0] = data;
        { static int _s = -1; if (_s < 0) _s = getenv("SURFDBG") ? 1 : 0;
          static unsigned _seen[32]; static int _n = 0;
          if (_s) { int f = 0; for (int k = 0; k < _n; k++) if (_seen[k] == data) f = 1;
              if (!f && _n < 32) { _seen[_n++] = data;
                  fprintf(stderr, "[SURF] color offset -> 0x%08X%c", data, 10); } } }
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_COLOR_BOFFSET:
        state->surface_color_offset[1] = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_COLOR_COFFSET:
        state->surface_color_offset[2] = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_COLOR_DOFFSET:
        state->surface_color_offset[3] = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_ZETA_OFFSET:
        state->surface_zeta_offset = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_COLOR_TARGET:
        { static int _ct=0; if (PS3_LOG_FIRST(_ct, 24) && getenv("RTT_DUMP"))
            fprintf(stderr, "[RSXCT] color_target=0x%X offA=0x%X offB=0x%X offC=0x%X offD=0x%X%s",
                    data, state->surface_color_offset[0], state->surface_color_offset[1],
                    state->surface_color_offset[2], state->surface_color_offset[3], "\n"); }
        state->color_target = data;
        state->surface_dirty = 1;
        return 0;
    case NV4097_SET_SURFACE_PITCH_A:
        state->surface_color_pitch[0] = data;
        return 0;
    case NV4097_SET_SURFACE_PITCH_B:
        state->surface_color_pitch[1] = data;
        return 0;
    case NV4097_SET_SURFACE_PITCH_C:
        state->surface_color_pitch[2] = data;
        return 0;
    case NV4097_SET_SURFACE_PITCH_D:
        state->surface_color_pitch[3] = data;
        return 0;
    case NV4097_SET_SURFACE_PITCH_Z:
        state->surface_zeta_pitch = data;
        return 0;
    default:
        return -1;
    }
}

/* ---------------------------------------------------------------------------
 * Texture method processing
 *
 * Texture registers are laid out in 16 units, each spanning 0x20 bytes:
 *   Unit 0: 0x1A00..0x1A1C
 *   Unit 1: 0x1A20..0x1A3C
 *   ...
 *   Unit N: 0x1A00 + N*0x20 .. 0x1A1C + N*0x20
 * -----------------------------------------------------------------------*/

static int process_texture_method(rsx_state* state, u32 method, u32 data)
{
    /* Compute texture unit index and register offset within the unit */
    u32 base = method - NV4097_SET_TEXTURE_OFFSET; /* 0x1A00 */
    u32 unit = base / 0x20;
    u32 reg  = base % 0x20;

    if (unit >= RSX_MAX_TEXTURES)
        return -1;

    rsx_texture_state* tex = &state->textures[unit];

    switch (reg) {
    case 0x00: /* TEXTURE_OFFSET */
        tex->offset = data & 0x7FFFFFFFu;   /* 31-bit offset; bit 31 is not an address bit */
        break;
    case 0x04: /* TEXTURE_FORMAT */
        tex->format = data;
        break;
    case 0x08: /* TEXTURE_ADDRESS (wrap S/T/R) */
        tex->address = data;
        break;
    case 0x0C: /* TEXTURE_CONTROL0 (enable, min/max LOD, max aniso) */
        tex->control0 = data;
        break;
    case 0x10: /* TEXTURE_CONTROL1 (remap) */
        tex->control1 = data;
        break;
    case 0x14: /* TEXTURE_FILTER (bias, min/mag filter) */
        tex->filter = data;
        break;
    case 0x18: /* TEXTURE_IMAGE_RECT (width << 16 | height) */
        tex->image_rect = data;
        break;
    case 0x1C: /* TEXTURE_BORDER_COLOR */
        tex->border_color = data;
        break;
    default:
        return -1;
    }

    tex->dirty = 1;
    state->texture_dirty = 1;
    return 0;
}

/* Vertex texture unit block: 0x0900 + unit*0x20, eight words. Same order as a
 * fragment unit's except at +0x10, which is CONTROL3 (the row pitch) rather
 * than CONTROL1 (the component crossbar) -- a vertex unit has no crossbar. */
static int process_vertex_texture_method(rsx_state* state, u32 method, u32 data)
{
    u32 base = method - NV4097_SET_VERTEX_TEXTURE_OFFSET;
    u32 unit = base / 0x20;
    u32 reg  = base % 0x20;

    if (unit >= RSX_MAX_VERTEX_TEXTURES)
        return -1;

    rsx_texture_state* tex = &state->vertex_textures[unit];

    switch (reg) {
    case 0x00: tex->offset       = data & 0x7FFFFFFFu; break;   /* 31-bit offset */
    case 0x04: tex->format       = data; break;
    case 0x08: tex->address      = data; break;
    case 0x0C: tex->control0     = data; break;
    case 0x10: tex->control3     = data; break;   /* CONTROL1's slot */
    case 0x14: tex->filter       = data; break;
    case 0x18: tex->image_rect   = data; break;
    case 0x1C: tex->border_color = data; break;
    default:
        return -1;
    }

    tex->dirty = 1;
    state->texture_dirty = 1;
    return 0;
}

/* SET_TEXTURE_CONTROL3: 0x1840 + unit*4, one word per unit rather than a slot
 * in the 0x20-byte unit block. */
static int process_texture_control3(rsx_state* state, u32 method, u32 data)
{
    u32 unit = (method - NV4097_SET_TEXTURE_CONTROL3) / 4;
    if (unit >= RSX_MAX_TEXTURES)
        return -1;
    state->textures[unit].control3 = data;
    state->textures[unit].dirty = 1;
    state->texture_dirty = 1;
    return 0;
}

/* ---------------------------------------------------------------------------
 * Vertex attribute method processing
 *
 * FORMAT registers: 0x1740 + attrib*4  (16 attributes)
 * OFFSET registers: 0x1680 + attrib*4  (16 attributes)
 * -----------------------------------------------------------------------*/

static int process_vertex_attrib_method(rsx_state* state, u32 method, u32 data)
{
    if (method >= NV4097_SET_VERTEX_DATA_ARRAY_FORMAT &&
        method < NV4097_SET_VERTEX_DATA_ARRAY_FORMAT + RSX_MAX_VERTEX_ATTRIBS * 4) {
        u32 index = (method - NV4097_SET_VERTEX_DATA_ARRAY_FORMAT) / 4;
        rsx_vertex_attrib* attr = &state->vertex_attribs[index];

        /*
         * Format register layout:
         *   [3:0]   type   (float, half, ubyte, short, etc.)
         *   [7:4]   size   (number of components: 1-4)
         *   [15:8]  stride (bytes between consecutive elements)
         *   [16]    enable
         */
        attr->type      = data & 0xF;
        attr->size      = (data >> 4) & 0xF;
        attr->stride    = (data >> 8) & 0xFF;
        attr->frequency = (data >> 16) & 0xFFFF;   /* instancing divisor */
        /* SIZE (the component count) is what enables the attribute: NV4097 uses
         * size == 0 to mean "this array is off". Keying off `type` instead marked
         * every unused slot enabled-with-zero-components, because PSGL writes a
         * bare type (e.g. 0x00000002 = float32, size 0, stride 0) into the slots
         * it is NOT using -- so the input layout was built from 16 attributes of
         * which most were degenerate, and the draws rasterized nothing. */
        attr->enabled   = (attr->size != 0);
        attr->format    = data;
        state->vertex_dirty = 1;
        return 0;
    }

    if (method >= NV4097_SET_VERTEX_DATA_ARRAY_OFFSET &&
        method < NV4097_SET_VERTEX_DATA_ARRAY_OFFSET + RSX_MAX_VERTEX_ATTRIBS * 4) {
        u32 index = (method - NV4097_SET_VERTEX_DATA_ARRAY_OFFSET) / 4;
        state->vertex_attribs[index].offset = data;
        state->vertex_dirty = 1;
        return 0;
    }

    return -1;
}

/* ---------------------------------------------------------------------------
 * Main method dispatch
 * -----------------------------------------------------------------------*/

/* NV4097_SET_TRANSFORM_PROGRAM[i]: one microcode word at the write cursor. */
static inline void rsx_vp_ucode_word(rsx_state* state, u32 data)
{
    u32 w = state->vp_ucode_write;
    if (w + 4 <= sizeof(state->vp_ucode)) {
        /* data is host-endian already; store as little-endian bytes. */
        /* Titles upload a draw's program before every draw, mostly the
         * one already there. Only a changed word changes the program
         * (vp_dirty lets the backend skip looking it up again). */
        const u8 b[4] = { (u8)data, (u8)(data >> 8), (u8)(data >> 16), (u8)(data >> 24) };
        if (memcmp(&state->vp_ucode[w], b, 4) != 0) {
            memcpy(&state->vp_ucode[w], b, 4);
            state->vp_dirty = 1;
        }
        state->vp_ucode_write = w + 4;
        if (w + 4 > state->vp_ucode_bytes) { state->vp_ucode_bytes = w + 4; state->vp_dirty = 1; }
    }
}

/* NV4097_SET_TRANSFORM_CONSTANT[reg_offset]: one lane of a vertex constant. */
static inline void rsx_vp_const_word(rsx_state* state, u32 reg_offset, u32 data)
{
    u32 slot = state->transform_constant_load + (reg_offset >> 2);
    u32 lane = reg_offset & 3;
    if (slot < RSX_MAX_VERTEX_CONSTANTS) {
        float f;
        memcpy(&f, &data, 4);
        { static int _en=-1; if(_en<0){const char*e=getenv("TCONST_DBG");_en=e?1:0;}
          static int _n=0;
          static int _max=-1; if(_max<0){const char*m=getenv("TCONST_MAX");_max=m?atoi(m):64;}
          int _hit = _en && (getenv("TCONST_ALL") ? (_n<_max) : (slot>=12 && slot<=30 && _n<400));
          if(_hit){ _n++; fprintf(stderr,"[TCONST] load=%u slot=%u lane=%u = %.4f\n", state->transform_constant_load, slot, lane, f); } }
        state->vertex_constants[slot][lane] = f;
        { static int _sq=0, _e=-1; if (_e < 0) _e = getenv("SEQ_DBG") ? 1 : 0; if (_e && slot==256 && lane==0 && PS3_LOG_FIRST(_sq, 500))
            fprintf(stderr, "[SEQ] upload c256.x=%.4f (load=%u)\n", f, state->transform_constant_load); }
        if (!state->vertex_constants_dirty) {
            state->vertex_constants_lo = slot;
            state->vertex_constants_hi = slot;
            state->vertex_constants_dirty = 1;
        } else {
            if (slot < state->vertex_constants_lo) state->vertex_constants_lo = slot;
            if (slot > state->vertex_constants_hi) state->vertex_constants_hi = slot;
        }
    }
}

/* An incrementing run of `count` data words from guest memory (big-endian,
 * `src` at the first) for methods `method`, `method` + 4, ... Vertex-program
 * microcode and constants are most of a frame's words, and every one of them
 * was a call through the FIFO walker and another into rsx_process_method:
 * God of War HD re-uploads each draw's program and constants, about five
 * million microcode words a second. Runs that stay inside the microcode or
 * the constant window (a constant run may open with the load slot) are
 * handled here in one call. Returns 0, having done nothing, for any other run
 * and while RSX_TRACE is on. */
int rsx_process_vp_run(rsx_state* state, u32 method, const u8* src, u32 count)
{
    static int tr = -1;
    if (tr < 0) tr = getenv("RSX_TRACE") ? 1 : 0;
    if (tr || !count) return 0;
    const u32 end = method + count * 4;
    if (method >= NV4097_SET_TRANSFORM_PROGRAM && end <= NV4097_SET_TRANSFORM_PROGRAM + 32 * 4) {
        for (u32 i = 0; i < count; i++) {
            u32 v; memcpy(&v, src + i * 4, 4);
            rsx_vp_ucode_word(state, __builtin_bswap32(v));
        }
        return 1;
    }
    if (method >= NV4097_SET_TRANSFORM_CONSTANT_LOAD &&
        end <= NV4097_SET_TRANSFORM_CONSTANT + NV4097_SET_TRANSFORM_CONSTANT_DWORDS * 4) {
        u32 i = 0;
        if (method == NV4097_SET_TRANSFORM_CONSTANT_LOAD) {
            u32 v; memcpy(&v, src, 4);
            rsx_process_method(state, method, __builtin_bswap32(v));   /* the load slot */
            i = 1;
        } else if (method < NV4097_SET_TRANSFORM_CONSTANT) {
            return 0;
        }
        for (; i < count; i++) {
            u32 v; memcpy(&v, src + i * 4, 4);
            rsx_vp_const_word(state, (method + i * 4 - NV4097_SET_TRANSFORM_CONSTANT) / 4, __builtin_bswap32(v));
        }
        return 1;
    }
    return 0;
}

/* Crash breadcrumb (T-13): the last 512 RSX methods, read by the crash handler. */
unsigned g_sf_rsx_ring_m[512], g_sf_rsx_ring_d[512];
volatile unsigned g_sf_rsx_ring_pos = 0;
#include "rsx_census_hook.inc"   /* RSX_CENSUS (log-only) */
/* [sf-srgb1798] NV4097_SET_SHADER_PACKER (0x1FEC): framebuffer sRGB output enable.
 * Kept outside rsx_state so the struct layout the prebuilt runtime lib sees is unchanged. */
volatile unsigned g_sf_shader_packer = 0;
/* [sf-poly1800] polygon offset (0x0A68 POLYGON_OFFSET_FILL_ENABLE, 0x0A78 SCALE_FACTOR, 0x0A7C BIAS),
 * kept outside rsx_state like the packer. The legacy path dropped them, so the shadow pass ran
 * with no depth bias. */
volatile unsigned g_sf_poly_fill = 0, g_sf_poly_factor = 0, g_sf_poly_units = 0;
/* [sf-1803] more registers the legacy path dropped, kept outside rsx_state like the packer:
 *   0x0B40..0x0B64 SET_TEX_COORD_CONTROL[0..9] (bit0 = coordinate is 2D, bit4 = centroid),
 *   0x1D88 SET_SHADER_WINDOW (height [11:0], origin [15:12] 0 top / 1 bottom, pixel centre [19:16]),
 *   0x02B8 SET_WINDOW_OFFSET (x [15:0], y [31:16]),
 *   0x1710/0x1714 INVALIDATE_VERTEX_CACHE_FILE / INVALIDATE_VERTEX_FILE (a generation counter). */
volatile unsigned g_sf_texcc[10] = {0};
volatile unsigned g_sf_shader_window = 0;
volatile unsigned g_sf_window_offset = 0;
volatile unsigned g_sf_vtx_inval = 0;
/* [sf-1805] registers the legacy path dropped, kept outside rsx_state like the packer (PSL1GHT nv40.h names):
 *   0x0100 NV40TCL_NOP (the hardware does nothing; counted),
 *   0x0194/0x018C/0x01B4/0x01B8 DMA_COLOR0..3, 0x0198 DMA_ZETA: surface location, CELL_GCM_CONTEXT_DMA_MEMORY_FRAME_BUFFER
 *     0xFEED0000 = local, 0xFEED0001 = HOST_BUFFER (main memory by IO offset),
 *   0x0368 SHADE_MODEL (0x1D00 flat, 0x1D01 smooth), 0x036C BLEND_ENABLE_MRT (bit1..3 = colour target B..D),
 *   0x1828/0x182C POLYGON_MODE_FRONT/BACK (0x1B00 point, 0x1B01 line, 0x1B02 fill). */
volatile unsigned g_sf1805_ctxdma[5] = {0xFEED0000u, 0xFEED0000u, 0xFEED0000u, 0xFEED0000u, 0xFEED0000u};   /* A B C D ZETA */
volatile unsigned g_sf1805_shade = 0x1D01u, g_sf1805_blend_mrt = 0, g_sf1805_poly_mode[2] = {0x1B02u, 0x1B02u};
volatile unsigned g_sf1805_nop_n = 0;
/* [sf-1806] NV4097 methods 1805 still dropped (method names: psdevwiki RSXFIFOCommands):
 *   0x1D84 SET_ZCULL_EN          nonzero = Zcull/Scull on. Zcull is a conservative early depth/stencil reject:
 *                                the frame is identical with it on or off, only speed changes. D3D12 depth
 *                                testing is exact per sample, so the recorded state is the complete behaviour;
 *                                the only other observable is a ZCULL_STATS report, which this title never asks for.
 *   0x1EA8 SET_ZCULL_CONTROL1    Zcull configuration (same picture-neutral reasoning; value kept, not decoded).
 *   0x1EE0 SET_POINT_SIZE        float pixel size of POINTS when PARAMS_ENABLE is 0.
 *   0x1EE4 SET_POINT_PARAMS_ENABLE  0 = size comes from SET_POINT_SIZE.
 *   0x1EE8 SET_POINT_SPRITE_CONTROL bit0 enable, bits1-2 R mode, bits8-15 texcoord replace (Mesa nv30-40_3d.xml.h, MIT).
 * The backend checks the point state at every POINTS draw (D3D12 rasterises 1-pixel points without sprite
 * coordinates, which is exactly size 1.0 / sprite off / params off) and logs any other combination loudly.
 * 0x1EF8 SET_TRANSFORM_TIMEOUT is NOT handled: its field layout is not documented in any source we may use,
 * so it cannot be mapped onto the decompiled vertex program's loop bound faithfully. */
#define NV4097_SET_ZCULL_EN               0x00001D84
#define NV4097_SET_ZCULL_CONTROL1         0x00001EA8
#define NV4097_SET_POINT_SIZE             0x00001EE0
#define NV4097_SET_POINT_PARAMS_ENABLE    0x00001EE4
#define NV4097_SET_POINT_SPRITE_CONTROL   0x00001EE8
#define NV4097_SET_TRANSFORM_TIMEOUT      0x00001EF8
volatile unsigned g_sf1806_zcull_en = 0, g_sf1806_zcull_ctl1 = 0, g_sf1806_zcull_toggles = 0;
volatile unsigned g_sf1806_point_size = 0x3F800000u, g_sf1806_point_params = 0, g_sf1806_point_sprite = 0;
static int sf1806_on(int k)
{
    static const char* nm[5] = {"RSX1806_ZCULL_EN_OFF", "RSX1806_ZCULL_CONTROL1_OFF", "RSX1806_POINT_SIZE_OFF",
                                "RSX1806_POINT_PARAMS_OFF", "RSX1806_POINT_SPRITE_OFF"};
    static int v[5] = {-1, -1, -1, -1, -1};
    if (v[k] < 0) { const char* e = getenv(nm[k]); v[k] = !(e && *e && *e != '0');
        fprintf(stderr, "[sf-1806] %s -> %s%c", nm[k], v[k] ? "ON (1806)" : "OFF (1805 behaviour: method dropped)", 10); }
    return v[k];
}
static void sf1806_note(u32 method, u32 old, u32 data)
{
    static int n = 0;
    if (old != data && n < 32) { n++; fprintf(stderr, "[sf-1806] m=0x%04X 0x%08X -> 0x%08X%c", method, old, data, 10); }
}
static void sf1805_note(u32 method, u32 old, u32 data)
{
    static int n = 0;
    if (old != data && n < 48) { n++; fprintf(stderr, "[sf-1805] m=0x%04X 0x%08X -> 0x%08X%c", method, old, data, 10); }
}
/* [saud-immdraw] collector begin
 * Immediate-mode vertex data (T-115). SET_VERTEX_DATA*_M writes set the constant attribute register; inside
 * BEGIN/END every completed element is also appended to that attribute's stream. At BEGIN_END(0), if the
 * BEGIN/END held no DRAW_ARRAYS / DRAW_INDEX_ARRAY, vertex k of the draw takes the k-th element of each streamed
 * attribute (an attribute with fewer elements, or none, reads its register value) and the vertex count is the
 * longest stream. SAUD_IMM_DRAW_OFF=1 = old behaviour (2F/3F/1F/4UB ignored, nothing drawn at END). */
#define SAUD_IMM_MAXV  4096u
#define SAUD_IMM_ATTRS 16u
typedef void (*saud_imm_draw_fn)(void* userdata, u32 prim, const float* verts, u32 nverts);
saud_imm_draw_fn g_saud_imm_draw = 0;                    /* set by the backend; verts = [nverts][16][4] floats */
static float s_imm_v[SAUD_IMM_MAXV][SAUD_IMM_ATTRS][4];
static u32 s_imm_n[SAUD_IMM_ATTRS];
static u32 s_imm_mask, s_imm_array_draw;
static unsigned long long s_imm_overflow, s_imm_draws, s_imm_verts, s_imm_skipped;

static int saud_immdraw_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_IMM_DRAW_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-immdraw] immediate-mode vertex data (SET_VERTEX_DATA*_M inside BEGIN/END) %s%c",
                v ? "ON" : "OFF (SAUD_IMM_DRAW_OFF=1)", 10);
    }
    return v;
}

static void saud_imm_begin(void)
{
    memset(s_imm_n, 0, sizeof s_imm_n);
    s_imm_mask = 0;
    s_imm_array_draw = 0;
}

static void saud_imm_push(u32 attr, const float v[4])
{
    if (attr >= SAUD_IMM_ATTRS) return;
    const u32 k = s_imm_n[attr];
    if (k >= SAUD_IMM_MAXV) { s_imm_overflow++; return; }
    memcpy(s_imm_v[k][attr], v, 4 * sizeof(float));
    s_imm_n[attr] = k + 1;
    s_imm_mask |= 1u << attr;
}

/* Vertex count of the immediate draw; fills the elements an attribute did not stream with its register value. */
static u32 saud_imm_finish(float (*regs)[4])
{
    u32 n = 0;
    for (u32 a = 0; a < SAUD_IMM_ATTRS; a++) if (s_imm_n[a] > n) n = s_imm_n[a];
    for (u32 a = 0; a < SAUD_IMM_ATTRS && n; a++)
        for (u32 k = s_imm_n[a]; k < n; k++) memcpy(s_imm_v[k][a], regs[a], 4 * sizeof(float));
    return n;
}

/* Decode one vertex data method into the register file. Returns -1 when the method is not a vertex data method,
 * 1 when it completed an element of attribute *attr (push it when inside BEGIN/END), 0 otherwise. */
static int saud_imm_decode(u32 method, u32 data, float (*regs)[4], u32* attr)
{
    float f; memcpy(&f, &data, 4);
    if (method >= 0x1880u && method < 0x1900u) {            /* SET_VERTEX_DATA2F_M: 16 x (x, y) */
        const u32 a = (method - 0x1880u) >> 3, lane = (method >> 2) & 1u;
        regs[a][lane] = f;
        if (lane == 1) { regs[a][2] = 0.0f; regs[a][3] = 1.0f; *attr = a; return 1; }
        return 0;
    }
    if (method >= 0x1500u && method < 0x1600u) {            /* SET_VERTEX_DATA3F_M: 16 x (x, y, z, pad) */
        const u32 a = (method - 0x1500u) >> 4, lane = (method >> 2) & 3u;
        if (lane == 3) return 0;
        regs[a][lane] = f;
        if (lane == 2) { regs[a][3] = 1.0f; *attr = a; return 1; }
        return 0;
    }
    if (method >= 0x1C00u && method < 0x1D00u) {            /* SET_VERTEX_DATA4F_M: 16 x (x, y, z, w) */
        const u32 a = (method - 0x1C00u) >> 4, lane = (method >> 2) & 3u;
        regs[a][lane] = f;
        if (lane == 3) { *attr = a; return 1; }
        return 0;
    }
    if (method >= 0x1E40u && method < 0x1E80u) {            /* SET_VERTEX_DATA1F_M: 16 x (x) */
        const u32 a = (method - 0x1E40u) >> 2;
        regs[a][0] = f; regs[a][1] = 0.0f; regs[a][2] = 0.0f; regs[a][3] = 1.0f;
        *attr = a; return 1;
    }
    if (method >= 0x1940u && method < 0x1980u) {            /* SET_VERTEX_DATA4UB_M: x in bits 0-7, normalized */
        const u32 a = (method - 0x1940u) >> 2;
        for (u32 c = 0; c < 4; c++) regs[a][c] = (float)((data >> (8u * c)) & 0xFFu) / 255.0f;
        *attr = a; return 1;
    }
    return -1;
}
/* [saud-immdraw] collector end */

static void saud_imm_end(rsx_state* state)
{
    if (!state->in_begin_end || !s_imm_mask) return;
    if (s_imm_array_draw) { s_imm_skipped++; return; }      /* an array draw owns this BEGIN/END */
    const u32 n = saud_imm_finish(state->vertex_data4f);
    if (!n) return;
    s_imm_draws++; s_imm_verts += n;
    { static int _n = 0;
      if (_n < 24) { _n++;
          fprintf(stderr, "[saud-immdraw] draw #%llu prim=%u n=%u mask=0x%X surf0=0x%X fp=0x%X%c",
                  s_imm_draws, state->primitive_type, n, s_imm_mask, state->surface_color_offset[0],
                  state->shader_program, 10);
          for (u32 k = 0; k < n && k < 4; k++)
              fprintf(stderr, "[saud-immdraw]   v%u a0=(%g,%g,%g,%g) a1=(%g,%g,%g,%g) a2=(%g,%g,%g,%g)%c", k,
                      (double)s_imm_v[k][0][0], (double)s_imm_v[k][0][1], (double)s_imm_v[k][0][2], (double)s_imm_v[k][0][3],
                      (double)s_imm_v[k][1][0], (double)s_imm_v[k][1][1], (double)s_imm_v[k][1][2], (double)s_imm_v[k][1][3],
                      (double)s_imm_v[k][2][0], (double)s_imm_v[k][2][1], (double)s_imm_v[k][2][2], (double)s_imm_v[k][2][3], 10); } }
    if ((s_imm_draws % 20000ull) == 0)
        fprintf(stderr, "[saud-immdraw] totals: draws=%llu verts=%llu skipped(array draw)=%llu overflow=%llu hook=%d%c",
                s_imm_draws, s_imm_verts, s_imm_skipped, s_imm_overflow, g_saud_imm_draw ? 1 : 0, 10);
    if (g_saud_imm_draw && s_backend)
        g_saud_imm_draw(s_backend->userdata, state->primitive_type, &s_imm_v[0][0][0], n);
}

int rsx_process_method(rsx_state* state, u32 method, u32 data)
{
    { unsigned _p = g_sf_rsx_ring_pos++ & 511u; g_sf_rsx_ring_m[_p] = method; g_sf_rsx_ring_d[_p] = data; }
    if (s_rsxc_mode) rsx_census_method(method, data);   /* RSX_CENSUS (log-only) */
    if (saud_immdraw_on()) {   /* [saud-immdraw] immediate-mode vertex data; 4F_M continues to its handler below */
        u32 _ia = 0;
        const int _ir = saud_imm_decode(method, data, state->vertex_data4f, &_ia);
        if (_ir == 1 && state->in_begin_end) saud_imm_push(_ia, state->vertex_data4f[_ia]);
        if (_ir >= 0 && !(method >= 0x1C00u && method < 0x1D00u)) return 0;
    }
    if (method == 0x1FEC) {   /* [sf-srgb1798] SET_SHADER_PACKER */
        { static int _n = 0; static unsigned _last = 0xFFFFFFFFu;
          if (data != _last && _n < 32) { _n++; _last = data;
              fprintf(stderr, "[sf-srgb1798] SHADER_PACKER = 0x%08X%c", data, 10); } }
        g_sf_shader_packer = data;
        return 0;
    }
    if (method == 0x0A68 || method == 0x0A78 || method == 0x0A7C) {   /* [sf-poly1800] */
        volatile unsigned* r = method == 0x0A68 ? &g_sf_poly_fill : method == 0x0A78 ? &g_sf_poly_factor : &g_sf_poly_units;
        { static int _n = 0;
          if (*r != data && _n < 24) { _n++; float f; memcpy(&f, &data, 4);
              fprintf(stderr, "[sf-poly1800] m=0x%04X = 0x%08X (%g)%c", method, data, (double)f, 10); } }
        *r = data;
    }
    /* [sf-1805] */
    if (method == 0x0100) { g_sf1805_nop_n++; }
    else if (method == 0x0194 || method == 0x018C || method == 0x01B4 || method == 0x01B8 || method == 0x0198) {
        const int k = method == 0x0194 ? 0 : method == 0x018C ? 1 : method == 0x01B4 ? 2 : method == 0x01B8 ? 3 : 4;
        sf1805_note(method, g_sf1805_ctxdma[k], data);
        if (g_sf1805_ctxdma[k] != data) state->surface_dirty = 1;
        g_sf1805_ctxdma[k] = data;
    }
    else if (method == 0x0368) { sf1805_note(method, g_sf1805_shade, data); g_sf1805_shade = data; }
    else if (method == 0x036C) { sf1805_note(method, g_sf1805_blend_mrt, data); g_sf1805_blend_mrt = data; state->blend_dirty = 1; }
    else if (method == 0x1828 || method == 0x182C) {
        const int k = method == 0x182C;
        sf1805_note(method, g_sf1805_poly_mode[k], data); g_sf1805_poly_mode[k] = data;
    }
    /* [sf-1806] */
    if (method == NV4097_SET_ZCULL_EN) {
        if (sf1806_on(0)) { if ((g_sf1806_zcull_en != 0) != (data != 0)) g_sf1806_zcull_toggles++; g_sf1806_zcull_en = data; }
    }
    else if (method == NV4097_SET_ZCULL_CONTROL1) {
        if (sf1806_on(1)) { sf1806_note(method, g_sf1806_zcull_ctl1, data); g_sf1806_zcull_ctl1 = data; }
    }
    else if (method == NV4097_SET_POINT_SIZE) {
        if (sf1806_on(2)) { sf1806_note(method, g_sf1806_point_size, data); g_sf1806_point_size = data; }
    }
    else if (method == NV4097_SET_POINT_PARAMS_ENABLE) {
        if (sf1806_on(3)) { sf1806_note(method, g_sf1806_point_params, data); g_sf1806_point_params = data; }
    }
    else if (method == NV4097_SET_POINT_SPRITE_CONTROL) {
        if (sf1806_on(4)) { sf1806_note(method, g_sf1806_point_sprite, data); g_sf1806_point_sprite = data; }
    }
    /* SF_METHLOG=1 (diagnostic): value changes of registers the legacy path
     * ignores today -- vertex base offset/index (0x1738/0x173C), ZMIN_MAX_CONTROL
     * (0x1D78) and fog mode/params (0x08CC/0x08D0/0x08D4). */
    { static int en = -1; if (en < 0) en = getenv("SF_METHLOG") ? 1 : 0;
      if (en && (method == 0x1738 || method == 0x173C || method == 0x1D78 || method == 0x08CC || method == 0x08D0 || method == 0x08D4)) {
          static u32 last[6] = {0xDEADBEEF,0xDEADBEEF,0xDEADBEEF,0xDEADBEEF,0xDEADBEEF,0xDEADBEEF}; static int n = 0;
          int k = method == 0x1738 ? 0 : method == 0x173C ? 1 : method == 0x1D78 ? 2 : method == 0x08CC ? 3 : method == 0x08D0 ? 4 : 5;
          if (last[k] != data && n < 400) { n++; last[k] = data;
              fprintf(stderr, "[METHLOG] m=0x%04X d=0x%08X (%g)%c", method, data, *(float*)&data, 10); } } }
    /* RSX_TRACE=<N>: trace the first N methods (bare "1" keeps the old 250).
     * The fixed 250 was spent entirely on boot-time setup, so the methods around
     * the first real draw -- exactly the ones worth seeing -- were never traced. */
    { static int _rt=-1; if(_rt<0){ const char* e=getenv("RSX_TRACE");
        _rt = e ? (atoi(e) > 1 ? atoi(e) : 250) : 0; }
      if(_rt){ static int _m=0; if(PS3_LOG_FIRST(_m, _rt)) fprintf(stderr,"[rsxm] method=0x%04X data=0x%08X\n", method, data); } }
    /* Vertex-program constants and microcode are most of a frame's method
     * stream (God of War HD: about 140k constant vec4s and 70k microcode
     * headers a second), and their handlers sat behind every check below.
     * None of those checks matches these methods, so they go first. */
    if (method == NV4097_SET_TRANSFORM_PROGRAM_LOAD) {
        /* Vertex program load slot — instruction index (each = 16 bytes).
         * Following NV4097_SET_TRANSFORM_PROGRAM words fill from here. */
        state->transform_program_load = data;
        state->vp_ucode_write = data * 16;
        state->shader_dirty = 1;
        return 0;
    }
    /* NV4097_SET_TRANSFORM_PROGRAM[0..31] — a run of 32-bit vertex-program
     * microcode words appended at the current write cursor. Capture them so the
     * backend can decompile the real VP (4 words = one NV40 instruction). */
    if (method >= NV4097_SET_TRANSFORM_PROGRAM &&
        method <  NV4097_SET_TRANSFORM_PROGRAM + 32 * 4) {
        rsx_vp_ucode_word(state, data);
        return 0;
    }
    if (method == NV4097_SET_TRANSFORM_CONSTANT_LOAD) {
        { static int _n=0, _e=-1; if (_e < 0) _e = getenv("LOAD_DBG") ? 1 : 0; if (_e && PS3_LOG_FIRST(_n, 200))
            fprintf(stderr, "[LOAD] transform_constant_load = %u\n", data); }
        state->transform_constant_load = data;
        return 0;
    }
    /* NV4097_SET_TRANSFORM_CONSTANT[0..31] — up to 32 dwords (8 vec4s) per
     * command, 0x1F00..0x1F7C. Each register slot writes to a lane of one
     * vertex constant vec4: vec_index = LOAD + (reg_offset/4), lane = reg_offset%4.
     * The data arrives as a host-endian u32; reinterpret the bits as float
     * because the game's intent is "these 32 bits are a float". The hardware
     * does NOT auto-advance LOAD between commands — games re-issue
     * SET_TRANSFORM_CONSTANT_LOAD before each block. */
    if (method >= NV4097_SET_TRANSFORM_CONSTANT &&
        method <  NV4097_SET_TRANSFORM_CONSTANT + NV4097_SET_TRANSFORM_CONSTANT_DWORDS * 4) {
        rsx_vp_const_word(state, (method - NV4097_SET_TRANSFORM_CONSTANT) / 4, data);
        return 0;
    }
    /* Back-end write label / semaphore (cellGcmSetWriteBackEndLabel): the RSX
     * writes a value to a report/label the CPU polls for CPU<->RSX sync (double
     * buffering). Real hardware DOES this; without it the game's frame-fence
     * loop (func_0006E6E0 polling label 0x41 @ 0x03000410) spins forever and
     * never reaches render. NV4097_SET_SEMAPHORE_OFFSET(0x1D6C)=offset (index*0x10
     * into the GCM label window @0x03000000); NV4097_BACK_END_WRITE_SEMAPHORE_
     * RELEASE(0x1D70)=value. Also NV406E semaphore release (0x0010 offset/0x0014
     * value) for the sub-channel path. */
    /* NV4097_SET_FREQUENCY_DIVIDER_OPERATION: per-attribute modulo/divide mask
     * for the frequency divisor (instancing). Captured for read_vp_vertex. */
    if (method == 0x00001FC0) { state->frequency_divider_op = data; return 0; }

    /* NV4097_SET_CONTEXT_DMA_SEMAPHORE (0x01A4) picks where the semaphore
     * offset points. CELL_GCM_CONTEXT_DMA_MEMORY_HOST_BUFFER (0xFEED0001) is
     * main memory by IO offset: Edge-style SPU geometry jobs release ring
     * segments that way, and their producer polls that very word -- written
     * into the label window instead, the read index never moved and every
     * job spun until the DMA repeat limiter killed it. */
    /* NV4097_SET_CONTEXT_DMA_NOTIFIES (0x0180) / NV4097_NOTIFY (0x0104): write
     * {timestamp, 0} to notify slot (ctx & 7) ^ 7 in IO page 0xF1, for the
     * CELL_GCM_CONTEXT_DMA_NOTIFY_MAIN_n objects (cellGcmGetNotifyDataAddress). */
    { static u32 s_notify_ctx = 0;
      if (method == 0x0180) s_notify_ctx = data;
      if (method == 0x0104) {
          if ((s_notify_ctx & ~7u) == (0x6660420Fu & ~7u)) {
              extern void vm_write32(uint32_t a, uint32_t v);
              extern u32 gcm_io_offset_to_ea(u32 io);
              extern unsigned long long ps3_ms_now(void);
              u32 ea = gcm_io_offset_to_ea(0x0F100000u + ((s_notify_ctx & 7u) ^ 7u) * 0x40u);
              { static int n = 0; if (n++ < 4)   /* TEMP */
                  fprintf(stderr, "[RSX] NOTIFY slot %u -> ea 0x%08X\n", (s_notify_ctx & 7u) ^ 7u, ea); }
              if (ea) {
                  unsigned long long ts = ps3_ms_now() * 1000000ull;
                  vm_write32(ea, (u32)(ts >> 32)); vm_write32(ea + 4, (u32)ts);
                  vm_write32(ea + 8, 0); vm_write32(ea + 12, 0);
              }
          }
          return 0;
      } }
    { static u32 s_sem_off = 0, s_sem_ctx = 0;
      if (method == 0x01A4) {
          if (data != s_sem_ctx) { static int _l = 0; if (_l++ < 8)
              fprintf(stderr, "[RSX] semaphore context dma = 0x%08X\n", data); }
          s_sem_ctx = data;
      }
      if (method == 0x1D6C) { s_sem_off = data; return 0; }
      if ((method == 0x1D70 || method == 0x1D74) && s_sem_ctx == 0xFEED0001u) {
        extern void vm_write32(uint32_t a, uint32_t v);
        extern u32 gcm_io_offset_to_ea(u32 io);
        u32 ea = gcm_io_offset_to_ea(s_sem_off);
        u32 val = method == 0x1D74 ? data
                : (data & 0xff00ff00u) | ((data >> 16) & 0xffu) | ((data & 0xffu) << 16);
        if (ea) {
            vm_write32(ea, val);
            if (g_rsx_main_release_hook && rsx_release_line_wake())
                g_rsx_main_release_hook(ea & ~127u);
        }
        return 0;
      }
      if (method == 0x1D70) {
        extern void vm_write32(uint32_t a, uint32_t v);
        /* The RSX back-end semaphore write swaps bytes 0<->2 of the value (hw
         * quirk); libgcm's cellGcmSetWriteBackEndLabel PRE-swaps to compensate
         * (SDK gcm_implementation_sub.h: "// swap byte 0 and 2"). Writing the
         * FIFO value verbatim left the label byte-swapped, so gcmutil's
         * cellGcmUtilFinish poll (label 255 == sLabelVal, starts at 1) compared
         * 0x00010000 != 1 and spun forever (gcm/cube sample hang after init).
         * Apply the same swap the hardware does so the pre-swap cancels out. */
        u32 val = (data & 0xff00ff00u) | ((data >> 16) & 0xffu) | ((data & 0xffu) << 16);
        vm_write32(VM_HLE_INJECT_BASE + (s_sem_off & 0x00FFFFFFu), val);
        { static u32 seen[64]; static int ns = 0; int k = 0;   /* TEMP: distinct release offsets */
          for (; k < ns; k++) if (seen[k] == s_sem_off) break;
          if (k == ns && ns < 64) { seen[ns++] = s_sem_off;
              fprintf(stderr, "[RSX] first back-end release @off 0x%X val 0x%08X\n", s_sem_off, val); } }
        { static int _l=0; if(PS3_LOG_FIRST(_l, 8)) fprintf(stderr,"[RSX] label write @0x%08X = 0x%08X (sync fence, raw 0x%08X)\n", VM_HLE_INJECT_BASE+(s_sem_off&0xFFFFFF), val, data); }
        return 0;
      }
      if (method == 0x1D74) {
        extern void vm_write32(uint32_t a, uint32_t v);
        vm_write32(VM_HLE_INJECT_BASE + (s_sem_off & 0x00FFFFFFu), data);
        return 0;
      } }
    if ((method >= 0x200 && method <= 0x23C) ||
        (method >= 0x280 && method <= 0x28C))
        return process_surface_method(state, method, data);

    /* Texture methods: 0x1A00..0x1A00 + 16*0x20 - 1 */
    if (method >= 0x1A00 && method < 0x1A00 + RSX_MAX_TEXTURES * 0x20)
        return process_texture_method(state, method, data);

    /* Texture CONTROL3: 0x1840..0x187C */
    if (method >= NV4097_SET_TEXTURE_CONTROL3 &&
        method < NV4097_SET_TEXTURE_CONTROL3 + RSX_MAX_TEXTURES * 4)
        return process_texture_control3(state, method, data);

    /* Vertex texture units: 0x0900..0x097C */
    if (method >= NV4097_SET_VERTEX_TEXTURE_OFFSET &&
        method < NV4097_SET_VERTEX_TEXTURE_OFFSET + RSX_MAX_VERTEX_TEXTURES * 0x20)
        return process_vertex_texture_method(state, method, data);

    /* Vertex attribute FORMAT: 0x1740..0x177C */
    if (method >= 0x1740 && method < 0x1740 + RSX_MAX_VERTEX_ATTRIBS * 4)
        return process_vertex_attrib_method(state, method, data);

    /* Vertex attribute OFFSET: 0x1680..0x16BC */
    if (method >= 0x1680 && method < 0x1680 + RSX_MAX_VERTEX_ATTRIBS * 4)
        return process_vertex_attrib_method(state, method, data);

    /* Viewport */
    /* Viewport transform: window = ndc*scale + offset. The z lane is the
     * GL->[0,1] depth remap (offset.z=0.5/scale.z=0.5); without honoring it,
     * GL-convention projections (SDK gcm samples) get their near-camera
     * geometry clipped by D3D's 0<=z<=w rule (gcm/cube: missing polygons). */
    if (method >= 0x0A20 && method < 0x0A30) {
        u32 f = data; float v; memcpy(&v, &f, 4);
        state->viewport_offset[(method - 0x0A20) >> 2] = v;
        return 0;
    }
    if (method >= 0x0A30 && method < 0x0A40) {
        u32 f = data; float v; memcpy(&v, &f, 4);
        state->viewport_scale[(method - 0x0A30) >> 2] = v;
        return 0;
    }

    if (method == NV4097_SET_VIEWPORT_HORIZONTAL) {
        state->viewport_x = data & 0xFFFF;
        state->viewport_w = (data >> 16) & 0xFFFF;
        state->viewport_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_VIEWPORT_VERTICAL) {
        state->viewport_y = data & 0xFFFF;
        state->viewport_h = (data >> 16) & 0xFFFF;
        state->viewport_dirty = 1;
        return 0;
    }

    /* Color mask */
    if (method == 0x0370u) {   /* NV4097_SET_COLOR_MASK_MRT */
        state->color_mask_mrt = data;
        state->color_mask_mrt_set = 1;
        state->color_mask_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_COLOR_MASK) {
        state->color_mask = data;
        state->color_mask_dirty = 1;
        return 0;
    }

    /* Alpha test */
    if (method == NV4097_SET_ALPHA_TEST_ENABLE) {
        state->alpha_test_enable = data ? 1 : 0;
        state->alpha_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_ALPHA_FUNC) {
        state->alpha_func = data;
        state->alpha_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_ALPHA_REF) {
        state->alpha_ref = data;
        state->alpha_dirty = 1;
        return 0;
    }

    /* Clear */
    if (method == NV4097_SET_COLOR_CLEAR_VALUE) {
        state->color_clear_value = data;
        return 0;
    }
    if (method == NV4097_SET_ZSTENCIL_CLEAR_VALUE) {
        state->zstencil_clear_value = data;
        return 0;
    }
    if (method == NV4097_CLEAR_SURFACE) {
        { static int _c=0; int _first = PS3_LOG_FIRST(_c, 12); if (_first) fprintf(stderr, "[RSX] CLEAR_SURFACE mask=0x%X color=0x%08X\n", data, state->color_clear_value);
          /* Each distinct mask once more, however late: a depth-only clear
           * first shows up long after the boot screens used up the 12. */
          static u32 seen[16]; static int ns = 0; int k = 0;
          while (k < ns && seen[k] != data) k++;
          if (k == ns && ns < 16) { seen[ns++] = data;
              if (!_first) fprintf(stderr, "[RSX] CLEAR_SURFACE new mask=0x%X color=0x%08X\n",
                                   data, state->color_clear_value); } }
        if (s_backend && s_backend->clear) {
            /* Z16 surfaces (SET_SURFACE_FORMAT zeta field 1) clear from the low 16 bits;
             * Z24S8 (2) from the high 24 with stencil in the low 8. */
            const u32 zf = (state->surface_format >> 5) & 7u;
            float depth = (zf == 1u)
                ? (float)(state->zstencil_clear_value & 0xFFFFu) / (float)0xFFFF
                : (float)(state->zstencil_clear_value >> 8) / (float)0xFFFFFF;
            u8 stencil = (zf == 1u) ? 0 : (u8)(state->zstencil_clear_value & 0xFF);
            { static u32 _zs[16]; static int _zn = 0; int _zk = 0; const u32 _zv = state->zstencil_clear_value ^ (zf << 29) ^ state->surface_zeta_offset;
              while (_zk < _zn && _zs[_zk] != _zv) _zk++;
              if ((data & 3u) && _zk == _zn && _zn < 16 && (_zs[_zn++] = _zv, 1))
                fprintf(stderr, "[RSX] depth clear: zfmt=%u raw=0x%08X -> z=%f s=%u (surface fmt 0x%X zeta 0x%X)\n",
                        zf, state->zstencil_clear_value, depth, stencil, state->surface_format, state->surface_zeta_offset); }
            s_backend->clear(s_backend->userdata, data,
                           state->color_clear_value, depth, stencil);
        }
        return 0;
    }

    /* Blend */
    if (method == NV4097_SET_BLEND_ENABLE) {
        state->blend_enable = data ? 1 : 0;
        state->blend_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_BLEND_FUNC_SFACTOR) {
        state->blend_sfactor = data;
        state->blend_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_BLEND_FUNC_DFACTOR) {
        state->blend_dfactor = data;
        state->blend_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_BLEND_EQUATION) {
        state->blend_equation = data;
        state->blend_dirty = 1;
        return 0;
    }

    /* Depth */
    if (method == NV4097_SET_DEPTH_TEST_ENABLE) {
        state->depth_test_enable = data ? 1 : 0;
        state->depth_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_DEPTH_FUNC) {
        state->depth_func = data;
        state->depth_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_DEPTH_MASK) {
        state->depth_mask = data ? 1 : 0;
        state->depth_dirty = 1;
        return 0;
    }

    /* Stencil */
    if (method == NV4097_SET_STENCIL_TEST_ENABLE) {
        state->stencil_test_enable = data ? 1 : 0;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_FUNC) {
        state->stencil_func = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_FUNC_REF) {
        state->stencil_ref = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_FUNC_MASK) {
        state->stencil_mask = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_OP_FAIL) {
        state->stencil_op_fail = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_OP_ZFAIL) {
        state->stencil_op_zfail = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_OP_ZPASS) {
        state->stencil_op_zpass = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_STENCIL_MASK) {
        state->stencil_write_mask = data;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_TWO_SIDED_STENCIL_TEST_ENABLE) {
        state->two_sided_stencil = data ? 1 : 0;
        state->stencil_dirty = 1;
        return 0;
    }
    if (method >= NV4097_SET_BACK_STENCIL_MASK && method <= NV4097_SET_BACK_STENCIL_OP_ZPASS) {
        u32* const back[] = {
            &state->back_stencil_write_mask, &state->back_stencil_func,
            &state->back_stencil_ref, &state->back_stencil_mask,
            &state->back_stencil_op_fail, &state->back_stencil_op_zfail,
            &state->back_stencil_op_zpass,
        };
        *back[(method - NV4097_SET_BACK_STENCIL_MASK) / 4] = data;
        state->stencil_dirty = 1;
        return 0;
    }

    /* Culling */
    if (method == NV4097_SET_CULL_FACE_ENABLE) {
        state->cull_face_enable = data ? 1 : 0;
        return 0;
    }
    if (method == NV4097_SET_CULL_FACE) {
        state->cull_face = data;
        return 0;
    }
    if (method == NV4097_SET_FRONT_FACE) {
        state->front_face = data;
        return 0;
    }

    /* Shader programs */
    if (method == NV4097_SET_SHADER_PROGRAM) {
        /*
         * Fragment program address register:
         *   [1:0]  location (0 = local, 1 = main)
         *   [31:2] offset (4-byte aligned)
         */
        state->shader_program = data;
        state->fragment_program_addr = data & ~0x3u;
        state->shader_dirty = 1;
        return 0;
    }

    if (method == NV4097_SET_TRANSFORM_PROGRAM_START) {
        if (state->transform_program_start != data) state->vp_dirty = 1;
        state->transform_program_start = data;
        state->shader_dirty = 1;
        return 0;
    }

    if (method == NV4097_SET_VERTEX_ATTRIB_OUTPUT_MASK) {
        state->vertex_attrib_output_mask = data;
        return 0;
    }
    /* NV4097_SET_VERTEX_DATA4F_M (0x1C00): the constant/"current" value for each
     * vertex attribute, 16 attributes x 4 floats. The hardware feeds this to
     * every vertex when the attribute's ARRAY is disabled -- it is not zero.
     *
     * Rubber Ducky leaves attribute 3 (diffuse colour) disabled and sets it here
     * instead; its duck shader computes (lighting * col0) * texture + spec, so a
     * zero col0 multiplies the texture away and the ducks rendered as a dim grey
     * specular term only -- present in the framebuffer, invisible on screen.
     * SET_VERTEX_DATA2F/4UB/2S/4S are the other encodings of the same register
     * file; add them if a title needs them. */
    if (method >= 0x1C00u && method < 0x1C00u + RSX_MAX_VERTEX_ATTRIBS * 16u) {
        u32 idx  = (method - 0x1C00u) >> 4;         /* attribute */
        u32 lane = ((method - 0x1C00u) >> 2) & 3;   /* x/y/z/w   */
        float f; memcpy(&f, &data, 4);
        state->vertex_data4f[idx][lane] = f;
        { static int _d = -1; if (_d < 0) _d = getenv("VDATA_DBG") ? 1 : 0;
          static int _n = 0;
          if (_d && _n < 400) { _n++;
            fprintf(stderr, "[VDATA4F] attr=%u lane=%u = %.4f%c", idx, lane, f, 10); } }
        return 0;
    }


    /* Registers that sit right after the 32-dword constant window. Taken as
     * constants c(load+8..15) they overwrite whatever was uploaded there. */
    if (method == NV4097_SET_VERTEX_ATTRIB_INPUT_MASK) {
        state->vertex_attrib_input_mask = data;
        return 0;
    }
    if (method == NV4097_SET_TRANSFORM_BRANCH_BITS) {
        state->transform_branch_bits = data;
        return 0;
    }
    if (method == NV4097_INVALIDATE_L2) {
        /* Post-transform/L2 cache invalidate: the host keeps no such cache,
         * nothing to drop. */
        return 0;
    }


    /* Draw */
    if (method == NV4097_SET_BEGIN_END) {
        if (data != 0) {
            state->primitive_type = data;
            state->in_begin_end = 1;
            state->begin_epoch++;
            if (saud_immdraw_on()) saud_imm_begin();   /* [saud-immdraw] */

            /* Flush dirty state to backend before drawing */
            if (s_backend) {
                if (state->surface_dirty && s_backend->set_render_target)
                    s_backend->set_render_target(s_backend->userdata, state);
                if (state->viewport_dirty && s_backend->set_viewport)
                    s_backend->set_viewport(s_backend->userdata, state);
                if (state->blend_dirty && s_backend->set_blend)
                    s_backend->set_blend(s_backend->userdata, state);
                if ((state->depth_dirty || state->stencil_dirty) && s_backend->set_depth_stencil)
                    s_backend->set_depth_stencil(s_backend->userdata, state);
                if (state->color_mask_dirty && s_backend->set_color_mask)
                    s_backend->set_color_mask(s_backend->userdata, state);
                if (state->alpha_dirty && s_backend->set_alpha_test)
                    s_backend->set_alpha_test(s_backend->userdata, state);
                if (state->shader_dirty && s_backend->set_shader)
                    s_backend->set_shader(s_backend->userdata, state);
                if (state->vertex_dirty && s_backend->set_vertex_attribs)
                    s_backend->set_vertex_attribs(s_backend->userdata, state);

                /* Bind dirty textures */
                if (state->texture_dirty && s_backend->bind_texture) {
                    for (u32 i = 0; i < RSX_MAX_TEXTURES; i++) {
                        if (state->textures[i].dirty) {
                            s_backend->bind_texture(s_backend->userdata, i, &state->textures[i]);
                            state->textures[i].dirty = 0;
                        }
                    }
                }

                state->surface_dirty = 0;
                state->viewport_dirty = 0;
                state->blend_dirty = 0;
                state->depth_dirty = 0;
                state->stencil_dirty = 0;
                state->color_mask_dirty = 0;
                state->alpha_dirty = 0;
                state->shader_dirty = 0;
                state->vertex_dirty = 0;
                state->texture_dirty = 0;
            }
        } else {
            if (saud_immdraw_on()) saud_imm_end(state);   /* [saud-immdraw] */
            state->in_begin_end = 0;
        }
        return 0;
    }

    if (method == NV4097_DRAW_ARRAYS) {
        s_imm_array_draw = 1;   /* [saud-immdraw] */
        u32 first = data & 0xFFFFFF;
        u32 count = ((data >> 24) & 0xFF) + 1;
        { static int _d=0; if (PS3_LOG_FIRST(_d, 32)) fprintf(stderr, "[RSX] DRAW_ARRAYS prim=%u first=%u count=%u\n", state->primitive_type, first, count); }
        { static int _sq=0, _e=-1; if (_e < 0) _e = getenv("SEQ_DBG") ? 1 : 0; if (_e && PS3_LOG_FIRST(_sq, 500))
            fprintf(stderr, "[SEQ] DRAW surf0=0x%X c256.x=%.4f c257.y=%.4f\n",
                    state->surface_color_offset[0], state->vertex_constants[256][0],
                    state->vertex_constants[257][1]); }
        /* MVPDBG: dump every non-zero vertex-constant slot the FIRST time a
         * G-buffer draw (surf0=0xCC0000) is dispatched -- the true MVP the GPU
         * will use, read live (no snapshot/parity indirection). */
        static int s_mvp = -1; if (s_mvp < 0) s_mvp = getenv("MVPDBG") ? 1 : 0;
        if (s_mvp && state->surface_color_offset[0] == 0xCC0000) {
            static int _once = 0;
            if (!_once) { _once = 1;
                for (int s = 0; s < RSX_MAX_VERTEX_CONSTANTS; s++) {
                    float* v = state->vertex_constants[s];
                    if (v[0]||v[1]||v[2]||v[3])
                        fprintf(stderr, "[MVP] c[%3d] = %10.4f %10.4f %10.4f %10.4f\n",
                                s, v[0], v[1], v[2], v[3]);
                }
            }
        }
        ps3_ms("rsx:draw_arrays");
        if (s_backend && s_backend->draw_arrays)
            s_backend->draw_arrays(s_backend->userdata, state->primitive_type, first, count);
        return 0;
    }

    if (method == NV4097_SET_SHADER_CONTROL) {
        { static int _sc=0; if (PS3_LOG_FIRST(_sc, 12) && getenv("RTT_DUMP"))
            fprintf(stderr, "[RSXSC] shader_control=0x%X\n", data); }
        state->shader_control = data;
        state->shader_dirty = 1;
        return 0;
    }
    if (method == NV4097_SET_INDEX_ARRAY_ADDRESS) {
        state->index_array_offset = data;
        return 0;
    }
    if (method == NV4097_SET_INDEX_ARRAY_DMA) {
        state->index_array_dma = data;
        return 0;
    }
    /* Primitive restart: SET_RESTART_INDEX_ENABLE (0x1DAC) / SET_RESTART_INDEX
     * (0x1DB0). Indexed strips and fans end their run at the sentinel. */
    if (method == 0x1DAC || method == 0x1DB0) {
        u32* f = (method == 0x1DAC) ? &state->restart_index_enable : &state->restart_index;
        if (*f != data) { static int _rl = 0; if (PS3_LOG_FIRST(_rl, 16))
            fprintf(stderr, "[RSX] restart %s = 0x%X%c", method == 0x1DAC ? "enable" : "index", data, 10); }
        *f = data;
        return 0;
    }
    if (method == NV4097_DRAW_INDEX_ARRAY) {
        s_imm_array_draw = 1;   /* [saud-immdraw] */
        /* [23:0] first index, [31:24] count-1 (same packing as DRAW_ARRAYS). */
        u32 first = data & 0xFFFFFF;
        u32 count = ((data >> 24) & 0xFF) + 1;
        { static int _d=0; if (PS3_LOG_FIRST(_d, 8)) fprintf(stderr, "[RSX] DRAW_INDEX_ARRAY prim=%u first=%u count=%u idxoff=0x%X dma=0x%X\n", state->primitive_type, first, count, state->index_array_offset, state->index_array_dma); }
        ps3_ms("rsx:draw_indexed");
        if (s_backend && s_backend->draw_indexed)
            s_backend->draw_indexed(s_backend->userdata, state->primitive_type,
                                    first, count);
        return 0;
    }

    /* [sf-1803] TEX_COORD_CONTROL[0..9] / SHADER_WINDOW / WINDOW_OFFSET / CLIP_MIN,MAX / vertex invalidates */
    if (method >= 0x0B40 && method < 0x0B40 + 10 * 4) { g_sf_texcc[(method - 0x0B40) >> 2] = data; return 0; }
    if (method == 0x1D88) { g_sf_shader_window = data; return 0; }
    if (method == 0x02B8) { g_sf_window_offset = data; return 0; }
    if (method == 0x0394) { memcpy(&state->clip_min, &data, 4); state->viewport_dirty = 1; return 0; }
    if (method == 0x0398) { memcpy(&state->clip_max, &data, 4); state->viewport_dirty = 1; return 0; }
    if (method == 0x1714 || method == 0x1710) { g_sf_vtx_inval++; return 0; }

    /* Scissor */
    if (method == NV4097_SET_SCISSOR_HORIZONTAL) {
        state->scissor_x = data & 0xFFFF;
        state->scissor_w = (data >> 16) & 0xFFFF;
        return 0;
    }
    if (method == NV4097_SET_SCISSOR_VERTICAL) {
        state->scissor_y = data & 0xFFFF;
        state->scissor_h = (data >> 16) & 0xFFFF;
        return 0;
    }

    /* NV406E_SET_REFERENCE (0x0050): the title writes a reference value it then
     * spins on (cellGcmFinish / cellGcmSetWaitLabel). Record the latest so the
     * GCM control register can report completion back to the guest and unblock
     * the spin. Class 0 (software) method, no subchannel state needed here. */
    if (method == 0x0050) {
        g_rsx_last_reference = data;
        return 0;
    }

    /* GCM_FLIP_HEAD (0xE920/0xE924): immediate display flip from the FIFO.
     * The draw engine handles the actual present; suppress the unknown log. */
    if (method == 0xE920 || method == 0xE924) return 0;

    /* Unrecognized method -- log in debug builds */
#ifndef NDEBUG
    static int s_unknown_count = 0;
    if (s_unknown_count < 50) {
        printf("[RSX] unknown method 0x%04X = 0x%08X\n", method, data);
        s_unknown_count++;
    }
#endif

    return -1;
}

/* ---------------------------------------------------------------------------
 * Command buffer parsing
 * -----------------------------------------------------------------------*/

int rsx_process_command_buffer(rsx_state* state, const u32* buf, u32 size)
{
    int methods_processed = 0;
    u32 pos = 0;
    u32 count = size / 4; /* size in dwords */

    { static int _c=0; if (count && PS3_LOG_FIRST(_c, 16)) fprintf(stderr, "[RSX] process_cmd_buffer words=%u first_hdr=0x%08X\n", count, buf[0]); }
    while (pos < count) {
        u32 header = buf[pos++];
        u32 type = (header >> 29) & 0x7;

        if (type == 0 || type == 2) {
            /* Increasing or non-increasing method */
            u32 method = (header >> 2) & 0x7FF;
            method <<= 2; /* method addresses are dword-aligned */
            u32 num_data = (header >> 18) & 0x7FF;
            int increasing = (type == 0);

            for (u32 i = 0; i < num_data && pos < count; i++) {
                u32 data = buf[pos++];
                u32 m = increasing ? (method + i * 4) : method;
                rsx_process_method(state, m, data);
                methods_processed++;
            }
        } else if (type == 1) {
            /* Jump — change command buffer read position */
            /* In recomp context, this is handled by the caller */
            break;
        } else {
            /* Unknown type, skip */
            break;
        }
    }

    return methods_processed;
}
