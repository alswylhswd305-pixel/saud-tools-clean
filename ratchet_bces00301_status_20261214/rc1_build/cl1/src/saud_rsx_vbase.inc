/* saud_rsx_vbase.inc -- BCES00301 side builds only (Claude, 2026-12-07).  Own code.
 *
 * NV4097_SET_VERTEX_DATA_BASE_OFFSET (0x1738) and NV4097_SET_VERTEX_DATA_BASE_INDEX (0x173C).
 *
 * The shared runtime_layer/src/saud_rsx_commands.c ignores both registers (its own comment at the SF_METHLOG
 * block says so).  Quest for Booty sets every mesh's vertex arrays to offsets 0, 8, 0xC, 0x10 ... (the place of
 * the attribute inside one vertex) and puts the address of the mesh's vertex block into 0x1738.  With the
 * register ignored every such draw reads its vertices from offset 0 of RSX memory, which holds other data, and
 * draws stretched sheets (run cl1j_rdc1: 117 of 122 logged vertex layouts; run cl1j_ml1: 400 of 400 logged
 * register changes are 0x1738 with non-zero values).
 *
 * Rule (the same one ps3recomp/libs/video/rsx_dispatch.h documents for the live-draw engine):
 *   address of array i   = location(i) : ((array_offset(i) + base_offset) mod 2^28)
 *   vertex of an indexed draw = (index + base_index) mod 2^20;  array draws use their own first vertex.
 *
 * How it is hooked: this file is included by the GENERATED COPY cl1/src/saud_rsx_commands_bces00301.c
 * (cl1/tools/make_rsx_commands_copy.py).  The copy keeps the array offsets the game wrote in s_vb_raw[] and
 * stores the RESOLVED offset in state->vertex_attribs[i].offset, which is the field every reader in the
 * graphics backend already uses, so the backend source is not touched.  The base index is folded into the
 * offset (base_index * stride) for indexed draws only.
 *
 * Kill switch: SAUD_VBASE_OFF=1 -> the registers are ignored again, exactly as in the shared file.
 * With base offset 0 and base index 0 the stored offset is the game's value unchanged, bit for bit.
 */
#ifndef SAUD_RSX_VBASE_INC
#define SAUD_RSX_VBASE_INC

static u32 s_vb_raw[RSX_MAX_VERTEX_ATTRIBS];   /* array offset registers as the game wrote them */
static u32 s_vb_off, s_vb_idx;                 /* 0x1738, 0x173C */
static int s_vb_folded;                        /* stored offsets currently include base_index * stride */
static unsigned long long s_vb_n_off, s_vb_n_off_nz, s_vb_n_idx, s_vb_n_idx_nz;

static int saud_vbase_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_VBASE_OFF");
        v = (e && atoi(e)) ? 0 : 1;
        fprintf(stderr, "[saud-vbase] vertex data base offset/index (0x1738/0x173C) %s%c",
                v ? "ON" : "OFF (SAUD_VBASE_OFF=1): ignored as in the shared runtime", 10);
    }
    return v;
}

/* raw = array offset register (bit 31 = location), base = 0x1738, fold = base_index * stride */
static inline u32 saud_vbase_resolve(u32 raw, u32 base, u32 fold)
{
    if (!base && !fold) return raw;
    return (raw & 0x80000000u) | ((((raw & 0x7FFFFFFFu) + base) & 0x0FFFFFFFu) + fold);
}

static void saud_vbase_apply(rsx_state* st, int fold)
{
    for (u32 i = 0; i < RSX_MAX_VERTEX_ATTRIBS; i++) {
        rsx_vertex_attrib* a = &st->vertex_attribs[i];
        const u32 f = fold ? (s_vb_idx & 0x000FFFFFu) * a->stride : 0u;
        const u32 eff = saud_vbase_resolve(s_vb_raw[i], s_vb_off, f);
        if (a->offset != eff) { a->offset = eff; st->vertex_dirty = 1; }
    }
    s_vb_folded = fold;
}

/* rsx_state_init zeroed the state: forget the registers too */
static void saud_vbase_reset(void)
{
    memset(s_vb_raw, 0, sizeof s_vb_raw);
    s_vb_off = s_vb_idx = 0;
    s_vb_folded = 0;
}

/* the game wrote array offset register `index`; the caller has already stored `data` in the state */
static void saud_vbase_set_raw(rsx_state* st, u32 index, u32 data)
{
    s_vb_raw[index] = data;
    if (!saud_vbase_on()) return;
    rsx_vertex_attrib* a = &st->vertex_attribs[index];
    const u32 f = s_vb_folded ? (s_vb_idx & 0x000FFFFFu) * a->stride : 0u;
    a->offset = saud_vbase_resolve(data, s_vb_off, f);
}

/* the game wrote 0x1738 or 0x173C.  Returns 1 when handled, 0 when the switch is off (old path goes on). */
static int saud_vbase_write(rsx_state* st, u32 method, u32 data)
{
    if (method == 0x1738) { s_vb_n_off++; if (data) s_vb_n_off_nz++; s_vb_off = data; }
    else                  { s_vb_n_idx++; if (data) s_vb_n_idx_nz++; s_vb_idx = data; }
    {   /* counts for the log: at write 1, 4, 16, 64 ... of either register */
        const unsigned long long n = s_vb_n_off + s_vb_n_idx;
        if ((n & (n - 1)) == 0 && (n & 0x5555555555555555ull))
            fprintf(stderr, "[saud-vbase] writes: base_offset %llu (non-zero %llu), base_index %llu (non-zero %llu); "
                            "now offset=0x%08X index=0x%X%c",
                    s_vb_n_off, s_vb_n_off_nz, s_vb_n_idx, s_vb_n_idx_nz, s_vb_off, s_vb_idx, 10);
    }
    if (!saud_vbase_on()) return 0;
    saud_vbase_apply(st, 0);      /* a non-zero base index is folded in at the next indexed draw */
    return 1;
}

/* in front of every draw: indexed = 1 for DRAW_INDEX_ARRAY, 0 for DRAW_ARRAYS */
static inline void saud_vbase_draw(rsx_state* st, int indexed)
{
    if (!s_vb_idx && !s_vb_folded) return;       /* base index not in use: nothing to do per draw */
    if (!saud_vbase_on()) return;
    saud_vbase_apply(st, indexed && s_vb_idx != 0);
}

#endif /* SAUD_RSX_VBASE_INC */
