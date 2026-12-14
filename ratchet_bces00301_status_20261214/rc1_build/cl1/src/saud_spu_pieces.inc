/* saud_spu_pieces.inc -- [saud-pieces] BCES00301-ONLY addition (Claude, 2026-12-07; v2 = side build cl1j).
 *
 * Textually included into cl1\src\saud_spu_channels_bces00301.c, which is a GENERATED copy of the shared
 * runtime_layer\src\saud_spu_channels.c plus four marked lines (cl1\tools\make_spu_channels_copy.py). The shared file
 * is not modified; the copy is linked only into SAUD_PS3_BCES00301_<tag> side exes by cl1\side_link.py.
 *
 * Why: Quest for Booty's PhysColl job (SPU job module EA 0x998D00, image 219) loads up to 11 small position-independent
 * leaf functions ("pieces", EBOOT EA 0x8CDE80..0x8DC390) into its local store with one MFC GET each, at a new LS address
 * on almost every load, and calls them through pointers (proof: cl1\spudump_cl1h1, run cl1h1). The runtime's own
 * relocatable-region mechanism (spu_overlay_register_region_reloc) keeps such regions in spu_context.resident_code[4]:
 * four slots per SPU thread, one of them already used by the job module. Eleven pieces do not fit, and the slot count
 * cannot change without rebuilding every lifted object (it is in the middle of spu_context).
 *
 * What: a second, separate table of "which piece is loaded where", kept OUTSIDE spu_context:
 *   - saud_spu_piece_register(): one registered piece = its EBOOT EA, size, the LS address it was lifted for (canon,
 *     spu_lifter.py --reloc --base canon), the image id of its lifted functions and its expected bytes.
 *   - saud_pc_note_get(): called for every MFC GET. A GET that overlaps a claimed piece drops that claim. A GET of
 *     exactly a registered piece (same EA, same size) whose bytes in local store equal the registered bytes claims
 *     [lsa, lsa+size) for that piece in this SPU context.
 *   - saud_pc_lookup(): called by the dispatch resolver BEFORE its cache and again inside the full resolver. An
 *     address inside a claimed piece resolves to the lifted function at canon + offset under the piece's image id and
 *     sets ctx->reloc_delta, exactly like the runtime's own relocatable regions. A claim is authoritative: an address
 *     inside it that is no lifted entry returns NULL (the interpreter runs it), it never falls through to another
 *     image's functions.
 * v2 (cl1j): the pieces are loaded about 10,000 times a second, and v1 (cl1i) bumped ctx->dcache_residency on every
 * claim and drop, which emptied the runtime's dispatch cache for the whole SPU context each time. v2 never touches the
 * dispatch cache: piece addresses are answered in front of it (one range test for every other address), so no cached
 * answer ever depends on a claim.
 * Safety: bytes are compared at claim time, and again at the first resolution in each context lifetime (dcache_id), so
 * a claim left over from an earlier use of the same spu_context memory cannot serve code. As with the runtime's
 * verified regions, a store by SPU code into a claimed piece (no GET) is not tracked.
 * With no piece registered (SAUD_PIECES_OFF=1 in the registration file) both hooks return at their first line. */

enum { SAUD_PC_SRC_MAX = 64, SAUD_PC_CTX_MAX = 32, SAUD_PC_RES_MAX = 24 };
typedef struct { uint32_t ea, span, canon; int image_id; const uint8_t* bytes; } saud_pc_src;
typedef struct { uint32_t lsa, life; int src1; } saud_pc_res;   /* src1 = source index + 1 (0 = free); life = dcache_id it was last compared in */
/* lo/hi: [lo, hi) covers every live claim of this context (hi == 0: none) */
typedef struct { const spu_context* ctx; uint32_t lo, hi; saud_pc_res r[SAUD_PC_RES_MAX]; } saud_pc_ctx;
static saud_pc_src s_pc_src[SAUD_PC_SRC_MAX];
static int s_pc_src_count;
static saud_pc_ctx s_pc_ctx[SAUD_PC_CTX_MAX];
static SPU_TLS const spu_context* t_pc_last_ctx;                /* this host thread's last context and its row */
static SPU_TLS saud_pc_ctx* t_pc_last_row;
/* counters: claims made, GETs whose bytes differed, claims dropped by a later GET, dispatches served,
 * claims rejected at resolution (bytes changed), claims not made because a table was full */
static unsigned long long s_pc_claims, s_pc_differ, s_pc_dropped, s_pc_resolved, s_pc_rejected, s_pc_full;

int saud_spu_piece_register(uint32_t ea, uint32_t span, uint32_t canon, int image_id, const uint8_t* bytes)
{
    if (!span || (span & 3) || !canon || (canon & 3) || canon >= SPU_LS_SIZE || span > SPU_LS_SIZE - canon ||
        image_id <= 0 || !bytes || s_pc_src_count >= SAUD_PC_SRC_MAX) return 0;
    for (int i = 0; i < s_pc_src_count; i++) if (s_pc_src[i].ea == ea) return 0;
    saud_pc_src* s = &s_pc_src[s_pc_src_count];
    s->ea = ea; s->span = span; s->canon = canon; s->image_id = image_id; s->bytes = bytes;
    __atomic_store_n(&s_pc_src_count, s_pc_src_count + 1, __ATOMIC_RELEASE);
    return 1;
}

/* The table row of one SPU context. Rows are handed out once and never freed; a context only touches its own row,
 * from the host thread that runs it. */
static saud_pc_ctx* saud_pc_ctx_of(const spu_context* ctx, int create)
{
    if (t_pc_last_ctx == ctx && t_pc_last_row) return t_pc_last_row;
    for (int i = 0; i < SAUD_PC_CTX_MAX; i++) {
        const spu_context* c = __atomic_load_n(&s_pc_ctx[i].ctx, __ATOMIC_ACQUIRE);
        if (!c) {
            if (!create) return NULL;
            const spu_context* expect = NULL;
            if (__atomic_compare_exchange_n(&s_pc_ctx[i].ctx, &expect, ctx, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                c = ctx;
            else
                c = expect;
        }
        if (c == ctx) { t_pc_last_ctx = ctx; t_pc_last_row = &s_pc_ctx[i]; return &s_pc_ctx[i]; }
    }
    return NULL;
}

static void saud_pc_bounds(saud_pc_ctx* pc)
{
    uint32_t lo = 0xFFFFFFFFu, hi = 0;
    for (int k = 0; k < SAUD_PC_RES_MAX; k++)
        if (pc->r[k].src1) {
            const uint32_t a = pc->r[k].lsa, b = a + s_pc_src[pc->r[k].src1 - 1].span;
            if (a < lo) lo = a;
            if (b > hi) hi = b;
        }
    pc->lo = hi ? lo : 0; pc->hi = hi;
}

static void saud_pc_stats(void)
{
    fprintf(stderr, "[saud-pieces] claims=%llu resolved=%llu dropped_by_get=%llu bytes_differ=%llu rejected=%llu table_full=%llu\n",
            s_pc_claims, s_pc_resolved, s_pc_dropped, s_pc_differ, s_pc_rejected, s_pc_full);
}

static void saud_pc_note_get(spu_context* ctx, uint32_t ea, uint32_t lsa, const uint8_t* ls, uint32_t size)
{
    const int nsrc = __atomic_load_n(&s_pc_src_count, __ATOMIC_ACQUIRE);
    if (!nsrc) return;
    saud_pc_ctx* pc = saud_pc_ctx_of(ctx, 0);
    int changed = 0;
    if (pc && lsa < pc->hi && lsa + size > pc->lo)
        for (int k = 0; k < SAUD_PC_RES_MAX; k++) {
            saud_pc_res* r = &pc->r[k];
            if (r->src1 && lsa < r->lsa + s_pc_src[r->src1 - 1].span && lsa + size > r->lsa) {
                r->src1 = 0; changed = 1; s_pc_dropped++;
            }
        }
    for (int i = 0; i < nsrc; i++) {
        const saud_pc_src* s = &s_pc_src[i];
        if (s->ea != ea || s->span != size) continue;
        if (lsa >= SPU_LS_SIZE || size > SPU_LS_SIZE - lsa) break;
        if (memcmp(ls, s->bytes, size) != 0) {
            if (s_pc_differ++ < 8)
                fprintf(stderr, "[saud-pieces] GET of EA 0x%08X size 0x%X at LS 0x%05X: bytes differ from the lifted piece, left to the interpreter\n",
                        ea, size, lsa);
            break;
        }
        if (!pc) pc = saud_pc_ctx_of(ctx, 1);
        int k = SAUD_PC_RES_MAX;
        if (pc) for (k = 0; k < SAUD_PC_RES_MAX && pc->r[k].src1; k++) {}
        if (!pc || k == SAUD_PC_RES_MAX) {
            if (s_pc_full++ < 8)
                fprintf(stderr, "[saud-pieces] no free %s for EA 0x%08X at LS 0x%05X, left to the interpreter\n",
                        pc ? "claim" : "context row", ea, lsa);
            break;
        }
        pc->r[k].lsa = lsa; pc->r[k].life = ctx->dcache_id; pc->r[k].src1 = i + 1; changed = 1;
        const unsigned long long n = __atomic_add_fetch(&s_pc_claims, 1, __ATOMIC_RELAXED);
        if (n <= 24)
            fprintf(stderr, "[saud-pieces] claim #%llu: image %d (EA 0x%08X, 0x%X bytes) at LS 0x%05X, delta %d\n",
                    n, s->image_id, ea, size, lsa, (int)(lsa - s->canon));
        if (n >= 64 && (n & (n - 1)) == 0) saud_pc_stats();
        break;
    }
    if (changed) saud_pc_bounds(pc);
}

/* 1: lsa is inside a claimed piece; *out = its lifted function there (NULL if lsa is no lifted entry). 0: not ours. */
static int saud_pc_lookup(const spu_context* ctx, uint32_t lsa, spu_lifted_fn* out, int* reloc)
{
    if (!__atomic_load_n(&s_pc_src_count, __ATOMIC_ACQUIRE)) return 0;
    saud_pc_ctx* pc = saud_pc_ctx_of(ctx, 0);
    if (!pc || lsa < pc->lo || lsa >= pc->hi) return 0;
    for (int k = 0; k < SAUD_PC_RES_MAX; k++) {
        saud_pc_res* r = &pc->r[k];
        if (!r->src1) continue;
        const saud_pc_src* s = &s_pc_src[r->src1 - 1];
        if (lsa < r->lsa || lsa - r->lsa >= s->span) continue;
        if (!ctx->dcache_id || r->life != ctx->dcache_id) {
            if (memcmp(ctx->ls + r->lsa, s->bytes, s->span) != 0) {
                r->src1 = 0; saud_pc_bounds(pc);
                if (s_pc_rejected++ < 8)
                    fprintf(stderr, "[saud-pieces] claim of image %d at LS 0x%05X rejected: bytes changed\n", s->image_id, r->lsa);
                return 0;
            }
            r->life = ctx->dcache_id;
        }
        const spu_fn f = spu_lookup_memoized(lsa - r->lsa + s->canon, s->image_id);
        if (f) {
            ((spu_context*)ctx)->reloc_delta = (int32_t)(r->lsa - s->canon);
            if (reloc) *reloc = 1;
        }
        s_pc_resolved++;
        *out = (spu_lifted_fn)f;
        return 1;
    }
    return 0;
}
