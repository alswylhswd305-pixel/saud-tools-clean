#include <math.h>
/*
 * ps3recomp - cellAtrac HLE
 *
 * ATRAC3plus RIFF decoding with looping, plus the streaming ring
 * (GetStreamDataInfo / AddStreamData / second buffer) a title uses when
 * SetDataAndGetMemSize is given only a prefix of the file.
 *
 * Sample positions. FFmpeg's decoder output is a linear stream of 2048-sample
 * frames. The file's first audible sample sits at index
 *     first = fact[1] + 0x170
 * (0x170 is ATRAC3plus's own decoder delay -- the same constant PPSSPP uses),
 * and fact[0] audible samples follow. `smpl` loop points count from fact[2]
 * (fact[1] when the chunk has no third word). Checked on The Simpsons Arcade
 * Game's three tracks: first + fact[0] lands exactly on the last frame
 * boundary of the data chunk, and each loop spans the whole track.
 *
 * Streaming: the guest buffer is a ring the title fills. This HLE keeps a
 * linear host copy of every byte added so decode never reads past the fed
 * prefix (the old all-on-memory path did, and produced stutter / echo /
 * garbage). Remaining-frame reports follow the official -1/-2/-3 sentinels.
 */

#include "cellAtrac.h"
#include "../../runtime/ppu/ppu_memory.h"
#include "../../third_party/at3_standalone/at3_bridge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AT3P_SAMPLES   2048
#define AT3P_DELAY     0x170
#define ATRAC_MAX_SLOTS 16
#define ATRAC_MAX_CH    8
#define ATRAC_HOST_MAX  (64u * 1024u * 1024u)

typedef struct {
    u32 channels, block_align;
    u32 data_off, data_bytes;  /* the data chunk, relative to the file start */
    s32 first, end;            /* decoder-stream indices; end is exclusive   */
    s32 loop_start, loop_end;  /* same space, loop_end exclusive; -1 = none  */
} AtracTrackInfo;

typedef struct {
    u32 handle_ea;             /* 0 = free */
    const u8* file;
    AtracTrackInfo t;
    void* dec;
    s32 pos;                   /* next decoder-stream index to output */
    s32 loop_num;              /* -1 forever, 0 none, n more laps */
    s32 next_frame;            /* frame the decoder expects next */
    s32 pcm_frame;             /* frame held in pcm[], -1 = none */
    float pcm[ATRAC_MAX_CH][AT3P_SAMPLES];
    /* Streaming ring (guest) + linear host copy of bytes fed so far. */
    u8* host;
    u32 host_cap;
    u32 buf_ea, buf_size;
    u32 valid_off, valid_bytes; /* ring: offset of oldest byte, count */
    u32 file_fed;               /* next file offset the title should supply */
    u32 file_total;             /* data_off + data_bytes once the header is parsed */
    u32 second_ea, second_size;
    int all_on_mem;
} AtracSlot;

static AtracSlot s_slots[ATRAC_MAX_SLOTS];

/* [sf-blackhang] LOG-ONLY: SF_ATRAC_LOG=1 -> one "[sf-atrac] fn=... key=value" line per
 * streaming call (atrac-validator/README.md field list). It only reads state and
 * hashes bytes; nothing feeds back into decoding or the guest. */
#ifdef _WIN32
__declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
#define SFA_TID() ((unsigned long)GetCurrentThreadId())
#else
#define SFA_TID() 0ul
#endif
static int sfa_on(void) { static int v = -1; if (v < 0) { const char* e = getenv("SF_ATRAC_LOG"); v = e ? atoi(e) : 0; if (v) fprintf(stderr, "[sf-atrac] fn=Armed SF_ATRAC_LOG=%d\n", v); } return v; }
static u32 sfa_fnv(const u8* p, u32 n) { u32 h = 0x811C9DC5u; for (u32 i = 0; i < n; i++) { h ^= p[i]; h *= 0x01000193u; } return h; }
typedef struct { u32 given; u32 ra_wea, ra_len, ra_off; int ra_pending; } SfaSlot;
static SfaSlot s_sfa[ATRAC_MAX_SLOTS];
/* [sf-1808voice] LOG-ONLY: SF_VOICE_ZLOG=1 -> for clips with <=2 channels (voices / SE; BGM has 6) log whether each
 * block cellAtracDecode hands to the guest is all zeros, with peak and rms, and a summary when the decoder is deleted.
 * Read-only on the PCM; nothing feeds back into decoding or the guest. */
typedef struct { unsigned calls, zero_calls, fails; unsigned long long samples; double sumsq; float peak; } SfzSlot;
static SfzSlot s_sfz[ATRAC_MAX_SLOTS];
#define SFZ_X(s) (&s_sfz[(int)((s) - s_slots)])
static int sfz_on(void) { static int v = -1; if (v < 0) { const char* e = getenv("SF_VOICE_ZLOG"); v = e ? atoi(e) : 0; if (v) fprintf(stderr, "[sf-vzero] armed SF_VOICE_ZLOG=%d\n", v); } return v; }
#define SFA_X(s) (&s_sfa[(int)((s) - s_slots)])
#define SFA(s, fn, fmt, ...) do { if (sfa_on() && (s)) fprintf(stderr, "[sf-atrac] fn=%s tid=%lu h=0x%08X " fmt "\n", fn, SFA_TID(), (s)->handle_ea, ##__VA_ARGS__); } while (0)
/* AddRecheck: re-hash the ring bytes of the previous add at the next call on this handle. */
static void sfa_recheck(AtracSlot* s)
{
    if (!sfa_on() || !s) return;
    SfaSlot* x = SFA_X(s);
    if (!x->ra_pending) return;
    x->ra_pending = 0;
    SFA(s, "AddRecheck", "off=%u len=%u wea=0x%08X fnv=0x%08X", x->ra_off, x->ra_len, x->ra_wea, sfa_fnv(vm_base + x->ra_wea, x->ra_len));
}

static u32 le32(const u8* p) { return p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24; }
static u16 le16(const u8* p) { return (u16)(p[0] | p[1] << 8); }

/* The ATRAC3plus subformat GUID of a WAVE_FORMAT_EXTENSIBLE fmt chunk. */
static const u8 k_at3p_guid[16] = { 0xBF, 0xAA, 0x23, 0xE9, 0x58, 0xCB, 0x71, 0x44,
                                    0xA1, 0x19, 0xFF, 0xFA, 0x01, 0xE4, 0xCE, 0x62 };

/* Parses a RIFF .at3 header. Returns 0 or a CELL_ATRAC_ERROR_*. */
int atrac_parse_riff(const u8* f, u32 bytes, AtracTrackInfo* t)
{
    memset(t, 0, sizeof(*t));
    t->loop_start = t->loop_end = -1;
    if (bytes < 12 || memcmp(f, "RIFF", 4) || memcmp(f + 8, "WAVE", 4))
        return (int)CELL_ATRAC_ERROR_UNKNOWN_FORMAT;
    u32 total = 0, off1 = 0, off2 = 0, has_fact = 0, lstart = 0, lend = 0, has_loop = 0;
    u32 o = 12;
    while (o + 8 <= bytes && !t->data_off) {
        const u8* c = f + o;
        const u32 cs = le32(c + 4);
        if (!memcmp(c, "fmt ", 4)) {
            if (o + 8 + 40 > bytes || cs < 40 || le16(c + 8) != 0xFFFE ||
                memcmp(c + 8 + 24, k_at3p_guid, 16))
                return (int)CELL_ATRAC_ERROR_UNKNOWN_FORMAT;   /* ATRAC3plus only */
            t->channels = le16(c + 10);
            t->block_align = le16(c + 20);
        } else if (!memcmp(c, "fact", 4) && cs >= 8 && o + 16 <= bytes) {
            has_fact = 1;
            total = le32(c + 8);
            off1 = le32(c + 12);
            off2 = (cs >= 12 && o + 20 <= bytes) ? le32(c + 16) : off1;
        } else if (!memcmp(c, "smpl", 4) && cs >= 36 + 24 && o + 8 + 60 <= bytes &&
                   le32(c + 8 + 28)) {
            has_loop = 1;
            lstart = le32(c + 8 + 36 + 8);
            lend = le32(c + 8 + 36 + 12);
        } else if (!memcmp(c, "data", 4)) {
            t->data_off = o + 8;
            t->data_bytes = cs;
        }
        o += 8 + cs;
    }
    /* Strikeforce BGM is ATRAC3plus 5.1 (6 ch, block_align 1712). The old
     * cap of 2 channels rejected every track with ILLEGAL_DATA (0x80610315). */
    if (!t->data_off || !t->block_align || t->channels < 1 || t->channels > ATRAC_MAX_CH)
        return (int)CELL_ATRAC_ERROR_ILLEGAL_DATA;
    const s32 stream = (s32)(t->data_bytes / t->block_align) * AT3P_SAMPLES;
    t->first = (s32)off1 + AT3P_DELAY;
    t->end = has_fact ? t->first + (s32)total : stream;
    if (t->end > stream) t->end = stream;
    if (has_loop && lend >= lstart && lstart >= off2) {
        t->loop_start = t->first + (s32)(lstart - off2);
        t->loop_end = t->first + (s32)(lend - off2) + 1;
        if (t->loop_end > t->end) t->loop_end = t->end;
    }
    return 0;
}

static AtracSlot* slot_of(u32 handle_ea)
{
    for (int i = 0; i < ATRAC_MAX_SLOTS; i++)
        if (s_slots[i].handle_ea == handle_ea) return &s_slots[i];
    return NULL;
}

static void slot_clear(AtracSlot* s)
{
    if (!s) return;
    if (s->dec) at3p_close(s->dec);
    free(s->host);
    memset(s, 0, sizeof(*s));
}

static int looping(const AtracSlot* s) { return s->t.loop_start >= 0 && s->loop_num != 0; }

static int frame_is_fed(const AtracSlot* s, s32 k)
{
    if (!s->t.block_align) return 0;
    const u32 need = s->t.data_off + (u32)k * s->t.block_align + s->t.block_align;
    const u32 have = s->host ? s->file_fed : (s->file_total ? s->file_total : 0xFFFFFFFFu);
    return need <= have;
}

/* Puts decoder-stream frame k in s->pcm, decoding forward from wherever the
 * decoder is. The decoder overlaps adjacent frames, so a jump backwards
 * restarts one frame early and discards that frame's output.
 * Returns 0, or -1 if the frame's bytes have not been added yet. */
static int decode_frame(AtracSlot* s, s32 k)
{
    if (s->pcm_frame == k) return 0;
    if (s->next_frame > k) {
        at3p_flush(s->dec);
        s->next_frame = k > 0 ? k - 1 : 0;
    }
    while (s->next_frame <= k) {
        if (!frame_is_fed(s, s->next_frame)) return -1;
        const u32 at = s->t.data_off + (u32)s->next_frame * s->t.block_align;
        int n = 0;
        float* planes[ATRAC_MAX_CH];
        int c;
        for (c = 0; c < ATRAC_MAX_CH; c++) planes[c] = s->pcm[c];
        const int sfa_rc = at3p_decode(s->dec, planes, &n, s->file + at, (int)s->t.block_align);   /* [sf-blackhang] same call; rc kept for the log */
        if (sfa_on()) {
            const u8* b = s->file + at; const u32 ba = s->t.block_align;
            if (sfa_rc < 0 || n != AT3P_SAMPLES)
                SFA(s, "DecodeError", "k=%d off=%u len=%u fnv=0x%08X first16=%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X msg=\"rc=%d n=%d\"",
                    s->next_frame, at, ba, sfa_fnv(b, ba), b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15], sfa_rc, n);
            else if (s->t.channels == 6)
                SFA(s, "DecodeFrame", "k=%d off=%u len=%u fnv=0x%08X b0=0x%02X rc=%d", s->next_frame, at, ba, sfa_fnv(b, ba), b[0], sfa_rc);
        }
        if (sfa_rc < 0 || n != AT3P_SAMPLES) {
            /* A bad frame decodes as silence rather than ending the track. */
            memset(s->pcm, 0, sizeof(s->pcm));
        }
        s->next_frame++;
    }
    s->pcm_frame = k;
    return 0;
}

/* Release ring bytes the decoder has passed so the title can feed more. */
static void ring_release_consumed(AtracSlot* s)
{
    if (s->all_on_mem || !s->buf_size || !s->t.block_align) return;
    u32 keep = s->t.data_off + (u32)(s->pos / AT3P_SAMPLES) * s->t.block_align;
    if (keep < s->t.block_align) keep = 0;
    else keep -= s->t.block_align;           /* one frame of overlap for a rewind */
    /* file offset of the oldest byte still in the ring */
    const u32 oldest = s->file_fed - s->valid_bytes;
    if (keep <= oldest) return;
    u32 rel = keep - oldest;
    if (rel >= s->valid_bytes) rel = s->valid_bytes;
    s->valid_off = (s->valid_off + rel) % s->buf_size;
    s->valid_bytes -= rel;
}

static u32 ring_writable(const AtracSlot* s, u32* write_ea)
{
    if (!s->buf_size) { if (write_ea) *write_ea = 0; return 0; }
    const u32 woff = (s->valid_off + s->valid_bytes) % s->buf_size;
    if (write_ea) *write_ea = s->buf_ea + woff;
    u32 room = s->buf_size - s->valid_bytes;
    const u32 contig = s->buf_size - woff;
    if (room > contig) room = contig;
    if (!s->all_on_mem && s->file_total > s->file_fed) {
        const u32 left = s->file_total - s->file_fed;
        if (room > left) room = left;
    }
    return room;
}

static s32 remain_frames(const AtracSlot* s)
{
    if (s->all_on_mem || (s->file_total && s->file_fed >= s->file_total))
        return CELL_ATRAC_ALLDATA_IS_ON_MEMORY;
    if (!s->t.block_align) return 0;
    const s32 limit = looping(s) ? s->t.loop_end : s->t.end;
    const s32 cur = s->pos / AT3P_SAMPLES;
    const s32 endf = (limit + AT3P_SAMPLES - 1) / AT3P_SAMPLES;
    if (cur >= endf) return 0;
    s32 last = 0;
    if (s->file_fed > s->t.data_off)
        last = (s32)((s->file_fed - s->t.data_off) / s->t.block_align);
    if (last <= cur) return 0;
    s32 have = last - cur;
    const s32 need = endf - cur;
    if (have >= need)
        return looping(s) ? CELL_ATRAC_LOOP_STREAM_DATA_IS_ON_MEMORY
                          : CELL_ATRAC_NONLOOP_STREAM_DATA_IS_ON_MEMORY;
    return have;
}

s32 cellAtracSetDataAndGetMemSize(u32 pHandle, u32 pucBufferAddr, u32 uiReadByte,
                                  u32 uiBufferByte, u32 puiWorkMemByte)
{
    if (!pHandle || !pucBufferAddr) return (s32)CELL_ATRAC_ERROR_API_FAIL;
    if (uiReadByte && uiBufferByte && uiReadByte > uiBufferByte)
        return (s32)CELL_ATRAC_ERROR_READSIZE_OVER_BUFFER;
    AtracSlot* s = slot_of(pHandle);
    if (!s) s = slot_of(0);
    if (!s) return (s32)CELL_ATRAC_ERROR_API_FAIL;

    const u8* guest = vm_base + pucBufferAddr;
    AtracTrackInfo t;
    int rc = atrac_parse_riff(guest, uiReadByte, &t);
    if (rc) {
        fprintf(stderr, "[cellAtrac] SetData: parse failed rc=0x%08X bytes=%u ch=%u ba=%u data_off=%u hex=%02X %02X %02X %02X %02X %02X %02X %02X\n",
                (u32)rc, uiReadByte, t.channels, t.block_align, t.data_off,
                guest[0], guest[1], guest[2], guest[3], guest[4], guest[5], guest[6], guest[7]);
        return rc;
    }

    const u32 total = t.data_off + t.data_bytes;
    if (total > ATRAC_HOST_MAX) return (s32)CELL_ATRAC_ERROR_API_FAIL;

    slot_clear(s);
    s->handle_ea = pHandle;
    s->t = t;
    s->pos = t.first;
    s->next_frame = 0;
    s->pcm_frame = -1;
    s->buf_ea = pucBufferAddr;
    s->buf_size = uiBufferByte ? uiBufferByte : uiReadByte;
    s->file_fed = uiReadByte;
    s->file_total = total;
    s->valid_off = 0;
    s->valid_bytes = uiReadByte;
    s->all_on_mem = (uiReadByte >= total);

    if (s->all_on_mem) {
        s->file = guest;
        s->host = NULL;
    } else {
        s->host = (u8*)calloc(1, total);
        if (!s->host) { slot_clear(s); return (s32)CELL_ATRAC_ERROR_API_FAIL; }
        s->host_cap = total;
        memcpy(s->host, guest, uiReadByte);
        s->file = s->host;
        fprintf(stderr, "[cellAtrac] SetData: streaming %u of %u bytes, ring=%u\n",
                uiReadByte, total, s->buf_size);
    }
    if (puiWorkMemByte) vm_write32(puiWorkMemByte, 0x1000);
    memset(SFA_X(s), 0, sizeof(SfaSlot));   /* [sf-blackhang] log-only */
    memset(SFZ_X(s), 0, sizeof(SfzSlot));   /* [sf-1808voice] log-only */
    SFA(s, "SetData", "ch=%u ba=%u doff=%u first=%d end=%d ls=%d le=%d buf=0x%08X bufsz=%u read=%u total=%u rc=0x0", t.channels, t.block_align, t.data_off, t.first, t.end, t.loop_start, t.loop_end, pucBufferAddr, s->buf_size, uiReadByte, total);
    fprintf(stderr, "[cellAtrac] SetData handle=0x%08X ch=%u frames=%u first=%d end=%d loop=[%d,%d) all_on_mem=%d\n",
            pHandle, t.channels, t.data_bytes / t.block_align, t.first, t.end,
            t.loop_start, t.loop_end, s->all_on_mem);
    return CELL_OK;
}

s32 cellAtracCreateDecoder(u32 pHandle, u32 pucWorkMem, u32 uiPpuThreadPriority,
                           u32 uiSpuThreadPriority)
{
    (void)pucWorkMem; (void)uiPpuThreadPriority; (void)uiSpuThreadPriority;
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (s->dec) return (s32)CELL_ATRAC_ERROR_DECODER_WAS_CREATED;
    int ba = (int)s->t.block_align;
    s->dec = at3p_open((int)s->t.channels, &ba);
    return s->dec ? CELL_OK : (s32)CELL_ATRAC_ERROR_API_FAIL;
}

s32 cellAtracCreateDecoderExt(u32 pHandle, u32 pucWorkMem, u32 uiPpuThreadPriority,
                              u32 pExtRes)
{
    (void)pExtRes;
    return cellAtracCreateDecoder(pHandle, pucWorkMem, uiPpuThreadPriority, 0);
}

s32 cellAtracDeleteDecoder(u32 pHandle)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (sfz_on() && s->t.channels <= 2) {   /* [sf-1808voice] log-only */
        SfzSlot* z = SFZ_X(s);
        fprintf(stderr, "[sf-vzero] summary h=0x%08X ch=%u decode_calls=%u all_zero_calls=%u failed_calls=%u samples=%llu peak=%.5f rms=%.5f%s\n",
                s->handle_ea, s->t.channels, z->calls, z->zero_calls, z->fails, z->samples, z->peak,
                z->samples ? sqrt(z->sumsq / (double)z->samples) : 0.0, (z->calls == 0 && z->fails == 0) ? "  <-- deleted without a single decode call" : "");
    }
    slot_clear(s);
    return CELL_OK;
}

/* One call returns at most one frame's worth of samples per channel,
 * interleaved big-endian floats. */
s32 cellAtracDecode(u32 pHandle, u32 pfOutAddr, u32 puiSamples, u32 puiFinishflag,
                    u32 piRemainFrame)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (!s->dec) return (s32)CELL_ATRAC_ERROR_NO_DECODER;
    if (puiSamples) vm_write32(puiSamples, 0);
    if (s->pos >= (looping(s) ? s->t.loop_end : s->t.end)) {
        if (!looping(s)) {
            if (puiFinishflag) vm_write32(puiFinishflag, 1);
            if (piRemainFrame) vm_write32(piRemainFrame, (u32)remain_frames(s));
            return (s32)CELL_ATRAC_ERROR_ALLDATA_WAS_DECODED;
        }
        s->pos = s->t.loop_start;
        if (s->loop_num > 0) s->loop_num--;
    }
    const s32 limit = looping(s) ? s->t.loop_end : s->t.end;
    const s32 k = s->pos / AT3P_SAMPLES, at = s->pos - k * AT3P_SAMPLES;
    s32 n = AT3P_SAMPLES - at;
    if (n > limit - s->pos) n = limit - s->pos;
    sfa_recheck(s);   /* [sf-blackhang] log-only */
    if (decode_frame(s, k) < 0) {
        if (sfz_on() && s->t.channels <= 2) { SfzSlot* z = SFZ_X(s); z->fails++; if (z->fails <= 8) fprintf(stderr, "[sf-vzero] h=0x%08X ch=%u decode FAILED k=%d pos=%d (rc<0) fed=%u\n", s->handle_ea, s->t.channels, k, s->pos, s->file_fed); }   /* [sf-1808voice] log-only */
        SFA(s, "DecodeNoData", "k=%d next_frame=%d fed=%u", k, s->next_frame, s->file_fed);   /* [sf-blackhang] log-only */
        if (puiFinishflag) vm_write32(puiFinishflag, 0);
        if (piRemainFrame) vm_write32(piRemainFrame, 0);
        return (s32)CELL_ATRAC_ERROR_NODATA_IN_BUFFER;
    }
    const u32 ch = s->t.channels;
    for (s32 i = 0; i < n; i++)
        for (u32 c = 0; c < ch; c++) {
            u32 bits;
            memcpy(&bits, &s->pcm[c][at + i], 4);
            vm_write32(pfOutAddr + ((u32)i * ch + c) * 4, bits);
        }
    if (sfz_on() && ch <= 2) {   /* [sf-1808voice] log-only: PCM exactly as handed to the guest */
        SfzSlot* z = SFZ_X(s); unsigned nz = 0; float pk = 0.f; double sq = 0.0;
        for (s32 i = 0; i < n; i++) for (u32 c = 0; c < ch; c++) { float f = s->pcm[c][at + i]; float a = f < 0 ? -f : f; if (a > 0.f) nz++; if (a > pk) pk = a; sq += (double)f * f; }
        z->calls++; if (nz == 0) z->zero_calls++; z->samples += (unsigned long long)n * ch; z->sumsq += sq; if (pk > z->peak) z->peak = pk;
        if (z->calls <= 12 || (z->calls % 64) == 0)
            fprintf(stderr, "[sf-vzero] h=0x%08X ch=%u call=%u pos=%d n=%d nonzero=%u/%u peak=%.5f rms=%.5f allzero=%d\n",
                    s->handle_ea, ch, z->calls, s->pos, n, nz, (unsigned)n * ch, pk, sqrt(sq / (double)((unsigned)n * ch)), nz == 0);
    }
    s->pos += n;
    ring_release_consumed(s);
    if (puiSamples) vm_write32(puiSamples, (u32)n);
    if (puiFinishflag) vm_write32(puiFinishflag, !looping(s) && s->pos >= s->t.end);
    if (piRemainFrame) vm_write32(piRemainFrame, (u32)remain_frames(s));
    return CELL_OK;
}

s32 cellAtracGetRemainFrame(u32 pHandle, u32 piRemainFrame)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    vm_write32(piRemainFrame, (u32)remain_frames(s));
    return CELL_OK;
}

s32 cellAtracGetChannel(u32 pHandle, u32 puiChannel)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    vm_write32(puiChannel, s->t.channels);
    return CELL_OK;
}

s32 cellAtracGetMaxSample(u32 pHandle, u32 puiMaxSample)
{
    if (!slot_of(pHandle)) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    vm_write32(puiMaxSample, AT3P_SAMPLES);
    return CELL_OK;
}

/* The API counts samples from the first audible one. */
s32 cellAtracGetNextSample(u32 pHandle, u32 puiNextSample)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    const s32 k = s->pos / AT3P_SAMPLES;
    vm_write32(puiNextSample, (u32)(AT3P_SAMPLES - (s->pos - k * AT3P_SAMPLES)));
    return CELL_OK;
}

s32 cellAtracGetSoundInfo(u32 pHandle, u32 piEndSample, u32 piLoopStartSample,
                          u32 piLoopEndSample)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    const AtracTrackInfo* t = &s->t;
    vm_write32(piEndSample, (u32)(t->end - t->first - 1));
    vm_write32(piLoopStartSample, (u32)(t->loop_start < 0 ? -1 : t->loop_start - t->first));
    vm_write32(piLoopEndSample, (u32)(t->loop_end < 0 ? -1 : t->loop_end - t->first - 1));
    return CELL_OK;
}

s32 cellAtracGetNextDecodePosition(u32 pHandle, u32 puiSamplePosition)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (s->pos >= s->t.end) return (s32)CELL_ATRAC_ERROR_ALLDATA_WAS_DECODED;
    vm_write32(puiSamplePosition, (u32)(s->pos - s->t.first));
    return CELL_OK;
}

s32 cellAtracGetBitrate(u32 pHandle, u32 puiBitrate)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    /* kbps: block_align bytes per 2048 samples at 48 kHz. */
    vm_write32(puiBitrate, s->t.block_align * 8u * 48000u / AT3P_SAMPLES / 1000u);
    return CELL_OK;
}

s32 cellAtracGetLoopInfo(u32 pHandle, u32 piLoopNum, u32 puiLoopStatus)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    vm_write32(piLoopNum, (u32)s->loop_num);
    vm_write32(puiLoopStatus, s->t.loop_start >= 0);
    return CELL_OK;
}

s32 cellAtracSetLoopNum(u32 pHandle, s32 iLoopNum)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (s->t.loop_start < 0 && iLoopNum != 0) return (s32)CELL_ATRAC_ERROR_UNSET_LOOP_NUM;
    s->loop_num = iLoopNum;
    return CELL_OK;
}

s32 cellAtracResetPlayPosition(u32 pHandle, u32 uiSample, u32 uiWriteByte)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    const s32 p = s->t.first + (s32)uiSample;
    if (p >= s->t.end) return (s32)CELL_ATRAC_ERROR_ILLEGAL_SAMPLE;
    sfa_recheck(s);   /* [sf-blackhang] log-only */
    const u32 sfa_fed0 = s->file_fed; const s32 sfa_nf0 = s->next_frame;
    const u32 sfa_roff = s->t.data_off + (u32)(p / AT3P_SAMPLES) * s->t.block_align;
    if (!s->all_on_mem && uiWriteByte) {
        const u32 frame = (u32)(p / AT3P_SAMPLES);
        const u32 roff = s->t.data_off + frame * s->t.block_align;
        if (s->host && roff + uiWriteByte <= s->host_cap && s->buf_ea) {
            u32 n = uiWriteByte;
            if (n > s->buf_size) n = s->buf_size;
            memcpy(s->host + roff, vm_base + s->buf_ea, n);
            s->file_fed = roff + n;
            s->valid_off = 0;
            s->valid_bytes = n;
            if (s->file_total && s->file_fed >= s->file_total) s->all_on_mem = 1;
        }
    }
    s->pos = p;
    SFA(s, "ResetPlayPosition", "sample=%u wb=%u roff=%u fed_before=%u fed_after=%u next_frame_before=%d flushed=0 rc=0x0", uiSample, uiWriteByte, sfa_roff, sfa_fed0, s->file_fed, sfa_nf0);   /* [sf-blackhang] log-only */
    return CELL_OK;
}

s32 cellAtracGetStreamDataInfo(u32 pHandle, u32 ppucWritePointer,
                               u32 puiWritableByte, u32 puiReadPosition)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    sfa_recheck(s);   /* [sf-blackhang] log-only */
    ring_release_consumed(s);
    if (s->all_on_mem || (s->file_total && s->file_fed >= s->file_total)) {
        /* [sf-1808voice] SF_ATRAC_ONMEM_OK=1 (default OFF = old behaviour): Strikeforce calls GetStreamDataInfo on every
         * all-on-memory voice clip right after SetData and deletes the decoder WITHOUT decoding when it gets an error back
         * (measured 2026-11-28: 15 of 15 voice clips returned 0x80610341, 0 decode calls, no voice). Nothing is left to add,
         * so report success with zero writable bytes and fill the out-parameters. */
        static int ok_mode = -1; if (ok_mode < 0) { const char* e = getenv("SF_ATRAC_ONMEM_OK"); ok_mode = e ? atoi(e) : 1; /* [goldenG1] default ON; SF_ATRAC_ONMEM_OK=0 restores the old behaviour */ if (ok_mode) fprintf(stderr, "[sf-1808voice] SF_ATRAC_ONMEM_OK=%d: GetStreamDataInfo on an all-on-memory clip returns OK\n", ok_mode); }
        if (ok_mode) {
            if (ppucWritePointer) vm_write32(ppucWritePointer, s->buf_ea);
            if (puiWritableByte) vm_write32(puiWritableByte, 0);
            if (puiReadPosition) vm_write32(puiReadPosition, s->file_total ? s->file_total : s->file_fed);
            SFA(s, "GetStreamDataInfo", "wea_given=0x%08X writable=0 readpos=%u rc=0x0 note=onmem_ok", s->buf_ea, s->file_fed);
            return CELL_OK;
        }
        SFA(s, "GetStreamDataInfo", "wea_given=0x0 writable=0 readpos=%u voff=%u vbytes=%u fed=%u rc=0x%08X", s->file_fed, s->valid_off, s->valid_bytes, s->file_fed, (u32)CELL_ATRAC_ERROR_ALLDATA_IS_ONMEMORY);
        return (s32)CELL_ATRAC_ERROR_ALLDATA_IS_ONMEMORY;
    }
    u32 wea = 0;
    const u32 wr = ring_writable(s, &wea);
    if (ppucWritePointer) vm_write32(ppucWritePointer, wea);
    if (puiWritableByte) vm_write32(puiWritableByte, wr);
    if (puiReadPosition) vm_write32(puiReadPosition, s->file_fed);
    SFA_X(s)->given = wea;   /* [sf-blackhang] log-only */
    SFA(s, "GetStreamDataInfo", "wea_given=0x%08X writable=%u readpos=%u voff=%u vbytes=%u fed=%u rc=0x0", wea, wr, s->file_fed, s->valid_off, s->valid_bytes, s->file_fed);
    return CELL_OK;
}

s32 cellAtracAddStreamData(u32 pHandle, u32 uiAddByte)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    sfa_recheck(s);   /* [sf-blackhang] log-only */
    const u32 sfa_off = s->file_fed;
    if (s->all_on_mem || uiAddByte == 0) { SFA(s, "AddStreamData", "add=%u off=%u wea_given=0x%08X wea_used=0x0 voff=%u vbytes=%u fed_after=%u rc=0x0 fnv=0x0 note=%s", uiAddByte, sfa_off, SFA_X(s)->given, s->valid_off, s->valid_bytes, s->file_fed, s->all_on_mem ? "all_on_mem" : "zero_add"); return CELL_OK; }
    u32 wea = 0;
    const u32 wr = ring_writable(s, &wea);
    if (uiAddByte > wr) { SFA(s, "AddStreamData", "add=%u off=%u wea_given=0x%08X wea_used=0x%08X voff=%u vbytes=%u fed_after=%u rc=0x%08X fnv=0x0 writable=%u", uiAddByte, sfa_off, SFA_X(s)->given, wea, s->valid_off, s->valid_bytes, s->file_fed, (u32)CELL_ATRAC_ERROR_ADD_DATA_IS_TOO_BIG, wr); return (s32)CELL_ATRAC_ERROR_ADD_DATA_IS_TOO_BIG; }
    if (s->host) {
        if (s->file_fed + uiAddByte > s->host_cap) {
            SFA(s, "AddStreamData", "add=%u off=%u wea_given=0x%08X wea_used=0x%08X voff=%u vbytes=%u fed_after=%u rc=0x%08X fnv=0x0 note=host_cap", uiAddByte, sfa_off, SFA_X(s)->given, wea, s->valid_off, s->valid_bytes, s->file_fed, (u32)CELL_ATRAC_ERROR_ADD_DATA_IS_TOO_BIG);
            return (s32)CELL_ATRAC_ERROR_ADD_DATA_IS_TOO_BIG;
        }
        memcpy(s->host + s->file_fed, vm_base + wea, uiAddByte);
    }
    s->file_fed += uiAddByte;
    s->valid_bytes += uiAddByte;
    if (s->file_total && s->file_fed >= s->file_total) s->all_on_mem = 1;
    if (sfa_on()) {   /* [sf-blackhang] log-only */
        SFA(s, "AddStreamData", "add=%u off=%u wea_given=0x%08X wea_used=0x%08X voff=%u vbytes=%u fed_after=%u rc=0x0 fnv=0x%08X", uiAddByte, sfa_off, SFA_X(s)->given, wea, s->valid_off, s->valid_bytes, s->file_fed, sfa_fnv(vm_base + wea, uiAddByte));
        SfaSlot* x = SFA_X(s); x->ra_wea = wea; x->ra_len = uiAddByte; x->ra_off = sfa_off; x->ra_pending = 1;
    }
    return CELL_OK;
}

s32 cellAtracGetVacantSize(u32 pHandle, u32 puiVacantSize)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    ring_release_consumed(s);
    if (s->all_on_mem) {
        if (puiVacantSize) vm_write32(puiVacantSize, 0);
        return CELL_OK;
    }
    if (puiVacantSize) vm_write32(puiVacantSize, ring_writable(s, NULL));
    return CELL_OK;
}

s32 cellAtracIsSecondBufferNeeded(u32 pHandle)
{
    if (!slot_of(pHandle)) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    /* The host linear copy removes the need for a second guest buffer. */
    return 0;
}

s32 cellAtracGetSecondBufferInfo(u32 pHandle, u32 puiReadPosition, u32 puiDataByte)
{
    if (!slot_of(pHandle)) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (puiReadPosition) vm_write32(puiReadPosition, 0);
    if (puiDataByte) vm_write32(puiDataByte, 0);
    return (s32)CELL_ATRAC_ERROR_NONEED_SECOND_BUFFER;
}

s32 cellAtracSetSecondBuffer(u32 pHandle, u32 pucSecondBufferAddr,
                             u32 uiSecondBufferByte)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    s->second_ea = pucSecondBufferAddr;
    s->second_size = uiSecondBufferByte;
    return CELL_OK;
}

s32 cellAtracGetBufferInfoForResetting(u32 pHandle, u32 uiSample, u32 pBufferInfo)
{
    AtracSlot* s = slot_of(pHandle);
    if (!s) return (s32)CELL_ATRAC_ERROR_UNSET_DATA;
    if (!pBufferInfo) return (s32)CELL_ATRAC_ERROR_API_FAIL;
    const s32 p = s->t.first + (s32)uiSample;
    if (p >= s->t.end) return (s32)CELL_ATRAC_ERROR_ILLEGAL_SAMPLE;
    const u32 frame = (u32)(p / AT3P_SAMPLES);
    const u32 roff = s->t.data_off + frame * s->t.block_align;
    if (s->all_on_mem) {
        vm_write32(pBufferInfo + 0, s->buf_ea);
        vm_write32(pBufferInfo + 4, 0);
        vm_write32(pBufferInfo + 8, 0);
        vm_write32(pBufferInfo + 12, 0);
        return CELL_OK;
    }
    vm_write32(pBufferInfo + 0, s->buf_ea);
    vm_write32(pBufferInfo + 4, s->buf_size);
    vm_write32(pBufferInfo + 8, s->t.block_align);
    vm_write32(pBufferInfo + 12, roff);
    SFA(s, "GetBufferInfoForResetting", "sample=%u info_wea=0x%08X info_bytes=%u info_min=%u info_readpos=%u rc=0x0", uiSample, s->buf_ea, s->buf_size, s->t.block_align, roff);   /* [sf-blackhang] log-only */
    return CELL_OK;
}
