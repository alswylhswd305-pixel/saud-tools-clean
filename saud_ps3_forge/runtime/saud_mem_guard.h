/*
 * Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * saud_mem_guard.h -- Clean-room C11 runtime memory auditor for recompiled PS3 builds.
 *
 * Features:
 *   - Watchpoint regions (log reads/writes, protect read-only ranges, enforce alignment)
 *   - Canary guard words around sensitive buffers and stacks
 *   - Guest address bounds checking (out-of-bounds write detection)
 *   - Fixed-capacity ring buffer logging (seq, timestamp_ns, pc_va, func_name, op,
 *     guest_addr, size, old_val, new_val, violation, region) to JSONL or CSV
 *   - First-violation latch with immediate trace flush and optional halt callback
 *
 * Usage:
 *   Include this header in a side integration translation unit without modifying
 *   original game source files. All functions are static inline so no separate
 *   library build is required.
 */
#ifndef SAUD_MEM_GUARD_H
#define SAUD_MEM_GUARD_H

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifndef SAUD_MG_RING_CAP
#define SAUD_MG_RING_CAP 4096u
#endif

#ifndef SAUD_MG_MAX_WATCHES
#define SAUD_MG_MAX_WATCHES 64u
#endif

#ifndef SAUD_MG_MAX_CANARIES
#define SAUD_MG_MAX_CANARIES 64u
#endif

#define SAUD_MG_WATCH_READ     (1u << 0)
#define SAUD_MG_WATCH_WRITE    (1u << 1)
#define SAUD_MG_PROTECT_WRITE  (1u << 2)
#define SAUD_MG_REQUIRE_ALIGN  (1u << 3)

typedef enum saud_mg_op {
    SAUD_MG_OP_READ = 0,
    SAUD_MG_OP_WRITE = 1,
    SAUD_MG_OP_CANARY = 2
} saud_mg_op_t;

typedef enum saud_mg_violation {
    SAUD_MG_OK = 0,
    SAUD_MG_VIOL_PROTECTED_WRITE = 1,
    SAUD_MG_VIOL_OOB_WRITE = 2,
    SAUD_MG_VIOL_UNALIGNED = 3,
    SAUD_MG_VIOL_CANARY_BROKEN = 4
} saud_mg_violation_t;

typedef struct saud_mg_watch {
    const char *name;
    uint32_t start_va;
    uint32_t size;
    uint32_t flags;
} saud_mg_watch_t;

typedef struct saud_mg_canary {
    const char *name;
    uint32_t guest_va;
    const uint64_t *host_ptr;
    uint64_t expected;
    bool tripped;
} saud_mg_canary_t;

typedef struct saud_mg_event {
    uint64_t seq;
    uint64_t timestamp_ns;
    uint32_t pc_va;
    const char *func_name;
    saud_mg_op_t op;
    uint32_t guest_addr;
    uint32_t size;
    uint64_t old_val;
    uint64_t new_val;
    saud_mg_violation_t violation;
    const char *region_name;
} saud_mg_event_t;

struct saud_mg_ctx;
typedef void (*saud_mg_halt_fn)(struct saud_mg_ctx *ctx, const saud_mg_event_t *ev);

typedef struct saud_mg_ctx {
    saud_mg_watch_t watches[SAUD_MG_MAX_WATCHES];
    uint32_t watch_count;

    saud_mg_canary_t canaries[SAUD_MG_MAX_CANARIES];
    uint32_t canary_count;

    bool bounds_enabled;
    uint32_t guest_min_va;
    uint32_t guest_max_va;

    saud_mg_event_t ring[SAUD_MG_RING_CAP];
    uint64_t total_events;

    bool has_violation;
    uint64_t first_violation_seq;
    saud_mg_event_t first_violation;

    const char *trace_path;
    bool halt_on_first_violation;
    saud_mg_halt_fn on_violation;
} saud_mg_ctx_t;

static inline uint64_t saud_mg_now_ns(void) {
#if defined(TIME_UTC)
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) == TIME_UTC) {
        return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    }
#endif
    return (uint64_t)clock() * (1000000000ull / (uint64_t)CLOCKS_PER_SEC);
}

static inline const char *saud_mg_op_str(saud_mg_op_t op) {
    switch (op) {
        case SAUD_MG_OP_READ:   return "READ";
        case SAUD_MG_OP_WRITE:  return "WRITE";
        case SAUD_MG_OP_CANARY: return "CANARY";
        default:                return "UNKNOWN";
    }
}

static inline const char *saud_mg_viol_str(saud_mg_violation_t v) {
    switch (v) {
        case SAUD_MG_OK:                   return "OK";
        case SAUD_MG_VIOL_PROTECTED_WRITE: return "PROTECTED_WRITE";
        case SAUD_MG_VIOL_OOB_WRITE:       return "OUT_OF_BOUNDS_WRITE";
        case SAUD_MG_VIOL_UNALIGNED:       return "UNALIGNED_ACCESS";
        case SAUD_MG_VIOL_CANARY_BROKEN:   return "CANARY_CORRUPTED";
        default:                           return "UNKNOWN";
    }
}

static inline void saud_mg_init(saud_mg_ctx_t *ctx, const char *trace_path, bool halt_on_first) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->trace_path = trace_path;
    ctx->halt_on_first_violation = halt_on_first;
}

static inline void saud_mg_set_guest_bounds(saud_mg_ctx_t *ctx, uint32_t min_va, uint32_t max_va) {
    ctx->bounds_enabled = true;
    ctx->guest_min_va = min_va;
    ctx->guest_max_va = max_va;
}

static inline bool saud_mg_add_watch(saud_mg_ctx_t *ctx, const char *name,
                                     uint32_t start_va, uint32_t size, uint32_t flags) {
    if (ctx->watch_count >= SAUD_MG_MAX_WATCHES || size == 0u) {
        return false;
    }
    saud_mg_watch_t *w = &ctx->watches[ctx->watch_count++];
    w->name = name ? name : "watch";
    w->start_va = start_va;
    w->size = size;
    w->flags = flags;
    return true;
}

static inline bool saud_mg_add_canary(saud_mg_ctx_t *ctx, const char *name,
                                      uint32_t guest_va, uint64_t *host_ptr, uint64_t magic) {
    if (ctx->canary_count >= SAUD_MG_MAX_CANARIES || !host_ptr) {
        return false;
    }
    *host_ptr = magic;
    saud_mg_canary_t *c = &ctx->canaries[ctx->canary_count++];
    c->name = name ? name : "canary";
    c->guest_va = guest_va;
    c->host_ptr = host_ptr;
    c->expected = magic;
    c->tripped = false;
    return true;
}

static inline bool saud_mg_flush_jsonl(const saud_mg_ctx_t *ctx, const char *path_override) {
    const char *path = path_override ? path_override : ctx->trace_path;
    if (!path) {
        return false;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return false;
    }
    uint64_t count = ctx->total_events < SAUD_MG_RING_CAP ? ctx->total_events : SAUD_MG_RING_CAP;
    uint64_t start = ctx->total_events > SAUD_MG_RING_CAP ? (ctx->total_events - SAUD_MG_RING_CAP) : 0ull;
    for (uint64_t i = 0; i < count; ++i) {
        const saud_mg_event_t *e = &ctx->ring[(start + i) % SAUD_MG_RING_CAP];
        fprintf(fp,
                "{\"seq\":%" PRIu64 ",\"timestamp_ns\":%" PRIu64
                ",\"pc_va\":\"0x%08" PRIX32 "\",\"func_name\":\"%s\""
                ",\"op\":\"%s\",\"guest_addr\":\"0x%08" PRIX32 "\",\"size\":%" PRIu32
                ",\"old_val\":\"0x%016" PRIX64 "\",\"new_val\":\"0x%016" PRIX64 "\""
                ",\"violation\":\"%s\",\"region\":\"%s\"}\n",
                e->seq, e->timestamp_ns, e->pc_va,
                e->func_name ? e->func_name : "",
                saud_mg_op_str(e->op), e->guest_addr, e->size,
                e->old_val, e->new_val,
                saud_mg_viol_str(e->violation),
                e->region_name ? e->region_name : "");
    }
    fclose(fp);
    return true;
}

static inline bool saud_mg_flush_csv(const saud_mg_ctx_t *ctx, const char *path) {
    if (!path) {
        return false;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return false;
    }
    fprintf(fp, "seq,timestamp_ns,pc_va,func_name,op,guest_addr,size,old_val,new_val,violation,region\n");
    uint64_t count = ctx->total_events < SAUD_MG_RING_CAP ? ctx->total_events : SAUD_MG_RING_CAP;
    uint64_t start = ctx->total_events > SAUD_MG_RING_CAP ? (ctx->total_events - SAUD_MG_RING_CAP) : 0ull;
    for (uint64_t i = 0; i < count; ++i) {
        const saud_mg_event_t *e = &ctx->ring[(start + i) % SAUD_MG_RING_CAP];
        fprintf(fp,
                "%" PRIu64 ",%" PRIu64 ",0x%08" PRIX32 ",%s,%s,0x%08" PRIX32 ",%" PRIu32
                ",0x%016" PRIX64 ",0x%016" PRIX64 ",%s,%s\n",
                e->seq, e->timestamp_ns, e->pc_va,
                e->func_name ? e->func_name : "",
                saud_mg_op_str(e->op), e->guest_addr, e->size,
                e->old_val, e->new_val,
                saud_mg_viol_str(e->violation),
                e->region_name ? e->region_name : "");
    }
    fclose(fp);
    return true;
}

static inline saud_mg_violation_t saud_mg_record(saud_mg_ctx_t *ctx, uint32_t pc_va,
                                                 const char *func_name, saud_mg_op_t op,
                                                 uint32_t guest_addr, uint32_t size,
                                                 uint64_t old_val, uint64_t new_val,
                                                 saud_mg_violation_t viol, const char *region) {
    uint64_t seq = ++ctx->total_events;
    saud_mg_event_t *slot = &ctx->ring[(seq - 1ull) % SAUD_MG_RING_CAP];
    slot->seq = seq;
    slot->timestamp_ns = saud_mg_now_ns();
    slot->pc_va = pc_va;
    slot->func_name = func_name ? func_name : "";
    slot->op = op;
    slot->guest_addr = guest_addr;
    slot->size = size;
    slot->old_val = old_val;
    slot->new_val = new_val;
    slot->violation = viol;
    slot->region_name = region ? region : "";

    if (viol != SAUD_MG_OK && !ctx->has_violation) {
        ctx->has_violation = true;
        ctx->first_violation_seq = seq;
        ctx->first_violation = *slot;
        if (ctx->trace_path) {
            saud_mg_flush_jsonl(ctx, NULL);
        }
        if (ctx->halt_on_first_violation && ctx->on_violation) {
            ctx->on_violation(ctx, slot);
        }
    }
    return viol;
}

static inline bool saud_mg_range_overlaps(uint32_t a_lo, uint32_t a_sz, uint32_t b_lo, uint32_t b_sz) {
    uint64_t a_hi = (uint64_t)a_lo + (uint64_t)a_sz;
    uint64_t b_hi = (uint64_t)b_lo + (uint64_t)b_sz;
    return (uint64_t)a_lo < b_hi && (uint64_t)b_lo < a_hi;
}

static inline saud_mg_violation_t saud_mg_check_canaries(saud_mg_ctx_t *ctx, uint32_t pc_va, const char *func_name) {
    for (uint32_t i = 0; i < ctx->canary_count; ++i) {
        saud_mg_canary_t *c = &ctx->canaries[i];
        if (!c->tripped && *c->host_ptr != c->expected) {
            c->tripped = true;
            return saud_mg_record(ctx, pc_va, func_name, SAUD_MG_OP_CANARY,
                                  c->guest_va, 8u, c->expected, *c->host_ptr,
                                  SAUD_MG_VIOL_CANARY_BROKEN, c->name);
        }
    }
    return SAUD_MG_OK;
}

static inline saud_mg_violation_t saud_mg_on_read(saud_mg_ctx_t *ctx, uint32_t pc_va,
                                                  const char *func_name, uint32_t guest_addr,
                                                  uint32_t size, uint64_t val) {
    for (uint32_t i = 0; i < ctx->watch_count; ++i) {
        const saud_mg_watch_t *w = &ctx->watches[i];
        if (saud_mg_range_overlaps(guest_addr, size, w->start_va, w->size)) {
            saud_mg_violation_t viol = SAUD_MG_OK;
            if ((w->flags & SAUD_MG_REQUIRE_ALIGN) && size > 1u && (guest_addr % size) != 0u) {
                viol = SAUD_MG_VIOL_UNALIGNED;
            }
            if ((w->flags & SAUD_MG_WATCH_READ) || viol != SAUD_MG_OK) {
                return saud_mg_record(ctx, pc_va, func_name, SAUD_MG_OP_READ,
                                      guest_addr, size, val, val, viol, w->name);
            }
        }
    }
    return SAUD_MG_OK;
}

static inline saud_mg_violation_t saud_mg_on_write(saud_mg_ctx_t *ctx, uint32_t pc_va,
                                                   const char *func_name, uint32_t guest_addr,
                                                   uint32_t size, uint64_t old_val, uint64_t new_val) {
    if (ctx->bounds_enabled) {
        uint64_t end_va = (uint64_t)guest_addr + (uint64_t)size;
        if (guest_addr < ctx->guest_min_va || end_va > (uint64_t)ctx->guest_max_va) {
            return saud_mg_record(ctx, pc_va, func_name, SAUD_MG_OP_WRITE,
                                  guest_addr, size, old_val, new_val,
                                  SAUD_MG_VIOL_OOB_WRITE, "guest_bounds");
        }
    }
    for (uint32_t i = 0; i < ctx->watch_count; ++i) {
        const saud_mg_watch_t *w = &ctx->watches[i];
        if (saud_mg_range_overlaps(guest_addr, size, w->start_va, w->size)) {
            saud_mg_violation_t viol = SAUD_MG_OK;
            if (w->flags & SAUD_MG_PROTECT_WRITE) {
                viol = SAUD_MG_VIOL_PROTECTED_WRITE;
            } else if ((w->flags & SAUD_MG_REQUIRE_ALIGN) && size > 1u && (guest_addr % size) != 0u) {
                viol = SAUD_MG_VIOL_UNALIGNED;
            }
            if ((w->flags & SAUD_MG_WATCH_WRITE) || viol != SAUD_MG_OK) {
                saud_mg_record(ctx, pc_va, func_name, SAUD_MG_OP_WRITE,
                               guest_addr, size, old_val, new_val, viol, w->name);
                if (viol != SAUD_MG_OK) {
                    return viol;
                }
            }
        }
    }
    return saud_mg_check_canaries(ctx, pc_va, func_name);
}

#endif /* SAUD_MEM_GUARD_H */
