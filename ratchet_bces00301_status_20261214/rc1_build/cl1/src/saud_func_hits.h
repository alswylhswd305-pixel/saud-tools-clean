/* saud_func_hits.h -- BCES00301 side builds only (Claude, 2026-12-08).  Own code.
 *
 * Per-function hit counter for the SAUD Hub "Live" box (design: sfauto\tools\saud_hub\LIVE_MODE_DESIGN.md).
 * cl1\tools\make_hits_copy.py writes COPIES of the lifted ppu_recomp_*.cpp with one line at the top of every
 * `void func_XXXXXXXX(ppu_context* ctx) {`:   SAUD_HIT(0xXXXXXXXX);
 * The originals and the shared runtime are not changed.  Off unless the environment has SAUD_FUNC_HITS=1;
 * cost when off: one load of g_saud_hits_on and one predictable branch per function call.
 * Implementation and the file it writes: cl1\src\saud_func_hits.c.
 */
#ifndef SAUD_FUNC_HITS_H
#define SAUD_FUNC_HITS_H
#ifdef __cplusplus
extern "C" {
#endif

extern volatile int g_saud_hits_on;
void saud_hit_slow(unsigned int guest_addr);

#if defined(__clang__) || defined(__GNUC__)
#define SAUD_HITS_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define SAUD_HITS_UNLIKELY(x) (x)
#endif

#define SAUD_HIT(addr) do { if (SAUD_HITS_UNLIKELY(g_saud_hits_on)) saud_hit_slow((unsigned int)(addr)); } while (0)

#ifdef __cplusplus
}
#endif
#endif
