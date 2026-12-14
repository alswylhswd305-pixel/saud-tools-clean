/* saud_rsx_skipfp.inc -- BCES00301 side builds only (Claude, 2026-12-08).  Own code.
 *
 * Diagnostic switch for the Water Boundary A -> B -> A runs:
 *   SAUD_SKIP_FP=<hex fragment program value, as RSX_CAP manifests print it, e.g. 0x01383941>
 * Draws whose NV4097_SET_SHADER_PROGRAM value (or its offset without the 2 location bits) equals it are NOT sent to
 * the backend, so what is under that surface shows.  Unset (default) = no change at all.
 * Why not the backend's FP_KILL: it looks for the text "PSOut _po;" in the generated pixel shader, but the decompiler
 * this build links (ps3recomp\libs\video\rsx_fp_decompiler.c:1306) writes "PSOutput _out;", so FP_KILL never fires
 * (0 "[FPKILL]" lines in run wb12080920_b_deckfp).
 * Included only by cl1\src\saud_rsx_commands_bces00301_l.c (make_rsx_commands_copy.py --skipfp).
 */
static int saud_skipfp(const rsx_state* state)
{
    static int init = 0;
    static u32 want = 0;
    static unsigned long long skipped = 0;
    if (!init) {
        const char* e = getenv("SAUD_SKIP_FP");
        want = e ? (u32)strtoul(e, NULL, 16) : 0;
        init = 1;
        if (want) fprintf(stderr, "[saud-skipfp] ON: draws with fragment program 0x%08X are not drawn\n", want);
    }
    if (!want) return 0;
    if (state->shader_program != want && state->fragment_program_addr != (want & ~0x3u)) return 0;
    if ((skipped++ % 600) == 0)
        fprintf(stderr, "[saud-skipfp] skipped %llu draws with fragment program 0x%08X\n", skipped, want);
    return 1;
}
