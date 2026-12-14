/* saud_rsx_skipfp_list.inc -- BCES00301 side builds only (Claude, 2026-12-08).  Own code.
 *
 * Same diagnostic switch as saud_rsx_skipfp.inc (side exe cl1l), but SAUD_SKIP_FP may name up to 8 fragment programs:
 *   SAUD_SKIP_FP=0x01383941,0x01387E81        (separators: comma, semicolon or space; hex, 0x optional)
 * Why: in run wb12080939_b_deckskip skipping 0x01383941 removed 601+ draws but the deck still looked like water; the same
 * 71-vertex mesh is drawn a second time with fragment program 0x01387E81 (RenderDoc op396), so both passes must go.
 * One value behaves exactly like cl1l's switch (same log lines; checked by tools\test_skipfp_list.py, which compiles
 * both .inc files against the same stub and compares their output). A value that cannot be read ends the list and is
 * reported; more than 8 values: the rest is reported and ignored. Unset (default) = no change at all.
 * Included only by cl1\src\saud_rsx_commands_bces00301_m.c (make_rsx_commands_copy.py --skipfp --skipfp-inc ...).
 */
#define SAUD_SKIPFP_MAX 8
static int saud_skipfp(const rsx_state* state)
{
    static int init = 0;
    static int n = 0;
    static u32 want[SAUD_SKIPFP_MAX];
    static unsigned long long skipped[SAUD_SKIPFP_MAX];
    int i;
    if (!init) {
        const char* e = getenv("SAUD_SKIP_FP");
        init = 1;
        while (e && *e) {
            char* end;
            unsigned long v;
            while (*e == ',' || *e == ';' || *e == ' ') e++;
            if (!*e) break;
            if (n == SAUD_SKIPFP_MAX) {
                fprintf(stderr, "[saud-skipfp] more than %d values: ignored from '%s'\n", SAUD_SKIPFP_MAX, e);
                break;
            }
            v = strtoul(e, &end, 16);
            if (end == e || v == 0 || (*end && *end != ',' && *end != ';' && *end != ' ')) {
                fprintf(stderr, "[saud-skipfp] cannot read '%s': the list ends here\n", e);
                break;
            }
            want[n++] = (u32)v;
            e = end;
        }
        for (i = 0; i < n; i++)
            fprintf(stderr, "[saud-skipfp] ON: draws with fragment program 0x%08X are not drawn\n", want[i]);
    }
    for (i = 0; i < n; i++) {
        if (state->shader_program == want[i] || state->fragment_program_addr == (want[i] & ~0x3u)) {
            if ((skipped[i]++ % 600) == 0)
                fprintf(stderr, "[saud-skipfp] skipped %llu draws with fragment program 0x%08X\n", skipped[i], want[i]);
            return 1;
        }
    }
    return 0;
}
