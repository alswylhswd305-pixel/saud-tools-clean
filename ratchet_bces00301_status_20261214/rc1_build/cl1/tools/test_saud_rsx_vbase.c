/* test_saud_rsx_vbase.c -- test of cl1/src/saud_rsx_vbase.inc with a made-up rsx_state (Claude, 2026-12-07).
 * Build and run: cl1\tools\test_saud_rsx_vbase.bat   (prints ALL OK, exit 0)
 * Argument "off" runs the kill-switch half (the .bat runs the exe twice: plain, and with SAUD_VBASE_OFF=1 + "off"). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int u32;
#define RSX_MAX_VERTEX_ATTRIBS 16
typedef struct rsx_vertex_attrib { u32 format, offset, stride, size, type, frequency; int enabled; } rsx_vertex_attrib;
typedef struct rsx_state { rsx_vertex_attrib vertex_attribs[RSX_MAX_VERTEX_ATTRIBS]; int vertex_dirty; } rsx_state;

#include "../src/saud_rsx_vbase.inc"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* what the generated copy does for an array offset register write */
static void write_offset(rsx_state* st, u32 i, u32 data) { st->vertex_attribs[i].offset = data; saud_vbase_set_raw(st, i, data); }

int main(int argc, char** argv)
{
    rsx_state st; memset(&st, 0, sizeof st);
    saud_vbase_reset();
    st.vertex_attribs[0].stride = 20; st.vertex_attribs[1].stride = 20; st.vertex_attribs[4].stride = 4;

    if (argc > 1 && !strcmp(argv[1], "off")) {               /* SAUD_VBASE_OFF=1: registers ignored, as before */
        write_offset(&st, 0, 0); write_offset(&st, 1, 8);
        CHECK(saud_vbase_write(&st, 0x1738, 0x0CBB8260u) == 0);     /* not handled -> old path */
        CHECK(st.vertex_attribs[0].offset == 0 && st.vertex_attribs[1].offset == 8);
        CHECK(saud_vbase_write(&st, 0x173C, 5) == 0);
        saud_vbase_draw(&st, 1);
        CHECK(st.vertex_attribs[0].offset == 0 && st.vertex_attribs[1].offset == 8);
        write_offset(&st, 1, 0x80000010u);
        CHECK(st.vertex_attribs[1].offset == 0x80000010u);
        printf(fails ? "FAILED (%d)\n" : "ALL OK (off)\n", fails);
        return fails ? 1 : 0;
    }

    /* 1. no base: the game's values pass through unchanged, also with bits 28..30 set */
    write_offset(&st, 0, 0x00123456u); write_offset(&st, 1, 0x80000008u); write_offset(&st, 2, 0x7FFFFFF0u);
    CHECK(st.vertex_attribs[0].offset == 0x00123456u);
    CHECK(st.vertex_attribs[1].offset == 0x80000008u);
    CHECK(st.vertex_attribs[2].offset == 0x7FFFFFF0u);

    /* 2. the Quest for Booty pattern: arrays at 0, 8 (local) and a main array; base = the mesh's vertex block */
    write_offset(&st, 0, 0); write_offset(&st, 1, 8); write_offset(&st, 2, 0x8000000Cu);
    CHECK(saud_vbase_write(&st, 0x1738, 0x0CBB8260u) == 1);
    CHECK(st.vertex_attribs[0].offset == 0x0CBB8260u);
    CHECK(st.vertex_attribs[1].offset == 0x0CBB8268u);
    CHECK(st.vertex_attribs[2].offset == 0x8CBB826Cu);             /* location bit kept */
    CHECK(st.vertex_dirty == 1);

    /* 3. order does not matter: offsets written after the base are resolved too */
    write_offset(&st, 3, 0x10);
    CHECK(st.vertex_attribs[3].offset == 0x0CBB8270u);

    /* 4. next mesh: only the base changes */
    saud_vbase_write(&st, 0x1738, 0x0CBB8788u);
    CHECK(st.vertex_attribs[0].offset == 0x0CBB8788u && st.vertex_attribs[1].offset == 0x0CBB8790u);

    /* 5. base + offset wraps at 2^28 (a stream placed "below" the base) */
    write_offset(&st, 4, 0x0F000000u);
    saud_vbase_write(&st, 0x1738, 0x02000000u);
    CHECK(st.vertex_attribs[4].offset == 0x01000000u);
    CHECK(st.vertex_attribs[0].offset == 0x02000000u);

    /* 6. base back to 0: the game's own values again */
    saud_vbase_write(&st, 0x1738, 0);
    CHECK(st.vertex_attribs[0].offset == 0 && st.vertex_attribs[1].offset == 8 && st.vertex_attribs[4].offset == 0x0F000000u);

    /* 7. base index: used by indexed draws only, as index * stride of each array */
    saud_vbase_write(&st, 0x1738, 0x00100000u);
    saud_vbase_write(&st, 0x173C, 3);
    CHECK(st.vertex_attribs[0].offset == 0x00100000u);             /* not folded until an indexed draw */
    saud_vbase_draw(&st, 1);
    CHECK(st.vertex_attribs[0].offset == 0x00100000u + 3 * 20);
    CHECK(st.vertex_attribs[1].offset == 0x00100008u + 3 * 20);
    write_offset(&st, 4, 0x40);                                    /* written while folded: resolved the same way */
    CHECK(st.vertex_attribs[4].offset == 0x00100040u + 3 * 4);
    st.vertex_attribs[0].stride = 28;                              /* format register changed the stride */
    saud_vbase_draw(&st, 1);
    CHECK(st.vertex_attribs[0].offset == 0x00100000u + 3 * 28);
    saud_vbase_draw(&st, 0);                                       /* array draw: no base index */
    CHECK(st.vertex_attribs[0].offset == 0x00100000u && st.vertex_attribs[4].offset == 0x00100040u);
    saud_vbase_draw(&st, 1);
    saud_vbase_write(&st, 0x173C, 0);                              /* base index cleared */
    CHECK(st.vertex_attribs[0].offset == 0x00100000u);
    saud_vbase_draw(&st, 1);
    CHECK(st.vertex_attribs[0].offset == 0x00100000u);

    /* 8. a state reset forgets everything */
    saud_vbase_reset(); memset(&st, 0, sizeof st);
    write_offset(&st, 0, 0x20);
    CHECK(st.vertex_attribs[0].offset == 0x20);

    printf(fails ? "FAILED (%d)\n" : "ALL OK\n", fails);
    return fails ? 1 : 0;
}
