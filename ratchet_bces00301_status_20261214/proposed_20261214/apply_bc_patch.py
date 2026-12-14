# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""apply_bc_patch.py -- apply the [saud-blendcolor] change to the two SIDE COPIES in src\\ (never to an original).
Each anchor must occur exactly the expected number of times, else nothing is written.
A backup of each copy is written first (.bak_20261214_pre_bc); an existing backup is never overwritten.

  py -3.12 -I apply_bc_patch.py
"""
import hashlib
import os
import shutil
import sys

W = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")   # side copies live next to this script (path made relative for publication)
CM = os.path.join(W, "saud_rsx_commands_bces00301_m_bc.c")
BK = os.path.join(W, "saud_rsx_d3d12_backend_bc.c")
TAG = "[saud-blendcolor]"

# ---------------------------------------------------------------- commands copy
CM_ANCHOR = """    if (method == NV4097_SET_BLEND_EQUATION) {
        state->blend_equation = data;
        state->blend_dirty = 1;
        return 0;
    }
"""
CM_ADD = """    /* [saud-blendcolor 2026-12-14] NV4097_SET_BLEND_COLOR (0x031C) and SET_BLEND_COLOR2 (0x037C): the constant
     * that the CONSTANT_COLOR / CONSTANT_ALPHA blend factors (0x8001..0x8004) multiply by. This file dropped both,
     * so D3D12 blended with its default factor 1 and the sea surface (BCES00301 ship deck, RenderDoc eid 23662,
     * src CONSTANT_COLOR / dst ONE_MINUS_CONSTANT_COLOR) replaced the deck. The value is kept outside rsx_state
     * like the sf-1805 registers; the backend copies it into each draw record. No return: anything that ran for
     * this method before still runs. Method numbers: ps3recomp rsx_commands.h / rsx_draw_engine.c (MIT). */
    if (method == 0x031C || method == 0x037C) {
        extern volatile unsigned g_saud_bc_color, g_saud_bc_color2, g_saud_bc_writes;
        volatile unsigned* r = method == 0x031C ? &g_saud_bc_color : &g_saud_bc_color2;
        { static int _n = 0;
          if (*r != data && _n < 48) { _n++;
              fprintf(stderr, "[saud-blendcolor] m=0x%04X = 0x%08X (surface fmt 0x%X)\\n", method, data, state->surface_format); } }
        *r = data;
        g_saud_bc_writes++;
    }
"""

# ---------------------------------------------------------------- backend copy
BK_STRUCT_ANCHOR = """    u32   fpk1803;      /* extra FP pipeline key: texcc 2D bits + WPOS window convention */
} D3D12DrawRecord;
"""
BK_STRUCT_NEW = """    u32   fpk1803;      /* extra FP pipeline key: texcc 2D bits + WPOS window convention */
    /* [saud-blendcolor] the blend constant at record time; bc_use = this draw's blend uses it */
    int   bc_use;
    float bc_k[4];
} D3D12DrawRecord;
"""

BK_HELPER_ANCHOR = "static u32 rsx_blend_key(const rsx_state* st, int enable)\n"
BK_HELPER_ADD = """/* [saud-blendcolor 2026-12-14] The RSX blend constant (SET_BLEND_COLOR 0x031C, SET_BLEND_COLOR2 0x037C), written
 * by the commands layer. gl_blend_factor_d3d maps CONSTANT_COLOR/ALPHA to D3D12_BLEND_(INV_)BLEND_FACTOR, but
 * nothing ever set the D3D12 blend factor, so those draws blended with the default 1 (BCES00301: the sea surface
 * replaced the ship deck). Unpack as ps3recomp's own draw engine does (rsx_draw_engine.c, MIT): A8R8G8B8 in
 * BLEND_COLOR; on a 16-bit-float target R,G in BLEND_COLOR and B,A in BLEND_COLOR2, 16 bits a channel.
 * SAUD_BLENDCOLOR_OFF=1 = old behaviour (no OMSetBlendFactor call at all). */
volatile unsigned g_saud_bc_color = 0, g_saud_bc_color2 = 0, g_saud_bc_writes = 0;
static unsigned long long s_saud_bc_draws = 0, s_saud_bc_fp16 = 0, s_saud_bc_alpha_only = 0;
static int saud_bc_on(void)
{
    static int v = -1;
    if (v < 0) {
        const char* e = getenv("SAUD_BLENDCOLOR_OFF");
        v = !(e && e[0] == '1');
        fprintf(stderr, "[saud-blendcolor] %s (SAUD_BLENDCOLOR_OFF=%s)\\n", v ? "ON" : "OFF", e ? e : "unset");
    }
    return v;
}
static int saud_bc_is_const(u32 f) { f &= 0xFFFFu; return f >= 0x8001u && f <= 0x8004u; }
"""

BK_RECORD_FN = """/* [saud-blendcolor] called at record time, after blend_key, rt_off and rt_fmt are set. */
static void saud_bc_record(D3D12DrawRecord* dr, const rsx_state* st)
{
    dr->bc_use = 0;
    if (!saud_bc_on() || !st || !dr->blend_key) return;
    const u32 sf = st->blend_sfactor, df = st->blend_dfactor;
    if (!(saud_bc_is_const(sf) || saud_bc_is_const(df) || saud_bc_is_const(sf >> 16) || saud_bc_is_const(df >> 16)))
        return;
    const u32 c = g_saud_bc_color, c2 = g_saud_bc_color2;
    float k[4];
    const int fp16 = dr->rt_off && rsx_surface_dxgi(dr->rt_fmt) == DXGI_FORMAT_R16G16B16A16_FLOAT;
    if (fp16) {
        k[0] = (float)(c & 0xFFFFu) / 65535.0f;  k[1] = (float)(c >> 16) / 65535.0f;
        k[2] = (float)(c2 & 0xFFFFu) / 65535.0f; k[3] = (float)(c2 >> 16) / 65535.0f;
        s_saud_bc_fp16++;
    } else {
        k[0] = (float)((c >> 16) & 0xFFu) / 255.0f; k[1] = (float)((c >> 8) & 0xFFu) / 255.0f;
        k[2] = (float)(c & 0xFFu) / 255.0f;         k[3] = (float)(c >> 24) / 255.0f;
    }
    /* Colour factors CONSTANT_ALPHA (0x8003/0x8004) with no CONSTANT_COLOR in the colour pair: D3D12 has one
     * factor vector and gl_blend_factor_d3d maps both to BLEND_FACTOR, so give its RGB the constant's alpha. */
    {
        const u32 cs = sf & 0xFFFFu, cd = df & 0xFFFFu;
        const int ca = cs == 0x8003u || cs == 0x8004u || cd == 0x8003u || cd == 0x8004u;
        const int cc = cs == 0x8001u || cs == 0x8002u || cd == 0x8001u || cd == 0x8002u;
        if (ca && !cc) { k[0] = k[1] = k[2] = k[3]; s_saud_bc_alpha_only++; }
    }
    memcpy(dr->bc_k, k, sizeof k);
    dr->bc_use = 1;
    s_saud_bc_draws++;
    { static u32 seen[24]; static int ns = 0;
      const u32 key = dr->fp_addr ^ (c * 2654435761u) ^ (c2 << 7) ^ ((u32)fp16 << 31);
      int f = 0; for (int i = 0; i < ns; i++) if (seen[i] == key) f = 1;
      if (!f && ns < 24) { seen[ns++] = key;
          fprintf(stderr, "[saud-blendcolor] draw fp=0x%08X sf=0x%08X df=0x%08X bk=0x%X rt=0x%X fmt=0x%X c=0x%08X c2=0x%08X"
                          " -> k=(%.4f %.4f %.4f %.4f)%s (draws so far %llu, fp16 %llu, alpha-only %llu, writes %u)\\n",
                  dr->fp_addr, sf, df, dr->blend_key, dr->rt_off, dr->rt_fmt, c, c2, k[0], k[1], k[2], k[3],
                  fp16 ? " fp16" : "", s_saud_bc_draws, s_saud_bc_fp16, s_saud_bc_alpha_only, g_saud_bc_writes); } }
}

"""
# saud_bc_record needs rsx_surface_dxgi (defined further down): put it right after that function.
BK_RECORD_ANCHOR = """    case 0x0D: return DXGI_FORMAT_R32_FLOAT;          /* F_X32          */
    default:   return DXGI_FORMAT_R8G8B8A8_UNORM;
    }
}
"""

BK_SITE_A = """                dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
"""  # 14055 (16 spaces)
BK_SITE_B = """            dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
            if (s_d3d.current_rsx_state) {
"""  # 14187 (12 spaces), not the clear record at 12098
BK_SITE_C = """        dr->rt_fmt = s_d3d.current_rsx_state ? s_d3d.current_rsx_state->surface_format : 0;
        if (s_d3d.current_rsx_state) {
            dr->vp_x = s_d3d.current_rsx_state->viewport_x;
"""  # 14406 (8 spaces)

BK_REPLAY_ANCHOR = """                s_d3d.cmd_list->lpVtbl->OMSetStencilRef(s_d3d.cmd_list, dr->stencil_ref & 0xFFu);
"""
BK_REPLAY_NEW = BK_REPLAY_ANCHOR + """                if (dr->bc_use) s_d3d.cmd_list->lpVtbl->OMSetBlendFactor(s_d3d.cmd_list, dr->bc_k);   /* [saud-blendcolor] */
"""


def sub_once(text, old, new, n_expected=1, what=""):
    n = text.count(old)
    if n != n_expected:
        sys.exit("anchor %r found %d times (expected %d) - nothing written" % (what, n, n_expected))
    return text.replace(old, new)


def main():
    for p in (CM, BK):
        b = p + ".bak_20261214_pre_bc"
        if os.path.exists(b):
            sys.exit("backup exists, refusing: " + b)
    cm = open(CM, encoding="utf-8", newline="").read()
    bk = open(BK, encoding="utf-8", newline="").read()
    if TAG in cm or TAG in bk:
        sys.exit("already patched")
    nl_cm = "\r\n" if "\r\n" in cm else "\n"
    nl_bk = "\r\n" if "\r\n" in bk else "\n"
    fix = lambda s, nl: s.replace("\n", nl)

    cm2 = sub_once(cm, fix(CM_ANCHOR, nl_cm), fix(CM_ANCHOR + CM_ADD, nl_cm), 1, "cm blend eq")

    bk2 = sub_once(bk, fix(BK_STRUCT_ANCHOR, nl_bk), fix(BK_STRUCT_NEW, nl_bk), 1, "struct")
    bk2 = sub_once(bk2, fix(BK_HELPER_ANCHOR, nl_bk), fix(BK_HELPER_ADD + BK_HELPER_ANCHOR, nl_bk), 1, "helper")
    bk2 = sub_once(bk2, fix(BK_RECORD_ANCHOR, nl_bk), fix(BK_RECORD_ANCHOR + BK_RECORD_FN, nl_bk), 1, "record fn")
    # site A: the 16-space line occurs once
    bk2 = sub_once(bk2, fix(BK_SITE_A, nl_bk),
                   fix(BK_SITE_A + "                saud_bc_record(dr, s_d3d.current_rsx_state);   /* [saud-blendcolor] */\n", nl_bk),
                   1, "site A")
    bk2 = sub_once(bk2, fix(BK_SITE_B, nl_bk),
                   fix(BK_SITE_B.replace("            if (s_d3d.current_rsx_state) {\n",
                                         "            saud_bc_record(dr, s_d3d.current_rsx_state);   /* [saud-blendcolor] */\n"
                                         "            if (s_d3d.current_rsx_state) {\n"), nl_bk), 1, "site B")
    bk2 = sub_once(bk2, fix(BK_SITE_C, nl_bk),
                   fix(BK_SITE_C.replace("        if (s_d3d.current_rsx_state) {\n            dr->vp_x",
                                         "        saud_bc_record(dr, s_d3d.current_rsx_state);   /* [saud-blendcolor] */\n"
                                         "        if (s_d3d.current_rsx_state) {\n            dr->vp_x"), nl_bk), 1, "site C")
    bk2 = sub_once(bk2, fix(BK_REPLAY_ANCHOR, nl_bk), fix(BK_REPLAY_NEW, nl_bk), 1, "replay")

    for p in (CM, BK):
        shutil.copy2(p, p + ".bak_20261214_pre_bc")
    open(CM, "w", encoding="utf-8", newline="").write(cm2)
    open(BK, "w", encoding="utf-8", newline="").write(bk2)
    for p in (CM, BK, CM + ".bak_20261214_pre_bc", BK + ".bak_20261214_pre_bc"):
        print(hashlib.sha256(open(p, "rb").read()).hexdigest()[:16], os.path.basename(p))
    print("record calls:", bk2.count("saud_bc_record(dr, s_d3d.current_rsx_state)"), "| tag lines cm", cm2.count(TAG), "bk", bk2.count(TAG))


if __name__ == "__main__":
    main()
