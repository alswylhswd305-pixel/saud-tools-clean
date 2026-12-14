"""Test of make_rsx_commands_copy.py on a small made-up source (no game file, no shared file is touched)."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_rsx_commands_copy as m

SRC = (
    "#include <stdio.h>\n"
    "void rsx_state_init(rsx_state* state)\n"
    "{\n"
    "    memset(state, 0, sizeof(rsx_state));\n"
    "    state->vertex_dirty = 1;\n"
    "}\n"
    "static int process_vertex_attrib_method(rsx_state* state, u32 method, u32 data)\n"
    "{\n"
    "        state->vertex_attribs[index].offset = data;\n"
    "        state->vertex_dirty = 1;\n"
    "        return 0;\n"
    "}\n"
    "int rsx_process_method(rsx_state* state, u32 method, u32 data)\n"
    "{\n"
    '    /* RSX_TRACE=<N>: trace the first N methods (bare "1" keeps the old 250).\n'
    "     * more comment */\n"
    "    if (method == NV4097_DRAW_ARRAYS) {\n"
    '        ps3_ms("rsx:draw_arrays");\n'
    "        return 0;\n"
    "    }\n"
    "    if (method == NV4097_DRAW_INDEX_ARRAY) {\n"
    '        ps3_ms("rsx:draw_indexed");\n'
    "        return 0;\n"
    "    }\n"
    "    return -1;\n"
    "}\n"
)


def strip(copy_text):
    """The copy without its header line and without the [saud-vbase] lines."""
    lines = copy_text.split("\n")
    assert lines[0].startswith("/* GENERATED COPY"), lines[0]
    return "\n".join(l for l in lines[1:] if "[saud-vbase]" not in l)


def main():
    # 1. LF source: six lines added, everything else byte-identical, in the right places
    out, sha = m.make_copy(SRC.encode())
    text = out.decode()
    assert strip(text) == SRC, "the copy differs from the source by more than the header and the marked lines"
    assert text.count("[saud-vbase]") == 7, text.count("[saud-vbase]")            # header + 6 lines
    L = text.split("\n")
    i = L.index("void rsx_state_init(rsx_state* state)")
    assert L[i - 1].startswith('#include "saud_rsx_vbase.inc"'), L[i - 1]
    j = L.index("    memset(state, 0, sizeof(rsx_state));")
    assert L[j + 1].startswith("    saud_vbase_reset();"), L[j + 1]
    k = L.index("        state->vertex_attribs[index].offset = data;")
    assert L[k + 1].startswith("        saud_vbase_set_raw(state, index, data);"), L[k + 1]
    q = L.index('    /* RSX_TRACE=<N>: trace the first N methods (bare "1" keeps the old 250).')
    assert "saud_vbase_write(state, method, data)) return 0;" in L[q - 1], L[q - 1]
    assert "method == 0x1738 || method == 0x173C" in L[q - 1], L[q - 1]
    a = L.index('        ps3_ms("rsx:draw_arrays");')
    assert L[a - 1].startswith("        saud_vbase_draw(state, 0);"), L[a - 1]    # array draw: no base index
    b = L.index('        ps3_ms("rsx:draw_indexed");')
    assert L[b - 1].startswith("        saud_vbase_draw(state, 1);"), L[b - 1]    # indexed draw: base index
    assert m.source_sha_of_copy(out) == sha and len(sha) == 64
    # 2. CRLF source keeps CRLF everywhere
    out2, _ = m.make_copy(SRC.replace("\n", "\r\n").encode())
    assert b"\r\n" in out2 and out2.count(b"\n") == out2.count(b"\r\n"), "mixed line endings"
    assert strip(out2.decode().replace("\r\n", "\n")) == SRC
    # 3. a missing anchor and a doubled anchor are refused
    for bad in (SRC.replace('ps3_ms("rsx:draw_indexed");', 'ps3_ms("x");'), SRC + SRC):
        try:
            m.make_copy(bad.encode())
        except ValueError as e:
            assert "anchor occurs" in str(e)
        else:
            raise AssertionError("a source with a missing/doubled anchor was accepted")
    # 4. command line: writes, says up to date, backs up before overwriting, --check
    with tempfile.TemporaryDirectory() as d:
        src, dst = os.path.join(d, "shared.c"), os.path.join(d, "out", "copy.c")
        with open(src, "wb") as f:
            f.write(SRC.encode())
        assert m.main(["--src", src, "--out", dst]) == 0 and os.path.isfile(dst)
        assert m.main(["--src", src, "--out", dst, "--check"]) == 0
        assert m.main(["--src", src, "--out", dst]) == 0                           # already up to date: no backup
        assert [n for n in os.listdir(os.path.dirname(dst)) if ".bak_" in n] == []
        with open(src, "ab") as f:
            f.write(b"/* shared file changed */\n")
        assert m.main(["--src", src, "--out", dst, "--check"]) == 1                # out of date
        assert m.main(["--src", src, "--out", dst]) == 0
        assert len([n for n in os.listdir(os.path.dirname(dst)) if ".bak_" in n]) == 1   # old copy kept
        assert m.main(["--src", src, "--out", dst, "--check"]) == 0
        with open(src, "rb") as f:
            assert f.read().startswith(SRC.encode()), "the source file was changed"
    # 5. the real shared source still has every anchor exactly once (read-only)
    if os.path.isfile(m.DEF_SRC):
        with open(m.DEF_SRC, "rb") as f:
            real = f.read()
        out3, sha3 = m.make_copy(real)
        assert out3.count(b"[saud-vbase]") >= 7
        print("real shared source: anchors ok (sha256 %s)" % sha3[:16])
        # 6. --skipfp adds exactly 3 marked lines, each skip check right after its vbase line; default output unchanged
        out4, _ = m.make_copy(real, skipfp=True)
        assert out3 == m.make_copy(real)[0] and out4.count(b"[saud-skipfp]") == 3 + 1     # 3 lines + the header mention
        t4 = out4.decode("utf-8", errors="surrogateescape").replace("\r\n", "\n")
        for k in (0, 1):
            assert ("saud_vbase_draw(state, %d);" % k) in t4
            i = t4.index("saud_vbase_draw(state, %d);" % k)
            assert t4.index("if (saud_skipfp(state)) return 0;", i) < t4.index("ps3_ms(", i)
        assert t4.index('#include "saud_rsx_vbase.inc"') < t4.index('#include "saud_rsx_skipfp.inc"') < t4.index("void rsx_state_init(")
        print("--skipfp: 3 lines in the right places, default copy unchanged")
        # 7. --skipfp-inc (cl1m, 2026-12-08): only the include line and the header differ from the cl1l copy
        out5, _ = m.make_copy(real, skipfp=True, skipfp_inc="saud_rsx_skipfp_list.inc")
        t5 = out5.decode("utf-8", errors="surrogateescape").replace("\r\n", "\n")
        d = [(x, y) for x, y in zip(t4.split("\n"), t5.split("\n")) if x != y]
        assert len(t4.split("\n")) == len(t5.split("\n")) and len(d) == 2, d[:3]
        assert "--skipfp-inc saud_rsx_skipfp_list.inc" in d[0][1] and d[1][1].startswith('#include "saud_rsx_skipfp_list.inc"'), d
        assert m.make_copy(real, skipfp=True, skipfp_inc="saud_rsx_skipfp.inc")[0] == out4          # default name = cl1l copy
        for bad in ("..\\x.inc", "x.h", "a b.inc"):
            try:
                m.make_copy(real, skipfp=True, skipfp_inc=bad)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted --skipfp-inc %r" % bad)
        # 8. the cl1l copy on disk is still exactly what the default --skipfp makes from the shared source it records
        cl1l = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "saud_rsx_commands_bces00301_l.c")
        if os.path.isfile(cl1l):
            with open(cl1l, "rb") as f:
                on_disk = f.read()
            if m.source_sha_of_copy(on_disk) == sha3:
                assert on_disk == out4, "cl1l copy differs from a fresh --skipfp copy"
                print("cl1l copy on disk = fresh --skipfp copy (byte-identical)")
        print("--skipfp-inc: only the include line and the header change")
    print("ALL OK")


if __name__ == "__main__":
    main()
