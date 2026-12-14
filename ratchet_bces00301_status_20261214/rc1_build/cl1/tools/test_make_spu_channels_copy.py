"""Test of make_spu_channels_copy.py on a small made-up source (no game file, no shared file is touched)."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_spu_channels_copy as m

SRC = (
    "#include <stdint.h>\n"
    "static int before;\n"
    "static spu_lifted_fn spu_lifted_lookup_full(const spu_context* ctx, uint32_t lsa, int* reloc)\n"
    "{\n"
    "    for (;;) {}\n"
    "    spu_fn fn = NULL;\n"
    "    if (ctx->resident_task) fn = spu_lookup_memoized(lsa, ctx->resident_task);\n"
    "    return fn;\n"
    "}\n"
    "spu_lifted_fn spu_lifted_lookup(const spu_context* ctx, uint32_t lsa)\n"
    "{\n"
    "    if (!id) {\n"
    "        do id = __atomic_add_fetch(&s_dcache_next_id, 1, __ATOMIC_RELAXED); while (!id);\n"
    "        c->dcache_id = id;\n"
    "    }\n"
    "    return 0;\n"
    "}\n"
    "void spu_overlay_note_get(spu_context* ctx, uint32_t ea, const uint8_t* ls, uint32_t size)\n"
    "{\n"
    "    uint32_t lsa = (uint32_t)(ls - ctx->ls);\n"
    "    spu_ovl_dump(ctx, ea, lsa, ls, size);\n"
    "    rest();\n"
    "}\n"
)


def strip(copy_text):
    """The copy without its header line and without the [saud-pieces] lines."""
    lines = copy_text.split("\n")
    assert lines[0].startswith("/* GENERATED COPY"), lines[0]
    return "\n".join(l for l in lines[1:] if "[saud-pieces]" not in l)


def main():
    # 1. LF source: three lines added, everything else byte-identical, in the right places
    out, sha = m.make_copy(SRC.encode())
    text = out.decode()
    assert strip(text) == SRC, "the copy differs from the source by more than the header and the marked lines"
    assert text.count("[saud-pieces]") == 5, text.count("[saud-pieces]")          # header + 4 lines
    L = text.split("\n")
    i = L.index("static spu_lifted_fn spu_lifted_lookup_full(const spu_context* ctx, uint32_t lsa, int* reloc)")
    assert L[i - 1].startswith('#include "saud_spu_pieces.inc"'), L[i - 1]
    j = L.index("    spu_fn fn = NULL;")
    assert "saud_pc_lookup(ctx, lsa, &_pf, reloc)" in L[j - 1], L[j - 1]
    k = L.index("    spu_ovl_dump(ctx, ea, lsa, ls, size);")
    assert L[k + 1].startswith("    saud_pc_note_get(ctx, ea, lsa, ls, size);"), L[k + 1]
    q = L.index("        c->dcache_id = id;")
    assert L[q + 1] == "    }" and "saud_pc_lookup(ctx, lsa, &_pf, NULL)" in L[q + 2], L[q + 2]   # in front of the cache
    assert m.source_sha_of_copy(out) == sha and len(sha) == 64
    # 2. CRLF source keeps CRLF everywhere
    out2, _ = m.make_copy(SRC.replace("\n", "\r\n").encode())
    assert b"\r\n" in out2 and out2.count(b"\n") == out2.count(b"\r\n"), "mixed line endings"
    assert strip(out2.decode().replace("\r\n", "\n")) == SRC
    # 3. a missing anchor and a doubled anchor are refused
    for bad in (SRC.replace("spu_ovl_dump(ctx, ea, lsa, ls, size);", "spu_ovl_dump2();"), SRC + SRC):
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
        assert len([n for n in os.listdir(os.path.dirname(dst)) if ".bak_" in n]) == 1, "no backup of the old copy"
        with open(src, "rb") as f:
            assert f.read().endswith(b"/* shared file changed */\n"), "the source was modified"
    print("ALL OK")


if __name__ == "__main__":
    main()
