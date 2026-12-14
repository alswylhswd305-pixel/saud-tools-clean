"""test_lift_reloc_pieces -- small test for lift_reloc_pieces.py. No game needed.

  python test_lift_reloc_pieces.py        -> prints "ALL OK", exit code 0

Builds a fake big-endian ELF64 in memory with three hand-assembled SPU pieces and checks:
  slice_piece() (good piece, bad size, wrong address, past the segment), analyse() (straight code, a position-
  independent switch table, a piece that branches outside itself), render_register() (ids, bytes, kill switch),
  and the whole tool on two pieces through the real lifter in ps3recomp\\tools (lifted C uses reloc_delta; a second
  run into the same folder is refused).
Own code (Claude, 2026-12-07).
"""
import json, os, struct, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lift_reloc_pieces as t
from test_lift_one_jobmod import fake_elf, expect_error


def words(*w):
    return struct.pack(">%dI" % len(w), *w)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


IL_R3_0, IL_R3_1, BI_R0 = 0x40800003, 0x40800083, 0x35000000
STUB = words(IL_R3_0, BI_R0, 0, 0)                                  # il $3,0 ; bi $0 ; padding
SWITCH = words(0x330000CF,      # +00 brsl $79, .+4          (pc getter)
               0x5C00469B,      # +04 clgti $27, $13, 1      (2 cases)
               0x35000100,      # +08 bi $2
               0x00000008,      # +0C table[0] -> +14
               0x0000000C,      # +10 table[1] -> +18
               IL_R3_1,         # +14 il $3, 1
               BI_R0,           # +18 bi $0
               0)               # +1C padding
LEAVES = words(IL_R3_0, 0x32000800, 0, 0)                           # br .+0x40: outside a 0x10-byte piece


def main():
    blob = b"\0" * 0x100 + STUB + SWITCH + LEAVES
    elf = fake_elf(0x8D0000, blob)
    assert t.slice_piece(elf, 0x8D0100, 0x10) == STUB
    expect_error(lambda: t.slice_piece(elf, 0x8D0100, 0x12), "multiple of 4")
    expect_error(lambda: t.slice_piece(elf, 0x100000, 0x10), "not inside any PT_LOAD")
    expect_error(lambda: t.slice_piece(elf, 0x8D0100, 0x1000), "run past the segment")
    print("OK slice_piece: good piece returned; bad size, wrong address and too-long piece are refused")

    a = t.analyse(STUB)
    assert a["seen"] == {0, 4} and a["code_end"] == 8 and a["tables"] == [] and a["entries"] == [0], a
    b = t.analyse(SWITCH)
    assert b["tables"] == [(8, [0x14, 0x18])], b["tables"]
    assert b["entries"] == [0, 0x14, 0x18] and b["code_end"] == 0x1C and b["seen"] == {0, 4, 8, 0x14, 0x18}, b
    assert t.switch_table_at(SWITCH, 0x18) == [], "bi $r0 is a return, not a switch"
    expect_error(lambda: t.analyse(LEAVES), "branches outside the piece")
    print("OK analyse: straight code, a 2-case switch table (targets become entries), outside branch refused")

    c = t.render_register("tp", [{"name": "tp_8D0100", "sym_prefix": "tp_8D0100_", "ea": 0x8D0100, "size": 0x10,
                                  "canon": 0x1E770, "image": 221, "raw": STUB}])
    for s in ("spu_begin_image(221); tp_8D0100_spu_recomp_register(); n += saud_spu_piece_register(0x008D0100u, 0x10u, 0x1E770u, 221, bytes_tp_8D0100);",
              "static const uint8_t bytes_tp_8D0100[16] = {", "SAUD_PIECES_OFF", "0x40,0x80,0x00,0x03,0x35,0x00,0x00,0x00,"):
        assert s in c, s
    print("OK render_register: image id, EA, size, canon, byte table and kill switch are in the file")

    if not os.path.isfile(os.path.join(t.PS3RECOMP_TOOLS, "spu_lifter.py")):
        print("SKIP whole-tool run: %s not found" % t.PS3RECOMP_TOOLS)
    else:
        with tempfile.TemporaryDirectory() as d:
            ep, pp, out = os.path.join(d, "fake.elf"), os.path.join(d, "pieces.json"), os.path.join(d, "out")
            with open(ep, "wb") as f:
                f.write(elf)
            with open(pp, "w") as f:
                json.dump({"prefix": "tp", "image_base": 221, "pieces": [
                    {"ea": "0x8D0100", "size": "0x10", "canon": "0x1E770"},
                    {"ea": "0x8D0110", "size": "0x20", "canon": "0x1A000"}]}, f)
            assert t.main([ep, "--pieces", pp, "--out", out, "--dry"]) == 0 and not os.path.exists(out), "--dry wrote something"
            assert t.main([ep, "--pieces", pp, "--out", out]) == 0
            man = json.loads(read(os.path.join(out, "tp_manifest.json")))["pieces"]
            assert [m["image"] for m in man] == [221, 222] and all(m["unsupported"] == 0 for m in man), man
            assert man[1]["switch_tables"] == [{"bi_offset": 8, "targets": [0x14, 0x18]}] and man[1]["link_return_sites"] == ""
            src = read(os.path.join(out, "tp_8D0110.c"))
            assert "reloc_delta" in src, "the lifted piece is not relocatable (--reloc missing?)"
            for fn in ("tp_8D0110_spu_func_0001A000", "tp_8D0110_spu_func_0001A014", "tp_8D0110_spu_func_0001A018",
                       "tp_8D0110_spu_recomp_register"):
                assert fn in src, fn
            add = read(os.path.join(out, "side_add.txt")).splitlines()
            assert len([l for l in add if l and not l.startswith("#")]) == 3, add
            try:
                t.main([ep, "--pieces", pp, "--out", out])
            except SystemExit as e:
                assert "already exists" in str(e), e
            else:
                raise AssertionError("a second run into the same folder was not refused")
        print("OK whole tool: 2 pieces lifted with --reloc (0 unsupported), switch targets are lifted entries, re-run refused")
    print("ALL OK")


if __name__ == "__main__":
    main()
