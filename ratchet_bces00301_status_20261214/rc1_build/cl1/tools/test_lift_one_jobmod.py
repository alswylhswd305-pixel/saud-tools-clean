"""test_lift_one_jobmod -- small test for lift_one_jobmod.py (header checks + register file text). No game needed.

  python test_lift_one_jobmod.py        -> prints "ALL OK", exit code 0

Builds a fake big-endian ELF64 in memory with two job-module headers and checks slice_module() (good module, size
too large, wrong address, bad entry) and render_register() (image id, EA, span, byte table, kill switch).
If the real EBOOT.elf is present it also checks, read-only, that module idx 19 is where the brief says.
Own code (Claude, 2026-12-07).
"""
import os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lift_one_jobmod as t


def fake_module(entry_off, body_len):
    hdr = struct.pack(">12I", 0x43C9B602, 0x42838482, 0x43494D02, 0x4316FF82, entry_off, 0x28DC0, 0x640, 0x40,
                      0xC0DEC0DE, 0xC, 0x4000, 4)
    return hdr + bytes((i * 7) & 0xFF for i in range(body_len))


def fake_elf(vaddr, blob):
    eh = bytearray(0x40)
    eh[:6] = b"\x7fELF\x02\x02"
    struct.pack_into(">Q", eh, 0x20, 0x40)
    struct.pack_into(">HH", eh, 0x36, 0x38, 1)
    ph = bytearray(0x38)
    struct.pack_into(">IIQQQQ", ph, 0, 1, 5, 0x78, vaddr, vaddr, len(blob))
    return bytes(eh) + bytes(ph) + blob


def expect_error(fn, text):
    try:
        fn()
    except ValueError as e:
        assert text in str(e), (text, str(e))
        return
    raise AssertionError("no error raised; expected: " + text)


def main():
    m1, m2 = fake_module(0x80, 0x1D0), fake_module(0x40, 0x100)
    elf = fake_elf(0x990000, b"\0" * 0xA00 + m1 + m2)
    raw = t.slice_module(elf, 0x990A00, len(m1))
    assert raw == m1 and t.module_name(raw).endswith("_e0080") and t.module_name(raw).startswith("jobmod_")
    expect_error(lambda: t.slice_module(elf, 0x990A00, len(m1) + 0x40), "--size is too large")
    expect_error(lambda: t.slice_module(elf, 0x990A00, len(m1) + len(m2) + 0x10), "run past the segment")
    expect_error(lambda: t.slice_module(elf, 0x990A10, 0x100), "no C0DEC0DE")
    expect_error(lambda: t.slice_module(elf, 0x100000, 0x100), "not inside any PT_LOAD")
    expect_error(lambda: t.slice_module(elf, 0x990A00, 0x60), "entry offset")
    print("OK slice_module: good module returned; too-large size, wrong address and bad entry are refused")

    c = t.render_register("jobmod_abc_e0080", 0x990A00, 220, 0x4100, raw[0x30:0x100])
    for s in ("spu_begin_image(220); jobmod_abc_e0080_spu_recomp_register();",
              "spu_overlay_register_verified_region(0x00990A00u, 0x4000u, 0x100u, 220, &seg, 1)",
              "static const uint8_t code_220[208] = {", "SAUD_JOBMOD_EXTRA_OFF", "{0x4030u, sizeof code_220, code_220}"):
        assert s in c, s
    assert c.count("0x") > 208
    print("OK render_register: image id, EA, code-only span, byte table and kill switch are in the file")

    real = os.path.normpath(os.path.join(HERE, "..", "..", "BCES00301", "elf", "EBOOT.elf"))
    if os.path.isfile(real):
        with open(real, "rb") as f:
            raw = t.slice_module(f.read(), 0x990A00, 0x82A0)
        assert struct.unpack_from(">I", raw, 0x10)[0] == 0x7A70, hex(struct.unpack_from(">I", raw, 0x10)[0])
        print("OK real EBOOT.elf (read-only): module at EA 0x990A00 has entry LS 0xBA70")
    else:
        print("SKIP real EBOOT.elf check (file not present)")
    print("ALL OK")


if __name__ == "__main__":
    main()
