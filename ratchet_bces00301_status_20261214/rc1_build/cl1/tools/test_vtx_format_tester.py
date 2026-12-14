"""Test of vtx_format_tester.py on made-up meshes (no game file is read).
Writes ONE new folder vtxfmt_<time>_<pid>/ under %TEMP%\\saud_cl1_test_out (or $SAUD_TEST_OUT) and leaves it there
(zero-deletion rule). Before 2026-12-08 it wrote into test_out\\ next to this file, i.e. into the source tree (found by
hub_audit's leak check); the old test_out folders stay where they are."""
import contextlib, io, json, os, struct, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vtx_format_tester as m

HERE = os.path.dirname(os.path.abspath(__file__))


def grid(nx, nz, step):
    """A flat grid of quads: positions (x, y, z) and a triangle list."""
    pts = [(x * step - 1000, 30 + ((x * 7 + z * 3) % 5), z * step - 800) for z in range(nz + 1) for x in range(nx + 1)]
    idx = []
    for z in range(nz):
        for x in range(nx):
            a = z * (nx + 1) + x; b = a + 1; c = a + nx + 1; d = c + 1
            idx += [a, b, c, b, d, c]
    return pts, idx


def pack_vertices(pts, ptype, order, stride):
    """Each vertex: position in the given type, then noise bytes (as UVs/normals/colours would be) up to `stride`."""
    code, size, comps = m.TYPES[ptype]
    out = bytearray()
    for i, p in enumerate(pts):
        vals = list(p) + ([-16511] if comps == 4 else [])
        rec = struct.pack((">" if order == "be" else "<") + "%d%s" % (comps, code), *vals)
        rec += bytes(((i * 37 + k * 101 + 13) * 7) & 0xFF for k in range(stride - len(rec)))
        out += rec
    return bytes(out)


def run(args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = m.main(args)
    return rc, buf.getvalue()


def main():
    root = os.environ.get("SAUD_TEST_OUT") or os.path.join(tempfile.gettempdir(), "saud_cl1_test_out")
    out = os.path.join(root, "vtxfmt_%s_%d" % (time.strftime("%Y%m%d_%H%M%S"), os.getpid()))
    os.makedirs(out)
    pts, idx = grid(8, 6, 250)

    # --- units
    assert m.strip_to_list([0, 1, 2, 3, 4]) == [0, 1, 2, 2, 1, 3, 2, 3, 4]
    assert m.strip_to_list([0, 1, 2, 0xFFFF, 5, 6, 7], 0xFFFF) == [0, 1, 2, 5, 6, 7]
    assert m.strip_to_list([0, 1, 2, 0xFFFF, 5, 6, 7]) [-3:] == [5, 6, 7] and len(m.strip_to_list([0, 1, 2, 0xFFFF, 5, 6, 7])) == 15
    assert m.decode_indices(struct.pack(">3H", 1, 2, 3), 0, 3, 16, "be") == [1, 2, 3]
    assert m.decode_indices(struct.pack("<2I", 7, 9), 0, 2, 32, "le") == [7, 9]
    assert m.decode_indices(b"\0" * 5, 0, 3, 16, "be") is None
    assert m.decode_positions(struct.pack(">4h", 1, -2, 3, 9), 0, "s16", "be", 8, 1) == [(1.0, -2.0, 3.0)]
    assert m.decode_positions(b"\0" * 8, 0, "s16", "be", 8, 2) is None and m.decode_positions(b"\0" * 8, -1, "s16", "be", 8, 1) is None
    assert list(m.parse_range("12-14")) == [12, 13, 14] and list(m.parse_range("0x10")) == [16]
    for bad in ("0-3", "9-4"):
        try:
            m.parse_range(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted range %r" % bad)
    assert not m.measure(None, [0, 1, 2])["valid"] and not m.measure([(0, 0, 0)] * 3, [0, 1, 5])["valid"]
    assert not m.measure([(0, 0, 0), (1, 0, 0), (float("nan"), 0, 0)], [0, 1, 2])["valid"]
    assert not m.measure([(0, 0, 0)] * 3, [0, 1, 2])["valid"]                       # only degenerate triangles
    good = m.measure(pts, idx); assert good["valid"] and good["degen"] == 0.0 and good["spread"] < 0.2

    # --- the real question: which decode gives the normal shape?  Ground truth known for each case.
    cases = [("s16", "be", 24), ("s16", "le", 20), ("f32", "be", 28), ("f32", "le", 32), ("f16", "be", 20)]
    for ptype, order, stride in cases:
        pad = b"\x5A" * 40
        data = pad + pack_vertices(pts, ptype, order, stride) + pad
        rows = m.run_variants(data, [40], list(m.TYPES), ["be", "le"], range(12, 65), [("given", idx)])
        best = rows[0]
        assert (best["type"], best["order"], best["stride"]) == (ptype, order, stride), \
            "case %s/%s/%d: best was %s/%s/%d" % (ptype, order, stride, best["type"], best["order"], best["stride"])
        assert len(rows) == 4 * 2 * 53 and rows[1]["score"] > best["score"]
    # address test: the right start address wins over a wrong one (the 0x1738 class of bug)
    data = bytes((i * 131 + 7) & 0xFF for i in range(4096)) + pack_vertices(pts, "s16", "be", 24)
    rows = m.run_variants(data, [0, 4096], ["s16"], ["be"], [24], [("given", idx)])
    assert rows[0]["offset"] == 4096 and rows[1]["offset"] == 0 and rows[1]["score"] > rows[0]["score"] + 0.3, rows[:2]

    # --- command line: raw indices, 16-bit big-endian, against the three wrong index readings
    vfile = os.path.join(out, "verts.bin"); ifile = os.path.join(out, "idx.bin"); jfile = os.path.join(out, "draw.json")
    with open(vfile, "wb") as f:
        f.write(b"\x11" * 16 + pack_vertices(pts, "s16", "be", 24))
    with open(ifile, "wb") as f:
        f.write(struct.pack(">%dH" % len(idx), *idx))
    with open(jfile, "w", encoding="utf-8") as f:
        json.dump(dict(indices=idx), f)
    rc, text = run(["--data", vfile, "--offset", "16", "--index-data", ifile, "--index-count", str(len(idx)), "--top", "3"])
    assert rc == 0 and "variants tried: %d" % (4 * 2 * 53 * 4) in text, text[:200]
    first = [ln for ln in text.splitlines() if ln.startswith("   1 ")][0]
    assert " s16 " in first and " be " in first and "   24 " in first and "16-bit be" in first, first
    rep = os.path.join(out, "report.json")
    rc, text = run(["--data", vfile, "--offset", "0x10", "--indices-json", jfile, "--types", "s16,f32", "--json", rep])
    assert rc == 0
    with open(rep, "r", encoding="utf-8") as f:
        r = json.load(f)
    assert r["tried"] == 2 * 2 * 53 and (r["rows"][0]["type"], r["rows"][0]["order"], r["rows"][0]["stride"]) == ("s16", "be", 24)
    assert run(["--data", vfile, "--offset", "16", "--indices-json", jfile, "--json", rep])[0] == 2      # never overwrites
    # strip with a restart index: honouring it gives the better shape
    strip = []
    for z in range(6):
        row = []
        for x in range(9):
            row += [z * 9 + x, (z + 1) * 9 + x]
        strip += row + [0xFFFF]
    sfile = os.path.join(out, "strip.bin")
    with open(sfile, "wb") as f:
        f.write(struct.pack(">%dH" % len(strip), *strip))
    rc, text = run(["--data", vfile, "--offset", "16", "--index-data", sfile, "--index-count", str(len(strip)),
                    "--prim", "strip", "--types", "s16", "--orders", "be", "--strides", "24", "--index-sizes", "16",
                    "--index-orders", "be"])
    lines = [ln for ln in text.splitlines() if ln[:5].strip().isdigit()]
    assert rc == 0 and "restart honoured" in lines[0] and len(lines) == 1, text      # "no restart" reads vertex 65535
    # bad arguments
    for bad in (["--offset", "0", "--indices-json", jfile],                          # no data
                ["--data", vfile, "--offset", "0"],                                  # no indices
                ["--data", vfile, "--offset", "0", "--indices-json", jfile, "--types", "f64"],
                ["--data", vfile, "--offset", "0", "--indices-json", jfile, "--strides", "0-4"],
                ["--data", os.path.join(out, "missing.bin"), "--offset", "0", "--indices-json", jfile],
                ["--psarc", vfile, "--offset", "0", "--indices-json", jfile]):       # --psarc without --entry
        assert run(bad)[0] == 2, bad
    rc, text = run(["--data", vfile, "--offset", "999999", "--indices-json", jfile])
    assert rc == 1 and "no valid variant" in text
    print("ALL OK")


if __name__ == "__main__":
    main()
