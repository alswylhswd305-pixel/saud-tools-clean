"""Test of psarc_find.py on a small archive built in memory (no game file is read)."""
import io, os, struct, sys, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import psarc_find as m

BSZ = 65536


def build(files):
    """A PSARC 1.x zlib archive holding `files` = [(name, bytes)] (entry 0 = the name list)."""
    blobs = [("", "\n".join(n for n, _ in files).encode())] + list(files)
    sizes, packed, entries = [], [], []
    for _name, data in blobs:
        zindex = len(sizes)
        chunks = b""
        for i in range(0, max(len(data), 1), BSZ):
            block = data[i:i + BSZ]
            z = zlib.compress(block, 9)
            if len(block) == BSZ and len(z) >= BSZ:
                sizes.append(0); chunks += block                      # stored whole
            elif len(z) < len(block):
                sizes.append(len(z)); chunks += z
            else:
                sizes.append(len(block)); chunks += block             # short raw block
        entries.append((zindex, len(data)))
        packed.append(chunks)
    toc_len = 32 + 30 * len(blobs) + 2 * len(sizes)
    out = struct.pack(">4sHH4sIIIII", b"PSAR", 1, 2, b"zlib", toc_len, 30, len(blobs), BSZ, 3)
    off = toc_len
    for (zindex, length), chunks in zip(entries, packed):
        out += b"\0" * 16 + struct.pack(">I", zindex) + length.to_bytes(5, "big") + off.to_bytes(5, "big")
        off += len(chunks)
    out += b"".join(struct.pack(">H", s) for s in sizes)
    return out + b"".join(packed)


def main():
    v0 = m.s16be("1015,-31,-336,-16511"); v1 = m.s16be("2601,-31,-336,-16511")
    assert v0 == bytes.fromhex("03f7ffe1feb0bf81"), v0.hex()
    mesh = v0 + b"\x11" * 12 + v1 + b"\x22" * 12                       # two vertices, stride 20
    noise = bytes((i * 7 + 3) & 0xFF for i in range(BSZ + 5000))       # more than one block
    big = os.urandom(BSZ)                                              # a block zlib cannot shrink -> stored
    files = [("a/first.dat", noise + mesh + noise), ("b/random.bin", big), ("c/text.txt", b"hello " * 1000)]
    arc = build(files)
    f = io.BytesIO(arc)
    entries, sizes, bsz = m.read_toc(f)
    assert len(entries) == 4 and bsz == BSZ
    assert m.names_of(f, entries, sizes, bsz)[1:] == ["a/first.dat", "b/random.bin", "c/text.txt"]
    for i, (_n, data) in enumerate(files, start=1):
        assert m.read_entry(f, entries[i], sizes, bsz) == data, "entry %d does not unpack to its data" % i
    hits = m.find_mesh(m.read_entry(f, entries[1], sizes, bsz), v0, v1, range(12, 65))
    assert hits == [(len(noise), 20)], hits
    assert m.find_mesh(big, v0, v1, range(12, 65)) == []
    # the first vertex alone (second vertex at no tried stride) is not a hit
    assert m.find_mesh(v0 + b"\0" * 100, v0, v1, range(12, 65)) == []
    # not an archive / other compression are refused
    for bad in (b"XXXX" + arc[4:], arc[:8] + b"lzma" + arc[12:]):
        try:
            m.read_toc(io.BytesIO(bad))
        except ValueError:
            pass
        else:
            raise AssertionError("a bad archive header was accepted")
    assert m.main(["nothing.psarc"]) == 2                              # no pattern and no --list
    print("ALL OK")


if __name__ == "__main__":
    main()
