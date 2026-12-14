"""psarc_find -- find a mesh's vertex bytes inside the game's PSARC archives (read-only).

  python psarc_find.py ARCHIVE.psarc [ARCHIVE2.psarc ...] --s16be X,Y,Z,W --next X,Y,Z,W [--strides 12-64] [--list]

Why: to tie a draw of a frame capture to the original asset by its data, not by how it looks. The game keeps most
vertex positions as four big-endian signed 16-bit numbers per vertex (RSX vertex type 5). Give the first vertex of
a draw (--s16be) and the second one (--next): the tool unpacks every file of every archive in memory and prints
each place where the first vertex's 8 bytes occur and the second vertex's 8 bytes follow at a fixed stride.
Output per hit: archive, file name inside the archive, byte offset of vertex 0 inside that file, stride.
  --list   only list the files of each archive (index, size, name).
The archives are only read. Nothing is written. Formats handled: PSARC 1.x with zlib blocks (what BCES00301 uses).
Own code (Claude, 2026-12-07); the PSARC layout is the public one (header, 30-byte table entries, block size table).
"""
import argparse, struct, sys, zlib


def read_toc(f):
    """(entries, block_sizes, block_size). entries = [(zindex, length, offset)], entry 0 is the file-name list."""
    f.seek(0)
    head = f.read(32)
    if len(head) < 32 or head[:4] != b"PSAR":
        raise ValueError("not a PSARC archive")
    _magic, _vmaj, _vmin, comp, toc_len, esz, n, bsz, _flags = struct.unpack(">4sHH4sIIIII", head)
    if comp != b"zlib":
        raise ValueError("compression %r is not handled (only zlib)" % comp)
    if esz != 30:
        raise ValueError("table entry size %d is not handled (only 30)" % esz)
    toc = f.read(toc_len - 32)
    entries = []
    for i in range(n):
        e = toc[i * 30:(i + 1) * 30]
        zindex = struct.unpack(">I", e[16:20])[0]
        length = int.from_bytes(e[20:25], "big")
        offset = int.from_bytes(e[25:30], "big")
        entries.append((zindex, length, offset))
    width = 2 if bsz <= 0x10000 else 3 if bsz <= 0x1000000 else 4
    raw = toc[n * 30:]
    sizes = [int.from_bytes(raw[i:i + width], "big") for i in range(0, len(raw) - width + 1, width)]
    return entries, sizes, bsz


def read_entry(f, entry, sizes, bsz):
    """The unpacked bytes of one archive entry."""
    zindex, length, offset = entry
    out = bytearray()
    f.seek(offset)
    zi = zindex
    while len(out) < length:
        zsize = sizes[zi] if zi < len(sizes) else 0
        zi += 1
        if zsize == 0:
            out += f.read(min(bsz, length - len(out)))
            continue
        blob = f.read(zsize)
        if len(blob) >= 2 and blob[0] == 0x78 and blob[1] in (0x01, 0x5E, 0x9C, 0xDA):
            try:
                out += zlib.decompress(blob)
                continue
            except zlib.error:
                pass
        out += blob
    return bytes(out[:length])


def names_of(f, entries, sizes, bsz):
    """File names of entries 1..n-1 (entry 0 holds them, one per line)."""
    text = read_entry(f, entries[0], sizes, bsz).decode("utf-8", errors="replace")
    names = [x for x in text.replace("\r", "").split("\n")]
    names += ["?"] * (len(entries) - 1 - len(names))
    return ["(file names)"] + names[:len(entries) - 1]


def s16be(text):
    """'1015,-31,-336,-16511' -> 8 big-endian bytes."""
    vals = [int(x) for x in text.split(",")]
    return struct.pack(">%dh" % len(vals), *vals)


def find_mesh(data, first, second, strides):
    """[(offset of vertex 0, stride)] where `first` occurs and `second` follows `stride` bytes later."""
    hits = []
    pos = data.find(first)
    while pos != -1:
        for st in strides:
            if data[pos + st:pos + st + len(second)] == second:
                hits.append((pos, st))
        pos = data.find(first, pos + 1)
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archives", nargs="+")
    ap.add_argument("--s16be"); ap.add_argument("--next"); ap.add_argument("--strides", default="12-64")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if not a.list and not (a.s16be and a.next):
        print("error: give --s16be and --next, or --list"); return 2
    lo, hi = (int(x) for x in a.strides.split("-"))
    strides = range(lo, hi + 1)
    total = 0
    for path in a.archives:
        with open(path, "rb") as f:
            try:
                entries, sizes, bsz = read_toc(f)
            except ValueError as e:
                print("%s: %s" % (path, e)); continue
            names = names_of(f, entries, sizes, bsz)
            print("%s: %d files" % (path, len(entries) - 1))
            if a.list:
                for i in range(1, len(entries)):
                    print("  %3d  %12d  %s" % (i, entries[i][1], names[i]))
                continue
            first, second = s16be(a.s16be), s16be(a.next)
            for i in range(1, len(entries)):
                data = read_entry(f, entries[i], sizes, bsz)
                for off, st in find_mesh(data, first, second, strides):
                    total += 1
                    print("  HIT file %d %s  offset 0x%X (%d)  stride %d  bytes %s" %
                          (i, names[i], off, off, st, data[off:off + st].hex()))
    if not a.list:
        print("hits: %d" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
