"""smc_owner -- which WWS job module owns each "[spu-smc] NEW site" (interpreter hand-off) line of a boot log?

  python smc_owner.py EBOOT.elf boot_TAG.log [--manifest jobmods_manifest.json]

Every job module is DMA'd into the same job code buffer (LS 0x4000), so the log line only gives LS pc + instruction
word. This tool finds every C0DEC0DE module header in the ELF (including the ones the lifter's size check drops), and
for each hand-off site reports the module(s) whose file bytes at (pc - 0x4000) equal the logged word. A site with
exactly one owner is proven; several owners = ambiguous (listed); none = not job-module code (job manager itself).
Read-only. Own code (Claude, 2026-12-07); the header layout is the one documented in ps3recomp/tools/lift_jobmods.py.
"""
import argparse, json, re, struct, sys

BASE = 0x4000


def load_segments(elf):
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 2, "expected big-endian ELF64"
    phoff = struct.unpack_from(">Q", elf, 0x20)[0]
    phentsize, phnum = struct.unpack_from(">HH", elf, 0x36)
    out = []
    for i in range(phnum):
        p_type, _, off, vaddr, _, filesz = struct.unpack_from(">IIQQQQ", elf, phoff + i * phentsize)
        if p_type == 1 and filesz:
            out.append((vaddr, elf[off:off + filesz]))
    return out


def find_modules(elf):
    """[(ea, entry_off, header_image_size, file_bytes_available)] for every aligned C0DEC0DE header, sorted by EA.
    file_bytes_available = bytes up to the next module header or the end of the segment's file data."""
    mods = []
    for vaddr, blob in load_segments(elf):
        hs = []
        at = blob.find(b"\xc0\xde\xc0\xde")
        while at != -1:
            h = at - 0x20
            if h >= 0 and h % 16 == 0 and struct.unpack_from(">I", blob, h + 0x28)[0] == BASE:
                hs.append(h)
            at = blob.find(b"\xc0\xde\xc0\xde", at + 4)
        for i, h in enumerate(hs):
            entry_off, image = struct.unpack_from(">II", blob, h + 0x10)
            nxt = hs[i + 1] if i + 1 < len(hs) else len(blob)
            mods.append((vaddr + h, entry_off, image, nxt - h, bytes(blob[h:nxt])))
    return sorted(mods)


def owners(mods, pc, word):
    off = pc - BASE
    out = []
    for idx, (ea, entry_off, image, avail, raw) in enumerate(mods):
        if 0 <= off and off + 4 <= avail and struct.unpack_from(">I", raw, off)[0] == word:
            out.append(idx)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("elf"); ap.add_argument("log"); ap.add_argument("--manifest")
    a = ap.parse_args(argv)
    mods = find_modules(open(a.elf, "rb").read())
    lifted = {}
    if a.manifest:
        for i, m in enumerate(json.load(open(a.manifest))):
            for ea in m.get("eas", [m.get("ea")]):
                lifted[ea] = (200 + i, m.get("code_end"))
    print("# %d module headers in %s" % (len(mods), a.elf))
    for i, (ea, eo, image, avail, _) in enumerate(mods):
        l = lifted.get(ea)
        print("#  idx %2d  EA 0x%06X  entry LS 0x%05X  header image 0x%05X  file bytes 0x%05X  %s" % (
            i, ea, BASE + eo, image, avail, "lifted as image %d code_end 0x%X" % l if l else "NOT in manifest"))
    rx = re.compile(r"\[spu-smc\] NEW site #(\d+) img=(\d+) entry=0x([0-9A-Fa-f]+) stop pc=0x([0-9A-Fa-f]+) word 0x([0-9A-Fa-f]+)")
    tally = {}
    for ln in open(a.log, encoding="utf-8", errors="replace"):
        m = rx.search(ln)
        if not m:
            continue
        n, img, entry, pc, word = int(m.group(1)), int(m.group(2)), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)
        ow = owners(mods, pc, word)
        if len(ow) == 1:
            ea = mods[ow[0]][0]; l = lifted.get(ea)
            where = "idx %d EA 0x%06X (%s)" % (ow[0], ea, ("image %d, pc %s code_end 0x%X" % (
                l[0], "BEYOND" if l[1] and pc >= l[1] else "inside", l[1] or 0)) if l else "NOT LIFTED")
            key = where.split(" (")[0] + (" NOT LIFTED" if not l else (" beyond code_end" if l[1] and pc >= l[1] else " inside code_end"))
        elif ow:
            where = "ambiguous: idx " + ",".join(map(str, ow)); key = "ambiguous"
        else:
            where = "no module holds this word (img %d own code?)" % img; key = "none (img %d)" % img
        tally[key] = tally.get(key, 0) + 1
        print("site #%-3d img=%d entry=0x%05X pc=0x%05X word=%08X -> %s" % (n, img, entry, pc, word, where))
    print("# summary:")
    for k in sorted(tally):
        print("#  %3d site(s): %s" % (tally[k], k))


if __name__ == "__main__":
    main()
