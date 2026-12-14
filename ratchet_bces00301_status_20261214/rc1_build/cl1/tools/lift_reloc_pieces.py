"""lift_reloc_pieces -- lift small relocatable SPU code pieces of an engine ELF, one image id each.

  python lift_reloc_pieces.py EBOOT.elf --pieces ..\\physcoll_pieces.json --out ..\\physcoll_pieces [--dry]

Why: Quest for Booty's PhysColl SPU job loads 20 small code pieces from EBOOT EA 0x8CDE80..0x8DC390 into its local store
with one MFC GET each; 11 of them land at a new LS address on almost every load (cl1\\spudump_cl1h1). They are not job
modules (no C0DEC0DE header), so lift_jobmods.py never sees them and they run in the SPU interpreter.
The pieces file is JSON: {"prefix": "physpc", "image_base": 221,
                          "pieces": [{"ea": "0x8CDE80", "size": "0x1A0", "canon": "0x19FB0"}, ...]}
  ea/size = what the game GETs; canon = the LS address the piece is lifted for (any address it was seen at).
What it does, per piece:
  1. reads SIZE bytes at EA from the ELF's PT_LOAD data (read-only);
  2. follows the code from offset 0 (direct branches + fallthrough) and through position-independent switch tables
     (`bi $rN` followed by words relative to the table itself); refuses a piece that branches outside itself;
  3. runs the EXISTING lifter (ps3recomp\\tools\\spu_lifter.py, not copied) with --reloc --base CANON, the code end and
     the switch targets as extra entries -> <out>\\<prefix>_<EA>.c/.h, functions under image id image_base + index;
then writes <out>\\<prefix>_register.c (a constructor: spu_begin_image(id), the lifted functions, and
saud_spu_piece_register(ea, size, canon, id, bytes) of cl1\\src\\saud_spu_pieces.inc; kill switch SAUD_PIECES_OFF=1),
<out>\\<prefix>_manifest.json and <out>\\side_add.txt (the --add-list for cl1\\side_link.py).
Nothing existing is modified or deleted; refuses to write into an --out that already has a register file.
Own code (Claude, 2026-12-07); the lifter it drives is ps3recomp\\tools\\spu_lifter.py.
"""
import argparse, json, os, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lift_one_jobmod import load_segments, PS3RECOMP_TOOLS      # same folder: ELF64 PT_LOAD reader

LS_SIZE = 0x40000
LIKE_CODE = "spu\\jobmod_aed7fd041414_eDEA0\\spu_recomp.c"        # compile flags to borrow in side_link.py
LIKE_REG = "spu\\jobmods_register.c"
_REL_JUMP, _REL_CONT = {0x064}, {0x066, 0x040, 0x042, 0x044, 0x046}   # br | brsl, brz, brnz, brhz, brhnz
_ABS = {0x060, 0x062}                                                  # bra, brasl
_IND_END = {0x1A8, 0x1AA}                                              # bi, iret: no fallthrough


def slice_piece(elf, ea, size):
    """The `size` file bytes at `ea`. Raises ValueError with the reason."""
    if size <= 0 or size & 3:
        raise ValueError("size 0x%X is not a positive multiple of 4" % size)
    for vaddr, blob in load_segments(elf):
        if vaddr <= ea < vaddr + len(blob):
            if ea - vaddr + size > len(blob):
                raise ValueError("0x%X bytes at EA 0x%X run past the segment's file data" % (size, ea))
            return bytes(blob[ea - vaddr:ea - vaddr + size])
    raise ValueError("EA 0x%X is not inside any PT_LOAD segment" % ea)


def word(raw, off):
    return struct.unpack_from(">I", raw, off)[0]


def piece_reach(raw, entries):
    """(offsets of the instructions reachable from `entries` by direct branches and fallthrough,
        [(offset, target offset)] of direct branches that leave the piece)."""
    seen, outside, work = set(), [], list(entries)
    while work:
        pc = work.pop()
        while 0 <= pc < len(raw) and pc not in seen and not pc & 3:
            seen.add(pc)
            w = word(raw, pc)
            op9, op11, i16 = w >> 23, w >> 21, (w >> 7) & 0xFFFF
            if op9 in _REL_JUMP or op9 in _REL_CONT:
                t = pc + ((i16 - 0x10000 if i16 & 0x8000 else i16) << 2)
                if 0 <= t < len(raw):
                    work.append(t)
                else:
                    outside.append((pc, t))
            elif op9 in _ABS:
                outside.append((pc, (i16 << 2) & 0x3FFFF))      # an absolute target is never inside relocatable code
            if op9 in _REL_JUMP or op9 == 0x060 or op11 in _IND_END:
                break
            pc += 4
    return seen, outside


def switch_table_at(raw, bi_off):
    """Targets (offsets) of the table that follows the `bi $rN` at bi_off, or [] if there is none.
    Compiler pattern: clgti $c,$idx,N-1 ... bi $rN ; table: N words, each = target - table address."""
    w = word(raw, bi_off)
    if w >> 21 != 0x1A8 or (w >> 7) & 0x7F == 0:               # not a bi, or `bi $r0` (a return)
        return []
    count = None
    for back in range(1, 17):                                   # the bounds check that guards the table
        o = bi_off - 4 * back
        if o < 0:
            break
        v = word(raw, o)
        if v >> 24 == 0x5C:                                     # clgti rt, ra, i10
            n = ((v >> 14) & 0x3FF) + 1
            if 2 <= n <= 256:
                count = n
            break
    tbl, out = bi_off + 4, []
    while tbl + 4 * len(out) + 4 <= len(raw) and (count is None or len(out) < count):
        e = word(raw, tbl + 4 * len(out))
        t = tbl + (e - (1 << 32) if e & 0x80000000 else e)
        if t & 3 or not 0 <= t < len(raw) or tbl <= t < tbl + 4 * (len(out) + 1):
            break
        out.append(t)
    if len(out) < 2 or (count is not None and len(out) != count):
        return []
    return out


def analyse(raw):
    """{'seen': set of code offsets, 'code_end': offset, 'tables': [(bi offset, [targets])], 'entries': sorted offsets}.
    Raises ValueError if the piece is not self-contained."""
    entries, tables = {0}, {}
    while True:
        seen, outside = piece_reach(raw, entries)
        if outside:
            raise ValueError("branches outside the piece: " + ", ".join("+0x%X -> 0x%X" % p for p in outside[:4]))
        new = {}
        for off in sorted(seen):
            if off not in tables:
                t = switch_table_at(raw, off)
                if t:
                    new[off] = t
        if not new:
            break
        tables.update(new)
        for t in new.values():
            entries.update(t)
    for bi_off, targets in tables.items():
        bad = [o for o in range(bi_off + 4, bi_off + 4 + 4 * len(targets), 4) if o in seen]
        if bad:
            raise ValueError("code runs into the switch table at +0x%X" % bad[0])
    if not seen:
        raise ValueError("no code at offset 0")
    return {"seen": seen, "code_end": max(seen) + 4, "tables": sorted(tables.items()), "entries": sorted(entries)}


def lift_piece(raw, name, prefix, canon, info, out):
    """Run the lifter. Returns {'funcs', 'unsupported', 'link_return_sites', 'log'} or None if it failed."""
    sys.path.insert(0, PS3RECOMP_TOOLS)
    from wrap_spu_elf import wrap
    tmp_elf = os.path.join(out, "_tmp_%s.elf" % name)
    with open(tmp_elf, "wb") as f:
        f.write(wrap(raw, base=canon, entry=canon))
    cmd = [sys.executable, os.path.join(PS3RECOMP_TOOLS, "spu_lifter.py"), "--auto-functions", tmp_elf,
           "--base", hex(canon), "--symbol-prefix", prefix, "-o", out, "--source-name", name + ".c",
           "--header-name", name + ".h", "--reloc", "--code-end", hex(canon + info["code_end"]),
           "--extra-funcs", ",".join(hex(canon + o) for o in info["entries"])]
    r = subprocess.run(cmd, capture_output=True, text=True)
    with open(os.path.join(out, name + ".lift.log"), "w", encoding="utf-8") as f:
        f.write(" ".join(cmd) + "\n" + r.stdout + r.stderr)
    if r.returncode != 0:
        sys.stderr.write(r.stderr[-2000:]); return None
    res = {"funcs": 0, "unsupported": 0, "link_return_sites": ""}
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.endswith("function(s) lifted"):
            res["funcs"] = int(s.split()[0])
        if "unsupported instruction(s)" in s:
            res["unsupported"] = int(s.split()[0])
        if "link-register return site(s)" in s:
            res["link_return_sites"] = s
    return res


def render_register(prefix, pieces):
    """C source of the registration TU. pieces = [{'name','ea','size','canon','image','raw'}]."""
    n = len(pieces)
    L = ["/* %s_register.c -- GENERATED by cl1\\tools\\lift_reloc_pieces.py (Claude, 2026-12-07)." % prefix,
         " * %d relocatable SPU code pieces of the title, each lifted once with spu_lifter.py --reloc at its canonical LS" % n,
         " * address and registered in the BCES00301-only piece table (cl1\\src\\saud_spu_pieces.inc): the runtime compares",
         " * the bytes of every load with the bytes below before it runs the lifted code.",
         " * SAUD_PIECES_OFF=1 registers nothing (the pieces stay in the interpreter): A/B on the same exe.",
         " * Contains the title's code bytes, like the lifted C it registers. BCES00301 side builds only. */",
         "#include <stdint.h>", "#include <stdio.h>", "#include <stdlib.h>", "",
         "extern void spu_begin_image(int image_id);",
         "extern int saud_spu_piece_register(uint32_t ea, uint32_t span, uint32_t canon, int image_id, const uint8_t* bytes);"]
    L += ["extern void %sspu_recomp_register(void);" % p["sym_prefix"] for p in pieces]
    for p in pieces:
        L += ["", "static const uint8_t bytes_%s[%d] = {" % (p["name"], len(p["raw"]))]
        L += ["    " + ",".join("0x%02X" % x for x in p["raw"][k:k + 16]) + "," for k in range(0, len(p["raw"]), 16)]
        L.append("};")
    L += ["", "__attribute__((constructor)) static void saud_%s_pieces_ctor(void)" % prefix, "{",
          '    const char* e = getenv("SAUD_PIECES_OFF");', "    int n = 0;",
          "    if (e && e[0] == '1') {",
          '        fprintf(stderr, "[saud-pieces] OFF by SAUD_PIECES_OFF: %d %s code pieces stay interpreted\\n");' % (n, prefix),
          "        return;", "    }"]
    for p in pieces:
        L.append("    spu_begin_image(%d); %sspu_recomp_register(); n += saud_spu_piece_register(0x%08Xu, 0x%Xu, 0x%Xu, %d, bytes_%s);"
                 % (p["image"], p["sym_prefix"], p["ea"], p["size"], p["canon"], p["image"], p["name"]))
    L += ["    spu_begin_image(0);",
          '    fprintf(stderr, "[saud-pieces] ON: %%d of %d %s code pieces registered (images %d..%d)\\n", n);'
          % (n, prefix, pieces[0]["image"], pieces[-1]["image"]), "}", ""]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("elf"); ap.add_argument("--pieces", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--dry", action="store_true", help="analyse and print the plan; write nothing")
    a = ap.parse_args(argv)
    with open(a.pieces, encoding="utf-8") as f:
        spec = json.load(f)
    prefix, image = spec["prefix"], int(spec["image_base"])
    with open(a.elf, "rb") as f:
        elf = f.read()
    plan = []
    for k, p in enumerate(spec["pieces"]):
        ea, size, canon = int(p["ea"], 0), int(p["size"], 0), int(p["canon"], 0)
        if canon & 3 or not 0 < canon < LS_SIZE or size > LS_SIZE - canon:
            sys.exit("lift_reloc_pieces: piece EA 0x%X: canon 0x%X is not a usable LS address" % (ea, canon))
        try:
            raw = slice_piece(elf, ea, size)
            info = analyse(raw)
        except ValueError as e:
            sys.exit("lift_reloc_pieces: piece EA 0x%X: %s" % (ea, e))
        name = "%s_%06X" % (prefix, ea)
        plan.append({"name": name, "sym_prefix": name + "_", "ea": ea, "size": size, "canon": canon,
                     "image": image + k, "raw": raw, "info": info})
        print("%s: EA 0x%X size 0x%X canon LS 0x%X image %d: %d instructions, code end +0x%X, %d switch table(s), %d entr%s"
              % (name, ea, size, canon, image + k, len(info["seen"]), info["code_end"], len(info["tables"]),
                 len(info["entries"]), "y" if len(info["entries"]) == 1 else "ies"))
    out = os.path.abspath(a.out)
    reg = os.path.join(out, prefix + "_register.c")
    if a.dry:
        print("dry run: would write %d lifted sources and %s" % (len(plan), reg)); return 0
    if os.path.exists(reg):
        sys.exit("lift_reloc_pieces: %s already exists (nothing overwritten; use a new --out)" % reg)
    os.makedirs(out, exist_ok=True)
    manifest, tot_f, tot_u = [], 0, 0
    for p in plan:
        res = lift_piece(p["raw"], p["name"], p["sym_prefix"], p["canon"], p["info"], out)
        if res is None:
            sys.exit("lift_reloc_pieces: the lifter failed for %s (see %s.lift.log)" % (p["name"], p["name"]))
        tot_f += res["funcs"]; tot_u += res["unsupported"]
        manifest.append({"name": p["name"], "ea": p["ea"], "size": p["size"], "canon": p["canon"], "image": p["image"],
                         "code_end_offset": p["info"]["code_end"], "instructions": len(p["info"]["seen"]),
                         "entries": p["info"]["entries"],
                         "switch_tables": [{"bi_offset": b, "targets": t} for b, t in p["info"]["tables"]],
                         "funcs": res["funcs"], "unsupported": res["unsupported"],
                         "link_return_sites": res["link_return_sites"]})
        print("  lifted %s: %d function(s), %d unsupported%s" % (p["name"], res["funcs"], res["unsupported"],
              "   <-- CHECK: " + res["link_return_sites"] if res["link_return_sites"] else ""))
    with open(reg, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_register(prefix, plan))
    with open(os.path.join(out, prefix + "_manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"prefix": prefix, "elf": os.path.abspath(a.elf), "pieces": manifest}, f, indent=1)
    with open(os.path.join(out, "side_add.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# --add-list for cl1\\side_link.py (written by lift_reloc_pieces.py)\n")
        for p in plan:
            f.write("%s@%s\n" % (os.path.join(out, p["name"] + ".c"), LIKE_CODE))
        f.write("%s@%s\n" % (reg, LIKE_REG))
    print("lifted %d piece(s): %d function(s), %d unsupported instruction(s); wrote %s" % (len(plan), tot_f, tot_u, reg))
    return 0


if __name__ == "__main__":
    sys.exit(main())
