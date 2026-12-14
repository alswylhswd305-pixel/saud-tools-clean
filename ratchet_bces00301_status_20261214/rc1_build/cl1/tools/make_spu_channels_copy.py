"""make_spu_channels_copy -- write the BCES00301-only copy of the shared SPU runtime source, with the piece-table hooks.

  python make_spu_channels_copy.py [--src ..\\..\\..\\runtime_layer\\src\\saud_spu_channels.c]
                                   [--out ..\\src\\saud_spu_channels_bces00301.c] [--check]

Why: the PhysColl job of Quest for Booty keeps up to 11 relocatable code pieces in local store at once; the shared
runtime tracks 4 code regions per SPU thread (spu_context.resident_code[4]). The extra table lives in
cl1\\src\\saud_spu_pieces.inc and needs four lines inside the runtime file. Shared runtime files must not change for
other games, so the four lines go into a COPY that only BCES00301 side exes link (cl1\\side_link.py --add ... --drop).
What it does:
  1. reads the shared source (read-only) and records its sha256 in the copy's first line;
  2. checks that each of the four anchors below occurs EXACTLY once (otherwise stops: the shared file changed shape);
  3. inserts one marked line at each anchor and writes the copy. An existing copy is first saved as
     <name>.bak_<YYYYMMDD_HHMMSS>. Nothing else is written; nothing is deleted.
  --check: write nothing; exit 0 if the existing copy was made from the current shared source, 1 if it is out of date.
Own code (Claude, 2026-12-07).
"""
import argparse, hashlib, os, shutil, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
DEF_SRC = os.path.normpath(os.path.join(HERE, "..", "..", "..", "runtime_layer", "src", "saud_spu_channels.c"))
DEF_OUT = os.path.normpath(os.path.join(HERE, "..", "src", "saud_spu_channels_bces00301.c"))
TAG = "/* [saud-pieces] BCES00301-only line (cl1/tools/make_spu_channels_copy.py) */"

# (anchor text, text to insert, "before" | "after"). Anchors are whole lines of the shared source (LF form).
EDITS = [
    ("static spu_lifted_fn spu_lifted_lookup_full(const spu_context* ctx, uint32_t lsa, int* reloc)\n",
     '#include "saud_spu_pieces.inc"   ' + TAG + "\n", "before"),
    ("    spu_fn fn = NULL;\n    if (ctx->resident_task) fn = spu_lookup_memoized(lsa, ctx->resident_task);\n",
     "    { spu_lifted_fn _pf = NULL; if (saud_pc_lookup(ctx, lsa, &_pf, reloc)) return _pf; }   " + TAG + "\n", "before"),
    ("    uint32_t lsa = (uint32_t)(ls - ctx->ls);\n    spu_ovl_dump(ctx, ea, lsa, ls, size);\n",
     "    saud_pc_note_get(ctx, ea, lsa, ls, size);   " + TAG + "\n", "after"),
    # in front of the dispatch cache (after the context got its cache id), so no cached answer depends on a claim
    ("        do id = __atomic_add_fetch(&s_dcache_next_id, 1, __ATOMIC_RELAXED); while (!id);\n        c->dcache_id = id;\n    }\n",
     "    { spu_lifted_fn _pf = NULL; if (saud_pc_lookup(ctx, lsa, &_pf, NULL)) return _pf; }   " + TAG + "\n", "after"),
]


def header_line(sha):
    return "/* GENERATED COPY of runtime_layer/src/saud_spu_channels.c (sha256 %s) + %d lines marked [saud-pieces]. " \
           "Do not edit; run cl1/tools/make_spu_channels_copy.py. */\n" % (sha, len(EDITS))


def make_copy(src_bytes):
    """(copy bytes, sha256 hex of the source). Raises ValueError when an anchor is missing or not unique."""
    sha = hashlib.sha256(src_bytes).hexdigest()
    crlf = b"\r\n" in src_bytes
    text = src_bytes.decode("utf-8", errors="surrogateescape")
    if crlf:
        text = text.replace("\r\n", "\n")
    for anchor, ins, where in EDITS:
        n = text.count(anchor)
        if n != 1:
            raise ValueError("anchor occurs %d time(s), expected 1: %r" % (n, anchor.splitlines()[0]))
        text = text.replace(anchor, ins + anchor if where == "before" else anchor + ins)
    text = header_line(sha) + text
    if crlf:
        text = text.replace("\n", "\r\n")
    return text.encode("utf-8", errors="surrogateescape"), sha


def source_sha_of_copy(copy_bytes):
    """The source sha256 recorded in a copy's first line, or None."""
    first = copy_bytes.split(b"\n", 1)[0].decode("ascii", errors="replace")
    i = first.find("(sha256 ")
    return first[i + 8:i + 72] if i != -1 else None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=DEF_SRC); ap.add_argument("--out", default=DEF_OUT)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    with open(a.src, "rb") as f:
        src = f.read()
    try:
        out, sha = make_copy(src)
    except ValueError as e:
        sys.exit("make_spu_channels_copy: %s" % e)
    old = None
    if os.path.exists(a.out):
        with open(a.out, "rb") as f:
            old = f.read()
    if a.check:
        if old is None:
            print("no copy at %s" % a.out); return 1
        ok = source_sha_of_copy(old) == sha and old == out
        print("copy is %s (shared source sha256 %s)" % ("up to date" if ok else "OUT OF DATE", sha[:16]))
        return 0 if ok else 1
    if old == out:
        print("copy already up to date: %s" % a.out); return 0
    if old is not None:
        bak = a.out + ".bak_" + time.strftime("%Y%m%d_%H%M%S")
        shutil.copy2(a.out, bak)
        print("saved the previous copy as %s" % bak)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "wb") as f:
        f.write(out)
    print("wrote %s (%d bytes = shared source %d bytes + header + %d inserted lines; source sha256 %s)"
          % (a.out, len(out), len(src), len(EDITS), sha[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
