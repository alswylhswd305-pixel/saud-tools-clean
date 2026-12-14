"""make_rsx_commands_copy -- write the BCES00301-only copy of the shared RSX command source, with the vertex-base hooks.

  python make_rsx_commands_copy.py [--src ..\\..\\..\\runtime_layer\\src\\saud_rsx_commands.c]
                                   [--out ..\\src\\saud_rsx_commands_bces00301.c] [--check]

Why: the shared runtime ignores NV4097 0x1738 (vertex data base offset) and 0x173C (base index). Quest for Booty
puts the address of every mesh's vertex block into 0x1738, so its meshes were read from the wrong place and drawn
as stretched sheets. The handling lives in cl1\\src\\saud_rsx_vbase.inc and needs six lines inside the runtime
file. Shared runtime files must not change for other games, so the six lines go into a COPY that only BCES00301
side exes link (cl1\\side_link.py --add ... --drop rl_objs\\rsx_commands.obj).
What it does (same method as make_spu_channels_copy.py, from which this file is adapted):
  1. reads the shared source (read-only) and records its sha256 in the copy's first line;
  2. checks that each anchor below occurs EXACTLY once (otherwise stops: the shared file changed shape);
  3. inserts one marked line at each anchor and writes the copy. An existing copy is first saved as
     <name>.bak_<YYYYMMDD_HHMMSS>. Nothing else is written; nothing is deleted.
  --check: write nothing; exit 0 if the existing copy was made from the current shared source, 1 if it is out of date.
Own code (Claude, 2026-12-07).
"""
import argparse, hashlib, os, re, shutil, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
DEF_SRC = os.path.normpath(os.path.join(HERE, "..", "..", "..", "runtime_layer", "src", "saud_rsx_commands.c"))
DEF_OUT = os.path.normpath(os.path.join(HERE, "..", "src", "saud_rsx_commands_bces00301.c"))
TAG = "/* [saud-vbase] BCES00301-only line (cl1/tools/make_rsx_commands_copy.py) */"

# (anchor text, text to insert, "before" | "after"). Anchors are whole lines of the shared source (LF form).
EDITS = [
    # the helpers, in front of the first function that uses them
    ("void rsx_state_init(rsx_state* state)\n",
     '#include "saud_rsx_vbase.inc"   ' + TAG + "\n", "before"),
    # a state reset forgets the registers
    ("    memset(state, 0, sizeof(rsx_state));\n",
     "    saud_vbase_reset();   " + TAG + "\n", "after"),
    # array offset register written: remember the game's value, store the resolved one
    ("        state->vertex_attribs[index].offset = data;\n",
     "        saud_vbase_set_raw(state, index, data);   " + TAG + "\n", "after"),
    # 0x1738 / 0x173C: in front of the method dispatch (right after the SF_METHLOG block that only logs them)
    ('    /* RSX_TRACE=<N>: trace the first N methods (bare "1" keeps the old 250).\n',
     "    if ((method == 0x1738 || method == 0x173C) && saud_vbase_write(state, method, data)) return 0;   " + TAG + "\n",
     "before"),
    # base index: array draws do not use it, indexed draws do
    ('        ps3_ms("rsx:draw_arrays");\n',
     "        saud_vbase_draw(state, 0);   " + TAG + "\n", "before"),
    ('        ps3_ms("rsx:draw_indexed");\n',
     "        saud_vbase_draw(state, 1);   " + TAG + "\n", "before"),
]


# --skipfp (side exe cl1l and later, 2026-12-08): 3 more marked lines. SAUD_SKIP_FP=<fp address> drops the draws of ONE
# fragment program before the backend sees them (diagnostic switch, src\saud_rsx_skipfp.inc; unset = no change).
TAG_SKIP = "/* [saud-skipfp] BCES00301-only line (cl1/tools/make_rsx_commands_copy.py --skipfp) */"
EDITS_SKIPFP = [
    ("void rsx_state_init(rsx_state* state)\n", '#include "saud_rsx_skipfp.inc"   ' + TAG_SKIP + "\n", "before"),
    ('        ps3_ms("rsx:draw_arrays");\n', "        if (saud_skipfp(state)) return 0;   " + TAG_SKIP + "\n", "before"),
    ('        ps3_ms("rsx:draw_indexed");\n', "        if (saud_skipfp(state)) return 0;   " + TAG_SKIP + "\n", "before"),
]


SKIPFP_INC = "saud_rsx_skipfp.inc"        # cl1l: one fragment program. cl1m: --skipfp-inc saud_rsx_skipfp_list.inc (up to 8)


def header_line(sha, skipfp=False, skipfp_inc=SKIPFP_INC):
    extra = " + %d lines marked [saud-skipfp]" % len(EDITS_SKIPFP) if skipfp else ""
    opt = (" --skipfp" + ("" if skipfp_inc == SKIPFP_INC else " --skipfp-inc " + skipfp_inc)) if skipfp else ""
    return "/* GENERATED COPY of runtime_layer/src/saud_rsx_commands.c (sha256 %s) + %d lines marked [saud-vbase]%s. " \
           "Do not edit; run cl1/tools/make_rsx_commands_copy.py%s. */\n" % (sha, len(EDITS), extra, opt)


def make_copy(src_bytes, skipfp=False, skipfp_inc=SKIPFP_INC):
    """(copy bytes, sha256 hex of the source). Raises ValueError when an anchor is missing or not unique.
    skipfp_inc = the file the [saud-skipfp] #include line names (default: cl1l's one-value switch)."""
    if not re.match(r"^[A-Za-z0-9_]+\.inc$", skipfp_inc):
        raise ValueError("--skipfp-inc must be a plain file name like saud_rsx_skipfp_list.inc, got %r" % skipfp_inc)
    sha = hashlib.sha256(src_bytes).hexdigest()
    crlf = b"\r\n" in src_bytes
    text = src_bytes.decode("utf-8", errors="surrogateescape")
    if crlf:
        text = text.replace("\r\n", "\n")
    edits_skip = [(a, ins.replace(SKIPFP_INC, skipfp_inc), w) for a, ins, w in EDITS_SKIPFP]
    for anchor, ins, where in EDITS + (edits_skip if skipfp else []):
        n = text.count(anchor)
        if n != 1:
            raise ValueError("anchor occurs %d time(s), expected 1: %r" % (n, anchor.splitlines()[0]))
        text = text.replace(anchor, ins + anchor if where == "before" else anchor + ins)
    text = header_line(sha, skipfp, skipfp_inc) + text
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
    ap.add_argument("--skipfp", action="store_true", help="also the 3 [saud-skipfp] lines (SAUD_SKIP_FP switch)")
    ap.add_argument("--skipfp-inc", default=SKIPFP_INC,
                    help="file the skip line includes (default %s; saud_rsx_skipfp_list.inc = up to 8 values)" % SKIPFP_INC)
    a = ap.parse_args(argv)
    with open(a.src, "rb") as f:
        src = f.read()
    try:
        out, sha = make_copy(src, a.skipfp, a.skipfp_inc)
    except ValueError as e:
        sys.exit("make_rsx_commands_copy: %s" % e)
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
