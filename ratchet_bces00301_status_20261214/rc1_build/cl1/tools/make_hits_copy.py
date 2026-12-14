"""make_hits_copy -- write COPIES of the lifted ppu_recomp_*.cpp with a per-function hit counter line (SAUD Hub "Live").

  python make_hits_copy.py [--src ..\\..\\BCES00301\\project\\recompiled] [--out ..\\hits_src] [--check] [--only 000,001]

For every `void func_XXXXXXXX(ppu_context* ctx) {` line (the lifter's exact form, at the start of a line) the copy gets
the next line   `    SAUD_HIT(0xXXXXXXXX);  /* [saud-hits] */`   and one `#include "saud_func_hits.h"` after the first
`#include "ppu_recomp.h"`. Nothing else changes. The macro and the counter live in cl1\\src\\saud_func_hits.h / .c
(off unless SAUD_FUNC_HITS=1). Design: sfauto\\tools\\saud_hub\\LIVE_MODE_DESIGN.md.

* The originals are only read. The tool refuses to write over an existing copy (pick a new --out), except with
  --check, which writes nothing and compares an existing copy with what it would write.
* Every copy is checked: the number of inserted lines must equal the number of `func_XXXXXXXX(` definitions found by a
  looser pattern; a file where they differ is refused (a definition in another form would be missed silently).
* Prints one line per file and a JSON summary (files, functions, bytes) at the end.
Own code (Claude, 2026-12-08). Test: test_make_hits_copy.py
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEF_EXACT = re.compile(r"^void func_([0-9A-F]{8})\(ppu_context\* ctx\) \{(?=\r?$)", re.M)   # CRLF or LF files
DEF_LOOSE = re.compile(r"^[A-Za-z_][\w \*]*\bfunc_[0-9A-Fa-f]{8}\s*\(\s*ppu_context\s*\*\s*\w*\s*\)\s*\{", re.M)
INC_MAIN = '#include "ppu_recomp.h"'
INC_HITS = '#include "saud_func_hits.h"  /* [saud-hits] */'


def convert(text):
    """-> (new text, number of functions). Raises ValueError when the file has a definition in another form."""
    n_exact = len(DEF_EXACT.findall(text))
    n_loose = len(DEF_LOOSE.findall(text))
    if n_exact != n_loose:
        raise ValueError("%d exact definitions but %d loose ones: a definition in another form would be missed" % (n_exact, n_loose))
    if INC_MAIN not in text:
        raise ValueError("no %s line" % INC_MAIN)
    nl = "\r\n" if "\r\n" in text else "\n"                  # keep the file's own line ending
    out = DEF_EXACT.sub(lambda m: m.group(0) + nl + "    SAUD_HIT(0x%s);  /* [saud-hits] */" % m.group(1), text)
    out = out.replace(INC_MAIN, INC_MAIN + nl + INC_HITS, 1)
    return out, n_exact


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", default=os.path.normpath(os.path.join(HERE, "..", "..", "BCES00301", "project", "recompiled")))
    ap.add_argument("--out", default=os.path.normpath(os.path.join(HERE, "..", "hits_src")))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="comma list of file numbers, e.g. 000,001")
    a = ap.parse_args(argv)
    names = sorted(f for f in os.listdir(a.src) if re.fullmatch(r"ppu_recomp_\d{3}\.cpp", f))
    if a.only:
        want = {"ppu_recomp_%s.cpp" % x.strip() for x in a.only.split(",")}
        names = [n for n in names if n in want]
    if not names:
        sys.exit("no ppu_recomp_NNN.cpp in " + a.src)
    if not a.check:
        clash = [n for n in names if os.path.exists(os.path.join(a.out, n))]
        if clash:
            sys.exit("refusing to overwrite existing copies in %s (%s ...): use a new --out" % (a.out, clash[0]))
        os.makedirs(a.out, exist_ok=True)
    total_f, total_b, bad = 0, 0, []
    for n in names:
        with open(os.path.join(a.src, n), encoding="utf-8", errors="surrogateescape", newline="") as f:
            text = f.read()
        try:
            new, k = convert(text)
        except ValueError as e:
            bad.append(n); print("%s: REFUSED (%s)" % (n, e)); continue
        dst = os.path.join(a.out, n)
        if a.check:
            with open(dst, encoding="utf-8", errors="surrogateescape", newline="") as f:
                same = f.read() == new
            print("%s: %d functions, copy %s" % (n, k, "matches" if same else "DIFFERS"))
            if not same:
                bad.append(n)
        else:
            with open(dst, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write(new)
            print("%s: %d functions -> %s" % (n, k, dst), flush=True)
        total_f += k; total_b += len(new)
    print(json.dumps({"files": len(names) - len(bad), "refused_or_differs": bad, "functions": total_f, "bytes": total_b, "out": a.out}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
