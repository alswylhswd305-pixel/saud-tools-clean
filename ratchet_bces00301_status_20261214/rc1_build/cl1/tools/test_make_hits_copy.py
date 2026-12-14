"""Test of make_hits_copy.py with an invented lifted file (no real sources needed).  python test_make_hits_copy.py"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import make_hits_copy as M  # noqa: E402

ok = True


def check(name, cond):
    global ok
    print(("OK   " if cond else "FAIL ") + name)
    ok = ok and bool(cond)


SRC = '''// lifted
#include "ppu_recomp.h"
#include <stdio.h>

void func_00010200(ppu_context* ctx) {
    ctx->gpr[3] = 1;
}

void func_000102A8(ppu_context* ctx) {
    func_00010200(ctx);
}
'''


def main():
    d = tempfile.mkdtemp(prefix="hits_copy_test_")
    src, out = os.path.join(d, "src"), os.path.join(d, "out")
    os.makedirs(src)
    with open(os.path.join(src, "ppu_recomp_000.cpp"), "w", newline="") as f:
        f.write(SRC)
    new, n = M.convert(SRC)
    check("two functions found", n == 2)
    check("hit line right after each definition", "void func_00010200(ppu_context* ctx) {\n    SAUD_HIT(0x00010200);" in new
          and "void func_000102A8(ppu_context* ctx) {\n    SAUD_HIT(0x000102A8);" in new)
    check("a call is not instrumented", new.count("SAUD_HIT(") == 2)
    check("header included once, after ppu_recomp.h", new.count("saud_func_hits.h") == 1
          and new.index("ppu_recomp.h") < new.index("saud_func_hits.h") < new.index("<stdio.h>"))
    check("nothing else changed", new.replace("\n    SAUD_HIT(0x00010200);  /* [saud-hits] */", "")
          .replace("\n    SAUD_HIT(0x000102A8);  /* [saud-hits] */", "").replace("\n" + M.INC_HITS, "") == SRC)
    try:
        M.convert(SRC + "\nstatic void func_00020000(ppu_context *ctx){\n}\n")
        check("a definition in another form is refused", False)
    except ValueError:
        check("a definition in another form is refused", True)
    crlf = SRC.replace("\n", "\r\n"); newc, nc = M.convert(crlf)
    check("CRLF file: same functions, CRLF kept", nc == 2 and newc == new.replace("\n", "\r\n"))
    check("cli writes the copy", M.main(["--src", src, "--out", out]) == 0 and os.path.isfile(os.path.join(out, "ppu_recomp_000.cpp")))
    try:
        M.main(["--src", src, "--out", out]); check("cli refuses to overwrite", False)
    except SystemExit as e:
        check("cli refuses to overwrite", "refusing" in str(e))
    check("--check: copy matches", M.main(["--src", src, "--out", out, "--check"]) == 0)
    with open(os.path.join(src, "ppu_recomp_000.cpp"), encoding="utf-8") as f:
        check("original unchanged", f.read() == SRC)
    print("test folder left in place (nothing deleted): " + d)
    print("ALL OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
