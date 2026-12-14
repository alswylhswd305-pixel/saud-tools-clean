"""Test of src\\saud_rsx_skipfp_list.inc (side exe cl1m) against src\\saud_rsx_skipfp.inc (cl1l), compiled for real.
Both .inc files are compiled with clang-cl against the SAME small stub (an rsx_state with the two fields the switch reads)
in a temp folder; nothing in cl1 is written. Checks:
  1. unset: nothing skipped, nothing printed (both);
  2. ONE value: the list version prints and returns exactly what cl1l's version does (1201 draws: log at 1, 601, 1201);
  3. two values (the deck's two passes): both skipped, any other program drawn;
  4. bad text ends the list with a message; more than 8 values are reported and ignored.
Needs Visual Studio Build Tools (vcvars64.bat) and the portable clang-cl that build_side.bat uses; prints SKIPPED and
exits 3 when they are missing (no proof = not a pass).
Own code (Claude, 2026-12-08)."""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
VCVARS = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
CLANG = r"<HOME>\Documents\Codex\2026-10-28\task\llvm_portable\unpacked\clang+llvm-23.1.4-x86_64-pc-windows-msvc\bin\clang-cl.exe"
STUB = r"""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned int u32;
typedef struct { u32 shader_program; u32 fragment_program_addr; } rsx_state;
#include "%s"
/* each argument: COUNT:SHADER_PROGRAM[:FP_ADDR]  (hex values) -> prints how many of COUNT draws were skipped */
int main(int argc, char** argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        char buf[128]; char* p; char* q; long count, k, skipped = 0; rsx_state s;
        strncpy(buf, argv[i], sizeof buf - 1); buf[sizeof buf - 1] = 0;
        p = strchr(buf, ':'); *p++ = 0; count = atol(buf);
        q = strchr(p, ':');
        s.shader_program = (u32)strtoul(p, NULL, 16);
        s.fragment_program_addr = q ? (u32)strtoul(q + 1, NULL, 16) : 0x7FFFFFF0u;
        for (k = 0; k < count; k++) skipped += saud_skipfp(&s);
        fflush(stderr);
        printf("%%s skipped %%ld of %%ld\n", argv[i], skipped, count);
        fflush(stdout);
    }
    return 0;
}
"""


def build(td, inc):
    c = os.path.join(td, "stub_%s.c" % inc.split(".")[0]); exe = c[:-2] + ".exe"
    with open(c, "w", encoding="ascii") as f:
        f.write(STUB % inc)
    bat = os.path.join(td, "b_%s.bat" % inc.split(".")[0])
    with open(bat, "w", encoding="ascii") as f:
        f.write('@echo off\ncall "%s" >nul || exit /b 90\n"%s" /nologo /W3 /I"%s" "%s" /Fe"%s" /Fo"%s" || exit /b 91\n'
                % (VCVARS, CLANG, SRC, c, exe, c[:-2] + ".obj"))
    r = subprocess.run(["cmd", "/c", bat], capture_output=True, text=True, cwd=td)
    assert r.returncode == 0 and os.path.isfile(exe), "compile failed (%d): %s" % (r.returncode, (r.stdout + r.stderr)[-1500:])
    return exe


def run(exe, value, args):
    env = {k: v for k, v in os.environ.items() if k != "SAUD_SKIP_FP"}
    if value is not None:
        env["SAUD_SKIP_FP"] = value
    r = subprocess.run([exe] + args, capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout, r.stderr


def main():
    if not (os.path.isfile(VCVARS) and os.path.isfile(CLANG)):
        print("SKIPPED: Visual Studio Build Tools or the portable clang-cl not found"); sys.exit(3)
    with tempfile.TemporaryDirectory(prefix="skipfp_") as td:
        old = build(td, "saud_rsx_skipfp.inc"); new = build(td, "saud_rsx_skipfp_list.inc")
        deck = ["1201:01383941", "5:01387E81", "3:12345678:01383940", "2:00000000:01387E80"]
        # 1. unset
        for exe in (old, new):
            out, err = run(exe, None, deck)
            assert err == "" and all(l.split()[2] == "0" for l in out.splitlines()), (out, err)
        print("OK   unset: nothing skipped, nothing printed (cl1l and list version)")
        # 2. one value: identical behaviour
        o1, e1 = run(old, "0x01383941", deck); o2, e2 = run(new, "0x01383941", deck)
        assert (o1, e1) == (o2, e2), ((o1, e1), (o2, e2))
        assert "1201:01383941 skipped 1201 of 1201" in o2 and "3:12345678:01383940 skipped 3 of 3" in o2     # program or address
        assert "5:01387E81 skipped 0 of 5" in o2
        assert e2.count("skipped ") == 3 and "[saud-skipfp] skipped 601 draws" in e2 and "skipped 1201 draws" in e2   # every 600
        print("OK   one value: list version = cl1l version (stdout and stderr byte-identical)")
        # 3. the deck's two passes
        out, err = run(new, "0x01383941,0x01387E81", deck + ["4:0A0B0C0D"])
        for want in ("1201:01383941 skipped 1201", "5:01387E81 skipped 5", "3:12345678:01383940 skipped 3",
                     "2:00000000:01387E80 skipped 2", "4:0A0B0C0D skipped 0"):
            assert want in out, (want, out)
        assert err.count("[saud-skipfp] ON:") == 2 and "0x01383941" in err and "0x01387E81" in err, err
        print("OK   two values: both passes skipped (by program or address), other programs drawn")
        for sep in ("0x01383941;0x01387E81", " 01383941  01387E81 ", "0x01383941, 0x01387E81"):
            assert run(new, sep, ["5:01387E81"])[0].strip().endswith("skipped 5 of 5"), sep
        print("OK   separators: comma, semicolon, spaces")
        # 4. bad input is reported, never guessed
        out, err = run(new, "0x01383941,zz,0x01387E81", ["5:01387E81", "5:01383941"])
        assert "cannot read 'zz,0x01387E81'" in err and "5:01387E81 skipped 0" in out and "5:01383941 skipped 5" in out, (out, err)
        out, err = run(new, "0x0138394G", ["5:0138394"])
        assert "cannot read" in err and "skipped 0" in out, (out, err)
        out, err = run(new, ",".join("%x" % (i + 1) for i in range(9)), ["1:8", "1:9"])
        assert err.count("ON:") == 8 and "more than 8 values: ignored from '9'" in err, err
        assert "1:8 skipped 1" in out and "1:9 skipped 0" in out, out
        print("OK   bad text ends the list with a message; a 9th value is reported and ignored")
    print("ALL OK")


if __name__ == "__main__":
    main()
