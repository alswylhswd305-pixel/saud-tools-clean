"""Test of side_link.can_reuse (the --reuse-from decision) on made-up files in a temp folder. No compiler, no build.
Own code (Claude, 2026-12-08)."""
import os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import side_link as m


def write(p, text, t):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    os.utime(p, (t, t))


def main():
    with tempfile.TemporaryDirectory() as d:
        T = time.time() - 1000
        src = os.path.join(d, "src", "a.c"); pre = os.path.join(d, "pre")
        old_w, new_w = os.path.join(d, "bld_old"), os.path.join(d, "bld_new")
        old_obj, new_obj = os.path.join(old_w, "a.c.obj"), os.path.join(new_w, "a.c.obj")
        cmd = ["clang-cl.exe", "/nologo", "-I" + pre, "/O2", "/Fo" + new_obj, "-c", "--", src]
        old_cmd = " ".join(cmd).replace(new_obj, old_obj)
        write(src, '#include "a.h"\n#include "b.h"\n#include <stdio.h>\nint a;\n', T)
        write(os.path.join(d, "src", "a.h"), '#include "deep.h"\n', T)          # own folder
        write(os.path.join(pre, "b.h"), "int b;\n", T)                          # PREINC folder
        write(os.path.join(pre, "deep.h"), "int deep;\n", T)                    # found from a.h through PREINC
        write(old_obj, "obj", T + 10); write(os.path.join(old_w, "a.c.compile.log"), old_cmd + "\nok\n", T + 10)
        log = os.path.join(old_w, "a.c.compile.log")

        assert m.can_reuse(old_obj, log, cmd, new_obj, src, [pre]) == (True, "")
        print("OK   same command, nothing newer -> reused")
        assert m.can_reuse(os.path.join(old_w, "x.obj"), log, cmd, new_obj, src, [pre])[1] == "no earlier object"
        cmd2 = cmd[:3] + ["/O1"] + cmd[4:]
        assert m.can_reuse(old_obj, log, cmd2, new_obj, src, [pre])[1] == "compile command differs"
        print("OK   no object / other flags -> compiled")
        for name, p in (("a.c", src), ("a.h", os.path.join(d, "src", "a.h")), ("b.h", os.path.join(pre, "b.h")),
                        ("deep.h", os.path.join(pre, "deep.h"))):
            os.utime(p, (T + 20, T + 20))
            ok, why = m.can_reuse(old_obj, log, cmd, new_obj, src, [pre])
            assert not ok and why.startswith(name), (name, why)
            os.utime(p, (T, T))
        print("OK   a newer source, own-folder header, PREINC header or header-of-a-header -> compiled")
        # the real case of cl1m: the RSX copy includes saud_rsx_skipfp_list.inc, which is newer than any cl1l object
        write(os.path.join(d, "src", "r.c"), '#include "saud_rsx_skipfp_list.inc"\n', T)
        write(os.path.join(d, "src", "saud_rsx_skipfp_list.inc"), "x\n", T + 20)
        r_obj_old = os.path.join(old_w, "r.c.obj"); r_new = os.path.join(new_w, "r.c.obj")
        rcmd = ["cc", "/Fo" + r_new, os.path.join(d, "src", "r.c")]
        write(r_obj_old, "obj", T + 10); write(os.path.join(old_w, "r.c.compile.log"), " ".join(rcmd).replace(r_new, r_obj_old) + "\n", T + 10)
        assert m.can_reuse(r_obj_old, os.path.join(old_w, "r.c.compile.log"), rcmd, r_new, os.path.join(d, "src", "r.c"), [])[1] \
            == "saud_rsx_skipfp_list.inc is newer than the earlier object"
        print("OK   a changed .inc forces a compile")
        # include cycles do not loop
        write(os.path.join(pre, "b.h"), '#include "b.h"\n', T)
        assert m.can_reuse(old_obj, log, cmd, new_obj, src, [pre]) == (True, "")
        print("OK   include cycle handled")
    print("ALL OK")


if __name__ == "__main__":
    main()
