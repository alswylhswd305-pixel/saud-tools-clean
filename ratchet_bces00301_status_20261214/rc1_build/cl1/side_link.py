"""side_link -- make a new-named BCES00301 side exe from an existing build tree WITHOUT touching that tree.

  python side_link.py TAG --bld <existing ninja build dir> [--add SRC.c@LIKE[@PREINC;PREINC] ...] [--add-list FILE ...]
                      [--drop OBJ_SUFFIX ...] [--dry]

What it does (run inside a vcvars64 environment; see build_side.bat):
  1. reads <bld>\\build.ninja: the object list, link flags and libraries of SAUD_PS3_BCES00301.exe (read-only);
  2. compiles every --add source into cl1\\bld_<TAG>\\ with the exact flags/includes ninja uses for the source whose path
     ends with LIKE (e.g. runtime\\syscalls\\sys_cond.c, or spu\\jobmods_register.c), plus -I of LIKE's own folder;
     PREINC folders (optional third field, ';' separated) are searched BEFORE ninja's include folders -- needed for a
     copy of a runtime-layer source that Salem's build_rl_objs.ps1 compiles with extra -I folders in front.
     --add-list FILE reads more --add values from a text file, one per line (# = comment);
  3. links  <existing objects, minus --drop> + <new objects> + <same libs>  into
     BCES00301\\BCES00301\\build\\SAUD_PS3_BCES00301_<TAG>.exe  (map: cl1\\bld_<TAG>\\SAUD_PS3_BCES00301_<TAG>.map).
An object given explicitly wins over the same symbols in ps3recomp_runtime.lib, so "--add copy_of_sys_cond.c@...sys_cond.c"
replaces that one library member in the side exe only; the shared source and the other build stay as they are.
--reuse-from OLDTAG (2026-12-08): an --add object of cl1\\bld_OLDTAG is linked AS IT IS (not compiled, not copied) when
  its compile.log holds the same compile command and neither the source nor a header it includes with #include "..."
  from its own folder or a PREINC folder (followed recursively) is newer than that object. Headers of the read-only
  shared build tree are not checked (that tree is never edited by these side builds). The decisions are written to
  bld_<TAG>\\reused.txt. cl1m used it: 1 RSX copy compiled, the 31 hit-counter copies of cl1l reused.
Refuses to overwrite an existing exe of the same tag (pick a new tag). Nothing is deleted.
Own code (Claude, 2026-12-07).
"""
import argparse, os, re, subprocess, sys

RX_LOCAL_INC = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)


def can_reuse(old_obj, old_log, cmd, new_obj, src, inc_dirs):
    """-> (True, "") when old_obj may be linked instead of compiling src again, else (False, why)."""
    if not (os.path.isfile(old_obj) and os.path.isfile(old_log)):
        return False, "no earlier object"
    with open(old_log, encoding="utf-8", errors="replace") as f:
        first = f.readline().rstrip("\n")
    if first != " ".join(cmd).replace(new_obj, old_obj):
        return False, "compile command differs"
    t_obj = os.path.getmtime(old_obj)
    todo, seen = [src], set()
    while todo:
        p = os.path.normcase(os.path.abspath(todo.pop()))
        if p in seen:
            continue
        seen.add(p)
        if os.path.getmtime(p) > t_obj:
            return False, "%s is newer than the earlier object" % os.path.basename(p)
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                names = RX_LOCAL_INC.findall(f.read())
        except OSError:
            continue
        for n in names:
            for d in [os.path.dirname(p)] + list(inc_dirs):
                q = os.path.join(d, n)
                if os.path.isfile(q):
                    todo.append(q); break
    return True, ""

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(os.path.dirname(HERE), "BCES00301", "build")
TARGET = "SAUD_PS3_BCES00301"


def unesc(s):
    return s.replace("$:", ":").replace("$ ", " ").replace("$$", "$")


def split_ninja(line):
    return [unesc(x) for x in re.split(r"(?<!\$) ", line) if x]


def parse_build(ninja_text, out_suffix):
    """(inputs, vars) of the first build statement whose output ends with out_suffix."""
    for m in re.finditer(r"^build ([^\n]*?): (\S+) ([^\n]*)\n((?:  [^\n]*\n)*)", ninja_text, re.M):
        outs = split_ninja(m.group(1))
        if any(o.endswith(out_suffix) for o in outs):
            ins = []
            for tok in split_ninja(m.group(3)):
                if tok in ("|", "||"):
                    break
                ins.append(tok)
            v = dict(re.findall(r"^  (\w+) = (.*)$", m.group(4), re.M))
            return ins, v
    return None, None


def rule_command(rules_text, source_suffix, ninja_text):
    """compiler exe path used for C objects (from rules.ninja)."""
    m = re.search(r"command = \$\{LAUNCHER\}\$\{CODE_CHECK\}(\S*clang-cl\.exe)", rules_text)
    return m.group(1) if m else "clang-cl.exe"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("tag"); ap.add_argument("--bld", required=True)
    ap.add_argument("--add", action="append", default=[], help="SRC.c@LIKE_SOURCE_SUFFIX[@PREINC_DIR;PREINC_DIR...]")
    ap.add_argument("--add-list", action="append", default=[], help="text file with one --add value per line")
    ap.add_argument("--drop", action="append", default=[], help="suffix of an existing object to leave out")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--jobs", type=int, default=1, help="compile this many --add sources at the same time (default 1)")
    ap.add_argument("--reuse-from", default="", help="TAG of an earlier side build whose unchanged --add objects are linked as they are")
    a = ap.parse_args(argv)
    old_work = os.path.join(HERE, "bld_" + a.reuse_from) if a.reuse_from else ""
    if old_work and not os.path.isdir(old_work):
        sys.exit("--reuse-from: no folder %s" % old_work)
    reuse_lines = []
    bld = os.path.abspath(a.bld)
    ninja = open(os.path.join(bld, "build.ninja"), encoding="utf-8", errors="replace").read()
    rules = open(os.path.join(bld, "CMakeFiles", "rules.ninja"), encoding="utf-8", errors="replace").read()
    objs, lv = parse_build(ninja, TARGET + ".exe")
    if objs is None:
        sys.exit("link statement for %s.exe not found in %s" % (TARGET, bld))
    objs = [o if os.path.isabs(o) else os.path.join(bld, o) for o in objs]
    kept = [o for o in objs if not any(o.endswith(d) for d in a.drop)]
    for d in a.drop:
        if not any(o.endswith(d) for o in objs):
            sys.exit("--drop %s matches no object" % d)
    missing = [o for o in kept if not os.path.isfile(o)]
    if missing:
        sys.exit("missing objects (is the source build complete?): %s" % missing[:3])
    work = os.path.join(HERE, "bld_" + a.tag); os.makedirs(work, exist_ok=True)
    exe = os.path.join(OUT_DIR, "%s_%s.exe" % (TARGET, a.tag))
    if os.path.exists(exe) and not a.dry:
        sys.exit("refusing to overwrite %s (use a new tag)" % exe)
    cc = rule_command(rules, "", ninja)
    new_objs = []
    specs = list(a.add)
    for lst in a.add_list:                                   # one SRC@LIKE[@PREINC;...] per line, # = comment
        with open(lst, encoding="utf-8") as f:
            specs += [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    names = [os.path.basename(s.split("@")[0]).lower() for s in specs]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        sys.exit("two --add sources have the same file name (their objects would overwrite each other): %s" % dup)
    jobs = []                                                # (src, obj, cmd); compiled below, --jobs at a time
    for spec in specs:
        src, like, pre = (spec.split("@") + ["", ""])[:3]
        pre_inc = ["-I" + os.path.abspath(d) for d in pre.split(";") if d]
        for d in pre_inc:
            if not os.path.isdir(d[2:]):
                sys.exit("pre-include folder not found: %s" % d[2:])
        src = os.path.abspath(src)
        _, cv = parse_build(ninja, like.replace("/", "\\") + ".obj")
        if cv is None:
            sys.exit("no compile statement ends with %s.obj" % like)
        like_src, _ = None, None
        m = re.search(r"^build [^\n]*?%s\.obj: \S+ (\S+)" % re.escape(like.replace("/", "\\")), ninja, re.M)
        like_dir = os.path.dirname(unesc(m.group(1))) if m else None
        obj = os.path.join(work, os.path.basename(src) + ".obj")
        cmd = [cc, "/nologo"] + cv.get("DEFINES", "").split() + pre_inc + cv.get("INCLUDES", "").split() \
            + (["-I" + like_dir] if like_dir else []) + cv.get("FLAGS", "").split() + ["/Fo" + obj, "-c", "--", src]
        if old_work:
            base = os.path.basename(src)
            old_obj = os.path.join(old_work, base + ".obj")
            ok, why = can_reuse(old_obj, os.path.join(old_work, base + ".compile.log"), cmd, obj, src, [d[2:] for d in pre_inc])
            reuse_lines.append("%s %s%s" % ("REUSED  " if ok else "COMPILED", base, "" if ok else "  (" + why + ")"))
            if ok:
                print("[side_link] reuse %s from %s" % (base, os.path.basename(old_work)), flush=True)
                new_objs.append(old_obj)
                continue
        print("[side_link] compile %s (flags of %s)" % (os.path.basename(src), like), flush=True)
        jobs.append((src, obj, cmd))
        new_objs.append(obj)

    def compile_one(job):
        src, obj, cmd = job
        r = subprocess.run(cmd, capture_output=True, text=True)
        open(os.path.join(work, os.path.basename(src) + ".compile.log"), "w").write(" ".join(cmd) + "\n" + r.stdout + r.stderr)
        print("[side_link] %s %s" % ("compiled" if r.returncode == 0 else "FAILED", os.path.basename(src)), flush=True)
        return src, r
    if not a.dry and jobs:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
            results = list(ex.map(compile_one, jobs))
        failed = [(s, r) for s, r in results if r.returncode != 0]
        if failed:
            s, r = failed[0]
            sys.stderr.write(r.stdout[-3000:] + r.stderr[-3000:]); sys.exit("compile failed: %s (%d of %d failed)" % (s, len(failed), len(jobs)))
    libs = []
    for tok in lv.get("LINK_LIBRARIES", "").split():
        libs.append(os.path.join(bld, tok) if (not os.path.isabs(tok) and os.path.isfile(os.path.join(bld, tok))) else tok)
    flags = []
    for tok in lv.get("LINK_FLAGS", "").split():
        if tok.upper().startswith("/MAP:"):
            tok = "/MAP:" + os.path.join(work, "%s_%s.map" % (TARGET, a.tag))
        flags.append(tok)
    rsp = os.path.join(work, "link.rsp")
    open(rsp, "w").write("\n".join('"%s"' % o for o in new_objs + kept) + "\n" + "\n".join('"%s"' % l for l in libs) + "\n")
    m = re.search(r"(\S*lld-link\.exe)", rules)
    linker = m.group(1) if m else "lld-link.exe"
    cmd = [linker, "/nologo", "@" + rsp, "/out:" + exe, "/version:0.0"] + flags
    if old_work:
        with open(os.path.join(work, "reused.txt"), "w", encoding="utf-8") as f:
            f.write("# side_link --reuse-from %s: one line per --add source\n" % a.reuse_from + "\n".join(reuse_lines) + "\n")
    n_reused = sum(1 for l in reuse_lines if l.startswith("REUSED"))
    print("[side_link] link %d existing + %d new objects (%d of them reused from %s) -> %s"
          % (len(kept), len(new_objs), n_reused, os.path.basename(old_work) or "-", exe), flush=True)
    if a.dry:
        print(" ".join(cmd)); return
    r = subprocess.run(cmd, capture_output=True, text=True)
    open(os.path.join(work, "link.log"), "w").write(" ".join(cmd) + "\n" + r.stdout + r.stderr)
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-4000:] + r.stderr[-4000:]); sys.exit("link failed")
    print("[side_link] OK %s (%d bytes); map in %s" % (exe, os.path.getsize(exe), work))


if __name__ == "__main__":
    main()
