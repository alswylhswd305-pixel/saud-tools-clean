"""saud.builder -- one manifest -> one reproducible release candidate (replaces the chain of per-step build scripts).

  python -m saud build MANIFEST.json [--out NAME] [--verify-rsp REFERENCE.rsp] [--dry-run]

Manifest (game-specific, profiles/<game>/rc.json):
  base_rsp      the verified base link (Strikeforce: native_n22)
  runtime_lib   the line before which "add" objects are inserted (they win over the static library members)
  toolchain     clang-cl / lld-link paths, ninja file with the per-object compile rules
  components    list of {name, kind: swap|add, obj | build, replaces?, note}
                build = {src, lang c|cpp, rule (ninja "build ..." prefix), patches [[script, ...]], extra [...],
                         abs_includes {relative: absolute}}
  dlls          [{name, build: {...}}] or prebuilt paths;  files: [[src, dest-in-output], ...]
  checks        {"forbid_objects": [regex], "require_imports": ["at3.dll"]}
Every built object is cached under build/rc_cache keyed by SHA-256 of (source, patch scripts, flags): unchanged
components are not recompiled. Compiles run in parallel (saud.turbo). Output is a NEW exe_copies folder (never
overwritten) with BUILD_MANIFEST.json (the resolved manifest + hashes) and MD5.txt.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, time

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.hexdigest()


def ninja_rule(ninja, prefix):
    L = open(ninja, encoding="utf-8", errors="replace").read().splitlines()
    i = next((k for k, x in enumerate(L) if x.startswith(prefix)), None)
    if i is None:
        raise KeyError("no ninja rule: " + prefix)
    get = lambda key: next((x.split(" = ", 1)[1].split() for x in L[i + 1:i + 9] if x.strip().startswith(key + " = ")), [])
    return get("FLAGS"), get("INCLUDES"), get("DEFINES")


def msvc_env(vcvars):
    r = subprocess.run(f'cmd /c ""{vcvars}" >nul 2>&1 && set"', capture_output=True, text=True, shell=True)
    env = dict(os.environ)
    for line in r.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1); env[k] = v
    return env


def prepare_source(root, comp, work):
    """apply patch scripts in order (each: python SCRIPT IN OUT) and absolute-include rewrites -> final source path"""
    b = comp["build"]; src = os.path.join(root, b["src"]); cur = src
    os.makedirs(work, exist_ok=True)
    for k, p in enumerate(b.get("patches", [])):
        out = os.path.join(work, f"{comp['name']}.p{k}" + os.path.splitext(src)[1])
        r = subprocess.run([sys.executable, "-I", "-B", os.path.join(root, p), cur, out], capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{comp['name']}: patch {p} failed: {(r.stdout + r.stderr)[-400:]}")
        cur = out
    if b.get("abs_includes"):
        s = open(cur, encoding="latin1").read()
        for rel, ab in b["abs_includes"].items():
            s = s.replace(rel, '"' + os.path.join(root, ab).replace("\\", "/") + '"')
        cur2 = os.path.join(work, comp["name"] + ".final" + os.path.splitext(src)[1]); open(cur2, "w", encoding="latin1").write(s); cur = cur2
    return src, cur


def build(manifest_path, out_name=None, verify_rsp=None, dry=False, compile_only=False, scratch=None):
    """scratch=DIR: everything (objects, link) goes to DIR with an empty cache = a from-source rebuild for
    `saud kb reproduce`; nothing is written to exe_copies; returns the exe path."""
    M = json.load(open(manifest_path, encoding="utf-8")); root = M["root"]; tc = M["toolchain"]
    sys.path.insert(0, WS); from saud import turbo
    cache = scratch or os.path.join(root, M.get("cache_dir", "sfauto/rc_cache")); os.makedirs(cache, exist_ok=True)
    work = os.path.join(cache, "work"); env = None
    resolved, jobs = [], []
    for c in M["components"]:
        if "obj" in c:
            p = os.path.join(root, c["obj"])
            if not os.path.isfile(p): raise FileNotFoundError(f"{c['name']}: {p}")
            resolved.append(dict(c, path=p, sha256=sha(open(p, "rb").read()), built=False)); continue
        b = c["build"]; src, final = prepare_source(root, c, work)
        flags, incs, defs = ninja_rule(os.path.join(root, tc["ninja"]), b["rule"])
        key = sha(open(final, "rb").read(), json.dumps(b, sort_keys=True), " ".join(flags + incs + defs), tc["clang_cl"])[:24]
        obj = os.path.join(cache, f"{c['name']}_{key}.obj")
        cmd = [tc["clang_cl"], "/nologo", "-TP" if b.get("lang") == "cpp" else "-TC"] + flags + defs + \
              [x.replace("{root}", root) for x in b.get("extra", [])] + incs + ["-w", "/Fo" + obj, "-c", "--", final]
        resolved.append(dict(c, path=obj, cache_key=key, built=not os.path.isfile(obj)))
        if not os.path.isfile(obj): jobs.append(cmd)
    print(f"[build] components {len(resolved)}: to compile {len(jobs)}, cached {sum(1 for r in resolved if 'cache_key' in r and not r['built'])}, prebuilt {sum(1 for r in resolved if 'cache_key' not in r)}")
    if jobs and not dry:
        env = msvc_env(tc["vcvars"])
        res, w, why = turbo.run_cmds(jobs, mem_per_job_gb=2.0, env=env)
        bad = [(c[-1], o) for c, rc, o, s in res if rc]
        print(f"[build] compiled {len(res)} with {w} worker(s) ({why}); failures {len(bad)}")
        for f, o in bad: print("  FAIL", f, o[-800:])
        if bad: raise RuntimeError("compile failures")
    if compile_only:
        print('[build] compile-only: done'); return 0
    # DLLs (built from sources, each its own link)
    dll_out = []
    for d in M.get("dlls", []):
        if "path" in d: dll_out.append((os.path.join(root, d["path"]), None)); continue
        objs = []
        for s in d["sources"]:
            flags, incs, defs = ninja_rule(os.path.join(root, tc["ninja"]), d["rule_prefix"] + os.path.basename(s) + ".obj:")
            key = sha(open(os.path.join(root, s), "rb").read(), " ".join(flags + incs + defs))[:24]
            o = os.path.join(cache, f"{d['name']}_{os.path.basename(s)}_{key}.obj"); objs.append(o)
            if not os.path.isfile(o) and not dry:
                env = env or msvc_env(tc["vcvars"])
                r = subprocess.run([tc["clang_cl"], "/nologo", "-TP"] + flags + defs + incs + ["/Fo" + o, "-c", "--", os.path.join(root, s)], capture_output=True, text=True, env=env)
                if r.returncode: raise RuntimeError(f"{d['name']}: {s}: {(r.stdout + r.stderr)[-600:]}")
        dll = os.path.join(cache, d["name"] + ".dll"); lib = os.path.join(cache, d["name"] + ".lib")
        if not dry:
            env = env or msvc_env(tc["vcvars"])
            r = subprocess.run([tc["lld_link"], "/nologo", "/DLL", "/DEF:" + os.path.join(root, d["def"])] + objs +
                               ["/OUT:" + dll, "/IMPLIB:" + lib, "/machine:x64", "/INCREMENTAL:NO"], capture_output=True, text=True, env=env)
            if r.returncode: raise RuntimeError(f"{d['name']} link: {(r.stdout + r.stderr)[-600:]}")
        dll_out.append((dll, lib))
        resolved.append(dict(name=d["name"] + ".lib", kind="add", path=lib, note=f"import library of {d['name']}.dll"))
    # link line
    base = [l.strip() for l in open(os.path.join(root, M["base_rsp"])) if l.strip()]
    rsp = list(base)
    for r in resolved:
        q = f'"{r["path"]}"'
        if r["kind"] == "swap":
            old = f'"{os.path.join(root, r["replaces"])}"'
            n = rsp.count(old)
            if n != 1: raise RuntimeError(f"{r['name']}: replaced line found {n}x: {old}")
            rsp[rsp.index(old)] = q
        else:
            ix = next(i for i, l in enumerate(rsp) if l.endswith(M["runtime_lib"] + '"'))
            rsp.insert(ix, q)
    if verify_rsp:
        ref = [l.strip() for l in open(verify_rsp) if l.strip()]
        same = [os.path.basename(x).lower() for x in rsp] == [os.path.basename(x).lower() for x in ref]
        print(f"[build] link line vs {os.path.basename(verify_rsp)}: {'SAME object list' if same else 'DIFFERENT'} ({len(rsp)} vs {len(ref)} lines)")
    if dry:
        return 0
    out_name = out_name or M["out_name"]; X = os.path.join(root, "sfauto", "exe_copies", out_name)
    if not scratch:
        if os.path.exists(os.path.join(X, "MyGameRecomp.exe")): raise RuntimeError(f"{X} already has an exe; not overwriting")
        os.makedirs(X, exist_ok=True)
    B = os.path.join(cache, out_name); os.makedirs(B, exist_ok=True)
    open(os.path.join(B, "link.rsp"), "w").write("\n".join(rsp) + "\n")
    exe = os.path.join(B, "MyGameRecomp.exe"); mp = os.path.join(B, "MyGameRecomp.map")
    env = env or msvc_env(tc["vcvars"]); t0 = time.time()
    r = subprocess.run([tc["lld_link"], "/nologo", "@" + os.path.join(B, "link.rsp"), "/out:" + exe, "/machine:x64", "/INCREMENTAL:NO",
                        "/subsystem:console", "/MAP:" + mp], capture_output=True, text=True, env=env)
    if r.returncode: raise RuntimeError("link failed: " + (r.stdout + r.stderr)[-1500:])
    print(f"[build] linked in {time.time() - t0:.1f} s")
    m = open(mp, encoding="utf-8", errors="replace").read()
    for pat in M.get("checks", {}).get("forbid_objects", []):
        hits = re.findall(pat, m)
        if hits: raise RuntimeError(f"forbidden object in exe: {pat} ({len(hits)} symbols)")
    for imp in M.get("checks", {}).get("require_map", []):
        if imp not in m: raise RuntimeError(f"required symbol missing from the map: {imp}")
    if scratch:
        return exe
    shutil.copy2(exe, os.path.join(X, "MyGameRecomp.exe"))
    for dll, lib in dll_out: shutil.copy2(dll, X)
    for src, dest in M.get("files", []):
        d = os.path.join(X, dest); os.makedirs(os.path.dirname(d), exist_ok=True); shutil.copy2(os.path.join(root, src), d)
    for src, dest in M.get("dirs", []):
        shutil.copytree(os.path.join(root, src), os.path.join(X, dest), dirs_exist_ok=True)
    md5 = hashlib.md5(open(exe, "rb").read()).hexdigest().upper()
    open(os.path.join(X, "MD5.txt"), "w").write(f"MyGameRecomp.exe {md5} ({out_name}: built by saud build from {os.path.relpath(manifest_path, root)}; CANDIDATE, NOT golden)\n")
    json.dump(dict(manifest=os.path.relpath(manifest_path, root), built=time.strftime("%Y-%m-%d %H:%M:%S"), exe_md5=md5,
                   components=[{k: v for k, v in r.items() if k != "build"} for r in resolved]),
              open(os.path.join(X, "BUILD_MANIFEST.json"), "w"), indent=1)
    print(f"[build] {out_name}: MyGameRecomp.exe {md5} -> {X}")
    return 0


KEEP = ("saud_settings.ini", "saud_input.ini", "screenshots")   # the player's own files survive every update


def install(root, build, dest=None):
    """copy a built release candidate into the ONE stable game folder (fixed exe path: NVIDIA App per-program settings
    such as RTX HDR, firewall rules and shortcuts keep working across updates). The player's settings, bindings and
    screenshots in the stable folder are kept; the previous exe is kept as MyGameRecomp.prev.exe for rollback."""
    src = os.path.join(root, "sfauto", "exe_copies", build)
    dest = dest or os.path.join(root, "SAUD_Strikeforce_Game")
    if not os.path.isfile(os.path.join(src, "MyGameRecomp.exe")): raise FileNotFoundError(src)
    os.makedirs(dest, exist_ok=True)
    old = os.path.join(dest, "MyGameRecomp.exe")
    if os.path.isfile(old): shutil.copy2(old, os.path.join(dest, "MyGameRecomp.prev.exe"))
    n = 0
    for name in os.listdir(src):
        s, d = os.path.join(src, name), os.path.join(dest, name)
        if name == "saud_input.ini" and os.path.exists(d):
            # a NEW default control layout (header 'layout N') replaces an older file; the player's file is kept as .prev
            new_l = next((l for l in open(s, encoding="utf-8", errors="replace") if "layout " in l), "")
            old_l = next((l for l in open(d, encoding="utf-8", errors="replace") if "layout " in l), "")
            if new_l and new_l != old_l:
                shutil.copy2(d, os.path.join(dest, "saud_input.prev.ini")); shutil.copy2(s, d); n += 1
                print(f"[install] control layout updated ({new_l.strip()[:60]}); previous bindings kept as saud_input.prev.ini")
            continue
        if name in KEEP and os.path.exists(d): continue
        if os.path.isdir(s): shutil.copytree(s, d, dirs_exist_ok=True)
        else: shutil.copy2(s, d)
        n += 1
    open(os.path.join(dest, "INSTALLED_BUILD.txt"), "w").write(f"{build} installed {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        + open(os.path.join(src, "MD5.txt")).read())
    print(f"[install] {build} -> {dest} ({n} items; kept: {', '.join(k for k in KEEP if os.path.exists(os.path.join(dest, k)))})")
    return dest


def main(argv=None):
    if argv and argv[0] == "install":
        ap = argparse.ArgumentParser(prog="saud build install"); ap.add_argument("x"); ap.add_argument("build"); ap.add_argument("--dest")
        a = ap.parse_args(argv); root = json.load(open(os.path.join(WS, "profiles", "strikeforce", "profile.json")))["root"]
        install(root, a.build, a.dest); return 0
    ap = argparse.ArgumentParser(prog="saud build"); ap.add_argument("manifest"); ap.add_argument("--out")
    ap.add_argument("--verify-rsp"); ap.add_argument("--dry-run", action="store_true"); ap.add_argument("--compile-only", action="store_true")
    a = ap.parse_args(argv)
    return build(a.manifest, a.out, a.verify_rsp, a.dry_run, a.compile_only)


if __name__ == "__main__":
    sys.exit(main())
