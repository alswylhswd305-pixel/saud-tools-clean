"""saud.toolchain -- external toolchain detection + environment lock (restore / reproducibility check).

  python -m saud tools                         detect every tool the engine uses (path, version, licence, found?)
  python -m saud tools snapshot [--profile P]  write profiles/<P>/env.lock.json (tools + game inputs + base link objects)
  python -m saud tools verify   [--profile P]  compare this machine with the lock: missing tools, version drift, changed
                                               inputs. Exit 1 on any drift that breaks a reproducible build.
  python -m saud tools plan     [--profile P]  restore plan: what is missing and where its official free download is
Nothing is installed or downloaded automatically (installs need the owner's approval).
"""
import argparse, glob, hashlib, importlib.util, json, os, platform, re, shutil, subprocess, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# name -> how to find it, how to read its version, licence, official source (for the restore plan)
TOOLS = [
    dict(name="clang-cl", key="clang_cl", ver=["--version"], licence="Apache-2.0 WITH LLVM-exception",
         source="https://github.com/llvm/llvm-project/releases (portable zip clang+llvm-*-x86_64-pc-windows-msvc)"),
    dict(name="lld-link", key="lld_link", ver=["--version"], licence="Apache-2.0 WITH LLVM-exception",
         source="same LLVM release as clang-cl"),
    dict(name="vcvars64 (MSVC Build Tools)", key="vcvars", ver=None, licence="Microsoft VS Build Tools licence (free)",
         source="https://visualstudio.microsoft.com/visual-cpp-build-tools/ (needs the owner's approval to install)"),
    dict(name="python", exe=sys.executable, ver=["--version"], licence="PSF", source="https://www.python.org/downloads/"),
    dict(name="ghidra", glob="sfauto/third_party/ghidra_saud/ghidra_*_PUBLIC/support/analyzeHeadless.bat", ver=None,
         licence="Apache-2.0", source="https://github.com/NationalSecurityAgency/ghidra/releases (portable zip)"),
    dict(name="java (for Ghidra)", which="java", ver=["-version"], licence="GPLv2+CPE (OpenJDK, tool only, not linked)",
         source="https://adoptium.net/ (portable zip, JDK 21)"),
    dict(name="SDL3.dll", glob="sfauto/third_party/SDL3-*/**/SDL3.dll", ver=None, licence="Zlib",
         source="https://github.com/libsdl-org/SDL/releases"),
    dict(name="ncnn-vulkan upscaler", glob="sfauto/third_party/*ncnn*/**/*-ncnn-vulkan.exe", ver=None,
         licence="BSD-3-Clause (verify the model weights separately)",
         source="https://github.com/xinntao/Real-ESRGAN/releases (realesrgan-ncnn-vulkan portable)"),
]
PYMODS = [("PIL", "Pillow", "MIT-CMU"), ("numpy", "numpy", "BSD-3-Clause"), ("claripy", "claripy", "BSD-2-Clause"),
          ("z3", "z3-solver", "MIT")]


def load_profile(name):
    p = os.path.join(WS, "profiles", name)
    prof = json.load(open(os.path.join(p, "profile.json"), encoding="utf-8"))
    rc = os.path.join(p, "rc.json")
    if os.path.isfile(rc):
        prof["_rc"] = json.load(open(rc, encoding="utf-8"))
    return p, prof


def _version(exe, args):
    if not args:
        return None
    try:
        r = subprocess.run([exe] + args, capture_output=True, text=True, timeout=30)
        out = (r.stdout + r.stderr).strip().splitlines()
        return out[0][:120] if out else None
    except Exception as e:
        return f"error: {e}"


def detect(profile="strikeforce"):
    _, prof = load_profile(profile)
    root = prof["root"]; tc = (prof.get("_rc") or {}).get("toolchain", {})
    paths = dict(clang_cl=prof.get("clang_cl") or tc.get("clang_cl"), lld_link=tc.get("lld_link"), vcvars=tc.get("vcvars"))
    rows = []
    for t in TOOLS:
        p = None
        if "key" in t: p = paths.get(t["key"])
        elif "exe" in t: p = t["exe"]
        elif "which" in t: p = shutil.which(t["which"])
        elif "glob" in t:
            hits = sorted(glob.glob(os.path.join(root, t["glob"]), recursive=True)); p = hits[-1] if hits else None
        found = bool(p and os.path.exists(p))
        rows.append(dict(name=t["name"], path=p, found=found, version=_version(p, t["ver"]) if found else None,
                         licence=t["licence"], source=t["source"]))
    for mod, pkg, lic in PYMODS:
        spec = importlib.util.find_spec(mod)
        ver = None
        if spec:
            try:
                from importlib.metadata import version
                ver = version(pkg)
            except Exception:
                ver = "?"
        rows.append(dict(name=f"python:{pkg}", path=spec.origin if spec else None, found=bool(spec), version=ver,
                         licence=lic, source=f"pip install {pkg} (needs the owner's approval)"))
    return rows


def _sha(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def inputs(profile="strikeforce", full=False):
    """game inputs + every object of the verified base link (size+mtime; sha256 with full=True)"""
    _, prof = load_profile(profile); root = prof["root"]; rc = prof.get("_rc") or {}
    out = {}
    elf = prof.get("elf")
    if elf and os.path.isfile(elf):
        out["elf"] = dict(path=elf, size=os.path.getsize(elf), sha256=_sha(elf))
    objs = {}
    if rc.get("base_rsp"):
        for line in open(os.path.join(root, rc["base_rsp"])):
            p = line.strip().strip('"')
            if p and os.path.isfile(p) and p.lower().endswith((".obj", ".lib")):
                st = os.stat(p); rel = os.path.relpath(p, root)
                objs[rel] = dict(size=st.st_size, sha256=_sha(p) if full else None)
        out["base_rsp"] = rc["base_rsp"]
    out["base_objects"] = objs
    return out


def snapshot(profile, full):
    pdir, _ = load_profile(profile)
    lock = dict(schema=1, machine=dict(os=platform.platform(), cpu=platform.processor(), python=platform.python_version()),
                tools=detect(profile), inputs=inputs(profile, full))
    path = os.path.join(pdir, "env.lock.json")
    json.dump(lock, open(path, "w", encoding="utf-8"), indent=1)
    return path, lock


def verify(profile, full=False):
    pdir, _ = load_profile(profile); path = os.path.join(pdir, "env.lock.json")
    lock = json.load(open(path, encoding="utf-8")); problems, notes = [], []
    cur = {t["name"]: t for t in detect(profile)}
    for t in lock["tools"]:
        c = cur.get(t["name"])
        if t["found"] and not (c and c["found"]):
            problems.append(f"MISSING tool {t['name']} (was {t['path']})")
        elif t["found"] and c["version"] != t["version"]:
            (problems if t["name"] in ("clang-cl", "lld-link") else notes).append(
                f"VERSION {t['name']}: lock {t['version']} now {c['version']}")
    li = lock["inputs"]; ci = inputs(profile, full)
    if li.get("elf") and (ci.get("elf") or {}).get("sha256") != li["elf"]["sha256"]:
        problems.append("ELF changed or missing (game input)")
    for rel, o in li.get("base_objects", {}).items():
        c = ci["base_objects"].get(rel)
        if not c: problems.append(f"MISSING base object {rel}")
        elif c["size"] != o["size"] or (full and o.get("sha256") and c["sha256"] != o["sha256"]):
            problems.append(f"CHANGED base object {rel}")
    return problems, notes


def main(argv=None):
    ap = argparse.ArgumentParser(prog="saud tools")
    ap.add_argument("sub", nargs="?", default="detect", choices=["detect", "snapshot", "verify", "plan"])
    ap.add_argument("--profile", default="strikeforce"); ap.add_argument("--full", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.sub == "detect":
        rows = detect(a.profile)
        if a.json: print(json.dumps(rows, indent=1)); return 0
        for r in rows:
            print(f"{'OK     ' if r['found'] else 'MISSING'} {r['name']:28} {str(r['version'] or '')[:60]:60} {r['licence']}")
        return 0
    if a.sub == "snapshot":
        p, lock = snapshot(a.profile, a.full)
        print(f"lock -> {p}: {sum(t['found'] for t in lock['tools'])}/{len(lock['tools'])} tools, "
              f"{len(lock['inputs']['base_objects'])} base objects{' (sha256)' if a.full else ''}")
        return 0
    if a.sub == "verify":
        problems, notes = verify(a.profile, a.full)
        for n in notes: print("note", n)
        for p in problems: print("DRIFT", p)
        print("environment matches the lock" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if a.sub == "plan":
        miss = [r for r in detect(a.profile) if not r["found"]]
        if not miss: print("nothing missing"); return 0
        for r in miss: print(f"- {r['name']}: {r['source']}  [{r['licence']}]")
        print("(nothing is installed automatically; installs need the owner's approval)")
        return 0


if __name__ == "__main__":
    sys.exit(main())
