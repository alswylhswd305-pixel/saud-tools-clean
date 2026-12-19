# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge doctor: clean-room environment and project self-diagnostic for PS3 static recompilation work.

    python -m forge doctor [--repo DIR] [--funcmap FILE] [--runtime-log FILE] [--elf FILE] [--json] [--out DIR]

Prints one compact, copy-paste-ready plain-text Doctor Report (or JSON with --json). With --out DIR it also writes
DIR/doctor_report.txt and DIR/doctor_report.json. Inputs are only read, never written. Works with zero arguments
(environment + toolchain + relevant environment variables).

Sections:
  Environment & Toolchain   OS, Python, git commit, optional tools (pytest, gcc/clang, cmake, Ghidra, dxc), forge import
  Environment Variables     SAUD_* / RECOMP_* / PS3RECOMP_* variables; secret-looking values are redacted
  Funcmap Summary           optional --funcmap: rows and counts per state
  ELF Sanity Check          optional --elf: exists, size, big-endian PS3 PPU ELF64 or SPU ELF32
  Runtime Log Triage        optional --runtime-log: error / crash / stub signatures and the last 10 non-empty lines
  Verdict                   OK / WARN / FAIL with one-line hints

Privacy: local home folders and the local user name are replaced by <USER_HOME> / <USER> everywhere in the report, so
the report can be pasted into a GitHub issue without leaking personal paths.
"""
import datetime
import getpass
import gzip
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys

from . import outputs

TOOL = "doctor"
COVERAGE_NOTE = "Note: Function coverage % is NOT the % of the game that is playable."
MAX_LOG_BYTES = 64 * 1024 * 1024
ENV_PREFIXES = ("SAUD_", "RECOMP_", "PS3RECOMP_")
SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASS", "CREDENTIAL")
STATES = ("green", "yellow", "guarded", "not_code", "interior_label", "red")
RANK = {"OK": 0, "WARN": 1, "FAIL": 2}


# ------------------------------------------------------------------------------------------------ privacy
def _home_candidates():
    homes = set()
    for h in (os.path.expanduser("~"), os.environ.get("HOME"), os.environ.get("USERPROFILE")):
        if h and len(h) >= 4 and h not in ("/", "\\"):
            homes.add(h.rstrip("/\\"))
    return sorted(homes, key=len, reverse=True)


def _user_names():
    names = set()
    try:
        names.add(getpass.getuser())
    except Exception:  # no login name available (rare containers)
        pass
    for k in ("USER", "USERNAME", "LOGNAME"):
        if os.environ.get(k):
            names.add(os.environ[k])
    for h in _home_candidates():
        names.add(re.split(r"[\\/]", h)[-1])
    return sorted((n for n in names if n and len(n) >= 3), key=len, reverse=True)


def scrub(text):
    """Replace local home folders / user names in text (str) by <USER_HOME> / <USER>."""
    if text is None:
        return None
    s = str(text)
    for h in _home_candidates():
        for form in {h, h.replace("\\", "/"), h.replace("/", "\\")}:
            s = re.sub(re.escape(form), "<USER_HOME>", s, flags=re.IGNORECASE)
    # generic home folders of any user (also covers logs written on another machine)
    s = re.sub(r"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/ \t]+", "<USER_HOME>", s)
    s = re.sub(r"/(?:home|Users)/[^/ \t]+", "<USER_HOME>", s)
    s = s.replace("<USER_HOME>\\<USER>", "<USER_HOME>").replace("<USER_HOME>/<USER>", "<USER_HOME>")
    for n in _user_names():
        s = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", "<USER>", s)
    return s


def _scrub_obj(o):
    if isinstance(o, str):
        return scrub(o)
    if isinstance(o, dict):
        return {k: _scrub_obj(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_scrub_obj(v) for v in o]
    return o


def display_path(p):
    """Path for the report: relative to the current folder when inside it, else scrubbed."""
    if not p:
        return p
    try:
        rel = os.path.relpath(os.path.abspath(p))
        if not rel.startswith(".."):
            return scrub(rel.replace(os.sep, "/"))
    except ValueError:  # different drive on Windows
        pass
    return scrub(os.path.abspath(p))


# ------------------------------------------------------------------------------------------------ helpers
def _run(cmd, cwd=None, timeout=15):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return None, ""


def _first_line(s):
    for line in s.splitlines():
        if line.strip():
            return line.strip()[:120]
    return ""


def _find_repo(repo):
    if repo:
        return os.path.abspath(repo), os.path.isdir(repo)
    here = os.getcwd()
    for start in (here, os.path.dirname(outputs.FORGE_ROOT)):
        d = start
        while True:
            if os.path.exists(os.path.join(d, ".git")):
                return d, True
            up = os.path.dirname(d)
            if up == d:
                break
            d = up
    return here, os.path.isdir(here)


# ------------------------------------------------------------------------------------------------ sections
def check_environment(repo=None):
    rep_dir, repo_ok = _find_repo(repo)
    env = {"status": "OK", "hints": [],
           "os": "%s %s (%s)" % (platform.system(), platform.release(), platform.machine()),
           "platform": platform.platform(),
           "python": platform.python_version(),
           "python_executable": os.path.basename(sys.executable),
           "repo": display_path(rep_dir)}
    if sys.version_info < (3, 11):
        env["status"] = "WARN"
        env["hints"].append("Python %s is older than the required 3.11." % platform.python_version())
    if repo and not repo_ok:
        env["status"] = "FAIL"
        env["hints"].append("--repo folder not found: %s" % display_path(repo))

    git = {"available": bool(shutil.which("git")), "commit": None, "dirty_files": None}
    if git["available"] and repo_ok:
        rc, out = _run(["git", "log", "--oneline", "-1"], cwd=rep_dir)
        if rc == 0 and out.strip():
            git["commit"] = _first_line(out)
            rc2, st = _run(["git", "status", "--porcelain"], cwd=rep_dir)
            if rc2 == 0:
                git["dirty_files"] = len([x for x in st.splitlines() if x.strip()])
    env["git"] = git

    tools = {}

    def exe_tool(names, args):
        for n in names:
            p = shutil.which(n)
            if p:
                rc, out = _run([p] + args)
                return {"found": True, "name": n, "version": _first_line(out) if rc == 0 else "found (version unknown)"}
        return {"found": False, "name": "/".join(names), "version": None}

    try:
        tools["pytest"] = {"found": True, "name": "pytest", "version": "pytest " + importlib.metadata.version("pytest")}
    except importlib.metadata.PackageNotFoundError:
        tools["pytest"] = {"found": False, "name": "pytest", "version": None}
    tools["cc"] = exe_tool(["gcc", "clang", "cc"], ["--version"])
    tools["cmake"] = exe_tool(["cmake"], ["--version"])
    gh = exe_tool(["analyzeHeadless", "analyzeHeadless.bat", "ghidra", "ghidraRun"], [])
    if not gh["found"]:
        home = os.environ.get("GHIDRA_HOME") or os.environ.get("GHIDRA_INSTALL_DIR")
        for cand in ([os.path.join(home, "support", "analyzeHeadless")] if home else []):
            if os.path.isfile(cand) or os.path.isfile(cand + ".bat"):
                gh = {"found": True, "name": "analyzeHeadless (GHIDRA_HOME)", "version": "found via GHIDRA_HOME"}
    elif gh["found"]:
        gh["version"] = "found on PATH"
    tools["ghidra"] = gh
    tools["dxc"] = exe_tool(["dxc"], ["--version"])
    env["tools"] = tools

    health = {"ok": True, "modules": {}}
    for m in ("forge", "forge.cli", "forge.cli_v1", "forge.proof_stats", "forge.spu_lift_check", "forge.nid_coverage",
              "proof"):
        try:
            importlib.import_module(m)
            health["modules"][m] = "ok"
        except Exception as e:  # report, never crash
            health["modules"][m] = "ERROR: %s: %s" % (type(e).__name__, e)
            health["ok"] = False
    try:
        from . import __version__ as fv
    except Exception:
        fv = None
    health["forge_version"] = fv
    tools_dir = os.path.join(outputs.FORGE_ROOT, "tools")
    if tools_dir not in sys.path:
        sys.path.append(tools_dir)          # same place bootstrap-funcmap loads it from
    try:
        importlib.import_module("funcmap_bootstrapper")
        health["modules"]["funcmap_bootstrapper"] = "ok"
    except Exception as e:
        health["modules"]["funcmap_bootstrapper"] = "not importable: %s" % type(e).__name__
    env["forge_import_health"] = health
    if not health["ok"]:
        env["status"] = "FAIL"
        env["hints"].append("A saud_ps3_forge module failed to import; run from the saud_ps3_forge folder or install the package.")
    missing = [t["name"] for k, t in tools.items() if not t["found"]]
    if missing and env["status"] == "OK":
        pass  # optional tools never change the verdict by themselves
    env["optional_tools_missing"] = missing
    return env


def check_env_vars(environ=None):
    environ = os.environ if environ is None else environ
    out = []
    for k in sorted(environ):
        if k.upper().startswith(ENV_PREFIXES):
            v = environ[k]
            secret = any(w in k.upper() for w in SECRET_WORDS)
            out.append({"name": k, "value": "<REDACTED>" if secret else scrub(v), "redacted": secret})
    return {"status": "OK", "count": len(out), "variables": out, "hints": []}


def _load_json(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
        return json.load(f)


def check_funcmap(path):
    from . import proof_stats as PS
    res = {"status": "OK", "file": display_path(path), "hints": [], "note": COVERAGE_NOTE}
    if not os.path.isfile(path):
        res["status"] = "FAIL"
        res["hints"].append("--funcmap file not found: %s" % display_path(path))
        return res
    res["size_bytes"] = os.path.getsize(path)
    try:
        d = _load_json(path)
    except (ValueError, OSError, EOFError) as e:
        res["status"] = "FAIL"
        res["hints"].append("--funcmap is not readable JSON: %s" % type(e).__name__)
        return res
    kind, rows, meta = PS.classify_doc(d)
    if kind is None:
        res["status"] = "WARN"
        res["hints"].append("--funcmap is JSON but not a recognized funcmap / resolve-yellow / proof-records format.")
        return res
    st = {s: 0 for s in STATES}
    st["other"] = 0
    by_addr = {}
    for r in rows:
        try:
            by_addr[PS._addr(r["addr"])] = r
        except (ValueError, KeyError, TypeError):
            st["other"] += 1
    for r in by_addr.values():
        s = PS._state(r, kind)
        st[s if s in STATES else "other"] += 1
    res["format"] = kind
    res["rows_total"] = len(by_addr)
    res["states"] = st
    funcs = len(by_addr) - st["not_code"]
    res["green_pct_of_functions"] = round(100.0 * st["green"] / funcs, 3) if funcs else None
    tid = meta.get("title_id") if isinstance(meta, dict) else None
    if tid:
        res["title_id"] = str(tid)
    if st["red"]:
        res["status"] = "WARN"
        res["hints"].append("%d red rows: inspect them with resolve-yellow / dep-tree." % st["red"])
    if st["yellow"]:
        res["hints"].append("%d yellow rows remain: run resolve-yellow (green only with a recorded proof)." % st["yellow"])
    return res


ET_NAMES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}


def check_elf(path):
    res = {"status": "OK", "file": display_path(path), "hints": []}
    if not os.path.isfile(path):
        res["status"] = "FAIL"
        res["exists"] = False
        res["hints"].append("--elf file not found: %s" % display_path(path))
        return res
    res["exists"] = True
    size = os.path.getsize(path)
    res["size_bytes"] = size
    try:
        with open(path, "rb") as f:
            b = f.read(64)
    except OSError as e:
        res["status"] = "FAIL"
        res["hints"].append("--elf cannot be read: %s" % type(e).__name__)
        return res
    if len(b) < 20 or b[:4] != b"\x7fELF":
        res["status"] = "WARN"
        res["kind"] = "not an ELF file"
        res["hints"].append("No ELF magic (7F 45 4C 46). Encrypted SELF/EBOOT files must be decrypted to an ELF first (use your own legally obtained copy).")
        return res
    cls, data = b[4], b[5]
    res["elf_class"] = {1: "ELF32", 2: "ELF64"}.get(cls, "unknown(%d)" % cls)
    res["endianness"] = {1: "little-endian", 2: "big-endian"}.get(data, "unknown(%d)" % data)
    if data == 2 and len(b) >= 20:
        e_type, e_machine = struct.unpack(">HH", b[16:20])
    elif data == 1 and len(b) >= 20:
        e_type, e_machine = struct.unpack("<HH", b[16:20])
    else:
        e_type = e_machine = None
    res["e_type"] = ET_NAMES.get(e_type, str(e_type))
    res["e_machine"] = e_machine
    if data != 2:
        res["status"] = "WARN"
        res["kind"] = "not big-endian"
        res["hints"].append("PS3 executables are big-endian; this file is %s." % res["endianness"])
    elif cls == 2 and e_machine == 21:
        res["kind"] = "PS3 PPU ELF64 (big-endian, EM_PPC64)"
        if size < 64:
            res["status"] = "WARN"
            res["hints"].append("ELF64 header is truncated (file smaller than 64 bytes).")
    elif cls == 1 and e_machine == 23:
        res["kind"] = "SPU ELF32 (big-endian, EM_SPU)"
    elif cls == 2:
        res["status"] = "WARN"
        res["kind"] = "big-endian ELF64, e_machine %s (not EM_PPC64 = 21)" % e_machine
        res["hints"].append("Big-endian ELF64 but not a PowerPC64 machine type; check that this is the PS3 PPU executable.")
    elif cls == 1:
        res["status"] = "WARN"
        res["kind"] = "big-endian ELF32, e_machine %s (not EM_SPU = 23)" % e_machine
        res["hints"].append("Big-endian ELF32 (PS3 PRX modules are ELF32 too); not a PPU ELF64 and not an SPU ELF32.")
    else:
        res["status"] = "WARN"
        res["kind"] = "unknown ELF class"
        res["hints"].append("Unknown ELF class byte %d." % cls)
    return res


SIGNATURES = [
    ("unimplemented", re.compile(r"(?i)\bUNIMPLEMENTED\b|not\s+implemented")),
    ("missing NID", re.compile(r"(?i)missing\s+nid|unknown\s+nid|unresolved\s+nid|nid\s+\S+\s+(?:not\s+found|missing|unregistered)|unregistered\s+nid")),
    ("missing cell* call", re.compile(r"(?i)(?:missing|unknown|unresolved|unimplemented|no\s+handler\s+for|stub(?:bed)?)\W+(?:call\W+)?\b(cell[A-Z][A-Za-z0-9_]*|sys[A-Z][A-Za-z0-9_]*)\b|\b(cell[A-Z][A-Za-z0-9_]*)\b.*(?:missing|not\s+implemented|unimplemented|no\s+handler|stub)")),
    ("crash / signal", re.compile(r"(?i)\bSIG(?:SEGV|ABRT|ILL|BUS|FPE)\b|segmentation\s+fault|access\s+violation|unhandled\s+exception")),
    ("assert", re.compile(r"(?i)\bassert(?:ion)?\b")),
    ("fatal", re.compile(r"(?i)\bfatal\b|\bpanic\b|\babort(?:ed)?\b")),
    ("error", re.compile(r"(?i)\berror\b|\bE\s*\[")),
    ("stub", re.compile(r"(?i)\bstub")),
    ("RSX error", re.compile(r"(?i)\brsx\b.*(?:error|fail|unsupported|unknown|invalid|unimplemented)|(?:error|fail|unsupported|unknown|invalid).*?\brsx\b")),
    ("SPU error", re.compile(r"(?i)\bspu\b.*(?:error|fail|unsupported|unknown|invalid|unimplemented|halt)|(?:error|fail|unsupported|unknown|invalid).*?\bspu\b")),
]
CRASH_CATEGORIES = {"crash / signal", "fatal", "assert"}


def check_runtime_log(path):
    res = {"status": "OK", "file": display_path(path), "hints": []}
    if not os.path.isfile(path):
        res["status"] = "FAIL"
        res["hints"].append("--runtime-log file not found: %s" % display_path(path))
        return res
    size = os.path.getsize(path)
    res["size_bytes"] = size
    try:
        with open(path, "rb") as f:
            if size > MAX_LOG_BYTES:
                f.seek(size - MAX_LOG_BYTES)
                res["truncated_to_last_bytes"] = MAX_LOG_BYTES
            raw = f.read()
    except OSError as e:
        res["status"] = "FAIL"
        res["hints"].append("--runtime-log cannot be read: %s" % type(e).__name__)
        return res
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    res["lines_total"] = len(lines)
    res["lines_non_empty"] = sum(1 for x in lines if x.strip())
    cats = []
    crash = False
    for name, rx in SIGNATURES:
        hits = [(i + 1, x.strip()) for i, x in enumerate(lines) if rx.search(x)]
        if not hits:
            continue
        examples = []
        seen = set()
        for ln, x in hits:
            key = re.sub(r"0x[0-9a-fA-F]+|\d+", "#", x)[:160]
            if key in seen:
                continue
            seen.add(key)
            examples.append({"line": ln, "text": scrub(x[:200])})
            if len(examples) == 3:
                break
        cats.append({"category": name, "count": len(hits), "examples": examples})
        if name in CRASH_CATEGORIES:
            crash = True
    cats.sort(key=lambda c: -c["count"])
    res["signatures"] = cats
    tail = [x.rstrip() for x in lines if x.strip()][-10:]
    res["last_lines"] = [scrub(x[:300]) for x in tail]
    if crash:
        res["status"] = "WARN"
        res["hints"].append("The log shows a crash / fatal / assertion: copy the lines above into the support request.")
    elif cats:
        res["status"] = "WARN"
        res["hints"].append("The log has error / stub signatures: check the categories above (missing NIDs -> nid-coverage; unimplemented -> lift-check).")
    else:
        res["hints"].append("No known error signature found in the log.")
    return res


# ------------------------------------------------------------------------------------------------ report
def build_report(repo=None, funcmap=None, runtime_log=None, elf=None):
    rep = {"tool": TOOL,
           "generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "environment": check_environment(repo),
           "env_vars": check_env_vars()}
    if funcmap:
        rep["funcmap"] = check_funcmap(funcmap)
    if elf:
        rep["elf"] = check_elf(elf)
    if runtime_log:
        rep["runtime_log"] = check_runtime_log(runtime_log)
    worst, hints = "OK", []
    for sec in ("environment", "env_vars", "funcmap", "elf", "runtime_log"):
        if sec in rep:
            s = rep[sec]
            if RANK[s["status"]] > RANK[worst]:
                worst = s["status"]
            hints += ["[%s] %s" % (sec, h) for h in s.get("hints", [])]
    if worst == "OK":
        nxt = "Environment looks fine. Follow docs/QUICK_START.md stage by stage; re-run doctor with --runtime-log stderr.txt if a run fails."
    elif worst == "WARN":
        nxt = "Check the WARN items above, then re-run doctor. If still stuck, open a support request and paste this report."
    else:
        nxt = "Fix the FAIL items above (missing file or import problem), then re-run doctor."
    rep["verdict"] = {"status": worst, "hints": hints, "next_step": nxt}
    rep["privacy"] = "Local home folders and user names are replaced by <USER_HOME> / <USER>; secret-looking variables are <REDACTED>."
    return _scrub_obj(rep)


def _yn(t):
    return ("found: " + (t["version"] or "yes")) if t["found"] else "not found (optional)"


def render_text(rep):
    e = rep["environment"]
    L = ["=" * 72, "SAUD PS3 Forge - Doctor Report", "generated: %s" % rep["generated"], "=" * 72, "",
         "[1] Environment & Toolchain  (%s)" % e["status"],
         "  OS              : %s" % e["os"],
         "  Python          : %s (%s)" % (e["python"], e["python_executable"]),
         "  Repository      : %s" % e["repo"]]
    g = e["git"]
    if g["commit"]:
        L.append("  git commit      : %s%s" % (g["commit"], "" if not g["dirty_files"] else "  (%d changed/untracked files)" % g["dirty_files"]))
    else:
        L.append("  git commit      : not available (%s)" % ("git not found" if not g["available"] else "not a git repository or no commits"))
    t = e["tools"]
    L.append("  pytest          : %s" % _yn(t["pytest"]))
    L.append("  C compiler      : %s" % _yn(t["cc"]))
    L.append("  cmake           : %s" % _yn(t["cmake"]))
    L.append("  Ghidra          : %s" % _yn(t["ghidra"]))
    L.append("  dxc             : %s" % _yn(t["dxc"]))
    h = e["forge_import_health"]
    bad = [m for m, s in h["modules"].items() if s != "ok"]
    L.append("  forge import    : %s (version %s)%s" % ("ok" if h["ok"] else "PROBLEM", h["forge_version"],
                                                      "" if not bad else "; " + ", ".join("%s: %s" % (m, h["modules"][m]) for m in bad)))
    v = rep["env_vars"]
    L += ["", "[2] Environment Variables (SAUD_* / RECOMP_* / PS3RECOMP_*)"]
    if not v["variables"]:
        L.append("  none")
    for x in v["variables"]:
        L.append("  %s=%s" % (x["name"], x["value"]))
    n = 3
    if "funcmap" in rep:
        f = rep["funcmap"]
        L += ["", "[%d] Funcmap Summary  (%s)" % (n, f["status"]), "  file            : %s" % f["file"]]
        if "rows_total" in f:
            s = f["states"]
            L.append("  format          : %s%s" % (f["format"], "" if "title_id" not in f else "  title_id " + f["title_id"]))
            L.append("  rows total      : %d" % f["rows_total"])
            L.append("  states          : green %d | yellow %d | guarded %d | not_code %d | interior %d | red %d | other %d"
                     % (s["green"], s["yellow"], s["guarded"], s["not_code"], s["interior_label"], s["red"], s["other"]))
            if f["green_pct_of_functions"] is not None:
                L.append("  green %% of funcs: %.3f %%" % f["green_pct_of_functions"])
        L.append("  " + COVERAGE_NOTE)
        n += 1
    if "elf" in rep:
        x = rep["elf"]
        L += ["", "[%d] ELF Sanity Check  (%s)" % (n, x["status"]), "  file            : %s" % x["file"]]
        if x.get("exists"):
            L.append("  size            : %d bytes" % x["size_bytes"])
            L.append("  kind            : %s" % x.get("kind", "unknown"))
            if "elf_class" in x:
                L.append("  header          : %s, %s, %s, e_machine %s" % (x["elf_class"], x["endianness"], x["e_type"], x["e_machine"]))
        n += 1
    if "runtime_log" in rep:
        r = rep["runtime_log"]
        L += ["", "[%d] Runtime Log Triage  (%s)" % (n, r["status"]), "  file            : %s" % r["file"]]
        if "lines_total" in r:
            L.append("  lines           : %d total, %d non-empty%s" % (r["lines_total"], r["lines_non_empty"],
                                                                      " (only the last %d bytes scanned)" % r["truncated_to_last_bytes"] if "truncated_to_last_bytes" in r else ""))
            if r["signatures"]:
                L.append("  signatures      :")
                for c in r["signatures"]:
                    L.append("    %-18s x%d" % (c["category"], c["count"]))
                    for ex in c["examples"]:
                        L.append("      L%d: %s" % (ex["line"], ex["text"]))
            else:
                L.append("  signatures      : none found")
            L.append("  last %d non-empty lines:" % len(r["last_lines"]))
            for x in r["last_lines"]:
                L.append("    | " + x)
        n += 1
    vd = rep["verdict"]
    L += ["", "[%d] Verdict: %s" % (n, vd["status"])]
    for hnt in vd["hints"]:
        L.append("  - " + hnt)
    L.append("  Next step: " + vd["next_step"])
    L += ["", rep["privacy"], "Paste this whole report into your support request (see .github/ISSUE_TEMPLATE/support-request.md).", ""]
    return "\n".join(L)


def run(repo=None, funcmap=None, runtime_log=None, elf=None, as_json=False, out=None):
    rep = build_report(repo, funcmap, runtime_log, elf)
    text = render_text(rep)
    if out:
        inputs = [p for p in (funcmap, runtime_log, elf) if p]
        d = outputs.out_dir(out, "doctor", inputs)
        w = outputs.Writer(d, inputs)
        rep["report_txt"] = w.text("doctor_report.txt", text)
        rep["report_json"] = w.json("doctor_report.json", rep_for_json(rep))
        rep["out_dir"] = d
    rep["_text"] = None if as_json else text
    return rep


def rep_for_json(rep):
    return {k: v for k, v in rep.items() if not k.startswith("_")}
