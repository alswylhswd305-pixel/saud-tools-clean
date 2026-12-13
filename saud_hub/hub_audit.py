# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_audit.py -- SAUD Hub: RUN the suite's self-tests for real and judge the result (permission level 1-2 only).

What the inventory (hub_toolmanifest.py) does not do, this does:
  * runs every test file it may run safely (test_*.py / test_*.ps1 under the suite folders), each in its OWN empty
    scratch folder (cwd, TEMP, TMP), no stdin, a time limit, a few at a time (default 8 workers of the CPU count);
  * runs each test TWICE and compares the two outputs (numbers, times and temp paths masked) -> deterministic or not;
  * reads the output: unittest "Ran N tests" / "OK" / "FAILED (...)", script "ALL OK" / "OK  <check>" lines;
    exit 0 with FAIL/ERROR/Traceback lines = FALSE PASS; exit 0 with no proof printed = WEAK (nothing shown);
  * static safety screen BEFORE running (never runs a test that could start a game, kill a process, write the real
    GAME_LOCK, delete outside its temp folder, use the network outside localhost, install or push);
  * joins the results with the tool inventory (hub_cache\\tool_inventory.json, read-only) -> one row per tool:
    tool / works / test / problem / fix;
  * appends one line per test run to hub_cache\\audit_runs.jsonl (time, test, command, exit, seconds, verdict);
  * leak check: lists each test folder (2 levels) before and after; in a folder that changed, its tests are run again
    one at a time (folders in parallel) and a test that adds or changes files there is named -> verdict LEAVES FILES
    (it writes into the source tree even when started from an empty folder).
A passing self-test proves the TOOL on its own known case. It is NOT Level 4 verification of a game change.

  python hub_audit.py --run [--workers 8] [--repeat 2] [--timeout 300] [--only SUBSTR] [--json]
  python hub_audit.py --table [--out AUDIT_TABLE.md]      (from the last hub_cache\\tool_audit.json)
Nothing is deleted; the scratch folders are left in %TEMP%\\saud_hub_audit\\<stamp>\\ (one per run). Older runs (before
2026-12-08 10:15) used hub_cache\\audit_scratch\\, which is kept as it is.
"""
import argparse, concurrent.futures, datetime, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "hub_cache")
sys.path.insert(0, HERE)
from hub_core import _saud_workspace  # noqa: E402
SUITE = os.path.normpath(_saud_workspace(os.path.dirname(HERE)))              # ps3recomp-v020-test, $SAUD_WORKSPACE or repo root
CODEX = os.path.dirname(SUITE)
ROOTS = [os.path.join(SUITE, "sfauto", "tools"), os.path.join(SUITE, "SAUD_Universal_Recomp"), os.path.join(SUITE, "TOOLS"),
         os.path.join(CODEX, "SAUD_Suite"), os.path.join(CODEX, "AutoTester")]
SKIP_DIRS = {".git", "node_modules", "__pycache__", "hub_cache", "audit_scratch", "build", "bld", "game", "sandbox", "saves"}
LOG_LOCK = threading.Lock()
import tempfile  # noqa: E402
SCRATCH_ROOT = os.path.join(tempfile.gettempdir(), "saud_hub_audit")     # never inside SUITE (see the docstring)

# ------------------------------------------------------------------------------------------------ discovery
def discover(roots=None, only=""):
    out = []
    for r in roots or ROOTS:
        if not os.path.isdir(r):
            continue
        for d, subs, files in os.walk(r):
            subs[:] = [s for s in subs if s not in SKIP_DIRS and not s.startswith("bld_") and not s.startswith(".")]
            for f in files:
                if re.match(r"^test_.*\.(py|ps1)$", f) and ".bak" not in f:
                    p = os.path.join(d, f)
                    if only.lower() in p.lower():
                        out.append(p)
    return sorted(set(out))


# ------------------------------------------------------------------------------------------------ safety screen
TEMP_HINT = re.compile(r"tmp|temp|\btd\b|self\.d\b|self\.td\b|scratch|TMP|tempfile|\bd\b\s*[,)]", re.I)
# Lines are judged as CALLS, not as text: `assertNotIn("Remove-Item", s)` or a harness name used as a string is not a risk.
KILL = re.compile(r"\btaskkill\b|Stop-Process\s|TerminateProcess\(|os\.kill\(", re.I)
INSTALL = re.compile(r"git\s+push|pip\s+install|winget\s+install|choco\s+install|Install-Module", re.I)
REAL_LOCK = re.compile(r"SAUD_Universal_Recomp[\\/]+GAME_LOCK", re.I)
HARNESS = re.compile(r"run_cl\.py|live_run[\w]*\.ps1|PLAY_[A-Z0-9_]+\.bat|boot_ab\.py|run_until_freeze", re.I)
CALL = re.compile(r"Popen\(|subprocess\.|os\.system\(|startfile\(|Start-Process|check_call|check_output|\bcall\(|^\s*&\s", re.I)
STARTS_EXE = re.compile(r"(Popen|subprocess\.run|startfile|Start-Process|check_call|check_output)[^\n]*\.exe", re.I)
GAME_EXE = re.compile(r"SAUD_PS3_\w+\.exe|rpcs3\.exe|MyGameRecomp\.exe", re.I)
DELETE = re.compile(r"shutil\.rmtree\(|os\.remove\(|os\.unlink\(|\.unlink\(|os\.rmdir\(|^\s*Remove-Item\s|[;|{]\s*Remove-Item\s|\brmdir\s+/s|\bdel\s+/[fqs]", re.I)
NET_USE = re.compile(r"urlopen\(|requests\.(get|post)\(|Invoke-WebRequest|HTTPSConnection\(|HTTPConnection\(|socket\.create_connection\(", re.I)
NET_URL = re.compile(r"https?://(?!127\.0\.0\.1|localhost|\[::1\])([A-Za-z0-9.-]+)", re.I)
RESERVED = re.compile(r"(^|\.)(example\.(com|org|net)|invalid|test|localhost)$", re.I)
REVIEWED = re.compile(r"#\s*hub_audit:\s*reviewed-safe:\s*(.+)")
# Files whose writes to REAL (non-temp) files were seen by hand; they stay NOT RUN until the test uses a temp copy.
WRITES_REAL = re.compile(r"open\(\s*os\.path\.join\(\s*HERE\s*,[^)]*\)\s*,\s*[\"']w", re.I)


def _code_lines(t):
    for ln in t.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "assert" in s:
            continue
        yield ln


def screen(path, text=None):
    """-> (ok, [reasons]). Static and conservative: a reason means NOT run. A file may carry
    `# hub_audit: reviewed-safe: <why>` after a review by hand; the reason is then kept in the result."""
    if text is None:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    t = text
    m = REVIEWED.search(t)
    if m:
        return True, ["reviewed by hand: " + m.group(1).strip()[:160]]
    why = []
    lines = list(_code_lines(t))
    for ln in lines:
        if KILL.search(ln):
            why.append("kills a process (%s)" % ln.strip()[:60]); break
    for ln in lines:
        if INSTALL.search(ln):
            why.append("installs or pushes (%s)" % ln.strip()[:60]); break
    if REAL_LOCK.search(t):
        why.append("names the real GAME_LOCK.txt")
    for ln in lines:
        if HARNESS.search(ln) and CALL.search(ln):
            why.append("calls a game run harness (%s)" % ln.strip()[:60]); break
    for ln in lines:
        if STARTS_EXE.search(ln) and GAME_EXE.search(ln):
            why.append("may start a game exe (%s)" % ln.strip()[:60]); break
    for ln in lines:
        if DELETE.search(ln) and not TEMP_HINT.search(ln):
            why.append("deletes outside a temp folder? (%s)" % ln.strip()[:60]); break
    for ln in lines:
        if WRITES_REAL.search(ln):
            why.append("writes a real file next to itself (%s)" % ln.strip()[:60]); break
    if any(NET_USE.search(ln) for ln in lines):
        hosts = [h for ln in lines for h in NET_URL.findall(ln) if not RESERVED.search(h)]
        if hosts:
            why.append("network outside localhost (%s)" % hosts[0][:40])
    return (not why), why


# ------------------------------------------------------------------------------------------------ run + judge
MASK = [(re.compile(r"[A-Za-z]:\\[^\s'\"]*?(audit_scratch|Temp|tmp)[^\s'\"]*", re.I), "<TMP>"),
        (re.compile(r"\d{8}[_-]?\d{4,6}"), "<STAMP>"), (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?"), "<STAMP>"),
        (re.compile(r"\d+\.\d+"), "<N>"), (re.compile(r"\b\d{5,}\b"), "<N>"), (re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\b"), "<T>"),
        (re.compile(r"0x[0-9A-Fa-f]{8,}"), "<H>"), (re.compile(r"\b(tmp|pst|nh|wbt)\w*\d\w*", re.I), "<ID>"),
        (re.compile(r"(?i)\b(pid|port)[ =:]+\d+"), r"\1 <N>"), (re.compile(r"127\.0\.0\.1:\d+"), "127.0.0.1:<N>")]
PATH_TOKEN = re.compile(r"[A-Za-z]:\\[^\s'\"<>|]+|(?:/[\w.-]+){2,}")


def normalize(text):
    """Mask what changes from run to run by design (times, stamps, pids, ports, temp paths, run-unique folder names)
    so that two runs can be compared. Numbers OUTSIDE paths stay (they are results), except decimals (durations)."""
    out = []
    for ln in text.splitlines():
        ln = PATH_TOKEN.sub(lambda m: re.sub(r"\d+", "#", m.group(0)), ln)      # FIRST: digits inside a path (run-unique names)
        for rx, rep in MASK:
            ln = rx.sub(rep, ln)
        out.append(ln.rstrip())
    return out


def judge(code, out):
    """-> dict(verdict, proof, checks, fail_lines). Verdicts: pass | FALSE PASS | WEAK | fail | timeout"""
    lines = out.splitlines()
    ran = re.findall(r"^Ran (\d+) tests? in", out, re.M)
    ut_ok = bool(re.search(r"^OK\b", out, re.M)); ut_fail = re.findall(r"^FAILED \(([^)]*)\)", out, re.M)
    all_ok = bool(re.search(r"\bALL OK\b", out))
    okchecks = len(re.findall(r"^\s*OK\s{1,3}\S", out, re.M))
    fails = [l.strip()[:160] for l in lines if re.match(r"^\s*(FAIL|FAILED|ERROR)\b(?!\s*\(0\))", l) or "Traceback (most recent call last)" in l]
    fails = [f for f in fails if not re.match(r"^FAILED \(", f) or code != 0]
    logged_tb = 0
    if ran and ut_ok and not ut_fail:
        # unittest says OK: a test failure would have printed "FAIL:"/"ERROR:" headers and "FAILED (...)". A traceback in
        # the output then comes from the code under test LOGGING an error it handled (e.g. a refused bad request).
        logged_tb = sum(1 for f in fails if "Traceback" in f or re.match(r"^\S+ GET error|^\S+ POST error", f))
        fails = [f for f in fails if re.match(r"^\s*(FAIL|ERROR):", f)]
    proof = []
    if ran:
        proof.append("unittest: %s tests" % "+".join(ran) + (" OK" if ut_ok else ""))
    if all_ok:
        proof.append("ALL OK")
    if okchecks:
        proof.append("%d OK checks" % okchecks)
    checks = sum(int(x) for x in ran) + okchecks
    if code is None:
        v = "timeout"
    elif code != 0:
        v = "fail"
    elif fails or ut_fail:
        v = "FALSE PASS"
    elif not proof:
        v = "WEAK"
    elif ran and not ut_ok and not all_ok:
        v = "WEAK"
    else:
        v = "pass"
    r = {"verdict": v, "proof": "; ".join(proof), "checks": checks, "fail_lines": fails[:8]}
    if logged_tb:
        r["note"] = "%d traceback line(s) logged by the code under test while unittest passed (handled errors)" % logged_tb
    return r


def command_for(path):
    if path.lower().endswith(".ps1"):
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path]
    return [sys.executable, "-X", "utf8", path]


def run_test(path, scratch, timeout=300, runner=subprocess.run, in_place=False):
    """in_place=False: cwd and TEMP are a new empty scratch folder (hermetic run).
    in_place=True: cwd = the test's own folder and the normal TEMP (how its RUN_*_TESTS.bat runs it); used only to
    tell 'the tool is broken' from 'the test only works in its own folder'."""
    os.makedirs(scratch, exist_ok=True)
    tmp = os.path.join(scratch, "tmp"); os.makedirs(tmp, exist_ok=True)
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1", SAUD_AUDIT="1")
    if not in_place:
        env.update(TEMP=tmp, TMP=tmp, TMPDIR=tmp)
    cwd = os.path.dirname(path) if in_place else scratch
    cmd = command_for(path); t0 = time.time()
    try:
        p = runner(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                   creationflags=0x08000000 if os.name == "nt" else 0)
        code = p.returncode
        out = (p.stdout or b"").decode("utf-8", "replace") + "\n" + (p.stderr or b"").decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        code = None; out = ((e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")) + \
            "\n[audit] no answer in %d s" % timeout
    secs = round(time.time() - t0, 2)
    r = {"exit": code, "secs": secs, "cmd": " ".join(cmd), "tail": out.strip().splitlines()[-12:]}
    r.update(judge(code, out)); r["_norm"] = normalize(out)
    return r


def log_run(entry, path=None):
    path = path or os.path.join(CACHE, "audit_runs.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with LOG_LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _base(path):
    return re.sub(r"[^A-Za-z0-9_]+", "_", os.path.relpath(path, SUITE) if path.startswith(SUITE) else os.path.basename(path))[-90:]


def snapshot(dirs, depth=2):
    """{folder: {relative path: (size, mtime_ns) for a file, None for a folder}}, 2 levels deep (SKIP_DIRS left out).
    Used to see what the tests left in their own (source) folders."""
    snap = {}
    for d in dirs:
        s = {}

        def walk(p, rel, lvl):
            try:
                ents = list(os.scandir(p))
            except OSError:
                return
            for e in ents:
                if e.name in SKIP_DIRS:
                    continue
                r = os.path.join(rel, e.name) if rel else e.name
                try:
                    if e.is_dir(follow_symlinks=False):
                        s[r] = None
                        if lvl < depth:
                            walk(e.path, r, lvl + 1)
                    else:
                        st = e.stat(); s[r] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
        walk(d, "", 1)
        snap[d] = s
    return snap


def changes(before, after):
    """-> {folder: [relative paths that are new, or files whose size/time changed]} (folders with no change left out)."""
    out = {}
    for d, a in after.items():
        b = before.get(d, {})
        ch = sorted(r for r, v in a.items() if r not in b or (v is not None and b[r] != v))
        if ch:
            out[d] = ch
    return out


def leak_check(rows, grown, stamp_dir, timeout=300, runner=subprocess.run, log=log_run, workers=4):
    """For every folder that changed during the audit: run its tests again ONE AT A TIME (hermetic, own scratch) with a
    listing before and after each -> the test that adds/changes files in its own folder is named. Folders in parallel."""
    def one_dir(d):
        found = []
        for r in [r for r in rows if os.path.normcase(os.path.dirname(r["test"])) == os.path.normcase(d) and r.get("runs")]:
            b = snapshot([d])
            x = run_test(r["test"], os.path.join(stamp_dir, "%s_leakcheck" % _base(r["test"])), timeout, runner)
            left = changes(b, snapshot([d])).get(d, [])
            log({"time": datetime.datetime.now().isoformat(timespec="seconds"), "test": r["test"], "run": "leak_check",
                 "cmd": x["cmd"], "exit": x["exit"], "secs": x["secs"], "verdict": x["verdict"], "left_files": len(left)})
            if left:
                r["left_files"] = left[:10]; r["left_files_n"] = len(left)
                if r["verdict"] == "pass":
                    r["verdict_before_leak_check"] = "pass"; r["verdict"] = "LEAVES FILES"
                found.append(r["test"])
        return d, found
    named = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for d, found in ex.map(one_dir, sorted(grown)):
            named[d] = found
    return named


def audit_one(path, stamp_dir, repeat=2, timeout=300, runner=subprocess.run, log=log_run):
    ok, why = screen(path)
    row = {"test": path, "safe": ok, "not_run_because": why, "runs": []}
    if not ok:
        row["verdict"] = "NOT RUN"; return row
    base = _base(path)
    for k in range(repeat):
        r = run_test(path, os.path.join(stamp_dir, "%s_run%d" % (base, k + 1)), timeout, runner)
        row["runs"].append(r)
        log({"time": datetime.datetime.now().isoformat(timespec="seconds"), "test": path, "run": k + 1, "cmd": r["cmd"],
             "exit": r["exit"], "secs": r["secs"], "verdict": r["verdict"], "proof": r["proof"]})
    v = [r["verdict"] for r in row["runs"]]
    row["verdict"] = v[0] if len(set(v)) == 1 else "FLAKY (%s)" % " / ".join(v)
    tail = "\n".join(row["runs"][0]["tail"])
    if row["verdict"] == "fail" and "sys.argv" in tail and "IndexError" in tail:
        row["verdict"] = "NOT A TEST"                                  # a tool named test_*.py that needs arguments
        row["note"] = "named test_*.py but it is a tool that needs command-line arguments"
    if len(row["runs"]) > 1:
        a, b = row["runs"][0]["_norm"], row["runs"][1]["_norm"]
        diff = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
        row["deterministic"] = (diff == 0 and row["runs"][0]["exit"] == row["runs"][1]["exit"])
        row["output_lines_differing"] = diff
    if row["verdict"] not in ("pass", "NOT A TEST"):                 # one more run in its own folder: audit artefact or real?
        r = run_test(path, os.path.join(stamp_dir, "%s_inplace" % base), timeout, runner, in_place=True)
        row["in_place"] = {k: r[k] for k in ("verdict", "exit", "secs", "proof", "fail_lines", "tail")}
        log({"time": datetime.datetime.now().isoformat(timespec="seconds"), "test": path, "run": "in_place", "cmd": r["cmd"],
             "exit": r["exit"], "secs": r["secs"], "verdict": r["verdict"], "proof": r["proof"]})
        if r["verdict"] == "pass":
            row["verdict"] = "NOT HERMETIC"                            # works only in its own folder / with the normal TEMP
    for r in row["runs"]:
        r.pop("_norm", None)
    row["secs"] = [r["secs"] for r in row["runs"]]
    return row


def _sha(path):
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def mark_copies(rows):
    """A failing test whose file has the same name as a PASSING test elsewhere is a copy (e.g. kept in a patch bundle);
    it usually fails only because it builds its paths from its own folder. Byte-identical -> verdict COPY (canonical
    passes); same name, other bytes -> keeps its verdict, with a note."""
    passing = {}
    for r in rows:
        if r["verdict"] == "pass":
            passing.setdefault(os.path.basename(r["test"]).lower(), []).append(r["test"])
    for r in rows:
        if r["verdict"] in ("pass", "NOT RUN"):
            continue
        for c in passing.get(os.path.basename(r["test"]).lower(), []):
            if c == r["test"]:
                continue
            same = _sha(c) == _sha(r["test"])
            r["copy_of"] = c; r["copy_identical"] = same
            if same:
                r["verdict_before_copy_check"] = r["verdict"]; r["verdict"] = "COPY (canonical passes)"
            else:
                r["note"] = (r.get("note", "") + "; " if r.get("note") else "") + "older copy of %s (that one passes)" % c
            break


def run_all(paths, workers=8, repeat=2, timeout=300, runner=subprocess.run, log=log_run, progress=None):
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    sd = os.path.join(SCRATCH_ROOT, stamp)
    dirs = sorted({os.path.dirname(p) for p in paths})
    before = snapshot(dirs)
    t0 = time.time(); rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = {ex.submit(audit_one, p, sd, repeat, timeout, runner, log): p for p in paths}
        for f in concurrent.futures.as_completed(futs):
            try:
                rows.append(f.result())
            except Exception as e:                                   # the auditor itself must not hide a crash
                rows.append({"test": futs[f], "verdict": "AUDIT ERROR", "error": repr(e)})
            if progress:
                progress(len(rows), len(paths), rows[-1])
    wall = round(time.time() - t0, 1)
    rows.sort(key=lambda r: r["test"])
    grown = changes(before, snapshot(dirs))                          # what appeared in the source folders during the runs
    t1 = time.time()
    named = leak_check(rows, grown, sd, timeout, runner, log, workers=max(1, workers // 2)) if grown else {}
    leak_s = round(time.time() - t1, 1)
    mark_copies(rows)
    busy = round(sum(sum(r.get("secs", [])) for r in rows), 1)
    summ = {}
    for r in rows:
        summ[r["verdict"].split(" (")[0]] = summ.get(r["verdict"].split(" (")[0], 0) + 1
    nondet = [r["test"] for r in rows if r.get("deterministic") is False]
    leaks = {"folders_changed": len(grown), "entries_changed": sum(len(v) for v in grown.values()),
             "tests_named": sum(len(v) for v in named.values()), "leak_check_s": leak_s,
             "unexplained": {d: grown[d][:5] for d in grown if not named.get(d)}}   # changed, but no test did it alone
    return {"made": stamp, "workers": workers, "repeat": repeat, "timeout_s": timeout, "tests": len(rows), "wall_s": wall,
            "sum_of_test_s": busy, "speedup": round(busy / wall, 2) if wall else None, "verdicts": summ,
            "not_deterministic": nondet, "source_tree": leaks, "scratch": sd, "rows": rows}


# ------------------------------------------------------------------------------------------------ join with the inventory
def tool_rows(audit, inventory_path=None):
    """One row per inventory tool: tool / works / test / problem / fix (works and test only from measured facts)."""
    inventory_path = inventory_path or os.path.join(CACHE, "tool_inventory.json")
    inv = {"tools": []}
    if os.path.isfile(inventory_path):
        with open(inventory_path, encoding="utf-8") as f:
            inv = json.load(f)
    by_stem = {}
    for r in audit["rows"]:
        d, f = os.path.split(r["test"]); stem = re.sub(r"^test_", "", os.path.splitext(f)[0])
        by_stem.setdefault((os.path.normcase(d), stem.lower()), []).append(r)
    out = []
    for t in inv.get("tools", []):
        p = t.get("path") or t.get("file") or ""
        ap = p if os.path.isabs(p) else os.path.join(SUITE, p)
        d, f = os.path.split(ap); stem = os.path.splitext(f)[0].lower()
        tests = by_stem.get((os.path.normcase(d), stem), [])
        up = d
        for _ in range(3):                                           # package tests: <ancestor>\tests\test_<stem>.py
            if tests:
                break
            up = os.path.dirname(up)
            tests = by_stem.get((os.path.normcase(os.path.join(up, "tests")), stem), [])
        lvl = (t.get("verification") or {}).get("level") or t.get("level") or "?"
        works = {"selftest-ran": "yes (self-test)", "help-ran": "starts (--help only)", "syntax-only": "not run (syntax ok)",
                 "not-run": "not run", "failed": "NO", "missing": "MISSING"}.get(lvl, lvl)
        problem, fix = "", ""
        if tests:
            v = tests[0]["verdict"]
            test = "%s: %s" % (os.path.basename(tests[0]["test"]), v)
            if v == "pass":
                works = "yes (own test passed twice)" if tests[0].get("deterministic") else "yes (own test passed)"
            elif v == "LEAVES FILES":
                works = "yes (own test passed)"
                problem = "test writes into its source folder: %s" % ", ".join(tests[0].get("left_files", [])[:2])
                fix = "write test output under tempfile.gettempdir()"
            elif v == "NOT HERMETIC":
                works = "yes (own test passes in its own folder only)"
                problem = "test fails in an empty folder / own TEMP, passes in its folder: depends on the cwd or files next to it"
                fix = "build paths from __file__, use tempfile for scratch files"
            elif v.startswith("COPY"):
                works = "copy (the same test passes at %s)" % os.path.relpath(tests[0]["copy_of"], SUITE)
                problem = "this copy fails from its own folder (paths built from its location)"; fix = "use the canonical test; keep the copy as a record"
            elif v == "NOT A TEST":
                problem = "named test_*.py but needs command-line arguments (not a self-test)"; fix = "rename or add a known-case test"
            elif v.startswith("FALSE PASS"):
                problem = "test exits 0 but prints failures: " + "; ".join(tests[0]["runs"][0]["fail_lines"][:2]); fix = "make the test exit non-zero on a failed check"
            elif v == "WEAK":
                problem = "test exits 0 but prints no proof"; fix = "print the checks it made (OK lines / unittest)"
            elif v == "NOT RUN":
                problem = "test not run by the audit: " + "; ".join(tests[0]["not_run_because"])[:160]; fix = "review by hand or make the test safe"
            elif v in ("fail", "timeout") or v.startswith("FLAKY"):
                problem = "test %s: %s" % (v, " | ".join(tests[0]["runs"][0]["tail"][-2:])[:200]); fix = "fix the tool or the test (see the audit log)"
            if tests[0].get("deterministic") is False and v == "pass":
                problem = (problem + "; " if problem else "") + "output differs between two runs (%d lines)" % tests[0].get("output_lines_differing", 0)
        else:
            test = "none"
            if lvl in ("help-ran", "syntax-only", "not-run"):
                problem = "no self-test on a known case"; fix = "add test_%s with a small known case" % stem
            if lvl == "failed":
                problem = "inventory check failed: " + str((t.get("verification") or {}).get("detail", ""))[:160]; fix = "see the detail"
        out.append({"tool": os.path.relpath(ap, SUITE) if ap.startswith(SUITE) else ap, "area": t.get("area", ""), "kind": t.get("kind", ""),
                    "perm_level": t.get("perm_level"), "works": works, "test": test, "problem": problem, "fix": fix})
    return out


def table_md(audit, tools):
    v = audit["verdicts"]
    lines = ["# SAUD tool audit (hub_audit.py, %s)" % audit["made"], "",
             "Measured: %d test files, each run %d times in its own scratch folder with %d workers; wall %.1f s, sum of test time %.1f s (x%.2f)." % (
                 audit["tests"], audit["repeat"], audit["workers"], audit["wall_s"], audit["sum_of_test_s"], audit["speedup"] or 0),
             "Verdicts: " + ", ".join("%s %d" % kv for kv in sorted(v.items())) + ". Not deterministic: %d." % len(audit["not_deterministic"])]
    st = audit.get("source_tree")
    if st:
        lines.append("Source folders changed during the runs: %d folder(s), %d entries; tests named by the one-at-a-time re-run: %d (%.1f s); "
                     "changed with no test named: %d folder(s)." % (st["folders_changed"], st["entries_changed"], st["tests_named"],
                                                                   st["leak_check_s"], len(st["unexplained"])))
    lines += ["A passing self-test proves the tool on its own known case only; it is not Level 4 verification of a game change.", "",
              "## Test files", "", "| test | verdict | proof | seconds | deterministic | problem |", "|---|---|---|---|---|---|"]
    for r in audit["rows"]:
        leak = ("leaves %d file(s) in its folder: %s" % (r["left_files_n"], ", ".join(r["left_files"][:2]))) if r.get("left_files") else ""
        prob = "; ".join(r.get("not_run_because", [])) or "; ".join((r["runs"][0]["fail_lines"] if r.get("runs") else [])[:2]) or leak or \
            ("" if r["verdict"] == "pass" else " | ".join(r["runs"][0]["tail"][-2:]) if r.get("runs") else r.get("error", ""))
        lines.append("| `%s` | %s | %s | %s | %s | %s |" % (
            os.path.relpath(r["test"], SUITE) if r["test"].startswith(SUITE) else r["test"], r["verdict"],
            (r["runs"][0]["proof"] if r.get("runs") else ""), "/".join("%.1f" % s for s in r.get("secs", [])),
            {True: "yes", False: "NO", None: "-"}[r.get("deterministic")], prob.replace("|", "/")[:180]))
    lines += ["", "## Tools (inventory joined with the test results)", "", "| tool | works | test | problem | fix |", "|---|---|---|---|---|"]
    for t in tools:
        lines.append("| `%s` | %s | %s | %s | %s |" % (t["tool"], t["works"], t["test"], t["problem"].replace("|", "/"), t["fix"]))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", action="store_true"); ap.add_argument("--table", action="store_true")
    ap.add_argument("--workers", type=int, default=min(8, max(1, (os.cpu_count() or 4) // 3)))
    ap.add_argument("--repeat", type=int, default=2); ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--only", default=""); ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "AUDIT_TABLE.md")); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if a.list:
        for p in discover(only=a.only):
            ok, why = screen(p); print(("run    " if ok else "NO RUN ") + p + ("" if ok else "  <- " + "; ".join(why)))
        return 0
    res_path = os.path.join(CACHE, "tool_audit.json")
    if a.run:
        paths = discover(only=a.only)
        print("[audit] %d test files, %d workers, %d runs each" % (len(paths), a.workers, a.repeat), flush=True)
        res = run_all(paths, a.workers, a.repeat, a.timeout,
                      progress=lambda i, n, r: print("[audit] %d/%d %s %s" % (i, n, r["verdict"], r["test"][-80:]), flush=True))
        os.makedirs(CACHE, exist_ok=True)                               # every run kept: tool_audit_<stamp>.json; tool_audit.json = latest
        for p in (os.path.join(CACHE, "tool_audit_%s.json" % res["made"]), res_path):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(res, f, indent=1, ensure_ascii=False)
    elif a.table:
        with open(res_path, encoding="utf-8") as f:
            res = json.load(f)
    else:
        ap.print_help(); return 2
    tools = tool_rows(res)
    md = table_md(res, tools)
    for p in (a.out, os.path.join(CACHE, "AUDIT_TABLE_%s.md" % res["made"])):
        with open(p, "w", encoding="utf-8") as f:
            f.write(md)
    short = {k: res.get(k) for k in ("made", "tests", "workers", "wall_s", "sum_of_test_s", "speedup", "verdicts", "not_deterministic", "source_tree")}
    short["table"] = a.out; short["tools_in_table"] = len(tools)
    print(json.dumps(short, indent=1, ensure_ascii=False) if a.json else "\n".join("%s: %s" % kv for kv in short.items()))
    bad = sum(n for k, n in res["verdicts"].items() if k not in ("pass",))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
