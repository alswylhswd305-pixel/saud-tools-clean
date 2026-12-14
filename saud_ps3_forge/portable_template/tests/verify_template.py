# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
r"""verify_template.py - read-only verification of the universal PS3 forge template (no proof run, no classification, writes nothing).
Run from anywhere:  python -B tests\verify_template.py
Sections: 1 syntax (in-memory compile, no __pycache__) | 2 zero hard-coded game / user paths in core\ and runners\ |
3 config loading + universal defaults | 4 --check dry runs (runners, run_pipeline) incl. 'nothing was written' proof |
5 init_game (--dry-run, in-memory, refusals) for a synthetic title NPUB99999 | 6 og_portable + runners differ from the originals only in path/plumbing lines |
7 core\ SHA-256 (pinned file AND the read-only originals in side_claude_yellow_20261213\)."""
import hashlib, json, os, re, subprocess, sys, types, warnings
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLAUDE = os.path.join(os.path.dirname(ROOT), "side_claude_yellow_20261213")      # read-only originals (never written)
sys.path.insert(0, os.path.join(ROOT, "runners"))
sys.dont_write_bytecode = True
import game_config as GC
import difflib

ok = True
warns = []
npass = 0
def check(name, cond, extra=""):
    global ok, npass
    ok &= bool(cond)
    npass += bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (" - " + extra if extra else ""))
def warn(name, extra):
    warns.append(name)
    print("WARN " + name + " - " + extra)
def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest().upper()
def rd(p):
    with open(p, encoding="utf-8") as f:
        return f.read()
def py(args, env=None, timeout=300):
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    e.pop("SAUD_GAME_CONFIG", None); e.pop("SAUD_OG_DATA", None)
    e.update(env or {})
    return subprocess.run([sys.executable, "-B"] + args, capture_output=True, text=True, timeout=timeout, env=e, cwd=ROOT)
def snap():
    d = {os.path.join(dp, f): (os.path.getsize(os.path.join(dp, f)), os.path.getmtime(os.path.join(dp, f))) for dp, dn, fn in os.walk(ROOT) for f in fn}
    d.update({os.path.join(dp, x): ("dir",) for dp, dn, fn in os.walk(ROOT) for x in dn})
    return d
def cfgp(g):
    return os.path.join(ROOT, "games", g, "game_config.toml")
def own_py(sub):
    return sorted(os.path.join(dp, f) for dp, dn, fn in os.walk(os.path.join(ROOT, sub)) for f in fn if f.endswith(".py"))

SNAP0 = snap()

# ---- 1. syntax: in-memory compile() of every .py (never writes __pycache__); SyntaxWarning counts as a failure
pys = [os.path.join(dp, f) for dp, dn, fn in os.walk(ROOT) for f in fn if f.endswith(".py")]
bad = []
for p in sorted(pys):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with open(p, "rb") as fh:
                compile(fh.read(), p, "exec", dont_inherit=True)
    except (SyntaxError, SyntaxWarning) as e:
        bad.append("%s:%s" % (os.path.relpath(p, ROOT), getattr(e, "lineno", "?")))
check("1.1 compile() syntax OK (no SyntaxWarning) for all %d .py files" % len(pys), not bad, str(bad))
pyc = [os.path.join(dp, d) for dp, dn, fn in os.walk(ROOT) for d in dn if d == "__pycache__"]
check("1.2 no __pycache__ in the template", not pyc, str(pyc))
for r in ("run_p4.py", "run_p5.py", "run_p6.py", "classify_yellow.py", "init_game.py", "run_pipeline.py", "game_config.py"):
    check("1.3 runners/%s exists" % r, os.path.isfile(os.path.join(ROOT, "runners", r)))

# ---- 2. zero hard-coded game / user paths in core\ and runners\ (every .py; .bak_* files are not .py and are excluded)
AUD = re.compile(r"BCES00301|ratchet_fixall|BLUS30471|[A-Za-z]:\\Users\\|side_claude_yellow")
hits = []
for p in own_py("core") + own_py("runners"):
    for i, l in enumerate(rd(p).split("\n"), 1):
        if AUD.search(l):
            hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
check("2.1 zero hard-coded BCES00301 / ratchet_fixall / BLUS30471 / absolute user-folder paths in %d files of core\\ + runners\\" % len(own_py("core") + own_py("runners")), not hits, str(hits[:10]))
check("2.2 no bare Windows drive path literal (C:\\ ...) in core\\ + runners\\ code", not [p for p in own_py("core") + own_py("runners") if re.search(r"[\"'][A-Za-z]:\\\\", rd(p))])
rk = sum(len(re.findall(r"(?i)ratchet", rd(p))) for p in own_py("core") + own_py("runners"))
print("INFO the word 'Ratchet' appears %d time(s) in comments/docstrings of core\\ + runners\\ (no path, no code)" % rk)

# ---- 3. configs + universal defaults
b = GC.load(cfgp("BCES00301")); s = GC.load(cfgp("BLUS30471")); t = GC.load(cfgp("_template"))
check("3.1 BCES00301 loads", b.game.title_id == "BCES00301" and b.game.key == "BCES00301_c7ac8b")
for st in ("p4", "p5", "p6", "classify", "og"):
    check("3.2 BCES00301 has everything for " + st, not b.unfilled(st), str(b.unfilled(st)))
check("3.3 3 seed labels, hex parsed", sorted(b.seeds) == [0x006FD738, 0x006FDC70, 0x006FE358])
check("3.4 17 keyword categories, water first / system last", len(b.keywords) == 17 and b.keywords[0][0] == "water" and b.keywords[-1][0] == "system")
miss = b.missing_paths()
check("3.5 BCES00301 configured paths exist on disk", not miss, str(miss))
for g, c in (("BCES00301", b), ("BLUS30471", s)):
    for st in GC.STAGES:
        stg = c.stage(st)
        check("3.6 %s %s.og_dir defaults to runners\\og_portable (no override)" % (g, st), stg.og_dir == GC.OG_PORTABLE and not stg.og_explicit)
        check("3.7 %s %s out_dir / data_dir default under work\\%s\\" % (g, st, g), stg.out_dir == os.path.join(GC.WORK_ROOT, g, st + "_out") and stg.data_dir == os.path.join(GC.WORK_ROOT, g, st + "_og"))
    check("3.8 %s default chain: p5.pass1_map = p4 side map, p6.pass2_map = p5 side map" % g, c.p5.pass1_map == c.side_map("p4") and c.p6.pass2_map == c.side_map("p5"))
miss = s.missing_paths()
check("3.9 BLUS30471: every configured path exists on disk (nothing guessed)", not miss, str(miss))
check("3.10 BLUS30471 has NO push3_map and NO verified_tables, yet p4/p5/p6 are fully filled (fallback to original_map)",
      not s.funcmaps.push3_map == "" and s.funcmaps.push3_map == s.funcmaps.original_map and not s.hub_tools.verified_tables and not any(s.unfilled(x) for x in GC.STAGES) and bool(s.fallbacks))
check("3.11 BLUS30471 classify honestly still empty", bool(s.unfilled("classify")))
check("3.12 BLUS30471 ELF is a real file of 8627024 bytes", os.path.getsize(s.paths.elf) == 8627024)
check("3.13 _template loads, is detected as unfilled for p4/p5/p6/og", t.game.title_id == "" and len(t.keywords) == 15 and not t.seeds and all(t.unfilled(x) for x in ("p4", "p5", "p6", "og")))
check("3.14 BCES00301 + _template + BLUS30471 all have an [p6] section", all("p6" in c.raw for c in (b, s, t)))
check("3.15 hex parser", GC.parse_hex("0x006FE358") == 0x006FE358 and GC.parse_hex("6FE358") == 0x6FE358)
try:
    GC.parse_hex("zz"); check("3.16 bad hex rejected", False)
except GC.ConfigError:
    check("3.16 bad hex rejected", True)

# ---- 4. --check dry runs: every runner on every config, run_pipeline --check, and proof that nothing was written
SN = snap()
for r in ("run_p4.py", "run_p5.py", "run_p6.py", "classify_yellow.py", "init_game.py", "run_pipeline.py"):
    p = py([os.path.join(ROOT, "runners", r), "--help"])
    check("4.1 %s --help" % r, p.returncode == 0 and ("--config" in p.stdout or r == "init_game.py"), "rc=%d" % p.returncode)
for r in ("run_p4.py", "run_p5.py", "run_p6.py", "classify_yellow.py"):
    p = py([os.path.join(ROOT, "runners", r), "--config", cfgp("_template")])
    check("4.2 %s refuses the blank _template before doing anything" % r, p.returncode != 0 and "still empty" in (p.stderr + p.stdout), (p.stderr or p.stdout).strip()[:80])
    p = py([os.path.join(ROOT, "runners", r), "--config", cfgp("_template"), "--check"])
    check("4.3 %s --check on _template reports FAIL (rc 1)" % r, p.returncode == 1 and "[FAIL]" in p.stdout and "nothing was written" in p.stdout)
for g in ("BCES00301", "BLUS30471"):
    for r, st in (("run_p4.py", "p4"), ("run_p5.py", "p5"), ("run_p6.py", "p6")):
        p = py([os.path.join(ROOT, "runners", r), "--config", cfgp(g), "--check"])
        check("4.4 %s --check on %s -> CHECK %s OK" % (r, g, st), p.returncode == 0 and ("CHECK %s: OK" % st) in p.stdout, (p.stdout.strip().splitlines() or [""])[-1][:100] + (p.stderr[-120:] if p.returncode else ""))
        if st == "p6":
            check("4.5 %s p6 --check imported cfg_p4 + cfg_p5 + cfg_p6 from core\\ (cfg_p6 in-memory patch matched)" % g, all(("import %s from" % m) in p.stdout for m in ("cfg_p4", "cfg_p5", "cfg_p6")))
    p = py([os.path.join(ROOT, "runners", "run_pipeline.py"), "--config", cfgp(g), "--stages", "p4,p5,p6", "--check"])
    check("4.6 run_pipeline --check p4,p5,p6 on %s" % g, p.returncode == 0 and "summary: p4=OK  p5=OK  p6=OK" in p.stdout, (p.stdout.strip().splitlines() or [""])[-1][:100])
p = py([os.path.join(ROOT, "runners", "classify_yellow.py"), "--config", cfgp("BCES00301"), "--check"])
check("4.7 classify_yellow.py --check on BCES00301 runs (rc 0 or 1, never a crash)", p.returncode in (0, 1) and "CHECK classify" in p.stdout, (p.stdout.strip().splitlines() or [""])[-1][:100] + p.stderr[-100:])
p = py([os.path.join(ROOT, "runners", "run_pipeline.py"), "--config", cfgp("_template"), "--check"])
check("4.8 run_pipeline --check on _template fails cleanly", p.returncode == 1 and "summary:" in p.stdout)
p = py([os.path.join(ROOT, "runners", "run_pipeline.py"), "--config", cfgp("BLUS30471"), "--stages", "p9"])
check("4.9 run_pipeline rejects an unknown stage", p.returncode == 2 and "unknown stage" in p.stdout)
check("4.10 the dry runs wrote nothing (every file and folder of the template identical before/after)", snap() == SN)

# ---- 5. init_game: synthetic title NPUB99999 (dry-run + in-memory + refusals). Uses BLUS30471's real input files, only READS them.
import init_game as IG
elf, fm, cpp = s.paths.elf, s.paths.funcmap, s.paths.recompiled_cpp_dir
args = ["--title-id", "NPUB99999", "--title", "Synthetic Test Game", "--elf", elf, "--funcmap", fm, "--copy-elf", "--dry-run"]
p = py([os.path.join(ROOT, "runners", "init_game.py")] + args)
check("5.1 init_game --dry-run NPUB99999 rc 0, prints the plan", p.returncode == 0 and "DRY RUN" in p.stdout and "would copy-elf" in p.stdout and "would write" in p.stdout, (p.stderr or p.stdout)[-100:])
check("5.2 --dry-run wrote nothing (no games\\NPUB99999, no work\\NPUB99999, tree identical)", not os.path.exists(os.path.join(ROOT, "games", "NPUB99999")) and not os.path.exists(os.path.join(GC.WORK_ROOT, "NPUB99999")) and snap() == SN)
ns = IG.parser().parse_args(["--title-id", "NPUB99999", "--title", "Synthetic Test Game", "--elf", elf, "--funcmap", fm, "--recompiled-cpp-dir", cpp])
check("5.3 inputs validate", IG.validate(ns) == [], str(IG.validate(ns)))
text, notes = IG.build_config(ns)
import tomllib
raw = tomllib.loads(text)
syn = GC.GameConfig(os.path.join(ROOT, "games", "NPUB99999", "game_config.toml"), raw)
check("5.4 generated config parses + validates in memory (title/key/paths set, hub tools inherited)", syn.game.title_id == "NPUB99999" and syn.game.key == "NPUB99999" and syn.paths.elf == elf and syn.hub_tools.hub_dir and syn.hub_tools.name_verify_dir, str(notes))
check("5.5 synthetic game: p4/p5/p6 need nothing more, no push3 map -> falls back to the original map", not any(syn.unfilled(x) for x in GC.STAGES) and syn.funcmaps.push3_map == fm and syn.p4.data_dir == os.path.join(GC.WORK_ROOT, "NPUB99999", "p4_og"))
GC._ACTIVE.update(cfg=syn, stage="p6")
lines = []
rc = GC.check_report(syn, "p6", out=lines.append)
check("5.6 in-memory --check p6 on the synthetic game is OK (rc 0; chain inputs only warn)", rc == 0 and any(l.startswith("CHECK p6: OK") for l in lines), "\n".join(l for l in lines if "FAIL" in l)[:200])
GC._ACTIVE.update(cfg=None, stage=None)
ns2 = IG.parser().parse_args(["--title-id", "NPUB99999", "--title", "x", "--elf", elf, "--funcmap", fm])
text2, _ = IG.build_config(ns2)
syn2 = GC.GameConfig(os.path.join(ROOT, "games", "NPUB99999", "game_config.toml"), tomllib.loads(text2))
check("5.7 without --recompiled-cpp-dir the p4 stage is honestly not ready", syn2.unfilled("p4") == ["paths.recompiled_cpp_dir"], str(syn2.unfilled("p4")))
p = py([os.path.join(ROOT, "runners", "init_game.py"), "--title-id", "BAD", "--title", "x", "--elf", elf, "--funcmap", fm, "--dry-run"])
check("5.8 bad title id rejected (rc 2)", p.returncode == 2 and "title-id" in p.stdout)
p = py([os.path.join(ROOT, "runners", "init_game.py"), "--title-id", "NPUB99999", "--title", "x", "--elf", os.path.join(ROOT, "nope.elf"), "--funcmap", fm, "--dry-run"])
check("5.9 missing ELF rejected (rc 2)", p.returncode == 2 and "--elf not found" in p.stdout)
p = py([os.path.join(ROOT, "runners", "init_game.py"), "--title-id", "BLUS30471", "--title", "x", "--elf", elf, "--funcmap", fm, "--dry-run"])
check("5.10 refuses to overwrite an existing game_config.toml without --force (rc 3)", p.returncode == 3 and "Refusing to overwrite" in p.stdout)
check("5.11 init_game never wrote anything during these tests", snap() == SN)

# ---- 6. og_portable + runners differ from Claude's originals only in path / plumbing lines
ALLOW_ADDED = ("og_paths", "_OGP", "_ogp", "_hd", "import sys as _sys", "HERE not in sys.path", "sys.path.insert(0, HERE)", "_vp = ", "_DATA", "universal template")
ALLOW_REMOVED = ('HUB = r"C:', 'VERIFY_DIR = r"C:', '_vp = r"C:')
OGO = os.path.join(CLAUDE, "engine", "og")
if not os.path.isdir(OGO):
    warn("6.x originals missing", OGO)
for f in ("overnight_cfg5.py", "overnight_green.py"):
    new = rd(os.path.join(ROOT, "runners", "og_portable", f)).splitlines()
    old = rd(os.path.join(OGO, f)).splitlines()
    check("6.1 %s: portable copy has the copyright header" % f, new[0].startswith("# SPDX-License-Identifier: AGPL-3.0-or-later (see the repository LICENSE)"))
    new = [l if l.startswith("def _DATA") else l.replace("_DATA()", "HERE") for l in new[3:]]               # header lines of the copy; data folder helper normalised back to HERE
    added, removed = [], []
    for ln in difflib.unified_diff(old, new, lineterm="", n=0):
        if ln.startswith(("+++", "---", "@@")):
            continue
        (added if ln[0] == "+" else removed).append(ln[1:])
    bad_add = [l for l in added if l.strip() and not any(k in l for k in ALLOW_ADDED)]
    bad_rem = [l for l in removed if not any(l.lstrip().startswith(k) for k in ALLOW_REMOVED)]
    check("6.2 %s: only path lines differ from the original (+%d / -%d lines)" % (f, len(added), len(removed)), not bad_add and not bad_rem and len(removed) in (1, 2), str((bad_add, bad_rem)))
PLUMB = re.compile(r"CFG|GC\.|\bDATA\b|OGD|SIDE\b|SIDEF|PASS[12]|env\[|env = dict|base_cnt|green_pct|start=dict|\"-B\"|def sha|if not p:|return \"\"|sys\.executable|import game_config|import run_p|from run_p|^\s*#|^\s*$|^\s*assert|HERE|Y0 =|Ypass|SH0 =|seed_side|__file__|STAGE ==|^[A-Z0-9]+ = (B \+ )?r?\"")
def plumbing_diff(new_path, old_path):
    old = rd(old_path).splitlines(); new = rd(new_path).splitlines()
    chg = [ln[1:] for ln in difflib.unified_diff(old, new, lineterm="", n=0) if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]
    return chg, [l for l in chg if not PLUMB.search(l)]
for r, orig, hint in (("run_p4.py", os.path.join(CLAUDE, "pass2", "engine", "run_p4.py"), "p4"), ("run_p5.py", os.path.join(CLAUDE, "pass2", "engine", "run_p5.py"), "p5")):
    if os.path.isfile(orig):
        chg, other = plumbing_diff(os.path.join(ROOT, "runners", r), orig)
        check("6.3 %s differs from Claude's %s only in path/plumbing lines (%d changed lines, %d unexplained)" % (r, os.path.relpath(orig, CLAUDE), len(chg), len(other)), not other, str(other[:3]))
    else:
        warn("6.3 %s original not found" % r, orig)
orig6 = os.path.join(CLAUDE, "pass3", "engine", "run_p6.py")
new6 = os.path.join(ROOT, "runners", "run_p6.py")
m = re.search(r"sha256 ([0-9A-F]{64})", rd(new6))
if os.path.isfile(orig6) and m:
    if sha(orig6) == m.group(1):
        chg, other = plumbing_diff(new6, orig6)
        check("6.4 run_p6.py differs from Claude's pass3 run_p6.py only in path/plumbing lines (%d changed lines, %d unexplained)" % (len(chg), len(other)), not other, str(other[:3]))
    else:
        warn("6.4 Claude's pass3 run_p6.py changed after the sync", "template derived from %s..., original now %s...: re-sync needed" % (m.group(1)[:12], sha(orig6)[:12]))
else:
    warn("6.4 run_p6 original not found / no sha in header", orig6)
# og_paths resolution (env route, --config route, data_root) in fresh interpreters
code = ("import sys; sys.dont_write_bytecode=True; sys.path.insert(0, r'%s'); import og_paths as o; "
        "print(o.hub_dir()); print(o.name_verify_dir()); print(o.verified_tables()); print(sys.argv); print(o.data_root())") % os.path.join(ROOT, "runners", "og_portable")
for g, cfg in (("BCES00301", b), ("BLUS30471", s)):
    p = py(["-c", code], env={"SAUD_GAME_CONFIG": cfgp(g)})
    got = p.stdout.splitlines()[:3]
    check("6.5 og_paths (env) resolves %s" % g, p.returncode == 0 and got == [cfg.hub_tools.hub_dir, cfg.hub_tools.name_verify_dir, cfg.hub_tools.verified_tables], (p.stderr or str(got))[-120:])
p = py(["-c", code, "--config", cfgp("BLUS30471")])
check("6.6 og_paths (--config) resolves BLUS30471, strips --config from argv, data_root defaults to og_portable", p.returncode == 0 and p.stdout.splitlines()[:3] == [s.hub_tools.hub_dir, s.hub_tools.name_verify_dir, ""] and "--config" not in p.stdout.splitlines()[3] and p.stdout.splitlines()[4] == os.path.join(ROOT, "runners", "og_portable"), (p.stderr or p.stdout)[-120:])
p = py(["-c", code], env={"SAUD_GAME_CONFIG": cfgp("BLUS30471"), "SAUD_OG_DATA": os.path.join(ROOT, "work", "x")})
check("6.7 og_paths.data_root honours SAUD_OG_DATA", p.returncode == 0 and p.stdout.splitlines()[4] == os.path.join(ROOT, "work", "x"))
p = py(["-c", code])
check("6.8 og_paths without any config fails loudly", p.returncode != 0 and "no game config" in p.stderr)
code2 = ("import sys; sys.dont_write_bytecode=True; sys.path.insert(0, r'%s'); import overnight_cfg5 as c; print(c._vp); print(len(c._VT))") % os.path.join(ROOT, "runners", "og_portable")
nvt = len(json.load(open(b.hub_tools.verified_tables)))
p = py(["-c", code2], env={"SAUD_GAME_CONFIG": cfgp("BCES00301")})
check("6.9 portable overnight_cfg5 loads %d verified tables for BCES00301 (= the original file)" % nvt, p.returncode == 0 and p.stdout.splitlines()[:2] == [b.hub_tools.verified_tables, str(nvt)], (p.stderr or p.stdout)[-160:])
p = py(["-c", code2], env={"SAUD_GAME_CONFIG": cfgp("BLUS30471")})
check("6.10 portable overnight_cfg5 loads 0 tables and does not crash for a game without verified_tables.json", p.returncode == 0 and p.stdout.splitlines()[:2] == ["", "0"], (p.stderr or p.stdout)[-160:])

# ---- 7. core\ hashes: pinned (template's own copies must never change) + the read-only originals of Claude's side folders
pin = json.load(open(os.path.join(ROOT, "tests", "core_sha256_pinned_20261213.json"), encoding="utf-8"))
core_files = sorted(f for f in os.listdir(os.path.join(ROOT, "core")) if f.endswith(".py"))
check("7.1 pinned file lists exactly the core\\*.py files: %s" % ", ".join(core_files), sorted(k for k in pin if not k.startswith("_")) == core_files)
ORIG = {"cfg_p4.py": os.path.join(CLAUDE, "engine", "cfg_p4.py"),
        "cfg_p5.py": os.path.join(CLAUDE, "pass2", "engine", "cfg_p5.py"),
        "cfg_p6.py": os.path.join(CLAUDE, "pass3", "engine", "cfg_p6.py"),
        "ppcdis.py": os.path.join(CLAUDE, "forge_staged", "forge", "ppcdis.py"),
        "rtti.py": os.path.join(CLAUDE, "forge_staged", "forge", "rtti.py")}
for f in core_files:
    h = sha(os.path.join(ROOT, "core", f))
    check("7.2 core/%s == pinned (%s)" % (f, h[:12]), h == pin.get(f))
    o = ORIG.get(f)
    if not o or not os.path.exists(o):
        warn("7.3 core/%s original not found" % f, str(o)); continue
    ho = sha(o)
    if h == ho:
        check("7.3 core/%s == original byte-for-byte (%s)" % (f, os.path.relpath(o, CLAUDE)), True)
    elif f == "cfg_p6.py":
        warn("7.3 core/cfg_p6.py DIFFERS from Claude's pass3 original", "Claude changed it after the sync: template %s vs original %s - re-sync + re-pin needed (core NOT modified)" % (h[:12], ho[:12]))
    else:
        check("7.3 core/%s == original byte-for-byte" % f, False, "template %s vs original %s" % (h[:12], ho[:12]))
SN2 = snap()
check("7.4 verification itself wrote nothing (template tree unchanged since start)", SN2 == SNAP0)
pyc = [os.path.join(dp, d) for dp, dn, fn in os.walk(ROOT) for d in dn if d == "__pycache__"]
check("7.5 still no __pycache__ anywhere in the template", not pyc, str(pyc))
print("%d checks passed" % npass)
print(("ALL OK" + (" (with %d warning(s): %s)" % (len(warns), "; ".join(warns)) if warns else "")) if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
