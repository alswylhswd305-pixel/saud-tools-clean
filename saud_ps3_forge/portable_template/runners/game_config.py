# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""game_config.py - per-game configuration loader for the universal SAUD PS3 forge template (any PS3 game).

Reads one TOML file (games/<TITLE_ID>/game_config.toml) with the standard-library tomllib, validates its shape,
resolves paths (relative paths are relative to the TOML file), parses hex addresses, and gives the runners
(run_p4.py, run_p5.py, run_p6.py, classify_yellow.py) one object (CFG) instead of hardcoded paths.
Universal defaults (2026-12-13): og_dir of p4/p5/p6 defaults to runners/og_portable (code), their side maps / outputs default to
work/<TITLE_ID>/pN_og and pN_out (inside the template); push3_map falls back to original_map, then paths.funcmap; p5.pass1_map
defaults to the p4 side map, p6.pass2_map to the p5 side map. Every runner accepts --check (read-only dry run, see check_report).
Uses only the Python 3.11+ standard library. It reads nothing but the TOML file itself; it never opens a game file.
"""
import argparse
import os
import re
import sys
import tomllib

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CORE_DIR = os.path.join(ROOT, "core")
OG_PORTABLE = os.path.join(HERE, "og_portable")     # default code folder of every proof stage (overnight_cfg5.py, overnight_green.py, og_paths.py)
WORK_ROOT = os.path.join(ROOT, "work")              # default side workspace: work/<TITLE_ID>/{p4_og,p4_out,p5_og,p5_out,p6_og,p6_out,classify_out,elf_copy}
STAGES = ("p4", "p5", "p6")


class ConfigError(Exception):
    """Raised when a game_config.toml is malformed or a value a runner needs is still empty."""


class Section(dict):
    """dict with attribute access: cfg.paths.elf"""
    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k)


# section -> (keys that are filesystem paths, keys that are plain strings / numbers)
SCHEMA = {
    "game":      ((), ("title_id", "title", "key")),
    "paths":     (("elf", "funcmap", "recompiled_cpp_dir", "rc_exe", "labels_scan"), ()),
    "funcmaps":  (("push3_map", "original_map", "push3_attempts"), ()),
    "p4":        (("og_dir", "out_dir"), ()),
    "p5":        (("og_dir", "out_dir", "pass1_map"), ()),
    "p6":        (("og_dir", "out_dir", "pass2_map"), ()),
    "classify":  (("out_dir", "forge_staged", "forge_config", "split_half1", "split_half2", "salem_analysis"), ("expected_yellow_count",)),
    "ghidra":    (("home", "java_home", "project_src", "project_dir"), ("project_name", "program")),
    "notes":     ((), ("sjlj_header",)),
    # tools the og_portable modules import: hub_dir has hub_funcmap.py, name_verify_dir has saud_name_verify.py, verified_tables = json or ""
    "hub_tools": (("hub_dir", "name_verify_dir", "verified_tables"), ()),
    # v1.0 static tools (python -m forge game-report): all optional, '' = not used / bundled default
    "static_tools": (("proof_records", "hle_handlers", "exports", "spu_images", "rsx_supported", "lift_snippets"),
                     ("proof_level", "toc")),
}
OPTIONAL_SECTIONS = {"notes", "ghidra", "hub_tools", "p4", "p5", "p6", "static_tools"}
# what each runner needs to be non-empty ("section.key")
NEEDS = {
    "og": ["hub_tools.hub_dir", "hub_tools.name_verify_dir"],   # needed only by runners/og_portable/*
    "p4": ["game.key", "paths.recompiled_cpp_dir", "funcmaps.push3_map", "funcmaps.original_map", "p4.og_dir", "p4.out_dir",
           "hub_tools.hub_dir", "hub_tools.name_verify_dir"],
    "p5": ["game.key", "paths.recompiled_cpp_dir", "funcmaps.push3_map", "funcmaps.original_map",
           "p5.og_dir", "p5.out_dir", "p5.pass1_map", "hub_tools.hub_dir", "hub_tools.name_verify_dir"],
    "p6": ["game.key", "paths.recompiled_cpp_dir", "funcmaps.push3_map", "funcmaps.original_map", "p5.pass1_map",
           "p6.og_dir", "p6.out_dir", "p6.pass2_map", "hub_tools.hub_dir", "hub_tools.name_verify_dir"],
    "classify": ["game.key", "funcmaps.push3_map", "funcmaps.push3_attempts", "p4.og_dir", "p4.out_dir", "classify.out_dir",
                 "classify.forge_staged", "classify.forge_config", "classify.split_half1", "classify.split_half2",
                 "classify.salem_analysis"],
}


def expand_env(v):
    """Expand %NAME% and ${NAME} / $NAME from the environment (e.g. %GHIDRA_HOME%, %JAVA_HOME%, %SAUD_FORGE_DATA%,
    %SAUD_HUB_DIR%). An undefined variable is left as written, so a missing setting is visible instead of guessed."""
    def pct(m):
        return os.environ.get(m.group(1), m.group(0))
    v = re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%", pct, v)
    return os.path.expandvars(v)


def parse_hex(v):
    """'0x006FE358' / '006FE358' / 7335768 -> int. Anything else raises ConfigError."""
    if isinstance(v, bool):
        raise ConfigError("bad address %r" % (v,))
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if re.fullmatch(r"0[xX][0-9A-Fa-f]{1,8}", s):
        return int(s, 16)
    if re.fullmatch(r"[0-9A-Fa-f]{1,8}", s):
        return int(s, 16)
    raise ConfigError("bad hex address %r (use 0x006FE358)" % (v,))


class GameConfig:
    def __init__(self, path, raw):
        self.path = os.path.abspath(path)
        self.dir = os.path.dirname(self.path)
        self.raw = raw
        self._build(raw)

    # ---- construction / validation
    def _res(self, v):
        if not v:
            return ""
        v = expand_env(v)
        if os.sep == "/":
            v = v.replace("\\", "/")          # configs use Windows separators; accept them on Linux / macOS
        return os.path.normpath(v if os.path.isabs(v) else os.path.join(self.dir, v))

    def _build(self, raw):
        known = set(SCHEMA) | {"classification"}
        extra = set(raw) - known
        if extra:
            raise ConfigError("unknown section(s) %s in %s" % (sorted(extra), self.path))
        for sec, (pk, sk) in SCHEMA.items():
            data = raw.get(sec)
            if data is None:
                if sec in OPTIONAL_SECTIONS:
                    data = {}
                else:
                    raise ConfigError("missing section [%s] in %s" % (sec, self.path))
            if not isinstance(data, dict):
                raise ConfigError("[%s] must be a table" % sec)
            out = Section()
            for k in pk:
                v = data.get(k, "")
                if not isinstance(v, str):
                    raise ConfigError("[%s] %s must be a string path" % (sec, k))
                out[k] = self._res(v)
            for k in sk:
                v = data.get(k, 0 if k == "expected_yellow_count" else "")
                want = int if k == "expected_yellow_count" else str
                if not isinstance(v, want) or isinstance(v, bool):
                    raise ConfigError("[%s] %s must be %s" % (sec, k, want.__name__))
                out[k] = v
            unknown = set(data) - set(pk) - set(sk)
            if unknown:
                raise ConfigError("[%s] unknown key(s) %s" % (sec, sorted(unknown)))
            setattr(self, sec, out)
        # keywords: ordered {category: regex}; empty regex = category unused; order = priority (first match wins)
        cl = raw.get("classification")
        if not isinstance(cl, dict):
            raise ConfigError("missing section [classification.keywords] / [[classification.seed_labels]]")
        kw = cl.get("keywords", {})
        if not isinstance(kw, dict):
            raise ConfigError("[classification.keywords] must be a table of category = 'regex'")
        self.keywords = []
        for cat, rx in kw.items():
            if not isinstance(rx, str):
                raise ConfigError("keyword %r must be a regex string" % cat)
            if not rx.strip():
                continue
            try:
                re.compile(rx)
            except re.error as e:
                raise ConfigError("keyword %r is not a valid regex: %s" % (cat, e))
            self.keywords.append((cat, rx))
        # seed labels: functions already proven by hand; addresses are hex strings
        self.seeds = {}
        sl = cl.get("seed_labels", [])
        if not isinstance(sl, list):
            raise ConfigError("[[classification.seed_labels]] must be an array of tables")
        for t in sl:
            if not isinstance(t, dict) or "addr" not in t or "name" not in t:
                raise ConfigError("each seed label needs addr and name: %r" % (t,))
            a = parse_hex(t["addr"])
            if a in self.seeds:
                raise ConfigError("duplicate seed label 0x%08X" % a)
            self.seeds[a] = Section(name=str(t["name"]), detail=str(t.get("detail", "")), category=str(t.get("category", "")))
        unknown = set(cl) - {"keywords", "seed_labels"}
        if unknown:
            raise ConfigError("[classification] unknown key(s) %s" % sorted(unknown))
        self._defaults(raw)

    def _defaults(self, raw):
        """universal defaults (nothing is created here): see the module docstring. self.defaulted = 'section.key' values NOT given in the TOML."""
        self.defaulted = set()
        self.fallbacks = []
        tid = self.game.title_id or self.game.key
        self.work_dir = os.path.join(WORK_ROOT, tid) if tid else ""
        fm = self.funcmaps
        if not fm.original_map and self.paths.funcmap:
            fm["original_map"] = self.paths.funcmap
            self.fallbacks.append("funcmaps.original_map <- paths.funcmap")
            self.defaulted.add("funcmaps.original_map")
        if not fm.push3_map and fm.original_map:
            fm["push3_map"] = fm.original_map
            self.fallbacks.append("funcmaps.push3_map <- funcmaps.original_map (no push3 map: the starting map is the original map)")
            self.defaulted.add("funcmaps.push3_map")
        key = self.game.key
        for st in STAGES:
            s = getattr(self, st)
            s["og_explicit"] = bool(s.og_dir)
            if not s.og_dir:
                s["og_dir"] = OG_PORTABLE
                self.defaulted.add(st + ".og_dir")
            if not s.out_dir and self.work_dir:
                s["out_dir"] = os.path.join(self.work_dir, st + "_out")
                self.defaulted.add(st + ".out_dir")
            # data_dir = folder that holds <key>/funcmap_result_SIDE.json (+ logs written by overnight_green.py)
            s["data_dir"] = s.og_dir if s.og_explicit else (os.path.join(self.work_dir, st + "_og") if self.work_dir else "")
        if not self.classify.out_dir and self.work_dir:
            self.classify["out_dir"] = os.path.join(self.work_dir, "classify_out")
            self.defaulted.add("classify.out_dir")
        if not self.p5.pass1_map and key and self.p4.data_dir:
            self.p5["pass1_map"] = self.side_map("p4")
            self.defaulted.add("p5.pass1_map")
        if not self.p6.pass2_map and key and self.p5.data_dir:
            self.p6["pass2_map"] = self.side_map("p5")
            self.defaulted.add("p6.pass2_map")

    def side_map(self, stage):
        """where the stage's working COPY of the map lives (overnight_green.Ctx reads <data_dir>/<key>/funcmap_result_SIDE.json)"""
        s = getattr(self, stage)
        return os.path.join(s.data_dir, self.game.key, "funcmap_result_SIDE.json") if s.data_dir and self.game.key else ""

    # ---- helpers for the runners
    def stage(self, name):
        return getattr(self, name)

    def _get(self, dotted):
        sec, k = dotted.split(".")
        return getattr(self, sec)[k]

    def unfilled(self, stage=None):
        """dotted keys still empty (all runner needs when stage is None)"""
        keys = NEEDS[stage] if stage else sorted({k for v in NEEDS.values() for k in v})
        return [k for k in keys if not self._get(k)]

    def require(self, stage):
        miss = self.unfilled(stage)
        if miss:
            raise ConfigError("%s: still empty for %s: %s" % (self.path, stage, ", ".join(miss)))

    def missing_paths(self):
        """read-only: configured paths (non-empty) that do not exist on disk, as 'section.key'."""
        out = []
        for sec, (pk, _) in SCHEMA.items():
            for k in pk:
                v = getattr(self, sec)[k]
                if sec + "." + k in self.defaulted:
                    continue            # computed default / fallback, not a configured path
                if v and not os.path.exists(v):
                    out.append("%s.%s" % (sec, k))
        return out


def load(path):
    path = os.path.abspath(path)
    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError("config file not found: %s" % path)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError("config is not valid TOML: %s: %s" % (path, e))
    return GameConfig(path, raw)


def seed_side(cfg, stage, src):
    """create the stage's working COPY of the map (never overwrites an existing one; never touches src). Returns its path."""
    import shutil
    dst = cfg.side_map(stage)
    if not dst:
        raise ConfigError("%s: cannot place the side map (game.key / title_id empty)" % cfg.path)
    if os.path.exists(dst):
        print("[%s] side map already exists, reused: %s" % (stage, dst), flush=True)
        return dst
    if not src or not os.path.isfile(src):
        raise ConfigError("[%s] cannot seed the side map: source map not found: %s" % (stage, src))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    print("[%s] side map created as a COPY of %s -> %s" % (stage, src, dst), flush=True)
    return dst


# ---- --check : read-only dry run (validates config, paths, ELF, code files, imports, planned outputs; writes nothing)
def _inside(path, root):
    try:
        r = os.path.abspath(root)
        return os.path.commonpath([os.path.abspath(path), r]) == r
    except ValueError:
        return False


def _probe_imports(cfg, stage, add):
    import importlib
    import importlib.util
    if stage == "classify":
        for p in (cfg.classify.forge_staged, CORE_DIR):
            if p and p not in sys.path:
                sys.path.insert(0, p)
        for m in ("rtti", "forge"):
            try:
                sp = importlib.util.find_spec(m)
            except Exception as e:
                sp = None
                add("FAIL", "import %s: %s" % (m, e))
                continue
            add("OK" if sp else "FAIL", "module %s %s" % (m, "found" if sp else "NOT importable (classify needs the staged forge package: classify.forge_staged)"))
        return
    s = cfg.stage(stage)
    for p in (s.og_dir, CORE_DIR, cfg.hub_tools.hub_dir, cfg.hub_tools.name_verify_dir):
        if p and p not in sys.path:
            sys.path.insert(0, p)
    mods = ["overnight_cfg5", "cfg_p4"] + (["cfg_p5"] if stage in ("p5", "p6") else []) + (["cfg_p6"] if stage == "p6" else [])
    for m in mods:
        try:
            mod = importlib.import_module(m)
            want = os.path.abspath(s.og_dir if m == "overnight_cfg5" else CORE_DIR)
            got = os.path.dirname(os.path.abspath(mod.__file__))
            add("OK" if got == want else "FAIL", "import %s from %s" % (m, got) + ("" if got == want else " (expected %s)" % want))
        except BaseException as e:
            add("FAIL", "import %s failed: %s: %s" % (m, type(e).__name__, str(e)[:160]))
    for m in ("hub_funcmap", "saud_name_verify"):
        try:
            sp = importlib.util.find_spec(m)
        except Exception:
            sp = None
        add("OK" if sp else "FAIL", "hub module %s %s" % (m, "found (not executed)" if sp else "NOT found in hub_tools.hub_dir / name_verify_dir"))


def check_report(cfg, stage, out=print):
    """Validate everything the stage needs WITHOUT writing or running anything. Prints lines, returns 0 (ok / warnings only) or 1 (a FAIL)."""
    res = []

    def add(level, msg):
        res.append((level, msg))
    add("INFO", "config %s | %s (%s) | key=%s" % (cfg.path, cfg.game.title or "?", cfg.game.title_id or "?", cfg.game.key or "?"))
    for fb in cfg.fallbacks:
        add("INFO", "fallback: " + fb)
    if stage not in NEEDS:
        add("FAIL", "unknown stage %r" % stage)
    else:
        miss = cfg.unfilled(stage)
        add("FAIL" if miss else "OK", "values needed by %s: %s" % (stage, ("still empty: " + ", ".join(miss)) if miss else "all filled"))
        stg = stage if stage in STAGES else "p4"

        def need_file(dotted, kind="file", required=True, level_missing=None):
            v = cfg._get(dotted)
            if not v:
                return
            ok = os.path.isdir(v) if kind == "dir" else os.path.isfile(v)
            if ok:
                add("OK", "%s exists: %s" % (dotted, v))
            else:
                add(level_missing or ("FAIL" if required else "WARN"), "%s NOT found: %s" % (dotted, v))
        if stage in STAGES:
            need_file("paths.recompiled_cpp_dir", "dir")
            need_file("funcmaps.push3_map")
            need_file("funcmaps.original_map")
            need_file("paths.rc_exe", required=False)
            if not cfg.paths.rc_exe:
                add("WARN", "paths.rc_exe empty: the release-candidate exe will simply not be hashed before/after")
            if stage in ("p5", "p6"):
                lv = "WARN" if "p5.pass1_map" in cfg.defaulted else "FAIL"
                need_file("p5.pass1_map", level_missing=lv)
                if lv == "WARN" and cfg.p5.pass1_map and not os.path.isfile(cfg.p5.pass1_map):
                    add("INFO", "p5.pass1_map is the default chain (the P4 side map): it will exist after stage p4 has run")
            if stage == "p6":
                lv = "WARN" if "p6.pass2_map" in cfg.defaulted else "FAIL"
                need_file("p6.pass2_map", level_missing=lv)
                if lv == "WARN" and cfg.p6.pass2_map and not os.path.isfile(cfg.p6.pass2_map):
                    add("INFO", "p6.pass2_map is the default chain (the P5 side map): it will exist after stage p5 has run")
            for d, f, lbl in ((cfg.hub_tools.hub_dir, "hub_funcmap.py", "hub_tools.hub_dir"), (cfg.hub_tools.name_verify_dir, "saud_name_verify.py", "hub_tools.name_verify_dir")):
                if d:
                    add("OK" if os.path.isfile(os.path.join(d, f)) else "FAIL", "%s contains %s" % (lbl, f))
            if cfg.hub_tools.verified_tables:
                need_file("hub_tools.verified_tables")
            else:
                add("INFO", "hub_tools.verified_tables empty: 0 hand-verified jump tables (no crash, fallback skipped)")
            s = cfg.stage(stage)
            add("OK" if os.path.isdir(s.og_dir) else "FAIL", "%s.og_dir (code) %s%s" % (stage, s.og_dir, "  [default og_portable]" if not s.og_explicit else "  [explicit override]"))
            for f in ("overnight_cfg5.py", "overnight_green.py") + (("og_paths.py",) if os.path.abspath(s.og_dir) == os.path.abspath(OG_PORTABLE) else ()):
                add("OK" if os.path.isfile(os.path.join(s.og_dir, f)) else "FAIL", "code file %s in og_dir" % f)
            for f in ("cfg_p4.py",) + (("cfg_p5.py",) if stage in ("p5", "p6") else ()) + (("cfg_p6.py",) if stage == "p6" else ()):
                add("OK" if os.path.isfile(os.path.join(CORE_DIR, f)) else "FAIL", "core/%s present" % f)
            runner = os.path.join(HERE, "run_%s.py" % stage)
            try:
                with open(runner, "rb") as fh:
                    compile(fh.read(), runner, "exec", dont_inherit=True)
                add("OK", "run_%s.py compiles (in memory)" % stage)
            except (OSError, SyntaxError) as e:
                add("FAIL", "run_%s.py: %s" % (stage, e))
            # planned writes (nothing is created by --check)
            for lbl, d in (("out_dir", s.out_dir), ("side-map folder (data_dir)", s.data_dir)):
                if not d:
                    add("FAIL", "%s.%s cannot be derived (game.title_id empty)" % (stage, lbl))
                    continue
                add("INFO" if _inside(d, ROOT) else "WARN", "plans to write to %s: %s%s" % (lbl, d, "" if _inside(d, ROOT) else "  <-- OUTSIDE the template (explicit override)"))
            srcmap = {"p4": cfg.funcmaps.push3_map, "p5": cfg.p5.pass1_map, "p6": cfg.p6.pass2_map}[stage]
            sm = cfg.side_map(stage)
            add("INFO", "side map %s: %s" % ("exists (reused, never overwritten)" if os.path.exists(sm) else "will be created as a COPY of " + str(srcmap), sm))
        else:
            for k in ("forge_staged",):
                need_file("classify." + k, "dir")
            for k in ("forge_config", "split_half1", "split_half2", "salem_analysis"):
                need_file("classify." + k)
            need_file("funcmaps.push3_map")
            need_file("funcmaps.push3_attempts")
            add("OK" if os.path.isfile(cfg.side_map("p4")) else "WARN", "P4 side map (classify reads it): %s" % cfg.side_map("p4"))
            runner = os.path.join(HERE, "classify_yellow.py")
            try:
                with open(runner, "rb") as fh:
                    compile(fh.read(), runner, "exec", dont_inherit=True)
                add("OK", "classify_yellow.py compiles (in memory)")
            except (OSError, SyntaxError) as e:
                add("FAIL", "classify_yellow.py: %s" % e)
            add("INFO", "plans to write to classify.out_dir: %s" % cfg.classify.out_dir)
        elf = cfg.paths.elf
        if not elf:
            add("WARN", "paths.elf empty (the proof reads the ELF recorded inside the map; this entry is informational)")
        elif not os.path.isfile(elf):
            add("FAIL", "paths.elf NOT found: %s" % elf)
        else:
            try:
                with open(elf, "rb") as fh:
                    magic = fh.read(4)
                add("OK" if magic == b"\x7fELF" else "FAIL", "paths.elf readable, %d bytes, %s" % (os.path.getsize(elf), "ELF magic OK" if magic == b"\x7fELF" else "NOT an ELF file (need the decrypted EBOOT.elf)"))
            except OSError as e:
                add("FAIL", "paths.elf unreadable: %s" % e)
        if not miss:
            _probe_imports(cfg, stage, add)
    nf = sum(1 for l, _ in res if l == "FAIL")
    nw = sum(1 for l, _ in res if l == "WARN")
    for l, m in res:
        out("[%-4s] %s" % (l, m))
    out("CHECK %s: %s (%d fail, %d warn) - nothing was written" % (stage, "OK" if not nf else "FAIL", nf, nw))
    return 1 if nf else 0


# ---- command line: every runner takes --config <path/to/game_config.toml> (and --check)
_ACTIVE = {"cfg": None, "args": None, "stage": None}


def build_parser(description, flags=()):
    ap = argparse.ArgumentParser(description=description,
                                 epilog="Per-game paths, keywords and seed labels come only from the TOML given to --config.")
    ap.add_argument("--config", required=True, metavar="PATH",
                    help="path to games/<TITLE_ID>/game_config.toml")
    ap.add_argument("--check", action="store_true",
                    help="dry run: validate config, paths, ELF, code files, imports and planned outputs; write and run nothing")
    for f in flags:
        ap.add_argument(f, action="store_true", help="runner flag (see the runner's header comment)")
    return ap


def load_from_cli(description, stage, flags=(), argv=None):
    """parse --config (+ --check + flags), load + validate the TOML, check that 'stage' has what it needs. Returns (cfg, args).
    With --check the report is printed and the process exits (0 = ok, 1 = a FAIL) before any runner code is imported."""
    args = build_parser(description, flags).parse_args(argv)
    try:
        cfg = load(args.config)
    except ConfigError as e:
        sys.exit("game_config error: %s" % e)
    _ACTIVE.update(cfg=cfg, args=args, stage=stage)
    if args.check:
        sys.exit(check_report(cfg, stage))
    try:
        cfg.require(stage)
    except ConfigError as e:
        sys.exit("game_config error: %s" % e)
    return cfg, args


def get_active(stage, description, flags=()):
    """the first runner loads the config for its own stage; modules it imports (run_p5 -> run_p4) reuse it."""
    if _ACTIVE["cfg"] is None:
        load_from_cli(description, stage, flags)
    return _ACTIVE["cfg"], _ACTIVE["args"]


def active_stage():
    return _ACTIVE["stage"]
