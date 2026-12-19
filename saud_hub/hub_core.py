# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_core.py -- SAUD Hub: games, file detection, original-vs-converted coverage, red-real vs red-data, sampler
"ran" data, screenshot -> functions, per-function history, live hits file, tool finder.

Only READS game folders. Writes only inside this folder: hub_cache\\ (scan caches, uploads, index.db copies,
func_history.json) and hub_games.json (games you added). Function coverage % is NOT the % of the game that is playable.
"""
import base64, collections, glob, hashlib, json, os, re, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)                                   # sfauto\tools


def _saud_workspace(tools):
    """Workspace root: $SAUD_WORKSPACE if set; else the original PC layout (<ws>/sfauto/tools/saud_hub) when present;
    else the repository root (the folder that holds saud_hub), so a clean clone never reaches outside itself."""
    env = os.environ.get("SAUD_WORKSPACE")
    if env:
        return os.path.abspath(os.path.expanduser(os.path.expandvars(env)))
    tools = os.path.abspath(tools)
    if os.path.basename(tools).lower() == "tools" and os.path.basename(os.path.dirname(tools)).lower() == "sfauto":
        return os.path.dirname(os.path.dirname(tools))
    return tools


R = _saud_workspace(TOOLS)                                      # ps3recomp-v020-test (or $SAUD_WORKSPACE / repo root)
CODEX = os.path.dirname(R)                                      # parent of the workspace (the 'Codex' folder)
os.environ.setdefault("SAUD_CODEX_DIR", CODEX)                  # lets %SAUD_CODEX_DIR% in profiles/maps resolve
UR = os.path.join(R, "SAUD_Universal_Recomp")
NOT_PLAYABLE = "Function coverage % is NOT the % of the game that is playable."
SCAN_VER = "hub-scan-2"

RX_FN = re.compile(rb"^void func_([0-9A-Fa-f]{8})\(ppu_context\* ctx\)")
RX_LABEL = re.compile(rb"\bloc_([0-9A-Fa-f]{8}):")
RX_TODO = re.compile(rb"/\* TODO: ([^*]*?)\s*\*/")
RX_UND = re.compile(rb"/\* branch into undecoded region \*/")
RX_WORD = re.compile(r"^\.word\s+(0x[0-9A-Fa-f]+|\d+)$")
RX_PROF = re.compile(r"(\d+(?:\.\d+)?)%\s+\S*?func_([0-9A-Fa-f]{8})")
RX_FUNC_ANY = re.compile(r"func_([0-9A-Fa-f]{8})")


def cfg_paths():
    """Discovery roots; hub_config.json (or SAUD_HUB_CONFIG) can replace any of them (tests use this)."""
    d = {"strikeforce_root": R, "workspace_roots": [UR, os.path.join(CODEX, "SAUD_PS3_AutoConverter_work")],
         "autoconverter_dir": UR, "find_functions": os.path.join(R, "ps3recomp", "tools", "find_functions.py"),
         "tools_index": "", "codex": CODEX, "cache": os.path.join(HERE, "hub_cache"),
         "games_file": os.path.join(HERE, "hub_games.json"),
         "strikeforce_elf": os.path.join(CODEX, "2026-10-28", "task", "strikeforce_elf_probe", "EBOOT.elf"),
         "partswitch_dir": os.path.join(HERE, "partswitch_profiles"),
         "registry_file": ""}   # [generic] game registry (hub_games_registry.json); "" = legacy strikeforce_* keys
    p = os.environ.get("SAUD_HUB_CONFIG") or os.path.join(HERE, "hub_config.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8-sig") as f:
            d.update({k: v for k, v in json.load(f).items() if not k.startswith("_")})
    return d


def rj(p, default=None):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def wj(p, data, backup=False):
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    if backup and os.path.exists(p):
        _backup(p)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    os.replace(tmp, p)


def _backup(p):
    b = p + ".bak_" + time.strftime("%Y%m%d_%H%M%S")
    n = 1
    while os.path.exists(b):
        b = p + ".bak_" + time.strftime("%Y%m%d_%H%M%S") + f"_{n}"; n += 1
    with open(p, "rb") as f, open(b, "wb") as g:
        g.write(f.read())
    return b


def slug(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:60]


# ------------------------------------------------------------------------------- red-real vs red-data (.word TODOs)
# Primary opcodes (bits 0-5) that the Cell PPU does not implement: a word with one of these cannot be an instruction.
INVALID_PRIMARY = {0, 1, 5, 6, 9, 22, 56, 57, 60, 61}


def classify_word(w):
    """-> (is_data, why). The lifter writes `/* TODO: .word 0x... */` for a word it could not decode as an instruction.
    The word is called DATA (harmless) when it looks like a value, not code:
      small int    w < 0x10000 (also primary opcode 0, which is illegal)
      small neg    w >= 0xFFFF0000 (-65536..-1 as int32)
      bad opcode   primary opcode in INVALID_PRIMARY (no Cell PPU instruction starts like this)
      float        low 16 bits zero and the top bits are a normal float32 between 2^-16 and 2^24 (e.g. 0x3F800000 = 1.0f)
    Anything else has a real-looking opcode the lifter did not translate -> REAL (it is skipped at run time)."""
    w &= 0xFFFFFFFF
    if w < 0x10000:
        return True, "small int"
    if w >= 0xFFFF0000:
        return True, "small negative int"
    if (w >> 26) in INVALID_PRIMARY:
        return True, f"primary opcode {w >> 26} does not exist on the Cell PPU"
    exp = (w >> 23) & 0xFF
    if (w & 0xFFFF) == 0 and 111 <= exp <= 150:
        return True, "float32 constant"
    return False, f"primary opcode {w >> 26} is a real instruction form the lifter did not translate"


def classify_todos(todos):
    """todos: TODO texts of ONE function -> (n_data, n_real, examples)"""
    nd = nr = 0; ex = []
    for t in todos:
        m = RX_WORD.match(t.strip())
        if m:
            data, why = classify_word(int(m.group(1), 0))
        else:
            data, why = False, "not a .word (real untranslated instruction)"
        if data:
            nd += 1
        else:
            nr += 1
        if len(ex) < 4:
            ex.append(f"{t.strip()} -> {'data' if data else 'REAL'}: {why}")
    return nd, nr, ex


# ------------------------------------------------------------------------------------------------------------ games
def _first(paths):
    return next((p for p in paths if p and os.path.isfile(p)), "")


def parse_sfo(b):
    if len(b) < 20 or b[:4] != b"\x00PSF":
        raise ValueError("not a PARAM.SFO")
    kt, dt, n = struct.unpack_from("<III", b, 8)
    if kt > len(b) or dt > len(b) or 20 + 16 * n > len(b):
        raise ValueError("PARAM.SFO is truncated or corrupt (table offsets past the end of the file)")
    out = {}
    for i in range(n):
        ko, fmt, ln, mx, do = struct.unpack_from("<HHIII", b, 20 + 16 * i)
        end = b.find(b"\0", kt + ko)
        if kt + ko >= len(b) or end < 0 or dt + do + ln > len(b) or (fmt == 0x0404 and ln < 4):
            raise ValueError("PARAM.SFO entry %d is out of bounds" % i)
        k = b[kt + ko:end].decode("utf-8", "replace")
        v = b[dt + do:dt + do + ln]
        out[k] = struct.unpack("<I", v[:4])[0] if fmt == 0x0404 else v.rstrip(b"\0").decode("utf-8", "replace")
    return out


def param_sfo_title(ws):
    for p in (os.path.join(ws, "PARAM.SFO"), os.path.join(ws, "PS3_GAME", "PARAM.SFO"), os.path.join(ws, "game", "PS3_GAME", "PARAM.SFO")):
        if os.path.isfile(p):
            try:
                with open(p, "rb") as f:
                    return parse_sfo(f.read()).get("TITLE_ID")
            except Exception:
                pass
    return None


def workspace_game(ws, source="AutoConverter output", c=None):
    """Converter workspace: <ws>/out/EBOOT.functions.json + <ws>/project/recompiled (SAUD PS3 AutoConverter layout)
    or <ws>/port/recompiled (Strikeforce layout)."""
    c = c or cfg_paths()
    ws = os.path.abspath(ws)
    fj = os.path.join(ws, "out", "EBOOT.functions.json")
    src = next((s for s in (os.path.join(ws, "project", "recompiled"), os.path.join(ws, "port", "recompiled"))
                if os.path.isdir(s)), "")
    if not os.path.isfile(fj) and not src:
        return None
    an = rj(os.path.join(ws, "analysis.json"), {}) or {}
    st = rj(os.path.join(ws, "state.json"), {}) or {}
    tid = an.get("title_id") or (st.get("game") or {}).get("title_id") or param_sfo_title(ws) or os.path.basename(ws)
    title = an.get("title") or (st.get("game") or {}).get("title") or tid
    codex = c["codex"]
    rel = os.path.relpath(ws, codex) if ws.lower().startswith(codex.lower()) else ws
    return {"key": slug(tid + "@" + hashlib.sha1(ws.lower().encode()).hexdigest()[:6]), "title_id": tid, "title": title,
            "label": f"{title} ({tid}) - {rel}", "kind": source, "root": ws, "sources": src,
            "functions_json": fj if os.path.isfile(fj) else "",
            "elf": _first([os.path.join(ws, "elf", "EBOOT.elf")]),
            "eboot_bin": _first([os.path.join(ws, "input", "EBOOT.BIN")]),
            "imports_json": [os.path.join(ws, "out", "EBOOT.imports.json")],
            "index_db_seed": "", "profiles": [os.path.join(ws, "**", "profile_*.txt")],
            "run_dirs": [os.path.join(ws, "logs")], "docs": [], "partswitch_profile": "",
            "source_path": (st.get("source") or {}).get("path", ""), "notes": []}


# ------------------------------------------------------------------------------------------- [generic] game registry
# Games are DATA, not code: hub_games_registry.json (path in hub_config.json "registry_file") lists hand-defined games
# (e.g. the Strikeforce port layout), per-title extras (title_overrides), the cross-game reference (xgame) and the
# original PS3 games added with "Add PS3 game" (originals). Without a registry file the old strikeforce_root /
# strikeforce_elf keys are read and give exactly the old built-in entries (backward compatible).
REG_PATH_FIELDS = ("root", "require_dir", "sources", "functions_json", "elf", "eboot_bin", "imports_json", "index_db_seed",
                   "profiles", "run_dirs", "docs", "source_path")


def _names(v):
    """[lock] optional per-game game-exe file-name globs (registry field "exe_names"): a list of strings."""
    return [str(x).strip() for x in (v if isinstance(v, list) else []) if str(x).strip()]


def registry_path(c):
    p = (c or {}).get("registry_file") or ""
    return p if not p or os.path.isabs(p) else os.path.join(HERE, p)


def _legacy_registry(c):
    """The registry the old code had built in (strikeforce_game() + the BCES00301 branch + XGAME_PAIRS)."""
    return {"games": [{"key": "BLUS30471", "title_id": "BLUS30471", "title": "Dynasty Warriors: Strikeforce", "kind": "Strikeforce port",
                       "label": "Dynasty Warriors: Strikeforce (BLUS30471) - ps3recomp-v020-test\\port",
                       "root": c.get("strikeforce_root") or R, "require_dir": "{root}\\port\\recompiled",
                       "sources": "{root}\\port\\recompiled", "functions_json": "{root}\\out\\EBOOT.functions.json",
                       "elf": c.get("strikeforce_elf", ""), "eboot_bin": "", "imports_json": ["{root}\\out\\EBOOT.imports.json"],
                       "index_db_seed": "{root}\\sfauto\\explorer\\index.db",
                       "profiles": ["{root}\\sfauto\\battle_bench\\**\\profile_*.txt", "{tools}\\out\\**\\profile_*.txt",
                                    "{root}\\sfauto\\profiles\\**\\profile_*.txt"],
                       "run_dirs": ["{root}\\sfauto\\battle_bench"],
                       "docs": ["{root}\\sfauto\\ENGINEERING_JOURNAL.md", "{tools}\\PROGRESS.md"],
                       "evidence": "fcg_default"}],
            "title_overrides": {"BCES00301": {"run_dirs": ["{parent}\\cl1\\runs", "{root}\\logs"], "docs": ["{codex}\\RATCHET_PROGRESS.md"],
                                              "notes_add": ["The cl1* side exes (Fable/Claude) link these lifted objects plus extra side sources in "
                                                            "BCES00301\\cl1\\src (SPU/RSX pieces); those extras are not PPU functions and are not counted."]}},
            "xgame": {"default_ref": "BLUS30471", "pairs": {"BLJM60313": "BLUS30471", "BLUS30471": "BLJM60313"}},
            "originals": []}


def load_registry(c=None):
    c = c or cfg_paths()
    p = registry_path(c)
    reg = rj(p, None) if p else None
    if isinstance(reg, dict):
        reg["_source"] = p
    else:
        reg = _legacy_registry(c); reg["_source"] = "legacy config keys (strikeforce_root / strikeforce_elf)"
    for k, d in (("games", []), ("title_overrides", {}), ("originals", []), ("xgame", {})):
        if not isinstance(reg.get(k), type(d)):
            reg[k] = d
    return reg


def save_registry(reg, c=None):
    c = c or cfg_paths()
    p = registry_path(c)
    if not p:
        raise RuntimeError("no registry_file in hub_config.json: cannot register games")
    wj(p, {k: v for k, v in reg.items() if k != "_source"}, backup=os.path.exists(p))
    return p


def _expand(v, ctx):
    if isinstance(v, list):
        return [_expand(x, ctx) for x in v]
    if isinstance(v, str):
        for k, val in ctx.items():
            v = v.replace("{" + k + "}", val)
        if os.sep != "\\":                       # registry paths are written with Windows '\' separators
            v = v.replace("\\", os.sep)
    return v


def _ctx(root, c):
    return {"root": root, "parent": os.path.dirname(root), "codex": c["codex"], "tools": TOOLS, "here": HERE}


def registry_game(e, c):
    """One registry entry -> game dict (same fields as workspace_game), or None when its folder is not on disk."""
    if e.get("workspace"):                              # a converter output folder registered by path
        return workspace_game(e.get("root") or "", e.get("source") or "added by you", c=c) if e.get("root") else None
    root = e.get("root") or ""
    x = {k: _expand(e.get(k), _ctx(root, c)) for k in REG_PATH_FIELDS if k in e}
    req = x.get("require_dir") or x.get("sources") or ""
    if not root or not req or not os.path.isdir(req):
        return None
    tid = e["title_id"]; title = e.get("title") or tid
    g = {"key": e.get("key") or slug(tid), "title_id": tid, "title": title, "kind": e.get("kind") or "registry",
         "label": e.get("label") or f"{title} ({tid}) - {root}", "root": root, "sources": x.get("sources", ""),
         "functions_json": _first([x.get("functions_json", "")]), "elf": _first([x.get("elf", "")]),
         "eboot_bin": _first([x.get("eboot_bin", "")]), "imports_json": x.get("imports_json", []),
         "index_db_seed": x.get("index_db_seed", ""), "profiles": x.get("profiles", []), "run_dirs": x.get("run_dirs", []),
         "docs": x.get("docs", []), "partswitch_profile": "", "source_path": x.get("source_path", ""), "notes": list(e.get("notes", [])),
         "exe_names": _names(e.get("exe_names"))}
    for k in ("evidence", "xgame_ref"):
        if k in e:
            g[k] = e[k]
    return g


def _apply_title_overrides(g, reg, c):
    o = (reg.get("title_overrides") or {}).get(g["title_id"]) or {}
    ctx = _ctx(g["root"], c)
    for k in ("run_dirs", "docs", "profiles", "imports_json"):
        if k in o:
            g[k] = _expand(o[k], ctx)
    if "exe_names" in o:
        g["exe_names"] = _names(o["exe_names"])
    for k in ("evidence", "xgame_ref"):
        if k in o:
            g[k] = o[k]
    g["notes"] = list(g.get("notes") or []) + list(o.get("notes_add") or [])


def default_game_key(c=None, games=None):
    """[generic] the game to open when none is named: the last one used (hub_cache\\hub_state.json), else the first found."""
    c = c or cfg_paths()
    games = games if games is not None else discover(c)
    last = (rj(os.path.join(c["cache"], "hub_state.json"), {}) or {}).get("game") or ""
    if last and any(last.lower() in (g["key"].lower(), g["title_id"].lower()) for g in games):
        return last
    return games[0]["key"] if games else ""


def discover(c=None):
    c = c or cfg_paths()
    reg = load_registry(c)
    games = []
    for e in reg["games"]:                              # hand-defined layouts first (Strikeforce port in the stock registry)
        if e.get("workspace"):
            continue
        g = registry_game(e, c)
        if g and os.path.abspath(g["root"]).lower() not in {os.path.abspath(x["root"]).lower() for x in games}:
            games.append(g)
    seen = {os.path.abspath(g["root"]).lower() for g in games}
    for root in c["workspace_roots"]:
        for pat in ("*", os.path.join("*", "*")):
            for d in sorted(glob.glob(os.path.join(root, pat))):
                if not os.path.isdir(d) or os.path.abspath(d).lower() in seen:
                    continue
                if not os.path.isfile(os.path.join(d, "out", "EBOOT.functions.json")):
                    continue
                g = workspace_game(d, c=c)
                if g:
                    seen.add(os.path.abspath(d).lower()); games.append(g)
    added = [d for d in (rj(c["games_file"], []) or [])] + [e.get("root") for e in reg["games"] if e.get("workspace") and e.get("root")]
    for d in added:                                     # hub_games.json (old list) + registry folders added by you
        if os.path.abspath(d).lower() in seen:
            continue
        g = workspace_game(d, "added by you", c=c)
        if g:
            seen.add(os.path.abspath(d).lower()); games.append(g)
    xg = reg.get("xgame") or {}
    for g in games:                                     # Part Switch profile = partswitch_profiles/<TITLE_ID>.json
        ps = os.path.join(c["partswitch_dir"], g["title_id"] + ".json")
        if os.path.isfile(ps):
            g["partswitch_profile"] = ps
        g.setdefault("exe_names", [])                   # [lock] optional per-game exe globs; default = SAUD_PS3_*.exe / MyGameRecomp.exe
        _apply_title_overrides(g, reg, c)               # [generic] was: if title_id == "BCES00301": ...
        if "xgame_ref" not in g:                        # [generic] cross-game reference from the registry
            g["xgame_ref"] = (xg.get("pairs") or {}).get(g["title_id"], xg.get("default_ref", ""))
    return games


def add_game(path, c=None):
    c = c or cfg_paths()
    path = os.path.abspath(path)
    b = os.path.basename(path).lower()
    if b == "recompiled":
        path = os.path.dirname(os.path.dirname(path))
    elif b in ("out", "project", "port"):
        path = os.path.dirname(path)
    g = workspace_game(path, "added by you", c=c)
    if not g:
        raise ValueError("this folder has no out\\EBOOT.functions.json and no project\\recompiled or port\\recompiled: "
                         "it is not a converter output folder")
    if registry_path(c):                                # [generic] registered in the game registry (backup first)
        reg = load_registry(c)
        if path.lower() not in [str(e.get("root", "")).lower() for e in reg["games"]]:
            reg["games"].append({"workspace": True, "root": path, "source": "added by you", "title_id": g["title_id"],
                                 "added": time.strftime("%Y-%m-%d %H:%M:%S")})
            save_registry(reg, c)
        return g
    lst = rj(c["games_file"], []) or []
    if path.lower() not in [p.lower() for p in lst]:
        lst.append(path); wj(c["games_file"], lst, backup=True)
    return g


RX_PKG_CID = re.compile(r"^[A-Z]{2}[0-9]{4}-([A-Z]{4}[0-9]{5})_")


def read_title_from_path(path):
    """[generic] {title_id, title, category, kind, where} of an ORIGINAL PS3 game: folder (PS3_GAME\\PARAM.SFO),
    PARAM.SFO, .iso (ISO9660 walk) or .pkg (title id from the plain header's content id). Read only; None if not found."""
    import game_scanner as GS
    p = os.path.abspath(path); low = p.lower()
    if os.path.isdir(p):
        for s in (os.path.join(p, "PARAM.SFO"), os.path.join(p, "PS3_GAME", "PARAM.SFO"), os.path.join(p, "game", "PS3_GAME", "PARAM.SFO")):
            if os.path.isfile(s):
                with open(s, "rb") as f:
                    e = GS._entry(f.read(65536), p, "folder")
                if e:
                    return e
        return None
    if not os.path.isfile(p):
        return None
    if os.path.basename(low) == "param.sfo":
        with open(p, "rb") as f:
            return GS._entry(f.read(65536), os.path.dirname(p), "folder")
    if low.endswith(".iso"):
        b = GS.sfo_from_iso(p)
        return GS._entry(b, p, "iso") if b else None
    if low.endswith(".pkg"):
        with open(p, "rb") as f:
            h = f.read(0x60)
        if h[:4] != b"\x7fPKG":
            return None
        cid = h[0x30:0x30 + 0x24].split(b"\0")[0].decode("ascii", "replace")
        m = RX_PKG_CID.match(cid)
        return {"title_id": m.group(1), "title": m.group(1), "category": "", "where": p, "kind": "pkg", "content_id": cid} if m else None
    return None


def add_ps3_game(path, c=None):
    """[generic] "Add PS3 game": a converter output folder -> registered as a game with a map; an original PS3 game
    (folder / PARAM.SFO / ISO / PKG) -> recorded in the registry "originals" (title from PARAM.SFO). Nothing is
    decrypted or converted here: converting stays a step you start in SAUD PS3 AutoConverter."""
    c = c or cfg_paths()
    path = os.path.abspath(path)
    try:
        g = add_game(path, c)
        return {"ok": True, "status": "converted", "has_map": True, "game": g, "title_id": g["title_id"], "title": g["title"],
                "message": "added %s: it has converter data, so its function map can be opened" % g["label"]}
    except ValueError:
        pass
    info = read_title_from_path(path)
    if not info:
        raise ValueError("no PS3 game found at this path: expected a converter output folder, a PS3 game folder "
                         "(PS3_GAME\\PARAM.SFO), a PARAM.SFO, an .iso or a .pkg")
    reg = load_registry(c)
    src = info["where"] if info.get("kind") == "folder" else path
    if not any(o.get("title_id") == info["title_id"] and str(o.get("source_path", "")).lower() == src.lower() for o in reg["originals"]):
        reg["originals"].append({"title_id": info["title_id"], "title": info["title"], "category": info.get("category", ""),
                                 "kind": info.get("kind", ""), "source_path": src, "added": time.strftime("%Y-%m-%d %H:%M:%S")})
        save_registry(reg, c)
    hits = [g for g in discover(c) if g["title_id"].upper() == info["title_id"].upper()]
    msg = ("%s (%s) registered. " % (info["title"], info["title_id"]) +
           ("It already has converter data: pick it in the game list." if hits else
            "It has no converter data yet: convert it in SAUD PS3 AutoConverter (Run All step 1 opens it with this game "
            "filled in); nothing was decrypted or converted automatically."))
    return {"ok": True, "status": "original", "has_map": bool(hits), "game": hits[0] if hits else None,
            "title_id": info["title_id"], "title": info["title"], "kind": info.get("kind", ""), "source_path": src, "message": msg}


PROFILE_KINDS = (("preflight", "preflight_profiles"), ("partswitch", "partswitch_profiles"), ("hidden_objects", "hidden_objects_profiles"))


def _profile_template(kind, g):
    head = {"_status": "TEMPLATE (not active). Generated by SAUD Sword for %s. Fill it in, then copy it to %s\\%s.json "
                       "(only real switches/markers that exist in the code)." % (g["label"], dict(PROFILE_KINDS)[kind], g["title_id"])}
    if kind == "preflight":
        return dict(head, title_id=g["title_id"], game=g["title"], work_dir=g["root"], base_bats=[], process_image="",
                    guest_res=[1280, 720], default_fps_cap=60, required_markers=[], silent_boot_secs=75)
    if kind == "partswitch":
        return dict(head, title_id=g["title_id"], game=g["title"], note="switch list only until a sandbox harness exists",
                    harness={"script": "", "exe": "", "python": ""}, parts=[])
    return dict(head, title=g["title_id"], game=g["title"], status="not wired")


def profile_status(g, c=None, make_templates=True):
    """[generic] per-game optional profiles: 'configured' (file in the tool's profile folder) or 'not configured'
    (a template is written ONLY into hub_cache\\<game>\\profile_templates; existing profiles are never touched)."""
    c = c or cfg_paths()
    out = {}
    for kind, d in PROFILE_KINDS:
        base = c.get(kind + "_dir") or os.path.join(HERE, d)
        p = os.path.join(base, g["title_id"] + ".json")
        if os.path.isfile(p):
            out[kind] = {"status": "configured", "file": p}
            continue
        t = os.path.join(c["cache"], g["key"], "profile_templates", "%s_%s.template.json" % (kind, g["title_id"]))
        if make_templates and not os.path.exists(t):
            try:
                wj(t, _profile_template(kind, g))
            except OSError:
                pass
        out[kind] = {"status": "not configured", "template": t if os.path.exists(t) else "",
                     "how": "review the template, then copy it to %s\\%s.json" % (d, g["title_id"])}
    return out


def get_game(key, games=None, c=None):
    games = games if games is not None else discover(c)
    for g in games:
        if key and g["key"].lower() == key.lower():
            return g
    m = [g for g in games if key and g["title_id"].lower() == key.lower()]
    if m:
        return m[0]
    raise KeyError(f"no game '{key}'; known: " + ", ".join(g["key"] for g in games))


def fcg_config(g, c=None):
    """hub_cache/<key>/fcg_config.json for the map engine. index.db is a COPY of the game's sf_explorer db (never the original)."""
    c = c or cfg_paths()
    d = os.path.join(c["cache"], g["key"]); os.makedirs(d, exist_ok=True)
    db = os.path.join(d, "index.db")
    if not os.path.exists(db) and g.get("index_db_seed") and os.path.isfile(g["index_db_seed"]):
        with open(g["index_db_seed"], "rb") as f, open(db, "wb") as o:
            for b in iter(lambda: f.read(1 << 20), b""):
                o.write(b)
    cfg = {"_comment": "written by SAUD Hub for " + g["label"], "root": g["root"], "index_db": db, "sources": g["sources"],
           "elf": g.get("elf") or "", "imports_json": g["imports_json"], "profiles": g["profiles"], "docs": g["docs"],
           "partswitch_profile": g.get("partswitch_profile") or "", "hub_game": g["key"]}
    if g.get("evidence") != "fcg_default":             # [generic] registry "evidence": "fcg_default" keeps FCG's default
        cfg.update(autolink_reports=[], stubhit_tsv=[], hang_reports=[])   # evidence paths (autolink, hangs); was key != BLUS30471
    p = os.path.join(d, "fcg_config.json"); wj(p, cfg)
    return p


# ------------------------------------------------------------------------------------------------------- coverage
STATUSES = ["green", "data", "yellow", "red-real", "missing"]
STATUS_TEXT = {"green": "converted, clean", "data": "converted; only .word data left untranslated (Data, harmless)",
               "yellow": "no own body; its address is a label inside another converted function (merged)",
               "red-real": "converted, but real untranslated instructions or undecoded branches (broken spots)",
               "missing": "in the original list, no converted code found"}


def scan_cpp(path):
    """One lifted file -> {funcs: {addr: [line, n_real_todo, n_undecoded, n_data_todo]}, labels: {addr: owner}}"""
    funcs, labels, cur = {}, {}, None
    with open(path, "rb") as f:
        for line_no, ln in enumerate(f, 1):
            if ln.startswith(b"void func_"):
                m = RX_FN.match(ln)
                if m:
                    cur = int(m.group(1), 16); funcs[cur] = [line_no, 0, 0, 0]; continue
            if cur is None:
                continue
            if b"/*" in ln:
                for m in RX_TODO.finditer(ln):
                    nd, nr, _ = classify_todos([m.group(1).decode("latin1")])
                    funcs[cur][1] += nr; funcs[cur][3] += nd
                if RX_UND.search(ln):
                    funcs[cur][2] += 1
            if b"loc_" in ln and b":" in ln:
                for m in RX_LABEL.finditer(ln):
                    labels[int(m.group(1), 16)] = cur
    return {"funcs": {str(k): v for k, v in funcs.items()}, "labels": {str(k): v for k, v in labels.items()}}


def _scan_all(files, cache_file, log=None):
    cache = rj(cache_file, {}) or {}
    if cache.get("ver") != SCAN_VER:
        cache = {"ver": SCAN_VER, "files": {}}
    out, todo = {}, []
    for f in files:
        st = os.stat(f); h = cache["files"].get(os.path.basename(f))
        if h and h["size"] == st.st_size and abs(h["mtime"] - st.st_mtime) < 1e-3:
            out[f] = h["data"]
        else:
            todo.append(f)
    if todo:
        if log:
            log(f"scanning {len(todo)} of {len(files)} lifted files ...")
        res = None
        if len(todo) > 2 and not sys.executable.lower().endswith("pythonw.exe"):
            try:
                from concurrent.futures import ProcessPoolExecutor
                with ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
                    res = list(ex.map(scan_cpp, todo))
            except Exception:
                res = None
        if res is None:
            res = [scan_cpp(f) for f in todo]
        for f, r in zip(todo, res):
            st = os.stat(f); out[f] = r
            cache["files"][os.path.basename(f)] = {"size": st.st_size, "mtime": st.st_mtime, "data": r}
        keep = {os.path.basename(f) for f in files}
        cache["files"] = {k: v for k, v in cache["files"].items() if k in keep}
        wj(cache_file, cache)
    return out


def load_original(fj):
    rows = rj(fj, None)
    if isinstance(rows, dict):
        rows = rows.get("functions") or next((v for v in rows.values() if isinstance(v, list)), [])
    out = {}
    for r in rows or []:
        try:
            s = int(str(r["start"]), 0) if isinstance(r, dict) else int(str(r), 0)
            e = int(str(r.get("end", s)), 0) if isinstance(r, dict) else s
        except (ValueError, KeyError, TypeError):
            continue
        out[s] = e
    return out


def ran_functions(patterns):
    """Functions seen running in existing sampler profiles (sf_sampler profile_*.txt): addr -> (best %, file)"""
    seen, files = {}, []
    for pat in patterns or []:
        for p in sorted(glob.glob(pat, recursive=True)):
            if not os.path.isfile(p) or p in files:
                continue
            files.append(p)
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except OSError:
                continue
            for m in RX_PROF.finditer(txt):
                a = int(m.group(2), 16); pct = float(m.group(1))
                if pct > seen.get(a, (0, ""))[0]:
                    seen[a] = (pct, os.path.basename(p))
    return seen, files


def coverage(g, c=None, log=None, with_rows=True):
    c = c or cfg_paths()
    t0 = time.time()
    orig = load_original(g["functions_json"]) if g.get("functions_json") else {}
    files = sorted(glob.glob(os.path.join(g["sources"], "ppu_recomp_*.cpp"))) if g.get("sources") else []
    scans = _scan_all(files, os.path.join(c["cache"], g["key"], "coverage_scan.json"), log) if files else {}
    conv, labels = {}, {}
    for f, r in scans.items():
        for a, v in r["funcs"].items():
            conv[int(a)] = (os.path.basename(f),) + tuple(v)        # file, line, real, undecoded, data
        for a, o in r["labels"].items():
            labels[int(a)] = o
    ran, prof_files = ran_functions(g.get("profiles"))
    cnt = collections.Counter(); rows = []
    for a in sorted(orig):
        cv = conv.get(a)
        if cv and (cv[2] or cv[3]):
            s, why = "red-real", f"{cv[2]} real untranslated instruction(s), {cv[3]} undecoded branch(es), {cv[4]} data word(s)"
        elif cv and cv[4]:
            s, why = "data", f"only {cv[4]} .word data value(s) left untranslated (Data, harmless)"
        elif cv:
            s, why = "green", "converted"
        elif a in labels:
            s, why = "yellow", f"no own body; inside converted func_{labels[a]:08X} (merged)"
        else:
            s, why = "missing", "no converted code found"
        cnt[s] += 1
        if a in ran:
            cnt["ran"] += 1
        if with_rows:
            rows.append({"addr": f"0x{a:08X}", "end": f"0x{orig[a]:08X}", "size": max(0, orig[a] - a), "status": s, "why": why,
                         "file": cv[0] if cv else "", "line": cv[1] if cv else 0,
                         "ran": (f"{ran[a][0]}% in {ran[a][1]}" if a in ran else "")})
    # every converted body (also the ones the lifter found beyond the original list): red-real / red-data split
    allc = collections.Counter()
    for a, cv in conv.items():
        allc["red-real" if (cv[2] or cv[3]) else ("red-data" if cv[4] else "clean")] += 1
        if cv[2]:
            allc["real-words"] += 1
        elif cv[3]:
            allc["undecoded-only"] += 1
    extra = sorted(set(conv) - set(orig))
    n = len(orig)
    conv_n = n - cnt["missing"]
    res = {"game": g["key"], "title": g["title"], "title_id": g["title_id"], "label": g["label"],
           "original": {"count": n, "source": g.get("functions_json") or "(none: no function list from the original executable)",
                        "how": "functions found in the original EBOOT.elf by ps3recomp find_functions.py (the converter's discovery)"},
           "converted": {"bodies": len(conv), "files": len(files), "source": g.get("sources") or "(none)",
                         "extra_not_in_original_list": len(extra),
                         "all_bodies_split": {"clean": allc["clean"], "red_real": allc["red-real"], "red_data": allc["red-data"],
                                              "red_real_with_real_words": allc["real-words"], "red_real_undecoded_branch_only": allc["undecoded-only"]}},
           "counts": {s: cnt[s] for s in STATUSES},
           "meaning": STATUS_TEXT,
           "coverage_pct": round(100.0 * conv_n / n, 2) if n else None,
           "clean_pct": round(100.0 * (cnt["green"] + cnt["data"]) / n, 2) if n else None,
           "ran": {"count": cnt["ran"], "any_function_seen": len(ran), "profile_files": len(prof_files),
                   "note": ("from existing sampler profiles (sf_sampler): a sample, not every function that ran"
                            if prof_files else "no executed-function record exists for this game yet (see LIVE_MODE_DESIGN.md)")},
           "warning": NOT_PLAYABLE, "notes": g.get("notes", []), "secs": round(time.time() - t0, 2)}
    if with_rows:
        res["rows"] = rows
        res["extra"] = [f"0x{a:08X}" for a in extra[:5000]]
    return res


def _short(cov):
    return {k: cov[k] for k in ("game", "title", "original", "converted", "counts", "coverage_pct", "clean_pct", "ran", "warning")}


# ----------------------------------------------------------------------------- screenshot -> functions (run logs)
ACT_GLOBS = ["profile_*.txt", "hoststack_*.txt", "*hangdump*.txt", "*hang*.txt", "saud_func_hits*.txt"]
RX_HHMMSS = re.compile(r"(?<!\d)(\d{2})(\d{2})(\d{2})(?!\d)")


def _record_time(p):
    """time of an activity record: HHMMSS in the file name on the file's date, else its modified time"""
    mt = os.path.getmtime(p)
    m = RX_HHMMSS.search(os.path.basename(p))
    if m:
        hh, mm, ss = map(int, m.groups())
        if hh < 24 and mm < 60 and ss < 60:
            lt = time.localtime(mt)
            return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, ss, 0, 0, -1)), "file name"
    return mt, "modified time"


def activity_for_shot(run_dir, shot=None, window=30.0, top=40):
    """Functions recorded as active in a run folder, nearest to the screenshot's time. Sources: sampler profiles,
    host stack dumps and hang dumps that name func_XXXXXXXX. No per-frame function log exists in the current builds."""
    if not os.path.isdir(run_dir):
        raise ValueError("run folder not found: " + run_dir)
    t_shot, how = (_record_time(shot) if shot and os.path.isfile(shot) else (None, ""))
    recs = []
    for pat in ACT_GLOBS:
        for p in glob.glob(os.path.join(run_dir, "**", pat), recursive=True):
            if any(r["file"] == p for r in recs):
                continue
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except OSError:
                continue
            funcs = collections.Counter(int(m.group(1), 16) for m in RX_FUNC_ANY.finditer(txt))
            if not funcs:
                continue
            t, th = _record_time(p)
            pct = {}
            for m in RX_PROF.finditer(txt):
                a = int(m.group(2), 16); pct[a] = max(pct.get(a, 0.0), float(m.group(1)))
            recs.append({"file": p, "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)), "time_from": th,
                         "dt_s": round(t - t_shot, 1) if t_shot else None, "functions": len(funcs),
                         "top": [{"func": f"func_{a:08X}", "hits": n, "pct": pct.get(a)} for a, n in
                                 sorted(funcs.items(), key=lambda kv: (-pct.get(kv[0], 0), -kv[1]))[:top]]})
    recs.sort(key=lambda r: abs(r["dt_s"]) if r["dt_s"] is not None else 0)
    near = [r for r in recs if r["dt_s"] is not None and abs(r["dt_s"]) <= window]
    return {"run_dir": run_dir, "shot": shot or "", "shot_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_shot)) if t_shot else "",
            "shot_time_from": how, "window_s": window, "records": len(recs), "near": near,
            "others": [r for r in recs if r not in near][:10],
            "note": ("These are functions named in sampler profiles / stack dumps of that run, nearest in time to the screenshot. "
                     "No build logs functions per frame, so this is 'active around that time', not 'drew this frame'. "
                     "See SCREENSHOT_TO_FUNCTIONS.md." if recs else
                     "This run folder has no record that names functions (no profile_*.txt, hoststack_*.txt, hang dump or "
                     "saud_func_hits.txt). See SCREENSHOT_TO_FUNCTIONS.md.")}


# --------------------------------------------------------------------------------------- live hits file (stub)
def read_hits(path, since=0):
    """Reads a per-function hits file (format in LIVE_MODE_DESIGN.md):  `<t_ms> func_XXXXXXXX <count>` per line,
    `#` comments. No current build writes it; this reader is ready for when one does. -> {addr: (count, last_t_ms)}"""
    out = {}
    if not path or not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split()
            if len(parts) < 2:
                continue
            m = RX_FUNC_ANY.search(parts[1])
            try:
                t = int(float(parts[0])); n = int(parts[2]) if len(parts) > 2 else 1
            except ValueError:
                continue
            if not m or t < since:
                continue
            a = int(m.group(1), 16); old = out.get(a, (0, 0))
            out[a] = (old[0] + n, max(old[1], t))
    return out


# ----------------------------------------------------------------------------------- per-function history sidecar
def history_path(gkey, c=None):
    c = c or cfg_paths()
    return os.path.join(c["cache"], gkey, "func_history.json")


def history_get(gkey, addr=None, c=None):
    h = rj(history_path(gkey, c), {}) or {}
    if addr is None:
        return h
    return h.get(_akey(addr), [])


def _akey(addr):
    a = int(str(addr).replace("func_", "0x"), 0) if not isinstance(addr, int) else addr
    return f"0x{a:08X}"


def history_add(gkey, addr, build, note="", before="", after="", status="fixed", who="", c=None):
    """One history entry: which build fixed (or changed) this function, with before/after picture paths. Backup first."""
    if not build:
        raise ValueError("give the build name (e.g. cl1k)")
    p = history_path(gkey, c); h = rj(p, {}) or {}
    e = {"build": str(build)[:80], "status": str(status)[:20], "note": str(note)[:500], "before": str(before)[:400],
         "after": str(after)[:400], "who": str(who)[:40], "ts": time.strftime("%Y-%m-%d %H:%M")}
    h.setdefault(_akey(addr), []).append(e)
    wj(p, h, backup=True)
    return h[_akey(addr)]


def history_set(gkey, addr, entries, c=None):
    """Replace the whole list of one function (the UI edit box). Backup first."""
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")
    p = history_path(gkey, c); h = rj(p, {}) or {}
    clean = []
    for e in entries:
        if not isinstance(e, dict) or not e.get("build"):
            raise ValueError("every entry needs a 'build'")
        clean.append({k: str(e.get(k, ""))[:500] for k in ("build", "status", "note", "before", "after", "who", "ts")})
    if clean:
        h[_akey(addr)] = clean
    else:
        h.pop(_akey(addr), None)
    wj(p, h, backup=True)
    return clean


# ------------------------------------------------------------------------------------------------------ detection
def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def known_hashes(games, c=None):
    c = c or cfg_paths()
    cf = os.path.join(c["cache"], "hashes.json"); cache = rj(cf, {}) or {}; out = {}; dirty = False
    for g in games:
        for kind in ("eboot_bin", "elf"):
            p = g.get(kind)
            if not p or not os.path.isfile(p):
                continue
            st = os.stat(p); k = f"{p}|{st.st_size}|{st.st_mtime}"
            if k not in cache:
                cache[k] = sha256(p); dirty = True
            out.setdefault(cache[k], []).append((g["key"], kind))
    if dirty:
        wj(cf, cache)
    return out


def sniff(b, name=""):
    n = os.path.basename(name).lower()
    if b[:4] == b"SCE\0":
        return "PS3 SELF/EBOOT.BIN (signed, usually encrypted)"
    if b[:4] == b"\x7fELF":
        mach = struct.unpack_from(">H", b, 18)[0] if len(b) > 20 else 0
        return "PS3 PPU ELF (decrypted EBOOT)" if mach == 21 else ("SPU ELF" if mach == 23 else f"ELF (machine {mach})")
    if b[:4] == b"\x00PSF":
        return "PARAM.SFO"
    if n.endswith(".functions.json"):
        return "function list (functions.json)"
    if n.startswith("ppu_recomp_") and n.endswith(".cpp"):
        return "converted source (ppu_recomp_*.cpp)"
    if n.endswith(".iso"):
        return "ISO image"
    if n.endswith(".pkg"):
        return "PKG"
    return "unknown"


def _game_of_root(games, ws):
    return next((x for x in games if os.path.abspath(x["root"]).lower() == os.path.abspath(ws).lower()), None)


def open_path(path, c=None, run_finder=True, popen=subprocess.run):
    """What is this file/folder? -> {kind, game (matched key or None), summary, ...}"""
    c = c or cfg_paths()
    path = os.path.abspath(path)
    games = discover(c)
    out = {"path": path, "kind": "", "game": None, "summary": ""}
    if not os.path.exists(path):
        raise ValueError("not found: " + path)
    if os.path.isdir(path):
        g0 = _game_of_root(games, path)
        if g0:
            out.update(kind="converter output folder", game=g0["key"], summary="known game: " + g0["label"])
            return out
        g = workspace_game(path, "opened", c=c)
        if g:
            out.update(kind="converter output folder (not added yet)", summary=f"{g['label']}: press 'Add game folder' to keep it",
                       candidate=g, coverage=_short(coverage(g, c, with_rows=False)))
            return out
        tid = param_sfo_title(path)
        for sub in ("", "PS3_GAME"):
            e = os.path.join(path, sub, "USRDIR", "EBOOT.BIN")
            if os.path.isfile(e):
                r = open_path(e, c, run_finder, popen)
                r.update(path=path, kind="PS3 game folder", title_id=tid or r.get("title_id"))
                if not r.get("game") and tid:
                    m = [x for x in games if x["title_id"] == tid]
                    if m:
                        r.update(game=m[0]["key"], summary=f"title id {tid} matches {m[0]['label']}")
                return r
        out.update(kind="folder", summary="no EBOOT.BIN, PARAM.SFO or converter output found in this folder")
        return out
    with open(path, "rb") as f:
        head = f.read(4096)
    kind = sniff(head, path); out["kind"] = kind
    if kind == "PARAM.SFO":
        with open(path, "rb") as f:
            sfo = parse_sfo(f.read())
        tid = sfo.get("TITLE_ID"); m = [x for x in games if x["title_id"] == tid]
        out.update(title_id=tid, title=sfo.get("TITLE"), game=m[0]["key"] if m else None,
                   summary=(f"matches {m[0]['label']}" if m else f"title {tid}: no converted output of it here yet"))
        return out
    if kind.startswith("PS3") or kind.startswith("ELF") or kind == "SPU ELF":
        h = sha256(path); kh = known_hashes(games, c)
        out["sha256"] = h
        if h in kh:
            key, which = kh[h][0]
            out.update(game=key, summary=f"same bytes as the original {which} of {get_game(key, games)['label']}")
            return out
        if kind.startswith("PS3 SELF"):
            out["summary"] = ("unknown SELF: it is encrypted, so its functions cannot be listed here. Convert the game with "
                              "SAUD PS3 AutoConverter (it decrypts it), then open the output folder.")
            return out
        if kind.startswith("PS3 PPU ELF") and run_finder:
            fj = find_functions(path, c, popen)
            n = len(load_original(fj)) if fj else 0
            out.update(functions_json=fj, original_count=n,
                       summary=(f"unknown game ELF: {n} functions found by ps3recomp find_functions.py; no converted output "
                                "of it here (all missing until it is converted)") if fj else "unknown ELF: find_functions.py did not produce a list")
            return out
        out["summary"] = "not a game executable that the hub can map"
        return out
    if kind.startswith("function list"):
        n = len(load_original(path))
        g = _game_of_root(games, os.path.dirname(os.path.dirname(path)))
        out.update(original_count=n, game=g["key"] if g else None, summary=f"{n} functions in this list")
        return out
    if kind.startswith("converted source"):
        r = scan_cpp(path)
        g = _game_of_root(games, os.path.dirname(os.path.dirname(os.path.dirname(path))))
        real = sum(1 for v in r["funcs"].values() if v[1] or v[2]); data = sum(1 for v in r["funcs"].values() if not (v[1] or v[2]) and v[3])
        out.update(game=g["key"] if g else None, converted_bodies=len(r["funcs"]), red_real=real, red_data=data,
                   summary=f"{len(r['funcs'])} converted functions in this file: {real} red-real, {data} data-only (harmless)")
        return out
    out["summary"] = "unknown file type (the hub reads EBOOT.BIN, EBOOT.elf, PARAM.SFO, functions.json, ppu_recomp_*.cpp or a folder)"
    return out


def find_functions(elf, c=None, popen=subprocess.run):
    """Run ps3recomp's own tools/find_functions.py on an ELF; output goes to hub_cache/uploads."""
    c = c or cfg_paths()
    ff = c["find_functions"]
    if not os.path.isfile(ff):
        return ""
    out = os.path.join(c["cache"], "uploads", slug(os.path.basename(elf)) + "_" + sha256(elf)[:10] + ".functions.json")
    if os.path.isfile(out):
        return out
    os.makedirs(os.path.dirname(out), exist_ok=True)
    popen([sys.executable.replace("pythonw.exe", "python.exe"), ff, elf, "--json", "-o", out], capture_output=True, text=True, timeout=900)
    return out if os.path.isfile(out) else ""


def save_upload(name, data, c=None):
    c = c or cfg_paths()
    d = os.path.join(c["cache"], "uploads"); os.makedirs(d, exist_ok=True)
    p = os.path.join(d, hashlib.sha256(data).hexdigest()[:10] + "_" + slug(os.path.basename(name) or "file"))
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(data)
    return p


def drop_guess_dirs(name, c=None, home=None, games=None):
    """[hub gap 5] A browser drop gives only the NAME of a dropped file/folder, never its folder. The hub then opens the
    real Windows picker (fcg_app.pick kind dropfile/dropdir) so the user confirms the real path with one click; this
    returns the folders that DIRECTLY contain an entry with that name (no deep search), best first, for the picker's
    start folder: Downloads, Desktop, Documents, the game scan folders, the folders of the hub's games."""
    if not name or os.path.basename(name) != name:
        return []
    home = home or os.path.expanduser("~")
    cand = [os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents")]
    try:
        import game_scanner as GS
        cand += [r[0] if isinstance(r, (list, tuple)) else r for r in ((c or {}).get("scan_roots") or GS.default_roots(home))]
    except Exception:
        pass
    for g in (games or []):
        for p in (g.get("source_path") or "", g.get("root") or ""):
            if p:
                cand += [os.path.dirname(p), p]
    out, seen = [], set()
    for d in cand:
        k = os.path.normcase(os.path.normpath(d)) if d else ""
        if not k or k in seen:
            continue
        seen.add(k)
        if os.path.exists(os.path.join(d, name)):
            out.append(os.path.normpath(d))
    return out


def open_dropped_folder(name, relpaths, sfo_b64="", c=None):
    """A folder dropped on the window: the browser gives names, not the real path. Match by title id / folder name."""
    c = c or cfg_paths()
    games = discover(c)
    rel = [r.replace("\\", "/").lower() for r in relpaths]
    tid = None
    if sfo_b64:
        try:
            tid = parse_sfo(base64.b64decode(sfo_b64)).get("TITLE_ID")
        except Exception:
            tid = None
    is_ws = any(r.endswith("out/eboot.functions.json") for r in rel)
    has_eboot = any(r.endswith("usrdir/eboot.bin") for r in rel)
    nm = (name or "").lower()
    cand = [g for g in games if (tid and g["title_id"] == tid) or g["title_id"].lower() == nm or os.path.basename(g["root"]).lower() == nm]
    out = {"path": name, "kind": "converter output folder" if is_ws else ("PS3 game folder" if has_eboot else "folder"),
           "title_id": tid, "files": len(rel), "game": cand[0]["key"] if cand else None}
    out["summary"] = (f"matches {cand[0]['label']}" + (f" (and {len(cand) - 1} more with the same id)" if len(cand) > 1 else "")) if cand else \
        ("not one of the known games. A dropped folder does not tell the window its real path: use 'Add game folder' "
         "(converter output) or 'Open folder' to pick it.")
    return out


# ---------------------------------------------------------------------------------------------------- tools index
def tools_index_path(c=None):
    c = c or cfg_paths()
    if c.get("tools_index") and os.path.isfile(c["tools_index"]):
        return c["tools_index"]
    cf = os.path.join(c["cache"], "tools_index_path.txt")
    if os.path.isfile(cf):
        with open(cf, encoding="utf-8") as fh:
            p = fh.read().strip()
        if os.path.isfile(p):
            return p
    found = []
    skip = {"build", "sandbox", "node_modules", ".git", "recompiled", "spu_dumps", "game", "__pycache__", "shots", "logs"}
    for dp, dn, fn in os.walk(c["codex"]):
        dn[:] = [d for d in dn if d.lower() not in skip and not d.lower().startswith(("build", "spu_", "rpcs3"))]
        if "TOOLS_INDEX.md" in fn:
            found.append(os.path.join(dp, "TOOLS_INDEX.md"))
    if not found:
        return ""
    p = max(found, key=os.path.getmtime)
    os.makedirs(c["cache"], exist_ok=True)
    with open(cf, "w", encoding="utf-8") as f:
        f.write(p)
    return p


def find_tool(words, c=None, limit=15):
    c = c or cfg_paths()
    p = tools_index_path(c)
    if not p:
        return {"index": "", "results": [], "error": "TOOLS_INDEX.md not found under " + c["codex"]}
    with open(p, encoding="utf-8", errors="replace") as fh:
        txt = fh.read()
    m = re.search(r"Paths are relative to `([^`]+)`", txt)
    base = m.group(1).rstrip("\\/") if m else os.path.dirname(p)
    ws = [w.lower() for w in re.split(r"\s+", (words or "").strip()) if w]
    section, res = "", []
    for ln in txt.splitlines():
        if ln.startswith("## "):
            section = ln[3:].strip(); continue
        if not ln.startswith("| `"):
            continue
        cols = [x.strip() for x in ln.strip().strip("|").split("|")]
        if len(cols) < 7:
            continue
        low = ln.lower()
        hits = sum(1 for w in ws if w in low)
        if not hits:
            continue
        rel = cols[0].strip("`")
        full = os.path.join(base, rel)
        score = hits * 10 + sum(3 for w in ws if w in rel.lower()) + sum(2 for w in ws if w in cols[1].lower())
        res.append({"score": score, "tool": rel, "path": full, "exists": os.path.exists(full), "purpose": cols[1],
                    "run": cols[2].strip("`"), "games": cols[4], "status": cols[6], "group": section})
    res.sort(key=lambda r: (-r["score"], r["tool"]))
    return {"index": p, "words": ws, "matches": len(res), "results": res[:limit]}


# ---------------------------------------------------------------------------------------------------- AutoConverter
def autoconverter_entry(c=None):
    c = c or cfg_paths()
    d = c["autoconverter_dir"]
    gui = os.path.join(d, "saud", "autoconv_gui.py")
    return {"dir": d, "gui": gui, "exists": os.path.isfile(gui), "launcher": os.path.join(d, "SAUD_PS3_AutoConverter.vbs"),
            "how": "the hub opens the same window (saud.autoconv_gui in SAUD_Universal_Recomp, what SAUD_PS3_AutoConverter.vbs "
                   "runs) through hub_autoconv_open.py, with the selected game already filled in. Nothing is converted "
                   "until Convert is pressed there."}


def autoconverter_game_path(game, c=None):
    """[hub gap 4] The path the AutoConverter wants for a game (its PS3 folder, ISO or PKG): the original source the
    AutoConverter recorded for that game (source_path), when it still exists; [generic] else an original registered
    with "Add PS3 game" for the same TITLE_ID. '' when the hub does not know one."""
    if not game:
        return ""
    p = game.get("source_path") or ""
    if p and os.path.exists(p):
        return p
    try:
        for o in load_registry(c)["originals"]:
            if o.get("title_id") == game.get("title_id") and o.get("source_path") and os.path.exists(o["source_path"]):
                return o["source_path"]
    except Exception:
        pass
    return ""


def launch_autoconverter(game=None, c=None, popen=subprocess.Popen):
    e = autoconverter_entry(c)
    if not e["exists"]:
        raise RuntimeError("AutoConverter not found at " + e["gui"])
    py = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Python", "Python312", "pythonw.exe")
    if not os.path.isfile(py):
        py = sys.executable.replace("python.exe", "pythonw.exe")
    gp = autoconverter_game_path(game, c)                    # [hub gap 4] pass the selected game to the window
    cmd = [py, os.path.join(HERE, "hub_autoconv_open.py"), e["dir"]] + ([gp] if gp else [])
    popen(cmd, cwd=e["dir"], env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if gp:
        tip = "the window opens with this game filled in: " + gp
    elif game:
        tip = ("no PS3 source folder/ISO/PKG is known for %s (source_path %s): pick it with Game folder... in the window"
               % (game.get("key", "?"), "missing on disk: " + game["source_path"] if game.get("source_path") else "empty"))
    else:
        tip = ""
    return {"ok": True, "launched": cmd, "cwd": e["dir"], "game_path": gp, "tip": tip}
