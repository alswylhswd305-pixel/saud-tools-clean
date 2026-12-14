# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# UNIVERSAL TEMPLATE VERSION of tools\classify_yellow.py: only paths, keyword regexes (CATS) and seed labels were moved
# to --config <game_config.toml>; the classification logic is unchanged (rtti is imported from core/).
# --check = read-only dry run (handled by game_config.load_from_cli): validates the config, the forge package, the input files and the
# planned output folder without importing the forge package or writing anything.
"""Evidence-only classification of the YELLOW functions of one PS3 game (any title: everything comes from its game_config.toml).

Read-only inputs: push3 map, the P4 side map (engine/og/...SIDE.json), the P4 attempts log, the split halves,
Salem's water_particle_yellow_analysis.json, the decrypted side EBOOT copy (via the staged forge Context + RTTI).
Writes only into <side folder>/classify/.

Levels (never mixed):
  proven      = passes the exact-CFG GREEN proof on the P4 side map (ready for GREEN, needs Saud's review)
  direct      = category from the function's OWN evidence: its strings, its RTTI class, an import it calls
                directly (through veneers), or Salem's written analysis
  inferred    = category from one-hop neighbours (callee/caller strings or imports) or a source-file bracket
  none        = no concrete evidence found (stays unclassified)
"category" is an EVIDENCE category (what the cited evidence is about), not a proven identity / name.
Direct tiers, first non-empty wins: Salem's analysis > own strings > RTTI class > imports called
(so a function that only locks a mutex is 'thread_sync' only when it has no strings and no class).
Usage: python -B classify_yellow.py --config games/<TITLE_ID>/game_config.toml [--check]
"""
import bisect, collections, json, os, re, sys, time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC                      # noqa: E402  (portable template: paths, keywords, seed labels come from --config)
CFG, ARGS = GC.load_from_cli("SAUD yellow-function evidence classifier (config-driven, read-only inputs).", "classify")
sys.path.insert(0, CFG.classify.forge_staged)
sys.path.insert(0, GC.CORE_DIR)
from forge import config                      # noqa: E402  (staged forge package of this game)
from forge.context import Context             # noqa: E402
from rtti import Rtti                         # noqa: E402  (core/rtti.py, byte-identical to forge/rtti.py)

P3 = CFG.funcmaps.push3_map
P3ATT = CFG.funcmaps.push3_attempts
P4MAP = CFG.side_map("p4")      # <p4 data_dir>/<key>/funcmap_result_SIDE.json
SALEM = CFG.classify.salem_analysis
OUT = CFG.classify.out_dir

CATS = CFG.keywords   # [(category, regex)] from [classification.keywords]; first match wins (order = priority)
CRE = [(c, re.compile(p)) for c, p in CATS]
GENERIC_FANIN = 40   # a callee with >= this many callers is a generic helper; its strings do not classify a caller
IMPORT_CAT = [("cellGcm", "render_gpu"), ("cellResc", "render_gpu"), ("cellVideoOut", "render_gpu"), ("cellAudio", "audio"),
              ("cellMSAudio", "audio"), ("cellFs", "file_io"), ("cellSaveData", "file_io"), ("cellPad", "input"),
              ("cellKb", "input"), ("cellMouse", "input"), ("sys_lwmutex", "thread_sync"), ("sys_mutex", "thread_sync"),
              ("sys_cond", "thread_sync"), ("sys_lwcond", "thread_sync"), ("sys_ppu_thread", "thread_sync"),
              ("sys_semaphore", "thread_sync"), ("sys_event", "thread_sync"), ("cellSync", "jobs_spu"),
              ("cellSpurs", "jobs_spu"), ("sys_spu", "jobs_spu"), ("sys_mmapper", "memory"), ("sys_memory", "memory"),
              ("cellSysutil", "system"), ("sys_process", "system"), ("sys_game", "system"), ("sys_prx", "system"),
              ("sys_time", "system"), ("sys_initialize_tls", "libc_runtime"), ("_sys_", "libc_runtime"),
              ("cellNet", "network"), ("sys_net", "network"), ("sceNp", "network"), ("cellSail", "video"),
              ("cellFont", "ui_anark"), ("cellL10n", "text"), ("cellSysmodule", "system")]


def cat_of_text(t):
    t = t.lower()
    for c, rx in CRE:
        if rx.search(t):
            return c
    return None


def cat_of_import(n):
    for p, c in IMPORT_CAT:
        if n.startswith(p):
            return c
    return None


def load_final(path):
    fin = {}
    if not os.path.exists(path):
        return fin
    for l in open(path, encoding="utf-8"):
        x = json.loads(l)
        if x.get("pass_") == "final_state":
            fin[x["addr"]] = (x["stage"], x["reason"])
    return fin


def main():
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    cfg = config.load(CFG.classify.forge_config)
    cx = Context(cfg, log=lambda *a: None)
    rt = Rtti(cx.elf, cx.toc_values())
    callees, callers = cx.calls()
    rows = cx.fm.by_addr
    h1 = json.load(open(CFG.classify.split_half1, encoding="utf-8"))["functions"]
    h2 = json.load(open(CFG.classify.split_half2, encoding="utf-8"))["functions"]
    half = {int(f["addr"], 16): (1, f["index"]) for f in h1}
    half.update({int(f["addr"], 16): (2, f["index"]) for f in h2})
    Y = sorted(half)
    assert (not CFG.classify.expected_yellow_count or len(Y) == CFG.classify.expected_yellow_count) and all(rows[a]["state"] == "yellow" for a in Y)
    # P4 state
    p4 = {}
    p4att = None
    if os.path.exists(P4MAP):
        d4 = json.load(open(P4MAP, encoding="utf-8"))
        p4 = {int(r["addr"], 16): r for r in d4["rows"]}
        del d4
        outd = CFG.p4.out_dir
        atts = sorted(f for f in os.listdir(outd) if f.startswith("p4_attempts_")) if os.path.isdir(outd) else []
        p4att = os.path.join(outd, atts[-1]) if atts else None
    fin3 = load_final(P3ATT)
    fin4 = load_final(p4att) if p4att else {}
    # Salem
    sal = json.load(open(SALEM, encoding="utf-8"))
    salem_cls = {}
    for cname, v in sal["classes"].items():
        for k, lst in v.items():
            if isinstance(lst, list):
                for a in lst:
                    salem_cls[int(a, 16)] = cname
    salem_proven = {a: (s.detail or s.name) for a, s in CFG.seeds.items()}   # [[classification.seed_labels]]
    salem_named = {a: s.name for a, s in CFG.seeds.items()}
    # semantic names of green / import functions, veneer resolution
    imports = {a: r["name"] for a, r in rows.items() if r["state"] == "green" and r["rule"] == "import"}

    def resolve(a, depth=0):
        """follow toc veneers / one-callee thunks to an import (max 4 hops)."""
        if a in imports:
            return a
        if depth >= 4:
            return None
        r = rows.get(a)
        if not r:
            return None
        m = re.match(r"toc_veneer_to_([0-9A-F]{8})$", r.get("name") or "")
        if m:
            return resolve(int(m.group(1), 16), depth + 1)
        cs = callees.get(a, [])
        if len(cs) == 1 and int(r["size"]) <= 32:
            return resolve(cs[0], depth + 1)
        return None

    def strs(a):
        return [s for s in (rows.get(a, {}).get("strings") or []) if isinstance(s, str)]

    # source-file bracket: every row with a source-path string
    srcpath = {}
    for a, r in rows.items():
        for s in strs(a):
            if re.search(r"\.(cpp|c|h|hpp)\b", s) and ("/" in s or "\\" in s):
                srcpath[a] = re.split(r"[:\s]", s.replace("x:/", "x/"))[0]
    sp_keys = sorted(srcpath)
    res = []
    for a in Y:
        r = rows[a]
        hf, idx = half[a]
        ev, inferred = [], []
        t_str, t_imp, cpp_cls = [], [], None      # evidence tiers: own strings > RTTI class > imports
        own = strs(a)
        for s in own:
            c = cat_of_text(s)
            ev.append({"kind": "own_string", "text": s[:120], "category": c})
            if c:
                t_str.append(c)
        rc = rt.classes_of(a)
        if rc:
            cpp_cls = rc["defining_class"] or rc["listed_in"][0]["class"]
            c = cat_of_text(cpp_cls)
            ev.append({"kind": "rtti_vtable", "class": cpp_cls, "why": rc["why"], "slots": rc["listed_in"][:4], "category": c})
        for t in callees.get(a, []):
            im = resolve(t)
            if im is not None:
                c = cat_of_import(imports[im])
                ev.append({"kind": "calls_import", "callee": "0x%08X" % t, "import": imports[im], "category": c})
                if c:
                    t_imp.append(c)
        if a in salem_cls:
            ev.append({"kind": "salem_analysis", "class": salem_cls[a]})
        if a in salem_named:
            ev.append({"kind": "salem_identity", "name": salem_named[a], "detail": salem_proven[a]})
        # one hop
        for t in callees.get(a, []):
            generic = len(callers.get(t, [])) >= GENERIC_FANIN
            for s in strs(t):
                c = cat_of_text(s)
                if c and generic:   # e.g. the lwmutex lock wrapper (158 callers): says nothing about the caller
                    ev.append({"kind": "callee_string_generic_helper", "callee": "0x%08X" % t,
                               "fan_in": len(callers.get(t, [])), "text": s[:100], "category": None})
                elif c:
                    inferred.append(c)
                    ev.append({"kind": "callee_string", "callee": "0x%08X" % t, "text": s[:100], "category": c})
        for t in callers.get(a, []):
            for s in strs(t):
                c = cat_of_text(s)
                if c:
                    inferred.append(c)
                    ev.append({"kind": "caller_string", "caller": "0x%08X" % t, "text": s[:100], "category": c})
        i = bisect.bisect_left(sp_keys, a)
        if 0 < i < len(sp_keys) and srcpath[sp_keys[i - 1]] == srcpath[sp_keys[i]]:
            p = srcpath[sp_keys[i]]
            c = cat_of_text(p)
            ev.append({"kind": "source_file_bracket", "file": p, "before": "0x%08X" % sp_keys[i - 1], "after": "0x%08X" % sp_keys[i], "category": c})
            if c:
                inferred.append(c)
        # salem category mapping
        sal_map = {"water_path_true": "water", "lua_binding_helpers_on_platform_set_water": "lua_script",
                   "render_fx_relevant": "render_gpu", "name_only_false_positive": "gameplay_or_audio_name_only",
                   "keyword_false_positive_audio_io": "audio_or_io", "second_level_yellow_under_water_fx": "water_fx_dependency"}
        category, level, source = None, "none", None
        if a in salem_cls:
            category, level, source = sal_map[salem_cls[a]], "direct", "salem"
            if a in salem_named:
                category = CFG.seeds[a].category or category
        elif t_str:
            category, level, source = collections.Counter(t_str).most_common(1)[0][0], "direct", "own_string"
        elif cpp_cls:
            c = cat_of_text(cpp_cls)
            category = ("%s (cpp_class:%s)" % (c, cpp_cls)) if c else "cpp_class:%s" % cpp_cls
            level, source = "direct", "rtti_vtable"
        elif t_imp:
            category, level, source = collections.Counter(t_imp).most_common(1)[0][0], "direct", "calls_import"
        elif inferred:
            category, level, source = collections.Counter(inferred).most_common(1)[0][0], "inferred", "one-hop / bracket"
        st4 = p4.get(a, {}).get("state")
        proven = st4 == "green"
        blocker = None if proven else fin4.get("0x%08X" % a) or fin3.get("0x%08X" % a)
        res.append({"addr": "0x%08X" % a, "half": hf, "index": idx, "size": int(r["size"]), "category": category,
                    "level": level, "category_source": source, "proven_ready_green": proven,
                    "p4_rule": p4.get(a, {}).get("rule") if proven else None,
                    "p4_evidence": p4.get(a, {}).get("evidence") if proven else None,
                    "salem_baseline": a in salem_cls, "salem_proven": a in salem_named,
                    "blocker": {"stage": blocker[0], "reason": blocker[1]} if blocker else None,
                    "evidence": ev[:30]})
    # root blockers for every still-yellow function
    still = {int(x["addr"], 16) for x in res if not x["proven_ready_green"]}
    nondep = {a for a in still if (fin4.get("0x%08X" % a) or fin3.get("0x%08X" % a) or ("?", ""))[0] != "dependency"}
    memo = {}

    def roots(a, stack=()):
        if a in memo:
            return memo[a]
        if a in nondep:
            memo[a] = {a}
            return memo[a]
        if a in stack:
            return set()
        s = set()
        for t in callees.get(a, []):
            if t in still or (rows.get(t, {}).get("state") == "yellow" and p4.get(t, {}).get("state") != "green"):
                s |= roots(t, stack + (a,))
        memo[a] = s
        return s
    impact = collections.Counter()
    for x in res:
        a = int(x["addr"], 16)
        if a in still:
            rs = roots(a)
            x["root_blockers"] = ["0x%08X" % b for b in sorted(rs)][:12]
            for b in rs:
                impact[b] += 1
    json.dump({"created": time.strftime("%Y-%m-%d %H:%M:%S") + " Asia/Kuwait", "inputs": {"push3": P3, "p4_map": P4MAP, "p4_attempts": p4att,
               "salem": SALEM}, "meaning": {"category": "evidence category, not a proven identity",
               "direct_tiers": ["salem", "own_string", "rtti_vtable", "calls_import"],
               "proven_ready_green": "passes the exact-CFG GREEN proof on the P4 side map; needs Saud review before merge"},
               "rtti": rt.summary(), "functions": res,
               "top_root_blockers": [{"addr": "0x%08X" % b, "dependents": n, "stage_reason": fin4.get("0x%08X" % b) or fin3.get("0x%08X" % b),
                                      "half": half.get(b, (None,))[0]} for b, n in impact.most_common(40)]},
              open(os.path.join(OUT, "yellow_classification.json"), "w", encoding="utf-8"), indent=1)
    print("written", len(res), "secs", round(time.time() - t0, 1))


if __name__ == "__main__":
    main()
