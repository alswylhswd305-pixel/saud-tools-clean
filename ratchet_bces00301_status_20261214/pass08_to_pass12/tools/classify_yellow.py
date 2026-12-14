# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Evidence-only classification of the Push 3 YELLOW functions (BCES00301), continuing Salem's 40.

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
Usage: python -B classify_yellow.py
"""
import bisect, collections, json, os, re, sys, time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SIDE = os.path.dirname(HERE)
FORGE = os.path.dirname(SIDE)
sys.path.insert(0, os.path.join(SIDE, "forge_staged"))
from forge import config                      # noqa: E402  (staged copy)
from forge.context import Context             # noqa: E402
from forge.rtti import Rtti                   # noqa: E402

SPLIT = os.path.join(FORGE, "side_split_20261213")
P3 = os.path.join(FORGE, "side_overnight_20261213", "push3", "funcmap_result_push3.json")
P3ATT = os.path.join(FORGE, "side_overnight_20261213", "push3", "push3_attempts.jsonl")
P4MAP = os.path.join(SIDE, "engine", "og", "BCES00301_c7ac8b", "funcmap_result_SIDE.json")
SALEM = os.path.join(SPLIT, "salem_out", "water_particle_yellow_analysis.json")
OUT = os.path.join(SIDE, "classify")

CATS = [  # (category, regex) - first match wins; checked on lower-case text
    ("water", r"water|caustic|underwater|splash|ripple|foam|buoy|\bswim|puddle|ocean"),
    ("reflection", r"reflect|refract|mirror|envmap|cubemap"),
    ("particle_fx", r"particle|emitter|fxv|\bfx\b|fxupdate|effect|spark|smoke|explosion|debris|decal|trail"),
    ("render_gpu", r"gcm|pushbuffer|shader|texture|render|\bdraw|vertex|rsx|framebuffer|bucketer|\bigg|resc|videoout|display"),
    ("audio", r"audio|sound|synth|mp3|\bwave\b|riff|voice|reverb|\bsfx|music|bcc|atrac|mixer|msaudio|scream|sceamem"),
    ("lua_script", r"tolua|\blua|lua_|script"),
    ("ui_anark", r"anark|\bhud\b|menu|font|\bui\b|widget"),
    ("jobs_spu", r"wwsjob|jobapi|joblist|commandlist|spurs|\bspu|\bjob"),
    ("memory", r"alloc|heap|\bpool|memory|malloc|mmapper|\bfree\b"),
    ("file_io", r"cellfs|fopen|\bfile|directory|savedata|\bfs\b|\.pak|\.dat|\bfios::"),
    ("compression", r"zlib|inflate|deflate|edgezlib|lzma|huffman"),
    ("input", r"cellpad|\bpad\b|keyboard|mouse"),
    ("thread_sync", r"lwmutex|mutex|\bcond\b|semaphore|ppu_thread|\bsync\b|event_queue|rwlock"),
    ("network", r"\bnet\b|socket|http|\bnp\b|sceNp".lower()),
    ("libc_runtime", r"printf|scanf|strto|locale|ctype|\(null\)|hjltzlv|atexit|errno|stdout|stderr|tls"),
    ("gameplay", r"enemy|boss|\bhero\b|player|weapon|mission|level|darkwater|slagwater|ratchet|clank|gadget|ship"),
    ("system", r"sysutil|sys_process|game_process|prx|\btime\b|system_time|callback"),
]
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


def _args():
    """--map PATH (side map to read proofs from), --attempts PATH (repeatable; first wins), --out DIR.
    Without arguments: pass-1 defaults (engine/og side map, latest engine/out/p4_attempts_*, classify/)."""
    a, out = sys.argv[1:], {"map": None, "attempts": [], "out": None}
    i = 0
    while i < len(a):
        if a[i] in ("--map", "--out") and i + 1 < len(a):
            out[a[i][2:]] = a[i + 1]; i += 2
        elif a[i] == "--attempts" and i + 1 < len(a):
            out["attempts"].append(a[i + 1]); i += 2
        else:
            sys.exit("unknown argument: " + a[i])
    return out


def main():
    global P4MAP, OUT
    t0 = time.time()
    A = _args()
    if A["map"]:
        P4MAP = os.path.abspath(A["map"])
    if A["out"]:
        OUT = os.path.abspath(A["out"])
    if os.path.exists(os.path.join(OUT, "yellow_classification.json")) and A["out"]:
        sys.exit("refuse: %s already has yellow_classification.json" % OUT)
    os.makedirs(OUT, exist_ok=True)
    cfg = config.load(os.path.join(SIDE, "forge_staged", "config_push3.toml"))
    cx = Context(cfg, log=lambda *a: None)
    rt = Rtti(cx.elf, cx.toc_values())
    callees, callers = cx.calls()
    rows = cx.fm.by_addr
    h1 = json.load(open(os.path.join(SPLIT, "split_salem_half1.json"), encoding="utf-8"))["functions"]
    h2 = json.load(open(os.path.join(SPLIT, "split_hermes_half2.json"), encoding="utf-8"))["functions"]
    half = {int(f["addr"], 16): (1, f["index"]) for f in h1}
    half.update({int(f["addr"], 16): (2, f["index"]) for f in h2})
    Y = sorted(half)
    assert len(Y) == 1872 and all(rows[a]["state"] == "yellow" for a in Y)
    # P4 state
    p4 = {}
    p4att = None
    if os.path.exists(P4MAP):
        d4 = json.load(open(P4MAP, encoding="utf-8"))
        p4 = {int(r["addr"], 16): r for r in d4["rows"]}
        del d4
        outd = os.path.join(SIDE, "engine", "out")
        atts = sorted(f for f in os.listdir(outd) if f.startswith("p4_attempts_")) if os.path.isdir(outd) else []
        p4att = os.path.join(outd, atts[-1]) if atts else None
    if A["attempts"]:
        p4att = [os.path.abspath(x) for x in A["attempts"]]
    fin3 = load_final(P3ATT)
    fin4 = {}
    for x in reversed(p4att if isinstance(p4att, list) else ([p4att] if p4att else [])):
        fin4.update(load_final(x))                  # first --attempts wins
    # Salem
    sal = json.load(open(SALEM, encoding="utf-8"))
    salem_cls = {}
    for cname, v in sal["classes"].items():
        for k, lst in v.items():
            if isinstance(lst, list):
                for a in lst:
                    salem_cls[int(a, 16)] = cname
    salem_proven = {0x006FE358: "_Putfld (per-conversion formatter of the printf engine)",
                    0x006FDC70: "_Printf (vfprintf format engine)", 0x006FD738: "printf(fmt, ...) to stdout"}
    salem_named = {0x006FE358: "_Putfld", 0x006FDC70: "_Printf", 0x006FD738: "printf"}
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
                category = "libc_runtime (printf chain on the water path)"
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
                    "proof_pass": (("whatif_" + p4[a]["whatif_run"]) if p4.get(a, {}).get("whatif_run") else 10 if p4.get(a, {}).get("side_p13") else 9 if p4.get(a, {}).get("side_p12") else 8 if p4.get(a, {}).get("side_p11") else 7 if p4.get(a, {}).get("side_p10") else 6 if p4.get(a, {}).get("side_p9") else 5 if p4.get(a, {}).get("side_p8") else 4 if p4.get(a, {}).get("side_p7") else 3 if p4.get(a, {}).get("side_p6") else 2 if p4.get(a, {}).get("side_p5") else 1 if p4.get(a, {}).get("side_p4") else "og_cascade") if proven else None,
                    "p4_evidence": p4.get(a, {}).get("evidence") if proven else None,
                    "salem_baseline": a in salem_cls, "salem_proven": a in salem_named,
                    "blocker": {"stage": blocker[0], "reason": blocker[1]} if blocker else None,
                    "evidence": ev[:30]})
        if proven and p4[a].get("eh_tier"):          # pass 8 (2026-12-14): proven only on the labelled EH tier (eh_reach3 model)
            res[-1]["eh_tier"] = True
            res[-1]["eh_tier_via"] = p4[a].get("eh_tier_via")
        if st4 == "interior_label":                  # pass 9 (2026-12-14, Saud's approval): proven NOT a function entry
            q = p4[a]
            res[-1].update(interior_label=True, interior_kind=q.get("interior_kind"), interior_host=q.get("interior_host"),
                           interior_host_eh_tier=bool(q.get("interior_host_eh_tier")),
                           blocker={"stage": "interior_label", "reason": "not a function entry: %s inside %s (pass-9 proof)" % (
                               q.get("interior_kind"), q.get("interior_host"))})
    # root blockers for every still-yellow function
    still = {int(x["addr"], 16) for x in res if not x["proven_ready_green"] and not x.get("interior_label")}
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
            if t in still or (rows.get(t, {}).get("state") == "yellow" and p4.get(t, {}).get("state") not in ("green", "interior_label")):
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
    meaning = {"category": "evidence category, not a proven identity",
               "direct_tiers": ["salem", "own_string", "rtti_vtable", "calls_import"],
               "proven_ready_green": "passes the exact-CFG GREEN proof on the P4 side map; needs Saud review before merge"}
    if any(x.get("interior_label") for x in res):
        meaning["interior_label"] = ("pass 9: proven NOT a function entry - code inside another function (kind: label / return_slot / "
                                     "fde_tail / fall_tail, host row given); left the yellow list with Saud's approval of 2026-12-14; "
                                     "never counted as proven green; count apart")
    if any(x.get("eh_tier") for x in res):
        meaning["eh_tier"] = ("proven only with the labelled EH tier (pass 8): the 4 libgcc unwinder install edges are treated as never "
                              "taken (eh_reach3 model, A1-A4 + R1-R3); count these APART from standard GREEN")
    json.dump({"created": time.strftime("%Y-%m-%d %H:%M:%S") + " Asia/Kuwait", "inputs": {"push3": P3, "p4_map": P4MAP, "p4_attempts": p4att,
               "salem": SALEM}, "meaning": meaning,
               "rtti": rt.summary(), "functions": res,
               "top_root_blockers": [{"addr": "0x%08X" % b, "dependents": n, "stage_reason": fin4.get("0x%08X" % b) or fin3.get("0x%08X" % b),
                                      "half": half.get(b, (None,))[0]} for b, n in impact.most_common(40)]},
              open(os.path.join(OUT, "yellow_classification.json"), "w", encoding="utf-8"), indent=1)
    print("written", len(res), "secs", round(time.time() - t0, 1))


if __name__ == "__main__":
    main()
