# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Verifier extension for the overnight NEW rules (tocveneer, jumptable, loopleaf, cfgcaller). saud_name_verify has no
checker for them, so this re-derives every claim in the name from the ELF bytes with its own reader (saud_name_verify.Elf,
a different reader from the one the finder used) and its own decoding, and runs a self-test that wrong names are caught.

  python overnight_verify_ext.py GAMEKEY       -> verify_reports\\ext_<game>_<time>.md / .json
"""
import json, os, random, re, sys, time, collections
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("SAUD_NAME_VERIFY_DIR") or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools")))
sys.path.insert(0, os.environ.get("SAUD_HUB_DIR") or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "saud_hub")))
import saud_name_verify as NV   # noqa: E402
import overnight_cfg as CFG     # noqa: E402

NEW_RULES = ("tocveneer", "jumptable", "loopleaf", "cfgcaller", "plainleaf")


def dec_veneer(ws):
    """independent decoder (field masks written separately from the finder's)."""
    if len(ws) < 6 or ws[0] != 0xF8410028:
        return None
    i, d = 1, 0
    if ws[i] >> 16 == 0x3C42:
        d += (ws[i] & 0xFFFF ^ 0x8000) - 0x8000 << 16; i += 1
    if ws[i] >> 16 == 0x3842:
        d += (ws[i] & 0xFFFF ^ 0x8000) - 0x8000; i += 1
    if i == 1 or len(ws) < i + 4:
        return None
    lis, lo, mt, bc = ws[i:i + 4]
    r = (lis >> 21) & 31
    if r not in (11, 12) or lis >> 26 != 15 or (lis >> 16) & 31 != 0:
        return None
    if mt != (0x7C0903A6 | r << 21) or bc != 0x4E800420:
        return None
    if lo >> 26 == 14 and (lo >> 21) & 31 == r and (lo >> 16) & 31 == r:
        t = ((lis & 0xFFFF) << 16) + ((lo & 0xFFFF ^ 0x8000) - 0x8000)
    elif lo >> 26 == 24 and (lo >> 21) & 31 == r and (lo >> 16) & 31 == r:
        t = ((lis & 0xFFFF) << 16) | (lo & 0xFFFF)
    else:
        return None
    return t & 0xFFFFFFFF, i + 4


def is_store_nonstack(w):
    op = w >> 26
    if op in (36, 37, 38, 39, 44, 45, 52, 53, 54, 55, 62):
        return ((w >> 16) & 31) != 1
    if op == 31 and ((w >> 1) & 0x3FF) in CFG.ST31:
        return ((w >> 16) & 31) != 1
    return False


class Ext:
    def __init__(self, el, rows, toc_of):
        self.el, self.toc_of = el, toc_of
        self.R = {int(r["addr"], 16): r for r in rows if r["state"] != "not_code"}
        self.starts = set(self.R)
        self.green = {a: r["name"] for a, r in self.R.items() if r["state"] == "green"}

    def r32(self, p):
        return self.el.u32(p)

    def check_with_end(self, a, name, rule, end):
        """check a candidate before its row is updated (end = the end it will get)."""
        r = self.R[a]
        old = r["end"]
        r.setdefault("end_original", old) if end != int(old, 16) else None
        r["end"] = f"0x{end:08X}"
        try:
            return self.check(a, name, rule)
        finally:
            r["end"] = old
            if r.get("end_original") == old:
                r.pop("end_original", None)

    def check(self, a, name, rule):
        ok, bad = [], []
        r = self.R[a]
        e = int(r["end"], 16)
        lim = int(r.get("end_original", r["end"]), 16)
        if rule == "tocveneer":
            n = (e - a) // 4
            ws = self.el.words(a, n) or []
            x = dec_veneer(ws)
            if not x:
                return "mismatch", ok, ["bytes are not a TOC-switch veneer"]
            t, k = x
            (ok if k == n else bad).append(f"body is exactly {k} words (row has {n})")
            m = re.match(r"^toc_veneer_to_([0-9A-F]{8})$", name)
            (ok if m and int(m.group(1), 16) == t else bad).append(f"target in bytes 0x{t:08X}, name says {m.group(1) if m else '?'}")
            (ok if t in self.starts else bad).append(f"target 0x{t:08X} is a map function start")
            return ("verified" if not bad else "mismatch"), ok, bad
        res = CFG.analyse(a, self.r32, lim, self.toc_of(a))
        if "error" in res:
            return "mismatch", ok, ["re-analysis with the second ELF reader failed: " + res["error"]]
        ok.append(f"second-reader analysis: {res['words']} reachable words, every path keeps LR/stack discipline")
        if res["end"] != e:
            bad.append(f"row end 0x{e:08X} != reachable end 0x{res['end']:08X}")
        ws = [self.r32(p) for p in range(a, res["end"], 4)]
        tw = set()
        for j in res["jts"]:
            tw |= set(j["table_words"])
        st = sum(1 for k, w in enumerate(ws) if (a + 4 * k) not in tw and is_store_nonstack(w))
        out, cases, be = res["out"], res["cases"], res["backedges"]
        if rule == "plainleaf":
            m = re.match(r"^leaf_w(\d+)_st(\d+)_([0-9A-F]{8})$", name)
            if not m:
                return "mismatch", ok, ["name format"]
            (ok if not out else bad).append(f"{len(out)} calls/jumps out (leaf needs 0)")
            (ok if be == 0 and cases == 0 else bad).append(f"straight leaf: {be} back edges, {cases} table cases")
            (ok if int(m.group(1)) == res["words"] else bad).append(f"{res['words']} reachable words, name says {m.group(1)}")
            (ok if int(m.group(2)) == st else bad).append(f"{st} memory stores, name says {m.group(2)}")
            (ok if int(m.group(3), 16) == a else bad).append("address in name")
            return ("verified" if not bad else "mismatch"), ok, bad
        if rule in ("loopleaf", "jumptable") and name.startswith(("loopleaf_", "jtleaf_")):
            m = re.match(r"^(loopleaf|jtleaf)(?:_c(\d+))?_b(\d+)_st(\d+)_([0-9A-F]{8})$", name)
            if not m:
                return "mismatch", ok, ["name format"]
            (ok if not out else bad).append(f"{len(out)} calls/jumps out (leaf needs 0)")
            (ok if int(m.group(5), 16) == a else bad).append("address in name")
            (ok if int(m.group(3)) == be else bad).append(f"{be} back edges, name says {m.group(3)}")
            (ok if int(m.group(4)) == st else bad).append(f"{st} memory stores, name says {m.group(4)}")
            if m.group(1) == "jtleaf":
                (ok if rule == "jumptable" and int(m.group(2) or -1) == cases and cases > 0 else bad).append(f"{cases} jump-table cases, name says {m.group(2)}")
            else:
                (ok if rule == "loopleaf" and cases == 0 and be > 0 else bad).append(f"loop leaf: {be} back edges, {cases} table cases")
            return ("verified" if not bad else "mismatch"), ok, bad
        mn = re.match(r"^(cfg|jt)_calls(\d+)_first_([0-9A-F]{8})(?:_c(\d+))?_([0-9A-F]{8})$", name)
        if mn:
            pre, n_, f_, c_, ad = mn.groups()
            (ok if int(ad, 16) == a else bad).append("address in name")
            if pre == "jt":
                (ok if rule == "jumptable" and c_ and int(c_) == cases and cases > 0 else bad).append(f"{cases} jump-table cases, name says {c_}")
            else:
                (ok if rule == "cfgcaller" and cases == 0 and c_ is None else bad).append(f"no jump table ({cases} cases)")
            (ok if len(out) == int(n_) and out else bad).append(f"{len(out)} distinct callees, name says {n_}")
            (ok if out and out[0] == int(f_, 16) else bad).append(f"lowest callee in bytes 0x{out[0] if out else 0:08X}, name says 0x{f_}")
            ng = [t for t in out if t not in self.green]
            (ok if not ng else bad).append(f"{len(ng)} callee(s) not green")
            return ("verified" if not bad else "mismatch"), ok, bad
        m = re.match(r"^(cfg|jt)_(wrapper|caller)_of_(.+?)(?:_c(\d+))?_([0-9A-F]{8})$", name)
        if not m:
            return "mismatch", ok, ["name format"]
        pre, kind, core, c_, ad = m.groups()
        (ok if int(ad, 16) == a else bad).append("address in name")
        if pre == "jt":
            (ok if rule == "jumptable" and c_ and int(c_) == cases and cases > 0 else bad).append(f"{cases} jump-table cases, name says {c_}")
        else:
            (ok if rule == "cfgcaller" and cases == 0 and c_ is None else bad).append(f"no jump table ({cases} cases)")
        trunc = len(f"{pre}_{kind}_of_{core}") >= 90
        plus = None
        if kind == "caller":
            mm = re.match(r"^(.*)_plus_(\d+)$", core)
            if mm:
                core, plus = mm.group(1), int(mm.group(2))
        if kind == "wrapper":
            (ok if len(out) == 1 else bad).append(f"{len(out)} distinct callees, wrapper needs 1")
        elif plus is not None:
            (ok if len(out) == plus + 1 else bad).append(f"{len(out)} distinct callees, name says {plus + 1}")
        else:
            (ok if len(out) >= 2 and trunc else bad).append(f"{len(out)} callees (count cut by length limit)")
        if out:
            gn = self.green.get(out[0], "")
            good = bool(gn) and (core == gn or (trunc and (gn.startswith(core) or core.startswith(gn))))
            (ok if good else bad).append(f"lowest callee 0x{out[0]:08X} is '{gn}'")
            ng = [t for t in out if t not in self.green]
            (ok if not ng else bad).append(f"{len(ng)} callee(s) not green")
        return ("verified" if not bad else "mismatch"), ok, bad


def mutate(name, rng):
    for pat in (r"_w(\d+)_", r"_b(\d+)_", r"_st(\d+)_", r"_c(\d+)_", r"_plus_(\d+)", r"_calls(\d+)_", r"_first_([0-9A-F]{8})_", r"_to_([0-9A-F]{8})$"):
        m = re.search(pat, name)
        if m:
            g = m.group(1)
            if "0-9A-F" in pat:
                v = f"{(int(g, 16) + 4 * rng.randint(1, 9)) & 0xFFFFFFFF:08X}"
            else:
                v = str(int(g) + rng.randint(1, 3))
            return name[:m.start(1)] + v + name[m.end(1):]
    m = re.search(r"_of_([A-Za-z])", name)
    if m:
        return name[:m.start(1)] + ("Q" if m.group(1) != "Q" else "Z") + name[m.end(1):]
    return None


def main():
    key = sys.argv[1]
    t0 = time.time()
    side = os.path.join(HERE, key, "funcmap_result_SIDE.json")
    d = json.load(open(side, encoding="utf-8"))
    el = NV.Elf(os.path.expandvars(d["summary"]["inputs"]["consumed_elf"]))
    import overnight_green as O
    g = O.H.resolve_game(key)
    tocs = {}
    try:
        for r in json.load(open(g["functions_json"])):
            tocs[int(str(r["start"]), 0)] = int(str(r["toc"]), 0)
    except Exception:
        pass
    mt = None
    try:
        mt = int(str(json.load(open(os.path.join(os.path.dirname(g["functions_json"]), "EBOOT.loader.json"))).get("module_toc")), 0)
    except Exception:
        pass
    ks = sorted(tocs)
    import bisect

    def toc_of(a):
        i = bisect.bisect_right(ks, a) - 1
        return tocs[ks[i]] if i >= 0 else mt
    X = Ext(el, d["rows"], toc_of)
    res, cnt = [], collections.Counter()
    for r in d["rows"]:
        if r["state"] == "green" and r.get("rule") in NEW_RULES:
            a = int(r["addr"], 16)
            s, ok, bad = X.check(a, r["name"], r["rule"])
            cnt[(r["rule"], s)] += 1
            res.append({"addr": r["addr"], "rule": r["rule"], "name": r["name"], "status": s, "ok": ok, "bad": bad})
    rng = random.Random(7)
    pool = [x for x in res if x["status"] == "verified"]
    rng.shuffle(pool)
    tried = caught = 0
    missed = []
    for x in pool[:300]:
        mname = mutate(x["name"], rng)
        if not mname or mname == x["name"]:
            continue
        tried += 1
        s, _, _ = X.check(int(x["addr"], 16), mname, x["rule"])
        if s != "verified":
            caught += 1
        else:
            missed.append(mname)
    out = {"tool": "overnight_verify_ext", "game": key, "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "secs": round(time.time() - t0, 1),
           "counts": {f"{k[0]}:{k[1]}": v for k, v in cnt.items()}, "selftest": {"tried": tried, "caught": caught, "missed": missed[:10]},
           "mismatches": [x for x in res if x["status"] != "verified"][:200]}
    od = os.path.join(HERE, "verify_reports"); os.makedirs(od, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M")
    json.dump(dict(out, rows=res), open(os.path.join(od, f"ext_{key}_{stamp}.json"), "w", encoding="utf-8"), indent=1)
    md = [f"# Overnight verifier extension - {key} ({out['ts']} Asia/Kuwait)", "", "| rule | status | rows |", "|---|---|---|"]
    md += [f"| {k[0]} | {k[1]} | {v} |" for k, v in sorted(cnt.items())]
    md += ["", f"Self-test: {caught} of {tried} deliberately wrong names caught."]
    open(os.path.join(od, f"ext_{key}_{stamp}.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")
    print(json.dumps({k: out[k] for k in ("game", "counts", "selftest", "secs")}))


if __name__ == "__main__":
    main()
