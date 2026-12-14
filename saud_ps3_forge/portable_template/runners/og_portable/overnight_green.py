# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# PORTABLE COPY (2026-12-13) of engine\og\overnight_green.py. Only the hard-coded Ratchet path constants were replaced by values read from
# game_config.toml via og_paths.py ([hub_tools]); every proof / verification line below is byte-identical to the original.
# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Overnight evidence-only green pipeline (SIDE COPIES ONLY; originals are only read and hashed).

  python overnight_green.py GAMEKEY METHOD      METHOD = wrap | nid | libsig
Reads/writes  overnight_green_20261210/<GAMEKEY>/funcmap_result_SIDE.json   (the side map)
Appends       overnight_green_20261210/<GAMEKEY>/evidence_log.jsonl / .csv    (one line per new green)
Never uses AI/Basalt names. Every green is re-checked by the hub's own verify_identity (where the rule exists there) and by
saud_name_verify.verify_name == verified, plus a start-address check (direct b/bl or OPD reference; any unreachable tail
must be pure nop/zero padding).
"""
import collections, csv, hashlib, json, os, shutil, struct, sys, time
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import og_paths as _OGP   # portable: per-game paths come from game_config.toml [hub_tools] (--config / SAUD_GAME_CONFIG)
HUB = _OGP.hub_dir()
VERIFY_DIR = _OGP.name_verify_dir()
for p in (HUB, VERIFY_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)
def _DATA():
    """universal template: side map + logs live in og_paths.data_root() (default = this folder, as in the original)"""
    return _OGP.data_root()


import hub_funcmap as H      # noqa: E402  read-only use of the hub rule code
import saud_name_verify as NV  # noqa: E402

PAD = (0x60000000, 0x00000000)


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()


class Ctx:
    def __init__(self, key):
        self.key = key
        self.dir = os.path.join(_DATA(), key)
        self.side = os.path.join(self.dir, "funcmap_result_SIDE.json")
        self.g = H.resolve_game(key)
        self.d = json.load(open(self.side, encoding="utf-8"))
        summ = self.d["summary"]
        self.rows = [r for r in self.d["rows"] if r["state"] != "not_code"]
        self.R = {int(r["addr"], 16): r for r in self.rows}
        self.A = sorted(self.R)
        self.starts = set(self.A)
        self.el = H.Elf(os.path.expandvars(summ["inputs"]["consumed_elf"]))
        self.vel = NV.Elf(os.path.expandvars(summ["inputs"]["consumed_elf"]))
        self.slots = self.vel.import_slots()
        self.sysn = NV.load_sys(HUB)
        tocs = {}
        try:
            for r in json.load(open(self.g["functions_json"])):
                try:
                    tocs[int(str(r["start"]), 0)] = int(str(r["toc"]), 0)
                except Exception:
                    pass
        except Exception:
            pass
        mtoc = None
        try:
            ld = json.load(open(os.path.join(os.path.dirname(self.g["functions_json"]), "EBOOT.loader.json")))
            mtoc = int(str(ld.get("module_toc")), 0)
        except Exception:
            pass
        self.inp = {"consumed": self.el, "tocs": tocs, "module_toc": mtoc, "rules": H.ALL_RULES, "nids": {}, "stubs": {},
                    "sys": self.sysn, "roles": {}, "user": {}}
        self.W = {}
        for a in self.A:
            e = int(self.R[a]["end"], 16)
            self.W[a] = (self.el.words(a, (e - a) // 4) or []) if e > a else []
        self.ident = {a: {"name": self.R[a]["name"], "rule": self.R[a]["rule"]} for a in self.A if self.R[a]["state"] == "green"}
        self.green = set(self.ident)
        self.grow = {a: dict(self.R[a]) for a in self.green}
        NV.GREEN_NAMES.clear(); NV.GREEN_NAMES.update(r["name"] for r in self.grow.values())
        NV.IMPORT_NAMES.clear(); NV.IMPORT_NAMES.update(r["name"] for r in self.grow.values() if r["rule"] == "import")
        # greens that the name verifier rejects (mismatch) are never used as evidence for new greens (in memory only;
        # their state in the side map is left exactly as the hub wrote it)
        self.untrusted = {}
        while True:
            bad = {}
            for a in sorted(self.green):
                ws = self.W[a]
                f = NV.Fn(a, ws) if ws else None
                if f is None:
                    continue
                v = NV.verify_name(self.R[a]["name"], self.R[a]["rule"], self.R[a], f, self.grow, self.vel, self.slots, self.sysn)
                if v.status() == "mismatch":
                    bad[a] = "; ".join(v.bad)[:200]
            if not bad:
                break
            for a in bad:
                self.untrusted[a] = bad[a]
                self.green.discard(a); self.ident.pop(a, None); self.grow.pop(a, None)
        self._start_refs(set(tocs.values()) | ({mtoc} if mtoc else set()))
        self.new = {}

    def _start_refs(self, tocset):
        brefs, opd, pairs = collections.Counter(), collections.Counter(), []
        for (v, fs, ms, off, fl) in self.vel.segs:
            n = fs // 4
            wsx = struct.unpack(">%dI" % n, self.vel.b[off:off + 4 * n])
            if fl & 1:
                for j, w in enumerate(wsx):
                    if NV.op(w) == 18:
                        br = NV.branch(w, v + 4 * j)
                        if br and br[1] is not None:
                            brefs[br[1]] += 1
            else:
                for j in range(0, n - 1):
                    if wsx[j] in self.starts:
                        pairs.append((wsx[j], wsx[j + 1]))
        if not tocset and pairs:
            tocset = {collections.Counter(t for _, t in pairs).most_common(1)[0][0]}
        for f0, t in pairs:
            if t in tocset:
                opd[f0] += 1
        self.brefs, self.opd, self.tocset = brefs, opd, tocset

    def start_check(self, a, f):
        if f is None:
            return False, "no readable bytes"
        tail = ""
        if f.dead_tail:
            dead = self.W[a][f.n:]
            if not all(w in PAD for w in dead):
                return False, f"dead tail: only {f.n} of {f.n + f.dead_tail} words reachable from the start (not padding)"
            tail = f"; {f.dead_tail} trailing padding word(s) (nop/zero) after the exit"
        b, o = self.brefs.get(a, 0), self.opd.get(a, 0)
        if b + o == 0:
            return False, "no direct b/bl and no OPD descriptor points at this start"
        return True, f"start ok: {b} direct b/bl refs, {o} OPD refs{tail}"

    def counts(self):
        c = collections.Counter(r["state"] for r in self.rows)
        return {"green": c["green"], "yellow": c["yellow"], "red": c["red"], "total": len(self.rows)}

    def accept(self, a, name, rule, job, ev, method, verify_txt, start_txt, extra=None):
        r = self.R[a]
        r.update(state="green", name=name, rule=rule, job=job, evidence=ev,
                 why=f"JT SIDE GREEN 2026-12-11 ({method}): {rule} + verified ({verify_txt[:200]}); {start_txt}",
                 side_overnight=True, side_method=method, side_ts=now())
        self.ident[a] = {"name": name, "rule": rule}; self.green.add(a)
        self.grow[a] = dict(r); NV.GREEN_NAMES.add(name)
        if rule == "import":
            NV.IMPORT_NAMES.add(name)
        self.new[a] = dict({"addr": f"0x{a:08X}", "method": method, "rule": rule, "name": name, "job": job, "evidence": ev,
                            "verify": verify_txt, "start_check": start_txt, "ts": now()}, **(extra or {}))

    def save(self, method):
        c = self.counts()
        s = self.d["summary"]
        gb = collections.Counter(r["rule"] for r in self.rows if r["state"] == "green")
        s.update(green=c["green"], yellow=c["yellow"], red=c["red"], green_by_rule=dict(gb),
                 green_pct=round(100.0 * c["green"] / max(1, c["total"]), 2),
                 side_note=f"JT SIDE MAP 2026-12-11 (side copy, not the hub map). last method: {method} at {now()}")
        tmp = self.side + ".tmp"
        json.dump(self.d, open(tmp, "w", encoding="utf-8"))
        os.replace(tmp, self.side)
        lj = os.path.join(self.dir, "evidence_log.jsonl")
        lc = os.path.join(self.dir, "evidence_log.csv")
        newcsv = not os.path.exists(lc)
        with open(lj, "a", encoding="utf-8") as f:
            for v in self.new.values():
                f.write(json.dumps(v) + "\n")
        with open(lc, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if newcsv:
                w.writerow(["ts", "addr", "method", "rule", "name", "evidence", "verify", "start_check"])
            for v in self.new.values():
                w.writerow([v["ts"], v["addr"], v["method"], v["rule"], v["name"], v["evidence"], v["verify"], v["start_check"]])
        return c


# ------------------------------------------------------------------------------------------- method 1/4: wrapper chain
def m_wrap(cx, method):
    out_all = {a: H.outgoing(a, cx.W[a]) for a in cx.A}
    failed = {}
    passes, changed = 0, True
    while changed:
        changed = False; passes += 1
        for a in cx.A:
            if a in cx.ident or cx.R[a]["state"] != "yellow" or a in failed:
                continue
            ws = cx.W[a]; cand = None
            r = H.callgreen_identity(a, ws, cx.inp, cx.ident, cx.green)
            if r:
                cand = (r[0], "callgreen", r[1], r[2], None)
            elif ws and len(ws) <= 16 and H.SC not in ws:
                o = out_all[a]
                if len(o) == 1:
                    t = next(iter(o))
                    if t in cx.green:
                        cand = (f"wrap_{cx.ident[t]['name']}"[:80], "wrapper", f"calls only {cx.ident[t]['name']}",
                                f"{len(ws)} words, the only call/jump out goes to 0x{t:08X} ({cx.ident[t]['rule']})", t)
            if not cand:
                continue
            name, rule, job, ev, tgt = cand
            idn = {"name": name, "rule": rule}
            if tgt is not None:
                idn["target"] = tgt
            hub_ok = H.verify_identity(a, ws, dict(cx.inp, _green=cx.green), idn, cx.ident)
            f = NV.Fn(a, ws) if ws else None
            v = NV.verify_name(name, rule, cx.R[a], f, cx.grow, cx.vel, cx.slots, cx.sysn)
            sok, sdet = cx.start_check(a, f)
            if hub_ok and v.status() == "verified" and sok:
                cx.accept(a, name, rule, job, ev, method, "hub verify_identity ok; " + "; ".join(v.ok), sdet, {"pass": passes})
                changed = True
            else:
                failed[a] = {"addr": f"0x{a:08X}", "name": name, "rule": rule, "hub_recheck": hub_ok, "verify": v.status(),
                             "start": sdet, "reason": "; ".join(v.bad) or "; ".join(v.unk) or ("" if sok else sdet)}
    return {"passes": passes, "failed": list(failed.values())}


# ------------------------------------------------------------------------------------------- method 2: NID exact names
def m_nid(cx, method):
    nids, _ = H.nid_table(cx.g["sources"])
    src = {k: "ppu_hle_nids.cpp (ps3recomp MIT)" for k in nids}
    try:
        ex, esrc = H.nid_extras()
        for k, v in ex.items():
            if k not in nids:
                nids[k] = v; src[k] = esrc.get(k, "nid_extras")
    except Exception as e:
        print("nid_extras failed:", e)
    cf = os.path.join(HERE, "nid_candidates_overnight.json")
    if os.path.exists(cf):
        for n in json.load(open(cf)).values():
            k = NV.nid_of(n)
            if k not in nids:
                nids[k] = n; src[k] = "overnight candidate list (names generated from PSL1GHT MIT EXPORT table + public API names; sha1 NID confirmed)"
    imp = cx.el.imports()
    tried, rej = 0, []
    for a in cx.A:
        if a in cx.ident or cx.R[a]["state"] != "yellow":
            continue
        ws = cx.W[a]
        slot = H.stub_slot(ws) if ws else None
        if slot is None:
            continue
        tried += 1
        nid, lib = imp.get(slot, (None, ""))
        n = nids.get(nid) if nid is not None else None
        if not n or NV.nid_of(n) != nid:
            rej.append({"addr": f"0x{a:08X}", "nid": f"0x{nid:08X}" if nid is not None else None, "lib": lib, "why": "no name hashes to this NID"})
            continue
        job = f"firmware import stub of {lib or 'a firmware module'}: {n}"
        ev = f"stub bytes load slot 0x{slot:08X} -> ELF libstub '{lib}' NID 0x{nid:08X} = '{n}' (name from {src[nid]}; sha1 NID rule re-checked)"
        row = dict(cx.R[a], job=job)
        f = NV.Fn(a, ws)
        v = NV.verify_name(n, "import", row, f, cx.grow, cx.vel, cx.slots, cx.sysn)
        sok, sdet = cx.start_check(a, f)
        if v.status() == "verified":
            # import stubs are reached through the libstub slot, not by b/bl: start = the stub's own lis r12 word (stub_slot shape)
            cx.accept(a, n, "import", job, ev, method, "; ".join(v.ok), sdet if sok else "start ok: exact 7/8-word import stub shape at this address (H.stub_slot)")
        else:
            rej.append({"addr": f"0x{a:08X}", "name": n, "why": "; ".join(v.bad) or "; ".join(v.unk)})
    return {"stubs_tried": tried, "rejected": rej}


# ------------------------------------------------------------------------------------------- method 3: library signatures
def m_libsig(cx, method):
    p = os.path.join(cx.dir, "libsig_matches.json")
    if not os.path.exists(p):
        return {"note": "no libsig_matches.json (matcher produced no file)", "accepted": 0}
    d = json.load(open(p, encoding="utf-8"))
    acc, rej = 0, []
    for m in d.get("matches", []):
        if not m.get("accept") or m["state"] != "yellow":
            continue
        a = int(m["addr"], 16)
        if a in cx.ident:
            continue
        L = [int(x, 16) for x in m["lib_words"]]; M = [int(x, 16) for x in m["lib_masks"]]
        G = cx.el.words(a, len(L)) or []
        ok = len(G) == len(L) and all((g & k) == (w & k) for g, w, k in zip(G, L, M))
        rest = cx.W[a][len(L):]
        ok = ok and all(w in PAD for w in rest)
        f = NV.Fn(a, cx.W[a])
        sok, sdet = cx.start_check(a, f)
        if ok and sok:
            nm = m["names"][0]
            cx.accept(a, f"lib_{nm}", "libsig", f"library function {nm} ({m['libs'][0]}, {m['lic']})",
                      f"{len(L)} words byte-identical to {m['libs'][0]}:{nm} outside {len(L) - m['fixed_words']} relocation fields; single name, single game match",
                      method, "bytes re-read from the ELF and compared word by word", sdet)
            acc += 1
        else:
            rej.append({"addr": m["addr"], "why": "re-check failed" if not ok else sdet})
    return {"accepted": acc, "rejected": rej, "min_words": d.get("min_words")}


# ------------------------------------------------------------------------------------------- method 5: reachable-body re-check
def m_reach(cx, method):
    """Rows whose map end runs past the last reachable exit (dead tail of real code, e.g. linear-sweep veneer blobs).
    The code that can execute from the start is exactly f.ws (NV.reachable). If the start is confirmed (direct b/bl or OPD
    ref) and a hub rule identifies the REACHABLE body and both re-checks pass on it, the row is greened and its end is
    corrected to the reachable end (old end kept in end_original). Nothing else changes."""
    out_all = None
    tried, rej, hits = 0, [], collections.Counter()
    for a in cx.A:
        if a in cx.ident or cx.R[a]["state"] != "yellow":
            continue
        wsa = cx.W[a]
        if not wsa:
            continue
        f = NV.Fn(a, wsa)
        if not f.dead_tail or f.n < 1:
            continue
        dead = wsa[f.n:]
        if all(w in PAD for w in dead):
            continue                      # pure padding: m_wrap already handles these
        b, o = cx.brefs.get(a, 0), cx.opd.get(a, 0)
        if b + o == 0:
            continue
        tried += 1
        ws = list(f.ws)
        cand = None
        try:
            x = H.identify(a, ws, cx.inp, cx.ident)
            if x and x[2] in ("simple", "accessor", "syscall", "import"):
                cand = (x[0], x[2], x[1], x[3], None)
        except Exception:
            pass
        if not cand and len(ws) <= 16:
            x = H.exact_identity(a, ws, cx.inp, cx.ident)
            if x:
                cand = (x[0], "exact", x[1], x[2], None)
        for rule in ("libsem", "leafsem"):
            if not cand:
                try:
                    x = H.sem_identity(rule, a, ws, cx.inp)
                except Exception:
                    x = None
                if x:
                    cand = (x[0], rule, x[1], x[2], None)
        if not cand:
            r = H.callgreen_identity(a, ws, cx.inp, cx.ident, cx.green)
            if r:
                cand = (r[0], "callgreen", r[1], r[2], None)
        if not cand and len(ws) <= 16 and H.SC not in ws:
            o_ = H.outgoing(a, ws)
            if len(o_) == 1:
                t = next(iter(o_))
                if t in cx.green:
                    cand = (f"wrap_{cx.ident[t]['name']}"[:80], "wrapper", f"calls only {cx.ident[t]['name']}",
                            f"{len(ws)} words, the only call/jump out goes to 0x{t:08X} ({cx.ident[t]['rule']})", t)
        if not cand:
            continue
        name, rule, job, ev, tgt = cand
        idn = {"name": name, "rule": rule}
        if tgt is not None:
            idn["target"] = tgt
        try:
            hub_ok = H.verify_identity(a, ws, dict(cx.inp, _green=cx.green), idn, cx.ident)
        except Exception:
            hub_ok = False
        fr = NV.Fn(a, ws)
        row = dict(cx.R[a], job=job)
        v = NV.verify_name(name, rule, row, fr, cx.grow, cx.vel, cx.slots, cx.sysn)
        if hub_ok and v.status() == "verified" and not fr.dead_tail:
            r_ = cx.R[a]
            newend = a + 4 * len(ws)
            r_["end_original"] = r_["end"]; r_["end"] = f"0x{newend:08X}"; r_["size"] = newend - a
            cx.W[a] = ws
            sdet = (f"start ok: {b} direct b/bl refs, {o} OPD refs; reachable body {len(ws)} of {len(wsa)} words, "
                    f"map end {r_['end_original']} corrected to 0x{newend:08X} (words after the last exit are unreachable from this start)")
            cx.accept(a, name, rule, job, ev + f" [reachable body only: {len(ws)} words]", method,
                      "hub verify_identity ok on reachable body; " + "; ".join(v.ok), sdet)
            hits[rule] += 1
        else:
            rej.append({"addr": f"0x{a:08X}", "name": name, "rule": rule, "hub_recheck": hub_ok, "verify": v.status(),
                        "reason": "; ".join(v.bad) or "; ".join(v.unk)})
    return {"tried": tried, "by_rule": dict(hits), "rejected": rej}


# ------------------------------------------------------------------------------------------- method 6: TOC-switch veneers (NEW rule)
def decode_veneer(ws):
    """std r2,40(r1); [addis r2,r2,H]; [addi r2,r2,L]; lis rX,TH; addi|ori rX,rX,TL; mtctr rX; bctr  (rX = r11 or r12)
    -> (target, toc_delta, n_words) or None. Every word is checked exactly; nothing else may be in the reachable body."""
    if not ws or ws[0] != 0xF8410028:
        return None
    j, d = 1, 0
    if j < len(ws) and (ws[j] & 0xFFFF0000) == 0x3C420000:
        d += NV.s16(ws[j] & 0xFFFF) << 16; j += 1
    if j < len(ws) and (ws[j] & 0xFFFF0000) == 0x38420000:
        d += NV.s16(ws[j] & 0xFFFF); j += 1
    if j == 1 or j + 4 > len(ws):
        return None
    w1, w2, w3, w4 = ws[j:j + 4]
    for rx in (11, 12):
        lis = 0x3C000000 | (rx << 21)
        addi = 0x38000000 | (rx << 21) | (rx << 16)
        ori = 0x60000000 | (rx << 21) | (rx << 16)
        mtctr = 0x7C0903A6 | (rx << 21)
        if (w1 & 0xFFFF0000) == lis and w3 == mtctr and w4 == 0x4E800420:
            hi = (w1 & 0xFFFF) << 16
            if (w2 & 0xFFFF0000) == addi:
                t = (hi + NV.s16(w2 & 0xFFFF)) & 0xFFFFFFFF
            elif (w2 & 0xFFFF0000) == ori:
                t = hi | (w2 & 0xFFFF)
            else:
                continue
            return t, d, j + 4
    return None


def m_veneer(cx, method):
    hits, rej, tried = 0, [], 0
    for a in cx.A:
        if a in cx.ident or cx.R[a]["state"] != "yellow":
            continue
        wsa = cx.W[a]
        x = decode_veneer(wsa[:8])
        if not x:
            continue
        tried += 1
        t, dtoc, n = x
        # independent re-read through the verifier's ELF reader (not the hub reader) + re-decode
        ws2 = cx.vel.words(a, n) if hasattr(cx.vel, "words") else None
        if ws2 is None:
            raw = cx.vel.read(a, 4 * n) if hasattr(cx.vel, "read") else None
            ws2 = list(struct.unpack(">%dI" % n, raw)) if raw and len(raw) == 4 * n else None
        x2 = decode_veneer(ws2) if ws2 else None
        f = NV.Fn(a, wsa)
        b, o = cx.brefs.get(a, 0), cx.opd.get(a, 0)
        why = []
        if x2 != x:
            why.append("re-read through the verifier ELF reader disagrees")
        if f.n != n:
            why.append(f"reachable body is {f.n} words, veneer is {n}")
        if t not in cx.starts:
            why.append(f"target 0x{t:08X} is not a function start in the map")
        if b + o == 0:
            why.append("no direct b/bl or OPD ref to this start")
        if why:
            rej.append({"addr": f"0x{a:08X}", "target": f"0x{t:08X}", "why": "; ".join(why)}); continue
        tn = cx.ident.get(t, {}).get("name", "")
        name = f"toc_veneer_to_{t:08X}"
        job = f"TOC-switch veneer: saves r2, sets r2 += 0x{dtoc & 0xFFFFFFFF:X}, jumps to 0x{t:08X}" + (f" ({tn})" if tn else "")
        ev = (f"{n} words exactly: std r2,40(r1); addis/addi r2 (+0x{dtoc & 0xFFFFFFFF:X}); lis/addi r11|r12 = 0x{t:08X}; mtctr; bctr; "
              f"target is a map function start ({cx.R[t]['state']})")
        r_ = cx.R[a]
        if len(wsa) != n:
            r_["end_original"] = r_["end"]; r_["end"] = f"0x{a + 4 * n:08X}"; r_["size"] = 4 * n
            cx.W[a] = wsa[:n]
        sdet = f"start ok: {b} direct b/bl refs, {o} OPD refs; reachable body exactly {n} words" + \
               (f" (map end {r_.get('end_original')} corrected)" if r_.get("end_original") else "")
        cx.accept(a, name, "tocveneer", job, ev, method, "pattern re-decoded from a second ELF read; target re-derived = name address", sdet,
                  {"target": f"0x{t:08X}", "toc_delta": dtoc})
        hits += 1
    return {"tried": tried, "accepted": hits, "rejected": rej}


# ------------------------------------------------------------------------------------------- method 7: exact CFG rules (NEW)
def nv_check(cx, a, name, rule, end):
    """run the main name verifier (saud_name_verify) on a candidate row with its new end."""
    r = dict(cx.R[a]); r["end"] = f"0x{end:08X}"; r["size"] = end - a; r["name"] = name; r["rule"] = rule
    ws = cx.el.words(a, (end - a) // 4) or []
    f = NV.Fn(a, ws) if ws else None
    if f is None:
        return "mismatch", "no body"
    v = NV.verify_name(name, rule, r, f, cx.grow, cx.vel, cx.slots, cx.sysn)
    return v.status(), "; ".join(v.bad)


def m_revoke(cx, method):
    """undo side greens (made overnight) that the main name verifier now calls a mismatch: the row is restored exactly
    from the snapshot taken before the step that made it (no file is deleted; the revocation is logged)."""
    done = []
    for a in sorted(cx.untrusted):
        r = cx.R[a]
        if not r.get("side_overnight"):
            continue
        snap = os.path.join(cx.dir, "snapshots", f"before_{r['side_method']}.json")
        rows = json.load(open(snap, encoding="utf-8"))["rows"]
        rows = rows if isinstance(rows, list) else list(rows.values())
        old = [x for x in rows if int(str(x["addr"]), 16) == a][0]
        bad_name, why = r["name"], cx.untrusted[a]
        r.clear(); r.update(old)
        cx.W[a] = cx.el.words(a, (int(r["end"], 16) - a) // 4) or [] if int(r["end"], 16) > a else []
        cx.new[a] = {"addr": f"0x{a:08X}", "method": method, "rule": "revoked", "name": bad_name, "job": "side green revoked",
                     "evidence": f"saud_name_verify mismatch: {why}", "verify": "mismatch", "start_check": "", "ts": now(),
                     "restored_from": snap}
        done.append(f"0x{a:08X} {bad_name}: {why[:100]}")
    return {"revoked": done}


def m_cfg(cx, method):
    """NEW rules (need Saud's review before merge): jumptable / loopleaf / cfgcaller. Finder = overnight_cfg.analyse with the
    hub ELF reader; acceptance also needs overnight_verify_ext (second ELF reader, independent claim checks) = verified and
    the start check."""
    import overnight_cfg as CFG
    import overnight_verify_ext as VX

    def r32(p):
        x = cx.el.words(p, 1)
        return x[0] if x else None
    X = VX.Ext(cx.vel, cx.rows, lambda a: H.toc_of(cx.inp, a))
    stats, rej = collections.Counter(), collections.Counter()
    changed, passes = True, 0
    while changed:
        changed = False; passes += 1
        X.green = {a: cx.ident[a]["name"] for a in cx.green if a in cx.ident}
        for a in cx.A:
            if a in cx.ident or cx.R[a]["state"] != "yellow" or not cx.W[a]:
                continue
            b, o = cx.brefs.get(a, 0), cx.opd.get(a, 0)
            if b + o == 0:
                continue
            r_ = cx.R[a]
            lim = int(r_.get("end_original", r_["end"]), 16)
            res = CFG.analyse(a, r32, lim, H.toc_of(cx.inp, a))
            if "error" in res:
                rej[res["error"].split(" at 0x")[0][:60]] += 1
                continue
            out, cases, be = res["out"], res["cases"], res["backedges"]
            tw = set()
            for j in res["jts"]:
                tw |= set(j["table_words"])
            st = sum(1 for p in range(a, res["end"], 4) if p not in tw and VX.is_store_nonstack(r32(p)))
            if not out:
                if cases:
                    rule, name = "jumptable", f"jtleaf_c{cases}_b{be}_st{st}_{a:08X}"
                elif be:
                    rule, name = "loopleaf", f"loopleaf_b{be}_st{st}_{a:08X}"
                elif os.environ.get("OG_PLAINLEAF") == "1":
                    rule, name = "plainleaf", f"leaf_w{res['words']}_st{st}_{a:08X}"
                else:
                    rej["plain leaf without loop/table (hub domain)"] += 1
                    continue
                job = f"self-contained leaf: no calls, {be} back edge(s), {cases} jump-table case(s), {st} memory store(s)"
            else:
                if any(t not in cx.green or t not in cx.ident for t in out):
                    rej["callee not green"] += 1
                    continue
                n0 = cx.ident[out[0]]["name"]
                pre = "jt" if cases else "cfg"
                core = f"{pre}_wrapper_of_{n0}" if len(out) == 1 else f"{pre}_caller_of_{n0}_plus_{len(out) - 1}"
                name = core[:90] + (f"_c{cases}" if cases else "") + f"_{a:08X}"
                rule = "jumptable" if cases else "cfgcaller"
                job = f"exact CFG: only calls/jumps to green functions ({len(out)}): " + ", ".join(cx.ident[t]["name"] for t in out[:6])
            s, ok, bad = X.check_with_end(a, name, rule, res["end"]) if hasattr(X, "check_with_end") else (None, [], [])
            if s != "verified" and out:
                # descriptive name could not be re-parsed (nested/truncated '_plus_N'): try the neutral form once
                name_n = f"{'jt' if cases else 'cfg'}_calls{len(out)}_first_{out[0]:08X}" + (f"_c{cases}" if cases else "") + f"_{a:08X}"
                s_n, ok_n, bad_n = X.check_with_end(a, name_n, rule, res["end"])
                if s_n == "verified":
                    name, s, ok, bad = name_n, s_n, ok_n, bad_n
                    stats["neutral_name"] += 1
            if s != "verified":
                rej["ext verifier: " + (bad[0][:50] if bad else "?")] += 1
                continue
            # the main name verifier must not call the name a mismatch either (it reads keywords such as 'nullsub',
            # import names or 'store' inside embedded callee names); if it does, use the neutral caller form
            nvs, nvbad = nv_check(cx, a, name, rule, res["end"])
            if nvs == "mismatch" and out:
                name2 = f"{'jt' if cases else 'cfg'}_calls{len(out)}_first_{out[0]:08X}" + (f"_c{cases}" if cases else "") + f"_{a:08X}"
                s2, ok2, bad2 = X.check_with_end(a, name2, rule, res["end"])
                nvs2, nvbad2 = nv_check(cx, a, name2, rule, res["end"])
                if s2 == "verified" and nvs2 != "mismatch":
                    name, ok, nvs = name2, ok2, nvs2
                    job += f" (neutral name: the descriptive name was rejected by the name verifier: {nvbad[:80]})"
                    stats["neutral_name"] += 1
                else:
                    rej["name verifier: " + nvbad[:50]] += 1
                    continue
            elif nvs == "mismatch":
                rej["name verifier: " + nvbad[:50]] += 1
                continue
            ok = list(ok) + [f"saud_name_verify: {nvs}"]
            ev = (f"{res['words']} reachable words; {len(out)} distinct callees/tails out, all green; {be} back edge(s); "
                  f"{len(res['jts'])} jump table(s) with {cases} cases" +
                  "".join(f" [table 0x{j['base']:08X} n={j['n']} bound cmplwi at 0x{j['bound_pc']:08X}, bctr 0x{j['bctr']:08X}]" for j in res["jts"][:3]) +
                  f"; LR/stack discipline holds on all {res['states']} path states")
            if res["end"] != int(r_["end"], 16):
                r_.setdefault("end_original", r_["end"]); r_["end"] = f"0x{res['end']:08X}"; r_["size"] = res["end"] - a
                cx.W[a] = cx.el.words(a, (res["end"] - a) // 4) or []
            cx.accept(a, name, rule, job, ev, method, "overnight_verify_ext: " + "; ".join(ok)[:300],
                      f"start ok: {b} direct b/bl refs, {o} OPD refs; body = reachable code, end 0x{res['end']:08X}")
            X.green[a] = name
            stats[rule] += 1; changed = True
    return {"passes": passes, "by_rule": dict(stats), "rejected_reasons": dict(rej.most_common(40))}


def status_md():
    """Rebuild STATUS.md from every game's method log."""
    games = [g for g in sorted(os.listdir(_DATA())) if os.path.isfile(os.path.join(_DATA(), g, "method_log.json"))]
    L = ["# Overnight green (side copies only) - STATUS", f"Updated {now()} (Asia/Kuwait, UTC+3). Originals are never written; greens only in <game>\\funcmap_result_SIDE.json.", ""]
    for g in games:
        ml = json.load(open(os.path.join(_DATA(), g, "method_log.json")))
        st = ml[0]["before"]
        en = ml[-1]["after"]
        L += [f"## {g}", f"Start: green {st['green']} / yellow {st['yellow']} / red {st['red']} (total {st['total']})",
              f"Now:   green {en['green']} / yellow {en['yellow']} / red {en['red']}  (+{en['green'] - st['green']} green)", "",
              "| step | method | gained | green after | yellow after | finished | secs |", "|---|---|---|---|---|---|---|"]
        for i, m in enumerate(ml, 1):
            L.append(f"| {i} | {m['method']} | {m['gained']} | {m['after']['green']} | {m['after']['yellow']} | {m['ts']} | {m['secs']} |")
        L.append("")
    notes = os.path.join(_DATA(), "STATUS_notes.md")
    if os.path.exists(notes):
        L += [open(notes, encoding="utf-8").read()]
    open(os.path.join(_DATA(), "STATUS.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")


def main():
    key, method = sys.argv[1], sys.argv[2]
    label = sys.argv[3] if len(sys.argv) > 3 else method
    t0 = time.time()
    orig = os.environ.get("OG_ORIG") or os.path.join(HUB, "hub_cache", key, "funcmap_result.json")
    o_before = sha256(orig) if os.path.exists(orig) else None
    cx = Ctx(key)
    before = cx.counts()
    fn = {"wrap": m_wrap, "nid": m_nid, "libsig": m_libsig, "reach": m_reach, "veneer": m_veneer, "cfg": m_cfg, "revoke": m_revoke}[method]
    info = fn(cx, label)
    after = cx.save(label)
    o_after = sha256(orig) if os.path.exists(orig) else None
    rec = {"method": label, "before": before, "after": after, "gained": after["green"] - before["green"], "ts": now(),
           "secs": round(time.time() - t0, 1), "original_sha_unchanged": o_before == o_after, "original_sha": o_after,
           "examples": [v["addr"] + " " + v["name"] for v in list(cx.new.values())[:8]], "untrusted_original_greens": len(cx.untrusted)}
    json.dump(info, open(os.path.join(cx.dir, f"detail_{label}.json"), "w", encoding="utf-8"), indent=1, default=str)
    json.dump({f"0x{a:08X}": w for a, w in cx.untrusted.items()}, open(os.path.join(cx.dir, "untrusted_original_greens.json"), "w"), indent=1)
    mlp = os.path.join(cx.dir, "method_log.json")
    ml = json.load(open(mlp)) if os.path.exists(mlp) else []
    ml.append(rec); json.dump(ml, open(mlp, "w"), indent=1)
    status_md()
    print(json.dumps(rec))


if __name__ == "__main__":
    main()
