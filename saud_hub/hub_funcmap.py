# Copyright (C) 2026 Saud Hamad Alsuwailih (alswylhswd305-pixel)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
"""hub_funcmap.py -- SAUD Function Identity + Match Map (part of SAUD Hub). Generic for any converted PS3 game.

Like a decompilation project's progress board: every lifted PPU function gets an ID card (address, end, size, name, one-line
job, rule, evidence) and is checked against the original executable bytes.

  GREEN   identified by a deterministic rule whose evidence is RE-CHECKED at decide time (a name typed into a cache or a
          note without a passing rule never counts)  AND  matched (all match checks below passed).
  YELLOW  matched but not identified (best hint shown, clearly marked "hint, not a name"), or merged into another body.
  RED     stub/missing body, real untranslated instructions, byte mismatch, call/branch/count mismatch, not linked.

Match checks per function [start, end) (end = next lifted body or the end of the original function list range):
  M1 bytes    : bytes of the ELF the converter consumed (out/elf EBOOT.elf) == bytes of the ELF the stable PLAY bat runs (hash)
  M2 count    : instruction lines of the lifted C == instruction words in the original range (+1 only for a fall-through
                trampoline into the next body when the last word is not b/blr/bctr)
  M3 calls    : set of (return address, target) of every `bl` decoded from the original bytes == the set in the lifted C
  M4 branches : every b/bc target decoded from the bytes has its loc_/func_ label in the lifted C
  M5 linked   : func_XXXXXXXX is in the stable exe's dispatcher name table and its map file; no real untranslated words

Identification rules (deterministic, no AI): import (NID -> name from the converter's ppu_hle_nids.cpp, re-checked with the
PS3 NID hash), entry (ELF e_entry -> OPD -> code), abi_saverest (PPC64 ELF ABI _savegpr0_N/_restgpr0_N/_savefpr_N/_restfpr_N
byte pattern), syscall (li r11,N; sc; blr wrapper with a known lv2 number), nullsub / return_K (the whole body is blr or
li r3,K; blr), wrapper (<= 16 words, exactly one call target and it is identified; propagated), role (SAUD Function
Intelligence verified green role, same normalized code), accessor (get_/set_ field at r3+K: one load/store + blr),
user (a VERIFIED name saved in the function map).

Read-only towards every game file, build, exe and bat. Writes only hub_cache/<game>/funcmap_*.json(l). Never starts the game.

  python hub_funcmap.py run       --game BLJM60313 [--json]     build/refresh the map (cached scan) and print the summary
  python hub_funcmap.py summary   --game BLJM60313              last result (no rescan)
  python hub_funcmap.py func      --game BLJM60313 0x00010240    one ID card
  python hub_funcmap.py negatives --game BLJM60313              fault injection on in-memory copies (must all be caught)
  python hub_funcmap.py ui        [--game BLJM60313]            the progress page (local window)
  python saud_hub.py --funcmap run --game BLJM60313             same through the hub
Green % is the share of lifted functions identified + byte-matched. It is NOT the % of the game that is playable.
"""
import argparse, bisect, collections, glob, hashlib, json, os, re, secrets, struct, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import hub_core as HC  # noqa: E402
import hub_funcmap_sem as SEM  # noqa: E402

DISPLAY_NAME = "SAUD Function Identity Map"
VERSION = "2.2"
SCAN_VER = "funcmap-scan-3-fixall"
NOT_PLAYABLE = "Green % = lifted functions identified + byte-matched. It is NOT the % of the game that is playable."
ALL_RULES = ("notcode", "nidx", "exact", "libsem", "leafsem", "xgame", "callgreen", "strings")
XGAME_REF = "BLUS30471"         # fallback only: the reference game now comes from the registry (game "xgame_ref",
XGAME_PAIRS = {"BLJM60313": "BLUS30471", "BLUS30471": "BLJM60313"}   # set by hub_core.discover from registry "xgame")
NOT_TRANSFERRED = ("crossgame", "callgreen")                 # names that are themselves derived from context are never re-exported
XGAME_MIN_WORDS = 3         # v2 rules (v1 rules are always on)
NOP = 0x60000000
STEPS = [("v1 baseline (import/entry/simple/accessor/syscall/wrapper/role)", ()),
         ("+ not code (proven): bodies in non-executable sections", ("notcode",)),
         ("+ import names: ps3recomp (MIT) identifiers + SAUD candidate list, NID-hash confirmed", ("notcode", "nidx")),
         ("+ exact semantics for small functions (thunks, framed calls, multi-field stores/loads, stack-only)", ("notcode", "nidx", "exact")),
         ("+ library loops / integer families (concrete PPU run on fixed test vectors)", ("notcode", "nidx", "exact", "libsem")),
         ("+ path-exact summaries (branchy / longer functions, all paths enumerated, no loops)", ("notcode", "nidx", "exact", "libsem", "leafsem")),
         ("+ cross-game signatures (reference game: masked byte hash, proven names only)", ("notcode", "nidx", "exact", "libsem", "leafsem", "xgame")),
         ("+ two-evidence propagation (all callees green AND framed/tail pattern family)", ("notcode", "nidx", "exact", "libsem", "leafsem", "xgame", "callgreen")),
         ("+ string references (evidence only; names only when deterministic)", ALL_RULES)]
UI = os.path.join(HERE, "funcmap_ui.html")

RX_FN = re.compile(rb"^void func_([0-9A-Fa-f]{8})\(ppu_context\* ctx\)")
RX_BL = re.compile(rb"ctx->lr = 0x([0-9A-Fa-f]{8}); (?:SAUD_GUEST_(?:SETJMP|LONGJMP)\(ctx, )?func_([0-9A-Fa-f]{8})\(ctx\)")  # [FIXALL A]
RX_LABEL = re.compile(rb"^loc_([0-9A-Fa-f]{8}):")
RX_ANY = re.compile(rb"\b(?:func|loc)_([0-9A-Fa-f]{8})\b")
RX_TODO = re.compile(rb"/\* TODO: ([^*]*?)\s*\*/")
RX_UND = re.compile(rb"/\* branch into undecoded region \*/")
RX_TRAMP = re.compile(rb"^\{ g_trampoline_fn = \(void\(\*\)\(void\*\)\)func_[0-9A-Fa-f]{8}; return; \}$")
RX_HLE = re.compile(rb"ps3_hle_call\(0x([0-9A-Fa-f]+)u?,")
RX_NIDREG = re.compile(r'ps3_hle_register\(0x([0-9A-Fa-f]+)u?,\s*"([^"]+)"')
RX_EXE_FN = re.compile(rb"func_([0-9A-F]{8})\x00")
RX_MAP_FN = re.compile(r"\?func_([0-9A-Fa-f]{8})@@YAXPEAUppu_context@@@Z")
BLR, SC, MTLR0, BCTR = 0x4E800020, 0x44000002, 0x7C0803A6, 0x4E800420


def nid_of(name):
    """PS3 function NID (SHA-1 rule), from saud_function_intelligence (no second copy). None if that tool is missing."""
    try:
        import saud_function_intelligence as FI
        return FI.nid_of(name)
    except Exception:
        return None


# ------------------------------------------------------------------------------------------------ lifted C scan (cached)
def scan_cpp(path):
    """One lifted file -> {addr: [line, n_instr_lines, real, data, undecoded, bl_flat, labels, refs, last_refs, hle_nid, dead_tramp]}
    dead_tramp = True when the last-added fall-through trampoline line is unreachable: it directly follows an unconditional
    `return;` line and carries no label (so no goto can reach it)."""
    out, cur, d = {}, None, None
    prev_ret = lab = False
    with open(path, "rb") as f:
        for line_no, ln in enumerate(f, 1):
            if ln.startswith(b"void func_"):
                m = RX_FN.match(ln)
                if m:
                    cur = int(m.group(1), 16)
                    d = out[cur] = [line_no, 0, 0, 0, 0, [], [], set(), [], None, False, [], [], []]  # [FIXALL B] +term/label/bl line idx
                    prev_ret = lab = False
                    continue
            if cur is None:
                continue
            s = ln.strip()
            if not s or s == b"PPU_MM_SNAP":
                continue
            if s == b"}":
                cur = None
                continue
            m = RX_LABEL.match(s)
            if m:
                d[6].append(int(m.group(1), 16)); s = s[m.end():].strip(); lab = True
                if len(d[12]) < 4096:
                    d[12].append([d[1], d[6][-1]])
                if not s:
                    continue
            if s.startswith(b"uint64_t _cs_") or s.startswith(b"double _cs"):
                continue
            d[1] += 1
            if len(d[11]) < 4096 and ((s.endswith(b"return;") and not s.startswith((b"if", b"{"))) or s.startswith(b"goto ")):
                d[11].append(d[1] - 1)
            d[10] = bool(RX_TRAMP.match(s) and prev_ret and not lab)
            prev_ret = s.endswith(b"return;") and not s.startswith((b"if", b"{"))
            lab = False
            if b"/*" in s:
                for t in RX_TODO.finditer(s):
                    nd, nr, _ = HC.classify_todos([t.group(1).decode("latin1")])
                    d[2] += nr; d[3] += nd
                if RX_UND.search(s):
                    d[4] += 1
            if b"ps3_hle_call(" in s:
                m = RX_HLE.search(s)
                if m:
                    d[9] = int(m.group(1), 16)
            if b"ctx->lr = 0x" in s:
                for m in RX_BL.finditer(s):
                    d[5] += [int(m.group(1), 16), int(m.group(2), 16)]
                    if len(d[13]) < 4096:
                        d[13].append(d[1] - 1)
            refs = [int(m.group(1), 16) for m in RX_ANY.finditer(s)] if (b"func_" in s or b"loc_" in s) else []
            d[7].update(refs); d[8] = refs
    for v in out.values():
        v[7] = sorted(v[7])
    return {str(k): v for k, v in out.items()}


def scan_all(files, cache_file, log=None):
    cache = HC.rj(cache_file, {}) or {}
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
            log(f"scanning {len(todo)} of {len(files)} lifted files (cached afterwards) ...")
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
        HC.wj(cache_file, cache)
    return out


# ------------------------------------------------------------------------------------------------ ELF
class Elf:
    def __init__(self, path=None, data=None):
        self.path = path
        self.b = data if data is not None else (open(path, "rb").read() if path and os.path.isfile(path) else b"")
        self.segs = []
        self.ph = []
        self.entry = 0
        self._imp = None
        self.secs = []
        if len(self.b) >= 0x40 and self.b[:4] == b"\x7fELF":
            self.entry = struct.unpack(">Q", self.b[0x18:0x20])[0]
            phoff = struct.unpack(">Q", self.b[0x20:0x28])[0]; phn = struct.unpack(">H", self.b[0x38:0x3A])[0]
            for i in range(phn):
                o = phoff + i * 56
                t, fl, off, va, pa, fs, ms, al = struct.unpack(">IIQQQQQQ", self.b[o:o + 56])
                self.ph.append((t, va, fs, off))
                if t == 1 and fs:
                    self.segs.append((va, va + fs, off, fl))
            shoff = struct.unpack(">Q", self.b[0x28:0x30])[0]; shn = struct.unpack(">H", self.b[0x3C:0x3E])[0]
            for i in range(shn if shoff and shoff + 64 * shn <= len(self.b) else 0):
                nm, ty, fl, ad, off, sz, lk, inf, al, es = struct.unpack(">IIQQQQIIQQ", self.b[shoff + 64 * i:shoff + 64 * i + 64])
                if ad and sz and (fl & 2):                                   # SHF_ALLOC sections with an address
                    self.secs.append((ad, ad + sz, fl, i))

    def sha1(self):
        return hashlib.sha1(self.b).hexdigest() if self.b else ""

    def seg_of(self, a):
        for s in self.segs:
            if s[0] <= a < s[1]:
                return s
        return None

    def read(self, a, n):
        s = self.seg_of(a)
        if not s or a + n > s[1]:
            return None
        o = s[2] + a - s[0]
        return self.b[o:o + n]

    def sec_of(self, a):
        for s in self.secs:
            if s[0] <= a < s[1]:
                return s
        return None

    def u32(self, a):
        w = self.words(a, 1)
        return w[0] if w else None

    def cstr(self, a, n=64):
        r = self.read(a, 1)
        out = b""
        while r and r != b"\0" and len(out) < n:
            out += r; a += 1; r = self.read(a, 1)
        return out.decode("latin1")

    def imports(self):
        """stub slot address -> (nid, library) read from the ELF's own sys_process_prx_param libstub table."""
        if self._imp is not None:
            return self._imp
        self._imp = {}
        prx = next((va for t, va, fs, off in self.ph if t == 0x60000002 and fs >= 32), None)
        if prx is None:
            return self._imp
        st, en = self.u32(prx + 24), self.u32(prx + 28)
        a = st
        while st and en and a < en:
            sz = (self.read(a, 1) or b"\0")[0]
            if sz < 0x2C:
                break
            nf = struct.unpack(">H", self.read(a + 6, 2))[0]
            lib = self.cstr(self.u32(a + 16) or 0)
            nids, slots = self.u32(a + 20), self.u32(a + 24)
            for i in range(nf):
                n_ = self.u32(nids + 4 * i)
                if n_ is not None:
                    self._imp[slots + 4 * i] = (n_, lib)          # slot address (the stub loads it) -> NID
            a += sz
        return self._imp

    def words(self, a, n):
        r = self.read(a, 4 * n)
        return list(struct.unpack(">%dI" % n, r)) if r is not None and len(r) == 4 * n else None


def _bt(w, a):
    """(target, link, conditional) of a b/bc word at a, else None."""
    op = w >> 26
    if op == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000:
            li -= 0x04000000
        return ((li if w & 2 else a + li) & 0xFFFFFFFF, bool(w & 1), False)
    if op == 16:
        bd = w & 0xFFFC
        if bd & 0x8000:
            bd -= 0x10000
        return ((bd if w & 2 else a + bd) & 0xFFFFFFFF, bool(w & 1), True)
    return None


def decode(ws, a):
    bl, br, tgt = set(), set(), set()
    for j, w in enumerate(ws):
        t = _bt(w, a + 4 * j)
        if not t:
            continue
        if t[1]:
            bl.add((a + 4 * j + 4, t[0]))
        else:
            br.add(t[0])
        tgt.add(t[0])
    return bl, br, tgt


def stub_slot(ws):
    """standard PS3 import stub (lis r12,H; lwz r12,L(r12); std r2,40(r1); lwz r0,0(r12); lwz r2,4(r12); mtctr r0; bctr)
    -> the import slot address it loads, else None."""
    if not ws or len(ws) < 7:
        return None
    hi, j = 0, 0
    if ws[0] == 0x39800000 and (ws[1] & 0xFFFF0000) == 0x658C0000:         # li r12,0; oris r12,r12,H
        hi, j = (ws[1] & 0xFFFF) << 16, 2
    elif (ws[0] & 0xFFFF0000) == 0x3D800000:                               # lis r12,H
        hi, j = (ws[0] & 0xFFFF) << 16, 1
    else:
        return None
    if (ws[j] & 0xFFFF0000) != 0x818C0000 or ws[j + 1:j + 6] != [0xF8410028, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420]:
        return None
    lo = ws[j] & 0xFFFF
    lo = lo - 0x10000 if lo & 0x8000 else lo
    return (hi + lo) & 0xFFFFFFFF


def is_terminator(w):
    return w in (BLR, BCTR) or ((w >> 26) == 18 and not (w & 1))


# ------------------------------------------------------------------------------------------------ game + inputs
def resolve_game(key, c=None):
    c = c or HC.cfg_paths()
    games = HC.discover(c)
    for g in games:
        if g["key"] == key:
            return g
    hits = [g for g in games if g.get("title_id") == key and g.get("sources")]
    if not hits:
        return HC.get_game(key, games)
    return sorted(hits, key=lambda g: len(g["root"]))[0]                 # the main work folder, not demo/red copies


def parse_bat(path):
    """stable PLAY bat -> {exe, elf} with %G% / %~dp0 expanded (read only)."""
    env = {"~dp0": os.path.dirname(path) + os.sep}
    with open(path, encoding="utf-8", errors="replace") as f:
        txt = f.read()
    for m in re.finditer(r'(?im)^\s*set\s+"?([A-Za-z_][A-Za-z0-9_]*)=([^"\r\n]*)"?', txt):
        env[m.group(1)] = m.group(2)
    def ex(s):
        for _ in range(4):
            s = re.sub(r"%(~dp0|[A-Za-z_][A-Za-z0-9_]*)%?", lambda m: env.get(m.group(1), m.group(0)) if m.group(1) in env else m.group(0), s)
        return os.path.normpath(s.replace("%~dp0", env["~dp0"]))
    exe = elf = ""
    for ln in txt.splitlines():
        if re.match(r"(?i)\s*(rem|::)", ln):
            continue
        qs = [q for q in ln.split('"')[1::2] if q.strip()]
        for q in qs:
            ql = q.lower()
            if ql.endswith(".exe") and not exe:
                exe = ex(q)
            elif ql.endswith(".elf") and not elf:
                elf = ex(q)
    return {"bat": path, "exe": exe, "elf": elf}


def stable_bat(g):
    p = os.path.join(g["root"], f"PLAY_{g['title_id']}.bat")
    return p if os.path.isfile(p) else ""


def auto_bat(g):
    """[generic] no PLAY_<TITLE_ID>.bat and no funcmap_inputs.json: the newest PLAY_*.bat whose exe exists, found with the
    same PLAY_*.bat + TITLE_ID matching as Play (hub_unified.play_bats). Read only; '' when none."""
    try:
        import hub_unified as HU
        best = next((r for r in HU.play_bats(g) if r["exe_exists"]), None)
        return best["bat"] if best else ""
    except Exception:
        return ""


def exe_names(exe, cache_file):
    if not exe or not os.path.isfile(exe):
        return None, ""
    st = os.stat(exe)
    c = HC.rj(cache_file, {}) or {}
    if c.get("exe") == exe and c.get("size") == st.st_size and abs(c.get("mtime", 0) - st.st_mtime) < 1e-3:
        return set(c["names"]), c.get("map", "")
    with open(exe, "rb") as f:
        data = f.read()
    names = {int(m.group(1), 16) for m in RX_EXE_FN.finditer(data)}
    del data
    mp = os.path.splitext(exe)[0] + ".map"
    mapn = None
    if os.path.isfile(mp):
        with open(mp, encoding="latin1") as f:
            mapn = {int(m.group(1), 16) for m in RX_MAP_FN.finditer(f.read())}
        names &= mapn if mapn else names
    HC.wj(cache_file, {"exe": exe, "size": st.st_size, "mtime": st.st_mtime, "names": sorted(names),
                       "map": mp if mapn is not None else ""})
    return names, (mp if mapn is not None else "")


def nid_table(sources_dir):
    p = os.path.join(sources_dir or "", "ppu_hle_nids.cpp")
    t = {}
    if os.path.isfile(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            src = f.read()
        for m in RX_NIDREG.finditer(src):
            t[int(m.group(1), 16)] = m.group(2)
    return t, p


NID_CANDIDATES = os.path.join(HERE, "nid_candidates.txt")
RX_IDENT = re.compile(r"\b(_?(?:cell|sys|sce|_sce|_cell)[A-Za-z0-9_]{3,})\b")


def nid_extras(c=None, ps3recomp_dir=None, cand_file=None):
    """Extra NID -> name, only names whose NID hash we compute ourselves: identifiers found in the ps3recomp source tree (MIT
    licence checked first) and the SAUD candidate list (nid_candidates.txt, our own list of SDK export names). -> (map, source)"""
    out, src = {}, {}
    pr = ps3recomp_dir or (c or {}).get("ps3recomp_dir") or os.path.join(HC.R, "ps3recomp")   # [sword] side copies set ps3recomp_dir
    lic = os.path.join(pr, "LICENSE")
    try:
        mit = os.path.isfile(lic) and "MIT License" in open(lic, encoding="utf-8", errors="replace").read(400)
    except OSError:
        mit = False
    names = {}
    if mit:
        for sub in ("include", "libs", "runtime", "tools", "docs", "config", "templates"):
            for root, ds, fs in os.walk(os.path.join(pr, sub)):
                ds[:] = [d for d in ds if d not in ("third_party", ".git")]
                for f in fs:
                    if not f.lower().endswith((".h", ".hpp", ".c", ".cpp", ".py", ".json", ".txt", ".md", ".inc", ".toml", ".csv")):
                        continue
                    p = os.path.join(root, f)
                    try:
                        if os.path.getsize(p) > 30_000_000:
                            continue
                        with open(p, encoding="utf-8", errors="replace") as fh:
                            for n in RX_IDENT.findall(fh.read()):
                                names.setdefault(n, "ps3recomp (MIT) source: " + os.path.relpath(p, pr))
                    except OSError:
                        pass
    cf = cand_file or NID_CANDIDATES
    if os.path.isfile(cf):
        with open(cf, encoding="utf-8") as fh:
            for ln in fh:
                n = ln.split("#")[0].strip()
                if n:
                    names.setdefault(n, "SAUD candidate list nid_candidates.txt")
    for n, s_ in names.items():
        k = nid_of(n)
        if k is not None and k not in out:
            out[k] = n; src[k] = s_
    return out, src


def import_stubs(paths):
    st = {}
    for p in paths or []:
        for r in HC.rj(p, []) or []:
            try:
                st[int(str(r["stub"]), 0)] = (int(str(r["nid"]), 0), r.get("library") or r.get("lib") or "")
            except (KeyError, ValueError, TypeError):
                pass
    return st


def syscall_names():
    try:
        import fcg_engine as F
        return dict(F.SYSCALLS)
    except Exception:
        return {}


def fcg_extras(g, c):
    """hints (fcg guessed names) and VERIFIED user names from the existing function map; never required."""
    hints, user = {}, {}
    try:
        import fcg_engine as F
        fm = F.FunctionMap(F.load_config(HC.fcg_config(g, c)), log=lambda *a: None); fm.build()
        for i, a in enumerate(fm.addrs):
            hints[a] = (fm.name[i], fm.name_src[i])
            if fm.exact[i] and not str(fm.name_src[i]).startswith(("guessed", "firmware import")):
                user[a] = (fm.name[i], fm.name_src[i])
    except Exception as e:
        hints["_error"] = str(e)
    return hints, user


def fi_roles(tid):
    out = {}
    try:
        import saud_function_intelligence as FI
        c = FI.db()
        for a, why in FI.verified_green(c, tid).items():
            r = c.execute("select k.role from func_hash f join knowledge k on k.hash=f.hash where f.game=? and f.addr=?", (tid, a)).fetchone()
            out[a] = ((r[0] if r else "role") or "role", why)
    except Exception:
        pass
    return out


def load_inputs(g, c=None, log=None):
    c = c or HC.cfg_paths()
    cdir = os.path.join(c["cache"], g["key"])
    files = sorted(glob.glob(os.path.join(g["sources"], "ppu_recomp_*.cpp")))
    scans = scan_all(files, os.path.join(cdir, "funcmap_scan.json"), log)
    lifted = {}
    for f, r in scans.items():
        for a, v in r.items():
            lifted[int(a)] = [os.path.basename(f)] + v
    bat = stable_bat(g)
    pb = parse_bat(bat) if bat else {"bat": "", "exe": "", "elf": ""}
    ov = HC.rj(os.path.join(cdir, "funcmap_inputs.json"), {}) or {}      # optional, for games without a PLAY bat
    if not bat and ov:
        pb = {"bat": "funcmap_inputs.json: " + ov.get("note", ""), "exe": ov.get("exe", ""), "elf": ov.get("runtime_elf", "")}
    elif not bat:                                                       # [generic] auto-detect (exact bat > inputs file > auto)
        ab = auto_bat(g)
        if ab:
            pb = parse_bat(ab); pb["bat"] = "auto-detected: " + ab
    linked, mapf = exe_names(pb["exe"], os.path.join(cdir, "funcmap_exe_names.json"))
    nids, nidf = nid_table(g["sources"])
    tocs, mtoc = {}, None
    for r in (HC.rj(g.get("functions_json"), []) or []) if g.get("functions_json") else []:
        try:
            tocs[int(str(r["start"]), 0)] = int(str(r["toc"]), 0)
        except (KeyError, ValueError, TypeError):
            pass
    ld = HC.rj(os.path.join(os.path.dirname(g.get("functions_json") or ""), "EBOOT.loader.json"), {}) or {}
    if ld.get("module_toc"):
        mtoc = int(str(ld["module_toc"]), 0)
    extra, esrc = nid_extras(c)
    hints, user = fcg_extras(g, c)
    return {"lifted": lifted, "orig": HC.load_original(g["functions_json"]) if g.get("functions_json") else {},
            "consumed": Elf(g.get("elf")), "runtime": Elf(pb["elf"]) if pb["elf"] else Elf(None),
            "linked": linked, "bat": pb, "map": mapf, "nids": nids, "nid_file": nidf,
            "stubs": import_stubs(g.get("imports_json")), "sys": syscall_names(), "hints": hints, "user": user,
            "roles": fi_roles(g["title_id"]), "files": len(files), "tocs": tocs, "module_toc": mtoc,
            "nids_base": dict(nids), "nids_extra": extra, "nid_extra_src": esrc, "rules": ALL_RULES,
            "xgame": _xref(g, c, log)}


def _xref(g, c, log):
    ref = g["xgame_ref"] if "xgame_ref" in g else XGAME_PAIRS.get(g.get("title_id"), XGAME_REF)   # [generic] registry
    return xgame_index(ref, c=c, log=log) if ref and ref != g.get("title_id") else None


# ------------------------------------------------------------------------------------------------ identification rules
def r_saverest(elf, a):
    """PPC64 ELF ABI register save/restore helper (_savegpr0_N, _restgpr0_N, _savefpr_N, _restfpr_N, ..): from a, the words up
    to the first blr are only saves/loads of rN..r31 at base-8*(32-N) (consecutive) plus the ABI's lr words."""
    seq = []
    for j in range(48):
        w = elf.words(a + 4 * j, 1)
        if not w:
            return None
        if w[0] == BLR:
            break
        seq.append(w[0])
    else:
        return None
    kinds = {62: ("std", "_savegpr", {0xF8010010}), 58: ("ld", "_restgpr", {0xE8010010, MTLR0}),
             54: ("stfd", "_savefpr", {0xF8010010}), 50: ("lfd", "_restfpr", {0xE8010010, MTLR0})}
    if not seq or (seq[0] >> 26) not in kinds:
        return None
    op = seq[0] >> 26
    ins, base, allowed = kinds[op]
    regs, extra = [], []
    for w in seq:
        if w in allowed and w not in extra:
            extra.append(w); continue
        if (w >> 26) != op:
            return None
        rs, ra = (w >> 21) & 31, (w >> 16) & 31
        if op in (62, 58):
            if w & 3:
                return None
            d = w & 0xFFFC
        else:
            d = w & 0xFFFF
        d = d - 0x10000 if d & 0x8000 else d
        if ra not in (1, 11, 12) or d != -8 * (32 - rs):
            return None
        regs.append((rs, ra))
    if not regs or [r for r, _ in regs] != list(range(regs[0][0], 32)) or len({r for _, r in regs}) != 1:
        return None
    if len(regs) < 2 and not extra:
        return None
    ra = regs[0][1]
    var = "0" if extra else ("1" if ra in (11, 12) else "")
    name = f"{base}{var}_{regs[0][0]}"
    kind = "GPR" if op in (62, 58) else "FPR"
    return name, f"{'saves' if op in (62, 54) else 'restores'} {kind} {regs[0][0]}..31 at r{ra}-{8 * (32 - regs[0][0])} (ABI helper)", \
        f"bytes from 0x{a:08X}: {len(regs)} x {ins} r{regs[0][0]}..r31,off(r{ra}) + {len(extra)} lr word(s) + blr = PPC64 ELF ABI pattern"


def r_simple(ws):
    if ws == [BLR]:
        return "nullsub", "returns at once (body is a single blr)", "bytes: 4E800020 (blr)"
    if len(ws) == 2 and ws[1] == BLR and (ws[0] & 0xFFFF0000) == 0x38600000:
        k = ws[0] & 0xFFFF
        k = k - 0x10000 if k & 0x8000 else k
        return f"return_{k}".replace("-", "m"), f"returns the constant {k} in r3", f"bytes: {ws[0]:08X} (li r3,{k}) + blr"
    return None


LOADS = {32: ("u32", "lwz"), 34: ("u8", "lbz"), 40: ("u16", "lhz"), 42: ("s16", "lha"), 58: ("u64", "ld"), 48: ("f32", "lfs"), 50: ("f64", "lfd")}
STORES = {36: ("u32", "stw"), 38: ("u8", "stb"), 44: ("u16", "sth"), 62: ("u64", "std"), 52: ("f32", "stfs"), 54: ("f64", "stfd")}


def r_access(ws):
    """exact-semantics field accessors: [load rD,K(r3); blr] (getter) or [store rS,K(r3); blr] (setter), D/S = r3/r4 or f1."""
    if len(ws) != 2 or ws[1] != BLR:
        return None
    w = ws[0]; op = w >> 26; rt, ra = (w >> 21) & 31, (w >> 16) & 31
    if ra != 3:
        return None
    if op in (58, 62):
        if w & 3:
            return None
        k = w & 0xFFFC
    else:
        k = w & 0xFFFF
    k = k - 0x10000 if k & 0x8000 else k
    fp = op in (48, 50, 52, 54)
    if op in LOADS and rt == (1 if fp else 3):
        t, ins = LOADS[op]
        return f"get_{t}_at_{k:X}".replace("-", "m"), f"returns the {t} field at r3+0x{k:X}", f"bytes: {w:08X} ({ins} {'f' if fp else 'r'}{rt},{k}(r3)) + blr"
    if op in STORES and rt == (1 if fp else 4):
        t, ins = STORES[op]
        return f"set_{t}_at_{k:X}".replace("-", "m"), f"stores {'f1' if fp else 'r4'} as the {t} field at r3+0x{k:X}", f"bytes: {w:08X} ({ins} {'f' if fp else 'r'}{rt},{k}(r3)) + blr"
    return None


def _s16(x):
    return x - 0x10000 if x & 0x8000 else x


def _fmt(v, el=None):
    if isinstance(v, int):
        s_ = string_at(el, v) if el is not None else None
        return f'&"{s_[:24]}"' if s_ else f"0x{v & 0xFFFFFFFFFFFFFFFF:X}"
    return str(v)


def string_at(el, v, minlen=4):
    """printable NUL-terminated ASCII string at v inside a non-executable, non-writable section (rodata), else None."""
    if el is None or not isinstance(v, int):
        return None
    s = el.sec_of(v)
    if not s or s[2] & 0x5:                        # executable or writable -> not a rodata string
        return None
    raw = el.read(v, min(160, s[1] - v)) or b""
    n = raw.find(b"\0")
    if n < minlen:
        return None
    t = raw[:n]
    if any(c < 32 and c not in (9, 10) or c > 126 for c in t):
        return None
    return t.decode("ascii")


TYPES_L = {32: ("u32", 4), 34: ("u8", 1), 40: ("u16", 2), 42: ("s16", 2), 48: ("f32", 4), 50: ("f64", 8)}
TYPES_S = {36: ("u32", 4), 38: ("u8", 1), 44: ("u16", 2), 52: ("f32", 4), 54: ("f64", 8)}


def r_exact(a, ws, el, toc):
    """Exact-semantics model of a small function (<= 16 words, one exit at the end). Every instruction must be in the modelled
    set: frame (stdu/addi r1, std/ld via r1), mflr/mtlr, nop, li/lis/addi/addis/ori/oris, mr, extsw/extsh/extsb, rldicl,
    rlwinm (no record bit), TOC loads (value read from the ELF), field loads/stores via a known base, bl (max 2), final blr
    or b. At the exit r1, lr, r2, r14-r31 and f14-f31 must be restored. -> (name, job, evidence) or None."""
    if not ws or len(ws) > 16:
        return None
    last = ws[-1]
    if not (last == BLR or ((last >> 26) == 18 and not last & 3)):
        return None
    R = {i: None for i in range(32)}
    R[2] = "TOC"
    for i in range(3, 11):
        R[i] = f"a{i}"
    for i in range(14, 32):
        R[i] = f"r{i}"
    F = {i: None for i in range(32)}
    for i in range(1, 14):
        F[i] = f"fa{i}"
    for i in range(14, 32):
        F[i] = f"f{i}"
    lr, sp, slots, eff, calls, tail, notes = "LR", 0, {}, [], [], None, []
    for j, w in enumerate(ws):
        pc = a + 4 * j
        op, rt, ra, rb = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        imm, si = w & 0xFFFF, _s16(w & 0xFFFF)
        if j < len(ws) - 1 and (w in (BLR, BCTR) or (op == 18 and not w & 1)):
            return None                                                  # one exit only
        if w == NOP:
            continue
        if (w & 0xFC1FFFFF) == 0x7C0802A6:                              # mflr rT
            R[rt] = lr; continue
        if (w & 0xFC1FFFFF) == 0x7C0803A6:                              # mtlr rS
            if R[rt] is None:
                return None
            lr = R[rt]; continue
        if op == 62 and (w & 3) == 1:                                    # stdu
            if rt != 1 or ra != 1 or (w & 0xFFFC) == 0:
                return None
            d = _s16(w & 0xFFFC); slots[sp + d] = "backchain"; sp += d; continue
        if op in (14, 15):                                               # addi / addis (li / lis)
            k = si if op == 14 else si << 16
            if rt == 1:
                if ra != 1:
                    return None
                sp += k; continue
            if ra == 0:
                R[rt] = k
            else:
                x = R[ra]
                if x is None or ra == 1:
                    return None
                R[rt] = (x + k) & 0xFFFFFFFFFFFFFFFF if isinstance(x, int) else f"({x}{'+' if k >= 0 else '-'}0x{abs(k):X})"
            continue
        if op in (24, 25):                                               # ori / oris
            x = R[rt]
            if x is None:
                return None
            k = imm if op == 24 else imm << 16
            R[ra] = (x | k) if isinstance(x, int) else f"({x}|0x{k:X})"; continue
        if op == 31:
            xo = (w >> 1) & 0x3FF
            if w & 1:
                return None
            if xo == 444 and rt == rb:                                   # mr
                if ra == 1 or rt == 1:
                    return None
                R[ra] = R[rt]; continue
            if xo in (986, 922, 954):                                    # extsw / extsh / extsb
                if rb:
                    return None                                          # reserved rB field set: invalid form
                x = R[rt]
                if x is None:
                    return None
                bits = {986: 32, 922: 16, 954: 8}[xo]
                if isinstance(x, int):
                    x &= (1 << bits) - 1; x = x - (1 << bits) if x >> (bits - 1) else x; R[ra] = x & 0xFFFFFFFFFFFFFFFF
                else:
                    R[ra] = f"s{bits}({x})"
                continue
            return None
        if op == 30 and ((w >> 2) & 7) == 0 and not w & 1:              # rldicl
            x = R[rt]
            if x is None:
                return None
            sh = rb | ((w >> 1) & 1) << 5; mb = ((w >> 6) & 31) | ((w >> 5) & 1) << 5
            if sh == 0 and isinstance(x, int):
                R[ra] = x & ((1 << (64 - mb)) - 1)
            else:
                R[ra] = f"u32({x})" if (sh, mb) == (0, 32) else f"rldicl({x},{sh},{mb})"
            continue
        if op == 21 and not w & 1:                                       # rlwinm
            x = R[rt]
            if x is None:
                return None
            R[ra] = f"rlwinm({x},{rb},{(w >> 6) & 31},{(w >> 1) & 31})"; continue
        if op in TYPES_L or (op == 58 and (w & 3) in (0, 2)):           # loads
            t, n = TYPES_L.get(op, ("u64" if (w & 3) == 0 else "s32", 8 if (w & 3) == 0 else 4))
            d = _s16(w & 0xFFFC) if op == 58 else si
            fp = op in (48, 50)
            if ra == 1:
                if op == 58 and rt == 2 and d == 40:
                    R[2] = "TOC"; continue                               # TOC restore after a call
                v = slots.get(sp + d)
                if v is None or fp:
                    return None
                R[rt] = v; continue
            if ra == 2:
                if toc is None:
                    return None
                slot = (toc + d) & 0xFFFFFFFF
                if fp:
                    raw = el.read(slot, n)
                    if raw is None:
                        return None
                    F[rt] = round(struct.unpack(">f" if n == 4 else ">d", raw)[0], 6); continue
                if n == 8:
                    wv = el.words(slot, 2)
                    v = (wv[0] << 32 | wv[1]) if wv else None
                else:
                    v = el.u32(slot)
                if v is None:
                    return None
                R[rt] = v; notes.append(f"TOC+0x{d & 0xFFFF:X} -> 0x{v:X}"); continue
            if ra == 0:
                return None
            b_ = R[ra]
            if b_ is None or b_ in ("TOC", "LR") or (isinstance(b_, str) and re.fullmatch(r"r\d+", b_)):
                return None
            ex = f"*({t}*)(0x{(b_ + d) & 0xFFFFFFFF:08X})" if isinstance(b_, int) else f"*({t}*)({b_}+0x{d:X})"
            if fp:
                F[rt] = ex
            else:
                R[rt] = ex
            continue
        if op in TYPES_S or (op == 62 and (w & 3) == 0):                 # stores
            t, n = TYPES_S.get(op, ("u64", 8))
            d = _s16(w & 0xFFFC) if op == 62 else si
            v = F[rt] if op in (52, 54) else R[rt]
            if v is None:
                return None
            if ra == 1:
                slots[sp + d] = v; continue
            if ra in (0, 2):
                return None
            b_ = R[ra]
            if b_ is None or b_ in ("TOC", "LR") or (isinstance(b_, str) and re.fullmatch(r"r\d+", b_)):
                return None
            dst = f"*({t}*)(0x{(b_ + d) & 0xFFFFFFFF:08X})" if isinstance(b_, int) else f"*({t}*)({b_}+0x{d:X})"
            eff.append(f"{dst} = {_fmt(v, el)}"); continue
        if op == 18:
            tg = _bt(w, pc)[0]
            if w & 1:                                                    # bl
                args = ", ".join(f"r{i}={_fmt(R[i], el)}" for i in range(3, 11) if R[i] != f"a{i}" and R[i] is not None)
                calls.append(tg); eff.append(f"calls func_{tg:08X}({args})")
                lr = "clobbered"
                for i in (0, 4, 5, 6, 7, 8, 9, 10, 11, 12):
                    R[i] = None
                R[3] = f"ret_{tg:08X}"
                for i in range(0, 14):
                    F[i] = None
                F[1] = f"fret_{tg:08X}"
                if len(calls) > 2:
                    return None
                continue
            tail = tg; continue
        if w == BLR:
            continue
        return None
    if sp != 0 or lr != "LR" or R[2] != "TOC":
        return None
    if any(R[i] != f"r{i}" for i in range(14, 32)) or any(F[i] != f"f{i}" for i in range(14, 32)):
        return None
    stores = [e_ for e_ in eff if not e_.startswith("calls ")]
    parts = list(eff)
    if tail is not None:
        args = ", ".join(f"r{i}={_fmt(R[i], el)}" for i in range(3, 11) if R[i] != f"a{i}" and R[i] is not None)
        parts.append(f"jumps to func_{tail:08X}({args})")
    else:
        if R[3] != "a3" and R[3] is not None:
            parts.append(f"returns r3={_fmt(R[3], el)}")
        if F[1] != "fa1" and F[1] is not None:
            parts.append(f"returns f1={_fmt(F[1])}")
    if tail is not None:
        name = (f"j_func_{tail:08X}" if not eff else f"{'store%d_' % len(stores) if stores else ''}{'call%d_' % len(calls) if calls else ''}then_j_func_{tail:08X}")
    elif calls:
        name = f"{'store%d_' % len(stores) if stores else ''}call_func_{calls[-1]:08X}" + (f"_x{len(calls)}" if len(calls) > 1 else "")
    elif stores:
        name = f"store{len(stores)}_{a:08X}"
    elif len(parts):
        name = f"get_{a:08X}"
    else:
        name = f"stack_only_{a:08X}"
    if not parts:
        parts = ["does nothing visible (frame only) and returns"]
    job = "; ".join(parts)
    return name, job[:300], f"{len(ws)} words fully modelled (exact-semantics set); r1, lr, r2, r14-r31, f14-f31 restored" + \
        (f"; {'; '.join(notes[:3])}" if notes else "")


def string_refs(ws, el, toc, limit=6):
    """strings this function loads through the TOC (lwz/ld rD,K(r2) -> pointer into rodata). Evidence only."""
    out = []
    if not ws or toc is None:
        return out
    for w in ws:
        op = w >> 26
        if (op == 32 or (op == 58 and (w & 3) == 0)) and ((w >> 16) & 31) == 2:
            d = _s16(w & 0xFFFC) if op == 58 else _s16(w & 0xFFFF)
            slot = (toc + d) & 0xFFFFFFFF
            v = el.u32(slot + 4) if op == 58 and el.u32(slot) == 0 else el.u32(slot)
            s_ = string_at(el, v)
            if s_ and s_ not in out:
                out.append(s_)
                if len(out) >= limit:
                    break
    return out


def r_syscall(ws, sysn):
    if len(ws) > 12 or ws.count(SC) != 1 or BLR not in ws:
        return None
    if any(_bt(w, 0) and (w >> 26) == 18 and w & 1 for w in ws):
        return None
    i = ws.index(SC)
    n = None
    for w in ws[:i]:
        if (w & 0xFFFF0000) == 0x39600000:                  # li r11, N  (addi r11, r0, N)
            n = w & 0xFFFF
    if n is None or n not in sysn:
        return None
    return f"syscall_{sysn[n]}", f"lv2 system call {n} ({sysn[n]}) wrapper", f"bytes: li r11,{n} ... sc ... blr ({len(ws)} words)"


def identify(a, ws, inp, ident):
    """Rules that need only this function's own bytes / tables. Returns (name, job, rule, evidence) or None."""
    slot = stub_slot(ws)
    if slot is not None:
        nid, lib = inp["consumed"].imports().get(slot, (None, ""))
        if nid is None:
            return None
        n = inp["nids"].get(nid)
        if n and nid_of(n) == nid:                         # the name must hash back to the NID (no typed-in names)
            j = inp["stubs"].get(a)
            agree = "imports.json agrees" if j and j[0] == nid else "imports.json DISAGREES"
            src = inp.get("nid_src", {}).get(nid, os.path.basename(inp["nid_file"]))
            hnd = "" if nid in inp.get("nids_base", inp["nids"]) else "; no handler registered in ppu_hle_nids.cpp"
            return n, f"firmware import stub of {lib or 'a firmware module'}: {n}", "import", \
                f"stub bytes load slot 0x{slot:08X} -> ELF libstub '{lib}' NID 0x{nid:08X} = '{n}' (name from {src}; sha1 NID rule re-checked; {agree}{hnd})"
        return None
    el = inp["consumed"]
    if el.entry:
        opd = el.words(el.entry, 1)
        if opd and opd[0] == a:
            return "_start", "program entry point (ELF e_entry -> OPD -> code)", "entry", \
                f"ELF e_entry 0x{el.entry:08X} -> OPD word 0x{a:08X}"
    if ws:
        r = r_simple(ws)
        if r:
            return (f"{r[0]}_{a:08X}" if r[0] != "nullsub" else f"nullsub_{a:08X}"), r[1], "simple", r[2]
        r = r_access(ws)
        if r:
            return f"{r[0]}_{a:08X}", r[1], "accessor", r[2]
        r = r_syscall(ws, inp["sys"])
        if r:
            return r[0], r[1], "syscall", r[2]
    r = r_saverest(el, a)
    if r:
        return r[0], r[1], "abi_saverest", r[2]
    if a in inp["roles"]:
        role, why = inp["roles"][a]
        return f"{role.replace(' ', '_')}_{a:08X}", f"role: {role}", "role", f"SAUD Function Intelligence: {why}"
    if a in inp["user"]:
        n, src = inp["user"][a]
        return n, "name saved as VERIFIED in the function map", "user", f"verified note: {src}"
    return None


def sem_identity(rule, a, ws, inp):
    el = inp["consumed"]
    fn = SEM.r_libsem if rule == "libsem" else SEM.r_leafsem
    r = fn(a, ws, el, toc_of(inp, a))
    return r[:3] if r else None


def verify_identity(a, ws, inp, idn, ident):
    """Re-check a stored identity from scratch. A name that no rule re-derives is rejected (fake-name control)."""
    if not idn:
        return False
    if idn.get("rule") == "crossgame":
        if "xgame" not in inp.get("rules", ALL_RULES):
            return False
        r = xgame_identity(a, ws, inp)
        return bool(r) and r[0] == idn.get("name")
    if idn.get("rule") in ("libsem", "leafsem"):
        if idn["rule"] not in inp.get("rules", ALL_RULES) or not ws:
            return False
        r = sem_identity(idn["rule"], a, ws, inp)
        return bool(r) and r[0] == idn.get("name") and ("job" not in idn or r[1] == idn["job"])
    if idn.get("rule") == "callgreen":
        if "callgreen" not in inp.get("rules", ALL_RULES):
            return False
        r = callgreen_identity(a, ws, inp, ident, inp.get("_green") or set())
        return bool(r) and r[0] == idn.get("name")
    if idn.get("rule") == "exact":
        if "exact" not in inp.get("rules", ALL_RULES) or not ws:
            return False
        r = exact_identity(a, ws, inp, ident)
        return bool(r) and r[0] == idn.get("name") and ("job" not in idn or r[1] == idn["job"])
    if idn.get("rule") == "wrapper":
        t = idn.get("target")
        return bool(ws) and len(ws) <= 16 and t in ident and outgoing(a, ws) == {t} and SC not in ws
    r = identify(a, ws, inp, ident)
    return bool(r) and r[0] == idn.get("name") and r[2] == idn.get("rule")


MFLR0, MTLR0_, BCTR, BCTRL = 0x7C0802A6, 0x7C0803A6, 0x4E800420, 0x4E800421


def pattern_family(ws):
    """Body shape families for two-evidence propagation. None when the body has an indirect branch, a syscall, or no
    recognised shape. 'framed': mflr r0 + stdu r1,-N(r1) in the first 8 words, ends in blr with mtlr r0 in the last 6 words
    (or ends in a tail b). 'leaf-tail': no frame, no mflr, ends in an unconditional b out (tail call)."""
    if not ws or len(ws) < 2 or any(w in (BCTR, BCTRL, SC) for w in ws):
        return None
    head = ws[:8]
    framed = MFLR0 in head and any((w >> 26) == 62 and (w >> 21) & 31 == 1 and (w >> 16) & 31 == 1 and w & 3 == 1 for w in head)
    last = ws[-1]
    tail_b = (last >> 26) == 18 and last & 1 == 0
    if framed and ((last == BLR and MTLR0_ in ws[-6:]) or tail_b):
        return "framed"
    if not framed and MFLR0 not in ws and tail_b:
        return "leaf-tail"
    return None


def callgreen_identity(a, ws, inp, ident, green):
    """Two independent evidences: (1) every call/jump target out of the body is GREEN (identified + byte-matched) and
    (2) the body is in a known pattern family. -> (name, job, evidence) or None."""
    fam = pattern_family(ws)
    if not fam:
        return None
    o = sorted(outgoing(a, ws))
    if not o or any(t not in green or t not in ident for t in o):
        return None
    names = [ident[t]["name"] for t in o]
    n = f"role_wrapper_of_{names[0]}" if len(o) == 1 else f"role_caller_of_{names[0]}_plus_{len(o) - 1}"
    return (n[:90] + f"_{a:08X}"), f"{fam} body that only calls green functions: " + ", ".join(names[:6]) + (" ..." if len(o) > 6 else ""), \
        f"pattern family '{fam}' ({len(ws)} words, no indirect branch, no syscall) + all {len(o)} callee(s) green: " + \
        ", ".join(f"0x{t:08X} {ident[t]['name']} ({ident[t]['rule']})" for t in o[:6])


def xgame_identity(a, ws, inp):
    """name from the reference game only when EVERY reference function with this masked signature has the same proven name."""
    X = inp.get("xgame") or {}
    if not ws or len(ws) < XGAME_MIN_WORDS or not X.get("sigs"):
        return None
    hit = X["sigs"].get(masked_sig(ws)) or []
    names = {X["proven"][b][0] for b in hit if b in X["proven"]}
    if not hit or len(names) != 1 or any(b not in X["proven"] for b in hit):
        return None
    n = names.pop(); b = hit[0]
    if X["proven"][b][1].startswith("SAUD Function Intelligence"):          # a role, not a symbol: keep it unique
        n = f"{n}_{a:08X}"
    n = re.sub(r"[^A-Za-z0-9_:]", "_", n)
    amap = {b: a}                                                            # ref address -> this game's address, word by word
    rw = (X.get("words") or {}).get(b)
    if rw and len(rw) == len(ws):
        for j, (w1, w2) in enumerate(zip(rw, ws)):
            t1, t2 = _bt(w1, b + 4 * j), _bt(w2, a + 4 * j)
            if t1 and t2:
                amap[t1[0]] = t2[0]
    def sub(m):
        v = int(m.group(0), 16)
        return f"{amap[v]:08X}" if v in amap else m.group(0)
    n = re.sub(r"(?<![0-9A-Fa-f])[0-9A-F]{8}(?![0-9A-Fa-f])", sub, n)
    left = [t for t in re.findall(r"(?<![0-9A-Fa-f])[0-9A-F]{8}(?![0-9A-Fa-f])", n) if int(t, 16) not in set(amap.values())]
    if left:                                                                 # a ref address we cannot map: no name
        return None
    return n[:100], f"same code as {X['title_id']} 0x{b:08X} ({n})", \
        f"masked byte signature equal to {X['title_id']} 0x{b:08X} ({len(ws)} words); there: {X['proven'][b][1]}"


SUBST_RULES = ("import", "entry", "simple", "accessor", "syscall", "abi_saverest", "role", "user", "wrapper", "crossgame")


def exact_identity(a, ws, inp, ident):
    """r_exact + target names: func_XXXXXXXX of a call/jump target is replaced by its name when a NON-exact rule identified it."""
    r = r_exact(a, ws, inp["consumed"], toc_of(inp, a))
    if not r:
        return None
    name, job = r[0], r[1]
    for m in set(re.findall(r"func_([0-9A-F]{8})", name + " " + job)):
        t = int(m, 16)
        d = ident.get(t)
        if d and d.get("rule") in SUBST_RULES:
            name = name.replace(f"func_{m}", d["name"]); job = job.replace(f"func_{m}", f"{d['name']} (func_{m})")
    return name[:100], job, r[2]


def toc_of(inp, a):
    t = inp.get("tocs") or {}
    ks = inp.get("_toc_keys")
    if ks is None:
        ks = inp["_toc_keys"] = sorted(t)
    i = bisect.bisect_right(ks, a) - 1
    return t[ks[i]] if i >= 0 else inp.get("module_toc")


def outgoing(a, ws):
    out = set()
    e = a + 4 * len(ws)
    for j, w in enumerate(ws):
        t = _bt(w, a + 4 * j)
        if t and not (a <= t[0] < e):
            out.add(t[0])
    return out


# ------------------------------------------------------------------------------------------------ the map
def _count_ok(lf, ws, e):
    n = len(ws)
    if lf[2] == n:
        return True
    if not n or lf[2] != n + 1 or e not in (lf[9] or []):
        return False
    if not is_terminator(ws[-1]):
        return True                                                      # fall-through trampoline into the next body
    # the lifter also appends that trampoline after a blr/bctr; it sits behind an unconditional `return;` with no label, so it
    # can never run (scan flag lf[11]); it is not a lost or doubled instruction
    return ws[-1] in (BLR, BCTR) and len(lf) > 11 and bool(lf[11])


def bounds(lifted, orig, elf):
    """-> {addr: (end, how)}. The lifted body's own internal addresses (labels, bl return addresses) give where it ends at
    least; the end is the first known boundary (lifted start, original-list start/end, segment end) at or after that. If the
    line count does not fit there, the next boundaries (same segment, up to 400) are tried; an import stub is 7 words."""
    cand = set(lifted) | set(orig) | set(orig.values())
    for s_ in elf.segs:
        cand.add(s_[1])
    cset = cand
    LIFTED_STARTS[:] = sorted(lifted)
    cand = sorted(cand)
    out = {}
    for a, lf in lifted.items():
        seg = elf.seg_of(a)
        if not seg:
            out[a] = (a, "outside the ELF load segments"); continue
        if lf[10] is not None:
            ws = elf.words(a, 8) or []
            if stub_slot(ws) is not None:
                out[a] = (a + 32, "import stub (7 words + pad)"); continue
        inner = [x for x in lf[7] if a < x < seg[1]] + [lf[6][i] - 4 for i in range(0, len(lf[6]), 2) if a < lf[6][i] - 4 < seg[1]]
        lo = max(inner) + 4 if inner else a + 4
        k = bisect.bisect_left(cand, lo)
        first = cand[k] if k < len(cand) and cand[k] <= seg[1] else min(lo, seg[1])
        got = None
        for e in (a + 4 * (lf[2] - 1), a + 4 * lf[2]):                  # only these two ends can fit the line count; the one
            # backed by an explicit trampoline to that very end (n words + 1 trampoline line) wins over the bare equal count,
            # otherwise a one-word function that follows (e.g. `b <start of this body>`) is swallowed into this body
            if e >= lo and e <= seg[1] and e in cset:
                ws = elf.words(a, (e - a) // 4)
                if ws is not None and _count_ok(lf, ws, e):
                    got = e; break
        fb = fixb_end(a, lf, elf, seg) if (got is None or got > a + 4 * 2) else None    # [FIXALL B] real end wins over a far fit
        if fb and (got is None or got > fb[0]):
            got = None
        else:
            fb = None
        if got is not None:
            out[a] = (got, "first boundary after the body's last internal address" if got == first else
                      "known boundary where the lifted line count fits (the body runs past other known starts)")
        else:
            if fb:
                FIXB[a] = fb
                out[a] = (fb[0], f"[FIXALL B] real end = CFG reach end from the entry ({fb[1]} words, ends at a b/blr/bctr); the C body is a "
                          f"linear sweep (all {fb[3]} label/bl anchors at start+4*line) whose line {fb[1] - 1} is an unconditional exit; "
                          f"{lf[2] - fb[1]} unreachable C line(s) after it are not counted; lifted starts inside [start, start+4*lines) "
                          f"are secondary entries ({fb[2]} of them)")
            else:
                out[a] = (first, "no known boundary fits the lifted line count")
    return out


FIXB = {}   # [FIXALL B] addr -> (end, words, secondary_starts, anchors)


def _reach_end(a, elf, nmax):
    ws = elf.words(a, nmax)
    while ws is None and nmax > 1:
        nmax //= 2; ws = elf.words(a, nmax)
    if not ws:
        return None
    seen, todo = set(), [0]
    while todo:
        j = todo.pop()
        while 0 <= j < len(ws) and j not in seen:
            seen.add(j); w = ws[j]
            if w in (BLR, BCTR):
                break
            t = _bt(w, a + 4 * j)
            if t and not t[1]:
                if a <= t[0] < a + 4 * len(ws):
                    todo.append((t[0] - a) // 4)
                elif not t[2]:
                    break
                if not t[2]:
                    break
            j += 1
        else:
            if j >= len(ws):
                return None                                               # runs off the window: no proof
    return a + 4 * (max(seen) + 1)


def fixb_end(a, lf, elf, seg):
    """[FIXALL B] -> (end, words, secondary, anchors) or None. Accept only when ALL hold: the CFG reach end R from the entry is
    inside the segment and its last word is b/blr/bctr; the C has more lines than R needs; every label/bl anchor before R sits
    at start+4*line; C line (R-start)/4-1 is an unconditional exit; no recorded list was truncated before R."""
    if len(lf) < 15 or not lf[2]:
        return None
    R = _reach_end(a, elf, min(lf[2] + 2, (seg[1] - a) // 4))
    if R is None or R > seg[1]:
        return None
    n = (R - a) // 4
    ws = elf.words(a, n)
    if not ws or not is_terminator(ws[-1]) or lf[2] <= n:
        return None
    # a bctr fed by `add` (mtctr after add/extsw/lwzx = jump table) is NOT an exit: the cases follow in the body
    for j, w in enumerate(ws):
        if w == BCTR and j >= 2 and (ws[j - 1] & 0xFC1FFFFF) == 0x7C0903A6 and (ws[j - 2] >> 26) == 31 and ((ws[j - 2] >> 1) & 0x1FF) == 266:
            return None
    terms, labs, bls = lf[12], lf[13], lf[14]
    if (n - 1) not in terms:
        return None
    if any(len(L) >= 4096 and (L[-1][0] if L and isinstance(L[-1], list) else (L[-1] if L else 0)) < n for L in (terms, labs, bls)):
        return None
    anc = 0
    for idx, x in labs:
        if idx < n:
            if x != a + 4 * idx:
                return None
            anc += 1
    flat = lf[6]
    for k, idx in enumerate(bls):
        if idx < n:
            if 2 * k + 1 >= len(flat) or flat[2 * k] != a + 4 * idx + 4:
                return None
            anc += 1
    # every C exit before line n-1 must be an exit word in the bytes too (C and bytes stop at the same places)
    for i in terms:
        if i < n and not is_terminator(ws[i]):
            return None
    sec = sum(1 for x in LIFTED_STARTS if a < x < a + 4 * lf[2]) if LIFTED_STARTS else 0
    return (R, n, sec, anc)


LIFTED_STARTS = []


def match_one(a, e, lf, inp, ws, how=""):
    """-> (state 'ok'|'red'|'soft', [check rows])"""
    chk = []
    red = False
    if lf is None:
        return "red", [("body", False, "no lifted body (missing)")]
    n = (e - a) // 4
    if ws is None:
        return "red", [("M1 bytes", False, f"0x{a:08X}..0x{e:08X} not inside a load segment of the consumed ELF")]
    b1 = inp["consumed"].read(a, 4 * n) or b""
    b2 = inp["runtime"].read(a, 4 * n) if inp["runtime"].b else None
    if b2 is None:
        chk.append(("M1 bytes", False, "runtime ELF missing or range outside it")); red = True
    else:
        h1, h2 = hashlib.sha1(b1).hexdigest()[:12], hashlib.sha1(b2).hexdigest()[:12]
        ok = h1 == h2
        chk.append(("M1 bytes", ok, f"sha1 consumed {h1} {'==' if ok else '!='} runtime {h2} ({4 * n} bytes)")); red |= not ok
    nl = lf[2]
    fb = FIXB.get(a)
    if fb and fb[0] == e:                                                 # [FIXALL B]
        lf = list(lf); dead = nl - fb[1]; lf[2] = nl = fb[1]
        lf[6] = [x for i in range(0, len(lf[6]), 2) for x in lf[6][i:i + 2] if a < lf[6][i] <= e]
    slot = stub_slot(ws)
    if slot is not None and lf[10] is not None:
        nid = inp["consumed"].imports().get(slot, (None, ""))[0]
        ok = nid == lf[10] and nl == 1
        chk.append(("M2 count", ok, f"import stub: C is 1 ps3_hle_call(0x{lf[10]:08X}) line; the stub bytes load slot 0x{slot:08X} = NID "
                    + (f"0x{nid:08X}" if nid is not None else "unknown") + (" (equal)" if ok else " (DIFFERENT)")))
    else:
        ok = _count_ok(lf, ws, e)
        chk.append(("M2 count", ok, f"{nl} lifted instruction lines vs {n} words" + (" (+1 fall-through trampoline)" if ok and nl == n + 1 else "")
                    + (f"; boundary: {how}" if how else "")))
    red |= not ok
    bl, br, tgt = decode(ws, a)
    flat = lf[6]
    got = {(flat[i], flat[i + 1]) for i in range(0, len(flat), 2)}
    ok = bl == got
    miss = sorted(bl - got)[:2]; extra = sorted(got - bl)[:2]
    chk.append(("M3 calls", ok, f"{len(bl)} bl in bytes, {len(got)} in C" + ("" if ok else f"; missing {[(hex(x), hex(y)) for x, y in miss]} extra {[(hex(x), hex(y)) for x, y in extra]}")))
    red |= not ok
    refs = set(lf[8]) | set(lf[7])
    lost = sorted(t for t in br if t not in refs)
    ok = not lost
    chk.append(("M4 branches", ok, f"{len(br)} branch targets, all labelled" if ok else f"{len(lost)} target(s) without label, e.g. 0x{lost[0]:08X}"))
    red |= not ok
    if lf[3] or lf[5]:
        chk.append(("M5 linked", False, f"{lf[3]} real untranslated word(s), {lf[5]} undecoded branch(es)")); red = True
    elif inp["linked"] is None:
        chk.append(("M5 linked", False, "stable exe not found")); red = True
    else:
        ok = a in inp["linked"]
        chk.append(("M5 linked", ok, ("in the stable exe dispatcher table" + (" and map" if inp["map"] else "")) if ok else "not in the stable exe"))
        red |= not ok
    return ("red" if red else "ok"), chk


def masked_sig(ws):
    """sha1 of the words with relocation-like fields masked: b/bl/bc targets, TOC (r2) displacements, lis/addis highs.
    Opcodes, registers, stack offsets, small constants and field offsets stay, so equal hashes mean equal code shape."""
    out = []
    for w in ws:
        op, ra = w >> 26, (w >> 16) & 31
        if op == 18:
            w &= 0xFC000003
        elif op == 16:
            w &= 0xFFFF0003
        elif op == 15 or (ra == 2 and op in (14, 32, 34, 40, 42, 48, 50, 58, 36, 38, 44, 52, 54, 62)):
            w &= 0xFFFF0000 | (w & 3 if op in (58, 62) else 0)
        out.append(w)
    return hashlib.sha1(struct.pack(">%dI" % len(out), *out)).hexdigest()


def xgame_index(ref_key=XGAME_REF, c=None, log=None):
    """Signature index of the reference game: {sig: [(addr, words)]} + {addr: (name, why)} of PROVEN identities only
    (SAUD Function Intelligence verified greens, VERIFIED notes and saved names in its function map). Read only."""
    c = c or HC.cfg_paths()
    try:
        g = resolve_game(ref_key, c)
    except Exception as e:
        return {"error": f"{ref_key}: {e}"}
    files = sorted(glob.glob(os.path.join(g["sources"], "ppu_recomp_*.cpp")))
    scans = scan_all(files, os.path.join(c["cache"], g["key"], "funcmap_scan.json"), log)
    lifted = {}
    for f, r in scans.items():
        for a, v in r.items():
            lifted[int(a)] = [os.path.basename(f)] + v
    el = Elf(g.get("elf"))
    orig = HC.load_original(g["functions_json"]) if g.get("functions_json") else {}
    bd = bounds(lifted, orig, el)
    sigs = collections.defaultdict(list)
    for a, (e, how) in bd.items():
        ws = el.words(a, (e - a) // 4) if e > a else None
        if ws and len(ws) >= XGAME_MIN_WORDS and "no known boundary" not in how:
            sigs[masked_sig(ws)].append(a)
    proven = {}
    try:
        import saud_function_intelligence as FI
        fc = FI.db()
        for a, why in FI.verified_green(fc, g["title_id"]).items():
            r = fc.execute("select k.role from func_hash f join knowledge k on k.hash=f.hash where f.game=? and f.addr=?", (g["title_id"], a)).fetchone()
            proven[a] = ((r[0] if r else "role") or "role", "SAUD Function Intelligence verified: " + why)
    except Exception:
        pass
    try:
        import fcg_engine as F, sqlite3
        cfg = F.load_config(HC.fcg_config(g, c))
        con = sqlite3.connect(cfg["index_db"])
        for a, n in con.execute("select addr, name from fcg_user where name is not null and name != ''"):
            proven.setdefault(int(a), (n, "name saved by hand in the %s function map (fcg_user)" % g.get("title", g["title_id"])))
        for a, t in con.execute("select addr, text from notes where verified=1"):
            m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_:]{2,80})", t or "")
            if m:
                proven.setdefault(int(a), (m.group(1), "VERIFIED note in the %s function map: " % g.get("title", g["title_id"]) + (t or "")[:120]))
    except Exception:
        pass
    fm = HC.rj(paths(g, c)["result"], None) or {}
    n_fm = 0
    for r in fm.get("rows", []):
        if r.get("rule") and r["rule"] not in NOT_TRANSFERRED and r.get("name"):   # identity re-verified in the ref game
            a = int(r["addr"], 16)
            if a not in proven:
                proven[a] = (r["name"], f"{r['rule']} rule in the {g['title_id']} funcmap ({r['state']} there): {r.get('evidence', '')[:110]}")
                n_fm += 1
    words = {}
    for a in proven:
        if a in bd and bd[a][0] > a:
            words[a] = el.words(a, (bd[a][0] - a) // 4)
    return {"game": g["key"], "title_id": g["title_id"], "elf": g.get("elf"), "elf_sha1": el.sha1(), "bodies": len(lifted),
            "sigs": dict(sigs), "proven": proven, "words": words, "from_funcmap": n_fm,
            "funcmap_ts": (fm.get("summary") or {}).get("ts", "")}


def code_refs(lifted, W, el, tocs):
    """(OPD code targets, branch targets from bodies in executable sections). OPD = any aligned (code, toc) word pair."""
    opd = set()
    tset = set(tocs) | {0}
    for va, ve, off, fl in el.segs:
        n = (ve - va) // 4
        ws = struct.unpack(">%dI" % n, el.b[off:off + 4 * n])
        for i in range(n - 1):
            if ws[i + 1] in tset and ws[i + 1] and el.seg_of(ws[i]):
                opd.add(ws[i])
    br = set()
    for a, ws in W.items():
        s = el.sec_of(a)
        if not s or not s[2] & 4 or not ws:
            continue
        for j, w in enumerate(ws):
            t = _bt(w, a + 4 * j)
            if t:
                br.add(t[0])
    return opd, br


def not_code(lifted, bd, W, el, tocs, entry_code=None):
    """{addr: evidence} for lifted bodies PROVEN not to be code: the start lies in an ELF section without SHF_EXECINSTR,
    no OPD descriptor (code, toc) in the ELF points into the body, no branch from a body in an executable section lands in
    it, and it is not the entry. Bodies failing any of these stay in the map (with the reason)."""
    if not el.secs:
        return {}, {}
    opd, br = code_refs(lifted, W, el, tocs)
    refs = sorted(opd | br | ({entry_code} if entry_code else set()))
    out, kept = {}, {}
    for a in lifted:
        s = el.sec_of(a)
        if not s or s[2] & 4:
            continue
        e = bd[a]
        i = bisect.bisect_left(refs, a)
        hit = refs[i] if i < len(refs) and refs[i] < max(e, a + 4) else None
        if hit is not None:
            kept[a] = f"in non-executable section 0x{s[0]:08X}-0x{s[1]:08X} but 0x{hit:08X} is referenced as code"
            continue
        seg = el.seg_of(a)
        out[a] = (f"ELF section #{s[3]} 0x{s[0]:08X}-0x{s[1]:08X} flags 0x{s[2]:X} (no SHF_EXECINSTR"
                  + (", writable" if s[2] & 1 else ", read-only") + f"); load segment flags 0x{seg[3]:X}; no OPD descriptor points into "
                  f"0x{a:08X}-0x{e:08X} ({len(opd)} descriptors checked); no branch from executable code lands in it")
    return out, kept


def build_map(g, inp, log=None):
    t0 = time.time()
    rules_on = set(inp.get("rules", ALL_RULES))
    if "nidx" in rules_on:
        inp = dict(inp); nm = dict(inp.get("nids_extra", {})); nm.update(inp.get("nids_base", inp["nids"])); inp["nids"] = nm
        inp["nid_src"] = {k: inp.get("nid_extra_src", {}).get(k, "") for k in nm if k not in inp.get("nids_base", {})}
    else:
        inp = dict(inp); inp["nids"] = dict(inp.get("nids_base", inp["nids"]))
    lifted, orig, el = inp["lifted"], inp["orig"], inp["consumed"]
    BD = bounds(lifted, orig, el)
    bd = {a: v[0] for a, v in BD.items()}
    W = {a: el.words(a, (e - a) // 4) if e > a else [] for a, e in bd.items()}
    nc, kept = ({}, {})
    if "notcode" in rules_on:
        opd0 = el.words(el.entry, 1) if el.entry else None
        nc, kept = not_code(lifted, bd, W, el, set((inp.get("tocs") or {}).values()) | ({inp["module_toc"]} if inp.get("module_toc") else set()),
                            opd0[0] if opd0 else None)
    ident = {}
    for a in lifted:
        r = identify(a, W[a], inp, ident)
        if r:
            ident[a] = {"name": r[0], "job": r[1], "rule": r[2], "evidence": r[3]}
    for _ in range(6):                                                    # call-graph propagation (wrappers)
        new = {}
        for a in lifted:
            ws = W[a]
            if a in ident or not ws or len(ws) > 16 or SC in ws:
                continue
            o = outgoing(a, ws)
            if len(o) == 1:
                t = next(iter(o))
                if t in ident:
                    new[a] = {"name": f"wrap_{ident[t]['name']}"[:80], "job": f"calls only {ident[t]['name']}", "rule": "wrapper",
                              "target": t, "evidence": f"{len(ws)} words, the only call/jump out goes to 0x{t:08X} ({ident[t]['rule']})"}
        if not new:
            break
        ident.update(new)
    xg_stats = None
    if "xgame" in rules_on and inp.get("xgame") and not inp["xgame"].get("error"):
        X = inp["xgame"]; xg = collections.Counter()
        for a in lifted:
            ws = W[a]
            if a in nc or not ws or len(ws) < XGAME_MIN_WORDS:
                continue
            xg["eligible"] += 1
            hit = X["sigs"].get(masked_sig(ws))
            if not hit:
                continue
            xg["match_any"] += 1
            xg["match_unique" if len(hit) == 1 else "match_many"] += 1
            r = xgame_identity(a, ws, inp)
            if r:
                xg["named_proven"] += 1
                if a not in ident:
                    ident[a] = {"name": r[0], "job": r[1], "rule": "crossgame", "evidence": r[2]}
                    xg["new_green_candidates"] += 1
        xg_stats = dict(xg); xg_stats.update({"ref_game": X["game"], "ref_bodies": X["bodies"], "ref_proven_names": len(X["proven"]),
                                              "ref_proven_from_funcmap": X.get("from_funcmap", 0), "ref_funcmap_ts": X.get("funcmap_ts", ""),
                                              "min_words": XGAME_MIN_WORDS})
    if "exact" in rules_on:                                               # exact semantics of small functions
        new = {}
        for a in lifted:
            ws = W[a]
            if a in ident or not ws or len(ws) > 16:
                continue
            r = exact_identity(a, ws, inp, ident)
            if r:
                new[a] = {"name": r[0], "job": r[1], "rule": "exact", "evidence": r[2]}
        ident.update(new)
    for rule in ("libsem", "leafsem"):                                     # semantic rules for longer / branchy bodies
        if rule not in rules_on:
            continue
        for a in lifted:
            ws = W[a]
            if a in ident or a in nc or not ws:
                continue
            r = sem_identity(rule, a, ws, inp)
            if r:
                ident[a] = {"name": r[0], "job": r[1], "rule": rule, "evidence": r[2]}
    MC = {a: match_one(a, bd[a], lifted[a], inp, W[a], BD[a][1]) for a in lifted if a not in nc}
    green = {a for a in ident if a in MC and MC[a][0] != "red" and verify_identity(a, W[a], inp, ident[a], ident)}
    inp["_green"] = green
    cg_rounds = []
    if "callgreen" in rules_on:
        for _ in range(30):
            new = {}
            for a in MC:
                if a in ident or MC[a][0] == "red":
                    continue
                r = callgreen_identity(a, W[a], inp, ident, green)
                if r:
                    new[a] = {"name": r[0], "job": r[1], "rule": "callgreen", "evidence": r[2]}
            if not new:
                break
            ident.update(new); green |= set(new); cg_rounds.append(len(new))
    rows, cnt, rules, reasons = [], collections.Counter(), collections.Counter(), collections.Counter()
    strings_n = 0
    identified = 0
    for a in sorted(lifted):
        lf = lifted[a]; e = bd[a]; ws = W[a]
        if a in nc:
            cnt["not_code"] += 1
            rows.append({"addr": f"0x{a:08X}", "end": f"0x{e:08X}", "size": e - a, "state": "not_code",
                         "why": "not code (proven): " + nc[a], "name": "", "job": "", "rule": "", "evidence": nc[a],
                         "hint": "", "file": lf[0], "line": lf[1], "strings": [], "checks": []})
            continue
        st, chk = MC[a]; chk = list(chk)
        if a in kept:
            chk.append(("code ref", True, kept[a]))
        idn = ident.get(a)
        okid = verify_identity(a, ws, inp, idn, ident) if idn else False
        identified += bool(okid)
        if st == "red":
            state = "red"; why = "; ".join(c[0] + ": " + c[2] for c in chk if not c[1])
            reasons[next(c[0] for c in chk if not c[1])] += 1
        elif okid:
            state = "green"; why = f"identified ({idn['rule']}) + all 5 match checks passed"; rules[idn["rule"]] += 1
        else:
            state = "yellow"; why = "matched, not identified yet" if not idn else "identity failed its re-check"
        cnt[state] += 1
        h = inp["hints"].get(a)
        strs = string_refs(ws, el, toc_of(inp, a)) if "strings" in rules_on else []
        if strs:
            strings_n += 1
        rows.append({"addr": f"0x{a:08X}", "end": f"0x{e:08X}", "size": e - a, "state": state, "why": why,
                     "name": idn["name"] if (idn and okid) else "", "job": idn["job"] if (idn and okid) else "",
                     "rule": idn["rule"] if (idn and okid) else "", "evidence": idn["evidence"] if (idn and okid) else "",
                     "hint": (f"{h[0]} ({h[1]})" if h else ""), "file": lf[0], "line": lf[1], "strings": strs,
                     "checks": [{"id": c[0], "ok": c[1], "detail": c[2]} for c in chk]})
    # original-list functions without an own body
    labels = {}
    for a, lf in lifted.items():
        for x in lf[7]:
            labels.setdefault(x, a)
    merged = missing = 0
    for a in sorted(set(orig) - set(lifted)):
        if a in labels:
            merged += 1
        else:
            missing += 1
            cnt["red"] += 1; reasons["body"] += 1
            rows.append({"addr": f"0x{a:08X}", "end": f"0x{orig[a]:08X}", "size": orig[a] - a, "state": "red",
                         "why": "body: in the original function list but no lifted body", "name": "", "job": "", "rule": "",
                         "evidence": "", "hint": "", "file": "", "line": 0, "strings": [], "checks": [{"id": "body", "ok": False, "detail": "missing"}]})
    total = cnt["green"] + cnt["yellow"] + cnt["red"]
    red_note = ""
    ra = sorted(int(r["addr"], 16) for r in rows if r["state"] == "red")
    if ra:
        inside = sum(1 for r in rows if r["state"] != "red" and ra[0] <= int(r["addr"], 16) <= ra[-1])
        real = sum(1 for r in rows if r["state"] == "red" and any(c["id"] == "M5 linked" and not c["ok"] and "untranslated" in c["detail"] for c in r["checks"]))
        red_note = (f"all {len(ra)} reds lie in 0x{ra[0]:08X}-0x{ra[-1]:08X}; {inside} non-red function(s) inside that range; "
                    f"{real} red bodies hold real untranslated words")
    ylw = [r for r in rows if r["state"] == "yellow"]
    nxt = next_rules(ylw, lifted, ident, W)
    summ = {"tool": DISPLAY_NAME, "version": VERSION, "game": g["key"], "title_id": g["title_id"], "title": g.get("title", ""),
            "total": total, "green": cnt["green"], "yellow": cnt["yellow"], "red": cnt["red"],
            "green_pct": round(100.0 * cnt["green"] / total, 2) if total else 0.0,
            "matched_pct": round(100.0 * (cnt["green"] + cnt["yellow"]) / total, 2) if total else 0.0,
            "green_by_rule": dict(rules.most_common()), "red_by_first_failed_check": dict(reasons.most_common()), "red_note": red_note,
            "not_code": {"count": cnt["not_code"], "excluded_from_total": True, "kept_because_referenced": len(kept),
                         "rule": "start in an ELF section without SHF_EXECINSTR + no OPD descriptor + no branch from executable code",
                         "sections": sorted({nc[a].split(" (")[0] for a in nc})[:12]},
            "identified": identified, "identified_pct": round(100.0 * identified / total, 2) if total else 0.0,
            "callgreen_rounds": cg_rounds,
            "rules_on": sorted(rules_on), "functions_with_string_refs": strings_n, "crossgame": xg_stats,
            "imports_named_without_handler": sum(1 for r in rows if r["state"] == "green" and r["rule"] == "import" and "no handler" in r["evidence"]),
            "orig_list": {"count": len(orig), "merged_into_other_body": merged, "missing": missing},
            "inputs": {"lifted_files": inp["files"], "lifted_bodies": len(lifted), "consumed_elf": inp["consumed"].path,
                       "consumed_sha1": inp["consumed"].sha1(), "runtime_elf": inp["runtime"].path, "runtime_sha1": inp["runtime"].sha1(),
                       "stable_bat": inp["bat"]["bat"], "stable_exe": inp["bat"]["exe"], "map": inp["map"],
                       "exe_dispatch_names": len(inp["linked"]) if inp["linked"] is not None else None,
                       "nid_table": inp["nid_file"], "nid_names": len(inp["nids"]), "import_stubs": len(inp["stubs"]),
                       "fi_roles": len(inp["roles"]), "user_verified_names": len(inp["user"])},
            "next_rules": nxt, "warning": NOT_PLAYABLE, "secs": round(time.time() - t0, 1),
            "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    return summ, rows


def next_rules(ylw, lifted, ident, W):
    """Measured candidate counts for rules that are not built yet (they only say how many yellows they COULD reach)."""
    callee_named = big = small = 0
    for r in ylw:
        a = int(r["addr"], 16); ws = W.get(a) or []
        o = outgoing(a, ws)
        if o and o & set(ident):
            callee_named += 1
        if len(ws) <= 16:
            small += 1
        else:
            big += 1
    return [
        {"rule": "string references (TOC/rodata strings read by the function)", "candidates": len(ylw),
         "note": "needs a TOC-relative string scan of the consumed ELF; the function map toc table holds 0 rows for this game"},
        {"rule": "named callees (calls at least one identified function)", "candidates": callee_named,
         "note": "evidence only (it says WHAT it uses, not its name); can name only with a second rule"},
        {"rule": "library signatures (libc / cellSpurs / cellGcm inline code, cross-game same normalized hash)", "candidates": len(ylw),
         "note": "SAUD Function Intelligence knowledge DB: grows as more roles are proven with tests"},
        {"rule": "small yellow functions (<= 16 words): exact-semantics rules (getter/setter/thunk)", "candidates": small,
         "note": "the cheapest next step; byte patterns like lwz r3,K(r3); blr"},
        {"rule": "large yellow functions (> 16 words)", "candidates": big, "note": "need string/signature/test rules"},
    ]


# ------------------------------------------------------------------------------------------------ run / cache
NO_MAP_NOTE = "No funcmap yet \u2014 click Run Function Identification"
_RES_CACHE = {}                                                      # [unified 2026-12-11] {path: (mtime, green, title_id)}


def title_of(g):
    """[unified 2026-12-11] the PS3 TITLE_ID of a game dict (title_id from PARAM.SFO / registry, else the key prefix)."""
    t = str(g.get("title_id") or "").strip().upper()
    if not t:
        t = re.split(r"[_@]", str(g.get("key") or ""))[0].upper()
    return t


def _map_meta(p):
    """(green, title_id) from a funcmap_result.json summary; cached by mtime (the files are 20-45 MB)."""
    mt = os.path.getmtime(p)
    hit = _RES_CACHE.get(p)
    if not hit or hit[0] != mt:
        sm = (HC.rj(p, {}) or {}).get("summary") or {}
        hit = (mt, int(sm.get("green") or 0), str(sm.get("title_id") or "").upper())
        _RES_CACHE[p] = hit
    return hit


def resolve_result(g, c=None):
    """[unified 2026-12-11] which funcmap_result.json belongs to this game:
    1) hub_cache/<exact key>/funcmap_result.json
    2) else the verified map with the MOST greens among hub_cache/<TITLE_ID>/ and hub_cache/<TITLE_ID>_*/ (same TITLE_ID
       inside the summary too), so a new workspace hash (e.g. BCES00301_312a78 vs BCES00301_c7ac8b) never falls back to 0%.
    Returns {"path", "how": exact|title_id|missing, "key": folder used, "title_id"}."""
    c = c or HC.cfg_paths()
    exact = os.path.join(c["cache"], g["key"], "funcmap_result.json")
    tid = title_of(g)
    if os.path.isfile(exact):
        return {"path": exact, "how": "exact", "key": g["key"], "title_id": tid}
    best = None
    try:
        names = sorted(os.listdir(c["cache"]))
    except OSError:
        names = []
    for n in names:
        u = n.upper()
        if not tid or not (u == tid or u.startswith(tid + "_")):
            continue
        p = os.path.join(c["cache"], n, "funcmap_result.json")
        if not os.path.isfile(p):
            continue
        try:
            mt, green, stid = _map_meta(p)
        except (OSError, ValueError):
            continue
        if stid and stid != tid:
            continue                                                 # never borrow another game's map
        cand = (green, mt, n, p)
        if best is None or cand > best:
            best = cand
    if best:
        return {"path": best[3], "how": "title_id", "key": best[2], "title_id": tid}
    return {"path": exact, "how": "missing", "key": g["key"], "title_id": tid}


def paths(g, c=None, write=False):
    """result = the map to READ (exact key, else the best same-TITLE_ID map); write=True -> always the exact key folder."""
    c = c or HC.cfg_paths()
    d = os.path.join(c["cache"], g["key"])
    res = os.path.join(d, "funcmap_result.json") if write else resolve_result(g, c)["path"]
    return {"result": res, "history": os.path.join(d, "funcmap_history.jsonl"),
            "changes": os.path.join(d, "funcmap_changes.jsonl")}


ST_CODE = {"green": 0, "yellow": 1, "red": 2, "not_code": 3}        # same colour codes as the hub Map (data = not code)


def _states(rows):
    return {r["addr"]: r["state"] for r in rows or []}


def diff_states(old, new, keep=200):
    """{"to_green": n, ..., "examples": {"to_green": [[addr, from], ...]}} between two {addr: state} maps."""
    out = {"to_" + k: 0 for k in ST_CODE}; ex = {"to_" + k: [] for k in ST_CODE}
    for a, st in new.items():
        was = old.get(a, "new")
        if was != st:
            out["to_" + st] += 1
            if len(ex["to_" + st]) < keep:
                ex["to_" + st].append([a, was])
    out["examples"] = ex
    return out


def log_change(p, kind, old_rows, rows, summ, steps_table=None):
    """append one 'what changed' entry (only when a function changed colour or this is the first run)."""
    d = diff_states(_states(old_rows), _states(rows))
    moved = sum(d["to_" + k] for k in ST_CODE)
    if old_rows and not moved and os.path.isfile(p["changes"]):
        return None
    e = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind, "version": VERSION, "first_run": not old_rows,
         "counts": {k: summ.get(k) for k in ("total", "green", "yellow", "red", "green_pct")}, "not_code": summ["not_code"]["count"],
         "moved": moved, **d}
    if steps_table:
        e["steps"] = steps_table
    with open(p["changes"], "a", encoding="utf-8") as f:
        f.write(json.dumps(e) + "\n")
    return e


_OV = {}


def overlay(g, c=None, since=0.0):
    """compact colours for the hub Map: {available, mtime, ts, summary, addr[], st[], name[], rule[]}; changed=False when
    the result file is not newer than `since`."""
    rs = resolve_result(g, c); p = rs["path"]
    if not os.path.isfile(p):
        return {"available": False, "game": g["key"], "title_id": rs["title_id"], "note": NO_MAP_NOTE, "can_run": True}
    mt = os.path.getmtime(p)
    if since and mt <= since:
        return {"available": True, "changed": False, "mtime": mt, "resolved": rs["how"], "map_key": rs["key"]}
    hit = _OV.get(p)
    if not hit or hit["mtime"] != mt:
        r = HC.rj(p, {}) or {}
        rows = r.get("rows", []); sm = r.get("summary", {})
        hit = {"available": True, "changed": True, "mtime": mt, "game": g["key"], "ts": sm.get("ts", ""),
               "summary": {k: sm.get(k) for k in ("total", "green", "yellow", "red", "green_pct", "matched_pct", "version", "green_by_rule")},
               "not_code": (sm.get("not_code") or {}).get("count", 0),
               "addr": [int(x["addr"], 16) for x in rows], "st": [ST_CODE.get(x["state"], 1) for x in rows],
               "name": [x.get("name", "") for x in rows], "rule": [x.get("rule", "") for x in rows]}
        _OV.clear(); _OV[p] = hit
    return dict(hit, game=g["key"], title_id=rs["title_id"], resolved=rs["how"], map_key=rs["key"], map_path=p)


def func_row(g, a, c=None):
    r = HC.rj(paths(g, c)["result"], {}) or {}
    k = f"0x{a:08X}"
    return next((x for x in r.get("rows", []) if x["addr"] == k), None)


def changes(g, c=None, limit=200):
    """'What changed' timeline: change entries (newest first) + the per-step green % history."""
    p = paths(g, c)
    ent = []
    if os.path.isfile(p["changes"]):
        with open(p["changes"], encoding="utf-8") as f:
            for ln in f:
                try:
                    ent.append(json.loads(ln))
                except ValueError:
                    pass
    return {"game": g["key"], "changes": ent[::-1][:limit], "history": history(g, c)[::-1][:limit],
            "note": "colours come from the funcmap result; green = identified by a rule + 5 byte checks. Not % playable."}


def _hist(p, summ, step=""):
    with open(p["history"], "a", encoding="utf-8") as f:
        d = {k: summ[k] for k in ("ts", "total", "green", "yellow", "red", "green_pct")}
        d["not_code"] = summ.get("not_code", {}).get("count", 0); d["version"] = VERSION
        if step:
            d["step"] = step
        f.write(json.dumps(d) + "\n")


def run(g, c=None, log=None):
    inp = load_inputs(g, c, log)
    summ, rows = build_map(g, inp, log)
    p = paths(g, c, write=True)                                     # [unified] a run always writes its own key folder
    old = (HC.rj(paths(g, c)["result"], {}) or {}).get("rows")
    HC.wj(p["result"], {"summary": summ, "rows": rows})
    log_change(p, "run", old, rows, summ)
    _hist(p, summ)
    return summ, rows, inp


def steps(g, c=None, log=None):
    """Re-run the map once per rule step (cumulative) and log each green % in funcmap_history.jsonl. Keeps the last result."""
    inp = load_inputs(g, c, log)
    p = paths(g, c, write=True)                                     # [unified] writes only its own key folder
    table, prev, prev_g = [], None, None
    for label, rs in STEPS:
        i2 = dict(inp); i2["rules"] = tuple(rs)
        summ, rows = build_map(g, i2, log)
        st = {r["addr"]: r["state"] for r in rows}
        moved = sum(1 for a, s_ in st.items() if s_ == "green" and (prev or {}).get(a) != "green") if prev is not None else None
        table.append({"step": label, "total": summ["total"], "green": summ["green"], "moved_to_green": moved,
                      "not_code": summ["not_code"]["count"], "green_pct": summ["green_pct"],
                      "identified": summ["identified"], "identified_pct": summ["identified_pct"]})
        _hist(p, summ, label)
        prev = st
    old = (HC.rj(p["result"], {}) or {}).get("rows")
    HC.wj(p["result"], {"summary": summ, "rows": rows})
    log_change(p, "steps", old, rows, summ, table)
    return {"steps": table, "final": {k: summ[k] for k in ("total", "green", "yellow", "red", "green_pct", "matched_pct", "green_by_rule")}}


def load_result(g, c=None):
    return HC.rj(paths(g, c)["result"], None)


def history(g, c=None):
    p = paths(g, c)["history"]
    out = []
    if os.path.isfile(p):
        for ln in open(p, encoding="utf-8"):
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
    return out


def steps10(pct):
    return {"reached": int(pct // 10) * 10, "next": min(100, int(pct // 10) * 10 + 10)}


# ------------------------------------------------------------------------------------------------ negative controls
def negatives(g, inp=None, c=None, log=None):
    """Fault injection on IN-MEMORY copies (no file is changed). Each fault must turn a clean green function non-green."""
    import copy
    inp = inp or load_inputs(g, c, log)
    summ, rows = build_map(g, inp)
    greens = [r for r in rows if r["state"] == "green" and r["size"] >= 8]
    out = []
    if not greens:
        return {"ok": False, "rows": [], "note": "no clean green function to inject faults into"}
    pick = greens[len(greens) // 2]
    bl_pick = next((r for r in greens if any(c_["id"] == "M3 calls" and c_["detail"].split()[0] not in ("0",) for c_ in r["checks"])), pick)
    def state_of(inp2, addr):
        _, rr = build_map(g, inp2)
        return next((r["state"] for r in rr if r["addr"] == addr), "absent")
    def flip(inp2, addr, off=0):
        el = inp2["runtime"]; a = int(addr, 16); s = el.seg_of(a); o = s[2] + a - s[0] + off
        b = bytearray(el.b); b[o] ^= 0x01; inp2["runtime"] = Elf(el.path, bytes(b))
    cases = []
    i1 = dict(inp); flip(i1, pick["addr"]); cases.append(("flip 1 byte of the runtime ELF", pick["addr"], i1))
    pk2 = next((r for r in greens if int(r["addr"], 16) in inp["orig"]), pick)
    i2 = dict(inp); i2["lifted"] = {k: v for k, v in inp["lifted"].items() if k != int(pk2["addr"], 16)}
    cases.append(("remove the lifted function (it is in the original function list)", pk2["addr"], i2))
    i3 = dict(inp); i3["linked"] = set(inp["linked"] or ()) - {int(pick["addr"], 16)}
    cases.append(("drop it from the exe dispatcher table", pick["addr"], i3))
    i4 = dict(inp); a4 = int(bl_pick["addr"], 16); lf = list(inp["lifted"][a4]); lf[6] = list(lf[6]); 
    if lf[6]:
        lf[6][-1] ^= 0x10
    else:
        lf[2] += 1
    i4["lifted"] = dict(inp["lifted"]); i4["lifted"][a4] = lf
    cases.append(("change one call target / line in the lifted C", bl_pick["addr"], i4))
    for nm, addr, i_ in cases:
        st = state_of(i_, addr)
        out.append({"fault": nm, "addr": addr, "clean": "green", "faulty": st, "caught": st != "green"})
    # fake names: a yellow function with a typed-in name must stay non-green
    ylw = next((r for r in rows if r["state"] == "yellow"), None)
    if ylw:
        a = int(ylw["addr"], 16)
        i5 = dict(inp); i5["user"] = dict(inp["user"])
        bd = bounds(inp["lifted"], inp["orig"], inp["consumed"]); ws = inp["consumed"].words(a, (bd[a][0] - a) // 4)
        fake = {"name": "cellFakeFunction", "rule": "import", "job": "fake", "evidence": "typed in"}
        ok_fake = verify_identity(a, ws, inp, fake, {})
        out.append({"fault": "fake import name on a yellow function (re-check)", "addr": ylw["addr"], "clean": "yellow",
                    "faulty": "green" if ok_fake else "rejected", "caught": not ok_fake})
        fake2 = {"name": f"wrap_cellPadInit", "rule": "wrapper", "target": 0x12345678}
        ok2 = verify_identity(a, ws, inp, fake2, {})
        out.append({"fault": "fake wrapper name pointing at an unrelated target", "addr": ylw["addr"], "clean": "yellow",
                    "faulty": "green" if ok2 else "rejected", "caught": not ok2})
    # a renamed import (name text changed) must not pass the NID hash re-check
    imp = next((r for r in rows if r["state"] == "green" and r["rule"] == "import"), None)
    if imp:
        a = int(imp["addr"], 16)
        i6 = dict(inp); allm = dict(inp.get("nids_extra", {})); allm.update(inp.get("nids_base", inp["nids"]))
        nid = next(k for k, v in allm.items() if v == imp["name"])
        for key in ("nids", "nids_base", "nids_extra"):
            if key in inp:
                i6[key] = dict(inp[key])
                if nid in i6[key]:
                    i6[key][nid] = allm[nid] + "X"
        st = state_of(i6, imp["addr"])
        out.append({"fault": "import name text changed (NID hash no longer matches)", "addr": imp["addr"], "clean": "green",
                    "faulty": st, "caught": st != "green"})
    # a fake code pointer (OPD pair) written into a not-code region must pull that body back into the map
    ncr = [r for r in rows if r["state"] == "not_code"]
    if len(ncr) >= 2:
        tgt, host = int(ncr[0]["addr"], 16), int(ncr[-1]["addr"], 16)
        toc = inp.get("module_toc") or next(iter((inp.get("tocs") or {0: 0}).values()))
        el = inp["consumed"]; sg = el.seg_of(host); o = sg[2] + host - sg[0]
        b = bytearray(el.b); struct.pack_into(">II", b, o, tgt, toc)
        i7 = dict(inp); i7["consumed"] = Elf(el.path, bytes(b))
        st = state_of(i7, ncr[0]["addr"])
        out.append({"fault": f"fake OPD (0x{tgt:08X}, toc 0x{toc:08X}) written at 0x{host:08X} inside a not-code region",
                    "addr": ncr[0]["addr"], "clean": "not_code", "faulty": st, "caught": st != "not_code"})
    # exact-rule near miss on real data: one middle word -> mftb r3 (unmodelled), in BOTH ELF copies (bytes still match)
    ex = next((r for r in rows if r["state"] == "green" and r["rule"] == "exact" and r["size"] >= 12), None)
    if ex:
        a = int(ex["addr"], 16); wsx = inp["consumed"].words(a, ex["size"] // 4)
        js = [j for j, w in enumerate(wsx) if not _bt(w, a + 4 * j) and w != BLR] or [len(wsx) // 2]
        mid = a + 4 * js[len(js) // 2]                                         # a non-branch word: bytes/calls stay matched
        i8 = dict(inp)
        for k in ("consumed", "runtime"):
            el = inp[k]; sg = el.seg_of(mid); bb = bytearray(el.b); struct.pack_into(">I", bb, sg[2] + mid - sg[0], 0x7C6C42E6)
            i8[k] = Elf(el.path, bytes(bb))
        _, rr = build_map(g, i8)
        r8 = next((r for r in rr if r["addr"] == ex["addr"]), {})
        out.append({"fault": f"exact near miss: word 0x{mid:08X} -> mftb r3 in both ELF copies", "addr": ex["addr"], "clean": f"green ({ex['name']})",
                    "faulty": f"{r8.get('state')} {r8.get('rule') or ''}".strip(), "caught": not (r8.get("state") == "green" and r8.get("rule") == "exact")})
    # two-evidence propagation: one callee made red must take the caller off green; a fake role name must be rejected
    cg = next((r for r in rows if r["state"] == "green" and r["rule"] == "callgreen"), None)
    if cg:
        callee = int(re.search(r"0x([0-9A-F]{8}) ", cg["evidence"].split("green: ", 1)[1]).group(1), 16)
        i9 = dict(inp); flip(i9, f"0x{callee:08X}")
        st = state_of(i9, cg["addr"])
        out.append({"fault": f"callee 0x{callee:08X} made red (1 byte flipped in runtime ELF)", "addr": cg["addr"], "clean": "green", "faulty": st,
                    "caught": st != "green"})
    if ylw:
        a = int(ylw["addr"], 16); bd = bounds(inp["lifted"], inp["orig"], inp["consumed"]); ws = inp["consumed"].words(a, (bd[a][0] - a) // 4)
        i10 = dict(inp); i10["_green"] = set()
        ok3 = verify_identity(a, ws, i10, {"name": "role_wrapper_of_cellPadInit", "rule": "callgreen"}, {})
        out.append({"fault": "fake two-evidence role name on a yellow function", "addr": ylw["addr"], "clean": "yellow",
                    "faulty": "green" if ok3 else "rejected", "caught": not ok3})
    # semantic rules: mutated copies (bytes changed in BOTH ELF copies, so the byte checks still pass) must lose the identity
    ident_g = {int(r["addr"], 16): {"name": r["name"], "rule": r["rule"]} for r in rows if r.get("rule")}
    inp_g = dict(inp, _green={int(r["addr"], 16) for r in rows if r["state"] == "green"})
    for rule in ("libsem", "leafsem", "exact"):                            # callgreen is structural: covered by the callee-red control
        picks = [r for r in rows if r["state"] == "green" and r["rule"] == rule][:3]
        for pk in picks:
            a = int(pk["addr"], 16); wsx = inp["consumed"].words(a, pk["size"] // 4)
            cand = [j for j, w in enumerate(wsx) if not _bt(w, a + 4 * j) and w not in (BLR, NOP) and (w >> 26) not in (19,)]
            if not cand:
                continue
            idn = {"name": pk["name"], "rule": rule, "target": None, "job": pk["job"]}
            if not verify_identity(a, wsx, inp_g, idn, ident_g):          # baseline must re-verify unmutated
                continue
            order = cand[len(cand) // 2:] + cand[:len(cand) // 2]
            for j in order[:4]:                                       # an equivalent mutant is reported, then the next word is tried
                w = wsx[j]
                mw = w ^ (0x4 if (w >> 26) in (14, 15, 24, 25, 26, 27, 28, 29, 32, 34, 36, 38, 40, 42, 44, 7, 10, 11, 12, 13) else 0x800)
                ws2 = list(wsx); ws2[j] = mw
                ok_m = verify_identity(a, ws2, inp_g, idn, ident_g)
                eqv = equivalent_mutant(wsx, j) if ok_m else ""
                row = {"fault": f"{rule}: word 0x{a + 4 * j:08X} {w:08X} -> {mw:08X} (mutated copy, both ELF copies)", "addr": pk["addr"],
                       "clean": f"green ({pk['name'][:40]})", "caught": not ok_m}
                if not ok_m:
                    row["faulty"] = "rejected"
                elif eqv:
                    row["faulty"] = "still green: equivalent mutant (" + eqv + ")"; row["equivalent"] = True
                else:
                    row["faulty"] = "still green: mutated copy still re-derives the same identity"
                out.append(row)
                if not eqv:
                    break
    if ylw:
        a = int(ylw["addr"], 16); bd = bounds(inp["lifted"], inp["orig"], inp["consumed"]); ws = inp["consumed"].words(a, (bd[a][0] - a) // 4)
        for rule, nm in (("libsem", f"memcpy_{a:08X}"), ("leafsem", f"leaf2p_{a:08X}_00000000")):
            okf = verify_identity(a, ws, inp, {"name": nm, "rule": rule}, {})
            out.append({"fault": f"fake {rule} name on a yellow function", "addr": ylw["addr"], "clean": "yellow",
                        "faulty": "green" if okf else "rejected", "caught": not okf})
    real = [r for r in out if not r.get("equivalent")]
    return {"ok": all(r["caught"] for r in real), "caught": sum(r["caught"] for r in real), "total": len(real),
            "equivalent_mutants": len(out) - len(real), "rows": out,
            "note": "in-memory copies only; no game file, exe or bat was changed. An equivalent mutant is a change that provably "
                    "cannot alter behaviour (its result only feeds a cache hint, or is overwritten unread); it is listed, not counted, "
                    "and the next word of the same function is mutated instead"}


def equivalent_mutant(ws, j):
    """Conservative proof that mutating D-form word j cannot change behaviour: its destination register is, in straight-line
    order, read only by dcbt/dcbtst (cache hints) and then overwritten by a load/addi that does not read it. '' = not proven."""
    w = ws[j]; op = w >> 26
    if op == 31 and ((w >> 1) & 0x3FF) in (278, 246) and not (w >> 21) & 31:
        return "the word is a dcbt/dcbtst cache hint: no architectural effect"
    if op not in (14, 15):                                           # addi / addis only
        return ""
    rt = (w >> 21) & 31; hint = False
    for k in range(j + 1, len(ws)):
        x = ws[k]; o = x >> 26; a_ = (x >> 16) & 31; b_ = (x >> 11) & 31; s_ = (x >> 21) & 31
        if _bt(x, 0) is not None or o in (16, 18, 19):
            return ""                                                # control flow: stop, not proven
        if o == 31 and ((x >> 1) & 0x3FF) in (278, 246) and not s_:
            if rt in (a_, b_):
                hint = True
            continue
        if o == 31 and ((x >> 1) & 0x3FF) in (467, 339):            # mtspr reads rS only / mfspr writes rT
            if ((x >> 1) & 0x3FF) == 467 and s_ == rt:
                return ""
            if ((x >> 1) & 0x3FF) == 339 and s_ == rt:
                return "result only fed a cache hint, then overwritten" if hint else "result overwritten unread"
            continue
        if o in (14, 15, 32, 34, 40, 42, 58) and s_ == rt and (a_ != rt or (o in (14, 15) and a_ == 0)):
            return "result only fed a cache hint, then overwritten" if hint else "result overwritten unread"
        if rt in (a_, b_, s_):
            return ""
    return ""



# ------------------------------------------------------------------------------------------------ window
def serve(gkey="", port=0, window=True):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    token = secrets.token_hex(8)
    busy = threading.Lock()
    c = HC.cfg_paths()
    gm = {}

    def game(k):
        k = k or gkey or HC.default_game_key(c)          # [generic] was "BLJM60313"
        if k not in gm:
            gm[k] = resolve_game(k, c)
        return gm[k]

    def handle(method, path, q):
        g = game(q.get("game"))
        if path == "/api/summary":
            r = load_result(g, c)
            if not r:
                return {"error": "no result yet: press Run"}
            s = r["summary"]; s["steps"] = steps10(s["green_pct"]); s["history"] = history(g, c)[-30:]
            return s
        if path == "/api/rows":
            r = load_result(g, c) or {"rows": []}
            st = q.get("state", "all"); txt = (q.get("q") or "").lower()
            rows = [x for x in r["rows"] if (st == "all" or x["state"] == st) and
                    (not txt or txt in x["addr"].lower() or txt in x["name"].lower() or txt in x["hint"].lower() or txt in x["rule"])]
            off = int(q.get("offset") or 0); lim = min(500, int(q.get("limit") or 200))
            return {"total": len(rows), "rows": [{k: v for k, v in x.items() if k != "checks"} for x in rows[off:off + lim]]}
        if path == "/api/func":
            r = load_result(g, c) or {"rows": []}
            a = int(q.get("addr"), 16)
            return next((x for x in r["rows"] if int(x["addr"], 16) == a), {"error": "not found"})
        if method == "POST" and path in ("/api/run", "/api/negatives"):
            if not busy.acquire(blocking=False):
                return {"error": "already running"}
            try:
                if path == "/api/run":
                    s, _, _ = run(g, c); return s
                return negatives(g, c=c)
            finally:
                busy.release()
        return {"error": f"unknown {method} {path}"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, data, ctype="application/json; charset=utf-8"):
            b = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b)

        def _go(self, method):
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if q.get("t") != token:
                return self._send(403, {"error": "bad token"})
            if u.path == "/":
                with open(UI, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if method == "POST":
                n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n)
            try:
                self._send(200, handle(method, u.path, q))
            except Exception as e:
                self._send(200, {"error": f"{e.__class__.__name__}: {e}"})

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    url = "http://127.0.0.1:%d/?t=%s" % (srv.server_address[1], token) + (f"&game={gkey}" if gkey else "")
    print(url, flush=True)
    if window:
        import hub_tools_app as TA
        threading.Timer(0.5, TA.open_window, (url, os.path.join(HERE, "hub_cache"))).start()
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    return 0


# ------------------------------------------------------------------------------------------------ CLI
def _print(obj, as_json):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if as_json:
        print(json.dumps(obj, indent=1, ensure_ascii=False)); return
    for k, v in obj.items():
        print(f"{k}: {json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="run", choices=["run", "steps", "summary", "func", "negatives", "ui"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--game", default="", help="game key or title id (default: last used, else the first found)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-window", action="store_true")
    a = ap.parse_args(argv)
    log = lambda *x: print(*x, file=sys.stderr, flush=True)
    try:
        if a.cmd == "ui":
            return serve(a.game, window=not a.no_window)
        c = HC.cfg_paths(); g = resolve_game(a.game or HC.default_game_key(c), c)
        if a.cmd == "run":
            s, _, _ = run(g, c, log); s["steps"] = steps10(s["green_pct"]); _print(s, a.json); return 0
        if a.cmd == "steps":
            _print(steps(g, c, log), a.json); return 0
        if a.cmd == "summary":
            r = load_result(g, c)
            if not r:
                raise RuntimeError("no result yet: run `hub_funcmap.py run` first")
            _print(r["summary"], a.json); return 0
        if a.cmd == "func":
            r = load_result(g, c) or {"rows": []}; ad = int(a.arg, 16)
            _print(next((x for x in r["rows"] if int(x["addr"], 16) == ad), {"error": "not found"}), a.json); return 0
        if a.cmd == "negatives":
            _print(negatives(g, c=c, log=log), a.json); return 0
    except Exception as e:
        _print({"error": f"{e.__class__.__name__}: {e}"}, True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
