# Copyright (C) 2026 Saud Hamad Alsuwailih (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One shared read-only view of a game: ELF + funcmap + CellScope cache + call graph + latest C output."""
import bisect, glob, json, os, random

from . import config, elfio, funcmap_io, safety
from .ppcbits import branch

OPD_DEFAULT = None


class Context:
    def __init__(self, cfg=None, need_cellscope=False, log=print):
        self.cfg = cfg or config.load()
        p = self.cfg["paths"]
        self.root = p["forge_root"]
        self.log = log
        self.elf = elfio.Elf(p["elf"])
        self.elf_sha = self.elf.sha256()
        self.fm = funcmap_io.Funcmap(p["funcmap"])
        self.cs = None
        self._calls = None
        self._opd = None
        if need_cellscope:
            self.load_cellscope()

    # ---- CellScope -------------------------------------------------------------
    def load_cellscope(self):
        if self.cs is None:
            from . import cs_adapter
            self.cs, self.cs_cache, _ = cs_adapter.load_or_run(self.cfg, self.elf_sha, self.log)
        return self.cs

    # ---- TOC per function (from .opd descriptors; same rule as the T-263 sample) -
    def opd(self):
        """code -> toc from the .opd range CellScope found (fallback: the Ratchet range measured in T-263)."""
        if self._opd is None:
            rng = (self.cs or {}).get("opd_range") or ["00805AA8", "008380E8"]
            self._opd = self.elf.opd_entries(int(rng[0], 16), int(rng[1], 16))
            self._opd_keys = sorted(self._opd)
        return self._opd

    def toc_values(self):
        if not hasattr(self, "_tocv"):
            self._tocv = set(self.opd().values())
        return self._tocv

    def toc_for(self, a):
        m = self.opd()
        if a in m:
            return m[a]
        i = bisect.bisect_right(self._opd_keys, a) - 1
        return m[self._opd_keys[i]] if i >= 0 else int((self.cs or {}).get("toc_base") or "8400E8", 16)

    # ---- call graph from our own ELF bytes over every funcmap body ---------------
    def calls(self):
        if self._calls is None:
            callees, callers = {}, {}
            for r in self.fm.rows:
                if r["state"] == "not_code":
                    continue
                a, e = int(r["addr"], 16), int(r["end"], 16)
                ws = self.elf.words(a, (e - a) // 4) or []
                out = set()
                for i, w in enumerate(ws):
                    q = a + 4 * i
                    br = branch(w, q)
                    if not br or br[0] != "b" or br[1] is None:
                        continue
                    t = br[1]
                    if br[2] or not (a <= t < e):          # bl anywhere, or b leaving the body (tail call)
                        tr = self.fm.containing(t)
                        if tr is None:
                            continue
                        ts = int(tr["addr"], 16)
                        if ts == a:
                            continue
                        out.add(ts)
                callees[a] = sorted(out)
                for t in out:
                    callers.setdefault(t, set()).add(a)
            self._calls = (callees, {k: sorted(v) for k, v in callers.items()})
        return self._calls

    def label(self, a):
        n = self.fm.name_of(a)
        if n:
            return n
        if self.cs:
            imp = self.cs["imports"].get("%08X" % a)
            if imp:
                return imp["name"] or imp["label"]
        return None

    # ---- strings --------------------------------------------------------------
    def string_at(self, a):
        if self.cs:
            t = self.cs["strings"].get("%08X" % a)
            if t:
                return t
        return self.elf.printable_string(a)

    def strings_of(self, a):
        r = self.fm.row(a)
        out = []
        for s in (r or {}).get("strings") or []:
            out.append(s if isinstance(s, str) else json.dumps(s))
        if self.cs:
            f = self.cs["functions"].get("%08X" % a)
            for sa, t in (f or {}).get("strings", []):
                if t not in out:
                    out.append(t)
        return out

    # ---- samples --------------------------------------------------------------
    def sample_yellow(self, n=50, seed=20261211):
        """Same rule as the T-263 trial: random.Random(seed).sample(yellow rows in file order, n)."""
        return random.Random(seed).sample(self.fm.yellow(), n)

    # ---- latest Ghidra C output -------------------------------------------------
    def latest_c(self):
        best = {}
        for jl in sorted(glob.glob(os.path.join(self.root, "runs", "*", "decomp", "decomp.jsonl"))):
            with open(jl, encoding="utf-8") as f:
                for line in f:
                    try:
                        x = json.loads(line)
                    except ValueError:
                        continue
                    if x.get("ok"):
                        best[int(x["func"], 16)] = x
        return best

    def latest_enriched(self, a):
        hits = sorted(glob.glob(os.path.join(self.root, "runs", "*", "bundles", "%08X.json" % a)))
        if hits:
            with open(hits[-1], encoding="utf-8") as f:
                return json.load(f)
        return None
