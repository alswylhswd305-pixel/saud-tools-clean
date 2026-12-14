# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure standard-library MCP server over stdio (newline-delimited JSON-RPC 2.0). No GUI, no network.

Tools (all read-only except forge_propose_name, which only appends a DRAFT line under runs/drafts/):
  forge_function, forge_list_yellow, forge_strings, forge_callers, forge_c, forge_propose_name, forge_verify_table
"""
import datetime, json, os, re, sys, threading

from . import __version__, safety

PROTOCOL = "2025-06-18"
RO = {"readOnlyHint": True, "destructiveHint": False}
ADDR = {"type": "string", "description": "function address in hex, e.g. 0x0001022C"}

TOOLS = [
    {"name": "forge_function", "description": "Funcmap row, TOC, size, state, hint, veneer class and counts for one function.",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_list_yellow", "description": "List yellow (not yet identified) functions, paged and filterable.",
     "inputSchema": {"type": "object", "properties": {"offset": {"type": "integer"}, "limit": {"type": "integer"},
                     "min_size": {"type": "integer"}, "has_strings": {"type": "boolean"}}}, "annotations": RO},
    {"name": "forge_strings", "description": "Strings referenced by a function (funcmap + CellScope).",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_callers", "description": "Callers and callees of a function from our own ELF call scan, with proven names.",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_c", "description": "Enriched C for a function (latest bundle, else latest Ghidra output, else veneer template).",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_propose_name", "description": "Record a DRAFT name with evidence under runs/drafts/. Never marks green; Saud approves merges.",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR, "name": {"type": "string"}, "evidence": {"type": "string"},
                     "proposer": {"type": "string"}}, "required": ["addr", "name", "evidence"]},
     "annotations": {"readOnlyHint": False, "destructiveHint": False}},
    {"name": "forge_verify_table", "description": "Run the jump-table proof on Ghidra's switch tables for a function.",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    # --- added 2026-12-13 (staged; needs Saud's OK before the live forge) ---
    {"name": "forge_disasm", "description": "Word-by-word PPC listing of a function body (own decoder; inline tables show as .long).",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR, "end": {"type": "string"}, "max_words": {"type": "integer"}},
                     "required": ["addr"]}, "annotations": RO},
    {"name": "forge_class_of", "description": "C++ class of a function from the ELF's own RTTI + vtables (facts only).",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_blocker", "description": "Why a function is still yellow: last proof stage/reason from the attempts logs, plus root blockers.",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_classify", "description": "Evidence-backed category / proof level of a yellow function (classification file).",
     "inputSchema": {"type": "object", "properties": {"addr": ADDR}, "required": ["addr"]}, "annotations": RO},
    {"name": "forge_progress", "description": "Classified / proven / remaining per split half versus the recorded baseline.",
     "inputSchema": {"type": "object", "properties": {}}, "annotations": RO},
]

NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,80}$")


def _addr(v):
    return int(str(v), 16)


class Server:
    def __init__(self, ctx):
        self.ctx = ctx
        self._c = None
        self._jt = None
        self.lock = threading.Lock()

    # ---- tools -----------------------------------------------------------------
    def t_forge_function(self, addr):
        from . import veneer
        a = _addr(addr)
        r = self.ctx.fm.row(a) or self.ctx.fm.containing(a)
        if not r:
            return {"error": "no funcmap row at 0x%08X" % a}
        a = int(r["addr"], 16)
        ce, cr = self.ctx.calls()
        return {"addr": r["addr"], "end": r["end"], "size": r["size"], "state": r["state"], "name": r["name"], "why": r["why"],
                "rule": r["rule"], "hint": r["hint"], "toc": "0x%X" % self.ctx.toc_for(a), "callers": len(cr.get(a, [])),
                "callees": len(ce.get(a, [])), "strings": len(self.ctx.strings_of(a)),
                "veneer": veneer.classify(self.ctx.elf, a, r["size"]) if r["size"] == 8 else None}

    def t_forge_list_yellow(self, offset=0, limit=50, min_size=0, has_strings=None):
        ys = [r for r in self.ctx.fm.yellow() if r["size"] >= (min_size or 0)]
        if has_strings is not None:
            ys = [r for r in ys if bool(r["strings"]) == bool(has_strings)]
        limit = max(1, min(int(limit or 50), 500))
        page = ys[int(offset or 0):int(offset or 0) + limit]
        return {"total": len(ys), "offset": int(offset or 0), "items": [{"addr": r["addr"], "size": r["size"], "hint": r["hint"]} for r in page]}

    def t_forge_strings(self, addr):
        a = _addr(addr)
        return {"addr": "0x%08X" % a, "strings": self.ctx.strings_of(a)}

    def t_forge_callers(self, addr):
        a = _addr(addr)
        ce, cr = self.ctx.calls()
        f = lambda x: {"addr": "0x%08X" % x, "name": self.ctx.label(x), "state": (self.ctx.fm.row(x) or {}).get("state")}
        return {"addr": "0x%08X" % a, "callers": [f(x) for x in cr.get(a, [])], "callees": [f(x) for x in ce.get(a, [])]}

    def t_forge_c(self, addr):
        from . import enrich, veneer
        a = _addr(addr)
        hits = sorted(__import__("glob").glob(os.path.join(self.ctx.root, "runs", "*", "bundles", "%08X.c" % a)))
        if hits:
            with open(hits[-1], encoding="utf-8") as f:
                return {"addr": "0x%08X" % a, "source": "bundle", "path": hits[-1], "c": f.read()}
        if self._c is None:
            self._c = self.ctx.latest_c()
        if a in self._c:
            c, st, _ = enrich.enrich_c(self.ctx, a, self._c[a]["c"])
            return {"addr": "0x%08X" % a, "source": "ghidra+enrich", "c": c, "stats": st}
        r = self.ctx.fm.row(a)
        if r and r["size"] == 8:
            v = veneer.classify(self.ctx.elf, a, 8)
            if v.get("c"):
                return {"addr": "0x%08X" % a, "source": "veneer", "c": v["c"], "kind": v["kind"]}
        return {"addr": "0x%08X" % a, "error": "no C yet; run: python -m forge decompile --addr 0x%08X" % a}

    def t_forge_propose_name(self, addr, name, evidence, proposer="mcp"):
        a = _addr(addr)
        if not NAME_RE.match(name or ""):
            return {"error": "name must match [A-Za-z_][A-Za-z0-9_]{1,80}"}
        if not (evidence or "").strip():
            return {"error": "evidence is required"}
        r = self.ctx.fm.row(a)
        if not r:
            return {"error": "no funcmap row at 0x%08X" % a}
        day = datetime.datetime.now().strftime("%Y%m%d")
        path = safety.safe_path(os.path.join(self.ctx.root, "runs", "drafts", "names_draft_%s.jsonl" % day), self.ctx.root)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        line = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "addr": "0x%08X" % a, "state_now": r["state"],
                "draft_name": name, "evidence": evidence[:2000], "proposer": str(proposer)[:40], "status": "DRAFT - needs Saud approval"}
        with self.lock, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=True) + "\n")
        return {"ok": True, "draft_file": path, "status": line["status"]}

    def t_forge_verify_table(self, addr):
        from . import jumptables
        a = _addr(addr)
        p = self.ctx.cfg["paths"]
        if self._jt is None:
            G = {}
            if p.get("ghidra_tables") and os.path.exists(p["ghidra_tables"]):
                with open(p["ghidra_tables"], encoding="utf-8") as f:
                    for l in f:
                        x = json.loads(l)
                        G[int(x["func"], 16)] = x
            labels = jumptables.load_labels(p["labels_scan"]) if p.get("labels_scan") and os.path.exists(p["labels_scan"]) else None
            self._jt = (G, jumptables.Verifier(self.ctx.elf, labels))
        G, V = self._jt
        r = self.ctx.fm.row(a)
        if not r:
            return {"error": "no funcmap row at 0x%08X" % a}
        x = G.get(a)
        if not x or not x.get("tables"):
            return {"addr": "0x%08X" % a, "tables": [], "note": "no Ghidra switch table recorded for this function"}
        e, toc = int(r["end"], 16), self.ctx.toc_for(a)
        out = []
        for tb in x["tables"]:
            ok, res = V.verify_one(a, e, toc, int(tb["switch"], 16), [int(v, 16) for v in tb["cases"]])
            out.append({"switch": tb["switch"], "accepted": ok, "reason": None if ok else res,
                        "n": res["n"] if ok else None, "guard": res.get("guard") if ok else None})
        return {"addr": "0x%08X" % a, "tables": out}

    # ---- added 2026-12-13 --------------------------------------------------------
    def t_forge_disasm(self, addr, end=None, max_words=600):
        from . import ppcdis
        a = _addr(addr)
        r = self.ctx.fm.row(a) or self.ctx.fm.containing(a)
        e = _addr(end) if end else (int(r["end"], 16) if r else a + 64)
        n = max(1, min(int(max_words or 600), 4000))
        e = min(e, a + 4 * n)
        return {"addr": "0x%08X" % a, "end": "0x%08X" % e, "state": (r or {}).get("state"), "listing": ppcdis.listing(self.ctx.elf, a, e)}

    def t_forge_class_of(self, addr):
        a = _addr(addr)
        rt = self.ctx.rtti()
        c = rt.classes_of(a)
        return {"addr": "0x%08X" % a, "rtti": c, "scan": rt.summary(),
                "note": None if c else "not listed in any RTTI-named vtable (no class fact; not proof of anything else)"}

    def t_forge_blocker(self, addr):
        a = _addr(addr)
        r = self.ctx.fm.row(a)
        if not r:
            return {"error": "no funcmap row at 0x%08X" % a}
        last = self.ctx.final_states().get("0x%08X" % a)
        cl = self.ctx.classification().get("0x%08X" % a) or {}
        return {"addr": "0x%08X" % a, "state_in_map": r["state"], "last_attempt": last,
                "proven_ready_green_on_side_map": cl.get("proven_ready_green"), "root_blockers": cl.get("root_blockers"),
                "logs": self.ctx.cfg["paths"].get("attempts_logs")}

    def t_forge_classify(self, addr):
        a = _addr(addr)
        cl = self.ctx.classification().get("0x%08X" % a)
        if not cl:
            return {"addr": "0x%08X" % a, "error": "not in the classification file (only the split yellows are classified)"}
        return cl

    def t_forge_progress(self):
        return self.ctx.progress()

    # ---- JSON-RPC --------------------------------------------------------------
    def handle(self, msg):
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            res = {"protocolVersion": params.get("protocolVersion") or PROTOCOL, "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "saud-ps3-forge", "version": __version__}}
        elif method in ("notifications/initialized", "initialized") or (method or "").startswith("notifications/"):
            return None
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            fn = getattr(self, "t_" + str(name), None)
            if not fn or name not in {t["name"] for t in TOOLS}:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool: %s" % name}}
            try:
                out = fn(**args)
                isErr = isinstance(out, dict) and "error" in out
            except Exception as ex:  # report, never crash the server
                out, isErr = {"error": "%s: %s" % (type(ex).__name__, ex)}, True
            res = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=True)}], "isError": isErr}
        else:
            if mid is None:
                return None
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}
        return {"jsonrpc": "2.0", "id": mid, "result": res}

    def serve(self, fin=None, fout=None):
        fin = fin or sys.stdin
        fout = fout or sys.stdout
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                fout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n")
                fout.flush()
                continue
            r = self.handle(msg)
            if r is not None:
                fout.write(json.dumps(r, ensure_ascii=True) + "\n")
                fout.flush()


def main(ctx):
    sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
    Server(ctx).serve()
