# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge audit-lifted <dir>: static audit of ps3recomp-generated / HLE C and C++ sources (nothing is compiled or run).

Four rules, each reported with file, line, rule, confidence (high / medium / low), message and the source line:

  GUEST_PTR_AS_HOST   a guest effective address (a PPU register value ctx->gpr[N] / ctx->r[N], or a u32 value named like
                      an address) is cast to a host pointer and dereferenced / passed on without translation through
                      vm_base / mem_base / vm_ptr / g2h / vm_read* / vm_write*.
  MISSING_BSWAP       a 2-, 4- or 8-byte host load or store through a translated guest address (vm_base + ea, mem_base(..),
                      vm_ptr(..), g2h(..)) or a memcpy of 2/4/8 bytes from/to guest memory, with no byte swap on the same
                      statement (bswap*, __builtin_bswap*, _byteswap_*, be16/be32/be64, read_be*/write_be*, vm_read*/vm_write*).
                      The PS3 is big-endian; the PC host is little-endian.
  SELF_STUB_CALL      a library/PRX calls its own entry: (a) lifted code calls ps3_hle_call(NID) for a NID that the same
                      source tree declares as its OWN export (PRX_EXPORT(0xNID, fn), a /* export NID 0x... */ marker, or
                      --exports FILE): double translation through the import stub, or (b) an HLE
                      entry point (cell* / sce* / sys_*) calls another entry point defined in the same tree with a host
                      address (&local or a local array) as an argument.
  UNREGISTERED_NID    ps3_hle_call(0xNID...) for a NID with no registered HLE handler. Handlers are read from --hle-handlers
                      (JSON list / dict keys / one NID per text line) and from registrations found in <dir>
                      (ps3_hle_register(0xNID, ..), REG_FNID(lib, 0xNID, ..), HLE_HANDLER(0xNID, ..), {0xNID, fn} tables).

Heuristic and conservative: a finding is a candidate for review, never an automatic fix. Original code (clean room).
"""
import json, os, re

EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".inl")
TRANSLATE = re.compile(r"\b(vm_base|g_vm_base|mem_base|vm_ptr|vm_addr|g2h|guest_to_host|gptr|vm_read\w*|vm_write\w*|vm_translate)\b")
SWAP = re.compile(r"\b(bswap\w*|__builtin_bswap\d+|_byteswap_\w+|be16\w*|be32\w*|be64\w*|read_be\w*|write_be\w*|"
                  r"load_be\w*|store_be\w*|vm_read\w*|vm_write\w*|BE16|BE32|BE64|byteswap\w*)\b")
WIDE_T = r"(?:u16|u32|u64|s16|s32|s64|uint16_t|uint32_t|uint64_t|int16_t|int32_t|int64_t|float|double|unsigned\s+(?:short|int|long(?:\s+long)?)|short|int|long(?:\s+long)?)"
GUEST_REG = r"ctx\s*->\s*(?:gpr|r)\s*\[\s*\d+\s*\]"
# cast of a guest register value straight to a pointer:  (T*)ctx->gpr[3]   (T*)(uintptr_t)ctx->gpr[3]
R_GREG_PTR = re.compile(r"\(\s*(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?\s*\*+\s*\)\s*(?:\(\s*(?:uintptr_t|size_t|u64|uint64_t)\s*\)\s*)?\(?\s*" + GUEST_REG)
# u32 address-like local cast to a pointer: (T*)(uintptr_t)ea
R_EA_PTR = re.compile(r"\(\s*(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?\s*\*+\s*\)\s*\(\s*(?:uintptr_t|size_t)\s*\)\s*\(?\s*([A-Za-z_]\w*)\b")
R_U32_DECL = re.compile(r"\b(?:u32|uint32_t|s32|int32_t)\s+([A-Za-z_]\w*)\s*(?:=|;|,|\))")
ADDRISH = re.compile(r"(?:^|_)(ea|addr|address|ptr|gaddr|guest|vaddr|p)\d*$|^(ea|addr|ptr)\w*", re.I)
# wide deref through a translated guest address:  *(u32*)(vm_base + ea)   *(uint16_t *)mem_base(x)  ((u64*)vm_ptr(a))[0]
R_WIDE_DEREF = re.compile(r"\*\s*\(\s*(?:volatile\s+|const\s+)*" + WIDE_T + r"\s*\*\s*\)\s*\(?\s*(?:\([^()]*\)\s*)?(?:vm_base|g_vm_base|mem_base|vm_ptr|g2h|guest_to_host)\b")
R_WIDE_INDEX = re.compile(r"\(\s*\(\s*(?:volatile\s+|const\s+)*" + WIDE_T + r"\s*\*\s*\)\s*\(?\s*(?:vm_base|g_vm_base|mem_base|vm_ptr|g2h|guest_to_host)\b[^;]*\)\s*\[")
R_MEMCPY = re.compile(r"\bmemcpy\s*\(([^;]*)\b(?:vm_base|g_vm_base|mem_base|vm_ptr|g2h|guest_to_host)\b([^;]*?),\s*(2|4|8|sizeof\s*\(\s*" + WIDE_T + r"\s*\))\s*\)")
R_HLE_CALL = re.compile(r"\bps3_hle_call\s*\(\s*0x([0-9A-Fa-f]{1,8})")
R_REG = [re.compile(r"\bps3_hle_register\s*\(\s*0x([0-9A-Fa-f]{1,8})"),
         re.compile(r"\bREG_FNID\s*\(\s*\w+\s*,\s*0x([0-9A-Fa-f]{1,8})"),
         re.compile(r"\bHLE_HANDLER\s*\(\s*0x([0-9A-Fa-f]{1,8})"),
         re.compile(r"\{\s*0x([0-9A-Fa-f]{8})u?\s*,\s*&?[A-Za-z_]\w*\s*[,}]")]
R_EXPORT = [re.compile(r"\bPRX_EXPORT\s*\(\s*0x([0-9A-Fa-f]{1,8})\s*,\s*&?([A-Za-z_]\w*)"),
            re.compile(r"/\*\s*export\s+NID\s+0x([0-9A-Fa-f]{1,8})\s*(?:\(?\s*([A-Za-z_]\w*)?\s*\)?)?\s*\*/")]
R_FUNC_DEF = re.compile(r"^[A-Za-z_][\w \t\*]*?\b((?:cell|sce|sys_)\w*)\s*\(([^;{}]*)\)\s*\{?\s*$", re.M)
ENTRY = re.compile(r"^(cell|sce|sys_)[A-Za-z0-9_]+$")


_COMMENT_OR_QUOTE = re.compile(r'//|/\*|"|\'')
_NOT_NEWLINE = re.compile(r"[^\n]")


def strip_comments(src):
    """Blank out comments and string literals, keeping every newline (line numbers stay exact).

    Same result as the original character loop, but it jumps from one comment / quote start to the next with a compiled
    regex search instead of visiting every character in Python."""
    out, pos, n = [], 0, len(src)
    search = _COMMENT_OR_QUOTE.search
    while True:
        m = search(src, pos)
        if not m:
            out.append(src[pos:])
            break
        i = m.start()
        out.append(src[pos:i])
        tok = m.group(0)
        if tok == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); pos = j
        elif tok == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_NOT_NEWLINE.sub(" ", src[i:j])); pos = j
        else:
            c = tok
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(c + " " * max(0, j - i - 2) + (c if j - i >= 2 else "")); pos = j
    return "".join(out)


def nid_set(items):
    return {int(str(x), 16) & 0xFFFFFFFF for x in items}


def load_handlers(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as fh:
        txt = fh.read()
    try:
        d = json.loads(txt)
        keys = d.keys() if isinstance(d, dict) else d
        return {int(str(k), 0) & 0xFFFFFFFF for k in keys}
    except ValueError:
        out = set()
        for ln in txt.splitlines():
            ln = ln.split("#")[0].strip()
            if ln:
                out.add(int(ln.split()[0], 0) & 0xFFFFFFFF)
        return out


def files_of(root):
    if os.path.isfile(root):
        return [root]
    out = []
    for dp, dn, fs in os.walk(root):
        dn.sort()
        out += [os.path.join(dp, f) for f in sorted(fs) if f.lower().endswith(EXTS)]
    return out


def function_bodies(code):
    """[(name, params, first_line, body_text, body_first_line)] for entry-like functions (brace matched)."""
    res = []
    for m in R_FUNC_DEF.finditer(code):
        k = code.find("{", m.start(2))
        if k < 0 or code[m.end(2):k].strip(") \t\n") not in ("",):
            continue
        depth, j = 0, k
        while j < len(code):
            if code[j] == "{":
                depth += 1
            elif code[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        res.append((m.group(1), m.group(2), code.count("\n", 0, m.start()) + 1, code[k:j + 1], code.count("\n", 0, k) + 1))
    return res


class Audit:
    def __init__(self, root, handlers=None, exports=None):
        self.root = root
        self.handlers_given = handlers is not None and len(handlers) > 0
        self.handlers = set(handlers or ())
        self.findings = []
        self.files = files_of(root)
        self.raw, self.code = {}, {}
        self._lines_cache = {}
        self._rel_cache = {}
        for p in self.files:
            with open(p, "rb") as fh:
                t = fh.read().decode("utf-8", "replace").replace("\r\n", "\n")
            self.raw[p], self.code[p] = t, strip_comments(t)
        self.exports = {n: "" for n in (exports or ())}   # nid -> function name ("" if unnamed)
        for p, t in self.raw.items():
            c = self.code[p]
            for rx in R_REG:
                for m in rx.finditer(c):
                    self.handlers.add(int(m.group(1), 16))
            for rx in R_EXPORT:
                for m in rx.finditer(t if rx.pattern.startswith("/") else c):
                    self.exports[int(m.group(1), 16)] = m.group(2) or ""
        self.entries = {}
        for p in self.files:
            for name, params, ln, body, bl in function_bodies(self.code[p]):
                self.entries.setdefault(name, (p, ln))

    def add(self, path, line, rule, conf, msg):
        lines = self._lines_cache.get(path)
        if lines is None:
            lines = self._lines_cache[path] = self.raw[path].split("\n")
        snip = lines[line - 1].strip()[:200]
        rel = self._rel_cache.get(path)
        if rel is None:
            rel = self._rel_cache[path] = os.path.relpath(path, self.root if os.path.isdir(self.root) else os.path.dirname(self.root)).replace(os.sep, "/")
        self.findings.append({"file": rel,
                              "line": line, "rule": rule, "confidence": conf, "message": msg, "snippet": snip})

    def run(self):
        for p in self.files:
            self._lines(p)
            self._entries(p)
        self.findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
        return self.findings

    def _lines(self, p):
        code = self.code[p]
        u32vars = {m.group(1) for m in R_U32_DECL.finditer(code)}
        for i, ln in enumerate(code.split("\n"), 1):
            if not ln.strip():
                continue
            # ---- rule 1 (every rule-1 pattern needs a ')' cast, so lines without ')' skip these regexes: same result)
            if ")" in ln and R_GREG_PTR.search(ln) and not TRANSLATE.search(ln):
                self.add(p, i, "GUEST_PTR_AS_HOST", "high", "guest register value cast to a host pointer without vm_base / g2h translation")
            else:
                m = R_EA_PTR.search(ln) if ")" in ln else None
                if m and not TRANSLATE.search(ln) and m.group(1) in u32vars and ADDRISH.search(m.group(1)):
                    self.add(p, i, "GUEST_PTR_AS_HOST", "medium", "32-bit guest address '%s' cast to a host pointer without translation" % m.group(1))
            # ---- rule 2
            # rule 2 patterns all need vm_base / mem_base / vm_ptr / g2h / guest_to_host on the line
            if ("vm_base" in ln or "mem_base" in ln or "vm_ptr" in ln or "g2h" in ln or "guest_to_host" in ln) \
                    and not SWAP.search(ln):
                if R_WIDE_DEREF.search(ln) or R_WIDE_INDEX.search(ln):
                    self.add(p, i, "MISSING_BSWAP", "high", "multi-byte host load/store on big-endian guest memory without a byte swap")
                elif R_MEMCPY.search(ln):
                    self.add(p, i, "MISSING_BSWAP", "medium", "2/4/8-byte memcpy from/to guest memory with no byte swap on the statement")
            # ---- rule 3a + 4
            for m in (R_HLE_CALL.finditer(ln) if "ps3_hle_call" in ln else ()):
                nid = int(m.group(1), 16)
                if nid in self.exports:
                    self.add(p, i, "SELF_STUB_CALL", "high",
                             "calls its own export NID 0x%08X (%s) through the import stub: double translation" % (nid, self.exports[nid] or "unnamed"))
                if nid not in self.handlers:
                    self.add(p, i, "UNREGISTERED_NID", "high" if self.handlers_given else "medium",
                             "NID 0x%08X has no registered HLE handler%s" % (nid, "" if self.handlers_given else " (no --hle-handlers list given; registrations in the tree only)"))

    def _entries(self, p):
        code = self.code[p]
        for name, params, ln, body, bl in function_bodies(code):
            locals_ = set(re.findall(r"\b[A-Za-z_]\w*\s+([A-Za-z_]\w*)\s*\[", body))
            for k, bline in enumerate(body.split("\n")):
                for callee, args in re.findall(r"\b((?:cell|sce|sys_)\w*)\s*\(([^;]*)\)", bline):
                    if callee == name or callee not in self.entries:
                        continue
                    host = re.search(r"&\s*[A-Za-z_]", args) or any(re.search(r"\b%s\b" % re.escape(v), args) for v in locals_)
                    if host:
                        self.add(p, bl + k, "SELF_STUB_CALL", "high",
                                 "entry %s calls entry %s of the same library with a host address: the callee translates it again" % (name, callee))


def render(findings, meta):
    lines = ["# audit-lifted report", "", "Static scan only (nothing compiled or run). Findings are review candidates.", "",
             "| Rule | Findings |", "|---|---|"]
    for r in ("GUEST_PTR_AS_HOST", "MISSING_BSWAP", "SELF_STUB_CALL", "UNREGISTERED_NID"):
        lines.append("| %s | %d |" % (r, meta["by_rule"].get(r, 0)))
    lines += ["", "Files scanned: %d. HLE handlers known: %d. Own exports: %d." % (meta["files"], meta["handlers"], meta["exports"]), ""]
    for f in findings:
        lines.append("- %s:%d [%s, %s] %s\n    %s" % (f["file"], f["line"], f["rule"], f["confidence"], f["message"], f["snippet"]))
    return "\n".join(lines) + "\n"


def run(src_dir, handlers_path=None, out=None, exports_path=None):
    from . import outputs
    ins = [x for x in (handlers_path, exports_path) if x]
    with outputs.guard(files_of(src_dir) + ins) as g:
        a = Audit(src_dir, load_handlers(handlers_path) if handlers_path else None,
                  load_handlers(exports_path) if exports_path else None)
        fs = a.run()
        by = {}
        for f in fs:
            by[f["rule"]] = by.get(f["rule"], 0) + 1
        meta = {"files": len(a.files), "handlers": len(a.handlers), "exports": len(a.exports), "by_rule": by, "findings": len(fs)}
        d = outputs.out_dir(out, "audit_lifted", [src_dir])
        w = outputs.Writer(d, a.files + ins)
        w.json("audit_lifted.json", {"meta": meta, "findings": fs})
        w.text("audit_lifted.md", render(fs, meta))
    meta.update(out_dir=d, originals_unchanged=not g.changed)
    return meta
