# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enrich Ghidra C: replace generic FUN_/_opd_FUN_/DAT_ names only with PROVEN facts, and attach context.

* FUN_x / _opd_FUN_x -> green funcmap name or CellScope import name (proven); otherwise kept, hint added as a comment.
* DAT_x             -> string literal comment + str_ name when x is a string or a TOC slot pointing to a string;
                       function name when the slot points to a proven function. Unknown DAT_ stay as they are.
* header comment    -> funcmap state/why/hint, strings, callers, callees (with names when proven).
Nothing here turns a function green: yellow stays yellow.
"""
import re

FUN_RE = re.compile(r"\b(_opd_)?FUN_([0-9a-fA-F]{8})\b")
DAT_RE = re.compile(r"\bDAT_([0-9a-fA-F]{8})\b")


def counts(c):
    return {"FUN_": len(re.findall(r"\bFUN_[0-9a-fA-F]{8}\b", c)) + 0,
            "_opd_FUN_": len(re.findall(r"\b_opd_FUN_[0-9a-fA-F]{8}\b", c)),
            "DAT_": len(DAT_RE.findall(c)),
            "string_literals": len(re.findall(r'"[^"\n]{2,}"', c))}


def _slug(t, n=24):
    s = re.sub(r"[^A-Za-z0-9]+", "_", t).strip("_")[:n]
    return s or "str"


def _cesc(t):
    return t.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("*/", "* /")[:80]


def resolve_dat(ctx, a):
    """-> (replacement identifier, comment) or None."""
    if a in ctx.toc_values():
        return "TOC_BASE_%08X" % a, "r2 TOC base (from .opd)"
    t = ctx.string_at(a)
    if t:
        return "str_%s_%08X" % (_slug(t), a), '"%s"' % _cesc(t)
    v = ctx.elf.u32(a)
    if v:
        t = ctx.string_at(v)
        if t:
            return "pstr_%s_%08X" % (_slug(t), a), '-> "%s"' % _cesc(t)
        nm = ctx.label(v)
        if nm:
            return "p_%s" % nm, "-> %s (0x%08X)" % (nm, v)
        m = ctx.opd()
        if v in ctx._opd_keys and False:
            pass
        # .opd descriptor -> code address -> proven name
        w = ctx.elf.words(v, 2)
        if w and w[0] in m:
            nm = ctx.label(w[0])
            if nm:
                return "pfn_%s" % nm, "-> descriptor of %s (0x%08X)" % (nm, w[0])
    return None


def enrich_c(ctx, a, c):
    before = counts(c)
    used_str, fun_named, dat_named = [], 0, 0

    def fsub(m):
        nonlocal fun_named
        t = int(m.group(2), 16)
        if t == a:
            return m.group(0)
        nm = ctx.label(t)
        if nm:
            fun_named += 1
            return nm
        return m.group(0)

    c2 = FUN_RE.sub(fsub, c)
    cache = {}

    def dsub(m):
        nonlocal dat_named
        x = int(m.group(1), 16)
        if x not in cache:
            cache[x] = resolve_dat(ctx, x)
        r = cache[x]
        if not r:
            return m.group(0)
        dat_named += 1
        if r[1].startswith(("\"", "-> \"")) and r[1] not in used_str:
            used_str.append(r[1])
        return "%s/*%s*/" % (r[0], r[1].replace("*/", ""))

    c2 = DAT_RE.sub(dsub, c2)
    callees, callers = ctx.calls()
    row = ctx.fm.row(a) or {}
    ce = callees.get(a, [])
    cr = callers.get(a, [])
    strs = ctx.strings_of(a)

    def nm(x):
        return "%s (0x%08X)" % (ctx.label(x) or ("yellow:" + (ctx.fm.hint_of(x) or "?")), x)

    hdr = ["/* SAUD PS3 Forge enrichment (draft, not a green)",
           " * function : 0x%08X  state=%s  size=%s" % (a, row.get("state"), row.get("size")),
           " * why      : %s" % (row.get("why") or ""),
           " * hint     : %s" % (row.get("hint") or "").replace("*/", ""),
           " * strings  : %s" % ("; ".join('"%s"' % _cesc(s) for s in strs[:12]) or "none"),
           " * callers  : %d  %s" % (len(cr), ", ".join(nm(x) for x in cr[:12])),
           " * callees  : %d  %s" % (len(ce), ", ".join(nm(x) for x in ce[:12])),
           " */"]
    out = "\n".join(hdr) + "\n" + c2
    after = counts(c2)
    stats = {"before": before, "after": after, "fun_named": fun_named, "dat_named": dat_named,
             "strings_injected": len(used_str) + len(strs), "dat_strings": len(used_str), "row_strings": len(strs),
             "callers": len(cr), "callees": len(ce)}
    return out, stats, {"callers": ["%08X" % x for x in cr], "callees": ["%08X" % x for x in ce], "strings": strs,
                        "dat_resolved": used_str}
