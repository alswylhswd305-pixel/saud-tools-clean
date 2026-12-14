# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Writes one .json + .c + .md per function under runs/<date>/bundles/ (never overwrites, never outside runs/)."""
import json, os

from . import safety


def write(ctx, run_dir, a, c_text, stats, extra, source):
    root = ctx.root
    row = ctx.fm.row(a) or {}
    base = os.path.join(run_dir, "bundles", "%08X" % a)
    obj = {"addr": "%08X" % a, "end": row.get("end"), "size": row.get("size"), "state": row.get("state"),
           "why": row.get("why"), "hint": row.get("hint"), "toc": "%X" % ctx.toc_for(a), "source": source,
           "stats": stats, "callers": extra.get("callers", []), "callees": extra.get("callees", []),
           "strings": extra.get("strings", []), "dat_resolved": extra.get("dat_resolved", []),
           "note": "draft context for naming; nothing here is a green"}
    safety.write_json(base + ".json", obj, root)
    safety.write_text(base + ".c", c_text, root)
    md = ["# 0x%08X (%s)" % (a, row.get("state")), "", "- size: %s bytes" % row.get("size"),
          "- hint: %s" % row.get("hint"), "- callers: %d, callees: %d" % (len(obj["callers"]), len(obj["callees"])),
          "- strings: %s" % (", ".join(obj["strings"][:10]) or "none"), "", "```c", c_text, "```", ""]
    safety.write_text(base + ".md", "\n".join(md), root)
    return base
