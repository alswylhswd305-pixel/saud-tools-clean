# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only loader for our SAUD Function Identity Map (funcmap_result_*.json). Never writes the original."""
import bisect, json

REQUIRED_ROW_KEYS = ("addr", "end", "size", "state", "why", "name", "job", "rule", "evidence", "hint", "file", "line", "strings", "checks")


class Funcmap:
    def __init__(self, path):
        self.path = path
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict) or "rows" not in d or "summary" not in d:
            raise ValueError("funcmap: missing summary/rows")
        self.summary = d["summary"]
        self.rows = d["rows"]
        self.by_addr = {}
        bad = 0
        for r in self.rows:
            if any(k not in r for k in REQUIRED_ROW_KEYS):
                bad += 1
            self.by_addr[int(r["addr"], 16)] = r
        self.schema_errors = bad
        self._starts = sorted(self.by_addr)

    def counts(self):
        c = {}
        for r in self.rows:
            c[r["state"]] = c.get(r["state"], 0) + 1
        return c

    def yellow(self):
        return [r for r in self.rows if r["state"] == "yellow"]

    def row(self, a):
        return self.by_addr.get(a)

    def containing(self, a):
        i = bisect.bisect_right(self._starts, a) - 1
        if i >= 0:
            r = self.by_addr[self._starts[i]]
            if a < int(r["end"], 16):
                return r
        return None

    def name_of(self, a):
        """Proven name only (green rows). Yellow rows give None: no auto-green."""
        r = self.by_addr.get(a)
        if r and r["state"] == "green" and r.get("name"):
            return r["name"]
        return None

    def hint_of(self, a):
        r = self.by_addr.get(a)
        return (r.get("hint") or "").split(" (")[0] if r else None
