# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 5: P5_UNION (a function body spread over up to 3 adjacent map rows). Rules: engine/cfg_p5.py."""
from .base import RulePass


class Pass(RulePass):
    number = 5
    rules = ('P5_UNION', 'P5_JTSEQ')

    def analyse(self, fn, ctx):
        toc = fn.toc if fn.toc is not None else ctx.toc
        r = self.mods["P4"].analyse(fn.addr, ctx.read32, fn.end, toc)
        if "error" in r and fn.rows_after is not None and self.mods["P5"].UNION_ERR.match(r["error"]):
            ru, _ = self.mods["P5"].analyse_union(fn.addr, ctx.read32, fn.end, toc, list(fn.rows_after), r["error"])
            if ru is not None:
                return ru
        return r

    def union(self, fn, first_error, ctx):
        """Exactly cfg_p5.analyse_union(...), wrapped as a record (used by the p5 runner flow)."""
        toc = fn.toc if fn.toc is not None else ctx.toc
        ru, ch = self.mods["P5"].analyse_union(fn.addr, ctx.read32, fn.end, toc, list(fn.rows_after or ()), first_error)
        if ru is None:
            return self.record(fn, {"error": ch}, ctx)
        return self.record(fn, ru, ctx)
