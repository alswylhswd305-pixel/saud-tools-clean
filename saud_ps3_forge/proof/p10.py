# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 10: P10_IMPORT (firmware import stub with an unnamed NID, read from the ELF's sceLibStub tables). Rules: engine/cfg_p10.py.

Needs FunctionInput.words / row / body and ProofContext.libs (cfg_p10.LibStubs). Does not patch the analyser."""
from .base import ProofRecord, RulePass


class Pass(RulePass):
    number = 10
    rules = ('P10_IMPORT',)

    def analyse(self, fn, ctx):
        return self.mods["P10"].import_stub(fn.addr, fn.end, list(fn.words or ()), fn.row or {}, fn.body, ctx.libs)

    def record(self, fn, r, ctx):
        res, why = r
        if res is None:
            return ProofRecord("p10", "NOT_PROMOTED", fn.addr, fn.end, "yellow", {}, why, [], r if ctx.keep_raw else None)
        ev = {"slot": "0x%08X" % res["slot"], "library": res["lib"], "nid": "0x%08X" % res["nid"], "words": res["words"],
              "review": "p10_import_unnamed_review"}
        return ProofRecord("p10", "P10_IMPORT", fn.addr, fn.end, "green", ev, None, ["P10_IMPORT"], r if ctx.keep_raw else None)
