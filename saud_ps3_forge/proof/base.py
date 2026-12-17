# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared interface of every proof pass: FunctionInput -> ProofRecord."""
import dataclasses, json
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import _engine


class ChainLevelError(RuntimeError):
    """A lower pass was requested after a higher pass patched the analyser in this process."""


@dataclasses.dataclass
class FunctionInput:
    addr: int
    end: int
    toc: Optional[int] = None                 # None -> ProofContext.toc
    rows_after: Optional[Sequence] = None     # p5 union: [(start, end), ...] of the map rows after this one
    words: Optional[Sequence[int]] = None     # p10: the row's words
    row: Optional[dict] = None                # p10: the funcmap row (checks M1..M5)
    body: Optional[Sequence[str]] = None      # p10: lifted body lines
    name: Optional[str] = None


@dataclasses.dataclass
class ProofContext:
    read32: Optional[Callable[[int], Optional[int]]] = None
    toc: Optional[int] = None
    libs: Any = None                          # p10: cfg_p10.LibStubs
    keep_raw: bool = False


@dataclasses.dataclass
class ProofRecord:
    pass_id: str                  # "p4" .. "p10"
    rule: str                     # rule that carried the proof ("BASE_CFG" = Saud's pass 1-3 analyser alone)
    addr: int
    end: int
    state: str                    # "green" (recorded proof) | "yellow" (not promoted)
    evidence: Dict[str, Any]
    reason: Optional[str] = None  # exact rejection reason for yellow
    rules_fired: List[str] = dataclasses.field(default_factory=list)
    raw: Any = dataclasses.field(default=None, repr=False, compare=False)

    def to_json(self):
        return {"pass": self.pass_id, "rule": self.rule, "addr": "0x%08X" % self.addr, "end": "0x%08X" % self.end,
                "state": self.state, "rules_fired": list(self.rules_fired), "evidence": _jsonable(self.evidence),
                "reason": self.reason}


@dataclasses.dataclass
class ProofState:
    functions: List[FunctionInput]
    records: Dict[int, ProofRecord] = dataclasses.field(default_factory=dict)

    def counts(self):
        c = {"green": 0, "yellow": 0}
        for r in self.records.values():
            c[r.state] = c.get(r.state, 0) + 1
        return c


def _jsonable(x):
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set, frozenset)):
        v = [_jsonable(y) for y in x]
        return sorted(v, key=str) if isinstance(x, (set, frozenset)) else v
    if isinstance(x, (str, int, float, bool)) or x is None:
        return x
    return str(x)


def records_to_json(records):
    return [r.to_json() for r in records]


def jt_summary(r):
    out = []
    for j in r.get("jts") or []:
        if isinstance(j, dict):
            out.append({k: j[k] for k in ("pc", "p4", "p6", "p8", "p9") if k in j and j[k] is not None} |
                       {"targets": len(set(j.get("targets") or ()))})
    return out


class RulePass:
    """One numbered pass. Subclasses set number, rules and tags(); analyse() returns the raw rule result."""
    number = 0
    rules: Sequence[str] = ()

    @property
    def pass_id(self):
        return "p%d" % self.number

    def __init__(self):
        self.mods = _engine.load(self.number)

    # --- per-pass hooks
    def analyse(self, fn: FunctionInput, ctx: ProofContext):
        return self.mods["P4"].analyse(fn.addr, ctx.read32, fn.end, fn.toc if fn.toc is not None else ctx.toc)

    def tags(self, r) -> List[str]:
        """Rule names (of passes 4..this pass) whose evidence is present in a green result."""
        return all_tags(r, self.number)

    # --- shared
    def record(self, fn, r, ctx):
        if not isinstance(r, dict) or "error" in r:
            why = r.get("error") if isinstance(r, dict) else str(r)
            return ProofRecord(self.pass_id, "NOT_PROMOTED", fn.addr, fn.end, "yellow", {}, why, [], r if ctx.keep_raw else None)
        fired = self.tags(r)
        ev = {"reachable_end": r.get("end"), "jump_tables": jt_summary(r), "calls_out": len(r.get("out") or ()),
              "cases": r.get("cases")}
        for k in ("p5_union", "p6_scflow", "p7_ehdead", "p7_alloca", "p9_argzx", "p9_opd_unreached"):
            if r.get(k):
                ev[k] = r[k]
        own = [t for t in fired if t.startswith("P%d_" % self.number)]
        rule = own[-1] if own else (fired[-1] if fired else "BASE_CFG")
        return ProofRecord(self.pass_id, rule, fn.addr, fn.end, "green", ev, None, fired, r if ctx.keep_raw else None)

    def run_pass(self, state: ProofState, ctx: ProofContext) -> List[ProofRecord]:
        _engine.check_level(self.number)
        out = []
        for fn in state.functions:
            rec = self.record(fn, self.analyse(fn, ctx), ctx)
            state.records[fn.addr] = rec
            out.append(rec)
        return out


def all_tags(r, upto):
    t = []
    jts = [j for j in (r.get("jts") or []) if isinstance(j, dict)]
    if upto >= 4:
        for k in r.get("p4") or []:
            t.append({"jtland": "P4_JTLAND", "cjt": "P4_CJT"}.get(k, "P4_" + str(k).upper()))
    if upto >= 5 and r.get("p5_union"):
        t.append("P5_UNION")
    if upto >= 6:
        if r.get("p6_scflow"):
            t.append("P6_SCFLOW")
        if any(j.get("p6") == "jtsym" for j in jts):
            t.append("P6_JTSYM")
    if upto >= 7:
        if r.get("p7_ehdead"):
            t.append("P7_EHDEAD")
        if r.get("p7_alloca"):
            t.append("P7_ALLOCA")
    if upto >= 8:
        for k in sorted({x for j in jts for x in str(j.get("p8") or "").split("+") if x}):
            t.append("P8_" + k.upper())
    if upto >= 9:
        for k in sorted({str(j["p9"]) for j in jts if j.get("p9")}):
            t.append("P9_" + k.upper())
        if r.get("p9_argzx"):
            t.append("P9_ARGZX")
        if r.get("p9_opd_unreached"):
            t.append("P9_OPDREF")
    return t
