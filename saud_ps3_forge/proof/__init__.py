# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unified proof engine for passes 4-10 (deterministic, recorded control-flow verification proofs).

Each pass p4..p10 is a numbered rule module with one shared interface:

    from proof import load_pass, ProofState, ProofContext, FunctionInput
    P = load_pass(9)                       # rule module proof.p9 (loads the pass-4..9 rule chain once)
    recs = P.run_pass(ProofState([FunctionInput(addr, end)]), ProofContext(read32, toc))
    recs[0].state, recs[0].rule, recs[0].evidence, recs[0].reason

A record is "green" only when the pass returned a complete recorded proof for that function; otherwise it stays
"yellow" with the exact reason the rules gave (no auto-green). These are deterministic checks of the PowerPC control
flow read from ELF bytes. They are NOT machine-checked mathematical proofs (no Coq / Isabelle).

The rule code itself still lives in engine/cfg_p4..cfg_p10 (unchanged, so every old runner, test and report reproduces
exactly); this package is the single clean interface over it.  Passes 5-9 patch the shared pass-1 analyser in memory
when they load, so one Python process holds ONE chain level: load_pass(n) refuses to go back to a lower pass after a
higher one is loaded (run lower levels in their own process, as engine/run_tests.py does).
"""
from .base import FunctionInput, ProofContext, ProofRecord, ProofState, RulePass, ChainLevelError, records_to_json
from .registry import PASS_IDS, load_pass, run_pass

__all__ = ["FunctionInput", "ProofContext", "ProofRecord", "ProofState", "RulePass", "ChainLevelError", "records_to_json",
           "PASS_IDS", "load_pass", "run_pass"]
