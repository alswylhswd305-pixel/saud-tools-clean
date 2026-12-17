# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""p4..p10 registry."""
import importlib

PASS_IDS = ("p4", "p5", "p6", "p7", "p8", "p9", "p10")
_CACHE = {}


def load_pass(n):
    n = int(str(n).lstrip("pP"))
    if n not in _CACHE:
        m = importlib.import_module("%s.p%d" % (__package__, n))
        _CACHE[n] = m.Pass()
    return _CACHE[n]


def run_pass(n, state, ctx):
    return load_pass(n).run_pass(state, ctx)
