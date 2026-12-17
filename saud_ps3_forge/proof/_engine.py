# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loads the pass rule chain from engine/ (engine/og holds Saud's pass 1-3 analyser). Read-only: nothing is written."""
import importlib, os, sys

ENGINE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "engine")
OG = os.path.join(ENGINE, "og")
PATCHING = (5, 6, 7, 8, 9)        # passes that change the shared analyser when imported


def _paths():
    for p in (OG, ENGINE):
        if p not in sys.path:
            sys.path.insert(0, p)


def loaded_level():
    lv = 0
    for n in range(4, 10):
        if "cfg_p%d" % n in sys.modules:
            lv = n
    return lv


def check_level(n):
    from .base import ChainLevelError
    lv = loaded_level()
    want = min(n, 9)
    if n != 10 and lv > want:
        raise ChainLevelError("pass p%d requested but the pass-%d chain is already loaded in this process; "
                              "run p%d in its own process" % (n, lv, n))


def load(n):
    """Import the chain needed by pass n and return its modules (C5 = Saud's analyser, P4 = chain entry)."""
    if not 4 <= n <= 10:
        raise ValueError("passes are p4..p10")
    check_level(n)
    _paths()
    sys.dont_write_bytecode = True
    mods = {"C5": importlib.import_module("overnight_cfg5"), "P4": importlib.import_module("cfg_p4")}
    for k in range(5, min(n, 9) + 1):
        mods["P%d" % k] = importlib.import_module("cfg_p%d" % k)
    if n == 10:
        mods["P10"] = importlib.import_module("cfg_p10")
    return mods
