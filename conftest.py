# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Root pytest configuration for saud-tools-clean.

* Engine test files (test_cfg_p*.py) are written to run in their OWN interpreter: cfg_p7..cfg_p9 patch the analyser in
  memory when imported, and the two engine folders hold modules with the same names. They are not collected in-process;
  tests/test_isolated_suites.py runs each of them in a separate subprocess, exactly like their own run_tests.py.
* Snapshot test files that need parts which are not shipped in this repository (the untracked sfauto/ folder, the
  hub_funcmap / meshmath modules) or Windows-only APIs (ctypes.WinDLL) are not collected when those are unavailable,
  instead of aborting collection with an import error.
"""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.abspath(__file__))

ENGINE_DIRS = (
    os.path.join(ROOT, "saud_ps3_forge", "engine"),
    os.path.join(ROOT, "ratchet_bces00301_status_20261214", "pass08_to_pass12", "engine"),
    os.path.join(ROOT, "ratchet_bces00301_status_20261214", "pass10_p13"),
)

for d in ("radar", os.path.join("saud_hub",)):
    p = os.path.join(ROOT, d)
    if p not in sys.path:
        sys.path.insert(0, p)


def _module_available(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def unavailable_reason(path):
    """Why a snapshot test file cannot be collected on this machine, or None."""
    rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
    tools = "ratchet_bces00301_status_20261214/rc1_build/cl1/tools/"
    if rel == "ratchet_bces00301_status_20261214/pass10_p13/test_run_p13_leaf.py":
        if not (_module_available("hub_funcmap") or os.path.isfile(os.path.join(ROOT, "saud_hub", "hub_funcmap.py"))
                and os.path.join(ROOT, "saud_hub") in sys.path and False):
            return "needs hub_funcmap (not shipped in this repository)"
    if rel in (tools + "test_guest_peek.py", tools + "test_sync_peek.py") and not hasattr(__import__("ctypes"), "WinDLL"):
        return "Windows-only (ctypes.WinDLL)"
    if rel in (tools + "test_sample_when_running.py", tools + "test_sandbox_sample_run.py"):
        if not (os.path.isfile(os.path.join(ROOT, "sfauto", "tools", "sf_sampler.py"))
                and os.path.isfile(os.path.join(ROOT, "sfauto", "shot.ps1"))):
            return "needs the sfauto/ folder, which is not part of this repository"
    if rel == tools + "test_vtx_format_tester.py" and not _module_available("meshmath"):
        return "needs meshmath (not shipped in this repository)"
    if rel == "radar/test_mesh_check.py" and not os.path.isfile(os.path.join(ROOT, "radar", "mesh_check.py")):
        return "needs radar/mesh_check.py"
    return None


def pytest_ignore_collect(collection_path, config):
    path = str(collection_path)
    if not path.endswith(".py") or not os.path.basename(path).startswith("test_"):
        return None
    if os.path.dirname(os.path.abspath(path)) in ENGINE_DIRS:
        return True
    if unavailable_reason(path):
        return True
    return None


def pytest_report_header(config):
    skipped = []
    for dp, dn, fs in os.walk(ROOT):
        if ".git" in dp.split(os.sep):
            continue
        for f in fs:
            if f.startswith("test_") and f.endswith(".py"):
                why = unavailable_reason(os.path.join(dp, f))
                if why:
                    skipped.append("%s: %s" % (os.path.relpath(os.path.join(dp, f), ROOT), why))
    return ["not collected (unavailable here): " + s for s in sorted(skipped)]
