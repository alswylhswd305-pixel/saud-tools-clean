# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs the engine test files that must not share one interpreter, each in its own subprocess (same as
saud_ps3_forge/engine/run_tests.py and the pass08_to_pass12 run_all_tests.py). One pytest test per file."""
import glob
import os
import re
import subprocess
import sys
import unittest

PRECONDITION = "pass 8 = P7_EHDEAD=1 P7_ALLOCA=1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE_DIRS = [
    os.path.join(ROOT, "saud_ps3_forge", "engine"),
    os.path.join(ROOT, "ratchet_bces00301_status_20261214", "pass08_to_pass12", "engine"),
    os.path.join(ROOT, "ratchet_bces00301_status_20261214", "pass10_p13"),
]


def _cases():
    out = []
    for d in ENGINE_DIRS:
        for f in sorted(glob.glob(os.path.join(d, "test_*.py"))):
            out.append((d, os.path.splitext(os.path.basename(f))[0]))
    return out


class IsolatedEngineSuites(unittest.TestCase):
    pass


def _make(d, name):
    def test(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        # the snapshot scripts look for saud_hub/ beside the snapshot; in this repository it is at the root
        env.setdefault("SAUD_HUB_DIR", os.path.join(ROOT, "saud_hub"))
        env.setdefault("SAUD_NAME_VERIFY_DIR", os.path.join(ROOT, "saud_ps3_forge", "tools"))
        eng = os.path.join(ROOT, "ratchet_bces00301_status_20261214", "pass08_to_pass12", "engine")
        extra = [eng, os.path.join(eng, "og")]
        env["PYTHONPATH"] = os.pathsep.join(extra + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
        p = subprocess.run([sys.executable, "-B", "-m", "unittest", name], cwd=d, capture_output=True, text=True,
                           env=env, timeout=900)
        out = p.stdout + p.stderr
        if p.returncode != 0 and name == "test_run_p13_leaf" and PRECONDITION in out:
            self.skipTest("run_p13 needs the pass-8 environment switches of the author's assembled pass-10 run "
                          "(run_p11 asserts P7_EHDEAD and P7_ALLOCA); see pass10_p13/README.md")
        self.assertEqual(p.returncode, 0, out[-3000:])
        m = re.search(r"Ran (\d+) tests?", out)
        self.assertIsNotNone(m, out[-2000:])
    return test


for _d, _n in _cases():
    _label = os.path.relpath(_d, ROOT).replace(os.sep, "_").replace("-", "_")
    setattr(IsolatedEngineSuites, "test_%s__%s" % (_label, _n), _make(_d, _n))
