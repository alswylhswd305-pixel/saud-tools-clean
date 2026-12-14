"""Small test for sample_when_running.py (no game, no sampler: fake finder/runner/clock). python test_sample_when_running.py"""
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
import os, sys, tempfile, types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sample_when_running as S  # noqa: E402

text = '"SAUD_PS3_NPUA80480.exe","4242","Console","1","1,234 K"\r\n"explorer.exe","10","Console","1","9 K"\r\n'
assert S.parse_tasklist(text, "saud_ps3_npua80480.exe") == [4242]
assert S.parse_tasklist("INFO: No tasks are running which match the specified criteria.\r\n", "x.exe") == []

t = [0.0]
clock = lambda: t[0]
def sleep(s): t[0] += s
calls = []
runner = lambda cmd: (calls.append(cmd), types.SimpleNamespace(returncode=0))[1]
with tempfile.TemporaryDirectory() as d:
    out = os.path.join(d, "profile_x.txt")
    finder = lambda img: [77] if t[0] >= 3 else []                # appears at 3 s
    rc = S.wait_and_sample("x.exe", 10, 20, "x.map", out, finder=finder, runner=runner, clock=clock, sleep=sleep, log=lambda *a: None)
    assert rc == 0 and len(calls) == 1 and t[0] >= 13, (rc, calls, t)
    assert calls[0][calls[0].index("--pid") + 1] == "77" and "--map" in calls[0] and calls[0][-1] == "x.map"
    t[0] = 0.0; calls.clear()
    rc = S.wait_and_sample("x.exe", 10, 20, "", out, timeout=5, finder=lambda i: [], runner=runner, clock=clock, sleep=sleep, log=lambda *a: None)
    assert rc == 2 and not calls                                  # no process -> 2, sampler not called
    t[0] = 0.0
    rc = S.wait_and_sample("x.exe", 10, 20, "", out, finder=lambda i: [5] if t[0] < 4 else [], runner=runner, clock=clock, sleep=sleep, log=lambda *a: None)
    assert rc == 2 and not calls                                  # game ended before the sample
    open(out, "w").write("old")
    try:
        S.wait_and_sample("x.exe", 1, 1, "", out, finder=finder, runner=runner, clock=clock, sleep=sleep, log=lambda *a: None)
        raise AssertionError("overwrite not refused")
    except FileExistsError:
        pass
assert os.path.isfile(S.SAMPLER), S.SAMPLER
print("ALL OK")
