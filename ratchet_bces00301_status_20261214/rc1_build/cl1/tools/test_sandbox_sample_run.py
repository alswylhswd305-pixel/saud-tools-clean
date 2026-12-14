"""Small test for sandbox_sample_run.py (no game is started). python test_sandbox_sample_run.py"""
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
import os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox_sample_run as R  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    ws, sb = os.path.join(d, "ws"), os.path.join(d, "sb_new")
    os.makedirs(os.path.join(ws, "sandbox", "hdd0", "game")); open(os.path.join(ws, "sandbox", "hdd0", "game", "x.bin"), "w").write("x")
    e = R.boot_env(ws, sb, "T1", {"PS3_DEV_FLASH": "C:\\df", "PS3_HLE_UNRESOLVED": "stub"})
    assert e["PS3_VFS_ROOT"] == os.path.join(ws, "game") and e["PS3_SAVEDATA_DIR"] == os.path.join(sb, "saves")
    assert e["PS3_HLE_UNRESOLVED"] == "fail" and e["PS3_DEV_FLASH"] == "C:\\df"     # never a fake success
    assert not any("DUMP" in k for k in e)                                          # workspace gets no dump files
    assert R.make_sandbox(os.path.join(ws, "sandbox"), sb) is True
    assert os.path.isfile(os.path.join(sb, "hdd0", "game", "x.bin")) and os.path.isdir(os.path.join(sb, "cwd"))
    assert R.make_sandbox(os.path.join(ws, "sandbox"), sb) is False                 # second time: reused, not copied
    other = os.path.join(d, "not_mine"); os.makedirs(other)
    try:
        R.make_sandbox(os.path.join(ws, "sandbox"), other); raise AssertionError("foreign folder used")
    except FileExistsError:
        pass
    lock = os.path.join(d, "GAME_LOCK.txt"); open(lock, "w").write("free 2026-12-08 09:00\n")
    mine = R.take_lock(lock, "test")
    try:
        R.take_lock(lock, "again"); raise AssertionError("taken lock not refused")
    except RuntimeError:
        pass
    assert R.release_lock(lock, mine, "test") and open(lock).read().startswith("free")
    open(lock, "w").write("Salem busy\n"); assert R.release_lock(lock, mine, "test") is False   # not ours: left alone
    assert open(lock).read() == "Salem busy\n"
    # window_shot (2026-12-08 14:15): uses the existing sfauto\shot.ps1 and returns its client-area picture
    assert R.SHOT_PS1.lower().endswith(os.path.join("sfauto", "shot.ps1")) and os.path.isfile(R.SHOT_PS1), R.SHOT_PS1
    calls = []

    def fake(cmd, **k):
        calls.append(cmd); out = cmd[cmd.index("-Out") + 1]
        open(out, "w").write("p"); open(out[:-4] + "_client.png", "w").write("c")
    shot = os.path.join(d, "s_55s.png")
    assert R.window_shot(4242, shot, runner=fake) == os.path.join(d, "s_55s_client.png")
    assert calls[0][calls[0].index("-ProcId") + 1] == "4242" and R.SHOT_PS1 in calls[0]
    assert R.window_shot(4242, os.path.join(d, "none.png"), runner=lambda c, **k: None) == ""   # no window -> no picture claimed
print("ALL OK")
