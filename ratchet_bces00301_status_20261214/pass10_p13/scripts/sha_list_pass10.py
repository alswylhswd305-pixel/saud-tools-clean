# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 10 (2026-12-14, Claude): SHA-256 of every new / changed pass-10 file (read-only; writes one new text file, refuses
# to overwrite). Usage: py -3.12 -B -I sha_list_pass10.py <out txt>
import hashlib, os, sys

SIDE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213")
OUT = sys.argv[1]
assert not os.path.exists(OUT)
F = [
    r"proof\sha_before_pass10.json", r"proof\sha_after_pass10.json",
    r"pass10\engine\cfg_p13.py", r"pass10\engine\test_cfg_p13.py", r"pass10\engine\make_run_p13.py", r"pass10\engine\patch_run_p13_leaf.py",
    r"pass10\engine\run_p13.py", r"pass10\engine\run_p13.py.bak_20261214_pre_leaf", r"pass10\engine\test_run_p13_leaf.py", r"pass10\engine\smoke_p13.py",
    r"pass10\engine\cfg_p12.py", r"pass10\engine\run_p12.py", r"pass10\engine\test_cfg_p12.py",
    r"pass10\engine\out\P13_SUMMARY_20261214_160522.json", r"pass10\engine\out\p13_attempts_20261214_160522.jsonl",
    r"pass10\engine\out\run_p13_stdout.txt", r"pass10\engine\out\run_p13_stderr.txt",
    r"pass10\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    r"pass10\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json.bak_20261214_pass8copy",
    r"pass10\probe\interior10_out.json", r"pass10\probe\apply_interior10_summary.json",
    r"pass10\pass10_verify.py", r"pass10\point_forge_pass10.py", r"pass10\lists_pass10.py", r"pass10\sha_list_pass10.py",
    r"pass10\classify\yellow_classification.json", r"pass10\reports\repro_pass9_classify\yellow_classification.json",
    r"pass10\reports\pass10_verify.json", r"pass10\reports\attempts_chain_pass10.txt",
    r"pass10\reports\forge_progress_pass9_before.json", r"pass10\reports\forge_progress_pass10_after.json",
    r"pass10\reports\yellow_before_pass10.txt", r"pass10\reports\yellow_after_pass10.txt", r"pass10\reports\green_new_pass10.txt",
    r"pass10\reports\interior_label_pass10.txt",
    r"tools\classify_yellow.py", r"tools\classify_yellow.py.bak_20261214_pre_pass10",
    r"forge_staged\config_push3.toml", r"forge_staged\config_push3.toml.bak_20261214_pass9",
    r"forge_staged\reports\selftest_20261214_162516.json", r"forge_staged\reports\selftest_20261214_162522.json",
    r"forge_staged\reports\selftest_20261214_162527.json",
]
snap = os.path.join(SIDE, r"pass10\engine\og\BCES00301_c7ac8b\snapshots")
if os.path.isdir(snap):
    F += [os.path.relpath(os.path.join(snap, f), SIDE) for f in sorted(os.listdir(snap)) if f.startswith("before_interior9_")]
lines, missing = [], []
for f in F:
    p = os.path.join(SIDE, f)
    if not os.path.exists(p):
        missing.append(f)
        continue
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    lines.append("%s  %s" % (h.hexdigest().upper(), f))
with open(OUT, "x", encoding="utf-8") as o:
    o.write("# SHA-256 of pass-10 files (Claude, 2026-12-14); paths relative to %s\n" % SIDE)
    o.write("\n".join(lines) + "\n")
    if missing:
        o.write("# MISSING: %s\n" % ", ".join(missing))
print(len(lines), "hashed; missing", missing)
