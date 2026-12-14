# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): SHA-256 of every new / changed pass-9 file (read-only; writes one new text file, refuses to
# overwrite). Usage: py -3.12 -B -I sha_list_pass9.py <out txt>
import hashlib, os, sys

SIDE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213")
OUT = sys.argv[1]
assert not os.path.exists(OUT)
F = [
    r"proof\sha_before_pass9.json", r"proof\sha_after_pass9.json",
    r"pass9\engine_r3\cfg_p12.py", r"pass9\engine_r3\cfg_p12.py.r2", r"pass9\engine_r3\test_cfg_p12.py", r"pass9\engine_r3\run_p12.py",
    r"pass9\engine_r3\run_p12.py.r2", r"pass9\engine_r3\patch_r3_cfg_p12.py", r"pass9\engine_r3\patch_r3_run_p12.py", r"pass9\engine_r3\smoke_r3.py",
    r"pass9\engine_r3\out\P12_SUMMARY_20261214_151019.json", r"pass9\engine_r3\out\p12_attempts_20261214_151019.jsonl",
    r"pass9\engine_r3\out\run_p12_stdout.txt", r"pass9\engine_r3\out\run_p12_stderr.txt",
    r"pass9\engine_r3\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    r"pass9\engine_r2\cfg_p12.py", r"pass9\engine_r2\run_p12.py", r"pass9\engine_r2\test_cfg_p12.py",
    r"pass9\engine_r2\out\P12_SUMMARY_20261214_145409.json", r"pass9\engine_r2\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    r"pass9\engine\cfg_p12.py", r"pass9\engine\out\P12_SUMMARY_20261214_145211.json", r"pass9\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    r"pass9\probe\interior9.py", r"pass9\probe\interior9.py.bak_20261214_pre_test", r"pass9\probe\apply_interior9.py",
    r"pass9\probe\interior9_out.json", r"pass9\probe\apply_interior9_summary.json",
    r"pass9\probe\test_interior9_on_run2.json", r"pass9\probe\test2_interior9_on_run2.json", r"pass9\probe\test3_interior9_on_run3.json",
    r"pass9\probe\lpads9.py", r"pass9\probe\lpads9_out.json", r"pass9\probe\interior_labels_pass8map.json",
    r"pass9\pass9_verify.py", r"pass9\pass9_verify.py.bak_20261214_pre_sections", r"pass9\pass9_numbers.py", r"pass9\point_forge_pass9.py",
    r"pass9\reports\pass9_verify.json", r"pass9\reports\pass9_numbers.json", r"pass9\reports\attempts_chain_pass8.txt",
    r"pass9\reports\attempts_chain_pass9.txt", r"pass9\reports\forge_progress_pass8_before.json", r"pass9\reports\forge_progress_pass9_after.json",
    r"pass9\reports\repro_pass8_classify\yellow_classification.json", r"pass9\classify\yellow_classification.json",
    r"tools\classify_yellow.py", r"tools\classify_yellow.py.bak_20261214_pre_pass9",
    r"forge_staged\forge\context.py", r"forge_staged\forge\context.py.bak_20261214_pre_pass9",
    r"forge_staged\tests\test_p4_tools.py", r"forge_staged\tests\test_p4_tools.py.bak_20261214_pre_pass9",
    r"forge_staged\config_push3.toml", r"forge_staged\config_push3.toml.bak_20261214_pass8",
    r"forge_staged\reports\selftest_20261214_153302.json", r"forge_staged\reports\selftest_20261214_153307.json",
    r"forge_staged\reports\selftest_20261214_153311.json", r"forge_staged\reports\selftest_20261214_153324.json",
    r"forge_staged\reports\selftest_20261214_153333.json", r"forge_staged\reports\selftest_20261214_153353.json",
]
snap = os.path.join(SIDE, r"pass9\engine_r3\og\BCES00301_c7ac8b\snapshots")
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
    o.write("# SHA-256 of pass-9 files (Claude, 2026-12-14); paths relative to %s\n" % SIDE)
    o.write("\n".join(lines) + "\n")
    if missing:
        o.write("# MISSING: %s\n" % ", ".join(missing))
print(len(lines), "hashed; missing", missing)
