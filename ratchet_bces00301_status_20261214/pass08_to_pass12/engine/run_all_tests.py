#!/usr/bin/env python3
"""Run every unit-test module of the engine (passes 4-12 and the P13 draft) and print one pass/fail/skip line each.

Needs only the Python standard library. Tests marked 'needs your own EBOOT side copy' are skipped unless P13_TEST_ELF
(and the other ELF paths used by the older tests) point to your own decrypted ELF. The repo's own saud_hub/ (hub_funcmap)
and saud_ps3_forge/tools/ (saud_name_verify) are found automatically by walking up to the repo root; override with the
env vars SAUD_HUB_DIR and SAUD_NAME_VERIFY_DIR.
"""
import glob, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
_d = HERE
for _ in range(8):   # walk up to the repository root (the folder holding saud_hub/)
    if os.path.isdir(os.path.join(_d, "saud_hub")):
        env.setdefault("SAUD_HUB_DIR", os.path.join(_d, "saud_hub"))
        env.setdefault("SAUD_NAME_VERIFY_DIR", os.path.join(_d, "saud_ps3_forge", "tools"))
        break
    _d = os.path.dirname(_d)
tot = {"ran": 0, "fail": 0, "skip": 0, "bad_modules": 0}
for t in sorted(glob.glob(os.path.join(HERE, "test_cfg_p*.py")) + glob.glob(os.path.join(HERE, "test_run_p13_leaf.py"))):
    name = os.path.basename(t)[:-3]
    if name == "test_run_p13_leaf" and not os.environ.get("P13_RUN_LEAF"):
        # needs the real (unpublished) side map and the pass-10 flags: P7_EHDEAD=1 P7_ALLOCA=1 P8_JTNV=1 P8_JTMULTI=1 P9_IDX=1
        # P9_ARGZX=1 P9_OPDREF=1 P10_IMPORT=1 P12_TRAP=1 P12_TS3=1 P12_VALLOCA=1 P12_MRCOPY=1 P12_LEAFKEEP=1 P13_ILL0=1
        print("%-24s SKIP needs your own side map (set P13_RUN_LEAF=1 plus the flags above)" % name)
        continue
    p = subprocess.run([sys.executable, "-B", "-m", "unittest", name], cwd=HERE, env=env, capture_output=True, text=True)
    out = p.stderr + p.stdout
    ran = skip = fail = 0
    for line in out.splitlines():
        if line.startswith("Ran "):
            ran = int(line.split()[1])
        if line.startswith("FAILED") or line.startswith("OK"):
            if "skipped=" in line:
                skip = int(line.split("skipped=")[1].split(")")[0].split(",")[0])
            if "failures=" in line:
                fail += int(line.split("failures=")[1].split(")")[0].split(",")[0])
            if "errors=" in line:
                fail += int(line.split("errors=")[1].split(")")[0].split(",")[0])
    status = "OK" if p.returncode == 0 else "FAIL"
    if ran == 0:
        tot["bad_modules"] += 1
    tot["ran"] += ran; tot["fail"] += fail; tot["skip"] += skip
    print("%-24s %-4s ran=%d failed_or_errors=%d skipped=%d" % (name, status, ran, fail, skip))
print("TOTAL ran=%(ran)d failed_or_errors=%(fail)d skipped=%(skip)d modules_without_tests=%(bad_modules)d" % tot)
sys.exit(1 if tot["fail"] or tot["bad_modules"] else 0)
