#!/usr/bin/env python3
"""Copy the pass 10 draft files (../../pass10_p13/*.py) next to the pass 8-12 engine so that their imports resolve.

Run from this folder:  python assemble_pass10.py [--dest DIR]
Default DEST is a NEW folder 'engine_with_p13' beside this one (a full copy of the engine + the P13 files); nothing in
the repo is overwritten. Then run the tests from DEST:  python run_all_tests.py
"""
import os, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC_P13 = os.path.normpath(os.path.join(HERE, "..", "..", "pass10_p13"))
dest = os.path.join(os.path.dirname(HERE), "engine_with_p13")
if "--dest" in sys.argv:
    dest = os.path.abspath(sys.argv[sys.argv.index("--dest") + 1])
if os.path.exists(dest):
    sys.exit("refusing to overwrite existing " + dest)
shutil.copytree(HERE, dest, ignore=shutil.ignore_patterns("__pycache__"))
n = 0
for f in sorted(os.listdir(SRC_P13)):
    if f.endswith(".py"):
        shutil.copy2(os.path.join(SRC_P13, f), os.path.join(dest, f)); n += 1
print("engine + %d pass-10 files copied to %s" % (n, dest))
