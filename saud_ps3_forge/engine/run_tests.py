# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Run every engine test file (test_cfg_p4 .. test_cfg_p10) in its OWN python process and print one summary line per file.

Why separate processes: cfg_p7 .. cfg_p9 patch the pass-1 analyser in memory when they are imported, so test files must not
share one interpreter. Synthetic images only; the checks that need your own decrypted EBOOT.elf (env SAUD_ELF) are skipped
when it is missing.   Usage:  python run_tests.py      (exit code 0 = every file passed)
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ["test_cfg_p%d" % n for n in range(4, 11)]


def main():
    bad = 0
    total = skipped = 0
    for name in FILES:
        p = subprocess.run([sys.executable, "-B", "-m", "unittest", name], cwd=HERE, capture_output=True, text=True)
        out = p.stderr + p.stdout
        m = re.search(r"Ran (\d+) tests?", out)
        n = int(m.group(1)) if m else 0
        s = re.search(r"skipped=(\d+)", out)
        k = int(s.group(1)) if s else 0
        total += n; skipped += k
        status = "OK" if p.returncode == 0 else "FAIL"
        bad += p.returncode != 0
        print("%-4s %-14s ran=%d skipped=%d" % (status, name, n, k))
        if p.returncode != 0:
            print(out[-1500:])
    print("TOTAL ran=%d skipped=%d failed_files=%d" % (total, skipped, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
