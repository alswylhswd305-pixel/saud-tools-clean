"""sample_when_running -- wait for a game process, then run the EXISTING sampler (sfauto\\tools\\sf_sampler.py) on it.

  python sample_when_running.py --image SAUD_PS3_NPUA80480.exe --after 40 --secs 20 --map X.map --out profile_X.txt
                                [--timeout 180] [--hz 500] [--sampler ...\\sf_sampler.py]

Why: sf_sampler needs a --pid, and the run harnesses (cl1\\run_cl.py, patches_20261204\\live_run_t123rc18.ps1, ...)
start the game themselves. This waits until a process with that image name exists, waits --after seconds more
(so the sample is taken in-game, not during boot), then calls sf_sampler unchanged. Read-only: it never starts,
stops or touches the game; it refuses to write over an existing --out. Exit code = sf_sampler's (2 = no process).
Written 2026-12-08 for SAUD Hub gap 3 (sampler profiles for Ratchet / inFamous / SW3Z). Test: test_sample_when_running.py
"""
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial
import argparse, csv, io, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLER = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "sfauto", "tools", "sf_sampler.py"))


def parse_tasklist(text, image):
    """tasklist /FO CSV /NH output -> pids whose image name is `image` (case-insensitive)."""
    out = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[0].lower() == image.lower() and row[1].isdigit():
            out.append(int(row[1]))
    return out


def find_pids(image):
    r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq " + image, "/FO", "CSV", "/NH"], capture_output=True,
                       text=True, timeout=30, creationflags=0x08000000 if os.name == "nt" else 0)
    return parse_tasklist(r.stdout, image)


def wait_and_sample(image, after, secs, map_path, out, timeout=180.0, hz=500, sampler=SAMPLER, finder=find_pids,
                    runner=subprocess.run, clock=time.time, sleep=time.sleep, log=print):
    if os.path.exists(out):
        raise FileExistsError("refusing to write over " + out)
    t0 = clock(); pid = None
    while clock() - t0 < timeout:
        p = finder(image)
        if p:
            pid = p[0]; break
        sleep(0.5)
    if pid is None:
        log("no %s process within %.0f s" % (image, timeout)); return 2
    seen = clock(); log("found %s pid %d after %.1f s; sampling starts %.0f s later" % (image, pid, seen - t0, after))
    while clock() - seen < after:
        if pid not in finder(image):
            log("pid %d ended before the sample started" % pid); return 2
        sleep(0.5)
    cmd = [sys.executable, sampler, "--pid", str(pid), "--secs", str(secs), "--hz", str(hz), "--out", out]
    if map_path:
        cmd += ["--map", map_path]
    log("run: " + " ".join(cmd))
    return runner(cmd).returncode


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", required=True); ap.add_argument("--after", type=float, default=40)
    ap.add_argument("--secs", type=float, default=20); ap.add_argument("--map", default="")
    ap.add_argument("--out", required=True); ap.add_argument("--timeout", type=float, default=180)
    ap.add_argument("--hz", type=float, default=500); ap.add_argument("--sampler", default=SAMPLER)
    a = ap.parse_args(argv)
    return wait_and_sample(a.image, a.after, a.secs, a.map, a.out, a.timeout, a.hz, a.sampler)


if __name__ == "__main__":
    sys.exit(main())
