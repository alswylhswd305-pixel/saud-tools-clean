# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Read-only probe (Claude, pass 7, 2026-12-13): runs only the P10_IMPORT check of run_p10 on every yellow row of this
# engine's side map copy (= the pass-6 map) whose words have the import-stub shape. Writes nothing.
#   P7_ALLOCA=1 py -3.12 -B probe_p10.py
import os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_p10 as R10                # noqa: E402  (imports only; main() is not run)


def main():
    print("map sha", R10.sha(R10.SIDE))
    cx = R10.OG.Ctx(R10.KEY)
    libs = R10.P10.LibStubs([(v, cx.vel.b[off:off + fs]) for (v, fs, ms, off, fl) in cx.vel.segs])
    print("libstub records", len(libs.recs), [r[1] for r in libs.recs])
    Y = [a for a in cx.A if cx.R[a]["state"] == "yellow"]
    fail = {a: ("probe", "yellow") for a in Y}
    ok = {}
    R10.import_check(cx, fail, ok, libs)
    for a in sorted(ok):
        im = ok[a]["p10_import"]
        print("0x%08X OK   %s NID 0x%08X slot 0x%08X record 0x%08X words %d" % (a, im["lib"], im["nid"], im["slot"], im["record"], im["words"]))
    for a in sorted(fail):
        if "p10_import" in fail[a][1]:
            print("0x%08X FAIL %s" % (a, fail[a][1]))
    print("stats", R10.P10.STATS)
    print("map sha after", R10.sha(R10.SIDE))


if __name__ == "__main__":
    main()
