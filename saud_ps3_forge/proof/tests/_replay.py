# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression harness (one process per pass level): runs the OLD engine test file test_cfg_pN unchanged and, at every
top-level call it makes into the old pass entry (cfg_p4.analyse / cfg_p5.analyse_union / cfg_p10.import_stub), runs the
unified proof.pN on exactly the same synthetic input right away and compares raw result + green/yellow + reason.
Counters (STATS) are restored after each unified call so the old assertions still see their own numbers.
Usage: python _replay.py N      (prints one JSON line)"""
import copy, io, json, os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE = os.path.dirname(os.path.dirname(HERE))
ENGINE = os.path.join(FORGE, "engine")
sys.dont_write_bytecode = True
for p in (FORGE, os.path.join(ENGINE, "og"), ENGINE):
    if p not in sys.path:
        sys.path.insert(0, p)


def main(n):
    os.chdir(ENGINE)
    tmod = __import__("test_cfg_p%d" % n)
    from proof import load_pass, FunctionInput, ProofContext
    P = load_pass(n)
    stats_mods = [m for k, m in sys.modules.items() if k.startswith("cfg_p") or k == "overnight_cfg5"]
    st = {"level": n, "calls": 0, "union_calls": 0, "import_calls": 0, "green": 0, "yellow": 0, "mismatches": []}
    busy = [0]

    def snap():
        return [(m, copy.deepcopy(m.STATS)) for m in stats_mods if isinstance(getattr(m, "STATS", None), dict)]

    def restore(s):
        for m, v in s:
            m.STATS.clear(); m.STATS.update(v)

    def check(kind, args, old, rec_fn):
        s = snap()
        busy[0] += 1
        try:
            rec, raw = rec_fn()
        finally:
            busy[0] -= 1
            restore(s)
        if kind == "import":
            ok_old = old[0] is not None
            reason_old = None if ok_old else old[1]
        else:
            ok_old = isinstance(old, dict) and "error" not in old
            reason_old = None if ok_old else (old.get("error") if isinstance(old, dict) else old)
        good = (raw == old) and (rec.state == ("green" if ok_old else "yellow")) and (rec.reason == reason_old)
        st["green" if ok_old else "yellow"] += 1
        if not good:
            st["mismatches"].append({"kind": kind, "addr": "0x%08X" % args[0], "old_state": ok_old, "new": rec.to_json()})

    if n <= 9:
        P4 = P.mods["P4"]
        orig = P4.analyse

        def analyse(a, read32, limit_end, toc, max_steps=400000):
            if busy[0] or rec_depth[0]:
                return orig(a, read32, limit_end, toc, max_steps)
            rec_depth[0] += 1
            try:
                r = orig(a, read32, limit_end, toc, max_steps)
            finally:
                rec_depth[0] -= 1
            if max_steps == 400000:
                st["calls"] += 1
                ctx = ProofContext(read32, toc, keep_raw=True)
                fn = FunctionInput(a, limit_end)

                def go():
                    rec = P4P.record(fn, P4P.analyse(fn, ctx), ctx)
                    return rec, rec.raw
                check("analyse", (a,), r, go)
            return r
        rec_depth = [0]
        P4P = P if n != 5 else load_pass(5)
        P4.analyse = analyse
        if n == 5:
            P5 = P.mods["P5"]
            uorig = P5.analyse_union

            def analyse_union(a, read32, lim, toc, rows_after, first_error):
                if busy[0] or rec_depth[0]:
                    return uorig(a, read32, lim, toc, rows_after, first_error)
                rec_depth[0] += 1
                try:
                    ru = uorig(a, read32, lim, toc, rows_after, first_error)
                finally:
                    rec_depth[0] -= 1
                st["union_calls"] += 1
                ctx = ProofContext(read32, toc, keep_raw=True)
                fn = FunctionInput(a, lim, rows_after=list(rows_after))

                def go():
                    rec = P.union(fn, first_error, ctx)
                    raw = rec.raw if rec.state == "green" else {"error": rec.reason}
                    return rec, raw
                old = ru[0] if ru[0] is not None else {"error": ru[1]}
                check("union", (a,), old, go)
                return ru
            P5.analyse_union = analyse_union
    else:
        P10 = P.mods["P10"]
        iorig = P10.import_stub

        def import_stub(a, end, ws, row, body, libs):
            r = iorig(a, end, ws, row, body, libs)
            if busy[0]:
                return r
            st["import_calls"] += 1
            ctx = ProofContext(libs=libs, keep_raw=True)
            fn = FunctionInput(a, end, words=list(ws), row=row, body=body)

            def go():
                rec = P.record(fn, P.analyse(fn, ctx), ctx)
                return rec, rec.raw
            check("import", (a,), r, go)
            return r
        P10.import_stub = import_stub
    suite = unittest.defaultTestLoader.loadTestsFromModule(tmod)
    res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    st.update(tests_run=res.testsRun, failures=len(res.failures) + len(res.errors), skipped=len(res.skipped))
    st["fail_text"] = [str(t[1])[-600:] for t in (res.failures + res.errors)][:3]
    print(json.dumps(st))
    return 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1])))
