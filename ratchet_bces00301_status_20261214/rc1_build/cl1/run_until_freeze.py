# [claude 2026-12-07] Repeat the SAME build with the SAME settings until one run freezes (so the freeze watch in
# run_cl.py captures host stacks + guest memory), or until MAX runs are done. One run at a time, each with its own tag.
#   python run_until_freeze.py PREFIX SECS MAX [ENV=VALUE ...]      e.g.  EXE_TAG=wws3 python run_until_freeze.py cl1b 130 4
# Tags are PREFIX1, PREFIX2, ... Each run writes ab_E_inf3\result_<tag>.json. Prints one summary line per run.
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SB = os.path.join(os.path.dirname(HERE), "ab_E_inf3")
prefix, secs, mx = sys.argv[1], sys.argv[2], int(sys.argv[3]); extra = sys.argv[4:]
for i in range(1, mx + 1):
    tag = "%s%d" % (prefix, i)
    subprocess.run([sys.executable, os.path.join(HERE, "run_cl.py"), tag, secs] + extra,
                   stdout=open(os.path.join(HERE, "runs_%s_harness.out" % tag), "w"),
                   stderr=open(os.path.join(HERE, "runs_%s_harness.err" % tag), "w"))
    try:
        r = json.load(open(os.path.join(SB, "result_%s.json" % tag)))
    except Exception as e:
        print("RUN %s: no result json (%r)" % (tag, e), flush=True); break
    print("RUN %s: flips=%s rendered=%s max_draws=%s freeze_at=%s caps=%s spu_stopped=%s minimized=%d alive=%s" % (
        tag, r["flips_last"], r["rendered_last"], r["max_draws"], r["freeze_detected_at_s"], r["freeze_captures"],
        r["spu_stopped"], len(r["minimized_events"]), r["alive_at_end"]), flush=True)
    if r["freeze_detected_at_s"] is not None or r["spu_stopped"]:
        print("STOP: run %s froze or lost an SPU; captures are in cl1\\runs\\%s" % (tag, tag), flush=True); break
