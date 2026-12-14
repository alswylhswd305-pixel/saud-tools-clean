"""Test of run_summary.py on made-up run files (no game needed).  python test_run_summary.py -> ALL OK"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_summary as t

LOG = """[saud-jobmod-extra] ON: image 220 = EA 0x00990A00 -> LS 0x4000 span 0x7B94 (code only)
[saud-pieces] ON: 20 of 20 physpc code pieces registered (images 221..240)
[spu-smc] NEW site #0 img=802016980 entry=0x00A2C stop pc=0x00A34 word 0x12345678 (steps=2) -- handing to the interpreter
[spu-smc] NEW site #1 img=802016980 entry=0x1B040 stop pc=0x1B048 word 0x04000192 (steps=2) -- handing to the interpreter
[spu-smc] NEW site #2 img=216 entry=0x06948 stop pc=0x06950 word 0x12345678 (steps=2) -- handing to the interpreter
[spu-smc] total hand-offs 4 (distinct sites so far: 3)
[saud-pieces] claim #1: image 230 (EA 0x008D8100, 0x850 bytes) at LS 0x1B040, delta 2160
[spu-smc] total hand-offs 8 (distinct sites so far: 3)
[saud-pieces] claims=64 resolved=70 dropped_by_get=60 bytes_differ=0 rejected=0 table_full=0
[saud-pieces] claims=128 resolved=140 dropped_by_get=120 bytes_differ=0 rejected=0 table_full=0
[saud-pieces] GET of EA 0x008D8100 size 0x850 at LS 0x1B040: bytes differ from the lifted piece, left to the interpreter
"""
CSV = """t,iconic,left,top,right,bottom,foreground
2.0,0,69,0,1210,672,pid=1 title=SAUD x - BCES00301 | FPS: 60.00 | batches: 60 | draws: 2 | 1280x720
90.0,0,69,0,1210,672,pid=1 title=SAUD x - BCES00301 | FPS: 30.00 | batches: 30 | draws: 1853 | 1280x720
92.0,0,69,0,1210,672,pid=1 title=SAUD x - BCES00301 | FPS: 28.00 | batches: 28 | draws: 2246 | 1280x720
94.0,0,69,0,1210,672,pid=1 title=SAUD x - BCES00301 | FPS: 60.00 | batches: 60 | draws: 12 | 1280x720
96.0,0,69,0,1210,672,pid=2 title=Some other window
"""


def main():
    p = t.parse_log(LOG)
    assert p["sites"] == 3 and p["sites_piece_area"] == 1 and p["handoffs_last_pow2"] == 8, p
    assert p["pieces"] == "ON" and p["piece_claims_logged"] == 1 and p["piece_problems"] == 1 and p["jobmod_extra"] == "ON", p
    assert p["piece_stats"] == {"claims": 128, "resolved": 140, "dropped_by_get": 120, "bytes_differ": 0, "rejected": 0, "table_full": 0}, p
    q = t.parse_log("[saud-pieces] OFF by SAUD_PIECES_OFF: 20 physpc code pieces stay interpreted\n")
    assert q["pieces"] == "OFF" and q["sites"] == 0 and q["piece_stats"] is None and q["handoffs_last_pow2"] == 0, q
    print("OK parse_log: sites, piece-area sites, last hand-off count, piece switch, counters, problems")
    with tempfile.TemporaryDirectory() as d:
        ab, runs = os.path.join(d, "ab"), os.path.join(d, "runs")
        os.makedirs(ab); os.makedirs(os.path.join(runs, "x1"))
        with open(os.path.join(ab, "boot_x1.log"), "w") as f:
            f.write(LOG)
        with open(os.path.join(ab, "result_x1.json"), "w") as f:
            json.dump({"flips_last": 6600, "freeze_detected_at_s": None, "spu_stopped": 0, "alive_at_end": True,
                       "minimized_events": [], "seconds": 105}, f)
        with open(os.path.join(runs, "x1", "window.csv"), "w") as f:
            f.write(CSV)
        s = t.summarize("x1", ab, runs, 88.0, 1000)
        assert (s["fps_n"], s["fps_avg"], s["fps_min"], s["fps_max"]) == (2, 29.0, 28.0, 30.0), s   # menus and other windows left out
        assert s["flips"] == 6600 and s["freeze_at_s"] is None and s["minimized"] == 0, s
        txt = t.line(s)
        assert "x1" in txt and "sites=3 (piece area 1)" in txt and "avg=29.0" in txt and "problems=1" in txt, txt
        m = t.summarize("nothere", ab, runs, 88.0, 1000)
        assert m.get("missing") == "result" and "nothere" in t.line(m)
        assert t.main(["x1", "--ab", ab, "--runs", runs, "--json"]) == 0
    print("OK summarize: in-level FPS only counts game samples with enough draws; a missing run is reported, not invented")
    print("ALL OK")


if __name__ == "__main__":
    main()
