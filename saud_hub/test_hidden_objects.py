# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""test_hidden_objects.py -- unit tests for hidden_objects.py (known case: SW3Z [saud-jobbss] layout).
Run: python test_hidden_objects.py"""
import json, os, shutil, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hidden_objects as H

PROF = H.load_profile("BLJM60313")
FRN, INJ, OUTJ = H.FRN, H.INJ, H.OUTJ


def make_snapshot(counts, seen=(), bad=None, zero=()):
    """counts per job; seen = [(job, entry)] reported in view; bad = {(j,k): 'nan'|'inverted'}; zero = [(j,k)]."""
    nj = len(counts); ins = []; outs = []
    for j, n in enumerate(counts):
        blk = bytearray(INJ)
        for k in range(n):
            o = k * 96
            struct.pack_into(">I", blk, o + 40, 0x01000000 + j * 0x10000 + k * 0x60)
            mn = (k * 10.0, 0.0, j * 10.0); mx = (k * 10.0 + 5, 3.0, j * 10.0 + 5)
            if bad and bad.get((j, k)) == "nan":
                mn = (float("nan"), 0.0, 0.0)
            if bad and bad.get((j, k)) == "inverted":
                mn, mx = mx, mn
            struct.pack_into(">3f", blk, o + 48, *mn); struct.pack_into(">3f", blk, o + 60, *mx)
            if (j, k) in zero:
                blk[o:o + 96] = bytes(96)
        ins.append(bytes(blk))
        ob = bytearray(OUTJ); p = 0x10
        for (sj, sk) in seen:
            if sj == j:
                struct.pack_into(">2I", ob, p, 5, 0x14); struct.pack_into(">I", ob, p + 8, 0x01000000 + j * 0x10000 + sk * 0x60)
                p += 0x14
        outs.append(bytes(ob))
    return bytes(FRN) + b"".join(ins) + b"".join(outs) + struct.pack(f">{nj}I", *counts) + struct.pack(">I", nj) + b"SAUDJOB2"


class T(unittest.TestCase):
    def test_layout_model(self):
        io, clo, chi, blo, bhi = H.loader_layout(PROF, False)
        self.assertEqual((io, clo, chi, blo, bhi), (0x2800, 0x2540, 0x2FD0, 0, 0x7D0))
        io, clo, chi, blo, bhi = H.loader_layout(PROF, True)
        self.assertEqual((io, blo, bhi), (0x3000, 0, 0))

    def test_bss_off_blocks_entries_0_to_20(self):
        _, ins, outs, counts = H.parse_snapshot(make_snapshot([100, 100, 25]))
        pf = H.preflight(PROF, ins, counts, fix_active=False)
        blocked = [o for o in pf["objects"] if o["state"] == "present_but_blocked"]
        self.assertEqual(len(blocked), 63)
        self.assertEqual(sorted({o["entry"] for o in blocked}), list(range(21)))
        self.assertTrue(all(o["cause_class"] == "culling" for o in blocked))
        self.assertIn("spu_run_spurs_job", blocked[0]["blocked_by"]["function"])
        self.assertEqual(pf["by_state"]["camera_dependent"], 225 - 63)

    def test_fix_blocks_none(self):
        _, ins, outs, counts = H.parse_snapshot(make_snapshot([100, 100, 25]))
        pf = H.preflight(PROF, ins, counts, fix_active=True)
        self.assertEqual(pf["by_state"]["present_but_blocked"], 0)
        self.assertEqual(pf["by_state"]["camera_dependent"], 225)

    def test_invalid_and_zero_entries(self):
        raw = make_snapshot([50], bad={(0, 30): "nan", (0, 31): "inverted"}, zero=[(0, 32)])
        _, ins, outs, counts = H.parse_snapshot(raw)
        pf = H.preflight(PROF, ins, counts, fix_active=True)
        st = {o["entry"]: (o["state"], o["flags"]) for o in pf["objects"]}
        self.assertEqual(st[30][0], "present_but_blocked"); self.assertIn("non_finite_bounds", st[30][1])
        self.assertEqual(st[31][0], "present_but_blocked"); self.assertIn("inverted_bounds", st[31][1])
        self.assertEqual(st[32][0], "present_but_blocked"); self.assertIn("all_zero", st[32][1])
        self.assertEqual(pf["by_state"]["present_but_blocked"], 3)

    def test_draw_skip_switch(self):
        _, ins, outs, counts = H.parse_snapshot(make_snapshot([10]))
        pf = H.preflight(PROF, ins, counts, fix_active=True, env={"SAUD_SKIP_FP": "0x1234"})
        self.assertEqual(pf["by_state"]["present_but_blocked"], 10)
        self.assertEqual(pf["objects"][0]["cause_class"], "draw-skip")

    def test_runtime_seen_and_blocked_but_seen(self):
        raw = make_snapshot([100], seen=[(0, 5), (0, 50), (0, 60)])
        _, ins, outs, counts = H.parse_snapshot(raw)
        pf = H.preflight(PROF, ins, counts, fix_active=False)
        rt = H.runtime_pass(PROF, [("s1", raw)], pf)
        self.assertEqual(rt["objects_seen_in_view"], 3)
        self.assertEqual(rt["blocked_but_seen"], ["j00e005"])
        self.assertEqual(rt["by_state_after"]["present_and_visible"], 2)

    def test_bad_snapshot_rejected(self):
        with self.assertRaises(ValueError):
            H.parse_snapshot(b"\0" * 100)

    def test_elf_job_header(self):
        d = tempfile.mkdtemp()
        try:
            ea, va, off = 0x5DF180, 0x10000, 0x1000
            img = bytearray(0x1000 + 0x600000)
            img[0:4] = b"\x7fELF"; img[4] = 2
            struct.pack_into(">Q", img, 0x20, 0x40); struct.pack_into(">HH", img, 0x36, 56, 1)
            struct.pack_into(">I", img, 0x40, 1); struct.pack_into(">QQQQ", img, 0x48, off, va, va, 0x600000)
            p = off + ea - va
            img[p + 0x30:p + 0x3C] = b"JOBCRT Ver13"; struct.pack_into(">II", img, p + 0x3C, 0x2FD0, 0x2540)
            path = os.path.join(d, "e.elf"); open(path, "wb").write(img)
            self.assertEqual(H.job_header_from_elf(path, ea), {"sig": True, "crt_mem": "0x2fd0", "crt_file": "0x2540"})
        finally:
            shutil.rmtree(d)

    def test_rsxcap_parse_and_db(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "vs")); os.makedirs(os.path.join(d, "frame_00_b0"))
            open(os.path.join(d, "vs", "vs_000_7B582B29.hlsl"), "w").write("/* slot 0 hash 0x7B582B29 instrs 6 start 0 bytes 96 */\nx\n")
            open(os.path.join(d, "frame_00_b0", "manifest.txt"), "w").write(
                "frame_count=19152 draws=2\n--- ops ---\n"
                "op002 DRAW  rt=0x0 fp=0x0F1DDA01 vs=0 n=88 cmask=0 blend=1 bk=0\n"
                "op003 DRAW  rt=0x0 fp=0x0F1DDB01 vs=0 n=31 cmask=0xF blend=0 bk=0\n")
            vs, fps, frames = H.parse_rsxcap(d)
            self.assertEqual(vs[0]["hash"], "7B582B29"); self.assertEqual(vs[0]["instrs"], 6)
            self.assertEqual(frames[0]["frame"], 19152); self.assertEqual(frames[0]["draws"], 2)
            self.assertEqual(fps["0F1DDA01"]["cmask0_draws"], 1); self.assertEqual(fps["0F1DDB01"]["cmask0_draws"], 0)
            db = os.path.join(d, "shaders.db")
            H.store_shaders(db, "T", "r1", vs, fps); H.store_shaders(db, "T", "r2", vs, fps)
            import sqlite3
            c = sqlite3.connect(db)
            self.assertEqual(c.execute("select count(*), max(runs) from shaders").fetchone(), (3, 2))
            c.close()
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_report_files(self):
        d = tempfile.mkdtemp()
        try:
            raw = make_snapshot([30], seen=[(0, 25)])
            _, ins, outs, counts = H.parse_snapshot(raw)
            pf = H.preflight(PROF, ins, counts, fix_active=False)
            rt = H.runtime_pass(PROF, [("s", raw)], pf)
            rep = H.build_report(PROF, "t", {"x": 1}, pf, rt)
            H.topdown_png(pf, os.path.join(d, "map_before_play.png"), "T")
            jp, hp = H.write_report(rep, d)
            r = json.load(open(jp, encoding="utf-8"))
            self.assertEqual(r["preflight"]["by_state"]["present_but_blocked"], 21)
            self.assertTrue(r["summary_ar"].startswith("Before play"))
            self.assertTrue(os.path.isfile(os.path.join(d, "map_before_play.png")))
            self.assertIn("8_level3_only", r["checklist"])
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=1)
