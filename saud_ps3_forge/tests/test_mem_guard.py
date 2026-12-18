# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for forge.mem_guard and runtime/saud_mem_guard.h (including C11 self-test)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import mem_guard  # noqa: E402


class TestMemGuard(unittest.TestCase):
    def test_emit_header_creates_side_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            out_d = os.path.join(td, "hdr_out")
            p = subprocess.run(
                [sys.executable, "-B", "-m", "forge", "mem-guard", "emit-header",
                 "--title-id", "TEST00001", "--out", out_d],
                cwd=FORGE, capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            r = json.loads(p.stdout)
            self.assertTrue(r["originals_unchanged"])
            self.assertIn("saud_mem_guard.h", r["files"])
            self.assertIn("saud_mem_guard_config.h", r["files"])
            self.assertIn("README_INTEGRATION.md", r["files"])
            for fn in r["files"]:
                self.assertTrue(os.path.isfile(os.path.join(out_d, fn)))

    def test_analyze_detects_first_corruption_and_preceding_history(self):
        events = [
            {"seq": 1, "timestamp_ns": 1000, "pc_va": "0x00100010", "func_name": "init_buf",
             "op": "WRITE", "guest_addr": "0x20001000", "size": 4, "old_val": "0x0", "new_val": "0x11111111",
             "violation": "OK", "region": "hero_state"},
            {"seq": 2, "timestamp_ns": 2000, "pc_va": "0x00100040", "func_name": "read_buf",
             "op": "READ", "guest_addr": "0x20001000", "size": 4, "old_val": "0x11111111", "new_val": "0x11111111",
             "violation": "OK", "region": "hero_state"},
            {"seq": 3, "timestamp_ns": 3000, "pc_va": "0x00100288", "func_name": "bad_copy",
             "op": "WRITE", "guest_addr": "0x20001000", "size": 4, "old_val": "0x11111111", "new_val": "0xDEADBEEF",
             "violation": "PROTECTED_WRITE", "region": "hero_state"},
            {"seq": 4, "timestamp_ns": 4000, "pc_va": "0x00100290", "func_name": "bad_copy",
             "op": "CANARY", "guest_addr": "0x20001040", "size": 8, "old_val": "0xCAFEBABE12345678", "new_val": "0x0",
             "violation": "CANARY_CORRUPTED", "region": "stack_canary"},
        ]
        with tempfile.TemporaryDirectory() as td:
            log_p = os.path.join(td, "trace.jsonl")
            out_d = os.path.join(td, "analysis")
            with open(log_p, "w", encoding="utf-8") as f:
                for ev in events:
                    f.write(json.dumps(ev) + "\n")
            res = mem_guard.analyze(log_p, out=out_d)
            self.assertTrue(res["originals_unchanged"])
            self.assertEqual(res["total_events"], 4)
            self.assertEqual(res["total_violations"], 2)
            self.assertEqual(res["first_violation_kind"], "PROTECTED_WRITE")
            self.assertEqual(res["first_violation_func"], "bad_copy")
            self.assertEqual(res["first_violation_pc"], "0x00100288")
            with open(os.path.join(out_d, "mem_guard_report.json"), encoding="utf-8") as f:
                rep = json.load(f)
            prec = rep["first_violation"]["preceding_accesses"]
            self.assertEqual([x["seq"] for x in prec], [1, 2])
            self.assertTrue(os.path.isfile(os.path.join(out_d, "mem_guard_report.md")))

    def test_c11_header_compiles_and_catches_first_corruption(self):
        cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("no C compiler on PATH")
        c_src = r'''
#include <assert.h>
#include <stdio.h>
#include "saud_mem_guard.h"

static int g_halted = 0;
static void on_halt(saud_mg_ctx_t *ctx, const saud_mg_event_t *ev) {
    (void)ctx;
    (void)ev;
    g_halted += 1;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    saud_mg_ctx_t ctx;
    saud_mg_init(&ctx, argv[1], true);
    ctx.on_violation = on_halt;
    saud_mg_set_guest_bounds(&ctx, 0x00010000u, 0x10000000u);
    assert(saud_mg_add_watch(&ctx, "vtable_ro", 0x00200000u, 0x100u, SAUD_MG_WATCH_READ | SAUD_MG_PROTECT_WRITE));

    uint64_t canary_word = 0;
    assert(saud_mg_add_canary(&ctx, "stack_guard", 0x00300000u, &canary_word, 0x5A0DC0DE12345678ull));

    /* Benign read */
    assert(saud_mg_on_read(&ctx, 0x00010100u, "func_ok_read", 0x00200010u, 4u, 0x1234u) == SAUD_MG_OK);
    assert(!ctx.has_violation);

    /* Simulate silent buffer overflow corrupting the canary, then a write hook notices it */
    canary_word = 0xBAD0BAD0BAD0BAD0ull;
    saud_mg_violation_t v1 = saud_mg_on_write(&ctx, 0x00010244u, "func_overflow", 0x002FFF00u, 4u, 0u, 0x99u);
    assert(v1 == SAUD_MG_VIOL_CANARY_BROKEN);
    assert(ctx.has_violation);
    assert(g_halted == 1);

    /* Subsequent protected write also recorded */
    saud_mg_violation_t v2 = saud_mg_on_write(&ctx, 0x00010300u, "func_clobber", 0x00200010u, 4u, 0x1234u, 0xDEADu);
    assert(v2 == SAUD_MG_VIOL_PROTECTED_WRITE);

    assert(saud_mg_flush_jsonl(&ctx, argv[1]));
    assert(saud_mg_flush_csv(&ctx, argv[2]));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            c_path = os.path.join(td, "selftest.c")
            bin_path = os.path.join(td, "selftest.exe" if os.name == "nt" else "selftest")
            jsonl_path = os.path.join(td, "trace.jsonl")
            csv_path = os.path.join(td, "trace.csv")
            with open(c_path, "w", encoding="utf-8") as f:
                f.write(c_src)
            hdr_dir = os.path.join(FORGE, "runtime")
            cp = subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", hdr_dir, c_path, "-o", bin_path],
                                capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            rp = subprocess.run([bin_path, jsonl_path, csv_path], capture_output=True, text=True)
            self.assertEqual(rp.returncode, 0, rp.stderr)

            # Analyze JSONL via CLI
            out_j = os.path.join(td, "out_jsonl")
            ap = subprocess.run(
                [sys.executable, "-B", "-m", "forge", "mem-guard", "analyze", "--log", jsonl_path, "--out", out_j],
                cwd=FORGE, capture_output=True, text=True,
            )
            self.assertEqual(ap.returncode, 0, ap.stderr)
            rj = json.loads(ap.stdout)
            self.assertEqual(rj["first_violation_kind"], "CANARY_CORRUPTED")
            self.assertEqual(rj["first_violation_func"], "func_overflow")
            self.assertEqual(rj["first_violation_pc"], "0x00010244")
            self.assertEqual(rj["total_violations"], 2)

            # Analyze CSV as well
            out_c = os.path.join(td, "out_csv")
            rc = mem_guard.analyze(csv_path, out=out_c)
            self.assertEqual(rc["first_violation_kind"], "CANARY_CORRUPTED")
            self.assertEqual(rc["total_violations"], 2)


if __name__ == "__main__":
    unittest.main()
