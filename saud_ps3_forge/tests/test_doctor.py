# Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for forge doctor. All inputs are invented (clean room: no game data, no real logs)."""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE_ROOT = os.path.dirname(HERE)
sys.path.insert(0, FORGE_ROOT)

from forge import doctor as D  # noqa: E402


def elf_header(cls=2, data=2, machine=21, etype=2):
    ident = b"\x7fELF" + bytes([cls, data, 1, 0x66]) + b"\0" * 8
    endian = ">" if data == 2 else "<"
    rest = struct.pack(endian + "HHI", etype, machine, 1)
    return ident + rest + b"\0" * (64 - len(ident) - len(rest))


def write(path, data, mode="wb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        f.write(data)
    return path


def funcmap(rows):
    return {"summary": {"title_id": "TEST00001", "rows": len(rows)},
            "rows": [{"addr": "0x%08X" % a, "end": "0x%08X" % (a + 8), "state": s} for a, s in rows]}


LOG = """boot ok
[HLE] MISSING NID 0x12345678 in cellPad
stub: cellGcmSys something
UNIMPLEMENTED instruction
Segmentation fault (SIGSEGV) at 0x0
loading C:\\Users\\testuser\\Games\\x\\EBOOT.BIN
loading /home/otherguy/games/y
ASSERT failed: rsx error bad format
fatal: spu error halt
last line one
line two
line three
line four
"""


class T1Elf(unittest.TestCase):
    def test_ppu_elf64_pass(self):
        with tempfile.TemporaryDirectory() as d:
            r = D.check_elf(write(os.path.join(d, "a.elf"), elf_header()))
            self.assertEqual(r["status"], "OK")
            self.assertIn("PPU ELF64", r["kind"])
            self.assertEqual(r["size_bytes"], 64)

    def test_spu_elf32_pass(self):
        with tempfile.TemporaryDirectory() as d:
            r = D.check_elf(write(os.path.join(d, "s.elf"), elf_header(cls=1, machine=23)))
            self.assertEqual(r["status"], "OK")
            self.assertIn("SPU ELF32", r["kind"])

    def test_invalid_and_little_endian_warn(self):
        with tempfile.TemporaryDirectory() as d:
            r = D.check_elf(write(os.path.join(d, "x.bin"), b"SCE\0 not an elf at all........"))
            self.assertEqual(r["status"], "WARN")
            r = D.check_elf(write(os.path.join(d, "le.elf"), elf_header(data=1)))
            self.assertEqual(r["status"], "WARN")
            r = D.check_elf(write(os.path.join(d, "m.elf"), elf_header(machine=3)))
            self.assertEqual(r["status"], "WARN")
            r = D.check_elf(os.path.join(d, "missing.elf"))
            self.assertEqual(r["status"], "FAIL")
            r = D.check_elf(write(os.path.join(d, "tiny"), b"\x7f"))
            self.assertEqual(r["status"], "WARN")


class T2Funcmap(unittest.TestCase):
    def test_counts(self):
        with tempfile.TemporaryDirectory() as d:
            rows = [(0x10000, "green"), (0x10008, "green"), (0x10010, "yellow"), (0x10018, "guarded"),
                    (0x10020, "not_code"), (0x10028, "interior_label"), (0x10030, "red")]
            p = write(os.path.join(d, "funcmap_result.json"), json.dumps(funcmap(rows)), "w")
            r = D.check_funcmap(p)
            self.assertEqual(r["rows_total"], 7)
            self.assertEqual([r["states"][s] for s in D.STATES], [2, 1, 1, 1, 1, 1])
            self.assertEqual(r["title_id"], "TEST00001")
            self.assertEqual(r["status"], "WARN")  # red rows
            self.assertEqual(r["note"], D.COVERAGE_NOTE)

    def test_bad_funcmap(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(D.check_funcmap(write(os.path.join(d, "b.json"), "{nope", "w"))["status"], "FAIL")
            self.assertEqual(D.check_funcmap(write(os.path.join(d, "l.json"), "[1,2]", "w"))["status"], "WARN")
            self.assertEqual(D.check_funcmap(os.path.join(d, "nope.json"))["status"], "FAIL")


class T3Log(unittest.TestCase):
    def test_signatures_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            r = D.check_runtime_log(write(os.path.join(d, "stderr.txt"), LOG, "w"))
            cats = {c["category"]: c["count"] for c in r["signatures"]}
            for c in ("missing NID", "stub", "unimplemented", "crash / signal", "assert", "fatal", "RSX error",
                      "SPU error", "missing cell* call"):
                self.assertIn(c, cats)
            self.assertEqual(r["status"], "WARN")
            self.assertEqual(len(r["last_lines"]), 10)
            joined = "\n".join(r["last_lines"])
            self.assertNotIn("testuser", joined)
            self.assertNotIn("otherguy", joined)
            self.assertIn("<USER_HOME>", joined)
            self.assertIn("<USER_HOME>", joined)

    def test_invalid_utf8_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            r = D.check_runtime_log(write(os.path.join(d, "bad.txt"), b"ok\n\xff\xfe ERROR here\n"))
            self.assertEqual(r["lines_total"], 2)
            self.assertEqual(r["signatures"][0]["category"], "error")
            clean = D.check_runtime_log(write(os.path.join(d, "clean.txt"), b"all fine\n"))
            self.assertEqual(clean["status"], "OK")
            self.assertEqual(D.check_runtime_log(os.path.join(d, "none.txt"))["status"], "FAIL")

    def test_home_scrub(self):
        home = os.path.expanduser("~")
        s = D.scrub("file " + os.path.join(home, "x", "y.txt"))
        self.assertNotIn(home, s)
        self.assertIn("<USER_HOME>", s)


class T4Env(unittest.TestCase):
    def test_env_vars_redacted(self):
        env = {"SAUD_FORGE_ROOT": "/tmp/x", "RECOMP_API_TOKEN": "abc123", "PS3RECOMP_HOME": "/opt/p",
               "SAUD_PASSWORD": "pw", "PATH": "/bin", "MY_SAUD_X": "no"}
        r = D.check_env_vars(env)
        got = {x["name"]: x["value"] for x in r["variables"]}
        self.assertEqual(set(got), {"SAUD_FORGE_ROOT", "RECOMP_API_TOKEN", "PS3RECOMP_HOME", "SAUD_PASSWORD"})
        self.assertEqual(got["RECOMP_API_TOKEN"], "<REDACTED>")
        self.assertEqual(got["SAUD_PASSWORD"], "<REDACTED>")
        self.assertEqual(got["SAUD_FORGE_ROOT"], "/tmp/x")
        self.assertNotIn("abc123", json.dumps(r))
        self.assertEqual(D.check_env_vars({"PATH": "/bin"})["variables"], [])

    def test_environment_section(self):
        e = D.check_environment()
        self.assertIn(e["status"], ("OK", "WARN", "FAIL"))
        for k in ("pytest", "cc", "cmake", "ghidra", "dxc"):
            self.assertIn(k, e["tools"])
        self.assertTrue(e["forge_import_health"]["ok"])
        self.assertEqual(D.check_environment(os.path.join(tempfile.gettempdir(), "no_such_dir_doctor_xyz"))["status"],
                         "FAIL")


class T5Report(unittest.TestCase):
    def test_zero_arg_report(self):
        rep = D.build_report()
        self.assertEqual(set(rep) >= {"environment", "env_vars", "verdict"}, True)
        self.assertNotIn("funcmap", rep)
        txt = D.render_text(rep)
        self.assertIn("Doctor Report", txt)
        sec = txt.split("[2]")[1]
        if rep["env_vars"]["count"]:
            for x in rep["env_vars"]["variables"]:
                self.assertIn(x["name"] + "=", sec)
        else:
            self.assertIn("none", sec)
        self.assertIn("Verdict:", txt)

    def test_full_report_verdict_and_note(self):
        with tempfile.TemporaryDirectory() as d:
            fm = write(os.path.join(d, "fm.json"), json.dumps(funcmap([(0x1000, "green"), (0x1008, "yellow")])), "w")
            elf = write(os.path.join(d, "g.elf"), elf_header())
            log = write(os.path.join(d, "stderr.txt"), LOG, "w")
            rep = D.build_report(funcmap=fm, elf=elf, runtime_log=log)
            self.assertEqual(rep["verdict"]["status"], "WARN")
            txt = D.render_text(rep)
            self.assertIn(D.COVERAGE_NOTE, txt)
            self.assertIn("ELF Sanity Check  (OK)", txt)
            self.assertNotIn("testuser", txt)
            bad = D.build_report(elf=os.path.join(d, "missing.elf"))
            self.assertEqual(bad["verdict"]["status"], "FAIL")


class T6Cli(unittest.TestCase):
    def cli(self, *args, env=None):
        e = dict(os.environ)
        e.update(env or {})
        return subprocess.run([sys.executable, "-m", "forge", "doctor"] + list(args), cwd=FORGE_ROOT,
                              capture_output=True, text=True, env=e)

    def test_zero_args(self):
        r = self.cli()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SAUD PS3 Forge - Doctor Report", r.stdout)
        self.assertIn("Environment Variables", r.stdout)

    def test_json_out_and_secret(self):
        with tempfile.TemporaryDirectory() as d:
            log = write(os.path.join(d, "stderr.txt"), LOG, "w")
            elf = write(os.path.join(d, "g.elf"), elf_header())
            fm = write(os.path.join(d, "fm.json"), json.dumps(funcmap([(0x1000, "green")])), "w")
            out = os.path.join(d, "o")
            r = self.cli("--json", "--runtime-log", log, "--elf", elf, "--funcmap", fm, "--out", out,
                         env={"SAUD_SECRET_KEY": "dont-leak-me", "RECOMP_MODE": "test"})
            self.assertEqual(r.returncode, 0, r.stderr)
            j = json.loads(r.stdout)
            self.assertEqual(j["tool"], "doctor")
            self.assertNotIn("_text", j)
            self.assertNotIn("dont-leak-me", r.stdout)
            self.assertIn("RECOMP_MODE", r.stdout)
            self.assertTrue(os.path.isfile(os.path.join(out, "doctor_report.json")))
            with open(os.path.join(out, "doctor_report.txt"), encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("Runtime Log Triage", txt)
            self.assertIn("<REDACTED>", txt)
            self.assertNotIn("dont-leak-me", txt)
            self.assertNotIn("testuser", txt)
            again = self.cli("--out", out)
            self.assertNotEqual(again.returncode, 0)  # never overwrites an existing report

    def test_text_with_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            log = write(os.path.join(d, "stderr.txt"), LOG, "w")
            r = self.cli("--runtime-log", log)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Verdict: WARN", r.stdout)
            self.assertIn("missing NID", r.stdout)


if __name__ == "__main__":
    unittest.main()
