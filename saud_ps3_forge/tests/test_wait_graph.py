# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""wait-graph: invented fixtures - a wait cycle, waits with no signaller (PPU + SPU), and a clean deadlock-free image."""
import json, os, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import synth as S, wait_graph as WG  # noqa: E402
from forge.elfio import Elf  # noqa: E402

TEXT = 0x10000
STUBS = {"sys_event_flag_wait": 0x10800, "sys_event_flag_set": 0x10810, "sys_cond_wait": 0x10820,
         "sys_lwmutex_lock": 0x10830, "sys_lwmutex_unlock": 0x10840, "sys_cond_signal": 0x10850}
X, Y, COND = 0x00200010, 0x00200020, 0x00200030


def obj(a, addr):        # lis r3,hi ; addi r3,r3,lo
    a.emit(S.lis(3, addr >> 16), S.addi(3, 3, addr & 0xFFFF))


def image(funcs, spu=None, unnamed_stub=None):
    """funcs: {name: (addr, builder(asm))}. Returns (elf_bytes, funcmap rows)."""
    a = S.Asm(TEXT)
    rows = []
    for name, (addr, build) in sorted(funcs.items(), key=lambda kv: kv[1][0]):
        a.pad_to(addr)
        start = a.pc
        build(a)
        a.emit(S.BLR)
        rows.append({"addr": "0x%08X" % start, "end": "0x%08X" % a.pc, "state": "yellow", "name": name})
    for name, addr in sorted(STUBS.items(), key=lambda kv: kv[1]):
        a.pad_to(addr)
        a.emit(S.li(12, 0), S.BLR)
        st = "yellow" if name == unnamed_stub else "green"
        rows.append({"addr": "0x%08X" % addr, "end": "0x%08X" % (addr + 8), "state": st, "name": name, "rule": "nid", "evidence": {"n": 1}})
    segs = [(TEXT, a.bytes(), 5)]
    data = b"\0" * 0x40
    if spu:
        data += S.spu_elf(spu)
    segs.append((0x20000, data, 6))
    return S.ppu_elf(segs), rows


def analyse(funcs, **k):
    b, rows = image(funcs, **k)
    return WG.analyse(Elf(data=b), rows)


def fa(a):   # waits X, sets Y
    obj(a, X); a.call(STUBS["sys_event_flag_wait"]); obj(a, Y); a.call(STUBS["sys_event_flag_set"])


def fb(a):   # waits Y, sets X
    obj(a, Y); a.call(STUBS["sys_event_flag_wait"]); obj(a, X); a.call(STUBS["sys_event_flag_set"])


class TestCycle(unittest.TestCase):
    def test_two_function_wait_cycle(self):
        r = analyse({"thread_a": (0x10000, fa), "thread_b": (0x10100, fb)})
        self.assertEqual(r["counts"]["cycles"], 1)
        self.assertEqual(r["cycles"][0]["functions"], ["ppu:0x00010000", "ppu:0x00010100"])
        objs = {o for e in r["cycles"][0]["edges"] for o in e["objects"]}
        self.assertEqual(objs, {"sys_event_flag@0x00200010", "sys_event_flag@0x00200020"})
        self.assertEqual(r["unmatched_waits"], [])


class TestMissingSignaller(unittest.TestCase):
    def test_ppu_wait_without_signaller_and_spu_mailbox(self):
        def fc(a):
            obj(a, COND); a.call(STUBS["sys_cond_wait"])
        spu = [S.rdch(3, 29), S.wrch(28, 3), S.SPU_BI_LR]            # SPU waits on its inbound mailbox
        r = analyse({"waiter": (0x10000, fc)}, spu=spu)
        got = sorted((u["object"], u["api"]) for u in r["unmatched_waits"])
        self.assertEqual(got, [("spu_in_mbox:?", "rdch"), ("sys_cond@0x00200030", "sys_cond_wait")])
        self.assertEqual(r["counts"]["cycles"], 0)
        self.assertEqual(r["counts"]["spu_sites"], 2)

    def test_unproven_stub_name_is_not_trusted(self):        # no auto-green: a yellow stub name is ignored
        def fc(a):
            obj(a, COND); a.call(STUBS["sys_cond_wait"])
        r = analyse({"waiter": (0x10000, fc)}, unnamed_stub="sys_cond_wait")
        self.assertEqual(r["counts"]["sync_sites"], 0)


class TestClean(unittest.TestCase):
    def test_deadlock_free(self):
        def producer(a):
            obj(a, X); a.call(STUBS["sys_event_flag_set"])
            a.emit(S.li(3, 0), S.li(11, 190), S.SC)                  # sys_spu_thread_write_spu_mb via syscall
            obj(a, COND); a.call(STUBS["sys_cond_signal"])

        def consumer(a):
            obj(a, X); a.call(STUBS["sys_event_flag_wait"])
            obj(a, COND); a.call(STUBS["sys_cond_wait"])

        def locker(a):
            obj(a, Y); a.call(STUBS["sys_lwmutex_lock"]); obj(a, Y); a.call(STUBS["sys_lwmutex_unlock"])
        r = analyse({"producer": (0x10000, producer), "consumer": (0x10100, consumer), "locker": (0x10200, locker)},
                    spu=[S.rdch(3, 29), S.SPU_BI_LR])
        self.assertEqual(r["counts"]["cycles"], 0)
        self.assertEqual(r["unmatched_waits"], [])
        self.assertEqual(r["objects"]["sys_event_flag@0x00200010"],
                         {"waiters": ["ppu:0x00010100"], "signallers": ["ppu:0x00010000"]})
        apis = sorted(e["api"] for e in r["events"])
        self.assertIn("sys_spu_thread_write_spu_mb", apis)

    def test_cli(self):
        b, rows = image({"thread_a": (0x10000, fa), "thread_b": (0x10100, fb)})
        with tempfile.TemporaryDirectory() as td:
            ep, fp, out = os.path.join(td, "t.elf"), os.path.join(td, "fm.json"), os.path.join(td, "out")
            with open(ep, "wb") as f:
                f.write(b)
            with open(fp, "w") as f:
                json.dump({"summary": {}, "rows": rows}, f)
            p = subprocess.run([sys.executable, "-B", "-m", "forge", "wait-graph", "--elf", ep, "--funcmap", fp, "--out", out],
                               cwd=FORGE, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["cycles"], 1)
            with open(os.path.join(out, "wait_graph.md")) as f:
                self.assertIn("ppu:0x00010000 -> ppu:0x00010100 -> ppu:0x00010000", f.read())


if __name__ == "__main__":
    unittest.main()
