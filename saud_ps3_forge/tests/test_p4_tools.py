# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Added 2026-12-13 (staged): tests for ppcdis, rtti and the 5 new MCP tools. Reads config_push3.toml (read-only inputs).
import json, os, unittest

from _ctx import cfg  # noqa: F401  (sets sys.path)
from forge import config, ppcdis
from forge.rtti import demangle_type

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P3CFG = os.path.join(ROOT, "config_push3.toml")

# (word, pc, expected) - mnemonics cross-checked against capstone 5.0.9 listings of the same words (fdis.py)
KNOWN = [(0xF821FF11, 0, "stdu r1,-240(r1)"), (0x7C0802A6, 0, "mflr r0"), (0x7CBB2B78, 0, "mr r27,r5"),
         (0x393BFFDB, 0, "addi r9,r27,-37"), (0x5520063E, 0, "rlwinm r0,r9,0,24,31"), (0x2B800053, 0, "cmplwi cr7,r0,0x53"),
         (0x419D0170, 0x006FE3B8, "bgt cr7,0x006FE528"), (0x8162A250, 0, "lwz r11,-23984(r2)"), (0x7C09582E, 0, "lwzx r0,r9,r11"),
         (0x7C0007B4, 0, "extsw r0,r0"), (0x7C005A14, 0, "add r0,r0,r11"), (0x7C0903A6, 0, "mtctr r0"), (0x4E800420, 0, "bctr"),
         (0x4E800020, 0, "blr"), (0x409D02D0, 0x006FE778, "ble cr7,0x006FEA48"), (0x4800C9FD, 0x006FE554, "bl 0x0070AF50"),
         (0x60000000, 0, "nop"), (0x4BFFFB2C, 0x006FEA40, "b 0x006FE56C"), (0x40E0FFD4, 0x004940DC, "bge 0x004940B0"),
         (0x44000002, 0, "sc"), (0x4E800421, 0, "bctrl"), (0xE8410028, 0, "ld r2,40(r1)"), (0xF8410028, 0, "std r2,40(r1)"),
         (0x7884000E, 0, "rldimi r4,r4,32,0"), (0x552915BA, 0, "rlwinm r9,r9,2,22,29"), (0x3D080049, 0, "addis r8,r8,0x49"),
         (0x20E7001C, 0, "subfic r7,r7,28"), (0x2C050040, 0, "cmpwi cr0,r5,64"), (0xF8860009, 0, "stdu r4,8(r6)"),
         (0xFFFFFD18, 0, ".long 0xFFFFFD18")]


class TestPpcdis(unittest.TestCase):
    def test_known_words(self):
        for w, pc, exp in KNOWN:
            self.assertEqual(ppcdis.dis(w, pc), exp, "%08X" % w)


class TestRtti(unittest.TestCase):
    def test_demangle(self):
        self.assertEqual(demangle_type(b"14EffectsConduit"), "EffectsConduit")
        self.assertEqual(demangle_type(b"N14EffectsConduit21WaterEffectsSubsystemE"), "EffectsConduit::WaterEffectsSubsystem")
        for bad in (b"15EffectsConduit", b"N3abcE", b"3ab", b"N14EffectsConduit21WaterEffectsSubsystem", b"0x", b""):
            self.assertIsNone(demangle_type(bad), bad)

    @unittest.skipUnless(os.path.exists(P3CFG), "config_push3.toml missing")
    def test_real_water_vtable(self):
        from forge.context import Context
        c = Context(config.load(P3CFG), log=lambda *a: None)
        rt = c.rtti()
        vt = [v for v in rt.vtables if v["class"] == "EffectsConduit::WaterEffectsSubsystem"]
        self.assertEqual(len(vt), 1)
        self.assertEqual(len(vt[0]["slots"]), 10)       # same 10 methods as side_water_20261213/water_vtable_funcs.json
        with open(os.path.join(os.path.dirname(ROOT), "..", "side_water_20261213", "water_vtable_funcs.json")) as f:
            old = json.load(f)
        self.assertEqual(vt[0]["slots"], old)
        self.assertEqual(rt.classes_of(vt[0]["slots"][1])["defining_class"] is not None, True)


@unittest.skipUnless(os.path.exists(P3CFG), "config_push3.toml missing")
class TestNewMcpTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from forge.context import Context
        from forge.mcp_server import Server
        cls.s = Server(Context(config.load(P3CFG), log=lambda *a: None))

    def call(self, name, **args):
        r = self.s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return json.loads(r["result"]["content"][0]["text"]), r["result"]["isError"]

    def test_list(self):
        r = self.s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in r["result"]["tools"]}
        self.assertTrue({"forge_disasm", "forge_class_of", "forge_blocker", "forge_classify", "forge_progress"} <= names)
        self.assertEqual(len(names), 12)

    def test_disasm(self):
        out, err = self.call("forge_disasm", addr="0x006FE358")
        self.assertFalse(err)
        L = {x["addr"]: x["text"] for x in out["listing"]}
        self.assertEqual(L["0x006FE3D4"], "bctr")
        self.assertEqual(L["0x006FEA60"], "bctr")
        self.assertEqual(L["0x006FE778"], "ble cr7,0x006FEA48")
        self.assertTrue(any(x["branch_target"] for x in out["listing"] if x["addr"] == "0x006FEA48"))

    def test_blocker_and_class(self):
        out, err = self.call("forge_blocker", addr="0x00371EE0")
        self.assertFalse(err)
        self.assertIn("last_attempt", out)
        out, err = self.call("forge_class_of", addr="0x00371EE0")
        self.assertFalse(err)
        self.assertIn("scan", out)

    def test_progress(self):
        out, err = self.call("forge_progress")
        if err:
            self.skipTest("no classification file yet")
        self.assertEqual(out["all"]["total"], 1872)
        self.assertEqual(out["half1"]["total"], 936)
        self.assertEqual(out["all"]["baseline_classified"], 40)
        self.assertEqual(out["all"]["baseline_proven"], 3)
        for k in ("half1", "half2", "all"):     # strict count: inferred hints are reported apart, never added
            v = out[k]
            self.assertEqual(v["classified"] + v["remaining"], v["total"])
            self.assertLessEqual(v["proven_ready_green"], v["classified"])
            self.assertLessEqual(v["classified"] + v["inferred_only"], v["total"])
