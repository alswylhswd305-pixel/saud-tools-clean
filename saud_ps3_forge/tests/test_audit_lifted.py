# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""audit-lifted: one positive and one negative synthetic fixture for EVERY rule (invented C, no game code)."""
import json, os, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import audit_lifted  # noqa: E402


def scan(files, handlers=None, exports=None):
    with tempfile.TemporaryDirectory() as td:
        for name, text in files.items():
            with open(os.path.join(td, name), "w", encoding="utf-8") as f:
                f.write(text)
        return audit_lifted.Audit(td, handlers, exports).run()


def rules(fs, rule):
    return [f for f in fs if f["rule"] == rule]


class TestGuestPtr(unittest.TestCase):
    def test_positive_register_cast(self):
        fs = scan({"a.c": "void f(ppu_context* ctx) {\n    u32 v = *(u32*)ctx->gpr[3];\n}\n"})
        r = rules(fs, "GUEST_PTR_AS_HOST")
        self.assertEqual([(x["line"], x["confidence"]) for x in r], [(2, "high")])

    def test_positive_u32_address_local(self):
        fs = scan({"a.c": "void f(u32 ea) {\n    u32 addr = ea + 8;\n    char* p = (char*)(uintptr_t)addr;\n}\n"})
        self.assertEqual([x["line"] for x in rules(fs, "GUEST_PTR_AS_HOST")], [3])

    def test_negative_translated(self):
        fs = scan({"a.c": "void f(ppu_context* ctx) {\n    u8* p = (u8*)(vm_base + ctx->gpr[3]);\n"
                          "    u32 v = vm_read32((u32)ctx->gpr[4]);\n    /* (u32*)ctx->gpr[5] in a comment */\n}\n"})
        self.assertEqual(rules(fs, "GUEST_PTR_AS_HOST"), [])


class TestBswap(unittest.TestCase):
    def test_positive_wide_deref(self):
        fs = scan({"a.c": "void f(u32 ea, u32 v) {\n    *(u32*)(vm_base + ea) = v;\n    u16 h = *(uint16_t *)(vm_base + ea + 4);\n}\n"})
        self.assertEqual([x["line"] for x in rules(fs, "MISSING_BSWAP")], [2, 3])

    def test_positive_memcpy(self):
        fs = scan({"a.c": "void f(u32 ea) {\n    u32 x;\n    memcpy(&x, vm_base + ea, 4);\n}\n"})
        self.assertEqual([(x["line"], x["confidence"]) for x in rules(fs, "MISSING_BSWAP")], [(3, "medium")])

    def test_negative_swapped_and_bytes(self):
        fs = scan({"a.c": "void f(u32 ea, u32 v) {\n    *(u32*)(vm_base + ea) = bswap32(v);\n"
                          "    u8 b = *(u8*)(vm_base + ea);\n    u64 q = be64(*(u64*)(vm_base + ea));\n"
                          "    u32 w = vm_read32(ea);\n}\n"})
        self.assertEqual(rules(fs, "MISSING_BSWAP"), [])


class TestSelfStub(unittest.TestCase):
    def test_positive_lifted_calls_own_export(self):
        fs = scan({"lib.c": "PRX_EXPORT(0x11223344, mylib_open);\n",
                   "lifted.c": "void func_00010000(ppu_context* ctx) {\n    ps3_hle_call(0x11223344u, ctx); return;\n}\n"},
                  handlers={0x11223344})
        r = rules(fs, "SELF_STUB_CALL")
        self.assertEqual(len(r), 1)
        self.assertIn("0x11223344", r[0]["message"])

    def test_positive_entry_calls_entry_with_host_address(self):
        src = ("s32 cellFooEscape(u32 src, u32 dst)\n{\n    return 0;\n}\n"
               "s32 cellFooEncode(u32 src, u32 dst)\n{\n    char tmp[64];\n    u32 n = 0;\n"
               "    cellFooEscape(src, &n);\n    return cellFooEscape(tmp, dst);\n}\n")
        r = rules(scan({"foo.c": src}), "SELF_STUB_CALL")
        self.assertEqual([x["line"] for x in r], [9, 10])

    def test_negative_forwarding_and_foreign_nid(self):
        src = ("s32 cellFooEscape(u32 src, u32 dst)\n{\n    return 0;\n}\n"
               "s32 cellFooWrap(u32 src, u32 dst)\n{\n    return cellFooEscape(src, dst);\n}\n")
        lifted = "void func_00010000(ppu_context* ctx) {\n    ps3_hle_call(0xAABBCCDDu, ctx); return;\n}\n"
        fs = scan({"foo.c": src, "lifted.c": lifted}, handlers={0xAABBCCDD}, exports={0x11223344})
        self.assertEqual(rules(fs, "SELF_STUB_CALL"), [])


class TestUnregisteredNid(unittest.TestCase):
    LIFTED = ("void func_00010000(ppu_context* ctx) {\n    ps3_hle_call(0x0BADF00Du, ctx); return;\n}\n"
              "void func_00010010(ppu_context* ctx) {\n    ps3_hle_call(0x12345678u, ctx); return;\n}\n")

    def test_positive_with_handler_list(self):
        r = rules(scan({"lifted.c": self.LIFTED}, handlers={0x12345678}), "UNREGISTERED_NID")
        self.assertEqual([(x["line"], x["confidence"]) for x in r], [(2, "high")])
        self.assertIn("0x0BADF00D", r[0]["message"])

    def test_positive_registration_in_tree_only(self):
        reg = "void init(void) {\n    ps3_hle_register(0x12345678, my_handler);\n}\n"
        r = rules(scan({"lifted.c": self.LIFTED, "reg.c": reg}), "UNREGISTERED_NID")
        self.assertEqual([(x["file"], x["line"], x["confidence"]) for x in r], [("lifted.c", 2, "medium")])

    def test_negative_all_registered(self):
        reg = ("static const hle_entry T[] = {\n    {0x0BADF00D, h1},\n    {0x12345678, h2},\n};\n"
               "void init(void) { REG_FNID(cellFoo, 0x0BADF00D, h1); }\n")
        self.assertEqual(rules(scan({"lifted.c": self.LIFTED, "reg.c": reg}), "UNREGISTERED_NID"), [])


class TestCli(unittest.TestCase):
    def test_cli_writes_json_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            os.makedirs(src)
            with open(os.path.join(src, "x.c"), "w") as f:
                f.write("void f(u32 ea){ *(u32*)(vm_base + ea) = 1; ps3_hle_call(0x01020304u, ctx); }\n")
            hl = os.path.join(td, "handlers.txt")
            with open(hl, "w") as f:
                f.write("0x99999999  # some handler\n")
            out = os.path.join(td, "out")
            p = subprocess.run([sys.executable, "-B", "-m", "forge", "audit-lifted", src, "--hle-handlers", hl, "--out", out],
                               cwd=FORGE, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            meta = json.loads(p.stdout)
            self.assertEqual(meta["by_rule"], {"MISSING_BSWAP": 1, "UNREGISTERED_NID": 1})
            d = json.load(open(os.path.join(out, "audit_lifted.json")))
            for f in d["findings"]:
                self.assertEqual(set(f), {"file", "line", "rule", "confidence", "message", "snippet"})
            self.assertIn("MISSING_BSWAP", open(os.path.join(out, "audit_lifted.md")).read())


if __name__ == "__main__":
    unittest.main()
