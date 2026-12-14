# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Tests for hub_funcmap.py on an invented tiny ELF + invented lifted bodies (no game file is read or changed)."""
import os, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hub_funcmap as M  # noqa: E402

BASE = 0x10000


def make_elf(nid):
    img = bytearray(0x300)
    def put(a, *ws):
        for i, w in enumerate(ws):
            struct.pack_into(">I", img, a - BASE + 4 * i, w)
    put(0x10000, M.BLR)                                              # nullsub
    put(0x10004, 0x7C6C42E6, M.BLR)                                  # mftb r3; blr  (no rule models mftb -> unidentified)
    put(0x1000C, 0x7C0802A6, 0x4BFFFFF5, M.MTLR0, M.BLR)             # mflr; bl 0x10004; mtlr; blr  (entry via OPD)
    put(0x1001C, 0x4BFFFFE4)                                         # b 0x10000 (wrapper of the nullsub)
    put(0x10020, 0x3D800001, 0x818C0100, 0xF8410028, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420, 0)   # import stub
    put(0x10040, 0x7C0004AC, M.BLR)                                  # body with one real untranslated word in the C
    put(0x10048, 0x80630010, M.BLR)                                  # lwz r3,16(r3); blr  (getter)
    put(0x10050, 0x7C0802A6, 0xF821FF91, 0x7C8C42E6, 0x4BFFFFA5, 0x4BFFFFE9, 0x38210070, 0xE8010010, M.MTLR0, M.BLR)
    #     framed caller: mflr; stdu r1,-112(r1); mftb r4 (no exact model); bl 0x10000; bl 0x10048; addi; ld r0; mtlr; blr
    put(0x10100, 0x10020)                                            # import slot
    put(0x10110, nid)                                                # its NID
    put(0x10180, 0x40, 0x1B434CEC, 0x00010000, 0, 0, 0, 0x101C0, 0x101EC)   # sys_process_prx_param
    put(0x101C0, 0x2C000001, 0x00090001, 0, 0, 0x101F0, 0x10110, 0x10100, 0, 0, 0, 0)
    img[0x1F0:0x1F8] = b"cellPad\0"
    put(0x10200, 0x1000C, 0x10300)                                   # OPD of the entry
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x02"
    struct.pack_into(">Q", hdr, 0x18, 0x10200); struct.pack_into(">Q", hdr, 0x20, 64); struct.pack_into(">H", hdr, 0x38, 2)
    ph = struct.pack(">IIQQQQQQ", 1, 5, 0x1000, BASE, BASE, len(img), len(img), 0x10000) + \
        struct.pack(">IIQQQQQQ", 0x60000002, 0, 0x1180, 0x10180, 0x10180, 0x40, 0x40, 4)
    b = bytes(hdr) + ph
    return b + b"\0" * (0x1000 - len(b)) + bytes(img)


def L(n, bl=(), refs=(), last=(), real=0, hle=None, labels=()):
    return ["t.cpp", 1, n, real, 0, 0, list(bl), list(labels), sorted(refs), list(last), hle]


class Base(unittest.TestCase):
    def setUp(self):
        self.nid = M.nid_of("cellPadInit")
        self.assertIsNotNone(self.nid, "saud_function_intelligence.nid_of must be importable")
        data = make_elf(self.nid)
        lifted = {0x10000: L(1), 0x10004: L(2), 0x1000C: L(4, bl=[0x10014, 0x10004], refs=[0x10004]),
                  0x1001C: L(1, refs=[0x10000], last=[0x10000]), 0x10020: L(1, hle=self.nid),
                  0x10040: L(2, real=1), 0x10048: L(2),
                  0x10050: L(9, bl=[0x10060, 0x10000, 0x10064, 0x10048], refs=[0x10000, 0x10048])}
        orig = {0x10000: 0x10004, 0x10004: 0x1000C, 0x1000C: 0x1001C, 0x1001C: 0x10020, 0x10020: 0x10040, 0x10040: 0x10048, 0x10048: 0x10050, 0x10050: 0x10074}
        self.inp = {"lifted": lifted, "orig": orig, "consumed": M.Elf("c.elf", data), "runtime": M.Elf("r.elf", data),
                    "linked": set(lifted), "bat": {"bat": "", "exe": "", "elf": ""}, "map": "", "nids": {self.nid: "cellPadInit"},
                    "nid_file": "ppu_hle_nids.cpp", "stubs": {0x10020: (self.nid, "cellPad")}, "sys": {}, "hints": {}, "user": {},
                    "roles": {}, "files": 1}
        self.g = {"key": "TEST00000_x", "title_id": "TEST00000", "title": "test"}

    def states(self, inp=None):
        s, rows = M.build_map(self.g, inp or self.inp)
        return s, {int(r["addr"], 16): r for r in rows}


class TestMap(Base):
    def test_clean_states(self):
        s, r = self.states()
        self.assertEqual(r[0x10000]["state"], "green"); self.assertEqual(r[0x10000]["rule"], "simple")
        self.assertEqual(r[0x1000C]["name"], "_start")
        self.assertEqual(r[0x1001C]["rule"], "wrapper")
        self.assertEqual(r[0x10020]["name"], "cellPadInit"); self.assertEqual(r[0x10020]["state"], "green")
        self.assertEqual(r[0x10048]["rule"], "accessor")
        self.assertEqual(r[0x10004]["state"], "yellow")
        self.assertEqual(r[0x10040]["state"], "red")
        self.assertEqual(r[0x10050]["rule"], "callgreen"); self.assertTrue(r[0x10050]["name"].startswith("role_caller_of_nullsub_00010000_plus_1"))
        self.assertEqual((s["green"], s["yellow"], s["red"], s["total"]), (6, 1, 1, 8))

    def test_flip_byte(self):
        i = dict(self.inp); b = bytearray(self.inp["runtime"].b); b[0x1000 + 0x48] ^= 1
        i["runtime"] = M.Elf("r.elf", bytes(b))
        _, r = self.states(i)
        self.assertEqual(r[0x10048]["state"], "red")

    def test_remove_lifted(self):
        i = dict(self.inp); i["lifted"] = {k: v for k, v in self.inp["lifted"].items() if k != 0x10048}
        _, r = self.states(i)
        self.assertEqual(r[0x10048]["state"], "red")

    def test_call_mismatch(self):
        i = dict(self.inp); i["lifted"] = dict(self.inp["lifted"]); i["lifted"][0x1000C] = L(4, bl=[0x10014, 0x10000], refs=[0x10000])
        _, r = self.states(i)
        self.assertEqual(r[0x1000C]["state"], "red")

    def test_count_mismatch(self):
        i = dict(self.inp); i["lifted"] = dict(self.inp["lifted"]); i["lifted"][0x10048] = L(3)
        _, r = self.states(i)
        self.assertEqual(r[0x10048]["state"], "red")

    def test_not_linked(self):
        i = dict(self.inp); i["linked"] = set(self.inp["linked"]) - {0x10000}
        _, r = self.states(i)
        self.assertEqual(r[0x10000]["state"], "red")

    def test_fake_names_rejected(self):
        ws = self.inp["consumed"].words(0x10004, 2)
        for fake in ({"name": "cellFake", "rule": "import"}, {"name": "memcpy", "rule": "role"},
                     {"name": "wrap_x", "rule": "wrapper", "target": 0x10000}, {"name": "nullsub_00010004", "rule": "simple"}):
            self.assertFalse(M.verify_identity(0x10004, ws, self.inp, fake, {0x10000: {}}), fake)

    def test_unverified_user_name_not_green(self):
        i = dict(self.inp); i["hints"] = {0x10004: ("player_update", "guessed: typed in")}
        _, r = self.states(i)
        self.assertEqual(r[0x10004]["state"], "yellow"); self.assertEqual(r[0x10004]["name"], "")

    def test_renamed_import_not_green(self):
        i = dict(self.inp); i["nids"] = {self.nid: "cellPadInitX"}
        _, r = self.states(i)
        self.assertNotEqual(r[0x10020]["state"], "green")

    def test_import_nid_in_c_must_match_bytes(self):
        i = dict(self.inp); i["lifted"] = dict(self.inp["lifted"]); i["lifted"][0x10020] = L(1, hle=self.nid ^ 1)
        _, r = self.states(i)
        self.assertEqual(r[0x10020]["state"], "red")

    def test_negatives_all_caught(self):
        orig = M.load_inputs
        M.load_inputs = lambda g, c=None, log=None: self.inp
        try:
            n = M.negatives(self.g, inp=self.inp)
        finally:
            M.load_inputs = orig
        self.assertTrue(n["ok"], n); self.assertGreaterEqual(n["total"], 5)

    def test_exact_addi_green_only_with_rule(self):
        i = dict(self.inp); b = bytearray(self.inp["consumed"].b); struct.pack_into(">I", b, 0x1000 + 4, 0x38630001)   # addi r3,r3,1
        i["consumed"] = i["runtime"] = M.Elf("c.elf", bytes(b))
        _, r = self.states(i)
        self.assertEqual(r[0x10004]["state"], "green"); self.assertEqual(r[0x10004]["rule"], "exact")
        i["rules"] = ("notcode", "nidx")
        _, r = self.states(i)
        self.assertEqual(r[0x10004]["state"], "yellow")

    def test_steps(self):
        self.assertEqual(M.steps10(2.53), {"reached": 0, "next": 10}); self.assertEqual(M.steps10(37.0), {"reached": 30, "next": 40})


class TestScanBat(unittest.TestCase):
    def test_scan_cpp(self):
        src = (b"void func_00010000(ppu_context* ctx) {\n    PPU_MM_SNAP\n        uint64_t _cs_31 = ctx->gpr[31];\n"
               b"        ctx->lr = 0x00010008; func_00010100(ctx); DRAIN_TRAMPOLINE(ctx);\nloc_00010008:\n"
               b"        if (x) goto loc_00010008;\n        /* TODO: .word 0x7C0004AC */\n"
               b"        { g_trampoline_fn = (void(*)(void*))func_00010010; return; }\n}\n"
               b"void func_00010020(ppu_context* ctx) {\n    PPU_MM_SNAP\n        ps3_hle_call(0x1CF98800u, ctx); return;  /* import stub */\n}\n")
        with tempfile.NamedTemporaryFile("wb", suffix=".cpp", delete=False) as f:
            f.write(src)
        try:
            r = M.scan_cpp(f.name)
        finally:
            os.unlink(f.name)
        a = r[str(0x10000)]
        self.assertEqual(a[1], 4); self.assertEqual(a[2], 1); self.assertEqual(a[5], [0x10008, 0x10100]); self.assertEqual(a[6], [0x10008])
        self.assertIn(0x10010, a[8]); self.assertEqual(r[str(0x10020)][9], 0x1CF98800)

    def test_scan_dead_trampoline_flag(self):
        # a trampoline right after an unconditional `return;` (no label) is dead code; after a reachable line it is not
        src = (b"void func_00010000(ppu_context* ctx) {\n    PPU_MM_SNAP\n        ctx->ctr = ctx->gpr[0];\n"
               b"        ps3_indirect_call(ctx); return;\n        { g_trampoline_fn = (void(*)(void*))func_00010008; return; }\n}\n"
               b"void func_00010010(ppu_context* ctx) {\n    PPU_MM_SNAP\n        ctx->gpr[3] = 1;\n"
               b"        { g_trampoline_fn = (void(*)(void*))func_00010018; return; }\n}\n"
               b"void func_00010020(ppu_context* ctx) {\n    PPU_MM_SNAP\n        return;\nloc_00010024:\n"
               b"        { g_trampoline_fn = (void(*)(void*))func_00010028; return; }\n}\n")
        with tempfile.NamedTemporaryFile("wb", suffix=".cpp", delete=False) as f:
            f.write(src)
        try:
            r = M.scan_cpp(f.name)
        finally:
            os.unlink(f.name)
        self.assertTrue(r[str(0x10000)][10]); self.assertEqual(r[str(0x10000)][1], 3)
        self.assertFalse(r[str(0x10010)][10]); self.assertFalse(r[str(0x10020)][10])

    def test_count_ok_dead_trampoline(self):
        BCTR, ADD = M.BCTR, 0x7C632214
        lf = lambda n, last, dead: ["f.cpp", 1, n, 0, 0, 0, [], [], [], last, None, dead]
        # 3 words ending in bctr + dead trampoline to the end: ok only when the scan flagged it dead
        self.assertTrue(M._count_ok(lf(4, [0x1000C], True), [ADD, ADD, BCTR], 0x1000C))
        self.assertFalse(M._count_ok(lf(4, [0x1000C], False), [ADD, ADD, BCTR], 0x1000C))
        self.assertFalse(M._count_ok(lf(4, [0x99999], True), [ADD, ADD, BCTR], 0x1000C))     # trampoline not to this end
        self.assertFalse(M._count_ok(lf(5, [0x1000C], True), [ADD, ADD, BCTR], 0x1000C))     # two extra lines are never ok
        self.assertFalse(M._count_ok(lf(4, [0x1000C], True), [ADD, ADD, 0x48000010], 0x1000C))   # plain b: not covered by this rule

    def test_parse_bat(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "PLAY_TEST.bat")
        with open(p, "w") as f:
            f.write('set "G=%~dp0game"\nrem "C:\\old\\x.exe"\nstart "" /D "%~dp0play_cwd" "C:\\b\\S.exe" "%G%\\PS3_GAME\\USRDIR\\EBOOT.elf"\n')
        r = M.parse_bat(p)
        self.assertEqual(r["exe"], os.path.normpath("C:\\b\\S.exe"))
        self.assertTrue(r["elf"].endswith(os.path.normpath("game\\PS3_GAME\\USRDIR\\EBOOT.elf")), r)


class TestCrossGame(Base):
    """cross-game signatures: invented reference index; only all-proven, single-name signature groups give a name."""
    def xin(self, proven, extra_addr=None):
        ws = self.inp["consumed"].words(0x1000C, 4)
        sig = M.masked_sig(ws)
        hit = [0x20000] + ([extra_addr] if extra_addr else [])
        i = dict(self.inp); i["xgame"] = {"game": "REF", "title_id": "REF00000", "bodies": 2, "sigs": {sig: hit}, "proven": proven}
        i["roles"] = {}; i["rules"] = M.ALL_RULES
        return i, ws

    def test_mask_branch_target(self):
        a = [0x7C0802A6, 0x4BFFFFF5, M.MTLR0, M.BLR]; b = [0x7C0802A6, 0x48001235, M.MTLR0, M.BLR]
        self.assertEqual(M.masked_sig(a), M.masked_sig(b))
        self.assertNotEqual(M.masked_sig(a), M.masked_sig([0x7C0802A6, 0x48001234, M.MTLR0, M.BLR]))   # bl -> b differs
        self.assertNotEqual(M.masked_sig([0x80630010, M.BLR, 0]), M.masked_sig([0x80630014, M.BLR, 0]))  # field offset kept
        self.assertEqual(M.masked_sig([0x80620010, M.BLR, 0]), M.masked_sig([0x80628888, M.BLR, 0]))    # TOC disp masked

    def test_proven_name_given(self):
        i, ws = self.xin({0x20000: ("sf_init", "name saved by hand")})
        r = M.xgame_identity(0x1000C, ws, i)
        self.assertEqual(r[0], "sf_init")
        self.assertTrue(M.verify_identity(0x1000C, ws, i, {"name": "sf_init", "rule": "crossgame"}, {}))
        i, ws = self.xin({0x20000: ("toc-thunk", "SAUD Function Intelligence verified: test")})
        self.assertEqual(M.xgame_identity(0x1000C, ws, i)[0], "toc_thunk_0001000C")

    def test_unproven_reference_no_name(self):
        i, ws = self.xin({})
        self.assertIsNone(M.xgame_identity(0x1000C, ws, i))

    def test_ambiguous_reference_no_name(self):
        i, ws = self.xin({0x20000: ("a", "x"), 0x20040: ("b", "y")}, 0x20040)
        self.assertIsNone(M.xgame_identity(0x1000C, ws, i))
        i, ws = self.xin({0x20000: ("a", "x")}, 0x20040)                  # one of two equal bodies unproven
        self.assertIsNone(M.xgame_identity(0x1000C, ws, i))

    def test_flipped_byte_no_match(self):
        i, ws = self.xin({0x20000: ("sf_init", "x")})
        ws2 = list(ws); ws2[0] ^= 0x00200000                              # mflr r0 -> other register
        self.assertIsNone(M.xgame_identity(0x1000C, ws2, i))
        self.assertFalse(M.verify_identity(0x1000C, ws2, i, {"name": "sf_init", "rule": "crossgame"}, {}))

    def test_fake_crossgame_name_rejected(self):
        i, ws = self.xin({0x20000: ("sf_init", "x")})
        self.assertFalse(M.verify_identity(0x1000C, ws, i, {"name": "player_update", "rule": "crossgame"}, {}))
        i["rules"] = ("notcode", "nidx", "exact")                         # rule off -> never green by it
        self.assertFalse(M.verify_identity(0x1000C, ws, i, {"name": "sf_init", "rule": "crossgame"}, {}))


class TestCallGreen(Base):
    """two-evidence propagation: all callees green AND a pattern family; each evidence alone is not enough."""
    def patched(self, a, w):
        b = bytearray(self.inp["consumed"].b); struct.pack_into(">I", b, 0x1000 + a - BASE, w)
        i = dict(self.inp); i["consumed"] = i["runtime"] = M.Elf("c.elf", bytes(b)); return i

    def test_callee_red_blocks(self):
        i = dict(self.inp); b = bytearray(self.inp["runtime"].b); b[0x1000 + 0x48] ^= 1; i["runtime"] = M.Elf("r.elf", bytes(b))
        _, r = self.states(i)
        self.assertEqual(r[0x10048]["state"], "red"); self.assertNotEqual(r[0x10050]["state"], "green")

    def test_callee_yellow_blocks(self):
        i = dict(self.inp); i["lifted"] = dict(self.inp["lifted"])
        i2 = self.patched(0x1004C, 0x7C6C42E6)          # getter's blr -> mftb: callee no longer identified
        i2["lifted"] = i["lifted"]
        _, r = self.states(i2)
        self.assertNotEqual(r[0x10048]["state"], "green"); self.assertNotEqual(r[0x10050]["state"], "green")

    def test_no_family_blocks(self):
        _, r = self.states(self.patched(0x10050, 0x60000000))   # mflr r0 -> nop: not framed any more
        self.assertNotEqual(r[0x10050]["rule"], "callgreen")
        self.assertIsNone(M.pattern_family([0x7C0802A6, 0xF821FF91, M.BCTRL, M.MTLR0, M.BLR]))   # indirect call
        self.assertEqual(M.pattern_family([0x7C0802A6, 0xF821FF91, 0x4BFFFFA5, M.MTLR0, M.BLR]), "framed")
        self.assertEqual(M.pattern_family([0x38630001, 0x4BFFFF00]), "leaf-tail")

    def test_rule_off_and_fake(self):
        i = dict(self.inp); i["rules"] = ("notcode", "nidx", "exact", "xgame")
        _, r = self.states(i)
        self.assertEqual(r[0x10050]["state"], "yellow")
        ws = self.inp["consumed"].words(0x10050, 9)
        i2 = dict(self.inp); i2["_green"] = {0x10000, 0x10048}
        idt = {0x10000: {"name": "nullsub_00010000", "rule": "simple"}, 0x10048: {"name": "g", "rule": "accessor"}}
        self.assertFalse(M.verify_identity(0x10050, ws, i2, {"name": "role_wrapper_of_player_update", "rule": "callgreen"}, idt))
        i2["_green"] = {0x10000}                          # one callee not green
        self.assertIsNone(M.callgreen_identity(0x10050, ws, i2, idt, i2["_green"]))


class TestCrossGameMap(Base):
    def test_ref_address_remapped(self):
        ws = self.inp["consumed"].words(0x1000C, 4)
        ref = [0x7C0802A6, 0x480000FD, M.MTLR0, M.BLR]          # same shape at 0x20000, bl -> 0x20100
        self.assertEqual(M.masked_sig(ws), M.masked_sig(ref))
        X = {"game": "REF", "title_id": "REF00000", "bodies": 1, "sigs": {M.masked_sig(ref): [0x20000]},
             "proven": {0x20000: ("call_func_00020100", "exact rule in the REF00000 funcmap")}, "words": {0x20000: ref}}
        i = dict(self.inp); i["xgame"] = X
        self.assertEqual(M.xgame_identity(0x1000C, ws, i)[0], "call_func_00010004")
        X["proven"][0x20000] = ("call_func_00020200", "exact")     # address that does not map -> no name
        self.assertIsNone(M.xgame_identity(0x1000C, ws, i))


class TestHubOverlay(Base):
    """the hub Map reads the funcmap result (colours) and the 'what changed' log; temp cache only."""
    def test_overlay_and_changes(self):
        d = tempfile.mkdtemp(); c = {"cache": d}
        g = dict(self.g); os.makedirs(os.path.join(d, g["key"]))
        self.assertFalse(M.overlay(g, c)["available"])
        s1, rows1 = M.build_map(g, dict(self.inp, rules=("notcode",)))       # no exact/callgreen: fewer greens
        p = M.paths(g, c); M.HC.wj(p["result"], {"summary": s1, "rows": rows1}); e1 = M.log_change(p, "run", None, rows1, s1)
        self.assertTrue(e1["first_run"])
        ov = M.overlay(g, c); self.assertTrue(ov["available"]); self.assertEqual(len(ov["addr"]), len(rows1))
        self.assertEqual(ov["st"][ov["addr"].index(0x10000)], 0)
        self.assertFalse(M.overlay(g, c, since=ov["mtime"])["changed"])
        s2, rows2 = M.build_map(g, self.inp)
        import time as _t; _t.sleep(0.05)
        M.HC.wj(p["result"], {"summary": s2, "rows": rows2}); os.utime(p["result"], (ov["mtime"] + 5, ov["mtime"] + 5))
        e2 = M.log_change(p, "run", rows1, rows2, s2)
        self.assertEqual(e2["to_green"], s2["green"] - s1["green"]); self.assertIn(["0x00010050", "yellow"], e2["examples"]["to_green"])
        self.assertIsNone(M.log_change(p, "run", rows2, rows2, s2))           # nothing changed (log exists) -> no entry
        ov2 = M.overlay(g, c, since=ov["mtime"]); self.assertTrue(ov2["changed"])
        self.assertEqual(ov2["st"][ov2["addr"].index(0x10050)], 0)
        ch = M.changes(g, c); self.assertEqual(len(ch["changes"]), 2); self.assertEqual(ch["changes"][0]["moved"], e2["moved"])
        self.assertEqual(M.func_row(g, 0x10050, c)["rule"], "callgreen")


import hub_funcmap_sem as SEM  # noqa: E402
MEMSET = [0x7C691B78, 0x2C050000, 0x4D820020, 0x7CA903A6, 0x98890000, 0x39290001, 0x4200FFF8, M.BLR]
STRLEN = [0x7C691B78, 0x88090000, 0x39290001, 0x2C000000, 0x4082FFF4, 0x7C634850, 0x3863FFFF, M.BLR]
MAXS = [0x7C032000, 0x4C800020, 0x7C832378, M.BLR]
BRANCHY = [0x2C030000, 0x41820008, 0x90850000, 0x38600001, M.BLR]


class TestSemRules(unittest.TestCase):
    """libsem (test-vector equivalence) and leafsem (all paths, exact summary); every rule must reject a mutated copy."""
    def test_library_families(self):
        self.assertTrue(SEM.r_libsem(0x10000, MEMSET)[0].startswith("memset_"))
        self.assertTrue(SEM.r_libsem(0x10000, STRLEN)[0].startswith("strlen_"))
        self.assertTrue(SEM.r_libsem(0x10000, MAXS)[0].startswith("max_s32_"))

    def test_library_mutations_rejected(self):
        bad = list(MEMSET); bad[5] = 0x39290002                          # addi r9,r9,2: writes every second byte
        self.assertNotEqual((SEM.r_libsem(0x10000, bad) or ("",))[0], SEM.r_libsem(0x10000, MEMSET)[0])
        bad = list(STRLEN); bad[6] = 0x38630000                          # off by one
        self.assertIsNone(SEM.r_libsem(0x10000, bad))
        bad = list(MAXS); bad[1] = 0x4C810020                            # return r3 unless r3 > r4 -> that is min, not max
        self.assertTrue(SEM.r_libsem(0x10000, bad)[0].startswith("min_s32"))
        bad = list(MAXS); bad[0] = 0x7C032040                            # cmplw: unsigned compare -> max_u32, not max_s32
        self.assertTrue(SEM.r_libsem(0x10000, bad)[0].startswith("max_u32"))

    def test_leafsem_exact_paths(self):
        r = SEM.r_leafsem(0x10000, BRANCHY)
        self.assertEqual(len(r[3]), 2); self.assertIn("st4[(a5+0)]=a4", r[1])
        bad = list(BRANCHY); bad[2] = 0x90850004                         # store offset 0 -> 4: different summary -> different name
        self.assertNotEqual(SEM.r_leafsem(0x10000, bad)[0], r[0])
        self.assertIsNone(SEM.r_leafsem(0x10000, [0x2C030000, 0x4182FFFC, M.BLR]))    # backward branch = loop -> not leafsem
        self.assertIsNone(SEM.r_leafsem(0x10000, [0x2C030000, 0x41820008, 0x7FE3FB78, 0x3BE00001, M.BLR]))  # r31 changed

    def test_verify_rejects_mutated_and_fake(self):
        inp = {"consumed": M.Elf(None), "rules": M.ALL_RULES}
        nm = M.sem_identity("leafsem", 0x10000, BRANCHY, inp)[0]
        self.assertTrue(M.verify_identity(0x10000, BRANCHY, inp, {"name": nm, "rule": "leafsem"}, {}))
        bad = list(BRANCHY); bad[3] = 0x38600002
        self.assertFalse(M.verify_identity(0x10000, bad, inp, {"name": nm, "rule": "leafsem"}, {}))
        self.assertFalse(M.verify_identity(0x10000, BRANCHY, inp, {"name": "memcpy_00010000", "rule": "libsem"}, {}))
        self.assertFalse(M.verify_identity(0x10000, MEMSET, dict(inp, rules=("exact",)), {"name": "memset_00010000", "rule": "libsem"}, {}))

    def test_round5_strictness(self):
        # abs_s32 followed by words never reached from the entry: the body is more than abs -> not libsem
        ABS = [0x7C60FE70, 0x7C031A78, 0x7C601850, 0x7C6307B4, M.BLR]
        self.assertTrue(SEM.r_libsem(0x10000, ABS)[0].startswith("abs_s32_"))
        self.assertIsNone(SEM.r_libsem(0x10000, ABS + [0x2C250000, 0x7C691B78, M.BLR]))
        # extsw with the reserved rB field set is an invalid form -> not accepted by the machine
        bad = list(ABS); bad[3] = 0x7C630FB4
        self.assertIsNone(SEM.r_libsem(0x10000, bad))
        # equivalent-mutant proof: addi whose result only feeds dcbt and is then overwritten by ld
        ws = [0x38040100, 0x7C00022C, 0x7D0903A6, 0xE8040000, M.BLR]
        self.assertIn("cache hint", M.equivalent_mutant(ws, 0))
        self.assertIn("cache hint", M.equivalent_mutant(ws, 1))
        self.assertEqual(M.equivalent_mutant([0x38040100, 0x7C601A14, M.BLR], 0), "")   # add r3,r0,r3 reads it -> not proven


if __name__ == "__main__":
    unittest.main()
