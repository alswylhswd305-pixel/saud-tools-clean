import json, os, unittest
from _ctx import ctx, cfg
from forge import jumptables


class TestJumpTables(unittest.TestCase):
    def test_reproduces_jt2_exactly(self):
        from _ctx import require_local_data
        require_local_data("elf", "ghidra_tables", "jt_verified_v2")
        p = cfg()["paths"]
        G = [json.loads(l) for l in open(p["ghidra_tables"]) if l.strip()]
        acc, rej = jumptables.Verifier(ctx().elf, jumptables.load_labels(p["labels_scan"])).verify_all(G, jumptables.load_targets(p["jt_targets"]))
        ref = json.load(open(p["jt_verified_v2"]))
        self.assertEqual(len(acc), 54)
        self.assertEqual(set(acc), set(ref))
        for k in ref:
            self.assertEqual(json.loads(json.dumps(acc[k])), ref[k])
        self.assertEqual(len(acc) + len(rej), 114)

    def test_rejects_non_bctr(self):
        v = jumptables.Verifier(ctx().elf)
        ok, why = v.verify_one(0x10200, 0x1022C, 0x8400E8, 0x10200, [0x10204])
        self.assertFalse(ok)
        self.assertEqual(why, "switch not a bctr")

    def test_no_outside_imports(self):
        src = open(jumptables.__file__).read()
        self.assertNotIn("overnight_cfg", src.replace("overnight_cfg import", ""))
        self.assertNotIn("C:\\\\Users", src)
