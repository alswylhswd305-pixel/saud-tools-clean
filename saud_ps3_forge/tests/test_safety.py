import os, tempfile, unittest
from _ctx import cfg
from forge import safety


class TestSafety(unittest.TestCase):
    def setUp(self):
        self.root = cfg()["paths"]["forge_root"]

    def test_refuses_outside(self):
        for p in [os.path.join(self.root, "forge", "x.py"), os.path.join(self.root, "LICENSE"),
                  os.path.join(self.root, "runs", "..", "config.toml"), os.path.join(tempfile.gettempdir(), "x.txt"),
                  os.path.join(self.root, "superseded", "x")]:
            with self.assertRaises(safety.SafetyError):
                safety.safe_path(p, self.root)

    def test_allows_runs_reports(self):
        safety.safe_path(os.path.join(self.root, "runs", "a", "b.json"), self.root)
        safety.safe_path(os.path.join(self.root, "reports", "r.json"), self.root)

    def test_no_overwrite_and_sha(self):
        p = os.path.join(self.root, "runs", "selftest_tmp", "t_%d.txt" % os.getpid())
        safety.write_text(p, "abc", self.root)
        with self.assertRaises(safety.SafetyError):
            safety.write_text(p, "xyz", self.root)
        self.assertEqual(safety.sha256_file(p), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        s1 = safety.snapshot([p])
        self.assertEqual(safety.compare(s1, safety.snapshot([p])), [])

    def test_no_delete_api(self):
        self.assertFalse(any(n for n in dir(safety) if "delete" in n.lower() or "remove" in n.lower()))
