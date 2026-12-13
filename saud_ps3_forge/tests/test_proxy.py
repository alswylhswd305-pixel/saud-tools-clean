import unittest
from forge import ghidra_mcp_proxy as P


class TestProxy(unittest.TestCase):
    def test_off_by_default(self):
        with self.assertRaises(P.ProxyError):
            P.check({"mcp": {"ghidra_proxy_enabled": False}}, "decompile_function")

    def test_never_scripts(self):
        cfg = {"mcp": {"ghidra_proxy_enabled": True, "ghidra_proxy_url": "http://127.0.0.1:8089"}}
        for ep in ("run_script_inline", "run_ghidra_script", "delete_file", "import_file", "rename_function"):
            with self.assertRaises(P.ProxyError):
                P.check(cfg, ep)
        self.assertTrue(P.check(cfg, "decompile_function").startswith("http://127.0.0.1:8089/"))

    def test_loopback_only(self):
        with self.assertRaises(P.ProxyError):
            P.check({"mcp": {"ghidra_proxy_enabled": True, "ghidra_proxy_url": "http://10.0.0.5:8089"}}, "decompile_function")
