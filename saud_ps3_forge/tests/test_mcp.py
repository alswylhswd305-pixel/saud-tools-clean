# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
import json, os, subprocess, sys, unittest
from _ctx import cfg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestMcpStdio(unittest.TestCase):
    def test_live_stdio(self):
        from _ctx import require_local_data
        require_local_data("elf", "funcmap")
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        p = subprocess.Popen([sys.executable, "-m", "forge"] + (["--config", os.environ["FORGE_CONFIG"]] if os.environ.get("FORGE_CONFIG") else []) + ["serve"],
                             cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "selftest", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "forge_function", "arguments": {"addr": "0x0001022C"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "forge_callers", "arguments": {"addr": "0x0001022C"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "forge_list_yellow", "arguments": {"limit": 3}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "forge_c", "arguments": {"addr": "0x0071D1D8"}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "forge_verify_table", "arguments": {"addr": "0x0002D0C8"}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "forge_propose_name", "arguments": {"addr": "0x0001022C", "name": "bad name!", "evidence": "x"}}},
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "forge_strings", "arguments": {"addr": "0x0001022C"}}},
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}}]
        out, err = p.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=300)
        rs = {r["id"]: r for r in (json.loads(l) for l in out.splitlines() if l.strip())}
        self.assertEqual(rs[1]["result"]["serverInfo"]["name"], "saud-ps3-forge")
        names = {t["name"] for t in rs[2]["result"]["tools"]}
        self.assertEqual(names, {"forge_function", "forge_list_yellow", "forge_strings", "forge_callers", "forge_c", "forge_propose_name", "forge_verify_table",
                                 "forge_disasm", "forge_class_of", "forge_blocker", "forge_classify", "forge_progress"})   # 5 added 2026-12-13
        f = json.loads(rs[3]["result"]["content"][0]["text"])
        self.assertEqual(f["state"], "yellow")
        self.assertIn("callers", json.loads(rs[4]["result"]["content"][0]["text"]))
        self.assertEqual(json.loads(rs[5]["result"]["content"][0]["text"])["total"], 13504)
        self.assertEqual(json.loads(rs[6]["result"]["content"][0]["text"])["source"] in ("veneer", "bundle", "ghidra+enrich"), True)
        vt = json.loads(rs[7]["result"]["content"][0]["text"])
        self.assertTrue(vt["tables"] and vt["tables"][0]["accepted"])
        self.assertTrue(rs[8]["result"]["isError"])           # bad name refused, nothing written
        self.assertIn("error", rs[10])
        self.assertEqual(p.returncode, 0)
