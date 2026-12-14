# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional, OFF by default: read-only pass-through to a running bethington/ghidra-mcp server (Apache-2.0) at 127.0.0.1.

* Enabled only when config [mcp] ghidra_proxy_enabled = true.
* Only loopback URLs are accepted.
* Only GET endpoints on an allow-list are forwarded; script endpoints (run_script_inline, run_ghidra_script) and any
  write/delete/import endpoint are refused before any network call.
"""
import json, urllib.parse, urllib.request

ALLOW = {"check_connection", "decompile_function", "get_function_by_address", "list_functions", "get_xrefs_to", "get_xrefs_from",
         "disassemble_function", "list_strings"}
DENY_WORDS = ("script", "delete", "import", "rename", "set_", "create", "write", "patch", "open_project")


class ProxyError(Exception):
    pass


def check(cfg, endpoint):
    m = cfg.get("mcp", {})
    if not m.get("ghidra_proxy_enabled", False):
        raise ProxyError("ghidra-mcp proxy is disabled (config [mcp] ghidra_proxy_enabled = false)")
    url = m.get("ghidra_proxy_url", "http://127.0.0.1:8089")
    host = urllib.parse.urlparse(url).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ProxyError("only loopback ghidra-mcp URLs are allowed")
    ep = endpoint.strip("/")
    if any(w in ep for w in DENY_WORDS) or ep not in ALLOW:
        raise ProxyError("endpoint refused by allow-list: %s" % ep)
    return url.rstrip("/") + "/" + ep


def get(cfg, endpoint, params=None, timeout=30):
    url = check(cfg, endpoint)
    if params:
        url += "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")
