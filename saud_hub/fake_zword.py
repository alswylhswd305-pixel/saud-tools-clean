# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""A fake `zword` command line for the tests: same JSON shapes as Zword v0.2.0 (import, sweep-prepare, sweep-run,
xref-build, functions, xref-to), invented data, and it logs every call to $FAKE_ZWORD_LOG."""
import hashlib, json, os, sys
argv = sys.argv[1:]
log = os.environ.get("FAKE_ZWORD_LOG")
if log:
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(argv) + "\n")
def opt(name, default=None):
    return argv[argv.index(name) + 1] if name in argv else default
def out(o, code=0):
    print(json.dumps(o)); sys.exit(code)
if not argv:
    out({"status": "error", "message": "no command"}, 2)
if argv[0] == "--version":
    print("zword 0.2.0 (fake test double)"); sys.exit(0)
cmd = argv[0]
if cmd != "--version" and "--store" not in argv:
    out({"status": "error", "message": "--store is required in the tests"}, 3)
BID, SID, IID = "b" * 64, "5" * 64, "1" * 64
FUNCS = [0x10000, 0x10100, 0x10200, 0x99990]            # 0x99990 is not a Hub function
EDGES = {0x10100: [(0x10000, 0x10010, "call")], 0x10200: [(0x10000, 0x10020, "call"), (0x10100, 0x10110, "tail_jump")],
         0x10000: [(None, 0x5000, "call")]}              # the last one has no function_address (outside any swept function)
if cmd == "import":
    data = open(argv[1], "rb").read()
    out({"source": argv[1], "binary_id": hashlib.sha256(data).hexdigest(), "size": len(data)})
if cmd == "sweep-prepare":
    out({"binary_id": argv[1], "sweep_id": SID, "status": "pending", "candidate_count": len(FUNCS), "pending": len(FUNCS)})
if cmd == "sweep-run":
    out({"progress": {"binary_id": argv[1], "partial": len(FUNCS), "complete": 0, "pending": 0}, "stop_reason": "finished", "published": len(FUNCS)})
if cmd == "xref-build":
    out({"index_id": IID, "status": "partial", "coverage": {"references": 4, "graphs_indexed": len(FUNCS)}})
if cmd == "functions":
    off, lim = int(opt("--offset", 0)), int(opt("--limit", 32))
    rows = [{"index": i, "address": a, "confidence": "inferred", "status": "partial", "graph_status": "complete" if i % 2 == 0 else "partial",
             "decompilation_status": "partial", "evidence": [{"kind": "direct_call", "source": 0x10010}]} for i, a in enumerate(FUNCS)]
    page = rows[off:off + lim]; nxt = off + lim if off + lim < len(rows) else None
    out({"status": "partial", "total": len(rows), "offset": off, "next_offset": nxt, "functions": page, "sweep": {"status": "partial", "candidate_count": len(FUNCS)}})
if cmd == "xref-to":
    tgt = int(argv[3], 0); off, lim = int(opt("--offset", 0)), int(opt("--limit", 32))
    refs = [{"kind": k, "source": s, **({"function_address": f} if f is not None else {})} for f, s, k in EDGES.get(tgt, [])]
    page = refs[off:off + lim]; nxt = off + lim if off + lim < len(refs) else None
    out({"status": "partial", "target": tgt, "total": len(refs), "next_offset": nxt, "references": page})
out({"status": "error", "message": "unknown command %s" % cmd}, 2)
