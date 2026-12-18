# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runtime memory guard & corruption auditor (clean-room).

Sub-actions:
  emit-header  Copy saud_mem_guard.h and generate a side integration config
               header into a fresh output folder (never touches original files).
  analyze      Parse a JSONL or CSV runtime guard trace, pinpoint the exact
               first memory corruption / canary break / OOB or unaligned write,
               and report preceding accesses to that address range.
"""
import collections
import csv
import json
import os

from . import outputs

RUNTIME_HEADER = os.path.join(outputs.FORGE_ROOT, "runtime", "saud_mem_guard.h")

_VIOLATION_KINDS = {
    "PROTECTED_WRITE",
    "OUT_OF_BOUNDS_WRITE",
    "UNALIGNED_ACCESS",
    "CANARY_CORRUPTED",
}


def emit_header(title_id="GENERIC", guest_min="0x00010000", guest_max="0x10000000", out=None):
    """Emit saud_mem_guard.h + side integration config into a fresh output folder."""
    if not os.path.isfile(RUNTIME_HEADER):
        raise FileNotFoundError("Missing runtime header: %s" % RUNTIME_HEADER)
    d = outputs.out_dir(out, "mem_guard_header", [RUNTIME_HEADER])
    w = outputs.Writer(d, [RUNTIME_HEADER])
    with outputs.guard([RUNTIME_HEADER]) as g:
        with open(RUNTIME_HEADER, encoding="utf-8") as f:
            hdr = f.read()
    gmin = outputs.hx(guest_min)
    gmax = outputs.hx(guest_max)
    cfg_h = (
        "/* Auto-generated side integration config for %s (do not modify original game files). */\n"
        "#ifndef SAUD_MEM_GUARD_CONFIG_H\n"
        "#define SAUD_MEM_GUARD_CONFIG_H\n\n"
        "#define SAUD_MG_TITLE_ID       \"%s\"\n"
        "#define SAUD_MG_GUEST_MIN_VA   0x%08Xu\n"
        "#define SAUD_MG_GUEST_MAX_VA   0x%08Xu\n"
        "#define SAUD_MG_DEFAULT_TRACE  \"saud_mem_guard_%s.jsonl\"\n\n"
        "#include \"saud_mem_guard.h\"\n\n"
        "static inline void saud_mg_init_default(saud_mg_ctx_t *ctx) {\n"
        "    saud_mg_init(ctx, SAUD_MG_DEFAULT_TRACE, true);\n"
        "    saud_mg_set_guest_bounds(ctx, SAUD_MG_GUEST_MIN_VA, SAUD_MG_GUEST_MAX_VA);\n"
        "}\n\n"
        "#endif /* SAUD_MEM_GUARD_CONFIG_H */\n"
    ) % (title_id, title_id, gmin, gmax, title_id)

    readme = (
        "# SAUD Memory Guard Side Integration (%s)\n\n"
        "1. Add this folder to your side build include path (`-I<this_dir>`).\n"
        "2. `#include \"saud_mem_guard_config.h\"` in your side runtime wrapper.\n"
        "3. Call `saud_mg_init_default(&g_mg)` at boot, register watchpoints with "
        "`saud_mg_add_watch(...)` and buffer canaries with `saud_mg_add_canary(...)`.\n"
        "4. Hook guest memory writes/reads to `saud_mg_on_write` / `saud_mg_on_read`.\n"
        "5. Analyze the emitted JSONL trace with:\n\n"
        "```bash\n"
        "python -m forge mem-guard analyze --log saud_mem_guard_%s.jsonl\n"
        "```\n"
    ) % (title_id, title_id)

    w.text("saud_mem_guard.h", hdr)
    w.text("saud_mem_guard_config.h", cfg_h)
    w.text("README_INTEGRATION.md", readme)
    return {
        "action": "emit-header",
        "title_id": title_id,
        "out_dir": d,
        "files": [os.path.basename(p) for p in w.files],
        "originals_unchanged": not g.changed,
    }


def _parse_event(raw, idx):
    seq = int(raw.get("seq", idx + 1))
    ts = int(raw.get("timestamp_ns", 0))
    pc_va = outputs.hx(raw.get("pc_va", 0))
    guest_addr = outputs.hx(raw.get("guest_addr", 0))
    size = int(raw.get("size", 4))
    old_val = outputs.hx(raw.get("old_val", 0))
    new_val = outputs.hx(raw.get("new_val", 0))
    op = str(raw.get("op", "WRITE")).upper()
    viol = str(raw.get("violation", "OK")).upper() or "OK"
    return {
        "seq": seq,
        "timestamp_ns": ts,
        "pc_va": pc_va,
        "pc_hex": "0x%08X" % pc_va,
        "func_name": str(raw.get("func_name", "")),
        "op": op,
        "guest_addr": guest_addr,
        "guest_hex": "0x%08X" % guest_addr,
        "size": size,
        "old_val": "0x%016X" % old_val,
        "new_val": "0x%016X" % new_val,
        "violation": viol,
        "region": str(raw.get("region", "")),
    }


def load_trace(path):
    """Load JSONL or CSV runtime memory guard trace -> list of normalized event dicts."""
    events = []
    with open(path, encoding="utf-8") as f:
        first = ""
        for line in f:
            if line.strip():
                first = line.strip()
                break
    if not first:
        return events
    if first.startswith("{"):
        with open(path, encoding="utf-8") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                events.append(_parse_event(json.loads(line), idx))
    else:
        with open(path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader):
                events.append(_parse_event(row, idx))
    events.sort(key=lambda e: e["seq"])
    return events


def _overlaps(a_lo, a_sz, b_lo, b_sz):
    return a_lo < (b_lo + b_sz) and b_lo < (a_lo + a_sz)


def analyze_events(events, history_limit=10):
    """Analyze normalized trace events to pinpoint first corruption and its preceding history."""
    op_counts = collections.Counter(e["op"] for e in events)
    viol_counts = collections.Counter()
    violations = []

    for i, ev in enumerate(events):
        v = ev["violation"]
        # Also detect implicit unaligned write even if trace omitted violation field
        if v == "OK" and ev["op"] in ("READ", "WRITE") and ev["size"] in (2, 4, 8) and (ev["guest_addr"] % ev["size"]) != 0:
            v = "UNALIGNED_ACCESS"
            ev = dict(ev, violation=v)
        if v != "OK":
            viol_counts[v] += 1
            violations.append((i, ev))

    first_incident = None
    if violations:
        first_idx, first_ev = violations[0]
        # Collect preceding events that touched the same or overlapping address
        preceding = []
        for j in range(first_idx - 1, -1, -1):
            pe = events[j]
            if _overlaps(pe["guest_addr"], pe["size"], first_ev["guest_addr"], first_ev["size"]):
                preceding.append({
                    "seq": pe["seq"],
                    "pc_va": pe["pc_hex"],
                    "func_name": pe["func_name"],
                    "op": pe["op"],
                    "guest_addr": pe["guest_hex"],
                    "size": pe["size"],
                    "old_val": pe["old_val"],
                    "new_val": pe["new_val"],
                    "region": pe["region"],
                })
                if len(preceding) >= history_limit:
                    break
        preceding.reverse()
        first_incident = {
            "seq": first_ev["seq"],
            "timestamp_ns": first_ev["timestamp_ns"],
            "violation": first_ev["violation"],
            "pc_va": first_ev["pc_hex"],
            "func_name": first_ev["func_name"],
            "op": first_ev["op"],
            "guest_addr": first_ev["guest_hex"],
            "size": first_ev["size"],
            "old_val": first_ev["old_val"],
            "new_val": first_ev["new_val"],
            "region": first_ev["region"],
            "preceding_accesses": preceding,
        }

    return {
        "total_events": len(events),
        "ops": dict(op_counts),
        "total_violations": len(violations),
        "violations_by_kind": dict(viol_counts),
        "first_violation": first_incident,
        "all_violations": [
            {
                "seq": ev["seq"],
                "violation": ev["violation"],
                "pc_va": ev["pc_hex"],
                "func_name": ev["func_name"],
                "op": ev["op"],
                "guest_addr": ev["guest_hex"],
                "size": ev["size"],
                "old_val": ev["old_val"],
                "new_val": ev["new_val"],
                "region": ev["region"],
            }
            for _i, ev in violations[:100]
        ],
    }


def render_markdown(res):
    L = [
        "# Runtime Memory Guard Incident Report",
        "",
        "| Metric | Value |",
        "|---|---|",
        "| Total trace events | %d |" % res["total_events"],
        "| Total violations | %d |" % res["total_violations"],
        "| Violations by kind | %s |" % (json.dumps(res["violations_by_kind"]) if res["violations_by_kind"] else "none"),
        "",
    ]
    fv = res.get("first_violation")
    if fv:
        L += [
            "## First Detected Memory Corruption",
            "",
            "| Field | Value |",
            "|---|---|",
            "| Sequence # | %d |" % fv["seq"],
            "| Violation | `%s` |" % fv["violation"],
            "| Offending function | `%s` |" % (fv["func_name"] or "(unnamed)"),
            "| Offending PC | `%s` |" % fv["pc_va"],
            "| Operation | %s (%d bytes) |" % (fv["op"], fv["size"]),
            "| Guest address | `%s` |" % fv["guest_addr"],
            "| Region / Canary | `%s` |" % (fv["region"] or "n/a"),
            "| Old value | `%s` |" % fv["old_val"],
            "| New value | `%s` |" % fv["new_val"],
            "",
        ]
        if fv["preceding_accesses"]:
            L += [
                "### Preceding Accesses to Overlapping Address",
                "",
                "| Seq | Op | Function | PC | Addr | Size | Old -> New |",
                "|---|---|---|---|---|---|---|",
            ]
            for pe in fv["preceding_accesses"]:
                L.append("| %d | %s | `%s` | `%s` | `%s` | %d | `%s` -> `%s` |" % (
                    pe["seq"], pe["op"], pe["func_name"] or "(unnamed)", pe["pc_va"],
                    pe["guest_addr"], pe["size"], pe["old_val"], pe["new_val"]))
            L.append("")
    else:
        L.append("No memory violations detected in trace.")
    return "\n".join(L) + "\n"


def analyze(log_path, out=None):
    d = outputs.out_dir(out, "mem_guard_analyze", [log_path])
    w = outputs.Writer(d, [log_path])
    with outputs.guard([log_path]) as g:
        events = load_trace(log_path)
        res = analyze_events(events)
    w.json("mem_guard_report.json", res)
    w.text("mem_guard_report.md", render_markdown(res))
    fv = res["first_violation"]
    return {
        "action": "analyze",
        "out_dir": d,
        "total_events": res["total_events"],
        "total_violations": res["total_violations"],
        "violations_by_kind": res["violations_by_kind"],
        "first_violation_kind": fv["violation"] if fv else None,
        "first_violation_func": fv["func_name"] if fv else None,
        "first_violation_pc": fv["pc_va"] if fv else None,
        "first_violation_addr": fv["guest_addr"] if fv else None,
        "originals_unchanged": not g.changed,
    }
