# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reverse-dependency and impact-tree tracker for PS3 funcmaps (pass10r & Proofline).

Given a funcmap JSON (and optional PPU ELF to extract exact direct call edges),
computes the reverse-dependency / unlock cone for any root function (--root)
or ranks the top highest-impact non-green blockers (--top N).
"""
import collections
import json
import re

from . import elfio, outputs, ppcbits as B

_DEP_WHY_RE = re.compile(r"callee|depend|blocked|unproven", re.I)
_UNRESOLVED_STATES = {"yellow", "red"}


def load_funcmap(path):
    """Load pass10r or Proofline funcmap JSON -> dict[addr_int -> row_dict]."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    rows = data.get("rows") if isinstance(data, dict) else data
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        raise ValueError("Unsupported funcmap JSON shape: expected 'rows' list")
    by_addr = {}
    for r in rows:
        if not isinstance(r, dict) or "addr" not in r:
            continue
        a = outputs.hx(r["addr"])
        sz = int(r.get("size") or 0)
        e = outputs.hx(r["end"]) if r.get("end") else (a + sz)
        st = (r.get("state") or r.get("status") or "yellow").lower()
        row = {
            "addr": a,
            "addr_hex": "0x%08X" % a,
            "end": e,
            "size": max(0, e - a),
            "state": st,
            "name": r.get("name") or "",
            "rule": r.get("rule") or "",
            "why": r.get("why") or "",
            "explicit_callees": [],
        }
        for k in ("callees", "deps", "dependencies", "unproven_callees", "blocked_by"):
            val = r.get(k)
            if isinstance(val, list):
                for item in val:
                    try:
                        row["explicit_callees"].append(outputs.hx(item))
                    except Exception:
                        pass
        by_addr[a] = row
    return by_addr


def build_callgraph(by_addr, elf=None):
    """Build (callees: dict[int, set[int]], callers: dict[int, set[int]])."""
    callees = {a: set() for a in by_addr}
    callers = {a: set() for a in by_addr}

    for a, row in by_addr.items():
        for dst in row["explicit_callees"]:
            if dst in by_addr and dst != a:
                callees[a].add(dst)
                callers[dst].add(a)

    if elf is not None:
        for a, row in by_addr.items():
            nwords = row["size"] // 4
            if nwords <= 0:
                continue
            ws = elf.words(a, nwords)
            if not ws:
                continue
            end = row["end"]
            for i, w in enumerate(ws):
                pc = a + 4 * i
                br = B.branch(w, pc)
                if not br or br[0] != "b":
                    continue
                dst = br[1]
                if dst is None or dst == a:
                    continue
                if (br[2] or not (a <= dst < end)) and dst in by_addr:
                    callees[a].add(dst)
                    callers[dst].add(a)

    return callees, callers


def _is_dep_only_row(row):
    if row["rule"] == "proofline_dependency":
        return True
    return bool(_DEP_WHY_RE.search(row.get("why") or ""))


def analyze_root(root, by_addr, callees, callers):
    """Compute direct dependents, transitive dependents, and exact sole-blocker unlock cone for root."""
    if root not in by_addr:
        raise KeyError("Root address 0x%08X not found in funcmap" % root)

    non_green = {a for a, r in by_addr.items() if r["state"] in _UNRESOLVED_STATES}
    direct = sorted(c for c in callers.get(root, ()) if c in non_green)

    visited = {root}
    depth_map = {root: 0}
    q = collections.deque([root])
    while q:
        u = q.popleft()
        for v in sorted(callers.get(u, ())):
            if v in non_green and v not in visited:
                visited.add(v)
                depth_map[v] = depth_map[u] + 1
                q.append(v)
    transitive = sorted(visited - {root})

    satisfied = {a for a, r in by_addr.items() if r["state"] not in _UNRESOLVED_STATES}
    satisfied.add(root)
    sole_callee_unlocked = set()
    changed = True
    while changed:
        changed = False
        for f in transitive:
            if f in satisfied:
                continue
            if all(c in satisfied for c in callees.get(f, ())):
                satisfied.add(f)
                sole_callee_unlocked.add(f)
                changed = True

    sat_dep = {a for a, r in by_addr.items() if r["state"] not in _UNRESOLVED_STATES}
    sat_dep.add(root)
    dep_only_unlocked = set()
    changed = True
    while changed:
        changed = False
        for f in transitive:
            if f in sat_dep or not _is_dep_only_row(by_addr[f]):
                continue
            if all(c in sat_dep for c in callees.get(f, ())):
                sat_dep.add(f)
                dep_only_unlocked.add(f)
                changed = True

    r_info = by_addr[root]
    return {
        "root": r_info["addr_hex"],
        "name": r_info["name"],
        "state": r_info["state"],
        "rule": r_info["rule"],
        "why": r_info["why"],
        "direct_dependents": len(direct),
        "transitive_dependents": len(transitive),
        "sole_blocker_unlocks": len(sole_callee_unlocked),
        "dependency_only_unlocks": len(dep_only_unlocked),
        "max_depth": max(depth_map.values()) if depth_map else 0,
        "direct_list": ["0x%08X" % a for a in direct],
        "sole_blocker_list": ["0x%08X" % a for a in sorted(sole_callee_unlocked)],
        "dependency_only_list": ["0x%08X" % a for a in sorted(dep_only_unlocked)],
        "_depth_map": depth_map,
        "_sole_set": sole_callee_unlocked,
    }


def render_ascii_tree(root, by_addr, callers, sole_set=None, max_depth=4, max_children=12):
    """Render an ASCII reverse-dependency tree rooted at root."""
    sole_set = sole_set or set()
    r = by_addr[root]
    label = "%s [%s]%s" % (r["addr_hex"], r["state"], (" " + r["name"]) if r["name"] else "")
    lines = [label]
    seen = {root}

    def _walk(u, prefix, depth):
        if depth >= max_depth:
            return
        kids = sorted(c for c in callers.get(u, ()) if by_addr[c]["state"] in _UNRESOLVED_STATES and c not in seen)
        shown = kids[:max_children]
        extra = len(kids) - len(shown)
        for i, v in enumerate(shown):
            seen.add(v)
            is_last = (i == len(shown) - 1) and (extra == 0)
            arm = "\\-- " if is_last else "|-- "
            rv = by_addr[v]
            tag = " *UNLOCK*" if v in sole_set else ""
            nm = (" " + rv["name"]) if rv["name"] else ""
            lines.append("%s%s%s [%s]%s%s" % (prefix, arm, rv["addr_hex"], rv["state"], nm, tag))
            _walk(v, prefix + ("    " if is_last else "|   "), depth + 1)
        if extra > 0:
            lines.append("%s\\-- ... (+%d more direct dependents)" % (prefix, extra))

    _walk(root, "", 0)
    return "\n".join(lines)


def rank_blockers(by_addr, callees, callers, top_n=10, max_depth=4):
    """Rank all non-green functions by sole_blocker_unlocks, transitive_dependents, direct_dependents."""
    non_green = [a for a, r in by_addr.items() if r["state"] in _UNRESOLVED_STATES]
    scored = []
    for a in non_green:
        if len(non_green) > 200 and not any(by_addr[c]["state"] in _UNRESOLVED_STATES for c in callers.get(a, ())):
            continue
        info = analyze_root(a, by_addr, callees, callers)
        scored.append((a, info))
    scored.sort(key=lambda kv: (
        -kv[1]["sole_blocker_unlocks"],
        -kv[1]["dependency_only_unlocks"],
        -kv[1]["transitive_dependents"],
        -kv[1]["direct_dependents"],
        kv[0],
    ))
    out = []
    for a, info in scored[:top_n]:
        tree = render_ascii_tree(a, by_addr, callers, info["_sole_set"], max_depth=max_depth)
        clean = {k: v for k, v in info.items() if not k.startswith("_")}
        clean["ascii_tree"] = tree
        out.append(clean)
    return out


def render_markdown(res):
    L = [
        "# PS3 Function Dependency & Impact Tree Report",
        "",
        "| Metric | Value |",
        "|---|---|",
        "| Total functions | %d |" % res["total_functions"],
        "| Green | %d |" % res["state_counts"].get("green", 0),
        "| Yellow | %d |" % res["state_counts"].get("yellow", 0),
        "| Red | %d |" % res["state_counts"].get("red", 0),
        "| Direct call edges | %d |" % res["call_edges"],
        "",
    ]
    items = res["roots"]
    if items:
        L += [
            "## Blocker Impact Ranking",
            "",
            "| Rank | Root | State | Direct | Transitive | Sole-Blocker Unlocks | Dep-Only Unlocks | Why |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for idx, it in enumerate(items, 1):
            why = (it.get("why") or "").replace("|", "/")[:60]
            L.append("| %d | `%s` | %s | %d | %d | %d | %d | %s |" % (
                idx, it["root"], it["state"], it["direct_dependents"], it["transitive_dependents"],
                it["sole_blocker_unlocks"], it["dependency_only_unlocks"], why))
        L.append("")
        for idx, it in enumerate(items, 1):
            nm = (" (`%s`)" % it["name"]) if it["name"] else ""
            L.append("### %d. `%s`%s" % (idx, it["root"], nm))
            L.append("")
            L.append("```text")
            L.append(it["ascii_tree"])
            L.append("```")
            L.append("")
    else:
        L.append("_No non-green blockers with dependents found._")
    return "\n".join(L) + "\n"


def run(funcmap_path, elf_path=None, roots=None, top_n=10, max_depth=4, out=None):
    inputs = [funcmap_path] + ([elf_path] if elf_path else [])
    d = outputs.out_dir(out, "dep_tree", inputs)
    w = outputs.Writer(d, inputs)
    with outputs.guard(inputs) as g:
        by_addr = load_funcmap(funcmap_path)
        elf = elfio.Elf(elf_path) if elf_path else None
        callees, callers = build_callgraph(by_addr, elf)
        state_counts = collections.Counter(r["state"] for r in by_addr.values())
        if roots:
            root_items = []
            for rx in roots:
                a = outputs.hx(rx)
                info = analyze_root(a, by_addr, callees, callers)
                tree = render_ascii_tree(a, by_addr, callers, info["_sole_set"], max_depth=max_depth)
                clean = {k: v for k, v in info.items() if not k.startswith("_")}
                clean["ascii_tree"] = tree
                root_items.append(clean)
        else:
            root_items = rank_blockers(by_addr, callees, callers, top_n=top_n, max_depth=max_depth)

    res = {
        "total_functions": len(by_addr),
        "state_counts": dict(state_counts),
        "call_edges": sum(len(s) for s in callees.values()),
        "elf_used": bool(elf_path),
        "roots": root_items,
    }
    w.json("dep_tree.json", res)
    w.text("dep_tree.md", render_markdown(res))
    top1 = root_items[0] if root_items else None
    return {
        "out_dir": d,
        "total_functions": res["total_functions"],
        "state_counts": res["state_counts"],
        "call_edges": res["call_edges"],
        "roots_analyzed": len(root_items),
        "top_blocker": top1["root"] if top1 else None,
        "top_sole_blocker_unlocks": top1["sole_blocker_unlocks"] if top1 else 0,
        "top_transitive_dependents": top1["transitive_dependents"] if top1 else 0,
        "originals_unchanged": not g.changed,
    }
