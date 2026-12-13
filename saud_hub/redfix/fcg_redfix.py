#!/usr/bin/env python3
"""fcg_redfix -- batch "red function" fixer for First Connection Game (FCG).

What it does (no prompts, one command):
  1. Makes a SIDE COPY of the lifted sources (default: <source>_redfix_<timestamp>) and edits ONLY that copy.
     The original folder is never written unless you pass --in-place (don't).
  2. Parses every /* TODO: ... */ the lifter left in ppu_recomp_*.cpp and groups them by instruction pattern.
  3. Applies only edits that are provably behaviour-identical, in batches:
       B1  .word data right after a bctr jump-table switch that always returns  -> jump-table entries
       B2  .word data right after an unconditional return / tail call / goto  -> dead data
       B3  same as B2 but with alignment nops between the exit and the data
     The edit only rewrites the comment ("/* TODO: .word X */;" -> "/* DATA: .word X [...] */;"). The C++ statement
     stays the empty statement ";", so the compiled code is byte-for-byte the same. Each edit is asserted to be
     comment-only before it is written.
  4. Everything else is skipped and written to skipped.tsv with the reason (reachable data, branch target on data,
     opcodes the lifter does not know, data blobs decoded as code, ...).
  5. After each batch it re-runs the FCG classification on the side copy with a NEW index_db. If RED goes up, the
     batch is rolled back.
  6. Writes changes.tsv (before/after per edit), batch_log.tsv, breakdown.tsv, remaining_red.tsv, REPORT.md and an
     fcg_config.json you can open in FCG:  pythonw fcg_app.pyw --config <run>/fcg_config.json

Usage:  python fcg_redfix.py                       (defaults to the Ratchet BCES00301 sources)
        python fcg_redfix.py --source <dir> [--side <dir>] [--elf <EBOOT.elf>] [--dry-run]
"""
import argparse, collections, csv, json, os, re, shutil, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
FCG_DIR = os.path.dirname(HERE)
sys.path.insert(0, FCG_DIR)
import fcg_engine as E  # noqa: E402

VERSION = "fcg-redfix 1.0"
DEFAULT_SOURCE = (os.environ.get("SAUD_RECOMP_SOURCE") or os.path.join(os.environ.get("SAUD_WORKSPACE") or os.path.join(os.path.expanduser("~"), "Documents", "Codex", "ps3recomp-v020-test"), "SAUD_Universal_Recomp", "BCES00301", "BCES00301", "project", "recompiled"))

RX_WORD = re.compile(r"^(\s*)/\* TODO: (\.word 0x[0-9A-Fa-f]{8}) \*/;\s*$")
RX_ANY_TODO = E.RX_TODO
RX_NOP = re.compile(r"^\s*/\* nop \*/;\s*$")
RX_LABEL = re.compile(r"^\s*loc_[0-9A-Fa-f]{8}:\s*$")
RX_FN = re.compile(r"^void func_([0-9A-Fa-f]{8})\(ppu_context\* ctx\)")
# unconditional exits, exactly as ppu_lifter.py emits them (must be at the same indent as the data line)
TERMINATORS = [
    ("B1", "bctr jump-table switch", re.compile(r"^switch \(\(uint32_t\)ctx->ctr\) \{ .*default: ps3_indirect_call\(ctx\); return; \} return;$")),
    ("B2", "return (blr)", re.compile(r"^return;$")),
    ("B2", "tail call", re.compile(r"^\{ g_trampoline_fn = \(void\(\*\)\(void\*\)\)func_[0-9A-Fa-f]{8}; return; \}$")),
    ("B2", "unconditional goto (b)", re.compile(r"^goto loc_[0-9A-Fa-f]{8};$")),
]
BATCHES = [
    ("B1", "jump-table entries after bctr switch", "jump-table entry after bctr; never executed"),
    ("B2", ".word after unconditional return / tail call / goto", "data after unconditional exit; never executed"),
    ("B3", ".word after unconditional exit + alignment nops", "data after unconditional exit and nops; never executed"),
]
COMMENT = re.compile(r"/\*.*?\*/")


def family(todo_text):
    k = todo_text.split()[0] if todo_text.split() else "?"
    if k.startswith("vmx_x"):
        return "vmx_x* (unknown AltiVec XO)"
    if k.startswith("op31_x"):
        return "op31_x* (unknown opcode-31 XO)"
    return {".word": ".word (raw data word)", "rld??": "rld?? (opcode 30, undefined XO)",
            "std?": "std? (DS-form, reserved XO)", "ld?": "ld? (DS-form, reserved XO)"}.get(k, k)


def read_lines(path):
    with open(path, encoding="latin1", newline="") as f:
        return f.read().split("\n")


def write_lines(path, lines):
    with open(path, "w", encoding="latin1", newline="") as f:
        f.write("\n".join(lines))


def strip_cr(s):
    return s[:-1] if s.endswith("\r") else s


def analyse_file(path):
    """-> (todos, edits, skips). todos: [(line, func, text)], edits: [(batch, line, func, before, after, why)],
    skips: [(family, line, func, reason)]"""
    lines = read_lines(path)
    todos, edits, skips = [], [], []
    fn_of = [0] * len(lines)
    cur = 0
    bad_funcs = collections.defaultdict(list)
    for i, raw in enumerate(lines):
        m = RX_FN.match(raw)
        if m:
            cur = int(m.group(1), 16)
        fn_of[i] = cur
        t = RX_ANY_TODO.search(raw)
        if t:
            todos.append((i + 1, cur, t.group(1).strip()))
            if not t.group(1).strip().startswith(".word"):
                bad_funcs[cur].append(t.group(1).strip())
    i, n = 0, len(lines)
    while i < n:
        m = RX_WORD.match(strip_cr(lines[i]))
        if not m:
            i += 1
            continue
        j = i
        while j < n and RX_WORD.match(strip_cr(lines[j])):
            j += 1
        run = range(i, j)
        fn = fn_of[i]
        indent = m.group(1)
        batch, reason, kind = None, None, None
        if fn in bad_funcs:
            ex = ", ".join(sorted({x.split()[0] for x in bad_funcs[fn]})[:6])
            reason = (f"function also holds {len(bad_funcs[fn])} opcodes the lifter does not know ({ex}): looks like a "
                      f"data blob decoded as code; needs human judgment")
        else:
            p, nops = i - 1, 0
            while p >= 0 and (strip_cr(lines[p]).strip() == "" or RX_NOP.match(strip_cr(lines[p]))):
                nops += 1 if RX_NOP.match(strip_cr(lines[p])) else 0
                p -= 1
            prev = strip_cr(lines[p]) if p >= 0 else ""
            pp = strip_cr(lines[p - 1]).strip() if p >= 1 else ""
            if p < 0 or RX_FN.match(prev) or prev.strip() == "{":
                reason = "data at function entry: it would run on entry; needs judgment"
            elif RX_LABEL.match(prev):
                reason = "a branch target (label) lands on this data: reachable; needs judgment"
            elif not prev.startswith(indent) or prev[len(indent):len(indent) + 1].isspace():
                reason = f"previous statement is nested (not top level): `{prev.strip()[:80]}`; needs judgment"
            elif pp.startswith(("if", "else", "for", "while", "do")) and not pp.endswith((";", "}")):
                reason = f"previous exit may be conditional (`{pp[:60]}`); needs judgment"
            else:
                body = prev.strip()
                for b, k, rx in TERMINATORS:
                    if rx.match(body):
                        batch, kind = (b if nops == 0 else "B3"), k
                        break
                if not batch:
                    reason = (f"falls through from a translated instruction (`{body[:80]}`): reachable, or more data "
                              f"decoded as code; needs judgment")
        for k in run:
            ln = strip_cr(lines[k])
            mm = RX_WORD.match(ln)
            if batch:
                why = dict((b[0], b[2]) for b in BATCHES)[batch] + f"; exit = {kind}"
                after = ln.replace(f"/* TODO: {mm.group(2)} */", f"/* DATA: {mm.group(2)} [redfix {batch}: {why}] */")
                edits.append((batch, k + 1, fn, ln, after, why))
            else:
                skips.append((family(".word"), k + 1, fn, reason))
        i = j
    for ln, fn, t in todos:
        if not t.startswith(".word"):
            skips.append((family(t), ln, fn, f"`{t}`: opcode the lifter could not decode; no defined PowerPC semantics "
                                              f"to translate (data decoded as code?); needs human judgment"))
    return todos, edits, skips


def classify(cfg_path):
    fm = E.FunctionMap(E.load_config(cfg_path), log=lambda *a, **k: None).build()
    c = fm.counts()
    red = [(fm.addrs[i], fm.name[i], fm.reasons[i][0] if fm.reasons[i] else "") for i in range(len(fm.addrs))
           if fm.status[i] == E.RED]
    return c, red, fm.build_secs


def write_cfg(run, tag, side, elf, base_cfg):
    cfg = dict(base_cfg)
    cfg.update({"root": os.path.dirname(os.path.dirname(side)), "sources": side, "source_glob": "ppu_recomp_*.cpp",
                "elf": elf, "index_db": os.path.join(run, f"index_{tag}.db")})
    for k in ("imports_json", "autolink_reports", "stubhit_tsv", "hang_reports", "profiles", "docs", "regions"):
        cfg.setdefault(k, [])
    p = os.path.join(run, f"fcg_config_{tag}.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    return p


def tsv(path, header, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", default=DEFAULT_SOURCE, help="original lifted sources folder (read only)")
    ap.add_argument("--side", help="side copy to edit (created if missing; default <source>_redfix_<timestamp>)")
    ap.add_argument("--elf", help="EBOOT.elf for FCG entry point (read only; default <root>/game/PS3_GAME/USRDIR/EBOOT.elf)")
    ap.add_argument("--out", help="run folder for logs (default redfix/runs/<timestamp>)")
    ap.add_argument("--in-place", action="store_true", help="DANGER: edit --source itself. Not recommended.")
    ap.add_argument("--dry-run", action="store_true", help="analyse and log only, no edits")
    a = ap.parse_args(argv)
    ts = time.strftime("%Y%m%d_%H%M%S")
    src = os.path.abspath(a.source)
    if not os.path.isdir(src):
        sys.exit(f"source folder not found: {src}")
    if a.in_place:
        side = src
        print("WARNING: --in-place: editing the ORIGINAL sources")
    else:
        side = os.path.abspath(a.side or f"{src.rstrip(os.sep)}_redfix_{ts}")
        if os.path.normcase(side) == os.path.normcase(src):
            sys.exit("side copy must differ from the source (use --in-place only if you really mean it)")
        if not os.path.isdir(side):
            print(f"creating side copy: {side}")
            shutil.copytree(src, side, copy_function=shutil.copy2)
        else:
            print(f"using existing side copy: {side}")
        for f in os.listdir(src):
            if re.match(r"ppu_recomp_\d+\.cpp$", f) and not os.path.exists(os.path.join(side, f)):
                sys.exit(f"side copy is missing {f}")
    root = os.path.dirname(os.path.dirname(side))
    elf = a.elf or os.path.join(root, "game", "PS3_GAME", "USRDIR", "EBOOT.elf")
    elf = elf if os.path.exists(elf) else ""
    run = os.path.abspath(a.out or os.path.join(HERE, "runs", ts))
    os.makedirs(run, exist_ok=True)
    base_cfg = {}
    files = sorted(f for f in os.listdir(side) if re.match(r"ppu_recomp_\d+\.cpp$", f))
    print(f"{VERSION}  side={side}  files={len(files)}  run={run}")

    # ---- baseline classification ----
    cfg0 = write_cfg(run, "0_baseline", side, elf, base_cfg)
    c0, red0, secs = classify(cfg0)
    print(f"baseline: total {c0['total']}  GREEN {c0['green']}  YELLOW {c0['yellow']}  RED {c0['red']}  ({secs:.1f} s)")
    red0_set = {r[0] for r in red0}

    # ---- analyse ----
    all_todos, all_edits, all_skips = [], [], []
    for f in files:
        t, e, s = analyse_file(os.path.join(side, f))
        all_todos += [(f,) + x for x in t]
        all_edits += [(f,) + x for x in e]
        all_skips += [(f,) + x for x in s]
        print(f"  analysed {f}: {len(t)} TODO, {len(e)} fixable, {len(s)} skipped")
    # breakdown
    fl, ff, fred = collections.Counter(), collections.defaultdict(set), collections.defaultdict(set)
    for f, ln, fn, t in all_todos:
        k = family(t); fl[k] += 1; ff[k].add(fn)
        if fn in red0_set: fred[k].add(fn)
    fixable_lines = collections.Counter(family(".word") for _ in all_edits)
    rows = []
    for k, v in fl.most_common():
        verdict = "mechanical (comment-only, proven unreachable) for part; rest needs judgment" if k.startswith(".word") \
            else "needs judgment: undefined/unknown opcode, data decoded as code"
        rows.append((k, v, len(ff[k]), len(fred[k]), fixable_lines.get(k, 0), verdict))
    tsv(os.path.join(run, "breakdown.tsv"), ["pattern", "todo_lines", "functions", "red_functions_affected",
                                             "auto_fixable_lines", "verdict"], rows)
    tsv(os.path.join(run, "skipped.tsv"), ["pattern", "file:line", "function", "reason"],
        [(p, f"{f}:{ln}", f"func_{fn:08X}", r) for f, p, ln, fn, r in all_skips])
    print(f"TODO lines {len(all_todos)}; auto-fixable {len(all_edits)}; skipped {len(all_skips)}")

    batch_rows, change_rows = [], []
    prev_red = c0["red"]
    last_cfg = cfg0
    final_counts, final_red = c0, red0
    for b, title, _ in BATCHES:
        ed = [e for e in all_edits if e[1] == b]
        funcs = {e[3] for e in ed}
        if not ed or a.dry_run:
            batch_rows.append((b, title, len(ed), len(funcs), prev_red, prev_red, "dry-run" if a.dry_run else "nothing to do"))
            continue
        byfile = collections.defaultdict(list)
        for e in ed:
            byfile[e[0]].append(e)
        for f, lst in byfile.items():
            p = os.path.join(side, f)
            lines = read_lines(p)
            for _, _, ln, fn, before, after, why in lst:
                cur = lines[ln - 1]
                cr = "\r" if cur.endswith("\r") else ""
                assert strip_cr(cur) == before, f"{f}:{ln} changed under us"
                assert COMMENT.sub("", before).strip() == COMMENT.sub("", after).strip() == ";", f"{f}:{ln} not comment-only"
                lines[ln - 1] = after + cr
            write_lines(p, lines)
        cfg = write_cfg(run, b, side, elf, base_cfg)
        cb, redb, secs = classify(cfg)
        status = "applied"
        if cb["red"] > prev_red:
            status = f"ROLLED BACK (red rose {prev_red} -> {cb['red']})"
            for f, lst in byfile.items():
                p = os.path.join(side, f)
                lines = read_lines(p)
                for _, _, ln, fn, before, after, why in lst:
                    cr = "\r" if lines[ln - 1].endswith("\r") else ""
                    lines[ln - 1] = before + cr
                write_lines(p, lines)
        else:
            change_rows += [(b, f"{f}:{ln}", f"func_{fn:08X}", before.strip(), after.strip()) for f, _, ln, fn, before, after, _w in ed]
            last_cfg, final_counts, final_red = cfg, cb, redb
        batch_rows.append((b, title, len(ed), len(funcs), prev_red, cb["red"], status))
        print(f"{b}: {title}: {len(ed)} lines in {len(funcs)} functions -> RED {prev_red} -> {cb['red']}  "
              f"(G {cb['green']} Y {cb['yellow']}, {secs:.1f} s) {status}")
        if status == "applied":
            prev_red = cb["red"]
    tsv(os.path.join(run, "batch_log.tsv"), ["batch", "pattern", "lines_changed", "functions_touched", "red_before",
                                             "red_after", "status"], batch_rows)
    tsv(os.path.join(run, "changes.tsv"), ["batch", "file:line", "function", "before", "after"], change_rows)
    # final config for the FCG UI
    shutil.copy2(last_cfg, os.path.join(run, "fcg_config.json"))
    # remaining red by reason
    skip_by_fn = collections.defaultdict(collections.Counter)
    for f, p, ln, fn, r in all_skips:
        key = re.sub(r"`[^`]*`", "`...`", r)
        skip_by_fn[fn][key] += 1
    rem = []
    for addr, name, why in sorted(final_red):
        r = skip_by_fn[addr].most_common(1)[0][0] if skip_by_fn.get(addr) else why
        rem.append((f"0x{addr:08X}", name, r, sum(skip_by_fn[addr].values())))
    tsv(os.path.join(run, "remaining_red.tsv"), ["address", "name", "main_reason", "todo_lines_left"], rem)
    groups = collections.Counter(r[2] for r in rem)
    fixed_funcs = red0_set - {r[0] for r in final_red}
    with open(os.path.join(run, "REPORT.md"), "w", encoding="utf-8") as f:
        f.write(f"# {VERSION} report ({ts})\n\nside copy: `{side}`\nconfig: `{os.path.join(run, 'fcg_config.json')}`\n\n")
        f.write(f"baseline: GREEN {c0['green']} YELLOW {c0['yellow']} RED {c0['red']} (total {c0['total']})\n\n")
        f.write(f"final:    GREEN {final_counts['green']} YELLOW {final_counts['yellow']} RED {final_counts['red']}\n\n")
        f.write(f"red -> not red: {len(fixed_funcs)} functions; lines edited: {len(change_rows)} (comment-only)\n\n")
        f.write("| batch | pattern | lines | functions | red before | red after | status |\n|---|---|---|---|---|---|---|\n")
        for r in batch_rows:
            f.write("| " + " | ".join(str(x) for x in r) + " |\n")
        f.write("\n## Remaining red by reason\n\n")
        for k, v in groups.most_common():
            f.write(f"- {v}: {k}\n")
    print(f"final: GREEN {final_counts['green']}  YELLOW {final_counts['yellow']}  RED {final_counts['red']}  "
          f"(red->not red: {len(fixed_funcs)})")
    print(f"logs: {run}")
    print(f"open in FCG: pythonw \"{os.path.join(FCG_DIR, 'fcg_app.pyw')}\" --config \"{os.path.join(run, 'fcg_config.json')}\"")


if __name__ == "__main__":
    main()
