# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_spureplay.py -- SAUD Hub offline SPU checks: is the lifted SPU code the code the game really runs, and does it
compute the same thing as the interpreter? No game process is started; fixed rules only (no AI).

  codecheck  Byte compare: every run-time SPU module compiled into the exe (mod_<image>_<lsa>_<hash>, its *_register\\spu_recomp.c
             holds the exact bytes it was lifted from: signature + verified segments) against every local-store capture of the
             same SPU image (spu_unlifted\\ls_img<image>_pc<pc>.bin/.txt, written by a real run when code was interpreted).
             A captured pc is COVERED when some module's bytes equal the capture word for word AND it has a lifted function at
             that pc. Uncovered = that code runs in the SPU interpreter in the real game (slow, but correct).
  replay     Execution compare: one captured LS snapshot is run from its pc (1) through the runtime's own SPU interpreter
             (ps3recomp\\runtime\\spu\\spu_interp.c, unchanged) and (2) through the lifted module's C, both with the same start
             registers and the same channel stubs (spureplay\\spu_replay_main.c), then the 128 registers + 65536 LS words +
             channel-traffic hash are compared word for word. Words neither run changed are reported separately ("touched").
  negatives  Negative controls: each check is fed a deliberate fault and MUST turn red/differ; reports how many catch it.
  check      The two board checks S1 (codecheck) and S2 (replay of covered pcs), as used by hub_preflight stage 1.

  python hub_spureplay.py codecheck --game BLJM60313 [--json]
  python hub_spureplay.py replay    --game BLJM60313 --module <dir of mod_...> --capture <ls_img...bin> [--json]
  python hub_spureplay.py negatives --game BLJM60313 [--json]
  python hub_spureplay.py check     --game BLJM60313 [--json]

Limits (say them in every report): no DMA is performed in a replay (MFC commands are only hashed; tag status reads 'all
complete'), start registers are deterministic stand-ins (r0 = captured lr, r1 = 0x3FFD0, r3.. = the capture's GET LS
addresses, others seeded), so a match proves the two paths agree on THAT input, not on every input.
Own code (Salem, 2026-12-08). Method idea from the sp00nznet community (capture -> offline replay -> word compare); no code copied.
"""
import argparse, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hub_core import _saud_workspace  # noqa: E402
R = _saud_workspace(os.path.dirname(HERE))                           # ...\ps3recomp-v020-test, $SAUD_WORKSPACE or repo root
RUNTIME_SPU = os.path.join(R, "ps3recomp", "runtime", "spu")
HARNESS = os.path.join(HERE, "spureplay", "spu_replay_main.c")
BLD = os.path.join(HERE, "spureplay", "bld")
VER = "spureplay-4"   # 2: out-of-module code is handed to the interpreter in the lifted run (as the runtime does)
END = {0: "none", 1: "returned to lr", 2: "stop", 3: "halt", 4: "no lifted entry at the start pc", 5: "hop cap",
       6: "step cap", 7: "fell off (no return)"}

RX_SEG = re.compile(r"static const uint8_t (\w+?)_seg(\d+)\[(\d+)\] = \{([^}]*)\};")
RX_SEGS = re.compile(r"static const spu_overlay_code_segment (\w+)_segs\[\d+\] = \{(.*?)\};", re.S)
RX_SEGENT = re.compile(r"\{0x([0-9A-Fa-f]+)u, (\d+)u, (\w+)\}")
RX_SIG = re.compile(r"static const uint8_t (\w+)_sig\[16\] = \{([^}]*)\};")
RX_REG = re.compile(r"spu_overlay_register_sig_verified_region\((\w+)_sig, 0x([0-9A-Fa-f]+)u, 0x([0-9A-Fa-f]+)u")
RX_FN = re.compile(r"^void (\w+_spu_func_([0-9A-Fa-f]{8}))\(spu_context\* ctx\) \{", re.M)
RX_MODNAME = re.compile(r"^mod_(\d+)_([0-9A-Fa-f]+)_[0-9a-f]{8}$")
RX_EXEMOD = re.compile(rb"(mod_\d+_[0-9A-Fa-f]+_[0-9a-f]{8})")
RX_CAP = re.compile(r"^ls_img(\d+)_(?:pc|e)([0-9A-Fa-f]+)(?:_h[0-9A-Fa-f]+)?\.bin$")   # SPU_DUMP_UNLIFTED or SAUD_SPU_DUMP_DIR names
CACHE = os.path.join(HERE, "hub_cache", "spureplay_cache.json")
RX_GET = re.compile(r"get ea 0x([0-9A-Fa-f]+) lsa 0x([0-9A-Fa-f]+) size 0x([0-9A-Fa-f]+)")
RX_CREG = re.compile(r"^reg (\d+) ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8})\s*$", re.M)
# Capture spec v2 (proposed, not yet written by the runtime): the .txt also holds one line per register at capture time,
#   reg <n> <w0> <w1> <w2> <w3>      (n = 0..127, w0 = preferred slot, hex)
# With all 128 present the replay starts from the REAL registers; without them it uses the stand-ins (weaker).


def _rj(p, d=None):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return d


# ------------------------------------------------------------------------------------------------ inputs
def parse_register_c(path):
    """{name: {load, span, sig, segs:[(lsa, bytes)]}} for every verified-region module in one *_register\\spu_recomp.c."""
    t = open(path, encoding="utf-8", errors="replace").read()
    arr = {f"{m.group(1)}_seg{m.group(2)}": bytes(int(x) for x in m.group(4).split(",") if x.strip()) for m in RX_SEG.finditer(t)}
    sig = {m.group(1): bytes(int(x) for x in m.group(2).split(",") if x.strip()) for m in RX_SIG.finditer(t)}
    out = {}
    for m in RX_REG.finditer(t):
        out[m.group(1)] = {"name": m.group(1), "load": int(m.group(2), 16), "span": int(m.group(3), 16), "sig": sig.get(m.group(1), b""),
                           "segs": [], "register_c": path}
    for m in RX_SEGS.finditer(t):
        if m.group(1) in out:
            for e in RX_SEGENT.finditer(m.group(2)):
                b = arr.get(e.group(3), b"")
                out[m.group(1)]["segs"].append((int(e.group(1), 16), b[:int(e.group(2))]))
    return out


def lifted_functions(c_path):
    if not os.path.isfile(c_path):
        return {}
    t = open(c_path, encoding="utf-8", errors="replace").read()
    return {int(m.group(2), 16): m.group(1) for m in RX_FN.finditer(t)}


def load_modules(spu_dir, names=None):
    """run-time SPU modules (mod_<image>_<lsa>_<hash>) in a project\\spu folder; names = only these (e.g. the ones in the exe)."""
    mods = []
    if not os.path.isdir(spu_dir):
        return mods
    for d in sorted(os.listdir(spu_dir)):
        m = RX_MODNAME.match(d)
        if not m or (names is not None and d not in names):
            continue
        rc = os.path.join(spu_dir, d + "_register", "spu_recomp.c")
        if not os.path.isfile(rc):
            continue
        info = parse_register_c(rc).get(d)
        if not info:
            continue
        info.update(image=int(m.group(1)), dir=os.path.join(spu_dir, d), lifted_c=os.path.join(spu_dir, d, "spu_recomp.c"))
        info["funcs"] = lifted_functions(info["lifted_c"])
        mods.append(info)
    return mods


def load_captures(cap_dir):
    caps = []
    if not os.path.isdir(cap_dir):
        return caps
    for f in sorted(os.listdir(cap_dir)):
        m = RX_CAP.match(f)
        if not m:
            continue
        p = os.path.join(cap_dir, f)
        txt = p[:-4] + ".txt"
        lr, gets, regs = 0, [], None
        if os.path.isfile(txt):
            t = open(txt, encoding="utf-8", errors="replace").read()
            mm = re.search(r"\blr[ =:]+0x([0-9A-Fa-f]+)", t)
            lr = int(mm.group(1), 16) if mm else 0
            gets = [(int(a, 16), int(b, 16), int(c, 16)) for a, b, c in RX_GET.findall(t)]
            rr = {int(m.group(1)): b"".join(bytes.fromhex(m.group(k)) for k in range(2, 6)) for m in RX_CREG.finditer(t)}
            if len(rr) == 128 and all(0 <= k < 128 for k in rr):
                regs = b"".join(rr[k] for k in range(128))
        if os.path.getsize(p) != 0x40000:
            continue
        caps.append({"file": p, "image": int(m.group(1)), "pc": int(m.group(2), 16), "lr": lr, "gets": gets, "regs": regs,
                     "sha1": hashlib.sha1(open(p, "rb").read()).hexdigest()[:12],
                     "mtime": os.path.getmtime(p)})
    return caps


def _ls(cap, cache={}):
    k = cap["file"]
    if k not in cache:
        cache.clear()
        cache[k] = open(k, "rb").read()
    return cache[k]


def exe_modules(exe):
    try:
        with open(exe, "rb") as f:
            d = f.read()
    except OSError:
        return None
    return sorted({m.decode() for m in RX_EXEMOD.findall(d)})


# ------------------------------------------------------------------------------------------------ S1: code bytes
def code_compare(mod, ls):
    """word compare of the module's lifted-from bytes (sig + segments) against one LS image."""
    eq = tot = 0
    first = None
    s = mod["sig"]
    sig_ok = bool(s) and ls[mod["load"]:mod["load"] + 16] == s
    for lsa, b in mod["segs"]:
        for i in range(0, len(b) - 3, 4):
            tot += 1
            if ls[lsa + i:lsa + i + 4] == b[i:i + 4]:
                eq += 1
            elif first is None:
                first = lsa + i
    return {"sig_ok": sig_ok, "words_equal": eq, "words": tot, "pct": round(100.0 * eq / tot, 2) if tot else 0.0,
            "first_diff": hex(first) if first is not None else None, "exact": sig_ok and tot > 0 and eq == tot}


def codecheck(mods, caps):
    rows = []
    for c in caps:
        ls = _ls(c)
        cand = [m for m in mods if m["image"] == c["image"] and m["load"] <= c["pc"] < m["load"] + m["span"]]
        cmp_ = []
        covered_by = None
        for m in cand:
            r = code_compare(m, ls)
            r.update(module=m["name"], has_function=c["pc"] in m["funcs"])
            cmp_.append(r)
            if r["exact"] and r["has_function"] and covered_by is None:
                covered_by = m["name"]
        rows.append({"capture": os.path.basename(c["file"]), "image": c["image"], "pc": hex(c["pc"]), "lr": hex(c["lr"]),
                     "sha1": c.get("sha1", ""), "covered_by": covered_by, "modules": cmp_})
    return rows


def s1_status(rows):
    unc = [r for r in rows if not r["covered_by"]]
    if not rows:
        return "warn", "no local-store captures to compare (run once with the capture switch, see the pending command)"
    if unc:
        by = {}
        for r in unc:
            by.setdefault(r["image"], []).append(r["pc"])
        return "warn", (f"{len(rows) - len(unc)}/{len(rows)} captured SPU entry points run lifted code; {len(unc)} run in the "
                        f"interpreter (no module with identical bytes + a function there): "
                        + "; ".join(f"img {k}: {', '.join(v)}" for k, v in sorted(by.items())))
    return "green", f"all {len(rows)} captured SPU entry points have a module whose bytes equal the capture word for word"


def uncovered_reason(row):
    if not row["modules"]:
        return "no lifted module for this SPU image at this LS address (its code load is not in the capture's GET history)"
    best = max(row["modules"], key=lambda m: m["pct"])
    if not best["exact"]:
        return f"module {best['module']} was lifted from other bytes ({best['pct']}% equal, first diff {best['first_diff']}): another load of this slot"
    return f"module {best['module']} has the bytes but no lifted function at this pc"


def coverage_steps(g, exe, extra_dirs=(), caps=None):
    """S1 coverage, cumulative: the exe's own modules, then each extra lift folder added on top (side lifts not in any exe)."""
    cfg = game_cfg(g)
    caps = caps if caps is not None else load_captures(cfg["captures"])
    names = exe_modules(exe) if exe else None
    mods = load_modules(cfg["project_spu"], set(names) if names is not None else None)
    steps = []
    for label, add in [("modules compiled into the exe", [])] + [(f"+ {d}", load_modules(d)) for d in extra_dirs if os.path.isdir(d)]:
        have = {m["name"] for m in mods}
        mods = mods + [m for m in add if m["name"] not in have]
        rows = codecheck(mods, caps)
        n = sum(1 for r in rows if r["covered_by"])
        steps.append({"step": label, "modules": len(mods), "covered": n, "total": len(rows),
                      "pct": round(100.0 * n / len(rows), 1) if rows else 0.0,
                      "uncovered": [{"capture": r["capture"], "why": uncovered_reason(r)} for r in rows if not r["covered_by"]]})
    return steps


# ------------------------------------------------------------------------------------------------ S2: replay
def toolchain(work_dir=""):
    for p in ([os.path.join(work_dir, "toolchain.json")] if work_dir else []):
        t = _rj(p)
        if t and t.get("clang_cl") and t.get("vcvars"):
            return t
    return None


def _src_hash(*paths):
    h = hashlib.sha1()
    for p in paths:
        if p and os.path.isfile(p):
            h.update(open(p, "rb").read())
    return h.hexdigest()[:10]


def build_harness(mod, tc, log=None):
    """compile spu_replay.exe for one module (or interpreter only when mod is None) into spureplay\\bld\\<name>_<hash>."""
    name = mod["name"] if mod else "interp_only"
    lc = mod["lifted_c"] if mod else ""
    out = os.path.join(BLD, f"{name}_{_src_hash(HARNESS, lc, os.path.join(RUNTIME_SPU, 'spu_interp.c'))}")
    exe = os.path.join(out, "spu_replay.exe")
    if os.path.isfile(exe):
        return exe, "cached"
    os.makedirs(out, exist_ok=True)
    tab = ["/* generated by hub_spureplay.py */", "#include \"spu_interp.h\"",
           "typedef struct { uint32_t a; spu_lifted_fn f; } replay_ent;"]
    objs = ""
    if mod:
        src = open(lc, encoding="utf-8", errors="replace").read().replace('#include "../../runtime/spu/spu_helpers.h"', '#include "spu_helpers.h"')
        with open(os.path.join(out, "lifted.c"), "w", encoding="utf-8") as f:
            f.write(src)
        shutil.copy2(os.path.join(os.path.dirname(lc), "spu_recomp.h"), os.path.join(out, "spu_recomp.h"))
        hsrc = open(os.path.join(out, "spu_recomp.h"), encoding="utf-8", errors="replace").read()
        hsrc = hsrc.replace('#include "../../runtime/spu/spu_context.h"', '#include "spu_context.h"')
        with open(os.path.join(out, "spu_recomp.h"), "w", encoding="utf-8") as f:
            f.write(hsrc)
        for a, fn in sorted(mod["funcs"].items()):
            tab.append(f"extern void {fn}(spu_context*);")
        tab.append("static const replay_ent replay_tab[] = {")
        tab += [f"  {{0x{a:05X}u, {fn}}}," for a, fn in sorted(mod["funcs"].items())]
        objs = f'"{os.path.join(out, "lifted.obj")}"'
    else:
        tab.append("static const replay_ent replay_tab[] = {")
    tab.append("  {0xFFFFFFFFu, 0}\n};")
    with open(os.path.join(out, "replay_table.inc"), "w", encoding="utf-8") as f:
        f.write("\n".join(tab) + "\n")
    cl = tc["clang_cl"]
    flags = f'/nologo /O1 /w /clang:-std=gnu11 /clang:-fwrapv -I"{out}" -I"{RUNTIME_SPU}" -I"{os.path.dirname(RUNTIME_SPU)}"'
    cmds = []
    if mod:
        cmds.append(f'"{cl}" {flags} /c "{os.path.join(out, "lifted.c")}" /Fo"{os.path.join(out, "lifted.obj")}"')
    cmds.append(f'"{cl}" {flags} /c "{HARNESS}" /Fo"{os.path.join(out, "main.obj")}"')
    cmds.append(f'"{cl}" /nologo "{os.path.join(out, "main.obj")}" {objs} /Fe"{exe}" /link /STACK:268435456')
    bat = os.path.join(out, "build.bat")
    with open(bat, "w", encoding="utf-8") as f:
        f.write("@echo off\r\ncall \"" + tc["vcvars"] + "\" >nul\r\n" + "\r\n".join(c + " || exit /b 1" for c in cmds) + "\r\n")
    r = subprocess.run(["cmd", "/c", bat], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    with open(os.path.join(out, "build.log"), "w", encoding="utf-8") as f:
        f.write(r.stdout + "\n" + r.stderr)
    if r.returncode != 0 or not os.path.isfile(exe):
        raise RuntimeError(f"harness build failed for {name}: see {os.path.join(out, 'build.log')}: " + (r.stdout + r.stderr)[-600:])
    return exe, "built"


def start_regs(cap):
    seen = []
    for _, lsa, _ in cap["gets"]:
        if lsa not in seen:
            seen.append(lsa)
    return {3 + i: v for i, v in enumerate(seen[:8])}


def run_one(exe, mode, cap, out, regs=None, flip=None, seed=1, cap_steps=50000000, timeout=120):
    a = [exe, mode, cap["file"], f"{cap['pc']:X}", f"{cap['lr']:X}", out, "--seed", str(seed), "--cap", str(cap_steps)]
    if cap.get("regs"):
        rf = out + ".regs"
        with open(rf, "wb") as f:
            f.write(cap["regs"])
        a += ["--regs-file", rf]
    for r, v in sorted((regs if regs is not None else ({} if cap.get("regs") else start_regs(cap))).items()):
        a += ["--reg", f"{r}={v:X}"]
    if flip is not None:
        a += ["--flip-ls", f"{flip:X}"]
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return {"ok": False, "why": f"timeout {timeout}s ({mode})"}
    if p.returncode != 0 or not os.path.isfile(out):
        return {"ok": False, "why": f"{mode} exit {p.returncode}: {(p.stdout + p.stderr)[-300:]}"}
    return dict(read_state(out), ok=True, log=(p.stdout + p.stderr)[-4000:])


def read_state(path):
    d = open(path, "rb").read()
    magic, ver, end, pc, status, stop, rd, wr, cnt, unres, hand, hsteps, hops, steps, ch = struct.unpack_from("<4s11I3Q", d, 0)
    off = struct.calcsize("<4s11I3Q")
    if magic != b"SRPL":
        raise ValueError(f"{path}: not a replay state")
    regs = d[off:off + 2048]
    ls = d[off + 2048:off + 2048 + 0x40000]
    return {"end": end, "end_text": END.get(end, str(end)), "pc": pc, "stop_code": stop, "rd": rd, "wr": wr, "rchcnt": cnt,
            "unresolved_pc": unres, "hops": hops, "steps": steps, "chash": ch, "regs": regs, "ls": ls,
            "handoffs": hand, "handoff_steps": hsteps}


def compare_states(a, b, ls_in):
    """word-for-word compare of two end states; 'touched' = words at least one run changed from the input."""
    rw = sum(1 for i in range(0, 2048, 4) if a["regs"][i:i + 4] == b["regs"][i:i + 4])
    la, lb = a["ls"], b["ls"]
    leq = touched = teq = 0
    diffs = []
    if la == lb:
        leq = 65536
        touched = sum(1 for i in range(0, 0x40000, 4) if la[i:i + 4] != ls_in[i:i + 4])
        teq = touched
    else:
        for i in range(0, 0x40000, 4):
            x, y, z = la[i:i + 4], lb[i:i + 4], ls_in[i:i + 4]
            same = x == y
            leq += same
            if x != z or y != z:
                touched += 1
                teq += same
            if not same and len(diffs) < 8:
                diffs.append({"ls": hex(i), "a": x.hex(), "b": y.hex(), "input": z.hex()})
    regdiff = [r for r in range(128) if a["regs"][16 * r:16 * r + 16] != b["regs"][16 * r:16 * r + 16]]
    total = 512 + 65536
    same_end = a["end"] == b["end"] and a["pc"] == b["pc"]
    match = rw == 512 and leq == 65536 and a["chash"] == b["chash"] and same_end
    return {"match": match, "pct_all": round(100.0 * (rw + leq) / total, 4), "reg_words_equal": rw, "reg_words": 512,
            "ls_words_equal": leq, "ls_words": 65536, "touched_words": touched, "touched_equal": teq,
            "pct_touched": round(100.0 * teq / touched, 2) if touched else None, "regs_differ": regdiff[:16],
            "channel_hash_equal": a["chash"] == b["chash"], "same_end": same_end, "first_ls_diffs": diffs}


def halt_pc_agrees(a, b):
    """Both runs ended in a HALT with identical state, but the lifted code only keeps ctx->pc at its function entry.
    The lifted C prints '[spu] HALT-ASSERT <op> pc=0x...' with the exact guest pc: when that pc equals the interpreter's halt
    pc, the two runs halted at the same instruction. Any other pc (or no message) is NOT accepted."""
    if not (a["end"] == b["end"] == 3) or a["pc"] == b["pc"]:
        return False
    m = re.findall(r"HALT-ASSERT \w+ pc=0x([0-9A-Fa-f]+)", b.get("log") or "")
    return bool(m) and int(m[-1], 16) == a["pc"]


def no_end_point(cap, a):
    """The replay ends where the call returns (lr). A capture whose lr equals its start pc was entered by a jump/return,
    not a call: the interpreter 'returns' after 0 instructions, so any compare against it is not evidence."""
    if (cap["lr"] & 0x3FFFC) == (cap["pc"] & 0x3FFFC) and a.get("steps", 1) == 0:
        return (f"captured lr {hex(cap['lr'])} equals the start pc, so the interpreter stopped after 0 instructions: this entry "
                "was reached by a jump/return, the replay has no end point (needs the register capture and a stop rule other "
                "than lr); the compare is not evidence either way")
    return ""


def replay(mod, cap, tc, regs_b=None, flip_b=None, keep_dir=None, log=None):
    """interpreter (A) vs lifted module (B) from one capture. regs_b / flip_b inject a fault into B only (negative controls)."""
    exe, how = build_harness(mod, tc, log)
    d = keep_dir or tempfile.mkdtemp(prefix="spureplay_")
    os.makedirs(d, exist_ok=True)
    tag = f"{os.path.splitext(os.path.basename(cap['file']))[0]}"
    a = run_one(exe, "interp", cap, os.path.join(d, tag + "_interp.bin"))
    b = run_one(exe, "lifted", cap, os.path.join(d, tag + "_lifted.bin"),
                regs=None if regs_b is None else regs_b, flip=flip_b)
    res = {"module": mod["name"], "capture": os.path.basename(cap["file"]), "pc": hex(cap["pc"]), "lr": hex(cap["lr"]),
           "harness": how, "start_regs": {f"r{k}": hex(v) for k, v in start_regs(cap).items()}}
    if not a.get("ok") or not b.get("ok"):
        res.update(verdict="error", why=a.get("why") or b.get("why"))
        return res
    for k, s in (("interp", a), ("lifted", b)):
        res[k] = {x: s[x] for x in ("end_text", "pc", "steps", "hops", "rd", "wr", "rchcnt", "unresolved_pc", "handoffs", "handoff_steps")}
        res[k]["pc"] = hex(s["pc"]); res[k]["unresolved_pc"] = hex(s["unresolved_pc"])
    if halt_pc_agrees(a, b):
        res["end_pc_note"] = (f"both halted at {hex(a['pc'])}: the lifted code reports its function entry {hex(b['pc'])} in ctx->pc, "
                              f"its own HALT-ASSERT message names {hex(a['pc'])}")
        b = dict(b, pc=a["pc"])
    c = compare_states(a, b, _ls(cap))
    res.update(c)
    res["registers"] = "recorded at capture" if cap.get("regs") else "stand-ins (capture has no registers)"
    hit = []
    for side, s in (("interp", a), ("lifted", b)):
        for lsa, code in mod["segs"]:
            if s["ls"][lsa:lsa + len(code)] != code:
                j = next(i for i in range(0, len(code), 4) if s["ls"][lsa + i:lsa + i + 4] != code[i:i + 4])
                hit.append(f"{side} wrote into the module's own code at LS {hex(lsa + j)}")
                break
    if hit:
        res.update(verdict="invalid input", why="; ".join(hit) + " -> the start registers do not describe a real call "
                   "(" + res["registers"] + "); the compare is not evidence either way")
        return res
    ne = no_end_point(cap, a)
    if ne:
        res.update(verdict="invalid input", why=ne)
        return res
    if a["end"] in (4, 5, 6) or b["end"] in (4, 5, 6):
        res["verdict"] = "incomplete"
        res["why"] = f"interp: {a['end_text']}, lifted: {b['end_text']} -- the run left what the replay can follow"
    else:
        res["verdict"] = "match" if c["match"] else "differ"
    return res


# ------------------------------------------------------------------------------------------------ game wiring
def game_cfg(g):
    c = dict(g.get("spu_replay") or {})
    w = g.get("work_dir", "")
    c.setdefault("project_spu", os.path.join(w, "project", "spu"))
    c.setdefault("captures", os.path.join(w, "spu_unlifted"))
    return c


def board_checks(g, exe, tc=None, do_replay=True, mods=None, caps=None, C=None, use_cache=True):
    """S1 + S2 rows for hub_preflight. C = hub_preflight.C."""
    cfg = game_cfg(g)
    if mods is None:
        names = exe_modules(exe) if exe else None
        mods = load_modules(cfg["project_spu"], set(names) if names is not None else None)
    if caps is None:
        caps = load_captures(cfg["captures"])
    rows = codecheck(mods, caps)
    st, why = s1_status(rows)
    out = [C("S1", "SPU", st, "Lifted SPU code = code captured at run time", f"{len(mods)} run-time module(s) in the exe; " + why,
             [cfg["project_spu"], cfg["captures"]])]
    if not do_replay:
        return out, rows, []
    tc = tc or toolchain(g.get("work_dir", ""))
    covered = [r for r in rows if r["covered_by"]]
    if not covered:
        out.append(C("S2", "SPU", "warn", "Interpreter vs lifted replay (captured inputs)", "no covered capture to replay"))
        return out, rows, []
    if not tc:
        out.append(C("S2", "SPU", "warn", "Interpreter vs lifted replay (captured inputs)", "no toolchain.json (clang-cl) in the game folder"))
        return out, rows, []
    reps = []
    byname = {m["name"]: m for m in mods}
    capby = {os.path.basename(c["file"]): c for c in caps}
    cache = _rj(CACHE, {}) if use_cache else {}
    for r in covered:
        m = byname[r["covered_by"]]
        key = f"{VER}|{m['name']}|{_src_hash(HARNESS, m['lifted_c'])}|{r['sha1']}"
        if key in cache:
            reps.append(dict(cache[key], cached=True)); continue
        try:
            rep = replay(m, capby[r["capture"]], tc)
        except Exception as e:
            rep = {"module": r["covered_by"], "capture": r["capture"], "verdict": "error", "why": str(e)[-300:]}
        rep.pop("first_ls_diffs", None) if rep.get("verdict") == "match" else None
        reps.append(rep)
        if use_cache and rep["verdict"] != "error":
            cache[key] = rep
    if use_cache:
        try:
            os.makedirs(os.path.dirname(CACHE), exist_ok=True)
            with open(CACHE + ".tmp", "w", encoding="utf-8") as f:
                json.dump(cache, f, indent=1, default=str)
            os.replace(CACHE + ".tmp", CACHE)
        except OSError:
            pass
    # Same input on both paths: any difference is a real disagreement, whatever the registers were -- except when the
    # run overwrote its own code (the interpreter sees new code, the lifted C cannot) or left the module ("invalid input"/
    # "incomplete"), which only warn.
    bad = [x for x in reps if x["verdict"] == "differ"]
    err = [x for x in reps if x["verdict"] in ("error", "invalid input", "incomplete")]
    n = {k: sum(1 for x in reps if x["verdict"] == k) for k in ("match", "differ", "invalid input", "incomplete", "error")}
    txt = (f"{len(reps)} covered capture(s) replayed: " + ", ".join(f"{v} {k}" for k, v in n.items() if v) + " | "
           + "; ".join(f"{x['capture']}: {x['verdict']}" + (f" ({x.get('pct_all')}% of all words, {x.get('pct_touched')}% of touched)"
                                                           if 'pct_all' in x and x['verdict'] != 'match' else "") for x in reps))
    out.append(C("S2", "SPU", "red" if bad else ("warn" if err else "green"), "Interpreter vs lifted replay (captured inputs)", txt))
    return out, rows, reps


# ------------------------------------------------------------------------------------------------ negative controls
def negatives(g, tc=None, mods=None, caps=None):
    """every SPU check gets a deliberate fault and must catch it. Returns rows {id, fault, expect, got, caught}."""
    cfg = game_cfg(g)
    mods = mods if mods is not None else load_modules(cfg["project_spu"])
    caps = caps if caps is not None else load_captures(cfg["captures"])
    tc = tc or toolchain(g.get("work_dir", ""))
    rows = codecheck(mods, caps)
    out = []
    cov = next((r for r in rows if r["covered_by"]), None)
    byname = {m["name"]: m for m in mods}
    capby = {os.path.basename(c["file"]): c for c in caps}
    # SN1: one flipped byte in a module's lifted-from bytes -> that capture must no longer be covered
    if cov:
        m = dict(byname[cov["covered_by"]]); segs = list(m["segs"]); lsa, b = segs[0]
        segs[0] = (lsa, bytes([b[0] ^ 1]) + b[1:]); m["segs"] = segs
        r2 = codecheck([m if x["name"] == m["name"] else x for x in mods], [capby[cov["capture"]]])[0]
        out.append({"id": "SN1", "check": "S1", "fault": f"1 byte flipped at LS {hex(lsa)} in {m['name']}", "expect": "not covered",
                    "got": "covered" if r2["covered_by"] else "not covered", "caught": not r2["covered_by"]})
        # SN2: capture claimed for another SPU image -> no module may cover it
        c2 = dict(capby[cov["capture"]]); c2["image"] = c2["image"] + 1
        r3 = codecheck(mods, [c2])[0]
        out.append({"id": "SN2", "check": "S1", "fault": "capture labelled with a different SPU image id", "expect": "not covered",
                    "got": "covered" if r3["covered_by"] else "not covered", "caught": not r3["covered_by"]})
        # SN3: pc moved to a non-function address inside the module -> not covered
        c3 = dict(capby[cov["capture"]]); c3["pc"] = c3["pc"] + 4
        r4 = codecheck(mods, [c3])[0]
        out.append({"id": "SN3", "check": "S1", "fault": "captured pc +4 (not a lifted function entry)", "expect": "not covered",
                    "got": "covered" if r4["covered_by"] else "not covered", "caught": not r4["covered_by"]})
    else:
        out.append({"id": "SN1", "check": "S1", "fault": "-", "expect": "not covered", "got": "no covered capture to mutate", "caught": False})
    # S1 status rule: a list with an uncovered capture must not be green
    st, _ = s1_status([{"covered_by": None, "image": 1, "pc": "0x0"}])
    out.append({"id": "SN4", "check": "S1", "fault": "one uncovered capture", "expect": "warn", "got": st, "caught": st == "warn"})
    if not tc or not cov:
        out.append({"id": "RN*", "check": "S2", "fault": "-", "expect": "differ", "got": "no toolchain or no covered capture", "caught": False})
        return out
    # subject = first covered capture whose clean replay matches (a positive control is needed before a fault means anything)
    subject, base = None, None
    for r in [x for x in rows if x["covered_by"]]:
        rep = replay(byname[r["covered_by"]], capby[r["capture"]], tc)
        if rep["verdict"] == "match":
            subject, base = r, rep
            break
    m, c = byname[cov["covered_by"]], capby[cov["capture"]]
    if subject:
        m, c = byname[subject["covered_by"]], capby[subject["capture"]]
    d = tempfile.mkdtemp(prefix="spureplay_n_")
    exe, _ = build_harness(m, tc)
    a = run_one(exe, "interp", c, os.path.join(d, "a.bin"))
    if a.get("ok"):
        b = dict(a); ls = bytearray(a["ls"]); ls[0x100] ^= 0x80; b["ls"] = bytes(ls)
        cc = compare_states(a, b, _ls(c))
        out.append({"id": "RN1", "check": "S2", "fault": "end state with 1 LS word flipped", "expect": "differ",
                    "got": "match" if cc["match"] else f"differ ({cc['ls_words_equal']}/65536 LS words equal)", "caught": not cc["match"]})
        b2 = dict(a); rg = bytearray(a["regs"]); rg[16 * 3] ^= 1; b2["regs"] = bytes(rg)
        cc2 = compare_states(a, b2, _ls(c))
        out.append({"id": "RN2", "check": "S2", "fault": "end state with 1 register word flipped", "expect": "differ",
                    "got": "match" if cc2["match"] else "differ", "caught": not cc2["match"]})
        b3 = dict(a); b3["chash"] = a["chash"] ^ 1
        cc3 = compare_states(a, b3, _ls(c))
        out.append({"id": "RN3", "check": "S2", "fault": "different channel traffic (hash)", "expect": "differ",
                    "got": "match" if cc3["match"] else "differ", "caught": not cc3["match"]})
    if not subject:
        out.append({"id": "RN0", "check": "S2", "fault": "none (positive control)", "expect": "match",
                    "got": "no covered capture replays to a clean match", "caught": False})
        return out
    out.append({"id": "RN0", "check": "S2", "fault": f"none (positive control: {c['file'].split(os.sep)[-1]} same input both sides)",
                "expect": "match", "got": base["verdict"], "caught": True})
    # RN4: lifted side starts with a different r3 (+0x10)
    regs = start_regs(c) if not c.get("regs") else {}
    regs[3] = (regs.get(3, 0) + 0x10) & 0x3FFFF
    r4 = replay(m, c, tc, regs_b=regs)
    out.append({"id": "RN4", "check": "S2", "fault": "lifted side starts with r3 + 0x10", "expect": "differ",
                "got": r4["verdict"], "caught": r4["verdict"] in ("differ", "invalid input")})
    # RN5: every input word the clean run READ or WROTE is a candidate; flip the first touched data word for the lifted side
    st_a = run_one(exe, "interp", c, os.path.join(d, "a2.bin"))
    cand = [i for i in range(0, 0x40000, 4) if st_a.get("ok") and st_a["ls"][i:i + 4] != _ls(c)[i:i + 4]
            and not any(l <= i < l + len(cd) for l, cd in m["segs"])]
    if cand:
        r5 = replay(m, c, tc, flip_b=cand[0])
        out.append({"id": "RN5", "check": "S2", "fault": f"input LS word {hex(cand[0])} (a word the run writes) flipped for the lifted side",
                    "expect": "differ", "got": r5["verdict"], "caught": r5["verdict"] in ("differ", "invalid input")})
    # RN6: a known-bad module: same capture replayed with every lifted function of ANOTHER module of the same image (wrong code)
    other = next((x for x in mods if x["image"] == m["image"] and x["name"] != m["name"] and c["pc"] in x["funcs"]), None)
    if other:
        r6 = replay(other, c, tc)
        out.append({"id": "RN6", "check": "S2", "fault": f"wrong lift {other['name']} for this capture", "expect": "differ",
                    "got": r6["verdict"], "caught": r6["verdict"] in ("differ", "invalid input", "incomplete")})
    return out


def _print(o, js):
    if js:
        print(json.dumps(o, indent=1, default=str))
    else:
        print(json.dumps(o, indent=1, default=str)[:20000])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["codecheck", "replay", "negatives", "check", "freeze"])
    ap.add_argument("--game", default="BLJM60313"); ap.add_argument("--module", default=""); ap.add_argument("--capture", default="")
    ap.add_argument("--spu-dir", default=""); ap.add_argument("--captures", default=""); ap.add_argument("--all-modules", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    import hub_preflight as P
    g = P.get_game(a.game)
    if a.spu_dir or a.captures:
        g = dict(g); g["spu_replay"] = dict(game_cfg(g), **({"project_spu": a.spu_dir} if a.spu_dir else {}),
                                              **({"captures": a.captures} if a.captures else {}))
    cfg = game_cfg(g)
    exe = P.parse_bat(P.base_bat(g))["exe"]
    if a.cmd == "freeze":
        # copy the live capture folder (a running game may rewrite it) to spureplay\captures_<stamp> -- copy only, nothing removed
        import time
        dst = os.path.join(HERE, "spureplay", "captures_" + time.strftime("%Y%m%d_%H%M"))
        os.makedirs(dst, exist_ok=True)
        n = 0
        for f in sorted(os.listdir(cfg["captures"])):
            if f.startswith("ls_img") and not os.path.exists(os.path.join(dst, f)):
                shutil.copy2(os.path.join(cfg["captures"], f), dst); n += 1
        _print({"frozen": dst, "files": n}, True)
        return 0
    if a.cmd == "codecheck":
        names = None if a.all_modules else exe_modules(exe)
        mods = load_modules(cfg["project_spu"], set(names) if names is not None else None)
        rows = codecheck(mods, load_captures(cfg["captures"]))
        st, why = s1_status(rows)
        _print({"ver": VER, "modules": [m["name"] for m in mods], "status": st, "reason": why, "rows": rows}, a.json)
        return 0
    if a.cmd == "replay":
        md = a.module.rstrip("\\/")
        mods = load_modules(os.path.dirname(md), {os.path.basename(md)})
        if not mods:
            raise SystemExit(f"no run-time module at {md}")
        cap = next((c for c in load_captures(os.path.dirname(a.capture)) if os.path.normcase(c["file"]) == os.path.normcase(a.capture)), None)
        if not cap:
            raise SystemExit(f"not a capture: {a.capture}")
        r = replay(mods[0], cap, toolchain(g.get("work_dir", "")))
        r["code_compare"] = code_compare(mods[0], _ls(cap))
        _print(r, a.json)
        return 0 if r["verdict"].startswith("match") else 1
    if a.cmd == "negatives":
        rows = negatives(g)   # all modules of the folder (a wrong lift of the same image is one of the faults)
        _print({"ver": VER, "n": len(rows), "caught": sum(1 for r in rows if r["caught"]), "rows": rows}, a.json)
        return 0 if all(r["caught"] for r in rows) else 1
    if a.cmd == "check":
        mods = load_modules(cfg["project_spu"]) if a.all_modules else None
        cs, rows, reps = board_checks(g, exe, C=P.C, mods=mods)
        _print({"checks": cs, "replays": reps}, a.json)
        return 1 if any(c["status"] == "red" for c in cs) else 0


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    sys.exit(main())
