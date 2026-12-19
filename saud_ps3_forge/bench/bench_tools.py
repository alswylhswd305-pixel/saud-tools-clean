#!/usr/bin/env python3
# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Clean-room synthetic benchmark generator and runner for lift-check, audit-lifted and export-functions.

Every input byte is invented here (a made-up big-endian PPC64 ELF64 with section headers, .opd, .symtab and .rodata,
made-up lifted C snippets, made-up lifted C sources and a made-up funcmap). Nothing comes from a game, firmware or SDK.

  python bench/bench_tools.py generate --dir bench_data --functions 2000
  python bench/bench_tools.py run --dir bench_data --label before --runs 3
  python bench/bench_tools.py compare --dir bench_data --before before --after after

"run" executes each tool in a fresh subprocess (python -m forge <tool> ...), records wall-clock seconds per run,
the median, and SHA-256 checksums of every output file (plus the summary counts the tool prints).
"""
import argparse, hashlib, json, os, random, shutil, statistics, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
FORGE_ROOT = os.path.dirname(HERE)


# ------------------------------------------------------------------ PPC64 word encoders (public PowerPC ISA)
def stdu(rs, d, ra): return (62 << 26) | (rs << 21) | (ra << 16) | (d & 0xFFFC) | 1
def std(rs, d, ra): return (62 << 26) | (rs << 21) | (ra << 16) | (d & 0xFFFC)
def addi(rt, ra, v): return (14 << 26) | (rt << 21) | (ra << 16) | (v & 0xFFFF)
def mflr(rt): return (31 << 26) | (rt << 21) | (8 << 16) | (339 << 1)
def mtlr(rs): return (31 << 26) | (rs << 21) | (8 << 16) | (467 << 1)
BLR = 0x4E800020
NOP = 0x60000000


def bl(frm, to): return (18 << 26) | ((to - frm) & 0x03FFFFFC) | 1


# ------------------------------------------------------------------ ELF64 big-endian builder with section headers
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 1, 2, 3
SHF_WRITE, SHF_ALLOC, SHF_EXEC = 1, 2, 4


def build_elf64(sections, segments, entry, machine=21):
    """sections: list of dict(name, type, flags, addr, data, link, info, entsize, addralign)
    segments: list of (vaddr, file_bytes_builder_key list of section names, flags)
    Layout: ELF header, program headers, section contents, section header string table, section headers."""
    ehsize, phentsize, shentsize = 64, 56, 64
    phoff = ehsize
    off = phoff + phentsize * len(segments)
    blobs = []
    placed = {}
    for s in sections:
        align = s.get("addralign", 8)
        off = (off + align - 1) & ~(align - 1)
        placed[s["name"]] = off
        blobs.append((off, s["data"]))
        off += len(s["data"])
    names = [""] + [s["name"] for s in sections] + [".shstrtab"]
    shstr, name_off = b"", {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"
    off = (off + 7) & ~7
    shstr_off = off
    blobs.append((off, shstr))
    off += len(shstr)
    off = (off + 7) & ~7
    shoff = off
    idx = {n: i + 1 for i, n in enumerate([s["name"] for s in sections])}
    shdrs = [b"\0" * shentsize]
    for s in sections:
        link = s.get("link", 0)
        if isinstance(link, str):
            link = idx[link]
        shdrs.append(struct.pack(">IIQQQQIIQQ", name_off[s["name"]], s.get("type", SHT_PROGBITS), s.get("flags", 0),
                                 s.get("addr", 0), placed[s["name"]], len(s["data"]), link, s.get("info", 0),
                                 s.get("addralign", 8), s.get("entsize", 0)))
    shdrs.append(struct.pack(">IIQQQQIIQQ", name_off[".shstrtab"], SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))
    phdrs = b""
    for vaddr, secnames, flags in segments:
        first = secnames[0]
        start = placed[first]
        end = max(placed[n] + len(next(s for s in sections if s["name"] == n)["data"]) for n in secnames)
        # segments must be contiguous in file order for this builder
        phdrs += struct.pack(">IIQQQQQQ", 1, flags, start, vaddr, vaddr, end - start, end - start, 0x10000)
    ehdr = b"\x7fELF" + bytes([2, 2, 1, 0x66]) + b"\0" * 8
    ehdr += struct.pack(">HHIQQQIHHHHHH", 2, machine, 1, entry, phoff, shoff, 0, ehsize, phentsize, len(segments),
                        shentsize, len(shdrs), len(shdrs) - 1)
    out = bytearray(ehdr + phdrs)
    for o, b in blobs:
        out += b"\0" * (o - len(out))
        out += b
    out += b"\0" * (shoff - len(out))
    out += b"".join(shdrs)
    return bytes(out)


def make_elf(nfuncs, seed=440):
    rng = random.Random(seed)
    text_va, data_va = 0x00010000, 0x00100000
    words, starts, sizes = [], [], []
    for i in range(nfuncs):
        starts.append(text_va + 4 * len(words))
        body = [mflr(0), std(0, 16, 1), stdu(1, -0x80, 1)]
        for _ in range(rng.randint(3, 12)):
            body.append(addi(3, 3, rng.randint(-100, 100)))
        body += [addi(1, 1, 0x80), NOP, BLR]          # placeholder for ld r0 ; mtlr (filled below)
        body[-3] = std(0, 16, 1) ^ 0  # keep std (store) is fine as filler word
        words += body
        sizes.append(len(body))
    # calls: each function calls 1-2 other functions
    for i in range(nfuncs):
        pc = starts[i] + 4 * 4
        for t in rng.sample(range(nfuncs), 2):
            if t != i:
                words[(pc - text_va) // 4] = bl(pc, starts[t])
            pc += 4
    text = b"".join(struct.pack(">I", w) for w in words)
    # .rodata: a jump table of absolute code addresses (case labels inside functions)
    rodata_va = data_va
    jt = []
    for i in range(0, min(nfuncs, 200), 4):
        base = starts[i]
        jt += [base + 4 * k for k in (4, 5, 6)]
    rodata = b"".join(struct.pack(">I", x) for x in jt) + b"\0" * 16
    opd_va = (rodata_va + len(rodata) + 7) & ~7
    toc = 0x00120000
    opd = b"".join(struct.pack(">II", s, toc) for s in starts[::2])          # compact 8-byte PS3 descriptors for even functions
    # .symtab: function symbols for every 3rd function (st_value = code address), plus one OPD-pointing symbol
    strtab = b"\0"
    syms = [b"\0" * 24]
    for i in range(0, nfuncs, 3):
        nm = ("synth_fn_%04d" % i).encode()
        syms.append(struct.pack(">IBBHQQ", len(strtab), (1 << 4) | 2, 0, 1, starts[i], 4 * sizes[i]))
        strtab += nm + b"\0"
    symtab = b"".join(syms)
    opd_end = opd_va + len(opd)
    secs = [
        {"name": ".text", "flags": SHF_ALLOC | SHF_EXEC, "addr": text_va, "data": text, "addralign": 16},
        {"name": ".rodata", "flags": SHF_ALLOC, "addr": rodata_va, "data": rodata, "addralign": 4},
        {"name": ".opd", "flags": SHF_ALLOC | SHF_WRITE, "addr": opd_va, "data": opd, "addralign": 8},
        {"name": ".symtab", "type": SHT_SYMTAB, "data": symtab, "link": ".strtab", "info": 1, "entsize": 24},
        {"name": ".strtab", "type": SHT_STRTAB, "data": strtab, "addralign": 1},
    ]
    segs = [(text_va, [".text"], 5), (rodata_va, [".rodata", ".opd"], 6)]
    return build_elf64(secs, segs, entry=opd_va), starts, sizes, {"opd_va": opd_va, "rodata_va": rodata_va, "toc": toc,
                                                                  "jt_targets": jt}


# ------------------------------------------------------------------ lifted C inputs
LIFT = {
    "addi": lambda: ((14 << 26) | (3 << 21) | (3 << 16) | 1, "ctx->gpr[3] = ctx->gpr[3] + (int64_t)(int16_t)1;"),
    "ori": lambda: ((24 << 26) | (4 << 21) | (3 << 16) | 0x1234, "ctx->gpr[3] = ctx->gpr[4] | 0x1234;"),
    "add": lambda: ((31 << 26) | (3 << 21) | (4 << 16) | (5 << 11) | (266 << 1), "ctx->gpr[3] = ctx->gpr[4] + ctx->gpr[5];"),
    "subf": lambda: ((31 << 26) | (3 << 21) | (4 << 16) | (5 << 11) | (40 << 1), "ctx->gpr[3] = ctx->gpr[5] - ctx->gpr[4];"),
    "xori": lambda: ((26 << 26) | (4 << 21) | (3 << 16) | 0xFFFF, "ctx->gpr[3] = ctx->gpr[4] ^ 0xFFFF;"),
}


def make_lift_snippets(n, seed=441):
    rng = random.Random(seed)
    keys = sorted(LIFT)
    out = []
    for k in range(n):
        name = keys[k % len(keys)]
        w, c = LIFT[name]()
        if k % 50 == 49:                                   # 2% intentionally wrong snippets (exercise mismatch path)
            c = c.replace("ctx->gpr[3] =", "ctx->gpr[3] = 1 +", 1)
        pc = 0x10000 + 4 * k
        out.append("/* @insn 0x%08X @pc 0x%08X */ %s" % (w, pc, c))
    return "\n".join(out) + "\n"


def make_audit_sources(d, nfuncs, seed=442):
    rng = random.Random(seed)
    os.makedirs(d, exist_ok=True)
    per_file = 50
    nfiles = max(1, nfuncs // per_file)
    handlers = []
    for f in range(nfiles):
        L = ['#include <stdint.h>', 'typedef uint32_t u32; typedef uint64_t u64; typedef uint8_t u8;',
             'extern u8* vm_base;', 'extern void ps3_hle_call(u32 nid, void* ctx);', '']
        if f == 0:
            for h in range(40):
                nid = 0x10000000 + h
                handlers.append("0x%08X" % nid)
                L.append("void ps3_hle_register(u32 nid, void* fn); /* registered below */")
                L.append("static const struct { u32 nid; void* fn; } tab_%d[] = { {0x%08Xu, cellSynthHandler%d} };" % (h, nid, h))
            L.append("/* export NID 0x20000001 (cellSynthOwn) */")
        for j in range(per_file):
            k = f * per_file + j
            L += ["void func_%08X(ppu_context* ctx) {" % (0x10000 + 16 * k),
                  "    u32 ea = (u32)ctx->gpr[3] + 0x10;",
                  "    ctx->gpr[4] = *(u32*)(vm_base + ea);",
                  "    *(u32*)(vm_base + ea + 4) = bswap32((u32)ctx->gpr[4]);",
                  "    // comment with (u32*)ctx->gpr[5] that must be ignored",
                  '    const char* s = "memcpy(vm_base + ea, p, 4)";']
            if k % 7 == 0:
                L.append("    u8* p = (u8*)ctx->gpr[3];  /* guest pointer as host */")
            if k % 11 == 0:
                L.append("    u32 v = *(u32*)(vm_base + ea + 8);  /* missing swap */")
            if k % 13 == 0:
                L.append("    ps3_hle_call(0x%08X, ctx);" % (0x10000000 + (k % 40)))
            if k % 17 == 0:
                L.append("    ps3_hle_call(0x%08X, ctx);  /* unregistered */" % (0x30000000 + k))
            if k % 19 == 0:
                L.append("    ps3_hle_call(0x20000001, ctx);  /* own export */")
            if k % 23 == 0:
                L.append("    u32 addr = ea; u8* q = (u8*)(uintptr_t)addr;")
            L += ["}", ""]
        if f % 5 == 0:
            L += ["int cellSynthEntry%d(u32 a) {" % f, "    u32 local[4];", "    return cellSynthOther%d(&local[0]);" % f, "}",
                  "int cellSynthOther%d(u32* p) { return (int)p[0]; }" % f, ""]
        with open(os.path.join(d, "ppu_recomp_%03d.cpp" % f), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(L) + "\n")
    with open(os.path.join(d, "..", "hle_handlers.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(handlers) + "\n")
    return nfiles


def make_funcmap(starts, sizes, seed=443):
    rng = random.Random(seed)
    rows = []
    for i, (a, n) in enumerate(zip(starts, sizes)):
        e = a + 4 * n
        r = rng.random()
        st = "green" if r < 0.9 else ("yellow" if r < 0.95 else ("not_code" if r < 0.97 else "guarded"))
        row = {"addr": "0x%08X" % a, "end": "0x%08X" % e, "size": 4 * n, "state": st,
               "why": "" if st == "green" else "synthetic %s row" % st, "name": ("synth_fn_%04d" % i) if i % 3 == 0 else "",
               "job": "", "rule": "SYNTH_PROOF" if st == "green" and i % 20 else "", "evidence": ["synthetic"] if st == "green" and i % 20 else [],
               "hint": "", "file": "", "line": 0, "strings": [], "checks": []}
        if i % 101 == 100 and i + 1 < len(starts):
            row["end"] = "0x%08X" % (starts[i + 1] + 4)      # deliberate overlap for green rows
        rows.append(row)
    counts = {}
    for r in rows:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    return {"summary": {"rows": len(rows), "states": counts, "synthetic": True}, "rows": rows}


def generate(d, nfuncs):
    os.makedirs(d, exist_ok=True)
    elf, starts, sizes, meta = make_elf(nfuncs)
    with open(os.path.join(d, "synth_ppc64.elf"), "wb") as f:
        f.write(elf)
    with open(os.path.join(d, "lifted_snippets.c"), "w", encoding="utf-8", newline="\n") as f:
        f.write(make_lift_snippets(nfuncs))
    nf = make_audit_sources(os.path.join(d, "lifted_src"), nfuncs)
    with open(os.path.join(d, "funcmap_synth.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(make_funcmap(starts, sizes), f, indent=1)
        f.write("\n")
    info = {"functions": nfuncs, "elf_bytes": len(elf), "audit_files": nf, "meta": {k: v for k, v in meta.items() if k != "jt_targets"},
            "starts": len(starts)}
    with open(os.path.join(d, "generator_info.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=1)
    print(json.dumps(info, indent=1))


# ------------------------------------------------------------------ running
def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def out_checksums(d):
    """SHA-256 of every output file. The output folder path itself (which differs per run by design) is replaced by
    <OUT> before hashing, so only real content differences show up."""
    res = {}
    variants = {os.path.abspath(d), os.path.abspath(d).replace(os.sep, "/"), os.path.abspath(d).replace("/", "\\")}
    for dp, dn, fs in os.walk(d):
        dn.sort()
        for fn in sorted(fs):
            p = os.path.join(dp, fn)
            with open(p, "rb") as f:
                b = f.read()
            for v in sorted(variants, key=len, reverse=True):
                b = b.replace(v.encode("utf-8"), b"<OUT>")
            res[os.path.relpath(p, d).replace(os.sep, "/")] = hashlib.sha256(b).hexdigest()
    return res


def tool_cmds(d, outroot, backend):
    return {
        "lift-check": ["lift-check", os.path.join(d, "lifted_snippets.c"), "--backend", backend, "--trials", "64"],
        "audit-lifted": ["audit-lifted", os.path.join(d, "lifted_src"), "--hle-handlers", os.path.join(d, "hle_handlers.txt")],
        "export-functions": ["export-functions", "--funcmap", os.path.join(d, "funcmap_synth.json")],
    }


def run_bench(d, label, runs, backend, forge_root):
    d = os.path.abspath(d)
    res = {"label": label, "runs": runs, "backend": backend, "python": sys.version.split()[0], "tools": {}}
    for tool, cmd in tool_cmds(d, None, backend).items():
        times, checks, summary = [], None, None
        for k in range(runs):
            out = os.path.join(d, "bench_out", label, "%s_%d" % (tool, k))
            if os.path.exists(out):
                shutil.rmtree(out)          # only this benchmark's own previous output folder
            t0 = time.perf_counter()
            p = subprocess.run([sys.executable, "-m", "forge"] + cmd + ["--out", out], cwd=forge_root,
                               capture_output=True, text=True)
            dt = time.perf_counter() - t0
            if p.returncode != 0:
                raise SystemExit("%s failed rc=%d\n%s\n%s" % (tool, p.returncode, p.stdout[-2000:], p.stderr[-2000:]))
            times.append(dt)
            c = out_checksums(out)
            if checks is None:
                checks = c
            elif checks != c:
                raise SystemExit("%s: outputs differ between runs" % tool)
            summary = json.loads(p.stdout)
        res["tools"][tool] = {"times_s": [round(t, 4) for t in times], "median_s": round(statistics.median(times), 4),
                              "median_ms": round(statistics.median(times) * 1000, 1), "summary": summary, "outputs_sha256": checks}
        print("%-17s median %8.1f ms  runs %s" % (tool, statistics.median(times) * 1000, ["%.3f" % t for t in times]))
    path = os.path.join(d, "bench_%s.json" % label)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print("wrote " + path)


def compare(d, before, after):
    b = json.load(open(os.path.join(d, "bench_%s.json" % before), encoding="utf-8"))
    a = json.load(open(os.path.join(d, "bench_%s.json" % after), encoding="utf-8"))
    rows = []
    for tool in b["tools"]:
        bt, at = b["tools"][tool]["median_s"], a["tools"][tool]["median_s"]
        same = b["tools"][tool]["outputs_sha256"] == a["tools"][tool]["outputs_sha256"]
        rows.append({"tool": tool, "before_ms": round(bt * 1000, 1), "after_ms": round(at * 1000, 1),
                     "speedup_x": round(bt / at, 2) if at else None, "output_parity": same,
                     "summary_before": b["tools"][tool]["summary"], "summary_after": a["tools"][tool]["summary"]})
        print("%-17s before %8.1f ms  after %8.1f ms  speedup %5.2fx  parity %s" % (tool, bt * 1000, at * 1000, bt / at, same))
    with open(os.path.join(d, "bench_compare_%s_%s.json" % (before, after)), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    g = sp.add_parser("generate"); g.add_argument("--dir", required=True); g.add_argument("--functions", type=int, default=2000)
    r = sp.add_parser("run"); r.add_argument("--dir", required=True); r.add_argument("--label", required=True)
    r.add_argument("--runs", type=int, default=3); r.add_argument("--backend", default="eval", choices=("eval", "cc", "auto"))
    r.add_argument("--forge-root", default=FORGE_ROOT)
    c = sp.add_parser("compare"); c.add_argument("--dir", required=True); c.add_argument("--before", default="before")
    c.add_argument("--after", default="after")
    a = ap.parse_args()
    if a.cmd == "generate":
        generate(a.dir, a.functions)
    elif a.cmd == "run":
        run_bench(a.dir, a.label, a.runs, a.backend, a.forge_root)
    else:
        compare(a.dir, a.before, a.after)


if __name__ == "__main__":
    main()
