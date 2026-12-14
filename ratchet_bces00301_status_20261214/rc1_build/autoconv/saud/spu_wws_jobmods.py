"""saud.spu_wws_jobmods -- lift the WWS SPU job modules a title embeds in its PPU engine ELF, with the job entries
that SAUD_SPU_DUMP_DIR captures saw at run time as extra lift seeds, one seed list per module.

Why (inFamous NPUA80480, 2026-12-03, T-113): the SPURS policy module (Wws job manager, image 803694320) streams job
modules from fixed EBOOT addresses into the job code buffer at LS 0x4000 and the SPU interpreter ran every job body
(SAUD Profile: entry 0x07008 alone 153.9 s of SPU exec in 118 s). ps3recomp tools/lift_jobmods.py --engine-elf lifts
those modules and registers each source EA as a verified streamed region, but it bounds each module's code at the
highest instruction reachable by DIRECT branches, and its only seed knob (LBP_JOBMOD_EXTRA_FUNCS) is applied to every
module that spans the address. Code reached only through function pointers past that bound stayed unlifted
(inFamous: jobmod_c10a9bb1dba9 0x18048..0x18F98, jobmod_022a5a436a94 0x12478..0x133C8), and a global seed list would
seed data tails of other modules as code.

This driver reuses the ps3recomp functions unchanged (find_engine_modules, module_code_end, lift_module,
emit_register_verified) and only sets lift_jobmods.EXTRA_FUNCS per module, to the entries the runtime captures saw
while THAT module was resident (the capture sidecar lists the 16-byte header at LS 0x4000, which is the module
signature). Output is the same as lift_jobmods.py --engine-elf: <out>/<module>/spu_recomp.{c,h},
<out>/jobmods_manifest.json and the registration TU.

Usage: python -m saud.spu_wws_jobmods --engine-elf EBOOT.elf --captures <SAUD_SPU_DUMP_DIR> --out <dir>
       [--register FILE] [--symbol-prefix NAME] [--merge-chunks]
"""
import argparse, glob, hashlib, json, os, re, struct, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(os.path.dirname(WS), "ps3recomp", "tools")
CAP_RX = re.compile(r"^img (\d+) entry 0x([0-9A-Fa-f]+) ")
HEAD_RX = re.compile(r"^module lsa 0x04000 .* head ([0-9A-Fa-f]{32})")


def capture_dirs(cap):
    """One capture folder, several joined by ';', or a list of either -> list of folders (order kept, no repeats).
    T-114: a later capture run (for example one taken on the build that already runs the lifted modules, so it only
    sees what is still interpreted) adds its seeds to the earlier run's seeds instead of replacing them."""
    items = cap if isinstance(cap, (list, tuple)) else [cap]
    out = []
    for it in items:
        for d in str(it or "").split(";"):
            d = d.strip()
            if d and d not in out:
                out.append(d)
    return out


def capture_entries(cap_dir):
    """{module signature (lower-case 32 hex): set of LS entries} from SAUD_SPU_DUMP_DIR sidecars (*.txt) of one or
    more capture folders (see capture_dirs)."""
    out = {}
    paths = []
    for d in capture_dirs(cap_dir):
        paths.extend(glob.glob(os.path.join(d, "*.txt")))
    for path in sorted(paths):
        entry, sig = None, None
        with open(path, encoding="ascii", errors="replace") as f:
            for line in f:
                m = CAP_RX.match(line)
                if m:
                    entry = int(m.group(2), 16)
                m = HEAD_RX.match(line)
                if m:
                    sig = m.group(1).lower()
        if entry is not None and sig:
            out.setdefault(sig, set()).add(entry)
    return out


def module_extra_seeds(raw, observed, base=0x4000):
    """observed entries that lie inside this module's initialised image, past its 0x30-byte header, word aligned"""
    return sorted(e for e in observed if base + 0x30 <= e < base + len(raw) and not e & 3)


def run(engine_elf, cap_dir, out, register_c=None, sym_prefix="port", merge_chunks=False, log=print):
    sys.path.insert(0, TOOLS)
    import lift_jobmods as lj
    found = lj.find_engine_modules(open(engine_elf, "rb").read())
    if not found:
        raise SystemExit(f"no job modules found in {engine_elf}")
    seen = capture_entries(cap_dir) if cap_dir else {}
    by_name = {}
    for ea, raw in found:
        entry_off = struct.unpack_from(">I", raw, 0x10)[0]
        name = f"jobmod_{hashlib.sha1(raw).hexdigest()[:12]}_e{entry_off:04X}"
        by_name.setdefault(name, (raw, []))[1].append(ea)
    os.makedirs(out, exist_ok=True)
    register_c = register_c or os.path.join(out, "jobmods_register.c")
    manifest, code = [], {}
    tmp_elf = os.path.join(out, "_tmp.elf")
    for name, (raw, eas) in sorted(by_name.items(), key=lambda kv: kv[1][1][0]):
        seeds = module_extra_seeds(raw, seen.get(raw[:16].hex(), set()))
        lj.EXTRA_FUNCS = []
        code_end0 = lj.module_code_end(raw, name)          # what lift_jobmods.py --engine-elf alone would use
        lj.EXTRA_FUNCS = [hex(a) for a in seeds]
        code_end = lj.module_code_end(raw, name)
        if code_end is None:
            log(f"  SKIP {name}: no reachable code")
            continue
        m = lj.lift_module(raw, name, out, tmp_elf, merge_chunks, code_end)
        if not m:
            continue
        m.update(ea=eas[0], eas=eas, code_end=code_end, code_end_static=code_end0,
                 runtime_seeds=[hex(a) for a in seeds])
        code[name] = raw[0x30:code_end - lj.BASE]
        manifest.append(m)
        if code_end0 != code_end:
            log(f"    {name}: runtime seeds {len(seeds)} moved code_end {code_end0 and hex(code_end0)} -> 0x{code_end:X}")
    lj.EXTRA_FUNCS = []
    if os.path.exists(tmp_elf):
        os.replace(tmp_elf, tmp_elf + ".last")   # keep, do not delete
    with open(os.path.join(out, "jobmods_manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    lj.emit_register_verified(manifest, code, register_c, sym_prefix)
    unsup = sum(m["unsupported"] for m in manifest)
    log(f"Lifted {len(manifest)} module(s), {unsup} total unsupported instruction(s)")
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engine-elf", required=True)
    ap.add_argument("--captures", action="append", default=[],
                    help="SAUD_SPU_DUMP_DIR of a capture run (optional; repeat it, or join folders with ';', to merge "
                         "the seeds of several runs)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--register", default=None)
    ap.add_argument("--symbol-prefix", default="port")
    ap.add_argument("--merge-chunks", action="store_true")
    a = ap.parse_args(argv)
    run(a.engine_elf, a.captures, a.out, a.register, a.symbol_prefix, a.merge_chunks)


if __name__ == "__main__":
    main()
