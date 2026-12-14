"""saud.spu_jobs -- lift SPURS job binaries that only exist at run time (SPU_DUMP_MISS) and register them by fingerprint.

A SPURS job binary (job chain or job queue) is a raw code+data blob the title loads from its own data files, not an
ELF. The runtime dumps an unrecognised one as spujob_<FP>_<SIZE>.bin, where FP is the FNV-1a 64 fingerprint that
spu_workload_dispatch_job() looks up. spurs_job.c loads the binary at LS 0 and enters it at its first instruction
(job_start_w_crt is position independent, so link address 0 keeps the lifted addresses exact).

This module, using the existing ps3recomp tools only:
  1. wraps the raw bytes as a minimal SPU ELF at base 0, entry 0 (tools/wrap_spu_elf.py),
  2. lifts it with tools/spu_lifter.py --auto-functions (seeds from the entry and branch targets; data past the last
     function is not disassembled),
  3. writes OUTDIR/job_<FP>/spu_recomp.c (the project's spu/*/spu_recomp.c glob compiles it) and
     OUTDIR/job_<FP>_register/spu_recomp.c, which registers the entry with spu_workload_register_img(FP, ...).
A file whose name fingerprint does not match its bytes is refused (a truncated or edited dump must not register).

SPURS POLICY MODULES (2026-12-02, inFamous NPUA80480 Wws_Job/CTaskMgr): cellSpurs refuses a workload whose policy
module (PM) has no lifted image, logs "[cellSpurs] wid=N PM NOT LIFTED (fp=0x...)" and dumps the PM under the same
spujob_<FP>_<SIZE>.bin name. A PM is NOT a job: spu_run_policy_module() copies it to LS 0xA00 and enters it there
(cellSpursModuleEntry), so it is wrapped and lifted at base 0xA00, entry 0xA00 (absolute LS data addresses stay exact)
and registered with the same spu_workload_register_img(FP, ...) that spurs_resolve_pm() looks up. pm_fingerprints()
reads the PM fingerprints from the run logs; lift_raw_job(base=PM_BASE) lifts one.
"""
import json, os, re, subprocess, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(os.path.dirname(WS), "ps3recomp", "tools")
NAME_RX = re.compile(r"spujob_([0-9A-Fa-f]{16})_(\d+)\.bin$")
PM_RX = re.compile(r"PM NOT LIFTED \(fp=0x([0-9A-Fa-f]{16})")
PM_BASE = 0xA00          # SPURS policy module load base and entry (spurs_policy.c: memcpy(ctx->ls + 0xA00, ...))


def pm_fingerprints(log_dir):
    """set of upper-case 16-hex fingerprints that any run log in log_dir reported as an unlifted SPURS policy module"""
    fps = set()
    if not os.path.isdir(log_dir):
        return fps
    for f in os.listdir(log_dir):
        if f.endswith((".log", ".txt")):
            try:
                with open(os.path.join(log_dir, f), encoding="utf-8", errors="replace") as h:
                    for line in h:
                        if "PM NOT LIFTED" in line:
                            fps |= {m.upper() for m in PM_RX.findall(line)}
            except OSError:
                pass
    return fps


def dump_fingerprint(path):
    """the fingerprint in a spujob_<FP>_<SIZE>.bin name (upper case), else the content fingerprint"""
    m = NAME_RX.search(os.path.basename(path))
    if m:
        return m.group(1).upper()
    with open(path, "rb") as f:
        return f"{fnv1a64(f.read()):016X}"


def fnv1a64(b):
    h = 1469598103934665603
    for x in b:
        h ^= x
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def is_raw_job(path):
    """a dump that is NOT an ELF (ELF dumps go through build_spu_workloads as before)"""
    with open(path, "rb") as f:
        return f.read(4) != b"\x7fELF"


def lift_raw_job(bin_path, outdir, python=sys.executable, log=print, image_id=None, base=0):
    """-> dict(ok, fp, name, unsupported, notes). Idempotent: an existing lift of the same bytes is kept.
    base=0: a SPURS job (LS 0, entry 0). base=PM_BASE: a SPURS policy module (LS 0xA00, entry 0xA00)."""
    raw = open(bin_path, "rb").read()
    m = NAME_RX.search(os.path.basename(bin_path))
    fp = fnv1a64(raw)
    if m and int(m.group(1), 16) != fp:
        return dict(ok=False, fp=f"{fp:016X}", notes=[f"name fingerprint {m.group(1)} != content {fp:016X}: refused"])
    kind = "policy module" if base else "job"
    name = (f"pm_{fp:016X}" if base else f"job_{fp:016X}")
    iid = image_id or (800000000 + (fp & 0xFFFFF) * 4)
    work = os.path.join(outdir, name + "_work"); os.makedirs(work, exist_ok=True)
    sys.path.insert(0, TOOLS)
    from wrap_spu_elf import wrap
    elf = os.path.join(work, name + ".elf")
    if base + len(raw) > 0x40000:
        return dict(ok=False, fp=f"{fp:016X}", name=name, notes=[f"{kind} of {len(raw)} B does not fit LS at 0x{base:X}"])
    open(elf, "wb").write(wrap(raw, base=base, entry=base))
    rep = os.path.join(work, name + "_report.json")
    src_dir = os.path.join(outdir, name)
    cmd = [python, "-B", os.path.join(TOOLS, "spu_lifter.py"), "--auto-functions", elf, "--symbol-prefix", name + "_",
           "-o", src_dir, "--source-name", "spu_recomp.c", "--header-name", "spu_recomp.h", "--report", rep]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=TOOLS, env=dict(os.environ, PYTHONPATH=TOOLS))
    out = (r.stdout + r.stderr).strip()
    log(f"   {kind} lift {name} ({len(raw)} B, LS 0x{base:X}): rc {r.returncode} " + out[-200:].replace("\n", " | "))
    uns = None
    try:
        uns = len(json.load(open(rep)).get("unsupported", []))
    except Exception:
        pass
    if r.returncode != 0 or not os.path.isfile(os.path.join(src_dir, "spu_recomp.c")):
        return dict(ok=False, fp=f"{fp:016X}", name=name, unsupported=uns, notes=["spu_lifter failed: " + out[-300:]])
    src = open(os.path.join(src_dir, "spu_recomp.c"), encoding="utf-8", errors="replace").read()
    entry_sym = f"{name}_spu_func_{base:08X}"
    if entry_sym not in src:
        return dict(ok=False, fp=f"{fp:016X}", name=name, unsupported=uns,
                    notes=[f"the lift has no function at LS 0x{base:X} (the {kind} entry): not registered"])
    how = ("spurs_resolve_pm() runs it as a policy module (LS 0xA00, cellSpursModuleEntry)" if base else
           "spu_workload_dispatch_job() runs it as a job (LS 0, cellSpursJobMain2)")
    reg = [f"/* GENERATED by saud.spu_jobs for SPURS {kind} binary fp 0x{fp:016X} ({os.path.basename(bin_path)}, {len(raw)} B).",
           f" * Registered by content fingerprint: {how}.",
           " * SAUD_JOBS_OFF=1 registers nothing. */",
           "#include <stdint.h>", "#include <stdlib.h>", "#include <stdio.h>",
           "typedef struct spu_context spu_context;", "extern void spu_begin_image(int image_id);",
           "extern void spu_workload_register_img(uint64_t fp, void (*fn)(spu_context*), int image_id, const char* name);",
           f"extern void {name}_spu_recomp_register(void);", f"extern void {entry_sym}(spu_context*);", "",
           f"__attribute__((constructor)) static void {name}_register_ctor(void)", "{",
           '    { const char* e = getenv("SAUD_JOBS_OFF"); if (e && e[0] == \'1\') return; }',
           f"    spu_begin_image({iid}); {name}_spu_recomp_register();",
           f'    spu_workload_register_img(0x{fp:016X}ULL, {entry_sym}, {iid}, "{name}");',
           "    spu_begin_image(0);", "}", ""]
    rdir = os.path.join(outdir, name + "_register"); os.makedirs(rdir, exist_ok=True)
    open(os.path.join(rdir, "spu_recomp.c"), "w", encoding="ascii").write("\n".join(reg))
    return dict(ok=True, fp=f"{fp:016X}", name=name, unsupported=uns, image_id=iid, size=len(raw), notes=[],
                kind=kind, base=base)
