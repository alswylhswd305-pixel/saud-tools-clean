"""saud.spu_overlay -- lift an SPU OVERLAY program (several code PT_LOADs linked at the same local-store address) to native
code and generate its registration. Generalised from the Strikeforce N4 work (sfauto/fixN4_spuimg/lift_n4.py +
gen_register_n4.py, same project), which converted the KTGL engine's cloth task KSG2PS3SPUCloth (sec_cloth/sec_ponytail).

The stock pipeline (spu_program_pipeline) rejects overlapping loads by design. Here one ELF view per part is lifted:
  MAIN     : every code segment that is not an overlay -> registered by the image fingerprint (spu_workload_register_img)
  OVERLAY k: one overlay segment                        -> spu_overlay_register_sig_verified_region(head signature, LS base,
             span, image id, code segments): a GET of the overlay into its LS window makes it resident; its lifted code
             runs only after the code bytes compare equal, otherwise the SPU interpreter runs it (safe by construction).
Seeds for an overlay = its first address + every direct branch from MAIN into the overlay window.
Needs the runtime layer (spu_overlay_register_sig_verified_region lives in the n22 spu_channels object).

  python -m saud.spu_overlay ELF FINGERPRINT OUTDIR      (stand-alone use; the AutoConverter calls lift_overlay_program)
"""
import json, os, re, struct, subprocess, sys

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(os.path.dirname(WS), "ps3recomp", "tools")


def _ph(b):
    phoff = struct.unpack_from(">I", b, 0x1C)[0]; phent, phnum = struct.unpack_from(">HH", b, 0x2A)
    return phoff, phent, [list(struct.unpack_from(">8I", b, phoff + i * phent)) for i in range(phnum)]


def is_overlay_program(path):
    b = open(path, "rb").read()
    if b[:4] != b"\x7fELF":
        return False
    _, _, ph = _ph(b)
    code = [p for p in ph if p[0] == 1 and p[6] & 1 and p[4]]
    va = [p[2] for p in code]
    return len(va) != len(set(va))


CAPTURE_SIG = 32       # bytes of a captured local store that must equal the image at the PC


def capture_seeds(capture_dir, image_id, segments, log=print):
    """Entry PCs the game EXECUTED in this image that the static finder did not see (2026-12-02).

    A function reached only through a pointer -- an indirect `bisl` whose target is loaded from memory, not
    materialised by `ila` -- has no static clue, so the finder never seeds it and every call to it runs in the SPU
    interpreter (Samurai Warriors 3 Z, overlay B8875829232207BA main view: 0x16520 and 0x166D0, each a full
    prologue after a `bi $r0` and nop padding). spu_workload dumps such PCs with the whole local store
    (SPU_DUMP_UNLIFTED -> spu_unlifted/ls_img<ID>_pc<PC>.txt + .bin). A PC becomes a seed only when it lies inside one
    of `segments` [(va, bytes), ...] AND the captured local store holds exactly this image's bytes there
    (CAPTURE_SIG bytes): code loaded from somewhere else at the same address is never mistaken for this image.
    -> sorted list of accepted PCs."""
    out = []
    if not capture_dir or not os.path.isdir(capture_dir):
        return out
    for txt in sorted(os.listdir(capture_dir)):
        m = re.fullmatch(r"ls_img(\d+)_pc([0-9A-Fa-f]+)\.txt", txt)
        if not m or int(m.group(1)) != int(image_id):
            continue
        pc = int(m.group(2), 16)
        binp = os.path.join(capture_dir, txt[:-4] + ".bin")
        seg = next(((va, data) for va, data in segments if va <= pc and pc + CAPTURE_SIG <= va + len(data)), None)
        if seg is None or (pc & 3):
            log(f"   capture {txt}: PC 0x{pc:X} is not inside this image's code -- not a seed")
            continue
        try:
            ls = open(binp, "rb").read()
        except OSError:
            log(f"   capture {txt}: no local-store dump ({os.path.basename(binp)}) -- not a seed")
            continue
        want = seg[1][pc - seg[0]:pc - seg[0] + CAPTURE_SIG]
        if ls[pc:pc + CAPTURE_SIG] != want:
            log(f"   capture {txt}: local store differs from this image at 0x{pc:X} (other code loaded there) -- not a seed")
            continue
        out.append(pc)
        log(f"   capture {txt}: PC 0x{pc:X} verified ({CAPTURE_SIG} bytes equal the image) -> function entry seed")
    return sorted(set(out))


def _dynamic_overlay_calls(src_path, mname, win_lo, win_hi, log=print):
    """Strikeforce N4 patch_main_n4.py, generalised (2026-12-02, SW3Z battle-load halt).

    In the MAIN view the overlay window is zero-filled, so every direct call from MAIN into it (brsl to an overlay
    entry) made the lifter emit a placeholder function whose body is the zero word decoded as `stop 0`, and the call
    site calls that placeholder DIRECTLY: the first call into an overlay stops the SPU program. Each such placeholder
    inside [win_lo, win_hi) becomes the dynamic call the lifter emits for bisl (`ctx->pc = A; spu_indirect_branch`),
    which runs the RESIDENT overlay's signature-verified lifted function, and its registry entry is removed (else the
    lookup would find the placeholder again). Call sites keep their link / drain / host_depth bookkeeping. Idempotent."""
    s = open(src_path, encoding="latin1").read()
    # idempotent per function: a patched placeholder no longer has the stop body, so a second pass (or a second range)
    # patches only what is left
    stop_body =("        ctx->stop_code = 0x0u; ctx->status = SPU_STATUS_STOPPED_BY_STOP; spu_stop(ctx); return;\n}")
    patched = []
    for m in re.finditer(r"void (%s_spu_func_([0-9A-F]{8}))\(spu_context\* ctx\) \{\n" % re.escape(mname), s):
        a = int(m.group(2), 16)
        if win_lo <= a < win_hi and s.startswith(stop_body, m.end()):
            patched.append((m.group(1), m.group(2)))
    for fn, a in patched:
        body = f"void {fn}(spu_context* ctx) {{\n{stop_body}"
        assert s.count(body) == 1, fn
        s = s.replace(body, f"void {fn}(spu_context* ctx) {{   /* [saud-ovl] overlay window: dynamic call */\n"
                            f"        ctx->pc = 0x{a}u; spu_indirect_branch(ctx);\n}}")
        reg = f'    {{ 0x{a}u, {fn}, "{fn}" }},\n'
        if s.count(reg) == 1:
            s = s.replace(reg, f"    /* [saud-ovl] removed: 0x{a} belongs to the resident overlay */\n")
    if patched:
        open(src_path, "w", encoding="latin1", newline="").write(s)
    msg = f"MAIN view: {len(patched)} call target(s) in the overlay window 0x{win_lo:05X}..0x{win_hi:05X} made dynamic " \
          f"({', '.join('0x' + a.lstrip('0') for _, a in patched)})"
    log("   " + msg)
    return [msg]


def lift_overlay_program(elf_path, fingerprint, outdir, python=sys.executable, log=print, image_id_base=None,
                         capture_dir=None):
    """-> dict(name, parts=[...], register_c=path, ok=bool, notes=[...]). Writes OUTDIR/<part>/spu_recomp.c per part
    (so the project's spu glob compiles them) and OUTDIR/<prefix>_register/spu_recomp.c with the registration.
    capture_dir: spu_unlifted/ captures of PCs the game executed in a part (its image id) that no static seed covers;
    each verified one is an extra function entry of that part (capture_seeds)."""
    sys.path.insert(0, TOOLS)
    from spu_disasm import spu_decode
    fp = int(fingerprint, 16) if isinstance(fingerprint, str) else fingerprint
    b = bytearray(open(elf_path, "rb").read())
    phoff, phent, ph = _ph(b)
    code = [i for i, p in enumerate(ph) if p[0] == 1 and p[6] & 1 and p[4]]
    by_va = {}
    for i in code:
        by_va.setdefault(ph[i][2], []).append(i)
    ov = [i for va, idx in by_va.items() if len(idx) > 1 for i in idx]
    main = [i for i in code if i not in ov]
    if not ov or not main:
        return dict(ok=False, notes=["not an overlay program (no shared code address, or no resident code)"])
    prefix = f"ovl_{fp:016X}"
    base_id = image_id_base or (700000000 + (fp & 0xFFFFF) * 8)
    os.makedirs(outdir, exist_ok=True)
    work = os.path.join(outdir, prefix + "_views"); os.makedirs(work, exist_ok=True)
    notes, parts = [], []

    def view(keep, name):
        v = bytearray(b)
        for i in code:
            if i not in keep:
                struct.pack_into(">I", v, phoff + i * phent, 0)          # PT_NULL: hide the other code segments
        p = os.path.join(work, name + ".elf"); open(p, "wb").write(v); return p

    def lift(elf, name, extra):
        rep = os.path.join(work, name + "_report.json")
        cmd = [python, "-B", os.path.join(TOOLS, "spu_lifter.py"), "--auto-functions", elf, "--symbol-prefix", name + "_",
               "-o", os.path.join(outdir, name), "--source-name", "spu_recomp.c", "--header-name", "spu_recomp.h", "--report", rep]
        if extra:
            cmd += ["--extra-funcs", ",".join(hex(x) for x in sorted(set(extra)))]
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=TOOLS, env=dict(os.environ, PYTHONPATH=TOOLS))
        out = (r.stdout + r.stderr).strip()
        log(f"   overlay lift {name}: rc {r.returncode} " + out[-200:].replace("\n", " | "))
        uns = 0
        try:
            uns = len(json.load(open(rep)).get("unsupported", []))
        except Exception:
            pass
        return r.returncode, rep, uns, out

    win_lo = min(ph[i][2] for i in ov); win_hi = max(ph[i][2] + ph[i][4] for i in ov)
    targets = set()
    for i in main:
        _, off, va, _, fs, _, _, _ = ph[i]
        for k in range(0, fs, 4):
            d = spu_decode(struct.unpack_from(">I", b, off + k)[0], va + k)
            if d.mnemonic in ("brsl", "brasl", "br", "bra", "brz", "brnz", "brhz", "brhnz") and d.operands:
                t = [x for x in d.operands.replace(",", " ").split() if x.startswith("0x")]
                if t and win_lo <= int(t[-1], 16) < win_hi:
                    targets.add(int(t[-1], 16))
    entry = struct.unpack_from(">I", b, 0x18)[0]
    mname = prefix + "_main"
    main_segs = [(ph[i][2], bytes(b[ph[i][1]:ph[i][1] + ph[i][4]])) for i in main]
    main_caps = capture_seeds(capture_dir, base_id, main_segs, log)
    rc, rep, uns, _ = lift(view(main, mname), mname, main_caps)
    if rc == 0:
        notes += _dynamic_overlay_calls(os.path.join(outdir, mname, "spu_recomp.c"), mname, win_lo, win_hi, log)
    parts.append(dict(name=mname, kind="image", entry=entry, rc=rc, unsupported=uns, image_id=base_id,
                      capture_seeds=[f"0x{x:X}" for x in main_caps]))
    for k, i in enumerate(ov):
        _, off, va, _, fs, _, _, _ = ph[i]; name = f"{prefix}_ov{k}"
        raw = bytes(b[off:off + fs])
        caps = capture_seeds(capture_dir, base_id + 1 + k, [(va, raw)], log)
        seeds = [va] + [t for t in targets if va <= t < va + fs] + caps
        rc, rep, uns, _ = lift(view([i], name), name, seeds)
        parts.append(dict(name=name, kind="overlay", base=va, size=fs, rc=rc, unsupported=uns, report=rep,
                          raw_hex_head=raw[:16].hex(), file_off=off, image_id=base_id + 1 + k,
                          capture_seeds=[f"0x{x:X}" for x in caps]))
    ok = all(p["rc"] == 0 for p in parts)
    # registration
    out = [f"/* GENERATED by saud.spu_overlay for SPU overlay program fp 0x{fp:016X} ({os.path.basename(elf_path)}).",
           " * Generalised from sfauto/fixN4_spuimg/gen_register_n4.py. SAUD_OVL_OFF=1 registers nothing. */",
           "#include <stdint.h>", "#include <stdlib.h>", "#include <stdio.h>", '#include "spu_overlay_residency.h"',
           "typedef struct spu_context spu_context;", "extern void spu_begin_image(int image_id);",
           "extern void spu_workload_register_img(uint64_t fp, void (*fn)(spu_context*), int image_id, const char* name);",
           "extern int spu_overlay_register_sig_verified_region(const uint8_t sig[16], uint32_t load_lsa, uint32_t span, int image_id,",
           "                                                    const spu_overlay_code_segment* code, unsigned count);",
           f"extern void {mname}_spu_recomp_register(void);", f"extern void {mname}_spu_func_{entry:08X}(spu_context*);"]
    calls = [f"    spu_begin_image({base_id}); {mname}_spu_recomp_register();",
             f'    spu_workload_register_img(0x{fp:016X}ULL, {mname}_spu_func_{entry:08X}, {base_id}, "{mname}");']
    for p in parts[1:]:
        n, base, size = p["name"], p["base"], p["size"]
        raw = bytes(b[p["file_off"]:p["file_off"] + size])
        try:
            fr = sorted((a, c) for a, c in json.load(open(p["report"]))["functions"])
        except Exception:
            fr = [(base, base + size)]
        segs = []
        for a, c in fr:
            if segs and a - segs[-1][1] <= 64:
                segs[-1][1] = max(segs[-1][1], c)
            else:
                segs.append([a, c])
        while len(segs) > 8:
            j = min(range(len(segs) - 1), key=lambda q: segs[q + 1][0] - segs[q][1])
            segs[j] = [segs[j][0], segs[j + 1][1]]; del segs[j + 1]
        out.append(f"extern void {n}_spu_recomp_register(void);")
        for k, (a, c) in enumerate(segs):
            out.append(f"static const uint8_t {n}_seg{k}[{c - a}] = {{" + ",".join(str(x) for x in raw[a - base:c - base]) + "};")
        out.append(f"static const spu_overlay_code_segment {n}_segs[{len(segs)}] = {{" +
                   ", ".join(f"{{0x{a:05X}u, {c - a}u, {n}_seg{k}}}" for k, (a, c) in enumerate(segs)) + "};")
        out.append(f"static const uint8_t {n}_sig[16] = {{" + ",".join(str(x) for x in raw[:16]) + "};")
        calls.append(f"    spu_begin_image({p['image_id']}); {n}_spu_recomp_register();")
        calls.append(f"    spu_overlay_register_sig_verified_region({n}_sig, 0x{base:05X}u, 0x{size:X}u, {p['image_id']}, {n}_segs, {len(segs)}u);")
        p["verified_bytes"] = sum(c - a for a, c in segs)
    out += ["", f"__attribute__((constructor)) static void {prefix}_register_ctor(void)", "{",
            '    { const char* e = getenv("SAUD_OVL_OFF"); if (e && e[0] == \'1\') return; }'] + calls + \
           ["    spu_begin_image(0);", f'    fprintf(stderr, "[saud-ovl] registered SPU overlay program 0x{fp:016X} (main + {len(parts) - 1} overlays)\\n");', "}", ""]
    rdir = os.path.join(outdir, prefix + "_register"); os.makedirs(rdir, exist_ok=True)
    reg = os.path.join(rdir, "spu_recomp.c")
    open(reg, "w", encoding="ascii").write("\n".join(out))
    man = dict(fingerprint=f"{fp:016X}", elf=elf_path, ok=ok, parts=[{k: v for k, v in p.items() if k != "report"} for p in parts],
               main_to_overlay_targets=len(targets), register_c=reg)
    json.dump(man, open(os.path.join(outdir, prefix + "_manifest.json"), "w"), indent=1)
    return dict(name=prefix, parts=parts, register_c=reg, ok=ok, notes=notes)


def lift_ls_module(raw, base, entries, name, outdir, image_id, python=sys.executable, log=print):
    """Strikeforce N1 (lift_n1.py + its registration), generalised (2026-12-02, SW3Z battle freeze).

    A run-time loaded SPU code MODULE: bytes an SPU task DMAs into its own local store at `base` and then calls
    (SW3Z image 347837544 loads 0x1AC0 bytes from EBOOT 0x6D7F30 to LS 0x220A0 and calls 0x220C0 / 0x23190; when the
    interpreter ran them the persistent task ended and the main thread spun forever on a slot it never released).
    The module is wrapped as an SPU ELF at `base`, lifted with spu_lifter --auto-functions seeded with every observed
    entry, and registered as a SIGNATURE-VERIFIED region: the lifted code runs only while the resident bytes at `base`
    match (spu_overlay_register_sig_verified_region, the same runtime mechanism as the overlay parts above).
    -> dict(ok, name, unsupported, functions, register_c, notes)"""
    sys.path.insert(0, TOOLS)
    from wrap_spu_elf import wrap
    work = os.path.join(outdir, name + "_work"); os.makedirs(work, exist_ok=True)
    elf = os.path.join(work, name + ".elf")
    entries = sorted(set(entries))
    open(elf, "wb").write(wrap(raw, base=base, entry=entries[0]))
    rep = os.path.join(work, name + "_report.json")
    cmd = [python, "-B", os.path.join(TOOLS, "spu_lifter.py"), "--auto-functions", elf, "--symbol-prefix", name + "_",
           "-o", os.path.join(outdir, name), "--source-name", "spu_recomp.c", "--header-name", "spu_recomp.h",
           "--report", rep, "--extra-funcs", ",".join(hex(e) for e in entries)]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=TOOLS, env=dict(os.environ, PYTHONPATH=TOOLS))
    out = (r.stdout + r.stderr).strip()
    log(f"   module lift {name} (LS 0x{base:05X}, {len(raw)} B, entries {', '.join(hex(e) for e in entries)}): rc "
        f"{r.returncode} " + out[-160:].replace("\n", " | "))
    try:
        repj = json.load(open(rep))
    except Exception:
        repj = {}
    if r.returncode != 0 or not os.path.isfile(os.path.join(outdir, name, "spu_recomp.c")):
        return dict(ok=False, name=name, notes=["spu_lifter failed: " + out[-300:]])
    # calls OUT of the module (into the task's own code or another module) were lifted as zero-word `stop` placeholders
    # (the ELF view holds only the module): make them dynamic, as for the overlay MAIN view
    notes = []
    notes += _dynamic_overlay_calls(os.path.join(outdir, name, "spu_recomp.c"), name, 0, base, log)
    notes += _dynamic_overlay_calls(os.path.join(outdir, name, "spu_recomp.c"), name, base + len(raw), 0x40000, log)
    fr = sorted((a, c) for a, c in repj.get("functions", [])) or [(base, base + len(raw))]
    segs = []
    for a, c in fr:                                  # verified code segments (merge close ranges, max 8)
        a, c = max(a, base), min(c, base + len(raw))
        if c <= a:
            continue
        if segs and a - segs[-1][1] <= 64:
            segs[-1][1] = max(segs[-1][1], c)
        else:
            segs.append([a, c])
    while len(segs) > 8:
        j = min(range(len(segs) - 1), key=lambda q: segs[q + 1][0] - segs[q][1])
        segs[j] = [segs[j][0], segs[j + 1][1]]; del segs[j + 1]
    reg = [f"/* GENERATED by saud.spu_overlay.lift_ls_module: run-time loaded SPU code module {name}",
           f" * (LS 0x{base:05X}, {len(raw)} bytes, entries {', '.join(hex(e) for e in entries)}). Lifted code runs only while the",
           " * resident bytes match (signature + verified segments). SAUD_MOD_OFF=1 registers nothing. */",
           "#include <stdint.h>", "#include <stdlib.h>", "#include <stdio.h>", '#include "spu_overlay_residency.h"',
           "extern void spu_begin_image(int image_id);",
           "extern int spu_overlay_register_sig_verified_region(const uint8_t sig[16], uint32_t load_lsa, uint32_t span, int image_id,",
           "                                                    const spu_overlay_code_segment* code, unsigned count);",
           f"extern void {name}_spu_recomp_register(void);"]
    for k, (a, c) in enumerate(segs):
        reg.append(f"static const uint8_t {name}_seg{k}[{c - a}] = {{" + ",".join(str(x) for x in raw[a - base:c - base]) + "};")
    reg.append(f"static const spu_overlay_code_segment {name}_segs[{len(segs)}] = {{" +
               ", ".join(f"{{0x{a:05X}u, {c - a}u, {name}_seg{k}}}" for k, (a, c) in enumerate(segs)) + "};")
    reg.append(f"static const uint8_t {name}_sig[16] = {{" + ",".join(str(x) for x in raw[:16]) + "};")
    reg += ["", f"__attribute__((constructor)) static void {name}_register_ctor(void)", "{",
            '    { const char* e = getenv("SAUD_MOD_OFF"); if (e && e[0] == \'1\') return; }',
            f"    spu_begin_image({image_id}); {name}_spu_recomp_register();",
            f"    spu_overlay_register_sig_verified_region({name}_sig, 0x{base:05X}u, 0x{len(raw):X}u, {image_id}, {name}_segs, {len(segs)}u);",
            "    spu_begin_image(0);",
            f'    fprintf(stderr, "[saud-mod] registered run-time SPU module {name} at LS 0x{base:05X}\\n");', "}", ""]
    rdir = os.path.join(outdir, name + "_register"); os.makedirs(rdir, exist_ok=True)
    regp = os.path.join(rdir, "spu_recomp.c")
    open(regp, "w", encoding="ascii").write("\n".join(reg))
    return dict(ok=True, name=name, unsupported=len(repj.get("unsupported", [])), functions=len(fr), register_c=regp,
                verified_bytes=sum(c - a for a, c in segs), notes=[])


def runtime_modules_from_captures(capture_dir, log=print):
    """SPU_DUMP_UNLIFTED captures (runtime [sf-n1]: ls_img<ID>_pc<PC>.bin = whole local store at the first interpreted
    entry, .txt = the last DMA GETs, '<== covers pc' on the one that brought the code) -> modules to lift:
    [dict(image, base, size, raw, entries, source_ea)]. A capture whose covering GET fell out of the history ring is
    attached to a module of the same image whose range covers its pc. Modules are keyed by (image, base, size, bytes)."""
    import glob, hashlib
    caps = []
    for txt in sorted(glob.glob(os.path.join(capture_dir, "ls_img*_pc*.txt"))):
        lines = open(txt, encoding="utf-8", errors="replace").read().splitlines()
        m = re.match(r"img (\d+) pc 0x([0-9A-Fa-f]+)", lines[0] if lines else "")
        if not m:
            continue
        gets = []
        for ln in lines:
            g = re.match(r"get ea 0x([0-9A-Fa-f]+) lsa 0x([0-9A-Fa-f]+) size 0x([0-9A-Fa-f]+)", ln)
            if g:
                gets.append([int(g.group(1), 16), int(g.group(2), 16), int(g.group(3), 16), "covers pc" in ln])
        cover = None
        idx = [i for i, g in enumerate(gets) if g[3]]
        if idx:
            # a module larger than one DMA arrives as CONSECUTIVE GETs, contiguous in both EA and LS (SW3Z flashATRAC
            # M2: 0x4000 + 0x3E80, as Strikeforce N1 recorded); merge them, or code past the first part is lost
            i = idx[-1]; ea, lsa, size = gets[i][:3]
            j = i
            while j > 0 and gets[j - 1][0] + gets[j - 1][2] == ea and gets[j - 1][1] + gets[j - 1][2] == lsa:
                j -= 1; ea, lsa, size = gets[j][0], gets[j][1], size + gets[j][2]
            k = i
            while k + 1 < len(gets) and ea + size == gets[k + 1][0] and lsa + size == gets[k + 1][1]:
                k += 1; size += gets[k][2]
            cover = (ea, lsa, size)
        caps.append(dict(image=int(m.group(1)), pc=int(m.group(2), 16), bin=txt[:-4] + ".bin", cover=cover))
    mods = {}
    for c in caps:
        if not c["cover"] or not os.path.isfile(c["bin"]):
            continue
        ea, lsa, size = c["cover"]
        if size < 64:
            continue
        raw = open(c["bin"], "rb").read()[lsa:lsa + size]
        key = (c["image"], lsa, size, hashlib.sha1(raw).hexdigest()[:10])
        mods.setdefault(key, dict(image=c["image"], base=lsa, size=size, raw=raw, entries=set(), source_ea=ea))["entries"].add(c["pc"])
    if os.environ.get("SAUD_MODLAYOUT_OFF") == "1":
        # old grouping (before 2026-12-08): a capture without its covering GET joins ANY module whose LS range holds its pc
        for c in caps:
            if c["cover"]:
                continue
            for k, m in mods.items():
                if m["image"] == c["image"] and m["base"] <= c["pc"] < m["base"] + m["size"]:
                    m["entries"].add(c["pc"])
    else:
        _attach_by_layout(caps, mods, log)
    for m in mods.values():
        src = f"EA 0x{m['source_ea']:08X}" if m.get("source_ea") is not None else "the same LS slot (load not in the GET history)"
        log(f"   run-time SPU module: image {m['image']} LS 0x{m['base']:05X} size 0x{m['size']:X} from {src}, sig "
            f"{m['raw'][:16].hex()}, entries {', '.join(hex(e) for e in sorted(m['entries']))}")
    return list(mods.values())


def _attach_by_layout(caps, mods, log=print):
    """[saud-modlayout] 2026-12-08 (SW3Z audio stutter). A capture whose covering GET fell out of the history ring is placed
    by the LS slot (base, size) of a module of the same image that holds its pc, but its CODE comes from its own local-store
    dump, never from that module: one slot can hold different code at different times. SW3Z MultiStream (image 444417200)
    loads its DSP plugins into one 0x3000-byte slot at LS 0x30080: mstream_dsp_meter.pic alone (captured with its GET), or
    mstream_dsp_filter.pic + mstream_dsp_i3dl2.pic (captured without it). The old grouping lifted the filter/reverb entries
    from the meter bytes (zeros there), registered no signature for the filter+reverb load, and the I3DL2 reverb ran in the
    SPU interpreter for the whole battle. Identity = the 16-byte signature at the slot base, the key the runtime itself
    matches (spu_overlay_register_sig_verified_region); an entry joins a group only when the code at the entry is the same
    (data words elsewhere in the slot may differ between dumps). SAUD_MODLAYOUT_OFF=1 = old grouping."""
    import hashlib
    for c in sorted(caps, key=lambda q: q["bin"]):
        if c["cover"] or not os.path.isfile(c["bin"]):
            continue
        slots = sorted({(m["base"], m["size"]) for m in mods.values()
                        if m["image"] == c["image"] and m["base"] <= c["pc"] < m["base"] + m["size"]})
        if not slots:
            log(f"   run-time SPU capture img {c['image']} pc 0x{c['pc']:05X}: no module slot holds it (its load is not in the "
                f"GET history): not lifted")
            continue
        base, size = slots[0]
        raw = open(c["bin"], "rb").read()[base:base + size]
        o = c["pc"] - base
        if len(raw) < size or not any(raw[:16]) or not any(raw[o:o + 4]):
            log(f"   run-time SPU capture img {c['image']} pc 0x{c['pc']:05X}: no code at the slot base or the entry: not lifted")
            continue
        grp = [m for m in mods.values() if m["image"] == c["image"] and (m["base"], m["size"]) == (base, size)
               and m["raw"][:16] == raw[:16]]
        same = [m for m in grp if m["raw"][o:o + 64] == raw[o:o + 64]]
        if same:
            same[0]["entries"].add(c["pc"])
        elif grp:
            log(f"   run-time SPU capture img {c['image']} pc 0x{c['pc']:05X}: same slot signature {raw[:16].hex()} as a lifted "
                f"module but different code at the entry; the runtime tells loads apart by signature only: not lifted")
        else:
            key = (c["image"], base, size, hashlib.sha1(raw).hexdigest()[:10])
            mods[key] = dict(image=c["image"], base=base, size=size, raw=raw, entries={c["pc"]}, source_ea=None,
                             layout_of=f"slot LS 0x{base:05X}")
            log(f"   [saud-modlayout] img {c['image']} LS 0x{base:05X}: another load of this slot (signature {raw[:16].hex()}) "
                f"-> its own module from {os.path.basename(c['bin'])}")


if __name__ == "__main__":
    r = lift_overlay_program(sys.argv[1], sys.argv[2], sys.argv[3])
    print(json.dumps({k: v for k, v in r.items() if k != "parts"}, indent=1))
    for p in r.get("parts", []):
        print(p["name"], p["kind"], "rc", p["rc"], "unsupported", p["unsupported"])
