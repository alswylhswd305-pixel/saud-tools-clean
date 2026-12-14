# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hidden_objects.py -- SAUD Hidden Object Detector (pre-flight "map before play" + runtime check), Salem 2026-12-08.

Finds stage objects that exist in the game's own data but can never be shown, and says what blocks them.
Per-game profiles: hidden_objects_profiles/<TITLE>.json (SW3Z BLJM60313 first; Strikeforce BLUS30471 and Ratchet
BCES00301 have profiles that say what is and is not wired for them).

Two passes (Saud 2026-12-08: catch it before the player sees it):
  1. PRE-FLIGHT (load time, data level). Input = the first cull-job input of the level, i.e. what the SPURS cull jobs
     receive (SW3Z: the StageObjVFCull jobs, binary 0x5DF180, 1025 entries in the town). Every entry is checked:
       - corrupted input: the runtime loader's LS layout (spurs_job.c spu_run_spurs_job, p = ALIGN1024(..)) puts the
         entry inside the bss the job crt clears on entry -> the job reads zeros -> never in view -> never drawn
       - zeroed source entry, non-finite / huge / inverted / zero-size bounds, no part pointer
       - global draw-skip switches active in the run env
     Result per object: present_but_blocked (with function/flag) / camera_dependent (data OK; frustum culling is
     decided per frame, so it is NOT claimed visible before play) / unknown.
  2. RUNTIME (during play, read-only snapshots of the same jobs' outputs): which objects the game's own cull job
     reported IN VIEW at least once. A pre-flight "blocked" object that was later seen in view is a pre-flight error
     (counted, never hidden).
  + SHADERS: per-draw state from the runtime's existing RSX_CAP capture (fp id, vs hash/instrs/bytes, colour write
    mask, blend) + our translated-shader cache before/after the run -> shaders DB (knowledge/shaders.db).

Live mode starts the game (side copy / run folder only), takes and releases GAME_LOCK, runs Claude's read-only
cull_locator_sampler.py and ref_record.py (called, not changed) and writes the pre-flight report + HTML the moment the
cull jobs appear, before gameplay input matters.

  python hidden_objects.py preflight --title BLJM60313 --snapshot RAW.bin --fix-active 0|1 --out DIR [--tag T]
  python hidden_objects.py analyze   --title BLJM60313 --run-dir DIR --fix-active 0|1 --out DIR [--tag T]
  python hidden_objects.py run       --title BLJM60313 --mode fix|off --secs 200 --tag T [--rsxcap S:N:K] [--warm-from DIR] [--no-open]
  python hidden_objects.py profiles
Level: 3 (isolated runs in side folders; no game change; never edits the exe or game files).
"""
import argparse, glob, hashlib, html, json, math, os, sqlite3, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE_DIR = os.path.join(HERE, "hidden_objects_profiles")
TOOL_VERSION = "1.0"
FRN, INJ, OUTJ = 0x130, 0x2580, 0x4B80
CHECKLIST = {
    "1_identify_engine": "profile.engine + the cull-job binary signature found in guest memory / snapshot",
    "2_side_build": "runs write only to the run folder (ref_record sandbox); exe and game files only read",
    "3_boot_menu_level": "located time of the stage's cull jobs (cullcam/sampler log) = level load reached",
    "4_spurs_inventory": "cull jobs are SPURS jobs: descriptors, counts, job binary header (JOBCRT file/mem size)",
    "5_function_counter": "SAUD_FUNC_HITS: see profile.func_hits (not in the SW3Z live exe -> not used)",
    "6_annotated_shots": "load-time frame + top-down map with red objects, annotate_shot.ps1 captions EN/AR",
    "7_part_switch": "one switch per run (SAUD_JOB_BSS_OFF), A->B->A in run mode",
    "8_level3_only": "Level 3: observation runs only; any fix is proposed, never applied permanently here",
}


def load_profile(title):
    p = os.path.join(PROFILE_DIR, title + ".json")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def align1024(x):
    return (x + 1023) & ~1023


# ------------------------------------------------------------------------------------------------ snapshot parsing
def parse_snapshot(raw):
    """cull_locator_sampler.py v2 snapshot: frustum 0x130 | N x 0x2580 inputs | N x 0x4B80 outputs | N x u32 counts |
    u32 N | b'SAUDJOB2'. Returns (frustum bytes, [input bytes per job], [output bytes per job], counts)."""
    if raw[-8:] != b"SAUDJOB2":
        raise ValueError("not a SAUDJOB2 snapshot")
    nj = struct.unpack_from(">I", raw, len(raw) - 12)[0]
    counts = list(struct.unpack_from(f">{nj}I", raw, len(raw) - 12 - 4 * nj))
    if len(raw) != FRN + nj * (INJ + OUTJ) + 4 * nj + 12:
        raise ValueError(f"bad snapshot size {len(raw)} for {nj} jobs")
    ins = [raw[FRN + j * INJ: FRN + (j + 1) * INJ] for j in range(nj)]
    o0 = FRN + nj * INJ
    outs = [raw[o0 + j * OUTJ: o0 + (j + 1) * OUTJ] for j in range(nj)]
    return raw[:FRN], ins, outs, counts


def out_records(ob):
    """type-5 (in view) record values of one job output (same walk as Claude's sw3z_radar_adapter)."""
    p, end, vals = 0x10, OUTJ - 0x14, []
    while p < end:
        t, sz = struct.unpack_from(">2I", ob, p)
        if t not in (2, 5) or sz not in (0x10, 0x14):
            break
        if t == 5:
            vals.append(struct.unpack_from(">I", ob, p + 8)[0])
        p += sz
    return vals


def job_header_from_elf(elf, ea):
    """Step 1/4: read the job binary's JOBCRT header straight from the game's EBOOT.elf (ELF64 big-endian PT_LOAD
    segments). Returns {"sig": bool, "crt_mem": hex, "crt_file": hex} or None."""
    with open(elf, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF" or d[4] != 2:
        return None
    phoff = struct.unpack_from(">Q", d, 0x20)[0]; phsz, phn = struct.unpack_from(">HH", d, 0x36)
    for i in range(phn):
        o = phoff + i * phsz
        typ = struct.unpack_from(">I", d, o)[0]
        off, va, _, fsz = struct.unpack_from(">QQQQ", d, o + 8)
        if typ == 1 and va <= ea < va + fsz:
            p = off + (ea - va)
            sig = d[p + 0x30:p + 0x3C] == b"JOBCRT Ver13"
            mem, fil = struct.unpack_from(">II", d, p + 0x3C)
            return {"sig": sig, "crt_mem": hex(mem), "crt_file": hex(fil)}
    return None


# ------------------------------------------------------------------------------------------------ pre-flight
def loader_layout(prof, fix_active):
    """Model of spu_run_spurs_job's LS layout for the profile's cull job (spurs_job.c): returns (io_ls, clear_lo,
    clear_hi, in_block_clobber_lo, in_block_clobber_hi). The crt clears [file size, memory size) on entry."""
    cj = prof["cull_job"]
    size_bin, mem = int(cj["size_bin"], 16), int(cj["crt_mem"], 16)
    use_mem = fix_active and mem > size_bin
    io = align1024(mem if use_mem else size_bin)
    lo, hi = max(io, size_bin), min(io + INJ, mem)
    return io, size_bin, mem, (lo - io if hi > lo else 0), (hi - io if hi > lo else 0)


def check_entry(b, cj):
    f = cj["fields"]
    flags = []
    if b == bytes(len(b)):
        flags.append("all_zero")
    ptr = struct.unpack_from(">I", b, f["parts_ptr"])[0]
    mn = struct.unpack_from(">3f", b, f["box_min"]); mx = struct.unpack_from(">3f", b, f["box_max"])
    vals = mn + mx
    if any(math.isnan(v) or math.isinf(v) for v in vals):
        flags.append("non_finite_bounds")
    elif any(abs(v) > cj.get("huge", 1e6) for v in vals):
        flags.append("huge_coord")
    elif any(a > c for a, c in zip(mn, mx)):
        flags.append("inverted_bounds")
    elif all(abs(c - a) == 0 for a, c in zip(mn, mx)) and "all_zero" not in flags:
        flags.append("zero_size_bounds")
    if ptr == 0 and "all_zero" not in flags:
        flags.append("no_part_pointer")
    ok = all(not (math.isnan(v) or math.isinf(v)) for v in vals)
    ctr = [round((a + c) / 2, 2) for a, c in zip(mn, mx)] if ok else None
    size = [round(c - a, 2) for a, c in zip(mn, mx)] if ok else None
    return flags, ptr, ctr, size


def preflight(prof, ins, counts, fix_active, env=None):
    """Classify every cull entry of the first cull-job input. Returns dict with objects + counts."""
    cj = prof["cull_job"]; f = cj["fields"]; es = cj["entry_size"]
    io, clo, chi, blo, bhi = loader_layout(prof, fix_active)
    fld_lo, fld_hi = f["parts_ptr"], f["box_max"] + 12          # the bytes the job needs to decide "in view"
    env = env or {}
    skip_active = [k for k in prof.get("draw_skip_switches", []) if env.get(k, "") not in ("", "0")]
    objs, cnt = [], {"present_but_blocked": 0, "camera_dependent": 0, "unknown": 0}
    for j, (blk, n) in enumerate(zip(ins, counts)):
        for k in range(n):
            b = blk[k * es:(k + 1) * es]
            flags, ptr, ctr, size = check_entry(b, cj)
            e_lo, e_hi = k * es, (k + 1) * es
            ov_lo, ov_hi = max(e_lo, blo), min(e_hi, bhi)
            clob = max(0, ov_hi - ov_lo)
            fclob = max(0, min(e_lo + fld_hi, bhi) - max(e_lo + fld_lo, blo))
            o = {"id": f"j{j:02d}e{k:03d}", "job": j, "entry": k, "center": ctr, "size": size, "parts_ptr": hex(ptr),
                 "flags": flags, "clobbered_bytes": clob, "clobbered_decision_bytes": fclob}
            if fclob > 0:
                o.update(state="present_but_blocked", cause_class="culling",
                         cause="corrupted cull input: the job crt's .bss clear [0x%X,0x%X) overlaps the ioBuffer at "
                               "LS 0x%X -> %d of the entry's decision bytes read as zero -> never reported in view -> "
                               "not streamed/drawn" % (clo, chi, io, fclob),
                         blocked_by={"function": cj["loader_function"], "flag": cj["fix_switch"] + "=1 / fix absent",
                                     "job_binary": cj["bin_ea"], "job_name": cj.get("job_name", "")})
            elif "all_zero" in flags:
                o.update(state="present_but_blocked", cause_class="unknown", cause="entry is all zero in guest memory",
                         blocked_by={"function": "game data writer (unknown)", "flag": ""})
            elif any(x in flags for x in ("non_finite_bounds", "huge_coord", "inverted_bounds")):
                o.update(state="present_but_blocked", cause_class="culling", cause="invalid bounds: " + ",".join(flags),
                         blocked_by={"function": cj.get("job_name", "cull job"), "flag": ""})
            elif skip_active:
                o.update(state="present_but_blocked", cause_class="draw-skip", cause="draw-skip switch active",
                         blocked_by={"function": "runtime", "flag": ",".join(skip_active)})
            elif "no_part_pointer" in flags or "zero_size_bounds" in flags:
                o.update(state="unknown", cause_class="unknown", cause=",".join(flags) + " (not proven to matter)")
            else:
                o.update(state="camera_dependent", cause_class="", cause="data OK; frustum/occlusion is decided per frame")
            cnt[o["state"]] += 1
            objs.append(o)
    return {"layout": {"io_ls": hex(io), "bss_clear": [hex(clo), hex(chi)], "input_clobber": [hex(blo), hex(bhi)],
                       "fix_active": bool(fix_active)},
            "draw_skip_switches_active": skip_active, "jobs": len(ins), "entries": sum(counts), "counts": counts,
            "by_state": cnt, "objects": objs}


# ------------------------------------------------------------------------------------------------ runtime
def runtime_pass(prof, snaps, pf):
    """snaps: list of (name, raw bytes). Marks objects the cull job reported in view at least once."""
    es = prof["cull_job"]["entry_size"]; fp = prof["cull_job"]["fields"]["parts_ptr"]
    seen, used = {}, 0
    for name, raw in snaps:
        try:
            _, ins, outs, counts = parse_snapshot(raw)
        except ValueError:
            continue
        used += 1
        for j, (blk, ob, n) in enumerate(zip(ins, outs, counts)):
            ptrs = sorted((struct.unpack_from(">I", blk, k * es + fp)[0], k) for k in range(n))
            ptrs = [x for x in ptrs if x[0]]
            keys = [x[0] for x in ptrs]
            import bisect
            for v in out_records(ob):
                i = bisect.bisect_right(keys, v) - 1
                if i >= 0:
                    oid = f"j{j:02d}e{ptrs[i][1]:03d}"
                    seen[oid] = seen.get(oid, 0) + 1
    res = {"snapshots_used": used, "objects_seen_in_view": len(seen), "blocked_but_seen": [], "by_state_after": {}}
    after = {"present_and_visible": 0, "present_but_blocked": 0, "camera_dependent_never_in_view": 0, "unknown": 0}
    for o in pf["objects"]:
        o["seen_in_view_snapshots"] = seen.get(o["id"], 0)
        if o["state"] == "present_but_blocked":
            after["present_but_blocked"] += 1
            if o["id"] in seen:
                res["blocked_but_seen"].append(o["id"])
        elif o["id"] in seen:
            after["present_and_visible"] += 1
        elif o["state"] == "unknown":
            after["unknown"] += 1
        else:
            after["camera_dependent_never_in_view"] += 1
    res["by_state_after"] = after
    return res


# ------------------------------------------------------------------------------------------------ shaders
def parse_rsxcap(capdir):
    """RSX_CAP output of our runtime: vs/vs_<slot>_<hash>.hlsl headers + frame_*/manifest.txt draw ops."""
    import re
    vs = {}
    for p in sorted(glob.glob(os.path.join(capdir, "vs", "*.hlsl"))):
        with open(p, encoding="utf-8", errors="replace") as f:
            head = f.readline()
            body = f.read()
        m = re.search(r"slot (\d+) hash 0x([0-9A-Fa-f]+) instrs (\d+) start (\d+) bytes (\d+)", head)
        if m:
            vs[int(m.group(1))] = {"slot": int(m.group(1)), "hash": m.group(2).upper(), "instrs": int(m.group(3)),
                                   "bytes": int(m.group(5)), "hlsl_sha1": hashlib.sha1(body.encode()).hexdigest()[:12]}
    frames, fps = [], {}
    for mf in sorted(glob.glob(os.path.join(capdir, "frame_*", "manifest.txt"))):
        fr = {"dir": os.path.basename(os.path.dirname(mf)), "frame": None, "draws": 0, "cmask0": 0, "fps": set()}
        with open(mf, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("frame_count="):
                    m = re.search(r"frame_count=(\d+)", line); fr["frame"] = int(m.group(1)) if m else None
                elif line.startswith("op") and " DRAW " in line:
                    fr["draws"] += 1
                    m = re.search(r"fp=0x([0-9A-Fa-f]+)", line); v = re.search(r" vs=(\d+)", line)
                    c = re.search(r"cmask=(\w+)", line); bl = re.search(r"blend=(\w+)", line)
                    fid = m.group(1).upper() if m else "?"
                    fr["fps"].add(fid)
                    d = fps.setdefault(fid, {"fp": fid, "draws": 0, "cmask0_draws": 0, "first_frame": fr["frame"],
                                             "vs_slots": set(), "blend_on_draws": 0})
                    d["draws"] += 1
                    if v:
                        d["vs_slots"].add(int(v.group(1)))
                    if c and c.group(1) in ("0", "0x0"):
                        d["cmask0_draws"] += 1; fr["cmask0"] += 1
                    if bl and bl.group(1) not in ("0", "0x0"):
                        d["blend_on_draws"] += 1
        fr["fps"] = len(fr["fps"])
        frames.append(fr)
    for d in fps.values():
        d["vs_slots"] = sorted(d["vs_slots"])
    return vs, fps, frames


def shader_section(prof, capdir, cache_before, cache_dir, log_path, tag, db_path):
    import re
    sec = {"source": "runtime RSX_CAP (existing switch in the SW3Z live exe) + translated-shader cache "
                     "(cwd\\shadercache\\*.sfsc) + game log", "capture_dir": capdir}
    vs, fps, frames = parse_rsxcap(capdir) if capdir and os.path.isdir(capdir) else ({}, {}, [])
    sec["frames_captured"] = len(frames)
    sec["frame_numbers"] = [f["frame"] for f in frames]
    sec["draws_captured"] = sum(f["draws"] for f in frames)
    sec["vertex_programs"] = len(vs)
    sec["fragment_program_ids"] = len(fps)
    sec["draws_no_colour_write"] = sum(f["cmask0"] for f in frames)
    sec["fp_ids_only_no_colour_write"] = sorted(k for k, d in fps.items() if d["draws"] and d["cmask0_draws"] == d["draws"])
    after = sorted(os.path.basename(p) for p in glob.glob(os.path.join(cache_dir, "*.sfsc"))) if cache_dir else []
    before = set(cache_before or [])
    sec["shader_cache_before_run"] = len(before)
    sec["shader_cache_after_run"] = len(after)
    sec["shader_cache_new_this_run"] = len([x for x in after if x not in before])
    lg = {"pso_fail": 0, "shader_compile_fail": 0, "fallback": 0, "warm": [], "lines": []}
    if log_path and os.path.isfile(log_path):
        pats = {"pso_fail": re.compile(r"PSO.*(fail|error)|CreateGraphicsPipelineState.*(fail|0x8)", re.I),
                "shader_compile_fail": re.compile(r"(D3DCompile|shader|HLSL).*(fail|error)", re.I),
                "fallback": re.compile(r"fallback|placeholder", re.I)}
        warm = re.compile(r"shaderwarm|shader ?cache|psocache|warm", re.I)
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                for k, p in pats.items():
                    if p.search(line):
                        lg[k] += 1
                        if len(lg["lines"]) < 12:
                            lg["lines"].append(line.strip()[:200])
                if warm.search(line) and len(lg["warm"]) < 8:
                    lg["warm"].append(line.strip()[:200])
    sec["log"] = lg
    sec["vertex_program_list"] = sorted(vs.values(), key=lambda x: x["slot"])[:200]
    sec["fragment_program_list"] = sorted(fps.values(), key=lambda x: -x["draws"])[:200]
    sec["not_wired"] = ("per-object shader join and fragment-program ucode dumps need a hook in the D3D12 backend; "
                        "the SW3Z live exe cannot be relinked (its build objects are gone), so not done this session")
    if db_path:
        store_shaders(db_path, prof["title"], tag, vs, fps)
        sec["shaders_db"] = db_path
    return sec


def store_shaders(db_path, title, tag, vs, fps):
    c = sqlite3.connect(db_path)
    c.execute("create table if not exists shaders(title text, kind text, id text, instrs int, bytes int, "
              "first_run text, first_frame int, runs int, extra text, primary key(title, kind, id))")
    for d in vs.values():
        r = c.execute("select runs from shaders where title=? and kind='vp' and id=?", (title, d["hash"])).fetchone()
        if r:
            c.execute("update shaders set runs=runs+1 where title=? and kind='vp' and id=?", (title, d["hash"]))
        else:
            c.execute("insert into shaders values(?,?,?,?,?,?,?,?,?)", (title, "vp", d["hash"], d["instrs"], d["bytes"],
                                                                       tag, None, 1, json.dumps({"hlsl_sha1": d["hlsl_sha1"]})))
    for d in fps.values():
        r = c.execute("select runs from shaders where title=? and kind='fp' and id=?", (title, d["fp"])).fetchone()
        if r:
            c.execute("update shaders set runs=runs+1 where title=? and kind='fp' and id=?", (title, d["fp"]))
        else:
            c.execute("insert into shaders values(?,?,?,?,?,?,?,?,?)", (title, "fp", d["fp"], None, None, tag,
                                                                       d["first_frame"], 1,
                                                                       json.dumps({"draws": d["draws"],
                                                                                   "cmask0": d["cmask0_draws"]})))
    c.commit(); c.close()


# ------------------------------------------------------------------------------------------------ report
def summary_ar(pf, rt=None):
    b = pf["by_state"]["present_but_blocked"]
    s = f"Before play: {pf['entries']} objects in the stage data, {b} blocked because of the data, " \
        f"{pf['by_state']['camera_dependent']} camera-dependent, {pf['by_state']['unknown']} unknown."
    if rt:
        s += f" During play: {rt['objects_seen_in_view']} seen by the camera, and {len(rt['blocked_but_seen'])} of the blocked ones were seen (must be zero)."
    return s


def topdown_png(pf, path, title):
    from PIL import Image, ImageDraw
    pts = [o for o in pf["objects"] if o["center"]]
    if not pts:
        return None
    xs = [o["center"][0] for o in pts]; zs = [o["center"][2] for o in pts]
    lo_x, hi_x, lo_z, hi_z = min(xs), max(xs), min(zs), max(zs)
    W = H = 900; pad = 30
    sx = (W - 2 * pad) / max(hi_x - lo_x, 1e-3); sz = (H - 2 * pad) / max(hi_z - lo_z, 1e-3); s = min(sx, sz)
    im = Image.new("RGB", (W, H + 40), (24, 24, 24)); d = ImageDraw.Draw(im)
    col = {"present_but_blocked": (230, 30, 30), "camera_dependent": (120, 120, 120), "unknown": (230, 200, 40)}
    for pass_ in ("camera_dependent", "unknown", "present_but_blocked"):
        for o in pts:
            if o["state"] != pass_:
                continue
            c = col[o["state"]]
            if o.get("seen_in_view_snapshots") and o["state"] != "present_but_blocked":
                c = (40, 200, 60)
            x = pad + (o["center"][0] - lo_x) * s; y = pad + (o["center"][2] - lo_z) * s
            hw = max(2, (o["size"][0] if o["size"] else 0) * s / 2); hh = max(2, (o["size"][2] if o["size"] else 0) * s / 2)
            d.rectangle([x - hw, y - hh, x + hw, y + hh], outline=c, width=2 if pass_ == "present_but_blocked" else 1)
    d.text((10, H + 8), f"{title} map before play: red = blocked by data, grey = camera-dependent, green = seen in view "
                        f"at runtime, yellow = unknown (top-down X/Z)", fill=(255, 255, 255))
    im.save(path)
    return path


def write_report(rep, out):
    os.makedirs(out, exist_ok=True)
    jp = os.path.join(out, "hidden_objects_report.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=1)
    pf = rep["preflight"]; rt = rep.get("runtime")
    blocked = [o for o in pf["objects"] if o["state"] == "present_but_blocked"]
    L = [f"# Hidden Object Detector - {rep['title']} - {rep.get('tag', '')}", "",
         f"Summary: {rep['summary_ar']}", "",
         f"- Input: {rep['input']}", f"- Loader layout model: {pf['layout']}",
         f"- Scene: {pf['jobs']} cull jobs, {pf['entries']} objects, counts {pf['counts']}",
         f"- Pre-flight: {pf['by_state']}"]
    if rt:
        L.append(f"- Runtime ({rt['snapshots_used']} snapshots): {rt['by_state_after']}; blocked but seen: {len(rt['blocked_but_seen'])}")
    if rep.get("shaders"):
        sh = rep["shaders"]
        L.append(f"- Shaders: {sh.get('vertex_programs')} VPs, {sh.get('fragment_program_ids')} FP ids, "
                 f"{sh.get('draws_captured')} draws in {sh.get('frames_captured')} frames, no-colour-write draws "
                 f"{sh.get('draws_no_colour_write')}; cache before/after/new {sh.get('shader_cache_before_run')}/"
                 f"{sh.get('shader_cache_after_run')}/{sh.get('shader_cache_new_this_run')}; log PSO fail "
                 f"{sh['log']['pso_fail']}, shader fail {sh['log']['shader_compile_fail']}, fallback {sh['log']['fallback']}")
    L += ["", "| id | center (x,y,z) | size | cause | blocked by |", "|---|---|---|---|---|"]
    for o in blocked[:60]:
        L.append(f"| {o['id']} | {o['center']} | {o['size']} | {o['cause'][:90]} | {o.get('blocked_by', {}).get('function', '')} "
                 f"{o.get('blocked_by', {}).get('flag', '')} |")
    L += ["", "Proven / not proven:"] + [f"- {x}" for x in rep.get("honesty", [])]
    with open(os.path.join(out, "hidden_objects_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    rows = "".join(f"<tr><td>{html.escape(o['id'])}</td><td>{o['center']}</td><td>{o['size']}</td>"
                   f"<td>{html.escape(o['cause'][:120])}</td><td>{html.escape(o.get('blocked_by', {}).get('function', ''))}</td></tr>"
                   for o in blocked[:200])
    img = '<img src="map_before_play.png" style="max-width:900px">' if os.path.isfile(os.path.join(out, "map_before_play.png")) else ""
    h = (f"<html><head><meta charset='utf-8'><title>Hidden objects {html.escape(rep['title'])}</title></head>"
         f"<body style='font-family:Segoe UI;background:#111;color:#eee'><h2>Map before play - {html.escape(rep['title'])} "
         f"({html.escape(rep.get('tag', ''))})</h2><p dir='ltr' style='font-size:18px'>{html.escape(rep['summary_ar'])}</p>"
         f"<p>Pre-flight: {html.escape(json.dumps(pf['by_state']))}</p>"
         + (f"<p>Runtime: {html.escape(json.dumps(rt['by_state_after']))}</p>" if rt else "")
         + f"{img}<table border=1 cellspacing=0 cellpadding=3><tr><th>id</th><th>center</th><th>size</th><th>cause</th>"
         f"<th>blocked by</th></tr>{rows}</table></body></html>")
    hp = os.path.join(out, "hidden_objects_report.html")
    with open(hp, "w", encoding="utf-8") as f:
        f.write(h)
    return jp, hp


def build_report(prof, tag, inp, pf, rt=None, sh=None, extra=None):
    honesty = [
        "Pre-flight 'blocked' = decided from data + the runtime loader's layout before the job runs; "
        "'camera_dependent' objects are NOT claimed visible (frustum culling is per frame).",
        "Object names (wall/gate/house/tree) are not in the cull data; objects are named by job/entry id and box.",
        "Runtime 'seen in view' = the game's own cull decision, not a confirmed pixel on screen.",
    ]
    rep = {"tool": "hidden_objects.py", "version": TOOL_VERSION, "title": prof["title"], "game": prof["game"],
           "engine": prof["engine"], "tag": tag, "input": inp, "checklist": CHECKLIST, "preflight": pf,
           "runtime": rt, "shaders": sh, "summary_ar": summary_ar(pf, rt), "honesty": honesty,
           "level": 3, "made": time.strftime("%Y-%m-%d %H:%M:%S")}
    if extra:
        rep.update(extra)
    return rep


# ------------------------------------------------------------------------------------------------ offline commands
def run_dir_snapshots(run_dir):
    raws = sorted(glob.glob(os.path.join(run_dir, "raw", "s_*.bin")))
    torn = set()
    jl = os.path.join(run_dir, "cullcam.jsonl")
    if os.path.isfile(jl):
        for line in open(jl, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("torn") and "raw" in r:
                torn.add(r["raw"])
    return [p for p in raws if os.path.basename(p) not in torn]


def cmd_analyze(a, prof):
    snaps = run_dir_snapshots(a.run_dir)
    if not snaps:
        raise SystemExit("no snapshots in " + a.run_dir)
    first = open(snaps[0], "rb").read()
    _, ins, outs, counts = parse_snapshot(first)
    pf = preflight(prof, ins, counts, bool(a.fix_active), env=dict(kv.split("=", 1) for kv in (a.env or [])))
    rt = runtime_pass(prof, [(os.path.basename(p), open(p, "rb").read()) for p in snaps], pf)
    rep = build_report(prof, a.tag, {"run_dir": a.run_dir, "first_snapshot": os.path.basename(snaps[0]),
                                     "snapshots": len(snaps), "fix_active": bool(a.fix_active)}, pf, rt)
    os.makedirs(a.out, exist_ok=True)
    topdown_png(pf, os.path.join(a.out, "map_before_play.png"), prof["title"])
    jp, hp = write_report(rep, a.out)
    print(json.dumps({"report": jp, "preflight": pf["by_state"], "runtime": rt["by_state_after"],
                      "blocked_but_seen": len(rt["blocked_but_seen"]), "summary_ar": rep["summary_ar"]}, ensure_ascii=False))


def cmd_preflight(a, prof):
    raw = open(a.snapshot, "rb").read()
    _, ins, outs, counts = parse_snapshot(raw)
    pf = preflight(prof, ins, counts, bool(a.fix_active))
    rep = build_report(prof, a.tag, {"snapshot": a.snapshot, "fix_active": bool(a.fix_active)}, pf)
    os.makedirs(a.out, exist_ok=True)
    topdown_png(pf, os.path.join(a.out, "map_before_play.png"), prof["title"])
    jp, _ = write_report(rep, a.out)
    print(json.dumps({"report": jp, "preflight": pf["by_state"], "summary_ar": rep["summary_ar"]}, ensure_ascii=False))


# ------------------------------------------------------------------------------------------------ live run
def lock_path(prof):
    return prof["game_lock"]


def lock_state(prof):
    try:
        return open(lock_path(prof), encoding="utf-8", errors="replace").readline().strip()
    except OSError:
        return "missing"


def game_running():
    out = subprocess.run(["tasklist"], capture_output=True, text=True).stdout.lower()
    return "saud_ps3_" in out or "rpcs3" in out


def take_lock(prof, text):
    st = lock_state(prof)
    if not st.lower().startswith("free"):
        return False, st
    lp = lock_path(prof)
    bak = lp + ".bak_" + time.strftime("%Y%m%d_%H%M") + "_pre_salem_hidden"
    if not os.path.exists(bak):
        with open(lp, "rb") as s, open(bak, "wb") as d:
            d.write(s.read())
    with open(lp, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    time.sleep(3)
    return lock_state(prof) == text, lock_state(prof)


def release_lock(prof, text):
    lp = lock_path(prof)
    bak = lp + ".bak_" + time.strftime("%Y%m%d_%H%M%S") + "_pre_salem_hidden_release"
    with open(lp, "rb") as s, open(bak, "wb") as d:
        d.write(s.read())
    with open(lp, "w", encoding="utf-8") as f:
        f.write(text + "\n")


def cmd_run(a, prof):
    lv = prof.get("live")
    if not lv:
        raise SystemExit(f"{prof['title']}: live mode not wired in the profile")
    if game_running():
        raise SystemExit("a game process is running -- not starting")
    out = os.path.join(prof["runs_dir"], "hidden_objects_" + a.tag)
    if os.path.exists(out):
        raise SystemExit(out + " exists -- pick a new tag")
    os.makedirs(out)
    fix = a.mode == "fix"
    text = f"Salem {time.strftime('%Y-%m-%d %H:%M')} {prof['title']} hidden-object detector run {a.tag} ({a.mode}; live exe read-only, run folder only)"
    ok, st = take_lock(prof, text)
    if not ok:
        raise SystemExit("lock not free: " + st)
    log = open(os.path.join(out, "hidden_objects_run.log"), "a", encoding="utf-8")
    def say(**kw):
        kw["t"] = time.strftime("%H:%M:%S"); log.write(json.dumps(kw) + "\n"); log.flush(); print(json.dumps(kw), flush=True)
    try:
        cwd_cache = os.path.join(out, "run", "sandbox", "cwd", "shadercache")
        os.makedirs(cwd_cache, exist_ok=True)
        if a.warm_from:
            n = 0
            for p in glob.glob(os.path.join(a.warm_from, "*.sfsc")):
                with open(p, "rb") as s, open(os.path.join(cwd_cache, os.path.basename(p)), "wb") as d:
                    d.write(s.read()); n += 1
            say(warm_seeded=n, src=a.warm_from)
        cache_before = sorted(os.path.basename(p) for p in glob.glob(os.path.join(cwd_cache, "*.sfsc")))
        ref = prof["claude_tools_dir"]
        samp = subprocess.Popen([sys.executable, "-u", os.path.join(ref, "cull_locator_sampler.py"), "--proc", lv["proc"],
                                 "--out", os.path.join(out, "cullcam.jsonl"), "--raw", os.path.join(out, "raw"),
                                 "--period", "0.05", "--wait", str(int(a.secs + 60))],
                                stdout=open(os.path.join(out, "sampler_stdout.txt"), "w"), stderr=subprocess.STDOUT, cwd=ref)
        envs = [f"{k}={v}" for k, v in lv["env"].items()] + [f"{prof['cull_job']['fix_switch']}={0 if fix else 1}",
                                                             f"PS3_TITLE=SW3Z hidden objects {a.tag}"]
        capdir = None
        if a.rsxcap:
            capdir = os.path.join(out, "rsxcap"); envs += [f"RSX_CAP={a.rsxcap}", f"RSX_CAP_DIR={capdir}"]
        cmd = [sys.executable, "-u", os.path.join(ref, "ref_record.py"), "pc", "--exe", lv["exe"], "--elf", lv["elf"],
               "--game", lv["game_dir"], "--out", os.path.join(out, "run"), "--secs", str(a.secs), "--fps", "2"]
        for e in envs:
            cmd += ["--env", e]
        say(start=True, exe=lv["exe"], env=envs, out=out)
        rr = subprocess.Popen(cmd, stdout=open(os.path.join(out, "ref_record_stdout.txt"), "w"), stderr=subprocess.STDOUT, cwd=ref)
        t0 = time.time(); pf_done = False; located = None
        while rr.poll() is None:
            time.sleep(1)
            if pf_done:
                continue
            so = os.path.join(out, "sampler_stdout.txt")
            if os.path.isfile(so):
                for line in open(so, encoding="utf-8", errors="replace"):
                    if '"located"' in line:
                        try:
                            located = json.loads(line)
                        except ValueError:
                            pass
            raws = run_dir_snapshots(out)
            if located and raws:
                raw = open(raws[0], "rb").read()
                _, ins, outs, counts = parse_snapshot(raw)
                pf = preflight(prof, ins, counts, fix, env=dict(e.split("=", 1) for e in envs))
                rep = build_report(prof, a.tag, {"live": True, "first_snapshot": os.path.basename(raws[0]),
                                                 "located": located, "fix_active": fix,
                                                 "seconds_after_start": round(time.time() - t0, 1)}, pf)
                os.makedirs(os.path.join(out, "preflight"), exist_ok=True)
                topdown_png(pf, os.path.join(out, "preflight", "map_before_play.png"), prof["title"])
                jp, hp = write_report(rep, os.path.join(out, "preflight"))
                say(preflight=pf["by_state"], at_s=round(time.time() - t0, 1), report=jp)
                if not a.no_open:
                    try:
                        os.startfile(hp)
                    except OSError:
                        pass
                pf_done = True
        samp.wait(timeout=a.secs + 120)
        say(run_ended=True, ref_record_rc=rr.returncode)
    finally:
        release_lock(prof, f"free {time.strftime('%Y-%m-%d %H:%M')} (released by Salem after hidden-object run {a.tag}; no game process left by this tool)")
        say(lock="released")
    # final report: pre-flight from the first snapshot + runtime from all + shaders
    snaps = run_dir_snapshots(out)
    if not snaps:
        say(error="no cull-job snapshots: level with cull jobs not reached"); return
    _, ins, outs, counts = parse_snapshot(open(snaps[0], "rb").read())
    pf = preflight(prof, ins, counts, fix, env=dict(e.split("=", 1) for e in envs))
    rt = runtime_pass(prof, [(os.path.basename(p), open(p, "rb").read()) for p in snaps], pf)
    sh = shader_section(prof, capdir, cache_before, cwd_cache, os.path.join(out, "run", "game_stdout.log"), a.tag,
                        prof.get("shaders_db"))
    gl = os.path.join(out, "run", "game_stdout.log")
    jb = sum(1 for line in open(gl, encoding="utf-8", errors="replace") if "saud-jobbss" in line) if os.path.isfile(gl) else None
    rep = build_report(prof, a.tag, {"live": True, "run_dir": out, "first_snapshot": os.path.basename(snaps[0]),
                                     "snapshots": len(snaps), "fix_active": fix, "located": located,
                                     "jobbss_log_lines": jb, "exe": lv["exe"]}, pf, rt, sh)
    topdown_png(pf, os.path.join(out, "map_before_play.png"), prof["title"])
    jp, hp = write_report(rep, out)
    say(final=jp, preflight=pf["by_state"], runtime=rt["by_state_after"], blocked_but_seen=len(rt["blocked_but_seen"]))


def main():
    ap = argparse.ArgumentParser(description="SAUD Hidden Object Detector")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p1 = sp.add_parser("preflight"); p1.add_argument("--title", required=True); p1.add_argument("--snapshot", required=True)
    p1.add_argument("--fix-active", type=int, required=True); p1.add_argument("--out", required=True); p1.add_argument("--tag", default="")
    p2 = sp.add_parser("analyze"); p2.add_argument("--title", required=True); p2.add_argument("--run-dir", required=True)
    p2.add_argument("--fix-active", type=int, required=True); p2.add_argument("--out", required=True)
    p2.add_argument("--tag", default=""); p2.add_argument("--env", action="append")
    p3 = sp.add_parser("run"); p3.add_argument("--title", required=True); p3.add_argument("--mode", choices=["fix", "off"], required=True)
    p3.add_argument("--secs", type=float, default=200); p3.add_argument("--tag", required=True)
    p3.add_argument("--rsxcap", default=""); p3.add_argument("--warm-from", default=""); p3.add_argument("--no-open", action="store_true")
    sp.add_parser("profiles")
    a = ap.parse_args()
    if a.cmd == "profiles":
        for p in sorted(glob.glob(os.path.join(PROFILE_DIR, "*.json"))):
            d = json.load(open(p, encoding="utf-8")); print(d["title"], "-", d["game"], "-", d.get("status", ""))
        return
    prof = load_profile(a.title)
    if not prof.get("cull_job"):
        raise SystemExit(f"{a.title}: {prof.get('status', 'no cull-job profile')}")
    {"preflight": cmd_preflight, "analyze": cmd_analyze, "run": cmd_run}[a.cmd](a, prof)


if __name__ == "__main__":
    main()
