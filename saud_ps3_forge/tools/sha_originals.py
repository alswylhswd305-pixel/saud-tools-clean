# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""SHA-256 of every original this pass must not change (read-only).

Usage: python -I sha_originals.py <out.json>
Writes one JSON with path -> sha256 (upper hex) and size. Never writes anywhere
else; refuses to overwrite an existing output file.
"""
import hashlib, json, os, sys, time

FORGE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge")
SPLIT = FORGE + r"\side_split_20261213"
ORIGINALS = [
    FORGE + r"\side_overnight_20261213\push3\funcmap_result_push3.json",
    FORGE + r"\side_overnight_20261213\push2\funcmap_result_push2.json",
    FORGE + r"\side_overnight_20261213\funcmap_result_overnight.json",
    FORGE + r"\side_ghidra_20261213\funcmap_result_bctrl_after_cascade.json",
    FORGE + r"\SAUD_Sword_Unified_20261211\hub_cache\BCES00301_c7ac8b\funcmap_result.json",
    os.path.expandvars(r"%SAUD_WORK_DIR%\release_candidate\SAUD_PS3_BCES00301_rc1.exe"),
    FORGE + r"\side_4tool_json_stage_20261213\EBOOT_side_copy.elf",
    FORGE + r"\config.toml",
    SPLIT + r"\split_salem_half1.json",
    SPLIT + r"\split_hermes_half2.json",
    SPLIT + r"\split_verify.json",
    SPLIT + r"\make_split.py",
    SPLIT + r"\SPLIT_PLAN_50_50.md",
    # added 2026-12-13 18:05 (read-only inputs of the engine copy)
    os.path.expandvars(r"%SAUD_CODEX_DIR%\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\elf\EBOOT.elf"),
    FORGE + r"\side_overnight_20261213\push3\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    os.path.expandvars(r"%SAUD_WORK_DIR%\ratchet_fixall_20261211\hub\hub_funcmap.py"),
    os.path.expandvars(r"%SAUD_WORK_DIR%\name_verify_20261210\saud_name_verify.py"),
    FORGE + r"\forge\mcp_server.py",
    FORGE + r"\forge\jumptables.py",
    # added 2026-12-13 pass 2: pass-1 results become read-only inputs of pass 2
    FORGE + r"\side_claude_yellow_20261213\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    FORGE + r"\side_claude_yellow_20261213\engine\out\p4_attempts_20261213_180843.jsonl",
    FORGE + r"\side_claude_yellow_20261213\engine\out\P4_SUMMARY_20261213_180843.json",
    FORGE + r"\side_claude_yellow_20261213\classify\yellow_classification.json",
    # added 2026-12-13 pass 3: pass-2 results become read-only inputs of pass 3
    FORGE + r"\side_claude_yellow_20261213\pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json",
    FORGE + r"\side_claude_yellow_20261213\pass2\engine\out\p5_attempts_20261213_190105.jsonl",
    FORGE + r"\side_claude_yellow_20261213\pass2\engine\out\P5_SUMMARY_20261213_190105.json",
    FORGE + r"\side_claude_yellow_20261213\pass2\classify\yellow_classification.json",
    FORGE + r"\side_claude_yellow_20261213\pass2\reports\PASS2_REPORT_20261213.md",
]
RECOMP = os.path.expandvars(r"%SAUD_CODEX_DIR%\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\project\recompiled")
SALEM_OUT = SPLIT + r"\salem_out"


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()


def main(out):
    if os.path.exists(out):
        sys.exit("refuse: %s exists" % out)
    files = list(ORIGINALS)
    for root, _, names in os.walk(SALEM_OUT):
        for n in sorted(names):
            files.append(os.path.join(root, n))
    if os.path.isdir(RECOMP):                       # lifted C++ (game conversion files, read only)
        files += [os.path.join(RECOMP, n) for n in sorted(os.listdir(RECOMP)) if n.startswith("ppu_recomp_") and n.endswith(".cpp")]
    res = {"taken": time.strftime("%Y-%m-%d %H:%M:%S"), "files": {}}
    for p in files:
        if os.path.isfile(p):
            res["files"][p] = {"sha256": sha(p), "size": os.path.getsize(p)}
        else:
            res["files"][p] = {"missing": True}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print(len(res["files"]), "files hashed ->", out)


if __name__ == "__main__":
    main(sys.argv[1])
