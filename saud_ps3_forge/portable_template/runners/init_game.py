# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
r"""init_game.py - step 1 of the universal workflow: onboard ANY PS3 game into this template.

  python -B runners\init_game.py --title-id BLES00000 --title "Dynasty Warriors: Strikeforce" --elf <EBOOT.elf> --funcmap <funcmap_result.json> [options]

What it does (and nothing else):
  * validates the inputs (title id shape, decrypted ELF magic, files / folders exist) - read-only;
  * builds games\<TITLE_ID>\game_config.toml from games\_template\game_config.toml (refuses to overwrite one unless --force; with --force
    the old file is first copied to game_config.toml.bak_<YYYYMMDD_HHMMSS>, never overwritten);
  * creates the side output folders work\<TITLE_ID>\{p4_out,p5_out,p6_out,classify_out} (side-map workspaces p4_og/p5_og/p6_og are created by the runners);
  * with --copy-elf: copies the ELF to work\<TITLE_ID>\elf_copy\EBOOT_copy.elf (the original is only read) and points paths.elf at the copy;
  * --dry-run: prints exactly what it would do and the generated config, writes NOTHING.
It never deletes, never modifies a game file, never runs a proof. Standard library only. Next step: run_pipeline.py --check, then run_pipeline.py.
Hub tool folders (--hub-dir / --name-verify-dir) that are not given are inherited from the first existing games\*\game_config.toml that has them."""
import argparse
import datetime
import hashlib
import os
import re
import shutil
import sys
import tomllib

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import game_config as GC  # noqa: E402

ROOT = GC.ROOT
TITLE_RE = re.compile(r"^[A-Z]{4}[0-9]{5}$")      # BLES00000, NPUA80480 ...
SIDE_DIRS = ("p4_out", "p5_out", "p6_out", "classify_out")


def toml_lit(v):
    """TOML literal string ('...': backslashes are not escapes); basic string only if the value itself holds a single quote."""
    if "\n" in v or "\r" in v:
        raise ValueError("newline in value")
    if "'" in v:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return "'" + v + "'"


def set_key(text, section, key, value):
    """replace the quoted value of 'key' inside [section] of the template text, keeping the trailing comment"""
    lines = text.split("\n")
    pat = re.compile(r"^(\s*" + re.escape(key) + r"\s*=\s*)(?:'[^']*'|\"(?:[^\"\\]|\\.)*\")(.*)$")
    in_sec = False
    for i, l in enumerate(lines):
        s = l.strip()
        if s.startswith("["):
            in_sec = (not s.startswith("[[")) and s.split("]")[0] == "[" + section
            continue
        if in_sec:
            m = pat.match(l)
            if m:
                lines[i] = m.group(1) + toml_lit(value) + m.group(2)
                return "\n".join(lines)
    raise KeyError("template has no [%s] %s" % (section, key))


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()


def inherit_hub(games_dir):
    """(hub_dir, name_verify_dir, source) from the first existing game config that has both, else ('', '', '')"""
    if not os.path.isdir(games_dir):
        return "", "", ""
    for g in sorted(os.listdir(games_dir)):
        p = os.path.join(games_dir, g, "game_config.toml")
        if g.startswith("_") or not os.path.isfile(p):
            continue
        try:
            c = GC.load(p)
        except GC.ConfigError:
            continue
        h, n = c.hub_tools.hub_dir, c.hub_tools.name_verify_dir
        if h and n and os.path.isfile(os.path.join(h, "hub_funcmap.py")) and os.path.isfile(os.path.join(n, "saud_name_verify.py")):
            return h, n, g
    return "", "", ""


def validate(a):
    """list of problems (read-only)"""
    bad = []
    if not TITLE_RE.match(a.title_id):
        bad.append("--title-id %r must be 4 capital letters + 5 digits (e.g. BLES00000, NPUA80480)" % a.title_id)
    if not a.title.strip():
        bad.append("--title is empty")
    if not os.path.isfile(a.elf):
        bad.append("--elf not found: %s" % a.elf)
    else:
        with open(a.elf, "rb") as f:
            if f.read(4) != b"\x7fELF":
                bad.append("--elf is not an ELF file (need the decrypted EBOOT.elf): %s" % a.elf)
    if not os.path.isfile(a.funcmap):
        bad.append("--funcmap not found: %s" % a.funcmap)
    for flag, p, kind in (("--labels-scan", a.labels_scan, "file"), ("--recompiled-cpp-dir", a.recompiled_cpp_dir, "dir"), ("--rc-exe", a.rc_exe, "file"),
                          ("--hub-dir", a.hub_dir, "dir"), ("--name-verify-dir", a.name_verify_dir, "dir"), ("--verified-tables", a.verified_tables, "file")):
        if p and not (os.path.isdir(p) if kind == "dir" else os.path.isfile(p)):
            bad.append("%s not found: %s" % (flag, p))
    if a.hub_dir and os.path.isdir(a.hub_dir) and not os.path.isfile(os.path.join(a.hub_dir, "hub_funcmap.py")):
        bad.append("--hub-dir has no hub_funcmap.py: %s" % a.hub_dir)
    if a.name_verify_dir and os.path.isdir(a.name_verify_dir) and not os.path.isfile(os.path.join(a.name_verify_dir, "saud_name_verify.py")):
        bad.append("--name-verify-dir has no saud_name_verify.py: %s" % a.name_verify_dir)
    for p in (a.title, a.elf, a.funcmap):
        if "\n" in p or "\r" in p:
            bad.append("newline in an argument")
    return bad


def build_config(a, root=ROOT, elf_path=None, now=None):
    """-> (config_text, notes). Pure: reads the template + hub inheritance, writes nothing."""
    with open(os.path.join(root, "games", "_template", "game_config.toml"), encoding="utf-8") as f:
        text = f.read()
    notes = []
    key = a.key or a.title_id
    hub, nv, src = a.hub_dir, a.name_verify_dir, ""
    if not hub or not nv:
        ih, inv, src = inherit_hub(os.path.join(root, "games"))
        if not hub and ih:
            hub = ih
        if not nv and inv:
            nv = inv
        if src:
            notes.append("hub tool folders not given: inherited from games\\%s" % src)
        elif not hub or not nv:
            notes.append("WARNING: no hub_dir / name_verify_dir given and none to inherit - fill [hub_tools] before running p4/p5/p6")
    vals = [("game", "title_id", a.title_id), ("game", "title", a.title.strip()), ("game", "key", key),
            ("paths", "elf", elf_path or a.elf), ("paths", "funcmap", a.funcmap), ("paths", "labels_scan", a.labels_scan),
            ("paths", "recompiled_cpp_dir", a.recompiled_cpp_dir), ("paths", "rc_exe", a.rc_exe),
            ("funcmaps", "original_map", a.funcmap),
            ("hub_tools", "hub_dir", hub), ("hub_tools", "name_verify_dir", nv), ("hub_tools", "verified_tables", a.verified_tables)]
    for sec, k, v in vals:
        if v:
            text = set_key(text, sec, k, v if sec == "game" else os.path.abspath(v))
    stamp = (now or datetime.datetime.now()).strftime("%Y-%m-%d %H:%M")
    lines = text.split("\n")
    lines.insert(1, "# Generated by runners\\init_game.py on %s (Asia/Kuwait) for %s. Inputs are only READ; side workspaces live in work\\%s\\." % (stamp, a.title_id, a.title_id))
    lines.insert(2, "# p4/p5/p6 og_dir/out_dir are '' on purpose = universal defaults (code runners\\og_portable, side maps + results under work\\%s\\)." % a.title_id)
    return "\n".join(lines), notes


def parser():
    ap = argparse.ArgumentParser(description="Onboard ANY PS3 game: create games/<TITLE_ID>/game_config.toml + side output folders (never touches the original files).")
    ap.add_argument("--title-id", required=True, metavar="ID", help="e.g. BLES00000 or NPUA80480")
    ap.add_argument("--title", required=True, help="human title of the game")
    ap.add_argument("--elf", required=True, help="decrypted EBOOT.elf (read-only; use --copy-elf to work on a copy)")
    ap.add_argument("--funcmap", required=True, help="the game's function map json (hub funcmap_result.json); copied into a side map by the runners")
    ap.add_argument("--key", default="", help="hub_cache key if it differs from the title id (default: the title id)")
    ap.add_argument("--labels-scan", default="", help="optional funcmap_scan.json")
    ap.add_argument("--recompiled-cpp-dir", default="", help="folder with the lifted C++ (func_XXXXXXXX); needed by p4/p5/p6")
    ap.add_argument("--rc-exe", default="", help="optional release-candidate exe (hashed before/after, never modified)")
    ap.add_argument("--hub-dir", default="", help="folder with hub_funcmap.py (default: inherited from an existing game config)")
    ap.add_argument("--name-verify-dir", default="", help="folder with saud_name_verify.py (default: inherited)")
    ap.add_argument("--verified-tables", default="", help="optional hand-verified jump tables json ('' = none, 0 tables)")
    ap.add_argument("--copy-elf", action="store_true", help="copy the ELF to work/<TITLE_ID>/elf_copy/EBOOT_copy.elf and use the copy")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and the generated config; write nothing")
    ap.add_argument("--force", action="store_true", help="replace an existing game_config.toml (the old one is backed up first)")
    return ap


def main(argv=None, root=ROOT):
    a = parser().parse_args(argv)
    bad = validate(a)
    if bad:
        print("init_game: cannot continue:\n  - " + "\n  - ".join(bad))
        return 2
    cfg_dir = os.path.join(root, "games", a.title_id)
    cfg_path = os.path.join(cfg_dir, "game_config.toml")
    work = os.path.join(root, "work", a.title_id)
    elf_dst = os.path.join(work, "elf_copy", "EBOOT_copy.elf")
    actions = []
    if os.path.exists(cfg_path):
        if not a.force:
            print("init_game: %s already exists. Refusing to overwrite (use --force; the old file is backed up first)." % cfg_path)
            return 3
        bak = cfg_path + ".bak_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        if os.path.exists(bak):
            print("init_game: backup name already exists: %s" % bak)
            return 3
        actions.append(("backup", cfg_path, bak))
    if a.copy_elf:
        if os.path.exists(elf_dst):
            print("init_game: %s already exists; not overwriting it (remove --copy-elf to use the original path, or pick that copy with --elf)." % elf_dst)
            return 3
        actions.append(("copy-elf", a.elf, elf_dst))
    try:
        text, notes = build_config(a, root, elf_path=elf_dst if a.copy_elf else None)
        raw = tomllib.loads(text)
        cfg = GC.GameConfig(cfg_path, raw)          # full schema validation in memory (nothing written yet)
    except (KeyError, ValueError, tomllib.TOMLDecodeError, GC.ConfigError) as e:
        print("init_game: generated config is invalid: %s" % e)
        return 4
    for d in SIDE_DIRS:
        actions.append(("mkdir", os.path.join(work, d)))
    actions.append(("write", cfg_path))
    print("init_game %s - %s%s" % (a.title_id, a.title, "   [DRY RUN: nothing is written]" if a.dry_run else ""))
    for n in notes:
        print("  note:", n)
    for act in actions:
        print("  would " + " -> ".join(act) if a.dry_run else "  " + " -> ".join(act))
    miss = {st: cfg.unfilled(st) for st in ("p4", "p5", "p6")}
    print("  still empty for p4: %s" % (", ".join(miss["p4"]) or "nothing - p4/p5/p6 are ready"))
    for f in cfg.fallbacks:
        print("  fallback:", f)
    if a.dry_run:
        print("--- generated game_config.toml (first 40 lines) ---")
        print("\n".join(text.split("\n")[:40]))
        return 0
    for act in actions:
        if act[0] == "backup":
            shutil.copy2(act[1], act[2])
        elif act[0] == "copy-elf":
            os.makedirs(os.path.dirname(act[2]), exist_ok=True)
            shutil.copy2(act[1], act[2])
            if sha256(act[1]) != sha256(act[2]):
                print("init_game: ELF copy hash mismatch!")
                return 5
        elif act[0] == "mkdir":
            os.makedirs(act[1], exist_ok=True)
        elif act[0] == "write":
            os.makedirs(os.path.dirname(act[1]), exist_ok=True)
            with open(act[1], "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
    print("done. Next:\n  python -B runners\\run_pipeline.py --config games\\%s\\game_config.toml --check\n  python -B runners\\run_pipeline.py --config games\\%s\\game_config.toml --stages p4,p5,p6" % (a.title_id, a.title_id))
    return 0


if __name__ == "__main__":
    sys.exit(main())
