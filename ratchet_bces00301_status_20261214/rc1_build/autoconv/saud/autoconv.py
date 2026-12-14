"""saud.autoconv -- SAUD PS3 AutoConverter: one engine, one button.

  python -m saud convert SOURCE [--work DIR] [--max-attempts N] [--budget-min M] [--test-seconds S]
  (GUI: SAUD_PS3_AutoConverter.vbs / python -m saud.autoconv_gui)

SOURCE is a PS3 disc ISO, a PSN package (.pkg, with its .rap license beside it), a game folder (holding PS3_GAME or USRDIR),
a PS3_GAME folder, a PSN/HDD game folder (PARAM.SFO + USRDIR/EBOOT.BIN, e.g. dev_hdd0/game/NPUA80480), or a folder that
contains one of those. A .pkg is extracted first (saud.pkg: PKG container AES-128-CTR, into <work>/pkg_extract/<TITLE_ID>);
.rap files found beside it (or in an exdata subfolder) are copied into the RPCS3 decrypter's dev_hdd0/home/00000001/exdata
so the NPDRM EBOOT.BIN can be decrypted automatically.

Stages (each wraps an existing tool; nothing is launched by hand):
  preflight  toolchain + disk + input checks                       (saud.toolchain paths, Strikeforce build.ps1 toolchain)
  analyze    PARAM.SFO, file inventory, EBOOT/SELF header           (read-only ISO9660 reader, 2026-10-28 inspection code)
  extract    copy EBOOT.BIN + executables into the work folder      (sha-256 checked, source checked unchanged)
  decrypt    ELF as is | debug fSELF -> ps3recomp unfself.py | retail SELF -> supplied/EBOOT.elf, else the owner's own
             RPCS3 'rpcs3.exe --decrypt' on a work copy (owner approval 2026-12-02; external tool at conversion time only,
             GPL-2.0, never linked or shipped; the converted exe does not need RPCS3). Every ELF is validated against the
             SELF's own plaintext ELF header + program headers. No keys or decryption code in this engine.
  load       ps3recomp tools/ppu_loader.py   (functions, imports, TOC)
  project    ps3recomp templates/project copied into the work folder
  lift       ps3recomp tools/ppu_lifter.py --functions --hle-stubs + gen_hle_nids.py --all
  spu        ps3recomp tools/build_spu_workloads.py (embedded SPU programs)
  build      cmake + ninja + clang-cl (the Strikeforce toolchain)
  run_test   one sandboxed boot test (single instance, own saves folder, time-boxed) + milestone verdict

After every failure: the fix memory (saud.fixmemory) is consulted first; an automatic fix is applied and the stage is
re-run, bounded by --max-attempts per stage and --budget-min for the whole run. A fix becomes 'proven' only when the
re-run passes and the signature is gone. Anything the engine cannot solve -> it stops, saves state (Convert again resumes
from that stage) and writes reports/<run>/report.md + report.json.

Safety: the source is only ever opened read-only and its size+mtime are checked unchanged at the end of every run; all
writes go to the work folder; Strikeforce builds (sfauto/exe_copies), stable_backups, saves and launchers are never
touched; no game is started while another game process is running; only processes this engine started are stopped.
"""
import argparse, collections, ctypes, datetime, hashlib, json, os, re, shutil, struct, subprocess, sys, threading, time

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))           # SAUD_Universal_Recomp
PROJECT_ROOT = os.path.dirname(WS)                                          # ps3recomp-v020-test
PS3RECOMP = os.path.join(PROJECT_ROOT, "ps3recomp")
SF_TOOLS = os.path.join(PROJECT_ROOT, "sfauto", "tools")      # Strikeforce analyzers, run read-only by _run_analyzers
DEFAULT_WORK = os.path.join(os.path.dirname(PROJECT_ROOT), "SAUD_PS3_AutoConverter_work")
STAGES = ["preflight", "analyze", "extract", "decrypt", "load", "project", "lift", "spu", "build", "run_test", "play_test",
          "features", "system_ui"]
# boot milestones, in the order a healthy boot reaches them (score = how many)
MILESTONES = [("elf_loaded", r"\[ppu\] loaded \d+ PT_LOAD"), ("guest_running", r"\[ppu\] run: code"),
              ("hle_calls", r"\[HLE\]|^\[cell\w+\] \w+\("), ("spu_images", r"_sys_spu_image_import"),
              ("gcm_init", r"_cellGcmInitBody"), ("window", r"backend init OK"),
              ("flips", r"^\[flip\] \d+ at|SetConvertAndFlip|\[flipword\]")]
# doubling-law explorer knob space: only switches that exist in the SHARED ps3recomp runtime (checked 2026-12-02);
# the SF_* knobs of sfauto.py live in the Strikeforce port and do not exist in a new game's build
GENERIC_KNOBS = {"PS3_GAME_FREE_SPACE_RAW": [None, "1"], "MSGDIALOG_ANSWER": [None, "yes", "no"],
                 "MSGDIALOG_AUTODISMISS_MS": [None, "500"],   # PS3_HLE_UNRESOLVED is fixed to "fail" (no fake success)
                 "SPU_INTERP_UNLIFTED": [None, "1"], "SPU_INTERP_MISS": [None, "1"]}
# SAUD feature layer = the runtime-level components of the Strikeforce rc18 build (source + patch chain)
FEATURE_MANIFEST = os.path.join(PROJECT_ROOT, "sfauto", "fixN52_live_rscale", "rc18.json")
FEATURE_SWAPS = {"backend": "libs/video/rsx_d3d12_backend.c", "cellPad": "libs/input/cellPad.c"}
FEATURE_ADDS = ["osk_native", "cellOskDialog", "cellSaveData"]
# SAUD HLE pack: runtime HLE gaps of ps3recomp v0.20 fixed in the Strikeforce port, snapshot in hle_pack/ (MANIFEST.json)
HLE_PACK = os.path.join(WS, "hle_pack")
PLAY_JUDGE_VERSION = 6     # 2 = audio core, movie sound measured, driver presses on animated screens; 3 = saves in the
                           # clean save folder + SAVE/LOAD complete, dialogs, frozen-picture detection; 4 = 420 s window
                           # 5 = unsupported functions listed, PS3_HLE_UNRESOLVED=fail (2026-12-02)
JUDGE_VERSION = 2         # 2 = a boot passes only with presented frames (flips >= 30, rendered > 0), not with a window
BASELINE_ACTIONS = {"hle_pack", "tool_pythonpath", "runtime_layer"}   # proven generic fixes of these kinds are pre-applied
# fix kinds that can be applied together before ONE rebuild (independent: each changes a different input)
BATCHABLE = {"hle_pack", "runtime_layer", "spu_lift_runtime_dumps", "spu_lift_runtime_modules", "spu_register_dataword_partials", "spu_lift_overlays",
             "set_env", "set_env_dev_flash", "tool_pythonpath", "add_cflag"}
# SAUD runtime layer: patched runtime objects of the Strikeforce STABLE build n22, linked in front of the SDK library
RUNTIME_LAYER = os.path.join(WS, "runtime_layer")
# SAUD System UI (stage system_ui, ON by default since 2026-12-02; --no-system-ui / the GUI box turns it off): a
# PORT_EXTENSIONS build extension, see system_ui/README.md. The base build (build/, runtime_layer, HLE pack,
# SAUD_FEATURES=OFF) is not changed by it; it builds its own exe in build_system_ui/, and once that exe boots it is the
# one PLAY_<ID>.bat starts (PLAY_<ID>_Base.bat = the base exe without the overlay)
SYSTEM_UI_EXT = os.path.join(WS, "system_ui", "saud_system_ui.cmake")
# SDL3 (official 3.4.20 x64 release, the same file the Strikeforce game ships): the runtime layer's cellPad ([sf-sdl3])
# loads SDL3.dll from next to the exe for DualSense / DualShock 4 / other non-XInput pads, else XInput pads only.
# Copied next to the System UI exe only (the base exe is unchanged); SF_SDL3_OFF=1 switches it off at run time.
def system_ui_src_hash():
    """system_ui/ sources + build extension + SDL3.dll: an exe built from other inputs is rebuilt (no manual step)."""
    h = hashlib.sha256()
    d = os.path.join(WS, "system_ui")
    for root, dirs, fs in os.walk(d):
        dirs[:] = sorted(x for x in dirs if x != "tests")
        for f in sorted(fs):
            if f.endswith((".cpp", ".h", ".cmake")) and ".bak" not in f:
                p = os.path.join(root, f)
                h.update(os.path.relpath(p, d).replace("\\", "/").encode())
                with open(p, "rb") as fh:
                    h.update(fh.read())
    if os.path.isfile(SDL3_DLL):
        h.update(b"SDL3.dll"); h.update(str(os.path.getsize(SDL3_DLL)).encode())
    return h.hexdigest()[:16]


SDL3_DLL = os.path.join(PROJECT_ROOT, "sfauto", "third_party", "SDL3-3.4.20", "SDL3-3.4.20", "lib", "x64", "SDL3.dll")
STAGE_AR = {"preflight": "Check tools", "analyze": "Analyze game", "extract": "Copy executables",
            "decrypt": "Decrypt EBOOT", "load": "Read functions and imports", "project": "Create build project",
            "lift": "Lift PPU code to C++", "spu": "Lift SPU programs", "build": "Build (exe)",
            "run_test": "Boot and test", "play_test": "Play test (graphics, audio, controls, saves, stability, speed, battles)",
            "features": "SAUD feature layer (F10, 4K, HDR, controls, audio)",
            "system_ui": "SAUD System UI (quick menu, dialogs, on-screen keyboard, saves, trophies)"}
DEFAULT_TIMEOUT = {"preflight": 120, "analyze": 900, "extract": 1800, "decrypt": 900, "load": 1800, "project": 300,
                   "lift": 7200, "spu": 3600, "build": 10800, "run_test": 600, "play_test": 900, "features": 10800,
                   "system_ui": 10800}
PAD = {"CROSS": 0x4000, "CIRCLE": 0x2000, "START": 0x0008, "DOWN": 0x0040, "UP": 0x0010, "TRIANGLE": 0x1000}
JP_PREFIXES = ("BLJM", "BCJS", "BLJS", "NPJB", "BCAS", "BLAS", "NPJA")       # Japan/Asia releases confirm with CIRCLE
GAME_PROCESSES = ("MyGameRecomp.exe", "rpcs3.exe")           # any of these running = another game instance
PROTECTED = [os.path.join(PROJECT_ROOT, p) for p in ("sfauto", "stable_backups", "port", "vfs", "play_cwd", "play_logs")]
MIN_FREE_GB = 15
BELOW_NORMAL, IDLE, NO_WINDOW = 0x00004000, 0x00000040, 0x08000000

# Tool locations (2026-12-04): an environment variable wins (SAUD_CLANG_CL, SAUD_CMAKE, SAUD_NINJA, SAUD_VCVARS,
# SAUD_DEV_FLASH), then the known install folders -- relative to the user's home folder, never a hard-coded user name --
# then PATH (find_tool). Same locations as before on the owner's PC.
HOME = os.path.expanduser("~")
TOOLS = {
    "python": [os.path.join(os.path.dirname(sys.executable), "python.exe"), sys.executable],
    "clang_cl": [os.environ.get("SAUD_CLANG_CL"), os.path.join(HOME, "Documents", "Codex", "2026-10-28", "task", "llvm_portable",
                 "unpacked", "clang+llvm-23.1.4-x86_64-pc-windows-msvc", "bin", "clang-cl.exe")],
    "cmake": [os.environ.get("SAUD_CMAKE"), os.path.join(HOME, "Documents", "Codex", "2026-11-01", "aldad-1-2-3-timeout-4-3", "outputs",
              "PS3AIWorkbench", "tools", "native", "cmake", "bin", "cmake.exe")],
    "ninja": [os.environ.get("SAUD_NINJA"), os.path.join(HOME, "Documents", "Codex", "2026-11-01", "aldad-1-2-3-timeout-4-3", "outputs",
              "PS3AIWorkbench", "tools", "native", "ninja", "ninja.exe")],
    "vcvars": [os.environ.get("SAUD_VCVARS"),
               r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
               r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"],
    "dev_flash": [os.environ.get("SAUD_DEV_FLASH"), os.path.join(HOME, "Downloads", "rpcs3-v0.0.40-19155-ec989781_win64_msvc", "dev_flash")],
}


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def free_gb(path):
    return shutil.disk_usage(path).free / 2**30


def find_tool(name):
    for p in TOOLS.get(name, []):
        if p and os.path.exists(p):
            return p
    w = shutil.which({"clang_cl": "clang-cl", "python": "python"}.get(name, name))
    return w


RPCS3_CANDIDATES = [r"C:\ps3\rpcs3-v0.0.42-19695-a6d07c0e_win64_msvc\rpcs3.exe", os.path.join(HOME, "Games", "RPCS3", "rpcs3.exe"),
                    os.path.join(HOME, "Downloads", "rpcs3-v0.0.40-19155-ec989781_win64_msvc", "rpcs3.exe")]


def find_rpcs3():
    """the owner's RPCS3 folder install (rpcs3.exe with its Qt DLLs beside it); SAUD_RPCS3 overrides"""
    import glob
    c = [os.environ.get("SAUD_RPCS3", "")] + RPCS3_CANDIDATES + sorted(glob.glob(r"C:\ps3\rpcs3-*\rpcs3.exe"), reverse=True) + \
        sorted(glob.glob(os.path.expanduser(r"~\Downloads\rpcs3-*\rpcs3.exe")), reverse=True)
    for p in c:
        if p and os.path.isfile(p) and os.path.isfile(os.path.join(os.path.dirname(p), "Qt6Core.dll")):
            return p
    return None


def running_games():
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20,
                             creationflags=NO_WINDOW).stdout
    except Exception:
        return []
    hits = []
    for line in out.splitlines():
        parts = [x.strip('"') for x in line.split('","')]
        if len(parts) > 1 and (parts[0] in GAME_PROCESSES or parts[0].upper().startswith("SAUD_PS3_")):
            hits.append(f"{parts[0]} (pid {parts[1]})")
    return hits


def is_protected(path):
    p = os.path.normcase(os.path.abspath(path))
    return any(p == os.path.normcase(x) or p.startswith(os.path.normcase(x) + os.sep) for x in PROTECTED)


def is_ps3_game_folder(path):
    """True if path is a PS3 game folder (PARAM.SFO, USRDIR, or a child PS3_GAME)."""
    if not path or not os.path.isdir(path):
        return False
    if os.path.isfile(os.path.join(path, "PARAM.SFO")):
        return True
    if os.path.isdir(os.path.join(path, "USRDIR")):
        return True
    if os.path.isdir(os.path.join(path, "PS3_GAME")):
        return True
    return False


GAME_FILE_EXTS = (".iso", ".pkg")       # game image files the engine accepts: disc ISO, PSN package


def _is_game_file(name):
    return name.lower().endswith(GAME_FILE_EXTS)


def _file_kind(path):
    return "PKG" if path.lower().endswith(".pkg") else "ISO"


def _list_game_candidates(folder):
    """ISO / PKG files and PS3 game folders directly inside folder (no deep walk)."""
    isos, games = [], []
    try:
        names = os.listdir(folder)
    except OSError:
        return isos, games
    for name in names:
        p = os.path.join(folder, name)
        try:
            if os.path.isfile(p) and _is_game_file(name):
                isos.append(p)
            elif os.path.isdir(p) and is_ps3_game_folder(p):
                games.append(p)
        except OSError:
            continue
    return isos, games


def _iso_matches_folder(iso_path, folder):
    stem = os.path.splitext(os.path.basename(iso_path))[0].lower()
    name = os.path.basename(folder).lower()
    return stem == name or name in stem or stem in name


def resolve_game_source(path):
    """Resolve a user-picked path to an ISO file or a PS3 game folder.

    Accepts a .iso or .pkg file, a PS3_GAME / USRDIR / PARAM.SFO folder, or a folder that
    contains one of those (the folder itself, or one level down). If nothing
    matches, the original path is returned unchanged so callers and tests keep
    working. Returns (resolved_path, note_or_None).
    """
    if not path:
        return path, None
    path = os.path.abspath(path)
    if os.path.isfile(path) and _is_game_file(path):
        return path, None
    if not os.path.isdir(path):
        return path, None
    if is_ps3_game_folder(path):
        return path, None

    def pick(isos, games, folder):
        if len(isos) == 1 and not games:
            return isos[0], "Using the %s inside this folder: %s" % (_file_kind(isos[0]), isos[0])
        if len(games) == 1 and not isos:
            return games[0], "Using the PS3 game folder inside: %s" % games[0]
        if len(isos) == 1 and len(games) == 1:
            if _iso_matches_folder(isos[0], folder):
                return isos[0], "Using the %s inside this folder: %s" % (_file_kind(isos[0]), isos[0])
            return games[0], "Using the PS3 game folder inside: %s" % games[0]
        if len(isos) > 1:
            matches = [p for p in isos if _iso_matches_folder(p, folder)]
            if len(matches) == 1:
                return matches[0], "Using the %s that matches the folder name: %s" % (_file_kind(matches[0]), matches[0])
            if not games and all(p.lower().endswith(".pkg") for p in isos):
                # game package + update/DLC packages side by side: the full game is the largest one
                big = max(isos, key=lambda p: os.path.getsize(p))
                return big, "Using the largest PKG in this folder (the full game): %s" % big
        return None

    chosen = pick(*_list_game_candidates(path), path)
    if chosen:
        return chosen

    # one more level, only when the folder itself had no candidates
    try:
        subdirs = [os.path.join(path, n) for n in os.listdir(path) if os.path.isdir(os.path.join(path, n))]
    except OSError:
        subdirs = []
    if 0 < len(subdirs) <= 8:
        all_isos, all_games = [], []
        for d in subdirs:
            isos, games = _list_game_candidates(d)
            all_isos.extend(isos)
            all_games.extend(games)
        chosen = pick(all_isos, all_games, path)
        if chosen:
            return chosen
    return path, None


def default_scan_roots():
    """Common folders to scan for PS3 games (Downloads, Documents, Desktop)."""
    home = os.path.expanduser("~")
    cands = [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "OneDrive", "Desktop"),
        os.path.join(home, "OneDrive", "Downloads"),
        os.path.join(home, "OneDrive", "Documents"),
    ]
    out, seen = [], set()
    for p in cands:
        n = os.path.normcase(os.path.abspath(p)) if os.path.isdir(p) else None
        if n and n not in seen:
            seen.add(n)
            out.append(os.path.abspath(p))
    return out


_SCAN_SKIP = {".git", "__pycache__", "node_modules", "sfauto", "stable_backups", "vfs", "play_cwd",
              "play_logs", "AppData", "Windows", "build", "sm_out", "faces_work", "$Recycle.Bin",
              "System Volume Information", "Codex"}


def scan_ps3_games(roots, max_depth=3, max_dirs=2000):
    """Find .iso / .pkg files and PS3 game folders under roots. Returns a list of
    dicts {path, kind ('ISO', 'PKG' or 'FOLDER'), name}, shallow and skip-list limited.
    """
    found, seen = [], set()
    visited = 0
    if isinstance(roots, (str, bytes)):
        roots = [roots]

    def add(kind, p):
        n = os.path.normcase(os.path.abspath(p))
        if n in seen:
            return
        seen.add(n)
        found.append({"path": os.path.abspath(p), "kind": kind, "name": os.path.basename(p)})

    for root in roots or []:
        if not root or not os.path.isdir(root):
            continue
        if is_protected(root):
            continue
        stack = [(os.path.abspath(root), 0)]
        while stack:
            folder, depth = stack.pop()
            visited += 1
            if visited > max_dirs:
                break
            if is_protected(folder):
                continue
            if is_ps3_game_folder(folder):
                add("FOLDER", folder)
                continue
            try:
                names = os.listdir(folder)
            except OSError:
                continue
            for name in names:
                p = os.path.join(folder, name)
                try:
                    if os.path.isfile(p) and _is_game_file(name):
                        add(_file_kind(p), p)
                    elif os.path.isdir(p):
                        if name in _SCAN_SKIP or name.startswith("."):
                            continue
                        if depth < max_depth:
                            stack.append((p, depth + 1))
                except OSError:
                    continue
    found.sort(key=lambda r: (r["kind"], r["name"].lower(), r["path"].lower()))
    return found


# ================================================================================================= read-only game source
class IsoImage:
    """read-only ISO9660 reader (from the 2026-10-28 Strikeforce inspection code, same project)"""
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.size = os.path.getsize(path)
        self.f = open(path, "rb")

    def close(self):
        self.f.close()

    def read(self, off, n):
        if off < 0 or n < 0 or off + n > self.size:
            raise ValueError(f"read outside image {off}+{n}")
        self.f.seek(off)
        b = self.f.read(n)
        if len(b) != n:
            raise ValueError("truncated image read")
        return b

    def tree(self):
        pvd = self.read(16 * 2048, 2048)
        if pvd[:7] != b"\x01CD001\x01":
            raise ValueError("not an ISO9660 image (no primary volume descriptor)")
        if struct.unpack_from("<H", pvd, 128)[0] != 2048:
            raise ValueError("only 2048-byte blocks are supported")
        root_lba, root_size = struct.unpack_from("<I", pvd, 158)[0], struct.unpack_from("<I", pvd, 166)[0]
        # [saud-joliet] 2026-12-04 (BCES00301): ISO9660 level-1/2 names turn every dot but the last into '_'
        # ('frontend.us.tp' -> 'FRONTEND_US.TP'), so the game's opens failed. When the image has a Joliet SVD the
        # real names are read from it (same extents). SAUD_ISO_JOLIET_OFF=1 = the old ISO9660 names.
        joliet = False
        if os.environ.get("SAUD_ISO_JOLIET_OFF") != "1":
            for _s in range(17, 32):
                _d = self.read(_s * 2048, 2048)
                if _d[1:6] != b"CD001" or _d[0] == 255:
                    break
                if _d[0] == 2 and _d[88:91] in (b"%/@", b"%/C", b"%/E") and struct.unpack_from("<H", _d, 128)[0] == 2048:
                    root_lba, root_size = struct.unpack_from("<I", _d, 158)[0], struct.unpack_from("<I", _d, 166)[0]
                    joliet = True
                    break
        self.joliet = joliet
        files, seen = {}, set()

        def walk(lba, size, parent):
            if (lba, size) in seen or size > 32 << 20:
                raise ValueError("bad directory extent")
            seen.add((lba, size))
            b = self.read(lba * 2048, size)
            pos, pending = 0, None
            while pos < len(b):
                ln = b[pos]
                if not ln:
                    pos = (pos // 2048 + 1) * 2048
                    continue
                r = b[pos:pos + ln]; pos += ln
                nl = r[32]; raw = r[33:33 + nl]
                if raw in (b"\0", b"\1"):
                    continue
                name = raw.decode("utf-16-be", "replace") if joliet else raw.decode("ascii", "replace")
                if name.endswith(";1"):
                    name = name[:-2]
                ext, cnt, flags = struct.unpack_from("<I", r, 2)[0], struct.unpack_from("<I", r, 10)[0], r[25]
                path = f"{parent}/{name}" if parent else name
                item = dict(path=path, size=cnt, dir=bool(flags & 2), extents=[(ext * 2048, cnt)])
                if pending:
                    pending["extents"] += item["extents"]; pending["size"] += cnt; item = pending
                if flags & 0x80 and not item["dir"]:
                    pending = item
                    continue
                pending = None
                files[path] = item
                if item["dir"]:
                    walk(ext, cnt, path)
        walk(root_lba, root_size, "")
        return files

    def read_file(self, item, off=0, n=None):
        n = item["size"] - off if n is None else n
        out = []
        for eo, es in item["extents"]:
            if off >= es:
                off -= es
                continue
            take = min(n, es - off)
            out.append(self.read(eo + off, take)); n -= take; off = 0
            if not n:
                break
        return b"".join(out)

    def copy_file(self, item, dest, chunk=8 << 20):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        h = hashlib.sha256()
        with open(dest, "wb") as o:
            for eo, es in item["extents"]:
                done = 0
                while done < es:
                    b = self.read(eo + done, min(chunk, es - done))
                    o.write(b); h.update(b); done += len(b)
        return h.hexdigest()


class GameSource:
    """uniform read-only view of an ISO or a folder. Paths are 'PS3_GAME/USRDIR/EBOOT.BIN' style."""
    def __init__(self, path):
        self.path = os.path.abspath(path)
        if os.path.isfile(self.path):
            self.kind = "iso"; self.iso = IsoImage(self.path); self.files = self.iso.tree()
        elif os.path.isdir(self.path):
            self.kind = "folder"; self.iso = None
            base = self.path
            if os.path.basename(base).upper() == "PS3_GAME":
                base = os.path.dirname(base)
            elif not os.path.isdir(os.path.join(base, "PS3_GAME")) and (os.path.isdir(os.path.join(base, "USRDIR")) or
                                                                          os.path.isfile(os.path.join(base, "PARAM.SFO"))):
                self.prefix_game = True      # PSN/HDD layout (PARAM.SFO + USRDIR in the root): seen as PS3_GAME/...
            self.base = base
            self.files = {}
            game_only = getattr(self, "prefix_game", False)
            for root, dirs, fs in os.walk(base):
                for f in fs:
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, base).replace("\\", "/")
                    if game_only:
                        rel = "PS3_GAME/" + rel
                    self.files[rel] = dict(path=rel, size=os.path.getsize(full), dir=False, full=full)
        else:
            raise FileNotFoundError(path)
        self.upper = {k.upper(): v for k, v in self.files.items()}

    def fingerprint(self):
        if self.kind == "iso":
            st = os.stat(self.path)
            return {"size": st.st_size, "mtime_ns": st.st_mtime_ns}
        e = self.get("PS3_GAME/USRDIR/EBOOT.BIN")
        st = os.stat(e["full"]) if e else os.stat(self.path)
        return {"files": len(self.files), "size": sum(x["size"] for x in self.files.values()),
                "eboot_mtime_ns": st.st_mtime_ns}

    def get(self, rel):
        return self.upper.get(rel.upper())

    def read(self, item, off=0, n=None):
        if self.kind == "iso":
            return self.iso.read_file(item, off, n)
        with open(item["full"], "rb") as f:
            f.seek(off)
            return f.read(item["size"] - off if n is None else n)

    def copy(self, item, dest):
        if self.kind == "iso":
            return self.iso.copy_file(item, dest)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(item["full"], dest)
        return sha256_file(dest)

    def close(self):
        if self.iso:
            self.iso.close()


def parse_sfo(b):
    if b[:4] != b"\x00PSF":
        return {}
    _, ko, vo, n = struct.unpack_from("<4I", b, 4)
    out = {}
    for i in range(n):
        kofs, fmt, ln, cap, dofs = struct.unpack_from("<HHIII", b, 20 + i * 16)
        end = b.find(b"\0", ko + kofs)
        key = b[ko + kofs:end].decode("utf-8", "replace")
        raw = b[vo + dofs:vo + dofs + ln]
        out[key] = struct.unpack("<I", raw)[0] if fmt == 0x404 and ln == 4 else raw.rstrip(b"\0").decode("utf-8", "replace")
    return out


def parse_self(b):
    """SCE container header -> dict; plaintext ELF header + program headers (they are stored unencrypted)."""
    if b[:4] != b"SCE\0":
        return None
    ver, flags, typ, meta_off, hdr_size, elf_size = struct.unpack_from(">IHHIQQ", b, 4)
    v = struct.unpack_from(">10Q", b, 32)
    app_off, elf_off, ph_off, sh_off, ext_off = v[1], v[2], v[3], v[4], v[5]
    elf_hdr = b[elf_off:elf_off + 64]
    phnum = struct.unpack_from(">H", elf_hdr, 56)[0] if len(elf_hdr) == 64 else 0
    segs = []
    for i in range(phnum):
        p = struct.unpack_from(">IIQQQQQQ", b, ph_off + i * 56)
        e = struct.unpack_from(">QQIIQ", b, ext_off + i * 32)
        segs.append(dict(type=p[0], flags=p[1], vaddr=p[3], filesz=p[5], memsz=p[6], compressed=e[2] == 2,
                         encrypted=e[4] == 1))
    auth = struct.unpack_from(">QIIQ", b, app_off) if app_off + 24 <= len(b) else (0, 0, 0, 0)
    return dict(sce_version=ver, key_revision=flags, type=typ, header_size=hdr_size, elf_size=elf_size,
                elf_header=elf_hdr, ph_bytes=b[ph_off:ph_off + phnum * 56], segments=segs, debug=bool(flags & 0x8000),
                auth_id=f"0x{auth[0]:016X}", self_type=auth[2], encrypted_segments=sum(s["encrypted"] for s in segs))


# ================================================================================================================ engine
class Stop(Exception):
    pass


class BootWatch:
    """progress-aware deadlock detector for a boot test (fed every log line by run_tool).

    Progress = something NEW happens: a file opened for the first time, a firmware function called for the first time, a
    thread created, an SPU program dispatched, a movie frame decoded, a frame with real draws (>2). Blocked evidence =
    a cycle in the lwmutex wait-for graph (LWM-BLOCK tid -> owner), a SPURS event flag blocked >= 20 s, an SPU program
    dropped. A DEADLOCK is declared only when there was no progress for `stall_s` seconds (default 30) AND there is
    blocked evidence -- never on a short timeout, so a long legitimate load (file reads, decoding) is not cut off.
    At the end of the window the test is EXTENDED while the game still progresses (loading), up to `max_extend_s`."""
    PROGRESS = [(re.compile(r"\[fs\] open '([^']+)'"), "file"), (re.compile(r"^\[(cell\w+|sce\w+|sys\w*)\] (\w+)\("), "hle"),
                (re.compile(r'sys_ppu_thread_create tid=\d+ name="([^"]*)"'), "thread"),
                (re.compile(r"spu_workload\] dispatch HIT .*image=(\d+)"), "spu"), (re.compile(r"\[sf-movie\] decode done (\S+)"), "movie"),
                (re.compile(r"\[sf-movie\] video frame (\d+)"), "movieframe")]
    LWM = re.compile(r"\[LWM-BLOCK\] tid=(\d+) lwm=(0x[0-9A-Fa-f]+) owner=(\d+)")
    # 2026-12-03: a block that was later acquired is not a wait any more. Without this, every contended lock that
    # ever happened stayed in the wait-for graph (inFamous NPUA80480: 39 LWM-BLOCK lines, all 39 followed by LWM-GOT)
    # and two old, resolved waits in opposite directions were reported as a "lwmutex wait-for CYCLE".
    LWM_GOT = re.compile(r"\[LWM-GOT\] tid=(\d+) lwm=(0x[0-9A-Fa-f]+)")
    EVF = re.compile(r"EventFlagWait BLOCKED tid=\d+ (\d+)s")
    DROP = re.compile(r"dispatch of an SPU program with no lifted image \(fp=0x([0-9A-Fa-f]+)")
    FRAME = re.compile(r"\[sf-frame\] flips=\d+ rendered=(\d+) \S+ last_draws=(\d+)")

    def __init__(self, stall_s=30, min_run_s=30, max_extend_s=90):
        self.stall_s, self.min_run_s, self.max_extend_s = stall_s, min_run_s, max_extend_s
        self.t0 = time.time(); self.last_progress = self.t0; self.seen = set(); self.waits = {}; self.wait_lwm = {}
        self.last_load = self.t0      # NEW content only (files, functions, threads, SPU, movies): decides window extensions
        self.evf_s = 0; self.dropped = set(); self.last_rendered = 0; self.kinds = collections.Counter()
        self.lock = threading.Lock()

    def feed(self, line):
        with self.lock:
            for rx, kind in self.PROGRESS:
                m = rx.search(line)
                if m:
                    key = kind + ":" + ":".join(m.groups())
                    if key not in self.seen:
                        self.seen.add(key); self.last_progress = self.last_load = time.time(); self.kinds[kind] += 1
            m = self.FRAME.search(line)
            if m:
                r, d = int(m.group(1)), int(m.group(2))
                if r > self.last_rendered and d > 2:
                    self.last_progress = time.time(); self.kinds["drawn_frames"] += 1
                self.last_rendered = max(self.last_rendered, r)
            m = self.LWM.search(line)
            if m:
                self.waits[m.group(1)] = m.group(3)
                self.wait_lwm[m.group(1)] = m.group(2).lower()
            m = self.LWM_GOT.search(line)
            if m and self.wait_lwm.get(m.group(1)) == m.group(2).lower():
                self.waits.pop(m.group(1), None)
                self.wait_lwm.pop(m.group(1), None)
            m = self.EVF.search(line)
            if m:
                self.evf_s = max(self.evf_s, int(m.group(1)))
            m = self.DROP.search(line)
            if m:
                self.dropped.add(m.group(1).upper())

    def cycle(self):
        for start in self.waits:
            seen, cur = [], start
            while cur in self.waits and cur not in seen:
                seen.append(cur); cur = self.waits[cur]
            if cur in seen:
                return seen[seen.index(cur):] + [cur]
        return None

    def chain(self):
        return " ; ".join(f"tid {a} waits for tid {b}" for a, b in sorted(self.waits.items()))

    def verdict(self, now=None):
        """-> ('deadlock', reason) | ('progress', None) | ('stalled', reason without hard evidence)"""
        now = now or time.time()
        with self.lock:
            idle = now - self.last_progress
            if now - self.t0 < self.min_run_s or idle < self.stall_s:
                return ("progress", None)
            ev = []
            c = self.cycle()
            if c:
                ev.append("lwmutex wait-for CYCLE " + " -> ".join(c))
            if self.evf_s >= 20:
                ev.append(f"SPURS event flag blocked {self.evf_s} s")
            if self.dropped:
                ev.append("SPU program(s) dropped: " + ", ".join(sorted(self.dropped)))
            if ev:
                return ("deadlock", f"no progress for {idle:.0f} s and " + "; ".join(ev) + (f" (waits: {self.chain()})" if self.waits else ""))
            return ("stalled", f"no new progress for {idle:.0f} s but no hard deadlock evidence (kept running)")

    def summary(self):
        with self.lock:
            return {"progress_kinds": dict(self.kinds), "last_progress_s": round(self.last_progress - self.t0, 1),
                    "wait_chain": self.chain(), "cycle": self.cycle(), "evf_blocked_s": self.evf_s, "dropped": sorted(self.dropped)}


class Result:
    def __init__(self, status, message, log=None, exit_code=None, evidence=None, data=None):
        self.status, self.message, self.log, self.exit_code = status, message, log, exit_code
        self.evidence = evidence or ([log] if log else [])
        self.data = data or {}


class Engine:
    def __init__(self, source, work_root=DEFAULT_WORK, on_event=None, max_attempts=3, budget_min=480,
                 test_seconds=90, memory_path=None, features=False, arabic=False, explore_rounds=3, play_seconds=420,
                 system_ui=True, local_ai=True, close_old=True):
        # local AI fallback (saud.local_ai): Ollama on this PC only, consulted ONLY for a rare unknown stop after the
        # rules, fix memory and explorer; off with local_ai=False or SAUD_LOCAL_AI=0; advice only, never applied
        self.local_ai_on, self.local_ai = local_ai, None
        # features default OFF (owner priority 2026-12-02: whole game running first; F10/4K/HDR/translation paused)
        self.features_on, self.arabic_on, self.explore_rounds = features, arabic, explore_rounds
        self.system_ui_on = system_ui
        # [saud-closeold] 2026-12-04 owner request: after build + tests, close the OLDER running copy of THIS game (exe inside
        # this game's work folder only) and open the new build. GUI option, default on; SAUD_CLOSE_OLD_OFF=1 = never.
        self.close_old_on = bool(close_old) and os.environ.get("SAUD_CLOSE_OLD_OFF") != "1"        # SAUD System UI stage: default ON (its own exe, base build unchanged)
        self.explored = False
        self.source_path, self.source_note = resolve_game_source(os.path.abspath(source))
        self.work_root = os.path.abspath(work_root)
        # PSN package: extracted at the start of run() (saud.pkg); the extracted folder becomes the source
        self.pkg_path = self.source_path if self.source_path.lower().endswith(".pkg") and os.path.isfile(self.source_path) else None
        self.pkg_info = None
        self.raps = self._find_raps()
        self.on_event = on_event or (lambda *a: None)
        self.max_attempts, self.budget_s, self.test_seconds = max_attempts, budget_min * 60, test_seconds
        # play test window: 420 s (2026-12-02: SW3Z needs ~200 s of menus + story screens + a battle load before the first
        # battle frame; 240 s ended inside the load)
        self.play_seconds = play_seconds
        self.memory_path = memory_path
        self.stop_flag = threading.Event()
        self.child = None
        self.run_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.t0 = time.time()
        self.tried = []          # this run: [{entry, stage, attempt, result, ...}]
        self.notes = []

    # ------------------------------------------------------------------ plumbing
    def emit(self, kind, *a):
        try:
            self.on_event(kind, *a)
        except Exception:
            pass

    def log(self, msg):
        line = f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}"
        self.emit("log", line)
        if getattr(self, "run_log", None):
            with open(self.run_log, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def stop(self):
        self.stop_flag.set()
        self.kill_child()

    def kill_child(self):
        c = self.child
        if c and c.poll() is None:      # only the process THIS engine started (and its children)
            subprocess.run(["taskkill", "/PID", str(c.pid), "/T", "/F"], capture_output=True, creationflags=NO_WINDOW)

    def W(self, *p):
        out = os.path.join(self.wdir, *p)
        if is_protected(out):
            raise RuntimeError(f"refusing to write inside a protected Strikeforce folder: {out}")
        return out

    def save_state(self):
        tmp = self.W("state.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=1, ensure_ascii=False)
        os.replace(tmp, self.W("state.json"))

    def _shoot(self, pid, path):
        """window capture with sfauto/shot.ps1 (PrintWindow, never steals focus) + picture stats"""
        ps1 = os.path.join(PROJECT_ROOT, "sfauto", "shot.ps1")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1, "-ProcId", str(pid),
                                "-Out", path], capture_output=True, text=True, timeout=40, creationflags=NO_WINDOW)
            if not r.stdout.strip().startswith("ok"):
                return {"path": None, "error": r.stdout.strip()[:80]}
            p = path.replace(".png", "_client.png")
            p = p if os.path.isfile(p) else path
            from PIL import Image, ImageStat
            im = Image.open(p).convert("RGB")
            st = ImageStat.Stat(im.convert("L"))
            colours = len(im.resize((160, 90)).getcolors(160 * 90) or [])
            return {"path": p, "mean_luma": round(st.mean[0], 1), "stddev": round(st.stddev[0], 1), "colours_160x90": colours,
                    "title": r.stdout.strip()[3:][:120]}
        except Exception as e:
            return {"path": None, "error": str(e)[:120]}

    def run_tool(self, stage, attempt, cmd, timeout, env=None, cwd=None, stream=True, priority=None, shots=None, watch=None,
                 tick=None):
        """run one external tool; full output -> logs/<stage>_a<attempt>.log. Returns (exit_code, log_path, timed_out)."""
        log = self.W("logs", f"{stage}_a{attempt}_{self.run_id}.log")
        os.makedirs(os.path.dirname(log), exist_ok=True)
        games = self._blocking_games()
        flags = NO_WINDOW | (priority if priority is not None else (IDLE if games else BELOW_NORMAL))
        e = dict(os.environ); e["PYTHONDONTWRITEBYTECODE"] = "1"; e["PYTHONUTF8"] = "1"
        e.update(env or {})
        tools_dir = os.path.join(PS3RECOMP, "tools")
        if getattr(self, "state", {}).get("options", {}).get("tool_pythonpath") and "-I" in cmd and \
                any(str(c).startswith(tools_dir) for c in cmd):
            cmd = [c for c in cmd if c != "-I"]            # fix-memory 'tool-sibling-import': toolkit folder importable
            e["PYTHONPATH"] = tools_dir + os.pathsep + e.get("PYTHONPATH", "")
        self.log(f"{stage}: " + " ".join(f'"{c}"' if " " in str(c) else str(c) for c in cmd)[:400])
        timed_out = False
        with open(log, "w", encoding="utf-8", errors="replace") as lf:
            lf.write(f"[engine] {now()} cmd: {cmd}\n[engine] cwd: {cwd}\n")
            lf.flush()
            self.child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd, env=e,
                                          creationflags=flags, text=True, encoding="utf-8", errors="replace", bufsize=1)
            deadline = time.time() + timeout
            reader_done = threading.Event()
            last = [time.time()]

            def reader():
                for line in self.child.stdout:
                    lf.write(line)
                    last[0] = time.time()
                    if watch:
                        watch.feed(line)
                    if stream and line.strip():
                        self.emit("tool", line.rstrip()[:300])
                reader_done.set()
            th = threading.Thread(target=reader, daemon=True); th.start()
            self.last_shots = []; self.last_watch = None
            t_start = time.time(); pending_shots = sorted(shots or []); next_check = t_start + 5; extended = 0

            def shoot(t, label=None):
                sp = self.W("shots", f"{stage}_{self.run_id}_a{attempt}_{label or str(t) + 's'}.png")
                os.makedirs(os.path.dirname(sp), exist_ok=True)
                s = self._shoot(self.child.pid, sp); s["t"] = t; self.last_shots.append(s)
                lf.write(f"[engine] screenshot t={t}s {json.dumps(s)}\n")
            while self.child.poll() is None:
                if pending_shots and time.time() - t_start >= pending_shots[0]:
                    shoot(pending_shots.pop(0))
                if self.stop_flag.is_set():
                    self.kill_child(); break
                if tick:
                    try:
                        tick(time.time() - t_start, self.child.pid, lf)
                    except Exception as ex:
                        lf.write(f"[engine] tick error: {ex}\n")
                if watch and time.time() >= next_check:
                    next_check = time.time() + 5
                    v, why = watch.verdict()
                    if v == "deadlock":           # proven: no progress for stall_s AND hard wait evidence
                        shoot(int(time.time() - t_start), "deadlock")
                        lf.write(f"\n[engine] DEADLOCK detected after {time.time() - t_start:.0f} s: {why}\n")
                        self._hang_dump(self.child.pid, stage, lf, f"deadlock after {time.time() - t_start:.0f} s: {why}")
                        self.last_watch = {"verdict": "deadlock", "reason": why, "at_s": round(time.time() - t_start, 1)}
                        timed_out = True; self.kill_child(); break
                if time.time() > deadline:
                    if watch and extended < watch.max_extend_s and time.time() - watch.last_load < 10:   # loading, not redraws
                        extended += 30; deadline += 30          # still progressing (loading): give it more time
                        lf.write(f"[engine] still progressing at the end of the window: extended by 30 s (total +{extended} s)\n")
                        continue
                    timed_out = True; self.kill_child(); break
                if time.time() - self.t0 > self.budget_s:
                    self.kill_child(); break
                time.sleep(0.5)
            th.join(10)
            code = self.child.wait()
            if timed_out:
                lf.write(f"\n[engine] TIMEOUT {stage} after {timeout} s (process tree stopped by the engine)\n")
            lf.write(f"\n[engine] exit code {code}\n")
        self.child = None
        if self.stop_flag.is_set():
            raise Stop("stopped by the user")
        return code, log, timed_out

    # ------------------------------------------------------------------ main loop
    def run(self):
        from saud.fixmemory import FixMemory, seed
        self.mem = FixMemory(self.memory_path) if self.memory_path else FixMemory()
        seed(self.mem)     # idempotent refresh: new engine rules reach an existing memory; learned entries + outcomes kept
        os.makedirs(self.work_root, exist_ok=True)
        self.src = None
        self._current = "preflight"
        self.pending_proof = {}           # stage -> fix entry applied before that stage's next attempt
        try:
            if self.pkg_path:
                self._prepare_pkg()
            self.src = GameSource(self.source_path)
            self._open_work()
            self.log(f"run {self.run_id}: source {self.source_path} ({self.src.kind}) -> work {self.wdir}")
            if self.source_note:
                self.log(self.source_note)
            if self.arabic_on:
                self.notes.append("Arabic translation was requested, but it is NOT available: the SAUD translation framework "
                                  "(Unicode/Arabic RTL) is 'NOT STARTED' in docs/FEATURE_REGISTRY.md. Nothing was translated.")
            verdict, i, rewinds = "COMPLETE", 0, 0
            while i < len(STAGES):
                st = STAGES[i]
                ss = self.state["stages"].setdefault(st, {"status": "PENDING", "attempts": 0})
                self.emit("progress", i / len(STAGES), st)
                if ss.get("status") == "PASS" and st != "preflight" and self._outputs_ok(st):
                    self.emit("stage", st, "PASS", ss.get("attempts", 0), "(done earlier, kept)")
                    i += 1
                    continue
                res = self._run_stage_with_retries(st)
                if res.status == "REWIND":
                    rewinds += 1
                    if rewinds > 2:          # bounded: a fix may send the pipeline back at most twice per run
                        res = Result("FAIL", "rewind limit reached (2 per run)", data={"limit": True})
                    else:
                        i = STAGES.index(res.data["to"])
                        self.log(f"   rewinding to stage '{res.data['to']}' (fix '{res.data['entry']}' needs it)")
                        continue
                if res.status != "PASS":
                    verdict = {"NEEDS_USER": "STOPPED_NEEDS_USER", "DEFERRED": "PAUSED_DEFERRED"}.get(res.status, "STOPPED_FAILED")
                    if st in ("features", "system_ui") and res.status == "FAIL":
                        verdict = "COMPLETE_BASE_ONLY"
                    self.stop_at = (st, res)
                    break
                i += 1
            # [saud-honest] criteria the play test did not reach are not proof: COMPLETE_UNPROVEN, not COMPLETE
            if verdict == "COMPLETE" and os.environ.get("SAUD_JUDGE_LENIENT") != "1":
                pc = self.state["stages"].get("play_test", {}).get("criteria") or {}
                unproven = [k for k, v in pc.items() if v and v[0] in ("NOT_REACHED", "NOT_MEASURED")]
                # 2026-12-04 review: a FAILED criterion outside the core four (speed, saves, dialogs, movie sound,
                # unsupported functions) used to leave the stage PASS and the verdict COMPLETE when nothing was NOT_REACHED
                # (SW3Z run 20261202-211229: speed=FAIL, play_test PASS)
                failed = [k for k, v in pc.items() if v and v[0] == "FAIL"]
                if unproven or failed:
                    verdict = "COMPLETE_UNPROVEN"
                    if unproven:
                        self.notes.append("Not proven by the play test (NOT_REACHED / NOT_MEASURED): " + ", ".join(unproven))
                    if failed:
                        self.notes.append("FAILED in the play test: " + ", ".join(failed))
            self.emit("progress", 1.0 if verdict in ("COMPLETE", "COMPLETE_UNPROVEN") or not getattr(self, "stop_at", None)
                      else STAGES.index(self.stop_at[0]) / len(STAGES), "")
        except Stop as e:
            verdict = "STOPPED_BY_USER"; self.stop_at = (self._current, Result("STOPPED", str(e)))
        except Exception as e:
            import traceback
            verdict = "ENGINE_ERROR"
            st = getattr(self, "_current", "preflight")
            self.stop_at = (st, Result("FAIL", f"engine error: {e}", data={"traceback": traceback.format_exc()}))
            self.log("ENGINE ERROR " + traceback.format_exc())
        finally:
            src_ok = self._source_unchanged()
            if self.src:
                self.src.close()
            try:
                if getattr(self, "wdir", None):
                    self._write_launcher(verdict)
            except Exception as e:
                self.log(f"launcher not written: {e}")
            try:
                self._close_old_open_new(verdict)
            except Exception as e:
                self.log(f"[saud-closeold] failed: {e}")
        if getattr(self, "wdir", None):
            self._local_ai_fallback(verdict)
        report = self._write_report(verdict, src_ok) if getattr(self, "wdir", None) else None
        self.emit("done", verdict, report)
        self.mem.close()
        return verdict, report

    def _find_raps(self):
        """.rap license files beside the chosen .pkg / game folder (or in an exdata subfolder there)"""
        from saud import pkg as pkgmod
        p = self.pkg_path or self.source_path
        here = os.path.dirname(p) if os.path.isfile(p) else p
        folders = [here]
        if not self.pkg_path and os.path.isdir(p):
            folders.append(os.path.dirname(p))
        return pkgmod.find_rap_files(*folders)

    def _prepare_pkg(self):
        """extract the chosen .pkg into <work>/pkg_extract/<TITLE_ID> (re-used when already extracted) and use it as the source"""
        from saud import pkg as pkgmod
        dest = os.path.join(self.work_root, "pkg_extract")
        if is_protected(dest):
            raise RuntimeError(f"refusing to extract inside a protected folder: {dest}")
        self.log(f"PSN package: {self.pkg_path}")
        for r in self.raps:
            self.log(f"   license file found: {r}")
        try:
            game_dir, info = pkgmod.extract_pkg(self.pkg_path, dest, log=self.log, stop=self.stop_flag.is_set,
                                                free_margin_gb=MIN_FREE_GB)
        except pkgmod.PkgError as e:
            if self.stop_flag.is_set():
                raise Stop("stopped by the user")
            self.log(f"PKG extraction failed: {e}")
            raise
        self.pkg_info = info
        self.source_path = game_dir
        self.source_note = (self.source_note + "; " if self.source_note else "") + \
            f"PKG {os.path.basename(self.pkg_path)} extracted to {game_dir}"

    def _install_raps(self, rpcs3_exe, L):
        """copy the found .rap files into the decrypter's dev_hdd0/home/00000001/exdata (never overwriting)"""
        if not self.raps or not rpcs3_exe:
            return
        from saud import pkg as pkgmod
        cid = (self.pkg_info or {}).get("content_id")
        try:
            ex = pkgmod.rpcs3_exdata_dir(rpcs3_exe)
            for r, tgt, act in pkgmod.install_raps(self.raps, ex, fallback_content_id=cid, log=self.log):
                L.append(f"[decrypt] RAP {r} -> {tgt}: {act}")
        except OSError as e:
            L.append(f"[decrypt] RAP_COPY_FAILED {e}")

    def _open_work(self):
        self.st_dir_name = None
        a = self._quick_identity()
        self.wdir = os.path.join(self.work_root, a)
        os.makedirs(self.wdir, exist_ok=True)
        if is_protected(self.wdir):
            raise RuntimeError("work folder inside a protected folder")
        for d in ("logs", "reports", "supplied", "input"):
            os.makedirs(self.W(d), exist_ok=True)
        self.run_log = self.W("logs", f"engine_{self.run_id}.log")
        sp = self.W("state.json")
        fp = self.src.fingerprint()
        if os.path.isfile(sp):
            self.state = json.load(open(sp, encoding="utf-8"))
            if self.state.get("source", {}).get("fingerprint") != fp or self.state.get("source", {}).get("path") != self.source_path:
                self.log("source changed since the saved state: starting again from 'analyze' (options and fix memory kept)")
                for s in STAGES:
                    self.state["stages"][s] = {"status": "PENDING", "attempts": 0}
            else:
                self.log("resuming saved state: " + ", ".join(f"{s}={v['status']}" for s, v in self.state["stages"].items()))
        else:
            self.state = {"schema": 1, "created": now(), "stages": {}, "options": {}, "fix_history": [], "runs": []}
        for s, v in self.state["stages"].items():       # a stage left RUNNING by a stopped/killed run is not running
            if v.get("status") == "RUNNING":
                v["status"] = "INTERRUPTED"; v["message"] = "the previous run was stopped during this stage"
        self.state["source"] = {"path": self.source_path, "kind": self.src.kind, "fingerprint": fp}
        self.state["runs"].append({"run_id": self.run_id, "started": now()})
        opt = self.state["options"]
        fresh = not opt
        opt.setdefault("build_jobs", max(2, (os.cpu_count() or 8) // 2)); opt.setdefault("cflags", [])
        opt.setdefault("env", {}); opt.setdefault("timeouts", {}); opt.setdefault("force_clang_cl", True)
        if self.state.get("judge_version", 1) < JUDGE_VERSION:
            rt = self.state["stages"].get("run_test")
            if rt and rt.get("status") == "PASS":
                rt["status"] = "PENDING"
                self.log("boot-test rule changed (frames now required, a window alone is not a boot): run_test will run again")
            self.state["judge_version"] = JUDGE_VERSION
        if getattr(self, "retest", False):        # --retest: a fresh verification of the current exe, every test again
            for s in ("run_test", "play_test"):
                if self.state["stages"].get(s, {}).get("status") == "PASS":
                    self.state["stages"][s]["status"] = "PENDING"
            self.log("--retest: run_test and play_test will run again")
        if self.state.get("play_judge_version", 1) < PLAY_JUDGE_VERSION:
            pt = self.state["stages"].get("play_test")
            if pt and pt.get("status") == "PASS":
                pt["status"] = "PENDING"
                self.log("play-test rule changed (audio + movie sound measured, presses on animated screens): "
                         "play_test will run again")
            self.state["play_judge_version"] = PLAY_JUDGE_VERSION
        # SAUD_KEEP_EXE=1 (2026-12-04, A/B and bisect runs): keep the current exe -- toolkit / layer changes made by another
        # agent meanwhile do not trigger a rebuild in this run, and their hashes are NOT recorded, so the next normal run
        # still rebuilds. Only one variable (the switch under test) changes between bisect runs.
        keep_exe = os.environ.get("SAUD_KEEP_EXE") == "1"
        if keep_exe:
            self.log("SAUD_KEEP_EXE=1: toolkit/layer changes are not applied in this run (the current exe is tested); "
                     "the next normal run still rebuilds")
        lh = self.state.get("layers_hash") if keep_exe else self._layers_hash()
        if self.state.get("layers_hash") != lh and (opt.get("hle_pack") or opt.get("runtime_layer")) \
                and self.state["stages"].get("project", {}).get("status") == "PASS":
            for s in ("project", "build", "run_test"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.log("engine layers changed (HLE pack / runtime layer): project -> build -> run_test will run again")
        self.state["layers_hash"] = lh
        # changed SPU conversion tools (saud.spu_overlay / saud.spu_jobs / spu_lifter / build_spu_workloads) redo the SPU
        # stage: the lifted SPU C was made by the old tools (2026-12-02: overlay MAIN-view placeholder fix)
        sh = self.state.get("spu_tools_hash") if keep_exe else self._spu_tools_hash()
        if self.state.get("spu_tools_hash") and self.state["spu_tools_hash"] != sh \
                and self.state["stages"].get("spu", {}).get("status") == "PASS":
            for s in ("spu", "build", "run_test", "play_test"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.log("SPU conversion tools changed since the last SPU stage: spu -> build -> run_test -> play_test will run again")
        self.state["spu_tools_hash"] = sh
        # a changed PPU lifter (a toolkit fix, e.g. the jump-table bound fix of 2026-12-02) re-lifts the game: the old
        # C++ was made by the old tool. The last exe that passed a boot test is kept as a fallback by st_build.
        th = self.state.get("lifter_hash") if keep_exe else self._lifter_hash()
        if self.state.get("lifter_hash") and self.state["lifter_hash"] != th \
                and self.state["stages"].get("lift", {}).get("status") == "PASS":
            for s in ("lift", "build", "run_test", "play_test"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.log("PPU lifter changed since the last lift: lift -> build -> run_test -> play_test will run again")
        self.state["lifter_hash"] = th
        # changed ps3recomp runtime / library sources (compiled into the exe; the NID table comes from libs/): build
        # (which refreshes the NID table) -> run_test -> play_test again. 2026-12-02: before this, a library fix only
        # reached a game whose exe was rebuilt for another reason, and its NIDs only after a re-lift.
        rh = self.state.get("runtime_src_hash") if keep_exe else self._runtime_src_hash()
        if self.state.get("runtime_src_hash") and self.state["runtime_src_hash"] != rh \
                and self.state["stages"].get("build", {}).get("status") == "PASS":
            for s in ("build", "run_test", "play_test"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.log("ps3recomp runtime/library sources changed since the last build: build -> run_test -> play_test will run again")
        self.state["runtime_src_hash"] = rh
        if fresh:
            opt["hle_object_lib"] = True      # new projects: HLE pack in its own object target (fast HLE rebuilds)
        if fresh:     # reuse: proven generic fixes of the baseline kinds are applied from the start on a new game
            from saud import fixlib
            for e in self.mem.entries(status="proven"):
                if fixlib.killed(e["id"]):            # fix library kill switch SAUD_FIX_OFF (2026-12-04)
                    self.log(f"   baseline: proven fix '{e['id']}' switched off ({fixlib.FIX_OFF_ENV})")
                    continue
                if e.get("scope", "generic") == "generic" and e["auto"] and e["action"].get("type") in BASELINE_ACTIONS:
                    opt[e["action"]["type"]] = True
                    self.state.setdefault("baseline_fixes", []).append(e["id"])
                    self.log(f"   baseline: proven fix '{e['id']}' applied from the start ({e['title'][:80]})")
        self.save_state()

    # ------------------------------------------------------------------ [saud-closeold] / [saud-title] helpers (2026-12-04)
    def _same_game_procs(self):
        """running copies of THIS game's exe: SAUD_PS3_<TITLEID>*.exe whose file is inside this game's work folder. Never
        another game (inFamous, Strikeforce, ...): both the title id in the name and the work-folder path must match."""
        if not self.game_id or not getattr(self, "wdir", None):
            return []
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'SAUD_PS3_" + str(self.game_id) + "*.exe' } | "
              "ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }")
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=30,
                                 creationflags=NO_WINDOW).stdout or ""
        except Exception:
            return []
        root = os.path.normcase(os.path.abspath(self.wdir)) + os.sep
        own = getattr(self.child, "pid", None) if getattr(self, "child", None) else None
        hits = []
        for ln in out.splitlines():
            pid, _, path = ln.strip().partition("|")
            if pid.isdigit() and path and int(pid) != own and os.path.normcase(os.path.abspath(path)).startswith(root):
                hits.append((int(pid), path))
        return hits

    def _blocking_games(self):
        """running_games() minus the older copies of THIS game when close_old is on (they are closed after the tests)"""
        games = running_games()
        if not getattr(self, "close_old_on", False) or not games:
            return games
        mine = {p for p, _ in self._same_game_procs()}
        return [g for g in games if not any(f"(pid {p})" in g for p in mine)]

    def _rename_running_exe(self):
        """Windows lets a running exe be renamed but not overwritten: the running old copy is renamed aside (never deleted)
        so the link can write the new exe; the old process is closed after the tests (_close_old_open_new)."""
        exe = self.W(self.state["options"].get("build_dir", "build"), f"SAUD_PS3_{self.game_id}.exe")
        if not os.path.isfile(exe):
            return
        try:
            with open(exe, "r+b"):
                return                          # not in use
        except PermissionError:
            pass
        except OSError:
            return
        dst = exe[:-4] + f"_was_running_{self.run_id}.exe"
        try:
            os.rename(exe, dst)
            self.log(f"   [saud-closeold] {os.path.basename(exe)} is running: renamed to {os.path.basename(dst)} (not deleted) "
                     "so the new build can be linked")
        except OSError as e:
            self.log(f"   [saud-closeold] the running exe could not be renamed ({e}); the link may fail")

    def _close_old_open_new(self, verdict):
        if not getattr(self, "close_old_on", False) or not self.game_id or not getattr(self, "wdir", None):
            return
        b = self.state.get("stages", {}).get("build", {})
        if not any(h.get("run") == self.run_id and h.get("status") == "PASS" for h in b.get("history", [])):
            return                              # no new exe in this run: running copies are left alone
        launcher = self.W(f"PLAY_{self.game_id}.bat")
        if not os.path.isfile(launcher):
            return
        # 2026-12-04 guard: a build whose tests FAILED is not put on the desktop (SW3Z run 20261204-205644 opened a build
        # that had just frozen, verdict STOPPED_FAILED), and never while another game is running (one game instance at a
        # time: Salem's BCES00301 inf2 was running). Older copies are then left alone too.
        if verdict not in ("COMPLETE", "COMPLETE_UNPROVEN"):
            self.log(f"[saud-closeold] verdict {verdict}: the new build is not opened on the desktop (tests did not pass)")
            return
        others = [g for g in self._blocking_games() if f"SAUD_PS3_{self.game_id}" not in g]
        if others:
            self.log(f"[saud-closeold] another game is running ({', '.join(others)}): the new build is not opened "
                     "(one game instance at a time)")
            return
        for pid, path in self._same_game_procs():
            res = "closed"
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command",
                                f"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; if($p){{[void]$p.CloseMainWindow(); "
                                f"if(-not $p.WaitForExit(8000)){{Stop-Process -Id {pid} -Force}}}}"], timeout=45, creationflags=NO_WINDOW)
            except Exception as e:
                res = f"could not close ({e})"
            self.log(f"[saud-closeold] {res}: older copy of {self.game_id}, pid {pid}, {path}")
        try:
            subprocess.Popen(["cmd", "/c", launcher], cwd=self.wdir, creationflags=NO_WINDOW)
            self.log(f"[saud-closeold] opened the new build on the desktop: {launcher} (verdict {verdict})")
        except Exception as e:
            self.log(f"[saud-closeold] could not open the new build: {e}")

    def _game_title_ascii(self):
        t = ""
        try:
            t = json.load(open(self.W("analysis.json"), encoding="utf-8")).get("title") or ""
        except Exception:
            pass
        t = " ".join("".join(ch for ch in t if 32 <= ord(ch) < 127 and ch not in '"\\%^').split())
        return f"{t} ({self.game_id})" if t else str(self.game_id or "ps3recomp")

    def _ensure_title(self):
        """[saud-title] the exe's window title is the converted game's own name (PARAM.SFO title + title id), written into
        project/saud_title.h. PS3_TITLE is used only when it holds this title id, so a value inherited from another game's
        launcher (an 'inFamous' title on Ratchet, 2026-12-04) never shows. SAUD_TITLE_OFF=1 = old behaviour."""
        if os.environ.get("SAUD_TITLE_OFF") == "1":
            return
        pdir = self.W("project"); main = os.path.join(pdir, "main.cpp")
        title = self._game_title_ascii() + " - SAUD PC"
        hdr = os.path.join(pdir, "saud_title.h")
        body = ("/* generated by saud.autoconv [saud-title]: window title of this game's exe */\n"
                f"#define SAUD_GAME_TITLE \"{title}\"\n#define SAUD_GAME_ID \"{self.game_id}\"\n")
        if not os.path.isfile(hdr) or open(hdr, encoding="utf-8").read() != body:
            open(hdr, "w", encoding="utf-8").write(body)
        if not os.path.isfile(main):
            return
        src = open(main, encoding="utf-8", errors="replace").read()
        if "[saud-title]" in src:
            return
        old = '    if (!title || !*title) title = "ps3recomp";'
        if old not in src:
            self.log("   [saud-title] main.cpp has no default-title line: left unchanged")
            return
        bak = main + f".bak_{self.run_id}_pre_title"
        if not os.path.exists(bak):
            shutil.copy2(main, bak)
        new = ('#ifdef SAUD_GAME_TITLE\n'
               '    /* [saud-title] this game\'s own name; PS3_TITLE only when it names this game (SAUD_TITLE_ANY=1 = any) */\n'
               '    if (!title || !*title || (!getenv("SAUD_TITLE_ANY") && !strstr(title, SAUD_GAME_ID))) title = SAUD_GAME_TITLE;\n'
               '#endif\n' + old)
        src = ('#if __has_include("saud_title.h")\n#include "saud_title.h"\n#include <cstring>\n#include <cstdlib>\n#endif\n'
               + src.replace(old, new, 1))
        open(main, "w", encoding="utf-8", newline="").write(src)
        self.log(f"   [saud-title] window title '{title}' (project/saud_title.h; main.cpp backup {os.path.basename(bak)})")

    def _write_launcher(self, verdict):
        """PLAY_<TITLEID>.bat in the work folder: the converted game as a PC game. Saves in <game>\\saves (clean PC
        save folder, the game's own save format), PC-side system data in <game>\\pc_data, the run-time fixes the engine
        proved (state options env), no test/diagnostic switches. Rewritten after every run (it is generated)."""
        exe = self.state.get("stages", {}).get("build", {}).get("exe")
        if not exe or not os.path.isfile(exe) or not self.game_id:
            return None
        g = self.W("game")
        lines = ["@echo off", "setlocal",
                 f"rem SAUD PS3 AutoConverter -- {self.game_id} -- generated {now()} by run {self.run_id} (verdict {verdict})",
                 "rem Saves: game\\saves\\<save folder> (the game's own save files, no PS3 account path).",
                 'set "G=%~dp0game"',
                 'set "PS3_VFS_ROOT=%G%"',
                 'set "PS3_SAVEDATA_DIR=%G%\\saves"',
                 'set "PS3_HDD0_ROOT=%G%\\pc_data\\hdd0"',
                 'set "PS3_HDD1_ROOT=%G%\\pc_data\\hdd1"',
                 'set "PS3_GAMEDATA_ROOT=%G%\\pc_data\\gamedata"',
                 f'set "PS3_TITLE={self._game_title_ascii()} - SAUD PC"']
        for k, v in sorted(self.state.get("options", {}).get("env", {}).items()):
            if re.fullmatch(r"[A-Z0-9_]+", k) and v is not None and '"' not in str(v):
                lines.append(f'set "{k}={v}"')
        lines += ['for %%D in ("%G%\\saves" "%G%\\pc_data\\hdd0" "%G%\\pc_data\\hdd1" "%G%\\pc_data\\gamedata" '
                  '"%~dp0play_cwd") do if not exist %%D mkdir %%D',
                  f'start "" /D "%~dp0play_cwd" "{exe}" "%G%\\PS3_GAME\\USRDIR\\EBOOT.elf"', ""]
        p = self.W(f"PLAY_{self.game_id}.bat")
        sx = self._system_ui_exe_current()
        if not sx:
            open(p, "w", encoding="ascii", errors="replace", newline="\r\n").write("\n".join(lines))
            self.log(f"game launcher: {p} (saves in {os.path.join(g, 'saves')})")
            return p
        # the SAUD System UI exe booted: it is the game the player starts (same game, same saves, same switches), and the
        # base exe keeps its own launcher
        self._copy_sdl3(os.path.dirname(sx))       # an exe built before SDL3 was shipped with it gets it too
        ui = [ln.replace(f'"{exe}"', f'"{sx}"') for ln in lines]
        ui.insert(4, "rem SAUD System UI: F10 or the Guide/PS button opens the Quick Menu (set SAUD_SYSTEM_UI=0 to turn it off).")
        text = "\n".join(ui)
        open(p, "w", encoding="ascii", errors="replace", newline="\r\n").write(text)
        q = self.W(f"PLAY_{self.game_id}_SystemUI.bat")        # kept for shortcuts made before it became the default
        open(q, "w", encoding="ascii", errors="replace", newline="\r\n").write(text)
        b = self.W(f"PLAY_{self.game_id}_Base.bat")
        base = list(lines)
        base.insert(4, "rem Base exe without the SAUD System UI (PLAY_" + self.game_id + ".bat starts the game with it).")
        open(b, "w", encoding="ascii", errors="replace", newline="\r\n").write("\n".join(base))
        self.log(f"game launcher with the SAUD System UI: {p} (saves in {os.path.join(g, 'saves')}); base exe: {b}")
        return p

    def _system_ui_exe_current(self):
        """The System UI exe when its stage passed and it was built after the base exe (a rebuilt base needs it rebuilt),
        else None (then PLAY_<ID>.bat starts the base exe)."""
        st = self.state.get("stages", {})
        sx, base = st.get("system_ui", {}).get("exe"), st.get("build", {}).get("exe")
        if not (sx and base and os.path.isfile(sx) and os.path.isfile(base)):
            return None
        if st.get("system_ui", {}).get("status") not in (None, "PASS"):
            return None
        return sx if os.path.getmtime(sx) >= os.path.getmtime(base) else None

    @staticmethod
    def _spu_tools_hash():
        h = hashlib.sha256()
        # the engine's own SPU stage logic counts as a tool: 2 = previous output moved aside (not deleted by the
        # pipeline's publish), raw job binaries lifted AFTER build_spu_workloads (2026-12-02)
        h.update(b"SPU_STAGE_VERSION=5")   # 3 = run-time SPU code modules from spu_unlifted captures (2026-12-02)
        # 5 = [saud-modlayout] (2026-12-08, SW3Z battle audio stutter): a capture without its covering GET is lifted from its
        #     OWN dump when the slot signature differs (MultiStream DSP slot: meter vs filter + I3DL2 reverb), and an entry
        #     joins a module only when the code at the entry matches; SAUD_MODLAYOUT_OFF=1 = old grouping
        # (2026-12-02 spurs autolift: raw run-time dumps always lifted, PM dumps at LS 0xA00; covered by the spu_jobs.py hash)
        # 4 = overlay parts seeded with verified spu_unlifted capture PCs (saud.spu_overlay.capture_seeds); the function
        #     finder and the disassembler are tools too: find_spu_functions decides what is code (2026-12-02: data words
        #     in .text are no longer seeded or lifted as code)
        for p in (os.path.join(WS, "saud", "spu_overlay.py"), os.path.join(WS, "saud", "spu_jobs.py"),
                  os.path.join(PS3RECOMP, "tools", "spu_lifter.py"), os.path.join(PS3RECOMP, "tools", "build_spu_workloads.py"),
                  os.path.join(PS3RECOMP, "tools", "find_spu_functions.py"), os.path.join(PS3RECOMP, "tools", "spu_disasm.py")):
            if os.path.isfile(p):
                h.update(os.path.basename(p).encode()); h.update(open(p, "rb").read())
        return h.hexdigest()[:16]

    @staticmethod
    def _runtime_src_hash():
        """ps3recomp runtime/ and libs/ sources + gen_hle_nids.py: they are compiled into the exe, and the HLE NID table
        (project/recompiled/ppu_hle_nids.cpp) is generated from libs/. Backups (*.bak*) and tests are not sources."""
        h = hashlib.sha256()
        for sub in ("runtime", "libs"):
            for root, dirs, fs in os.walk(os.path.join(PS3RECOMP, sub)):
                dirs[:] = sorted(d for d in dirs if d != "tests")
                for f in sorted(fs):
                    if f.endswith((".c", ".cpp", ".h", ".hpp", ".inc")):
                        p = os.path.join(root, f)
                        h.update(os.path.relpath(p, PS3RECOMP).replace("\\", "/").encode()); h.update(open(p, "rb").read())
        p = os.path.join(PS3RECOMP, "tools", "gen_hle_nids.py")
        if os.path.isfile(p):
            h.update(b"gen_hle_nids.py"); h.update(open(p, "rb").read())
        return h.hexdigest()[:16]

    @staticmethod
    def _hle_priority(pdir, man, hdir, pack_files, pack_calls, gman, gdir, generic_first):
        """Fixed HLE priority check (2026-12-04). Every NID that more than one HLE file registers: who registers FIRST (= who
        runs: ctx dispatch is first-match), by rank (pack > generic) and by the register-call order. A same-rank duplicate
        must be declared in its MANIFEST 'winners' {"0xNID": "file"} and the declared file must be the one that registers
        first; otherwise -> errors (the project stage fails). Writes <project>/hle_priority.txt. -> dict(multi, errors)."""
        from saud.link_verifier import parse_registrations_text
        srcs = []        # (rank, file, path, [register calls in order])
        if man is not None:
            srcs += [("pack", f, os.path.join(hdir, f)) for f in pack_files]
        if gman is not None:
            srcs += [("generic", f, os.path.join(gdir, f)) for f in gman["include_order"]]
        calls = list(pack_calls or []) + list((gman or {}).get("register_calls", []))
        if generic_first:
            calls = list((gman or {}).get("register_calls", [])) + list(pack_calls or [])
        pos, regs = {}, {}
        for rank, f, path in srcs:
            try:
                txt = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            idx = [i for i, c in enumerate(calls) if re.search(r"\bvoid\s+" + re.escape(c) + r"\s*\(", txt)]
            pos[f] = min(idx) if idx else 10 ** 6
            r, _ = parse_registrations_text(txt, f)
            for nid, hs in r.items():
                regs.setdefault(nid, []).append((rank, f, hs[0][0]))
        declared = {}
        for m in (man, gman):
            for k, v in ((m or {}).get("winners") or {}).items():
                declared[int(k, 16)] = v
        multi, errors, L = {}, [], ["# fixed HLE priority (saud.autoconv project stage): NIDs with more than one handler",
                                    "# the FIRST registration runs (first-match); rank pack > generic"
                                    + ("; SAUD_GENERIC_HLE_FIRST=1: old order (generic first)" if generic_first else "")]
        for nid, hs in sorted(regs.items()):
            if len(hs) < 2:
                continue
            hs = sorted(hs, key=lambda h: pos.get(h[1], 10 ** 6))
            win = hs[0]
            multi[nid] = {"winner": win[1], "losers": [h[1] for h in hs[1:]]}
            same = [h for h in hs if h[0] == win[0]]
            note = ""
            if len(same) > 1:
                d = declared.get(nid)
                if not d:
                    errors.append(f"0x{nid:08X} registered by {', '.join(h[1] for h in same)} (same rank '{win[0]}', no declared winner)")
                    note = "  ERROR: same rank, no declared winner"
                elif d != win[1]:
                    errors.append(f"0x{nid:08X} declared winner {d} but {win[1]} registers first")
                    note = f"  ERROR: declared {d}"
                else:
                    note = "  (declared winner)"
            L.append(f"0x{nid:08X} {win[2]}: WINNER {win[0]}:{win[1]}; ignored: "
                     + ", ".join(f"{h[0]}:{h[1]}" for h in hs[1:]) + note)
        try:
            open(os.path.join(pdir, "hle_priority.txt"), "w", encoding="utf-8").write("\n".join(L) + "\n")
        except OSError:
            pass
        return {"multi": multi, "errors": errors}

    def _hang_dump(self, pid, stage, lf, reason):
        """[saud-hangdump] automatic hang diagnosis while the stalled game is still alive: the game's own guest-thread dump
        (runtime_layer/src/saud_hangdump.c) joined with every thread's host call stack (saud.hangdump). Written to
        logs/hangdump_<stage>_<run>_<n>.txt; a summary goes into the stage log and the report notes. Never kills anything.
        SAUD_HANGDUMP_OFF=1 = off."""
        if os.environ.get("SAUD_HANGDUMP_OFF") == "1" or not pid:
            return None
        try:
            from saud import hangdump
            exe = self.state["stages"].get("build", {}).get("exe") or ""
            mp = os.path.splitext(exe)[0] + ".map"
            try:
                lf.flush()
                logtxt = open(lf.name, encoding="utf-8", errors="replace").read()
            except Exception:
                logtxt = ""
            n = getattr(self, "_hang_n", 0) + 1; self._hang_n = n
            rep, data = hangdump.diagnose(pid, mp if os.path.isfile(mp) else None, self.W("sandbox", "hangdump_trigger.txt"),
                                          self.W("logs", "hangdump"), logtxt, samples=5, reason=f"{stage}: {reason}")
            out = self.W("logs", f"hangdump_{stage}_{self.run_id}_{n}.txt")
            open(out, "w", encoding="utf-8").write(rep + "\n")
            summ = rep.strip().splitlines()[-1]
            lf.write(f"[engine] hang diagnosis ({reason}): {out} -- {summ}\n")
            for ln in rep.splitlines():
                if ln.startswith("== guest thread") or ln.startswith("   waits for"):
                    lf.write(f"[engine] hang: {ln.strip()}\n")
            self.notes.append(f"Hang diagnosis ({stage}, {reason}): {out} -- {summ}")
            self.log(f"   hang diagnosis: {out} -- {summ}")
            return out
        except Exception as e:
            try:
                lf.write(f"[engine] hang diagnosis failed: {e}\n")
            except Exception:
                pass
            return None

    def _refresh_nid_table(self):
        """Regenerate project/recompiled/ppu_hle_nids.cpp from the CURRENT libs/ (gen_hle_nids.py --all) and replace it
        only when it differs. The lift stage writes it once; a library that gained a firmware function afterwards
        (2026-12-02: cellSaveDataListAutoSave, cellMsgDialogOpenErrorCode, ...) must reach the table without a re-lift.
        The fresh table goes to logs/ first (kept as the record of this build's table)."""
        rec = self.W("project", "recompiled"); cur = os.path.join(rec, "ppu_hle_nids.cpp")
        from saud import fixlib
        if not os.path.isdir(rec) or os.environ.get("SAUD_NID_REFRESH_OFF") == "1" or fixlib.killed("builtin-nid-table-refresh"):
            return
        os.makedirs(self.W("logs"), exist_ok=True)
        new = self.W("logs", f"ppu_hle_nids_{self.run_id}.cpp")
        r = subprocess.run([find_tool("python"), "-I", "-B", os.path.join(PS3RECOMP, "tools", "gen_hle_nids.py"), "--all",
                            "--out", new], capture_output=True, text=True)
        if r.returncode or not os.path.isfile(new):
            self.log(f"   NID table refresh: gen_hle_nids.py failed (exit {r.returncode}); the existing table is kept")
            return
        a = open(new, "rb").read(); b = open(cur, "rb").read() if os.path.isfile(cur) else b""
        if a != b:
            old_n, new_n = b.count(b"ps3_hle_register"), a.count(b"ps3_hle_register")
            open(cur, "wb").write(a)
            self.log(f"   NID table refreshed from the current libs: {old_n} -> {new_n} registrations ({cur})")

    @staticmethod
    def _lifter_hash():
        h = hashlib.sha256()
        for f in ("ppu_lifter.py", "ppu_disasm.py"):
            p = os.path.join(PS3RECOMP, "tools", f)
            if os.path.isfile(p):
                h.update(f.encode()); h.update(open(p, "rb").read())
        return h.hexdigest()[:16]

    @staticmethod
    def _layers_hash():
        h = hashlib.sha256()
        h.update(b"PROJECT_LAYOUT=4")      # 2 = exe link map (/MAP) for saud.hoststack (2026-12-02)
        # 4 = runtime_layer/src/saud_hangdump.c compiled into every game (guest-thread dump on demand, 2026-12-04)
        # 3 = SAUD audio layer (2026-12-02, saud.audio_tool): saud_cellAudio.obj linked in place of cellAudio.obj (kept as the
        #     fallback, MANIFEST "link": false), hle_pack saud_audio.inc. runtime_layer/build and src (build history and
        #     sources, never linked) are not part of the hash
        skip = {os.path.join(RUNTIME_LAYER, "build"), os.path.join(RUNTIME_LAYER, "src")}
        for base in (HLE_PACK, RUNTIME_LAYER):
            for root, dirs, fs in os.walk(base):
                dirs[:] = sorted(d for d in dirs if os.path.join(root, d) not in skip)
                for f in sorted(fs):
                    if f.endswith((".inc", ".obj", ".json")):
                        h.update(f.encode()); h.update(open(os.path.join(root, f), "rb").read())
        return h.hexdigest()[:16]

    def _quick_identity(self):
        sfo = self.src.get("PS3_GAME/PARAM.SFO")
        d = parse_sfo(self.src.read(sfo)) if sfo else {}
        tid = d.get("TITLE_ID") or "UNKNOWN"
        self.game_id = tid
        return tid

    def _source_unchanged(self):
        try:
            fp = GameSource(self.source_path).fingerprint() if self.src and self.src.kind == "folder" else \
                {"size": os.stat(self.source_path).st_size, "mtime_ns": os.stat(self.source_path).st_mtime_ns}
            ok = fp == self.state["source"]["fingerprint"]
            self.log(f"source unchanged check: {'OK' if ok else 'CHANGED (not by this engine: it only opens the source read-only)'}")
            return ok
        except Exception as e:
            self.log(f"source unchanged check failed: {e}")
            return None

    def _outputs_ok(self, st):
        if st == "system_ui":     # its exe, newer than the base exe it was built beside (a rebuilt base = build it again)
            if not self.system_ui_on:
                return True
            e, base = (self.state["stages"].get(k, {}).get("exe") for k in ("system_ui", "build"))
            if self.state["stages"].get("system_ui", {}).get("src_hash") != system_ui_src_hash():
                return False      # the overlay's sources changed since this exe was built: build it again
            return bool(e and base and os.path.isfile(e) and os.path.isfile(base) and os.path.getmtime(e) >= os.path.getmtime(base))
        need = {"analyze": ["analysis.json"], "extract": ["input/EBOOT.BIN"], "decrypt": ["elf/EBOOT.elf"], "load": ["out/EBOOT.functions.json"],
                "project": ["project/CMakeLists.txt"], "lift": ["project/recompiled/ppu_recomp.h"],
                "build": [self.state["stages"].get("build", {}).get("exe", "build/__none__")]}.get(st, [])
        return all(os.path.exists(p if os.path.isabs(p) else self.W(*p.split("/"))) for p in need)

    def _run_stage_with_retries(self, st):
        self._current = st
        ss = self.state["stages"][st]
        attempt_here = 0
        while True:
            if self.stop_flag.is_set():
                raise Stop("stopped by the user")
            if time.time() - self.t0 > self.budget_s:
                return self._finish(st, Result("FAIL", f"time budget of the run ({self.budget_s // 60} min) used up"))
            attempt_here += 1
            if attempt_here > self.max_attempts:
                return self._finish(st, Result("FAIL", f"attempt limit reached ({self.max_attempts} per stage)", data={"limit": True}))
            ss["attempts"] = ss.get("attempts", 0) + 1
            ss["status"] = "RUNNING"; ss["started"] = now(); self.save_state()
            self.emit("stage", st, "RUNNING", attempt_here, STAGE_AR[st])
            self.log(f"== stage {st} ({STAGE_AR[st]}) attempt {attempt_here}/{self.max_attempts}")
            t = time.time()
            try:
                res = getattr(self, "st_" + st)(attempt_here)
            except Stop:
                raise
            except Exception as e:
                import traceback
                lp = self.W("logs", f"{st}_a{attempt_here}_{self.run_id}_engine.log")
                open(lp, "w", encoding="utf-8").write(traceback.format_exc())
                res = Result("FAIL", f"{type(e).__name__}: {e}", log=lp)
            res.seconds = round(time.time() - t, 1)
            ss.setdefault("history", []).append({"attempt": attempt_here, "run": self.run_id, "status": res.status,
                                                 "message": res.message, "log": res.log, "seconds": res.seconds})
            text = self._log_text(res)
            # a failed / stalled / frozen test: the Strikeforce analyzers run on its log automatically (owner request
            # 2026-12-02: findings in the report, not "run sf_... by hand" as a next step)
            if st in ("run_test", "play_test") and res.status == "FAIL" and res.log:
                try:
                    res.data["analyzers"] = self._run_analyzers(st, res.log, res.data.get("frames_csv"), res.data.get("mix"))
                except Exception as ex:
                    self.log(f"   analyzers failed: {ex}")
                # saud.audio_tool may have appended its "[audio-tool] cause ..." lines to the log: FixMemory sees them
                text = self._log_text(res)
            # proof bookkeeping for a fix applied before this attempt (possibly before a rewind)
            pend = self.pending_proof.pop(st, None)
            pend = pend if isinstance(pend, list) else ([pend] if pend else [])
            now_ids = {m[0]["id"] for m in self.mem.match_text(text, st, res.exit_code, self.game_id)} if pend else set()
            for e in pend:      # each fix of a batch is judged by ITS OWN signature
                still = e["id"] in now_ids
                if res.status == "PASS" and not still:
                    self.mem.record_outcome(e["id"], self.game_id, self.run_id, st, "proven", evidence=res.log or "",
                                            note=f"stage {st} passed after the fix; signature absent")
                    self._fix_event(e, st, attempt_here, "proven")
                elif still:
                    self.mem.record_outcome(e["id"], self.game_id, self.run_id, st, "failed", evidence=res.log or "",
                                            note="signature still present after the fix")
                    self._fix_event(e, st, attempt_here, "failed")
                else:
                    self.mem.record_outcome(e["id"], self.game_id, self.run_id, st, "inconclusive", evidence=res.log or "",
                                            note=f"signature gone but stage {res.status}: the failure moved")
                    self._fix_event(e, st, attempt_here, "inconclusive")
            if res.status == "PASS" and st in ("run_test", "play_test"):
                # fix library: every compiled-in fix whose detector line is in this passing log was active in a working run
                # of this game -> recorded per game (2026-12-04)
                try:
                    from saud import fixlib
                    used = fixlib.record_active(self.mem, self._log_text(res), self.game_id, self.run_id, st)
                    if used:
                        self.log(f"   fix library: built-in fixes active in this passing {st}: {', '.join(used)}")
                except Exception as ex:
                    self.log(f"   fix library: recording active fixes failed: {ex}")
            if res.status in ("PASS", "NEEDS_USER", "DEFERRED"):
                return self._finish(st, res)
            # ---- diagnose: fix memory first
            matches = self.mem.match_text(text, st, res.exit_code, self.game_id)
            res.data["matches"] = [(m[0]["id"], m[0]["status"], m[1]) for m in matches[:12]]
            for e, ex, rank in matches[:6]:
                self.log(f"   memory: {e['status']:9} {'auto' if e['auto'] else 'manual'} {e['id']} <- {ex[:140]}")
            tried_ids = {x["entry"] for x in self.tried if x["stage"] == st}
            # every untried automatic fix, best first; one that is not applicable (already applied in an earlier run, at
            # its limit, nothing to act on) is recorded and the NEXT one is tried (it used to stop the run, 2026-12-02)
            # BATCH (2026-12-02): every applicable fix of the batchable kinds is applied before ONE rebuild; each keeps its
            # own record and its own proof (proven = stage passes AND its own signature is gone)
            batch, rewind_to = [], None
            for m in matches:
                if res.data.get("no_retry"):
                    break
                if not m[0]["auto"] or m[0]["id"] in tried_ids or m[0]["status"] == "failed":
                    continue
                e = m[0]
                from saud import fixlib
                if fixlib.killed(e["id"]):          # fix library kill switch SAUD_FIX_OFF (2026-12-04)
                    self.log(f"   fix '{e['id']}' matches but is switched off ({fixlib.FIX_OFF_ENV})")
                    continue
                if batch and e["action"].get("type") not in BATCHABLE:
                    continue
                self.log(f"   trying automatic fix '{e['id']}': {e['solution']}")
                self._resume_from = None
                applied = self._apply(e, st)
                self.tried.append({"entry": e["id"], "stage": st, "attempt": attempt_here, "action": e["action"],
                                   "applied": bool(applied), "result": "pending" if applied else
                                   "not applicable (already applied or nothing to act on)", "title": e["title"]})
                tried_ids.add(e["id"])
                if not applied:
                    continue
                self.log(f"   applying automatic fix '{e['id']}'" + (" (batched)" if batch else ""))
                self.state["fix_history"].append({"run": self.run_id, "stage": st, "entry": e["id"], "action": e["action"],
                                                  "time": now(), "batch": len(batch)})
                batch.append(e)
                if applied == "rewind" and self._resume_from and \
                        (rewind_to is None or STAGES.index(self._resume_from) < STAGES.index(rewind_to)):
                    rewind_to = self._resume_from
                if e["action"].get("type") not in BATCHABLE:
                    break
            self.save_state()
            if len(batch) > 1:
                self.log(f"   batched {len(batch)} fixes before one rebuild: " + ", ".join(x["id"] for x in batch))
            fix = (batch,) if batch else None
            if not matches:
                line = self._error_line(text)
                if line:
                    eid = self.mem.learn_unknown(self.game_id, self.run_id, st, line, evidence=res.log or "")
                    res.data["learned"] = eid
                    self.log(f"   memory: unknown failure, learned as {eid}")
            if not fix and st == "run_test" and not self.explored and not res.data.get("no_retry") \
                    and res.data.get("milestones") is not None:
                self.explored = True                       # once per engine run (bounded)
                ent = self._explore(res)
                if ent:
                    self.tried.append({"entry": ent["id"], "stage": st, "attempt": attempt_here, "action": ent["action"],
                                       "applied": True, "result": "pending", "title": ent["title"]})
                    self.state["options"]["env"].update(ent["action"]["env"]); self.save_state()
                    self.pending_proof[st] = ent
                    continue
            if not fix or res.data.get("no_retry"):
                return self._finish(st, res)
            self.pending_proof[st] = list(fix[0])
            ids = ", ".join(x["id"] for x in fix[0])
            if rewind_to:
                self._finish(st, Result("PENDING", f"waiting for re-run after fix(es) {ids}", log=res.log))
                return Result("REWIND", "rewind", data={"to": rewind_to, "entry": ids})

    # ------------------------------------------------------------------ doubling law + novelty ladder
    def _explore(self, base_res):
        """sfauto 'explore' made generic: doubling rounds (1, 2, 4 runs) of knob mutations; novelty = sfauto.signature()
        set difference; a knob set is adopted only if it reaches MORE boot milestones than the failing baseline in TWO
        separate runs (one run is MEASURED, two agreeing runs are VERIFIED). Returns a fix-memory entry or None."""
        import random
        sys.path.insert(0, os.path.join(PROJECT_ROOT, "sfauto"))
        try:
            import sfauto as sfa                      # reuse parse() + signature() exactly as they are
        except Exception as e:
            self.log(f"   explore: sfauto.py not importable ({e}); skipped"); return None
        base_txt = self._log_text(base_res)
        base_score = len(base_res.data.get("milestones") or [])
        o = self.state["options"]
        cfg = json.dumps({"env": o.get("env"), "hle_pack": o.get("hle_pack"), "runtime_layer": o.get("runtime_layer"),
                          "exe": self.state["stages"]["build"].get("exe"), "base": base_score}, sort_keys=True)
        if any(x.get("config") == cfg for x in self.state.get("explore", [])):
            self.log("   explore: this exact configuration was already explored in an earlier run (ladder in state.json): skipped")
            return None
        seen = set(sfa.signature(sfa.parse(base_txt, "")))
        rng = random.Random(1); tried = set(); best = None
        secs = min(self.test_seconds, 60)
        self.log(f"   explore (doubling law): baseline {base_score} milestone(s); rounds 1,2,4; {secs} s per run")
        ladder = []
        for r in range(self.explore_rounds):
            batch = []
            while len(batch) < 2 ** r and len(tried) < 200:
                k = {}
                for name in rng.sample(sorted(GENERIC_KNOBS), rng.choice([1, 1, 2])):
                    v = rng.choice([x for x in GENERIC_KNOBS[name] if x is not None])
                    k[name] = v
                key = json.dumps(k, sort_keys=True)
                if key not in tried:
                    tried.add(key); batch.append(k)
            for k in batch:
                f = self._boot(k, secs, "explore")
                if f is None:
                    return None
                sig = set(sfa.signature(sfa.parse(f["text"], ""))); new = sorted(sig - seen); seen |= sig
                ladder.append({"knobs": k, "score": f["score"], "n_new": len(new), "log": f["log"]})
                self.log(f"   explore r{r}: {k} -> {f['score']} milestone(s), {len(new)} new signature item(s)")
                if f["score"] > base_score and (not best or f["score"] > best["score"]):
                    best = {"knobs": k, "score": f["score"], "log": f["log"]}
        self.state.setdefault("explore", []).append({"run": self.run_id, "baseline": base_score, "ladder": ladder, "config": cfg})
        self.save_state()
        if not best:
            self.notes.append(f"doubling-law explore: {len(ladder)} knob set(s) tried, none reached more milestones than the "
                              f"baseline ({base_score}); novelty alone was not adopted (not proven to help)")
            return None
        again = self._boot(best["knobs"], secs, "explore_verify")
        if not again or again["score"] <= base_score:
            self.notes.append(f"explore: {best['knobs']} helped once ({best['score']}) but not in the verification run: not adopted")
            return None
        from saud.fixmemory import normalise_line
        line = self._error_line(base_txt) or "boot test failed"
        eid = "explore-" + hashlib.sha1(json.dumps(best["knobs"], sort_keys=True).encode()).hexdigest()[:10]
        ent = dict(id=eid, title=f"Runtime switches {best['knobs']} took the boot further ({base_score} -> {best['score']} milestones)",
                   stage="run_test", kind="log_regex", pattern=normalise_line(line), action={"type": "set_env", "env": best["knobs"]},
                   auto=True, severity="medium", cause="found by the doubling-law explorer (verified in 2 runs)",
                   solution=f"set {best['knobs']}", source="learned:novelty-explore", origin_game=self.game_id,
                   scope=f"game:{self.game_id}")      # game-specific until proven on a second game (FixMemory.promote)
        self.mem.put(ent)
        self.log(f"   explore: adopting {best['knobs']} (verified twice: {best['score']}, {again['score']} > {base_score})")
        return self.mem.get(eid)

    def _boot_env(self):
        g = self.W("game"); sb = self.W("sandbox")
        env = {"PS3_VFS_ROOT": g, "PS3_HDD0_ROOT": os.path.join(sb, "hdd0"), "PS3_HDD1_ROOT": os.path.join(sb, "hdd1"),
               "PS3_GAMEDATA_ROOT": os.path.join(sb, "gamedata"), "PS3_TITLE": f"SAUD AutoConverter test - {self.game_id}",
               "D3D12_DROP_STATS_EVERY": "120",       # shared backend prints flips/rendered every 120 frames = frame proof
               "SPU_DUMP_MISS": self.W("spu_dumps"),  # unlifted run-time SPU programs saved for native lifting later
               # run-time loaded SPU code MODULES (firmware PIC such as flashATRAC.pic, DSP plugins) that the interpreter
               # runs: local store + DMA history captured once per (image, pc) for a later native lift (Strikeforce N1)
               "SPU_DUMP_UNLIFTED": self.W("spu_unlifted"),
               # clean PC save folder (cellSaveData PS3_SAVEDATA_DIR): saves/<SAVEDIR>/..., no PS3 account path. The
               # test uses the sandbox copy; the generated PLAY launcher uses <game>\saves
               "PS3_SAVEDATA_DIR": os.path.join(sb, "saves"),
               # owner rule 2026-12-02: never fake success for an unimplemented function. An import with no handler
               # returns CELL_ERROR_ERROR (0x8001003F) and is listed in cwd/unresolved_nids.txt -> "unsupported
               # functions" in the play test and the report
               "PS3_HLE_UNRESOLVED": "fail",
               # unattended tests: the runtime's own default answer for yes/no dialogs, written out (unset = "yes" in
               # cellMsgDialog.c, so the base exe behaves exactly as before), and no saved player settings. With either
               # set, an exe built with the SAUD System UI keeps every dialog headless (system_ui/README.md)
               "MSGDIALOG_ANSWER": "yes", "SAUD_SETTINGS_OFF": "1"}
        os.makedirs(self.W("spu_dumps"), exist_ok=True); os.makedirs(self.W("spu_unlifted"), exist_ok=True)
        for d in ("hdd0", "hdd1", "gamedata", "cwd", "saves"):
            os.makedirs(os.path.join(sb, d), exist_ok=True)
        # [saud-wws] 2026-12-04: local store + sidecar the first time the SPU interpreter takes code at a new (image, entry,
        # code hash) (runtime layer [saud-spudump], inFamous T-113): seeds for the next automatic WWS job-module lift.
        # SAUD_SPU_CAPTURE_OFF=1 = no capture.
        if os.environ.get("SAUD_SPU_CAPTURE_OFF") != "1":
            env["SAUD_SPU_DUMP_DIR"] = self.W("spu_ls_capture"); os.makedirs(self.W("spu_ls_capture"), exist_ok=True)
        # [saud-hangdump] trigger file + dump folder of the guest-thread dump (saud.hangdump writes the trigger on a stall)
        env["SAUD_HANGDUMP_TRIGGER"] = self.W("sandbox", "hangdump_trigger.txt")
        env["SAUD_HANGDUMP_DIR"] = self.W("logs", "hangdump")
        env.update(self.state["options"]["env"])
        # fix library kill switch (saud.fixlib, 2026-12-04): SAUD_FIX_OFF=<id,...> turns a compiled-in fix off through its
        # own run-time switch (e.g. builtin-spurs-job-queue -> SAUD_JQ_OFF=1)
        from saud import fixlib
        mem = getattr(self, "mem", None)
        off = fixlib.env_for_killed(mem.entries()) if (mem is not None and fixlib.killed_ids()) else {}
        if off:
            env.update(off)
            self.log(f"   fix library kill switch {fixlib.FIX_OFF_ENV}={os.environ.get(fixlib.FIX_OFF_ENV)}: {off}")
        env["PS3_HLE_UNRESOLVED"] = "fail"      # not overridable by a learned switch: no fake success, ever
        return env

    def _unsupported_functions(self, since):
        """the imports with no handler this run called (runtime writes cwd/unresolved_nids.txt) -> [{nid, calls, lib, name}]"""
        p = self.W("sandbox", "cwd", "unresolved_nids.txt")
        if not os.path.isfile(p) or os.path.getmtime(p) < since:
            return []                                   # not written this run = nothing unresolved was called
        libs = {}
        try:
            for e in json.load(open(self.W("out", "EBOOT.imports.json"), encoding="utf-8")):
                libs[int(e["nid"], 16)] = e["library"]
        except Exception:
            pass
        out = []
        for ln in open(p, encoding="utf-8", errors="replace"):
            m = re.match(r"0x([0-9A-Fa-f]{8})\t(\d+)\t(.*)", ln.strip())
            if m:
                nid = int(m.group(1), 16)
                out.append({"nid": f"0x{nid:08X}", "calls": int(m.group(2)), "lib": libs.get(nid, "?"),
                            "name": m.group(3) if m.group(3) not in ("", "?") else "?"})
        return out

    def _boot(self, extra_env, secs, tag, exe=None):
        """one time-boxed sandboxed boot; -> {score, milestones, text, log, alive, code} or None if a game is running"""
        if self._blocking_games():
            return None
        exe = exe or self.state["stages"]["build"]["exe"]
        env = self._boot_env(); env.update(extra_env or {})
        elf = os.path.join(self.W("game"), "PS3_GAME", "USRDIR", "EBOOT.elf")
        n = len(os.listdir(self.W("logs")))
        shots = sorted({t for t in (15, 30, 45, 60, 75, secs - 8) if 0 < t < secs}) if tag != "explore" else []
        watch = BootWatch()
        t0 = time.time()
        code, log, alive = self.run_tool(tag, n, [exe, elf], secs, env=env, cwd=os.path.join(self.W("sandbox"), "cwd"),
                                         priority=0, stream=False, shots=shots, watch=watch)
        wsum = watch.summary(); wsum["verdict"] = (self.last_watch or {}).get("verdict") or watch.verdict()[0]
        wsum["reason"] = (self.last_watch or {}).get("reason") or watch.verdict()[1]; wsum["test_seconds"] = round(time.time() - t0, 1)
        deadlocked = wsum["verdict"] == "deadlock" and self.last_watch is not None
        if deadlocked:
            alive = False                       # ended by the detector, not survived
        self.log(f"   watchdog: {wsum['verdict']} after {wsum['test_seconds']} s"
                 + (f" -- {wsum['reason']}" if wsum.get("reason") else "") + f"; progress {wsum['progress_kinds']}")
        txt = open(log, encoding="utf-8", errors="replace").read()
        reached = [m for m, rx in MILESTONES if re.search(rx, txt, re.M)]
        # frame counters: SDK backend "[D3D12 drops] flips=N rendered=N", stable n22 backend (runtime layer)
        # "[sf-frame] flips=N rendered=N" (the detector missed the second form until 2026-12-02)
        st = [(int(a), int(b)) for a, b in re.findall(r"\[(?:D3D12 drops|sf-frame)\] flips=(\d+) rendered=(\d+)", txt)]
        fps = [float(x) for x in re.findall(r"presents=\d+ in [\d.]+s = ([\d.]+) game fps", txt)]
        flips = max([a for a, _ in st] or [0]); rendered = max([b for _, b in st] or [0])
        if flips >= 30 and rendered > 0:
            reached.append("frames")
        nids = sorted(set(re.findall(r"UNRESOLVED NID (0x[0-9A-Fa-f]{8})", txt)))
        draws = [int(x) for x in re.findall(r"\[sf-frame\] flips=\d+ rendered=\d+ \S+ last_draws=(\d+)", txt)]
        return {"score": len(reached), "milestones": reached, "text": txt, "log": log, "alive": alive, "code": code,
                "flips": flips, "rendered": rendered, "unresolved": self._nid_names(nids),
                "fps_samples": fps[-6:], "last_draws": draws[-6:], "shots": getattr(self, "last_shots", []),
                "watch": wsum, "deadlock": deadlocked}

    @staticmethod
    def _nid_names(nids):
        if not nids:
            return []
        sys.path.insert(0, os.path.join(PS3RECOMP, "tools"))
        try:
            import nid_database as nd
            db = nd.get_default_db()
        except Exception:
            db = None
        out = []
        for n in nids:
            name = None
            try:
                r = db.lookup_nid(int(n, 16)) if db else None
                name = "::".join(r) if r else None
            except Exception:
                name = None
            out.append(f"{n} {name or '?'}")
        return out

    def _fix_event(self, e, st, attempt, result):
        for x in reversed(self.tried):
            if x["entry"] == e["id"] and x["stage"] == st:
                x["result"] = result; x["proof_attempt"] = attempt; break
        self.log(f"   fix '{e['id']}' -> {result}")

    def _finish(self, st, res):
        ss = self.state["stages"][st]
        ss["status"] = res.status; ss["message"] = res.message; ss["finished"] = now(); ss["log"] = res.log
        ss["data"] = {k: v for k, v in res.data.items() if k not in ("traceback",)}
        self.save_state()
        self.emit("stage", st, res.status, ss["attempts"], res.message)
        self.log(f"   {st}: {res.status} - {res.message}")
        self.last = res
        return res

    def _log_text(self, res):
        parts = []
        if res.status != "PASS":
            parts.append(res.message)
        if res.log and os.path.isfile(res.log):
            # whole log, repeated lines collapsed (a 90 s boot can print 60k identical wait lines that pushed the real
            # error out of a tail window: fixed 2026-12-02 after the SW3Z 'SPU program dropped' line was missed)
            seen, keep = set(), []
            with open(res.log, encoding="utf-8", errors="replace") as f:
                for line in f:
                    k = re.sub(r"\d+", "#", line[:160])
                    if k in seen:
                        continue
                    seen.add(k); keep.append(line.rstrip("\n"))
                    if len(keep) >= 50000:
                        break
            parts.append("\n".join(keep))
        return "\n".join(parts)

    @staticmethod
    def _error_line(text):
        rx = re.compile(r"(error|fatal|FATAL|failed|Traceback|exception|Exception|not found|cannot|refus)", re.I)
        lines = [l for l in text.splitlines() if l.strip() and not l.startswith("[engine] cmd")]
        hit = [l for l in lines if rx.search(l)]
        return (hit[0] if hit else (lines[-1] if lines else "")).strip()

    def _apply(self, e, st):
        a, opt = e["action"], self.state["options"]
        t = a.get("type")
        if t == "build_jobs_halve":
            if opt["build_jobs"] <= 1:
                return False
            opt["build_jobs"] = max(1, opt["build_jobs"] // 2)
        elif t == "add_cflag":
            if a["flag"] in opt["cflags"]:
                return False
            opt["cflags"].append(a["flag"]); self._clean_build()
        elif t == "clean_build_dir":
            if not self._clean_build():
                return False
        elif t == "force_clang_cl":
            opt["force_clang_cl"] = True; self._clean_build()
        elif t == "timeout_x2":
            cur = opt["timeouts"].get(a["stage"], DEFAULT_TIMEOUT[a["stage"]])
            if cur >= DEFAULT_TIMEOUT[a["stage"]] * 4:
                return False
            opt["timeouts"][a["stage"]] = cur * 2
        elif t == "set_env":
            if all(opt["env"].get(k) == v for k, v in a["env"].items()):
                return False
            opt["env"].update(a["env"])
        elif t in ("hle_pack", "runtime_layer"):
            if opt.get(t):
                return False
            opt[t] = True
            for s in ("project", "build"):          # lift/spu outputs stay valid; the build is incremental (same folder)
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.notes.append(f"fix '{e['id']}': {t} added (project -> build -> {st} again)")
            self._resume_from = "project"
            self.save_state()
            return "rewind"
        elif t == "spu_lift_runtime_dumps":
            dumps = self._spu_dumps()
            done = set(opt.get("spu_dumps_lifted", []))
            if not dumps or set(map(os.path.basename, dumps)) <= done:
                return False                     # nothing new was dumped: this action cannot help
            opt["spu_runtime_dumps"] = True
            opt["spu_dumps_lifted"] = sorted(done | set(map(os.path.basename, dumps)))
            for s in ("spu", "build"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.notes.append(f"fix '{e['id']}': {len(dumps)} run-time SPU program(s) lifted to native code (spu -> build -> {st})")
            self._resume_from = "spu"
            self.save_state()
            return "rewind"
        elif t == "spu_lift_runtime_modules":
            caps = sorted(f for f in os.listdir(self.W("spu_unlifted")) if f.endswith(".txt")) if os.path.isdir(self.W("spu_unlifted")) else []
            if not caps or set(caps) <= set(opt.get("spu_modules_lifted", [])):
                return False                     # nothing new was captured: this action cannot help
            for s in ("spu", "build"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.notes.append(f"fix '{e['id']}': {len(caps)} run-time SPU code capture(s) -> modules lifted (spu -> build -> {st})")
            self._resume_from = "spu"
            self.save_state()
            return "rewind"
        elif t == "spu_lift_overlays":
            spu_dir = self.W("project", "spu"); inv_p = os.path.join(spu_dir, "inventory.json")
            progs = json.load(open(inv_p, encoding="utf-8")).get("programs", []) if os.path.isfile(inv_p) else []
            ovl = [x for x in progs if "overlapping PT_LOAD" in (x.get("reason") or "")]
            if opt.get(t) or not ovl or not opt.get("runtime_layer"):     # verified overlay regions need the runtime layer
                return False
            opt[t] = True
            for s in ("spu", "build"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.notes.append(f"fix '{e['id']}': {len(ovl)} SPU overlay program(s) lifted part by part (spu -> build -> {st})")
            self._resume_from = "spu"
            self.save_state()
            return "rewind"
        elif t == "spu_register_dataword_partials":
            spu_dir = self.W("project", "spu"); inv_p = os.path.join(spu_dir, "inventory.json")
            progs = json.load(open(inv_p, encoding="utf-8")).get("programs", []) if os.path.isfile(inv_p) else []
            parts = self._dataword_partials(spu_dir, progs)
            if opt.get(t) or not parts:
                return False
            opt[t] = True
            for s in ("spu", "build"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self.notes.append(f"fix '{e['id']}': {len(parts)} SPU program(s) with only data words in .text registered as native code")
            self._resume_from = "spu"
            self.save_state()
            return "rewind"
        elif t == "tool_pythonpath":
            if opt.get("tool_pythonpath"):
                return False
            opt["tool_pythonpath"] = True
        elif t == "set_env_dev_flash":
            df = find_tool("dev_flash")
            if not df or opt["env"].get("PS3_DEV_FLASH") == df:
                return False
            opt["env"]["PS3_DEV_FLASH"] = df
        elif t == "relift_hle":
            for s in ("lift", "spu", "build"):
                self.state["stages"].setdefault(s, {})["status"] = "PENDING"
            self._clean_build()
            self.notes.append(f"fix '{e['id']}': lift -> spu -> build -> {st} run again")
            self._resume_from = "lift"
            self.save_state()
            return "rewind"
        else:
            return False
        self.save_state()
        return True

    def _clean_build(self):
        """owner rule (2026-12-02): the engine never deletes files. A 'clean' build = a NEW build folder; old ones stay
        (listed in the report so the owner can remove them if he wants)."""
        opt = self.state["options"]
        n = int(opt.get("build_seq", 1)) + 1
        if n > 4:
            return False
        opt["build_seq"] = n; opt["build_dir"] = f"build_{n}"
        self.notes.append(f"clean rebuild in a new folder '{opt['build_dir']}' (older build folders kept, never deleted)")
        self.state["stages"].setdefault("build", {})["status"] = "PENDING"
        return True

    # ================================================================================================ stages
    def st_preflight(self, attempt):
        rep, missing = {}, []
        for k in ("python", "clang_cl", "cmake", "ninja", "vcvars"):
            p = find_tool(k); rep[k] = p
            if not p:
                missing.append(k)
        rep["ps3recomp"] = PS3RECOMP if os.path.isfile(os.path.join(PS3RECOMP, "tools", "ppu_lifter.py")) else None
        rep["dev_flash"] = find_tool("dev_flash")
        rep["rpcs3_decrypter"] = find_rpcs3()
        rep["free_gb"] = round(free_gb(self.work_root), 1)
        rep["games_running"] = self._blocking_games()
        self.state["toolchain"] = rep
        json.dump(rep, open(self.W("toolchain.json"), "w", encoding="utf-8"), indent=1)
        for k, v in rep.items():
            self.log(f"   {k:14} {v}")
        if not rep["ps3recomp"]:
            return Result("NEEDS_USER", f"ps3recomp toolkit not found at {PS3RECOMP}")
        if missing:
            self.notes.append("missing tools (needed from 'build' on): " + ", ".join(missing))
        if rep["free_gb"] < MIN_FREE_GB:
            return Result("NEEDS_USER", f"[engine] DISK_LOW only {rep['free_gb']} GB free on the work drive (need >= {MIN_FREE_GB})")
        return Result("PASS", "toolkit found" + (f"; missing: {', '.join(missing)}" if missing else "; all build tools found"),
                      data=rep)

    def st_analyze(self, attempt):
        s = self.src
        sfo_i = s.get("PS3_GAME/PARAM.SFO")
        if not sfo_i:
            return Result("NEEDS_USER", "no PARAM.SFO: this is not a PS3 game (choose a disc ISO, a .pkg, the folder that holds "
                                        "PS3_GAME, or a PSN/HDD game folder with PARAM.SFO + USRDIR)")
        sfo = parse_sfo(s.read(sfo_i))
        eb = s.get("PS3_GAME/USRDIR/EBOOT.BIN")
        if not eb:
            return Result("NEEDS_USER", "no USRDIR/EBOOT.BIN in the source (a .pkg that is only an update or DLC has no "
                                        "EBOOT.BIN: choose the full game package)")
        head = s.read(eb, 0, min(eb["size"], 1 << 16))
        info = parse_self(head)
        exe_like, ext_count, total = [], {}, 0
        for k, v in s.files.items():
            if v.get("dir"):
                continue
            total += v["size"]
            ext = os.path.splitext(k)[1].upper() or "(none)"
            ext_count[ext] = ext_count.get(ext, 0) + 1
            if ext in (".SELF", ".SPRX", ".PRX", ".ELF") or k.upper().endswith("EBOOT.BIN"):
                if not k.upper().startswith("PS3_UPDATE"):
                    exe_like.append({"path": k, "size": v["size"]})
        a = {"title": sfo.get("TITLE"), "title_id": sfo.get("TITLE_ID"), "app_ver": sfo.get("APP_VER"),
             "version": sfo.get("VERSION"), "category": sfo.get("CATEGORY"), "ps3_system_ver": sfo.get("PS3_SYSTEM_VER"),
             "resolution_flags": sfo.get("RESOLUTION"), "sound_format_flags": sfo.get("SOUND_FORMAT"),
             "source_kind": s.kind, "files": sum(1 for v in s.files.values() if not v.get("dir")),
             "total_bytes": total, "extensions": dict(sorted(ext_count.items(), key=lambda kv: -kv[1])[:20]),
             "executables": exe_like, "has_update_folder": any(k.upper().startswith("PS3_UPDATE") for k in s.files),
             "npdrm_edata_files": ext_count.get(".SDAT", 0) + ext_count.get(".EDAT", 0)}
        if info:
            a["eboot"] = {k: v for k, v in info.items() if k not in ("elf_header", "ph_bytes")}
            a["eboot"]["format"] = "SELF (debug/fake-signed)" if info["debug"] or info["encrypted_segments"] == 0 else "SELF (retail, encrypted)"
        elif head[:4] == b"\x7fELF":
            a["eboot"] = {"format": "plain ELF"}
        else:
            a["eboot"] = {"format": "unknown", "prefix": head[:16].hex()}
        self.analysis = a
        self.state["game"] = {k: a[k] for k in ("title", "title_id", "app_ver", "category")}
        json.dump(a, open(self.W("analysis.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        self.log(f"   game: {a['title']} [{a['title_id']}] v{a['app_ver']}  files={a['files']}  "
                 f"size={total / 2**30:.1f} GB  EBOOT={a['eboot']['format']}")
        if a["npdrm_edata_files"]:
            self.notes.append(f"{a['npdrm_edata_files']} SDAT/EDAT (NPDRM-encrypted data) files: they will need decryption too")
        return Result("PASS", f"{a['title']} [{a['title_id']}] v{a['app_ver']}, {a['files']} files, EBOOT: {a['eboot']['format']}",
                      data={"title_id": a["title_id"]})

    def _analysis(self):
        if not getattr(self, "analysis", None):
            self.analysis = json.load(open(self.W("analysis.json"), encoding="utf-8"))
        return self.analysis

    def st_extract(self, attempt):
        a = self._analysis()
        need = sum(x["size"] for x in a["executables"]) / 2**30 + 1
        if free_gb(self.wdir) < need + MIN_FREE_GB:
            return Result("NEEDS_USER", "[engine] DISK_LOW not enough free space to copy the executables")
        man = []
        for rel in ["PS3_GAME/PARAM.SFO"] + [x["path"] for x in a["executables"]]:
            it = self.src.get(rel)
            dest = self.W("input", *rel.split("/")[-1:]) if rel.upper().endswith(("EBOOT.BIN", "PARAM.SFO")) else \
                self.W("input", "modules", *rel.split("/")[2:])
            h = self.src.copy(it, dest)
            src_h = hashlib.sha256(self.src.read(it)).hexdigest() if it["size"] < (256 << 20) else None
            if src_h and src_h != h:
                return Result("FAIL", f"copy of {rel} differs from the source")
            man.append({"source": rel, "copy": os.path.relpath(dest, self.wdir), "size": it["size"], "sha256": h})
            self.log(f"   copied {rel} ({it['size']:,} bytes) sha256 {h[:16]}...")
        json.dump(man, open(self.W("input", "MANIFEST.json"), "w"), indent=1)
        return Result("PASS", f"{len(man)} files copied into the work folder (source opened read-only)")

    def st_decrypt(self, attempt):
        log = self.W("logs", f"decrypt_a{attempt}_{self.run_id}.log")
        eb = self.W("input", "EBOOT.BIN")
        out = self.W("elf", "EBOOT.elf")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        head = open(eb, "rb").read(1 << 16)
        L = []
        if head[:4] == b"\x7fELF":
            shutil.copyfile(eb, out)
            L.append("[decrypt] PLAIN_ELF EBOOT.BIN is already an ELF")
            open(log, "w").write("\n".join(L))
            return Result("PASS", "EBOOT.BIN is already a plain ELF", log=log)
        info = parse_self(head)
        if not info:
            L.append("[decrypt] UNKNOWN_FORMAT " + head[:16].hex()); open(log, "w").write("\n".join(L))
            return Result("FAIL", "EBOOT.BIN is neither SELF nor ELF", log=log, data={"no_retry": True})
        if info["debug"] or info["encrypted_segments"] == 0:
            code, tlog, _ = self.run_tool("decrypt", attempt, [find_tool("python"), "-I", "-B",
                                          os.path.join(PS3RECOMP, "tools", "unfself.py"), eb, "--output", out], 600)
            ok = code == 0 and os.path.isfile(out) and open(out, "rb").read(4) == b"\x7fELF"
            return Result("PASS" if ok else "FAIL", "debug fSELF rebuilt with ps3recomp unfself.py" if ok else
                          "unfself.py could not rebuild the ELF", log=tlog, exit_code=code)
        L.append(f"[decrypt] RETAIL_ENCRYPTED {info['encrypted_segments']}/{len(info['segments'])} segments encrypted, "
                 f"key revision 0x{info['key_revision']:X}, auth id {info['auth_id']}, elf size {info['elf_size']}")
        # owner-supplied decrypted ELF: validated against the SELF's plaintext ELF header + program headers
        cands = [self.W("supplied", "EBOOT.elf"), self.W("supplied", "EBOOT.ELF"), self.W("input", "EBOOT.elf")]
        if self.src.kind == "folder":
            usr = os.path.dirname(self.src.get("PS3_GAME/USRDIR/EBOOT.BIN")["full"])
            cands += [os.path.join(usr, "EBOOT.elf"), os.path.join(self.src.base, "EBOOT.elf")]
        else:
            cands += [os.path.join(os.path.dirname(self.source_path), "EBOOT.elf")]
        for c in cands:
            if not os.path.isfile(c):
                continue
            ok, why = self.validate_elf(c, info)
            L.append(f"[decrypt] candidate {c}: {'OK' if ok else 'SUPPLIED_ELF_MISMATCH ' + why}")
            if ok:
                shutil.copyfile(c, out)
                open(log, "w").write("\n".join(L))
                return Result("PASS", f"owner-supplied EBOOT.elf validated against this EBOOT.BIN ({why})", log=log)
        # owner-approved (2026-12-02): the owner's own RPCS3 as an EXTERNAL decryption tool ("rpcs3 --decrypt").
        # Build-time only: the converted exe never loads or needs RPCS3; it runs on a copy in work/rpcs3_decrypt.
        rp = find_rpcs3()
        if rp:
            self._install_raps(rp, L)        # PSN titles: their .rap license so 'rpcs3 --decrypt' finds the NPDRM key
            if any(g.lower().startswith("rpcs3.exe") for g in self._blocking_games()):
                open(log, "w").write("\n".join(L + ["[decrypt] RPCS3_RUNNING"]))
                return Result("DEFERRED", "RPCS3 is open: close it yourself (the engine never closes it) and press Convert again",
                              log=log)
            d = self.W("rpcs3_decrypt", f"{self.run_id}_a{attempt}")   # fresh folder per attempt: nothing is deleted
            os.makedirs(d, exist_ok=True)
            shutil.copyfile(eb, os.path.join(d, "EBOOT.BIN"))
            code, tlog, to = self.run_tool("decrypt_rpcs3", attempt, [rp, "--decrypt", os.path.join(d, "EBOOT.BIN")], 600,
                                           cwd=os.path.dirname(rp), stream=False)
            got = os.path.join(d, "EBOOT.elf")
            if os.path.isfile(got):
                ok, why = self.validate_elf(got, info)
                L.append(f"[decrypt] rpcs3 {rp} exit {code}: {'OK ' + why if ok else 'SUPPLIED_ELF_MISMATCH ' + why}")
                if ok:
                    shutil.copyfile(got, out)
                    L.append(f"[decrypt] sha256 {sha256_file(out)}")
                    open(log, "w").write("\n".join(L))
                    self.notes.append(f"EBOOT.BIN decrypted automatically by the owner's RPCS3 ({rp}, GPL-2.0, used as a separate "
                                      "tool at conversion time only; the converted game does not need it)")
                    return Result("PASS", f"decrypted by RPCS3 --decrypt and validated ({why})", log=log,
                                  evidence=[log, tlog], data={"decrypter": rp})
            else:
                L.append(f"[decrypt] RPCS3_DECRYPT_FAILED exit {code}{' (time limit)' if to else ''}: no EBOOT.elf written "
                         + ("(the .rap license files were installed: check that one matches this game's content id)" if self.raps
                            else "(a PSN title needs its .rap license: put it beside the .pkg or game folder)"))
        else:
            L.append("[decrypt] RPCS3_NOT_FOUND no RPCS3 folder install found (set SAUD_RPCS3 to rpcs3.exe)")
        open(log, "w").write("\n".join(L))
        msg = ("EBOOT.BIN is a retail encrypted SELF and automatic decryption with RPCS3 " +
               ("failed" if rp else "is unavailable (RPCS3 not found)") +
               f". Put a decrypted EBOOT.elf in: {self.W('supplied')} and press Convert again: the engine validates it.")
        return Result("NEEDS_USER", msg, log=log, data={"supplied_dir": self.W("supplied"), "eboot_copy": eb,
                                                         "self": {k: v for k, v in info.items() if k not in ("elf_header", "ph_bytes")}})

    @staticmethod
    def validate_elf(path, info):
        b = open(path, "rb").read(1 << 16)
        if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 2:
            return False, "not an ELF64 big-endian file"
        if struct.unpack_from(">H", b, 18)[0] != 21:
            return False, "not PowerPC64"
        size = os.path.getsize(path)
        if b[:64] != info["elf_header"]:
            return False, "ELF header differs from the one stored in this EBOOT.BIN"
        phoff = struct.unpack_from(">Q", b, 32)[0]
        if b[phoff:phoff + len(info["ph_bytes"])] != info["ph_bytes"]:
            return False, "program headers differ from this EBOOT.BIN"
        note = f"header + {len(info['segments'])} program headers identical, size {size:,}"
        if size != info["elf_size"]:
            note += f" (SELF declares {info['elf_size']:,}: section table may be trimmed)"
        return True, note

    def st_load(self, attempt):
        out = self.W("out"); os.makedirs(out, exist_ok=True)
        code, log, to = self.run_tool("load", attempt, [find_tool("python"), "-I", "-B",
                                      os.path.join(PS3RECOMP, "tools", "ppu_loader.py"), self.W("elf", "EBOOT.elf"), "-o", out],
                                      self._timeout("load"))
        fj = os.path.join(out, "EBOOT.functions.json")
        if code or not os.path.isfile(fj):
            return Result("FAIL", f"ppu_loader.py failed (exit {code})", log=log, exit_code=code)
        nf = len(json.load(open(fj))); ni = len(json.load(open(os.path.join(out, "EBOOT.imports.json"))))
        if nf < 10:
            return Result("FAIL", f"only {nf} functions found: the ELF is probably not decrypted correctly", log=log)
        return Result("PASS", f"{nf:,} functions, {ni:,} firmware imports", log=log, data={"functions": nf, "imports": ni})

    def st_project(self, attempt):
        p = self.W("project")
        if not os.path.isfile(os.path.join(p, "CMakeLists.txt")):
            shutil.copytree(os.path.join(PS3RECOMP, "templates", "project"), p, dirs_exist_ok=True)
        cm = os.path.join(p, "CMakeLists.txt")
        s = open(cm, encoding="utf-8").read()
        name = "SAUD_PS3_" + re.sub(r"[^A-Za-z0-9]", "", self.game_id or "GAME")
        s2 = re.sub(r"project\(MyGameRecomp", f"project({name}", s, count=1)
        if s2 != s:
            open(cm, "w", encoding="utf-8").write(s2)
        self.state["stages"]["project"]["exe_name"] = name + ".exe"
        # stubs.cpp is regenerated every time from the template (+ the HLE pack when the option is on)
        stubs = open(os.path.join(PS3RECOMP, "templates", "project", "stubs.cpp"), encoding="utf-8").read()
        msg = "project created from the ps3recomp template (target %s.exe)" % name
        hle_cmake = []
        if self.state["options"].get("hle_pack"):
            man = json.load(open(os.path.join(HLE_PACK, "MANIFEST.json"), encoding="utf-8"))
            hdir = os.path.join(HLE_PACK, man.get("dir", ""))
            order, regs = list(man["include_order"]), list(man["register_calls"])
            if not self.state["options"].get("runtime_layer"):      # the movie player needs the n22 backend
                # saud_audio.inc wraps the movie player's GetFrame and feeds the runtime layer's movie tap: same rule
                order = [f for f in order if f not in ("strikeforce_movie.inc", "saud_audio.inc")]
                regs = [c for c in regs if c not in ("sf_register_movie_overrides", "saud_register_audio_overrides")]
            for f in set(man["files"]) | set(order):
                shutil.copyfile(os.path.join(hdir, f), os.path.join(p, f))
            inc = "".join(f'#include "{f}"\n' for f in order)
            calls = "".join(f"    {c}();\n" for c in regs)
            incs = [os.path.join(PROJECT_ROOT, d).replace(chr(92), "/") for d in man.get("include_dirs", [])]
            if self.state["options"].get("hle_object_lib"):
                # stubs.cpp (the HLE pack) in ITS OWN object target: HLE include dirs never change the compile flags of the
                # 3 GB of lifted C++ (measured 2026-12-02: adding one include dir to the exe target = 638 s full rebuild;
                # an HLE-only change in its own target = compile stubs.cpp + relink, seconds)
                hle_cmake += ["get_target_property(_saud_s ${PROJECT_NAME} SOURCES)",
                              'list(FILTER _saud_s EXCLUDE REGEX "(^|/)stubs\\\\.cpp$")',
                              "set_property(TARGET ${PROJECT_NAME} PROPERTY SOURCES ${_saud_s})",
                              'add_library(saud_hle OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/stubs.cpp")',
                              "target_include_directories(saud_hle PRIVATE $<TARGET_PROPERTY:${PROJECT_NAME},INCLUDE_DIRECTORIES> "
                              + " ".join(f'"{i}"' for i in incs) + ")",
                              "target_compile_definitions(saud_hle PRIVATE $<TARGET_PROPERTY:${PROJECT_NAME},COMPILE_DEFINITIONS>)",
                              "target_compile_options(saud_hle PRIVATE $<TARGET_PROPERTY:${PROJECT_NAME},COMPILE_OPTIONS>)",
                              "target_link_libraries(saud_hle PRIVATE ps3recomp_runtime)",
                              "target_sources(${PROJECT_NAME} PRIVATE $<TARGET_OBJECTS:saud_hle>)"]
            else:       # layout used by projects created before 2026-12-02 (kept as the working fallback)
                hle_cmake += [f'target_include_directories(${{PROJECT_NAME}} PRIVATE "{i}")' for i in incs]
            hle_cmake += [f"target_link_libraries(${{PROJECT_NAME}} PRIVATE {lib})" for lib in man.get("link_libs", [])]
            anchor = '#include "ps3emu/error_codes.h"\n'
            fn = "ps3_load_prx_modules(void)\n{\n"
            if anchor not in stubs or fn not in stubs:
                return Result("FAIL", "template stubs.cpp changed: cannot place the SAUD HLE pack (anchor not found)")
            stubs = stubs.replace(anchor, anchor + "/* SAUD HLE pack (saud.autoconv, hle_pack/MANIFEST.json) */\n" + inc, 1)
            stubs = stubs.replace(fn, fn + calls, 1)
            msg += f" + SAUD HLE pack ({len(order)} files: the stable Strikeforce n22 HLE overrides + saud_missing_hle)"
        # SAUD generic HLE (hle_pack/generic/MANIFEST.json, 2026-12-02): compiled into EVERY project, HLE pack or not.
        # FIXED HLE PRIORITY (2026-12-04, Saud's rule "one handler always wins"): ps3_hle_register_ctx dispatch is FIRST-match,
        # so the FIRST registration of a NID is the one that runs. Rank: HLE pack (proven on a game) > generic, so the generic
        # register calls go AFTER the pack's. They used to go first (meant as "the pack still wins" under a last-wins belief),
        # which let saud_spurs_lfq.inc's LFQueue push replace the pack's and froze SW3Z at the battle load (bisect C2).
        # SAUD_GENERIC_HLE_FIRST=1 = the old order. project/hle_priority.txt lists every NID with more than one handler.
        pack_on = bool(self.state["options"].get("hle_pack"))
        generic_first = os.environ.get("SAUD_GENERIC_HLE_FIRST") == "1"
        gdir = os.path.join(HLE_PACK, "generic")
        gman = None
        if os.path.isfile(os.path.join(gdir, "MANIFEST.json")):
            gman = json.load(open(os.path.join(gdir, "MANIFEST.json"), encoding="utf-8"))
            ganchor, gfn = '#include "ps3emu/error_codes.h"\n', "ps3_load_prx_modules(void)\n{\n"
            if ganchor in stubs and gfn in stubs:
                for f in gman["include_order"]:
                    shutil.copyfile(os.path.join(gdir, f), os.path.join(p, f))
                stubs = stubs.replace(ganchor, ganchor + "/* SAUD generic HLE (saud.autoconv, hle_pack/generic/MANIFEST.json) */\n"
                                      + "".join(f'#include "{f}"\n' for f in gman["include_order"]), 1)
                gcalls = "".join(f"    {c}();\n" for c in gman["register_calls"])
                if pack_on and not generic_first and (gfn + calls) in stubs:
                    stubs = stubs.replace(gfn + calls, gfn + calls + gcalls, 1)        # after the pack: the pack wins
                else:
                    stubs = stubs.replace(gfn, gfn + gcalls, 1)
                msg += f" + SAUD generic HLE ({len(gman['include_order'])} file(s))"
        pri = self._hle_priority(p, man if pack_on else None, hdir if pack_on else None, order if pack_on else [],
                                 regs if pack_on else [], gman, gdir, generic_first)
        if pri["errors"]:
            return Result("FAIL", "fixed HLE priority: " + "; ".join(pri["errors"][:6]) +
                          " (declare the winner in hle_pack/MANIFEST.json 'winners'; report project/hle_priority.txt)")
        if pri["multi"]:
            msg += (f"; HLE priority: {len(pri['multi'])} NID(s) with more than one handler, winners in project/hle_priority.txt"
                    + (" (SAUD_GENERIC_HLE_FIRST=1: old order, generic first)" if generic_first else ""))
        open(os.path.join(p, "stubs.cpp"), "w", encoding="utf-8").write(stubs)
        # runtime layer: CMake file always regenerated (empty when the option is off) and included once
        cm = ["# generated by saud.autoconv (project stage): SAUD runtime layer (runtime_layer/MANIFEST.json) + HLE pack needs"]
        cm += hle_cmake
        if self.state["options"].get("runtime_layer"):
            man = json.load(open(os.path.join(RUNTIME_LAYER, "MANIFEST.json"), encoding="utf-8"))
            # an object marked "link": false is kept on disk as the fallback of the object that replaced it (2026-12-02:
            # cellAudio.obj (AudioFollow) behind saud_cellAudio.obj); it is not linked, two objects of one runtime file
            # would clash
            man["objects"] = [o for o in man["objects"] if o.get("link", True)]
            for o in man["objects"]:
                if o["kind"] == "exe_source":      # the template compiles this runtime file into the exe: drop it
                    base = os.path.basename(o["replaces"]).replace(".", r"\\.")
                    cm += ["get_target_property(_saud_src ${PROJECT_NAME} SOURCES)",
                           f"list(FILTER _saud_src EXCLUDE REGEX \"{base}$\")",
                           "set_property(TARGET ${PROJECT_NAME} PROPERTY SOURCES ${_saud_src})"]
            objs = " ".join('"' + os.path.join(RUNTIME_LAYER, o["obj"]).replace("\\", "/") + '"' for o in man["objects"])
            cm.append(f"target_sources(${{PROJECT_NAME}} PRIVATE {objs})")
            msg += f" + SAUD runtime layer ({len(man['objects'])} patched runtime objects of the stable Strikeforce build)"
        # link map of the exe (2026-12-02): names every lifted function (func_<guest address>) and runtime symbol by host
        # address, so saud.hoststack can say where each thread of a frozen game is. Linker-only: a relink, no recompile.
        cm.append('target_link_options(${PROJECT_NAME} PRIVATE "/MAP:${CMAKE_BINARY_DIR}/${PROJECT_NAME}.map")')
        # [saud-hangdump] 2026-12-04: guest-thread dump on demand (reads the runtime's own thread / HLE tables; the shared
        # ps3recomp runtime is not changed). The engine triggers it when a game stalls. SAUD_HANGDUMP_OFF=1 at run time.
        hd = os.path.join(RUNTIME_LAYER, "src", "saud_hangdump.c")
        if os.path.isfile(hd) and os.environ.get("SAUD_HANGDUMP_OFF") != "1":
            cm.append(f'target_sources(${{PROJECT_NAME}} PRIVATE "{hd.replace(os.sep, "/")}")')
        open(os.path.join(p, "saud_runtime_layer.cmake"), "w").write("\n".join(cm) + "\n")
        s = open(cm_path := os.path.join(p, "CMakeLists.txt"), encoding="utf-8").read()
        if "saud_runtime_layer.cmake" not in s:
            open(cm_path, "a", encoding="utf-8").write("\ninclude(${CMAKE_CURRENT_SOURCE_DIR}/saud_runtime_layer.cmake)\n")
        return Result("PASS", msg)

    def st_lift(self, attempt):
        rec = self.W("project", "recompiled"); os.makedirs(rec, exist_ok=True)
        if free_gb(self.wdir) < 5 + MIN_FREE_GB:
            return Result("NEEDS_USER", "[engine] DISK_LOW lift output needs several GB")
        jobs = 2 if self._blocking_games() else max(1, (os.cpu_count() or 8) // 2)
        py = find_tool("python")
        code, log, to = self.run_tool("lift", attempt, [py, "-I", "-B", os.path.join(PS3RECOMP, "tools", "ppu_lifter.py"),
                                      self.W("elf", "EBOOT.elf"), "--functions", self.W("out", "EBOOT.functions.json"),
                                      "--hle-stubs", self.W("out", "EBOOT.imports.json"), "-o", rec, "-j", str(jobs)],
                                      self._timeout("lift"))
        if code or not os.path.isfile(os.path.join(rec, "ppu_recomp.h")):
            return Result("FAIL", "ppu_lifter.py " + ("timed out" if to else f"failed (exit {code})"), log=log, exit_code=code)
        code2, log2, _ = self.run_tool("lift_nids", attempt, [py, "-I", "-B", os.path.join(PS3RECOMP, "tools", "gen_hle_nids.py"),
                                       "--all", "--out", os.path.join(rec, "ppu_hle_nids.cpp")], 900)
        if code2:
            return Result("FAIL", f"gen_hle_nids.py failed (exit {code2})", log=log2, exit_code=code2)
        n = len([f for f in os.listdir(rec) if f.endswith(".cpp")])
        mb = sum(os.path.getsize(os.path.join(rec, f)) for f in os.listdir(rec)) / 2**20
        return Result("PASS", f"PPU lifted: {n} C++ files, {mb:,.0f} MB; HLE NID table generated", log=log)

    def _spu_dumps(self):
        d = self.W("spu_dumps")
        return sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".bin")) if os.path.isdir(d) else []

    def st_spu(self, attempt):
        spu = self.W("project", "spu")
        # NO DELETION (2026-12-02): ps3recomp's spu_program_pipeline.publish() replaces its --lifted folder as a unit and
        # shutil.rmtree()s the previous one. The previous generated folder is therefore MOVED aside first
        # (project/spu_previous/<run>_a<n>, ~24 MB for SW3Z), so the tool finds no old folder and deletes nothing.
        if os.path.isdir(spu) and os.listdir(spu):
            kept = self.W("project", "spu_previous", f"{self.run_id}_a{attempt}")
            os.makedirs(os.path.dirname(kept), exist_ok=True)
            if not os.path.exists(kept):
                os.rename(spu, kept)
                self.log(f"   previous SPU output moved aside (not deleted): {kept}")
        inputs = ["--input", self.W("elf", "EBOOT.elf")]
        extra = self._spu_dumps() if self.state["options"].get("spu_runtime_dumps") else []
        # raw SPURS job binaries (not ELFs) go through saud.spu_jobs AFTER build_spu_workloads (it owns the folder);
        # ELF programs through build_spu_workloads as before
        from saud.spu_jobs import is_raw_job, lift_raw_job, pm_fingerprints, dump_fingerprint, PM_BASE
        raw_jobs = [f for f in extra if is_raw_job(f)]
        extra = [f for f in extra if f not in raw_jobs]
        # raw (non-ELF) dumps are lifted on every SPU stage, option or not (2026-12-02): their lift is separate from
        # build_spu_workloads and a failed one only reports. Dumps a run logged as "PM NOT LIFTED" are SPURS policy
        # modules (LS 0xA00), the rest jobs (LS 0). Recorded as handled so the fix action does not rewind for them again.
        raw_jobs = sorted(set(raw_jobs) | {f for f in self._spu_dumps() if is_raw_job(f)})
        pm_fps = pm_fingerprints(self.W("logs"))
        if raw_jobs:
            o = self.state["options"]
            o["spu_dumps_lifted"] = sorted(set(o.get("spu_dumps_lifted", [])) | set(map(os.path.basename, raw_jobs)))
        for f in extra:       # SPU programs the game loaded at run time (dumped by SPU_DUMP_MISS during a boot test)
            inputs += ["--input", f]
        code, log, to = self.run_tool("spu", attempt, [find_tool("python"), "-I", "-B",
                                      os.path.join(PS3RECOMP, "tools", "build_spu_workloads.py")] + inputs +
                                      ["--lifted", spu, "--out", os.path.join(spu, "spu_workloads.c"), "--constructor",
                                      "--allow-partial", "--title", self.game_id or "game"], self._timeout("spu"))
        txt = open(log, encoding="utf-8", errors="replace").read()
        if code and re.search(r"no (embedded )?SPU (ELF|image)s? found|0 SPU", txt, re.I):
            return Result("PASS", "no embedded SPU programs found (SPU code may be loaded at run time: interpreter)", log=log)
        if code:
            return Result("FAIL", "build_spu_workloads.py " + ("timed out" if to else f"failed (exit {code})"), log=log, exit_code=code)
        jobs_ok, jobs_bad = [], []
        for f in raw_jobs:
            r = lift_raw_job(f, spu, python=find_tool("python"), log=self.log,
                             base=PM_BASE if dump_fingerprint(f) in pm_fps else 0)
            (jobs_ok if r.get("ok") else jobs_bad).append(r)
        if raw_jobs:
            self.state["stages"]["spu"]["jobs"] = {"lifted": [r["fp"] for r in jobs_ok],
                                                   "policy_modules": [r["fp"] for r in jobs_ok if r.get("base")],
                                                   "failed": [{"fp": r.get("fp"), "notes": r.get("notes")} for r in jobs_bad]}
        # run-time loaded SPU code MODULES (a task DMAs code into its own LS and calls it) captured by the runtime during
        # earlier tests (SPU_DUMP_UNLIFTED -> spu_unlifted/): lifted natively and registered as signature-verified LS
        # regions (Strikeforce N1 generalised, saud.spu_overlay.lift_ls_module). 2026-12-02 SW3Z: the battle task 347837544
        # ended inside the interpreter and froze the game; MultiStream's flashATRAC modules ran interpreted.
        mods_ok, mods_bad = [], []
        cap_dir = self.W("spu_unlifted")
        if os.path.isdir(cap_dir):
            from saud.spu_overlay import runtime_modules_from_captures, lift_ls_module
            import hashlib as _h
            for k, m in enumerate(runtime_modules_from_captures(cap_dir, log=self.log)):
                name = f"mod_{m['image']}_{m['base']:05X}_{_h.sha1(m['raw']).hexdigest()[:8]}"
                r = lift_ls_module(m["raw"], m["base"], m["entries"], name, spu, 900000000 + (m["base"] >> 4) + k * 0x10000,
                                   python=find_tool("python"), log=self.log)
                (mods_ok if r.get("ok") else mods_bad).append(dict(r, image=m["image"], base=m["base"], size=m["size"]))
            self.state["stages"]["spu"]["runtime_modules"] = {
                "lifted": [f"{x['name']} ({x.get('functions')} functions, {x.get('unsupported')} unsupported)" for x in mods_ok],
                "failed": [f"{x.get('name')}: {(x.get('notes') or [''])[0][:120]}" for x in mods_bad]}
            self.state["options"]["spu_modules_lifted"] = sorted(os.path.basename(p) for p in os.listdir(cap_dir) if p.endswith(".txt"))
        # [saud-wws] 2026-12-04 (inFamous T-113/T-114 made automatic): a lifted SPURS policy module that streams WWS job
        # modules from fixed EBOOT addresses (0xC0DEC0DE headers) -> saud.spu_wws_jobmods lifts every module with the
        # captured run-time entries as seeds and registers each as a verified streamed region (jobmods_register.c, compiled
        # by the template when present). Kill switches: SAUD_AUTO_WWS_OFF=1 (no lift); SAUD_SPU_RECOMP_OFF=1 at run time.
        if os.environ.get("SAUD_AUTO_WWS_OFF") != "1" and any(r.get("base") for r in jobs_ok):
            capd = self.W("spu_ls_capture")
            cmd = [find_tool("python"), "-B", "-m", "saud.spu_wws_jobmods", "--engine-elf", self.W("elf", "EBOOT.elf"),
                   "--out", spu]
            if os.path.isdir(capd) and any(f.endswith(".txt") for f in os.listdir(capd)):
                cmd += ["--captures", capd]
            lp = self.W("logs", f"spu_wws_a{attempt}_{self.run_id}.log")
            try:
                r = subprocess.run(cmd, cwd=WS, capture_output=True, text=True, timeout=self._timeout("spu"),
                                   creationflags=NO_WINDOW)
                open(lp, "w", encoding="utf-8").write((r.stdout or "") + (r.stderr or ""))
                mf = os.path.join(spu, "jobmods_manifest.json")
                mods = json.load(open(mf, encoding="utf-8")) if r.returncode == 0 and os.path.isfile(mf) else []
                self.state["stages"]["spu"]["wws_jobmods"] = {"modules": len(mods), "rc": r.returncode, "log": lp,
                                                               "unsupported": sum(m.get("unsupported", 0) for m in mods)}
                self.log(f"   [saud-wws] WWS job modules lifted from the EBOOT: {len(mods)} (rc {r.returncode}, "
                         f"{'with' if '--captures' in cmd else 'without'} run-time seeds; log {lp})")
            except Exception as e:
                self.log(f"   [saud-wws] job-module lift failed: {e}")
        inv_p = os.path.join(spu, "inventory.json")
        inv = json.load(open(inv_p, encoding="utf-8")) if os.path.isfile(inv_p) else {"programs": []}
        progs = inv.get("programs", [])
        reg = [x for x in progs if x.get("status") == "registered"]
        partial = self._dataword_partials(spu, progs)
        overlays = []
        if self.state["options"].get("spu_lift_overlays"):      # overlay programs: saud.spu_overlay (from Strikeforce N4)
            from saud.spu_overlay import lift_overlay_program
            for x in progs:
                if x.get("status") == "unsupported" and "overlapping PT_LOAD" in (x.get("reason") or ""):
                    elf = os.path.join(spu, x["name"], "image.elf")
                    if os.path.isfile(elf):
                        from saud import fixlib
                        caps_off = os.environ.get("SAUD_OVL_CAPTURE_OFF") == "1" or \
                            fixlib.killed("builtin-spu-overlay-capture-seeds")
                        r = lift_overlay_program(elf, x["fingerprint"], spu, python=find_tool("python"), log=self.log,
                                                 capture_dir=None if caps_off else self.W("spu_unlifted"))
                        if r.get("ok"):
                            overlays.append(x)
                        else:
                            self.notes.append(f"overlay lift of {x['fingerprint']} failed: {r.get('notes')}")
        rejected = [x for x in progs if x.get("status") != "registered" and x not in partial and x not in overlays]
        self.state["stages"]["spu"]["programs"] = {
            "registered": len(reg), "dataword_partials": [x["fingerprint"] for x in partial],
            "rejected": [{"fingerprint": x.get("fingerprint"), "size": x.get("size"), "reason": x.get("reason") or "unsupported instructions"}
                         for x in rejected]}
        msg = f"{len(reg)}/{len(progs)} SPU program(s) lifted to native code and registered"
        if extra:
            msg += f" (inputs incl. {len(extra)} program(s) the game loaded at run time)"
        # data-word partials: lifted, compiled, but rejected by the pipeline only because data words in .text were
        # emitted as '.word' stubs. Registered only when the option is on (a fix-memory action turns it on).
        reg_dir = os.path.join(spu, "saud_partials"); os.makedirs(reg_dir, exist_ok=True)
        src = self._partials_register_c(partial if self.state["options"].get("spu_register_dataword_partials") else [])
        open(os.path.join(reg_dir, "spu_recomp.c"), "w").write(src)
        if overlays:
            msg += f"; {len(overlays)} overlay program(s) lifted part by part with verified overlay registration"
        if partial:
            msg += (f"; {len(partial)} more lifted but only data words in .text stop registration ("
                    + ("registered by the engine" if self.state["options"].get("spu_register_dataword_partials") else "not registered yet") + ")")
        if mods_ok or mods_bad:
            msg += f"; run-time SPU code modules: {len(mods_ok)}/{len(mods_ok) + len(mods_bad)} lifted (signature-verified LS regions)"
        if raw_jobs:
            msg += f"; SPURS job binaries: {len(jobs_ok)}/{len(raw_jobs)} lifted and registered by fingerprint"
            if jobs_bad:
                msg += " (NOT converted: " + ", ".join(f"{r.get('fp')}: {(r.get('notes') or [''])[0][:80]}" for r in jobs_bad) + ")"
        if rejected:
            msg += "; NOT converted: " + ", ".join(f"{x.get('fingerprint')} ({x.get('reason') or 'unsupported'})"[:120] for x in rejected)
        return Result("PASS", msg, log=log)

    @staticmethod
    def _dataword_partials(spu, progs):
        """programs whose lift ended 'unsupported' ONLY because of '.word' items (data inside .text)"""
        out = []
        for x in progs:
            if x.get("status") != "unsupported" or not x.get("text_fingerprint"):
                continue
            d = os.path.join(spu, x["name"]); lg = os.path.join(d, "lift.log")
            if not (os.path.isfile(lg) and os.path.isfile(os.path.join(d, "spu_recomp.c"))):
                continue
            t = open(lg, encoding="utf-8", errors="replace").read()
            m = re.search(r"unsupported instruction\(s\) across (\d+) mnemonic\(s\):\s*\n\s*(\S+)", t)
            if m and m.group(1) == "1" and m.group(2) == ".word":
                out.append(x)
        return out

    @staticmethod
    def _partials_register_c(partial):
        L = ["/* saud_partials/spu_recomp.c -- GENERATED by saud.autoconv (spu stage). Registers SPU programs that were",
             " * lifted and compiled but rejected by spu_program_pipeline only because data words inside .text (strings,",
             " * tables) were emitted as '.word' stubs. A stub that ever executes prints '[spu] UNSUPPORTED .word ... executed'",
             " * (spu_helpers.h), which the fix memory watches. Lives in a subfolder so the template's glob of lifted SPU",
             " * sources (spu, any subfolder, spu_recomp.c) compiles it. Empty when the option is off. */",
             "#include <stdint.h>", '#include "spu_workload.h"',
             "extern void spu_begin_image(int image_id);"]
        body = []
        for x in partial:
            n, e, iid = x["name"], int(x["entry"]), int(x["image_id"])
            L += [f"extern void {n}_spu_func_{e:08X}(spu_context*);", f"extern void {n}_spu_recomp_register(void);"]
            body += [f"    spu_begin_image({iid}); {n}_spu_recomp_register();",
                     f'    spu_workload_register_img(0x{x["fingerprint"]}ULL, {n}_spu_func_{e:08X}, {iid}, "{n}");',
                     f'    spu_workload_register_img(0x{x["text_fingerprint"]}ULL, {n}_spu_func_{e:08X}, {iid}, "{n}.text");']
        L += ["void saud_spu_register_partials(void)", "{"] + body + (["    spu_begin_image(0);"] if body else []) + ["}",
              "__attribute__((constructor)) static void saud_spu_register_partials_ctor(void) { saud_spu_register_partials(); }"]
        return "\n".join(L) + "\n"

    def _timeout(self, st):
        return self.state["options"]["timeouts"].get(st, DEFAULT_TIMEOUT[st])

    def st_build(self, attempt):
        opt = self.state["options"]
        spu = self.W("project", "spu"); inv_p = os.path.join(spu, "inventory.json")
        if os.path.isfile(inv_p):     # engine-generated SPU registration is always regenerated (generator fixes apply)
            progs = json.load(open(inv_p, encoding="utf-8")).get("programs", [])
            os.makedirs(os.path.join(spu, "saud_partials"), exist_ok=True)
            open(os.path.join(spu, "saud_partials", "spu_recomp.c"), "w").write(
                self._partials_register_c(self._dataword_partials(spu, progs) if opt.get("spu_register_dataword_partials") else []))
        # fallback: the exe that last passed a boot test is copied aside before a rebuild overwrites it (never deleted)
        old = self.state["stages"]["build"].get("exe")
        if old and os.path.isfile(old) and attempt == 1 and \
                any(h.get("status") == "PASS" for h in self.state["stages"].get("run_test", {}).get("history", [])):
            kept = self.W("build_kept", f"{os.path.splitext(os.path.basename(old))[0]}_before_{self.run_id}.exe")
            if not os.path.isfile(kept) and free_gb(self.wdir) > MIN_FREE_GB + 1:
                os.makedirs(os.path.dirname(kept), exist_ok=True)
                shutil.copy2(old, kept)
                self.state["stages"]["build"].setdefault("kept_exes", []).append(kept)
                self.log(f"   kept the last working exe as a fallback: {kept}")
        try:
            self._ensure_title()
        except Exception as e:
            self.log(f"   [saud-title] not applied: {e}")
        if getattr(self, "close_old_on", False):
            self._rename_running_exe()
        self._refresh_nid_table()
        r = self._cmake_build("build", attempt, self.W(opt.get("build_dir", "build")), [])
        if r.status == "PASS":
            self.state["stages"]["build"]["exe"] = r.data["exe"]
        return r

    def _cmake_build(self, stage, attempt, bdir, defs):
        miss = [k for k in ("clang_cl", "cmake", "ninja", "vcvars") if not find_tool(k)]
        if miss:
            return Result("NEEDS_USER", "missing build tools: " + ", ".join(miss) + " (installing needs your approval)")
        need = 2 if os.path.isfile(os.path.join(bdir, "build.ninja")) else 8     # incremental rebuild vs first full build
        if free_gb(self.wdir) < need + MIN_FREE_GB:
            return Result("NEEDS_USER", f"[engine] DISK_LOW the build needs ~{need} GB + {MIN_FREE_GB} GB safety margin "
                          f"({free_gb(self.wdir):.0f} GB free)")
        opt = self.state["options"]
        bat = self.W(f"{stage}_env.bat")
        clang_dir = os.path.dirname(find_tool("clang_cl"))
        path_add = ";".join([clang_dir, os.path.dirname(find_tool("cmake")), os.path.dirname(find_tool("ninja")),
                             os.path.dirname(find_tool("python"))])
        flags = " ".join(opt["cflags"])
        pdir = self.W("project")
        jobs = min(opt["build_jobs"], 2) if self._blocking_games() else opt["build_jobs"]
        lines = ["@echo off", f'call "{find_tool("vcvars")}" >nul || exit /b 90', f'set "PATH={path_add};%PATH%"',
                 f'cmake -S "{pdir}" -B "{bdir}" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl '
                 f'-DCMAKE_CXX_COMPILER=clang-cl -DPS3RECOMP_DIR="{PS3RECOMP}" -DRECOMP_DIR="{os.path.join(pdir, "recompiled")}" '
                 f'-DPython3_EXECUTABLE="{find_tool("python")}" ' + " ".join(f'"-D{d}"' for d in defs)
                 + (f' "-DCMAKE_C_FLAGS={flags}" "-DCMAKE_CXX_FLAGS={flags}"' if flags else "") + " || exit /b 91",
                 f'cmake --build "{bdir}" -j {jobs} || exit /b 92']
        open(bat, "w").write("\r\n".join(lines) + "\r\n")
        code, log, to = self.run_tool(stage, attempt, ["cmd", "/c", bat], self._timeout(stage))
        exe = os.path.join(bdir, self.state["stages"]["project"].get("exe_name", "MyGameRecomp.exe"))
        if code or not os.path.isfile(exe):
            where = {90: "vcvars", 91: "cmake configure", 92: "compile/link"}.get(code, "build")
            return Result("FAIL", f"{where} failed (exit {code})" + (" - time limit" if to else ""), log=log, exit_code=code)
        return Result("PASS", f"built {os.path.basename(exe)} ({os.path.getsize(exe) / 2**20:,.0f} MB)", log=log,
                      data={"exe": exe})

    def _extract_game_data(self):
        """full copy of PS3_GAME (+ PS3_DISC.SFB) into work/game for the run test; never links to the source."""
        g = self.W("game"); done = os.path.join(g, ".complete")
        if os.path.isfile(done):
            return g
        need = sum(v["size"] for k, v in self.src.files.items() if not v.get("dir") and not k.upper().startswith("PS3_UPDATE"))
        if free_gb(self.wdir) < need / 2**30 + MIN_FREE_GB:
            raise RuntimeError(f"[engine] DISK_LOW game data copy needs {need / 2**30:.1f} GB + {MIN_FREE_GB} GB margin")
        n = 0
        for k, v in self.src.files.items():
            if v.get("dir") or k.upper().startswith("PS3_UPDATE"):
                continue
            dest = os.path.join(g, *k.split("/"))
            if os.path.isfile(dest) and os.path.getsize(dest) == v["size"]:
                continue
            self.src.copy(v, dest); n += 1
            if n % 200 == 0:
                self.log(f"   game data: {n} files copied")
            if self.stop_flag.is_set():
                raise Stop("stopped by the user")
        elf_dst = os.path.join(g, "PS3_GAME", "USRDIR", "EBOOT.elf")
        shutil.copyfile(self.W("elf", "EBOOT.elf"), elf_dst)
        open(done, "w").write(now())
        return g

    def st_run_test(self, attempt):
        games = self._blocking_games()
        if games:
            return Result("DEFERRED", "another game instance is running (" + ", ".join(games) + "): one instance at a time. "
                          "Convert again when it is closed (the engine never closes a process it did not start).")
        try:
            self._extract_game_data()
        except RuntimeError as e:
            return Result("NEEDS_USER", str(e))
        self.log(f"   boot test: {self.test_seconds} s, sandbox saves in {self.W('sandbox')}")
        return self._judge_boot("run_test", self._boot({}, self.test_seconds, "run_test"))

    def _judge_boot(self, st, b):
        if b is None:
            return Result("DEFERRED", "a game instance started meanwhile: one instance at a time")
        txt, reached, alive, code = b["text"], b["milestones"], b["alive"], b["code"]
        # a kill switch's own confirmation line is never a fatal error (2026-12-04 bisect: "[saud-spurecomp]
        # SAUD_SPU_RECOMP_OFF=1: ... regions are not registered (interpreter)" failed a boot test as "fatal runtime messages")
        fatal = [m.group(0) for m in re.finditer(r"^.*(FATAL|unresolved indirect call|not registered|BRANCH-TO-0).*$", txt, re.M)
                 if not re.search(r"\b[A-Z0-9_]+_OFF=1\b", m.group(0))][:5]
        data = {"milestones": reached, "fatal": fatal, "alive_at_end": alive, "exit_code": None if alive else code,
                "flips": b["flips"], "rendered": b["rendered"], "unresolved_nids": b["unresolved"],
                "fps_samples": b["fps_samples"], "last_draws": b["last_draws"], "screenshots": b["shots"],
                "watchdog": b.get("watch"), "test_seconds": (b.get("watch") or {}).get("test_seconds")}
        if b.get("deadlock"):
            return Result("FAIL", f"boot test: DEADLOCK detected after {b['watch']['test_seconds']} s -- {b['watch']['reason']}",
                          log=b["log"], data=data)
        for s in b["shots"]:
            self.log(f"   screenshot t={s.get('t')}s: " + (f"{s['path']} mean luma {s['mean_luma']}, stddev {s['stddev']}, "
                                                          f"{s['colours_160x90']} colours" if s.get("path") else f"failed ({s.get('error')})"))
        self.state["stages"][st]["milestones"] = reached
        self.state["stages"][st]["frames"] = {"flips": b["flips"], "rendered": b["rendered"]}
        if b["unresolved"]:
            self.log("   unresolved firmware functions faked as CELL_OK: " + ", ".join(b["unresolved"][:12]))
        shots = [s for s in b["shots"] if s.get("path")]
        flat = bool(shots) and all(s["stddev"] < 3.0 for s in shots)      # content in ANY screenshot = the game draws
        if shots and not flat:
            reached.append("picture")
        # [saud-honest] 2026-12-04 (BCES00301: PASS on a black, hung game): after the first logo the screen must not stay
        # black and the game must draw more than 4 things per frame. SAUD_JUDGE_LENIENT=1 = the old rule.
        late_t = max(40, int(self.test_seconds * 0.5))
        late = [s for s in shots if (s.get("t") or 0) >= late_t]
        black_late = bool(late) and any(s["stddev"] >= 3 for s in shots) and all(s["mean_luma"] < 8 for s in late)
        ld = list(b["last_draws"][-3:])
        low_draws = len(ld) >= 2 and max(ld) <= 4
        data["after_logo"] = {"late_luma": [s["mean_luma"] for s in late], "last_draws": ld}
        # 2026-12-04 (SW3Z bisect run A): the watchdog said "stalled, no new progress for 47 s" and the last 4 screenshots
        # were identical, and the boot test would still have PASSED. A frozen picture at the end of the boot window AND a
        # stalled watchdog = the game stopped.
        last3 = sorted(shots, key=lambda s: s.get("t") or 0)[-3:]
        frozen_pic = len(last3) == 3 and len({(s["mean_luma"], s["stddev"], s.get("colours_160x90")) for s in last3}) == 1 \
            and (b.get("watch") or {}).get("verdict") == "stalled"
        data["after_logo"]["frozen_picture"] = frozen_pic
        if os.environ.get("SAUD_JUDGE_LENIENT") != "1" and alive and "frames" in reached and (black_late or low_draws or frozen_pic):
            why2 = "after the first logo " + " and ".join(
                ([f"the screen is black (luma {[s['mean_luma'] for s in late]} from t={late_t} s)"] if black_late else []) +
                ([f"only {max(ld)} draws per frame (last samples {ld})"] if low_draws else []) +
                ([f"the picture is frozen (last screenshots identical from t={last3[0].get('t')} s, watchdog: "
                  f"{(b.get('watch') or {}).get('reason')})"] if frozen_pic else []))
            try:
                with open(b["log"], "a", encoding="utf-8") as lf3:
                    lf3.write(f"[engine] boot: {why2}\n")
            except OSError:
                pass
            return Result("FAIL", f"boot test failed: {why2}; milestones {reached}", log=b["log"], data=data)
        dropped = sorted(set(re.findall(r"dispatch of an SPU program with no lifted image \(fp=0x([0-9A-Fa-f]+)", b["text"])))
        data["spu_dropped"] = dropped
        fps = f", {b['fps_samples'][-1]:.1f} fps" if b["fps_samples"] else ""
        # PASS = launched, alive at the end, graphics initialised, real frames presented AND the last screenshot is not a
        # flat colour (a window alone is NOT a boot; a flat purple/black picture is not one either)
        if alive and "gcm_init" in reached and "frames" in reached and not flat and not fatal:
            return Result("PASS", f"boot test passed: alive after {self.test_seconds} s, {b['flips']} frames presented "
                          f"({b['rendered']} rendered){fps}, picture has content, milestones {reached}"
                          + (f"; STILL DROPPED SPU programs: {dropped}" if dropped else "")
                          + " (boot only: menus/gameplay not tested yet)", log=b["log"], data=data)
        why = "crashed/exited" if not alive else "did not reach graphics init" if "gcm_init" not in reached \
            else (f"window open but no game frames (flips={b['flips']}, rendered={b['rendered']}): the screen stays at the "
                  "clear colour") if "frames" not in reached \
            else (f"frames are presented ({b['flips']}{fps}) but every screenshot is a flat colour (last: luma "
                  f"{shots[-1]['mean_luma']}, stddev {shots[-1]['stddev']})") if flat else "fatal runtime messages"
        return Result("FAIL", f"boot test failed: {why}; milestones: {reached or 'none'}", log=b["log"],
                      exit_code=None if alive else code, data=data)

    # ------------------------------------------------------------------ play test (after the boot test passes)
    def st_play_test(self, attempt, secs=None):
        secs = secs or self.play_seconds
        """closed-loop input driver + per-criterion evidence. Each criterion is PASS / FAIL / NOT_REACHED with its evidence;
        heuristics are named as heuristics. Never touches the owner's saves (sandbox only)."""
        if self.state["stages"].get("run_test", {}).get("status") != "PASS":
            return Result("FAIL", "the boot test has not passed", data={"no_retry": True})
        games = self._blocking_games()
        if games:
            return Result("DEFERRED", "another game instance is running (" + ", ".join(games) + ")")
        sb = self.W("sandbox"); pad = os.path.join(sb, "pad.txt"); open(pad, "w").close()
        # saves are written to the clean save folder (PS3_SAVEDATA_DIR); hdd0 is watched too (game data, caches written
        # by titles that use cellGameData instead). 2026-12-02: watching hdd0 alone reported SW3Z saves as NOT_REACHED.
        save_root = sb
        save_dirs = [os.path.join(sb, "saves"), os.path.join(sb, "hdd0"), os.path.join(sb, "gamedata")]
        before = {os.path.join(r, f): os.path.getmtime(os.path.join(r, f)) for d in save_dirs for r, _, fs in os.walk(d)
                  for f in fs}
        confirm = "CIRCLE" if (self.game_id or "").startswith(JP_PREFIXES) else "CROSS"
        seq = [confirm, confirm, "START"]
        st = {"last_hash": None, "same": 0, "next": 4.0, "presses": [], "hashes": [], "changes_after_press": 0, "k": 0,
              "last_flips": 0, "flips": [], "movie_on": None, "movie_skips": 0,
              "flips_seen": -1, "flips_t": 0.0, "dumps": 0, "dump_t": -99.0}

        def small_hash(path):
            from PIL import Image
            im = Image.open(path).convert("L").resize((32, 18))
            px = list(im.getdata()); avg = sum(px) / len(px)
            return "".join("1" if p > avg else "0" for p in px), (max(px) - min(px))

        def frames_csv_presents():
            # presented frames so far from the live per-present frame log (one data row per present; '#' comment
            # lines and the column header are not frames). 2026-12-03: the '[sf-frame] flips=N' summary comes only
            # every 300 flips, so a 1-2 fps game looked frozen for minutes while it kept presenting.
            try:
                with open(frames_csv, "rb") as fh:
                    data = fh.read()
            except OSError:
                return 0
            rows = [ln for ln in data.split(b"\n") if ln.strip() and not ln.startswith(b"#")]
            return max(0, len(rows) - 1)

        def tick(t, pid, lf):
            if t < st["next"]:
                return
            st["next"] = t + 4.0
            st["last_flips"] = max(st["last_flips"], frames_csv_presents())
            st["flips"].append((round(t, 1), st["last_flips"]))      # presentation timeline (freeze detection)
            # [saud-hangdump] no new frame for >= 8 s while the game is alive: dump every guest thread now (at most 3 per
            # test, 30 s apart), so the report says where it waits -- the process is gone by the time the judge runs
            if st["last_flips"] != st["flips_seen"]:
                st["flips_seen"], st["flips_t"] = st["last_flips"], t
            elif st["last_flips"] and t - st["flips_t"] >= 8 and st["dumps"] < 3 and t - st["dump_t"] >= 30:
                st["dumps"] += 1; st["dump_t"] = t
                self._hang_dump(pid, "play_test", lf, f"no new frame for {t - st['flips_t']:.0f} s at t={t:.0f} s")
            sp = self.W("shots", f"play_{self.run_id}_a{attempt}_{int(t):03d}s.png")
            s = self._shoot(pid, sp)
            if not s.get("path"):
                return
            h, rng = small_hash(s["path"])
            st["hashes"].append({"t": round(t, 1), "hash": h, "stddev": s["stddev"], "path": s["path"],
                                 "luma": s.get("mean_luma")})
            if st["presses"] and t - st["presses"][-1]["t"] <= 8.5 and h != st["presses"][-1]["hash_before"]:
                if not st["presses"][-1].get("changed"):
                    st["presses"][-1]["changed"] = True; st["changes_after_press"] += 1
            st["same"] = st["same"] + 1 if h == st["last_hash"] else 0
            st["last_hash"] = h
            # press when the screen is idle for one interval, OR when nothing was pressed for 12 s: an animated screen
            # (SW3Z 2026-12-02: the title's falling snow + attract movie loop) never stops changing, so "idle only"
            # never pressed at "PRESS ANY BUTTON" and the test never reached the menus, saves or a battle
            last_t = st["presses"][-1]["t"] if st["presses"] else 0.0
            idle, stale = st["same"] >= 1, t - last_t >= 12
            # a movie is playing (the movie player opened a stream and has not closed it): let it play, like a player
            # who watches the cutscene, so its sound is measured to the end (2026-12-02: the driver skipped the SW3Z
            # opening movie097 after ~1 s and its sound could never be judged). Capped at 150 s per movie.
            if st["movie_on"] is not None and t - st["movie_on"] < 150:
                return
            if t > 20 and (idle or stale):
                b = seq[st["k"] % len(seq)]; st["k"] += 1
                open(pad, "w").write(f"0x{PAD[b]:04X}\n")
                st["presses"].append({"t": round(t, 1), "button": b, "hash_before": h})
                lf.write(f"[engine] play: pressed {b} at {t:.0f} s ({'screen idle' if idle else 'no press for 12 s'})\n")

        env = self._boot_env(); env.update({"PAD_FILE": pad, "AUDIO_PEAK": "1", "PS3_FSLOG": "1"})
        # inputs of the Strikeforce analyzers: per-frame timing (sf_stall_report) and the final audio mix (sf_audio_check,
        # raw f32 stereo 48 kHz = ~160 MB per 420 s test). Both are log-only switches of the runtime layer.
        frames_csv = self.W("logs", f"play_test_a{attempt}_{self.run_id}_frames.csv")
        mix = self.W("logs", f"play_test_a{attempt}_{self.run_id}_mix.f32")
        env.update({"FRAMELOG": "1", "FRAMELOG_FILE": frames_csv, "FRAMELOG_THREADS": "0", "AUDIO_WAV": mix})
        # saud.audio_tool inputs (log only): [audio-rate] blocks/s, underruns, port holes every 5 s and, with the SAUD audio
        # layer, [saud-audio] device queue depth / estimated output latency / ring lead
        env["AUDIO_RATE"] = "1"
        elf = os.path.join(self.W("game"), "PS3_GAME", "USRDIR", "EBOOT.elf")
        watch = BootWatch()
        _feed = watch.feed

        def feed(line):                       # the latest presented-frame counter, sampled by tick() every 4 s
            # both the 300-flip summary 'flips=N' and the per-flip 'flip=N' line (2026-12-03)
            m = re.search(r"\[(?:sf-frame|D3D12 drops)\] flips?=(\d+)", line)
            if m:
                st["last_flips"] = max(st["last_flips"], int(m.group(1)))
            elif line.startswith("[sf-movie] OpenStream"):
                st["movie_on"] = time.time() - t0
            elif line.startswith("[sf-movie] REPORT") and "(close)" in line:
                st["movie_on"] = None
            return _feed(line)
        watch.feed = feed
        exe = self.state["stages"]["build"]["exe"]
        t0 = time.time()
        code, log, alive = self.run_tool("play_test", attempt, [exe, elf], secs, env=env, cwd=os.path.join(sb, "cwd"),
                                         priority=0, stream=False, watch=watch, tick=tick)
        dur = round(time.time() - t0, 1)
        txt = open(log, encoding="utf-8", errors="replace").read()
        deadlock = (self.last_watch or {}).get("verdict") == "deadlock"
        alive = alive and not deadlock          # ended by the deadlock detector = did not survive the window
        after = {os.path.join(r, f): os.path.getmtime(os.path.join(r, f)) for d in save_dirs for r, _, fs in os.walk(d)
                 for f in fs}
        saves_written = sorted(os.path.relpath(p, save_root) for p, m in after.items() if before.get(p) != m)
        save_ops = len(re.findall(r"\[cellSaveData\] (SAVE|file op=1|.*Save2?\()", txt))
        saves_done = re.findall(r"\[cellSaveData\] SAVE complete for '([^']+)'", txt)
        loads_done = re.findall(r"\[cellSaveData\] LOAD complete for '([^']+)'", txt)
        # system dialogs: every cellMsgDialog / OSK the title opened, how it was answered, and whether one stayed open
        dlg_open = re.findall(r"\[cellMsgDialog\] Open2?\(type=0x[0-9A-Fa-f]+, msg='([^']*)'\)", txt)
        dlg_auto = len(re.findall(r"\[cellMsgDialog\] (Auto-responding|no-button dialog auto-dismissed)", txt))
        dlg_close = len(re.findall(r"\[cellMsgDialog\] (Close\(|Abort\(\))", txt))
        osk = len(re.findall(r"\[sf-osk\] LoadAsync", txt))
        dlg_left = max(0, len(dlg_open) - dlg_close - dlg_auto)
        # presentation timeline from the tick: the longest stretch with no new flip (frozen picture, black screen)
        tl = [x for x in st["flips"] if x[1] > 0]
        gap, gap_at = 0.0, None
        for (t1, f1), (t2, f2) in zip(tl, tl[1:]):
            if f2 <= f1:
                j = next((k for k in tl if k[0] > t2 and k[1] > f1), None)
                g = (j[0] if j else tl[-1][0]) - t1
                if g > gap:
                    gap, gap_at = g, t1
        frozen = gap >= 30
        unsupported = self._unsupported_functions(t0)
        if frozen:
            try:
                with open(log, "a", encoding="utf-8") as lf2:
                    lf2.write(f"[engine] play: picture frozen: no new frame for {gap:.0f} s from t={gap_at:.0f} s\n")
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                pass
        # runtime-layer cellAudio prints "[audio-peak] block#N peak=P" (and "[audio-peak] N s: peak P"); "[audio-ring] ... ring=[..]"
        peaks = [float(x) for x in re.findall(r"\[audio-peak\] (?:block#\d+ peak=|\d+ s: peak )([\d.]+)", txt)]
        empty_rings = len(re.findall(r"\[audio-ring\] port \d+ ridx=\d+ blk=\d+ ring=\[\.+\]", txt))
        all_rings = len(re.findall(r"\[audio-ring\] port \d+ ridx=\d+ blk=\d+ ring=\[", txt))
        # movie sound, per movie: the PCM the movie player handed to the game (REPORT ... peak) vs the output peak while
        # that movie played. SW3Z 2026-12-02: game music audible, but movie099 handed peak 0.867 and the output stayed 0.
        movies, cur = [], None
        for ln in txt.splitlines():
            mo = re.search(r"\[sf-movie\] OpenStream (.+?\.pam)", ln)
            if mo:
                cur = {"movie": os.path.basename(mo.group(1).replace("\\", "/")), "out": 0.0, "pcm": None, "blocks": 0}
                movies.append(cur); continue
            if cur is None:
                continue
            mo = re.search(r"\[audio-peak\] (?:block#\d+ peak=|\d+ s: peak )([\d.]+)", ln)
            if mo:
                cur["out"] = max(cur["out"], float(mo.group(1))); cur["blocks"] += 1; continue
            mo = re.search(r"\[sf-movie\] REPORT .*\(close\):.* peak ([\d.]+), clock", ln)
            if mo:
                cur["pcm"] = float(mo.group(1)); cur = None
        # a movie is judged only with >= 5 output samples (~5 s): 2026-12-04, SW3Z's opening movie097 closed after 77 frames
        # (2.6 s), its 2 samples fell on quiet moments (peak 0.0001) and it was called silent although the audio layer
        # counted "game output audible in 131 of 480 blocks" for that movie. Shorter movies are listed, not judged.
        # Asymmetric on purpose: sound HEARD needs >= 2 samples (a loud sample is never a false "sound"); SILENT needs >= 5.
        heard = [m for m in movies if (m["pcm"] or 0) > 0.05 and m["blocks"] >= 2 and m["out"] >= 0.01]
        silent_movies = [m for m in movies if (m["pcm"] or 0) > 0.05 and m["blocks"] >= 5 and m["out"] < 0.01]
        voiced = heard + silent_movies
        too_short = [m for m in movies if (m["pcm"] or 0) > 0.05 and m["out"] < 0.01 and 0 < m["blocks"] < 5]
        movie_sound_blocks = max([int(x) for x in re.findall(r"\[sf-movie\] sound block (\d+)", txt)] or [0])
        fps = [float(x) for x in re.findall(r"presents=\d+ in [\d.]+s = ([\d.]+) game fps", txt)]
        slow = [int(a) for a in re.findall(r"over33=(\d+)", txt)]
        draws = [int(x) for x in re.findall(r"\[sf-frame\] flips=\d+ rendered=\d+ \S+ last_draws=(\d+)", txt)]
        uniq = len({x["hash"] for x in st["hashes"]}); content = sum(1 for x in st["hashes"] if x["stddev"] >= 3)
        battle_like = sum(1 for d in draws if d >= 300)          # sf-frame line every ~5 s
        fatal = re.findall(r"^.*(FATAL|UNSUPPORTED \.word.*executed|access violation).*$", txt, re.M)[:5]
        crit = {
            "graphics": ("PASS" if content >= 2 and uniq >= 2 else "FAIL",
                         f"{uniq} distinct screens, {content} with content, draws per frame up to {max(draws or [0])}"),
            "controls": ("PASS" if st["changes_after_press"] >= 1 else ("FAIL" if st["presses"] else "NOT_REACHED"),
                         f"{len(st['presses'])} presses ({confirm}/START), screen changed after {st['changes_after_press']}"),
            "audio": ("PASS" if peaks and max(peaks) > 0.01 else ("FAIL" if peaks else "NOT_MEASURED"),
                      (f"max peak {max(peaks):.4f}, audible in {sum(1 for x in peaks if x > 0.01)}/{len(peaks)} samples; "
                       f"{empty_rings}/{all_rings} ring snapshot(s) empty; "
                       f"movie sound blocks consumed: {movie_sound_blocks}") if peaks else "no [audio-peak] lines"),
            "audio (movies)": ("FAIL" if silent_movies else ("PASS" if voiced else "NOT_REACHED"),
                               ("; ".join(f"{m['movie']} PCM peak {m['pcm']:.3f} -> output peak {m['out']:.4f}" for m in voiced[:4])
                                or f"{len(movies)} movie(s), none with sound measured to the end")
                               + ("; too short to judge (< 5 samples): " + ", ".join(
                                   f"{m['movie']} ({m['blocks']} samples)" for m in too_short[:4]) if too_short else "")),
            "saves": ("PASS" if saves_written and saves_done else ("FAIL" if save_ops and not saves_done else
                      ("PASS" if saves_written else "NOT_REACHED")),
                      f"{len(saves_written)} sandbox file(s) written {saves_written[:4]}; SAVE complete {saves_done[:3]}; "
                      f"LOAD complete {loads_done[:3]}"),
            "dialogs": ("FAIL" if dlg_left else ("PASS" if (dlg_open or osk) else "NOT_REACHED"),
                        f"{len(dlg_open)} message dialog(s) {[m[:30] for m in dlg_open[:4]]}, {dlg_auto} auto-answered, "
                        f"{dlg_close} closed by the game, {osk} keyboard dialog(s) answered, {dlg_left} left open"),
            "stability": ("PASS" if alive and not deadlock and not fatal and not frozen else "FAIL",
                          f"{dur} s, alive={alive}, deadlock={deadlock}, fatal={fatal[:2]}, "
                          f"longest stretch with no new frame {gap:.0f} s" + (f" from t={gap_at:.0f} s (FROZEN)" if frozen else "")),
            "speed": ("PASS" if fps and min(fps[2:] or fps) >= 28 else ("FAIL" if fps else "NOT_MEASURED"),
                      f"fps samples {fps[-6:]}, frames over 33 ms per 300: {slow[-6:]}"),
            "battle (heuristic: >=300 draws/frame)": ("PASS" if battle_like >= 2 else "NOT_REACHED",
                                                      f"{battle_like} sample(s) with >=300 draws"),
            # every import the game called that has no implementation (it got an error, never a fake CELL_OK)
            "unsupported functions": ("FAIL" if unsupported else "PASS",
                                      (f"{len(unsupported)} called: " + ", ".join(
                                          f"{u['nid']} {u['lib']}:{u['name']} x{u['calls']}" for u in unsupported[:8]))
                                      if unsupported else "none called (every import the game used has a handler)"),
        }
        # [saud-honest] 2026-12-04: black after the first logo, <=4 draws per frame, or rendered frames that stop after input
        # fail the test (BCES00301 passed while hung on a black screen). SAUD_JUDGE_LENIENT=1 = the old rule.
        honest = []
        if os.environ.get("SAUD_JUDGE_LENIENT") != "1":
            hs = st["hashes"]
            first_c = next((k for k, x in enumerate(hs) if x["stddev"] >= 3), None)
            tl3 = hs[-3:]
            black_after = first_c is not None and len(hs) - first_c > 3 and len(tl3) == 3 and \
                all((x.get("luma") or 0) < 8 for x in tl3)
            # draws counted only while no movie stream is open (2026-12-04 review): a movie is 1-2 textured quads per frame
            # (SW3Z movies: last_draws=2), so a healthy game whose window ends inside a cutscene is not a hung game. A game
            # that hangs inside a movie is caught by the deadlock / frozen-picture checks instead.
            dr_nm, mov = [], 0
            for ln in txt.splitlines():
                if ln.startswith("[sf-movie] OpenStream"):
                    mov += 1
                elif ln.startswith("[sf-movie] REPORT") and "(close)" in ln:
                    mov = max(0, mov - 1)
                elif not mov:
                    mo = re.match(r"\[sf-frame\] flips=\d+ rendered=\d+ \S+ last_draws=(\d+)", ln)
                    if mo:
                        dr_nm.append(int(mo.group(1)))
            low_dr = len(dr_nm) >= 3 and max(dr_nm[-3:]) <= 4
            rend = [int(x) for x in re.findall(r"\[sf-frame\] flips=\d+ rendered=(\d+)", txt)]
            rend_frozen = bool(st["presses"]) and len(rend) >= 4 and len(set(rend[-4:])) == 1
            if black_after or low_dr:
                why = (f"black after the first logo (last screenshots luma {[x.get('luma') for x in tl3]})" if black_after else "") + \
                      ("; " if black_after and low_dr else "") + (f"only {max(dr_nm[-3:])} draws per frame outside movies {dr_nm[-3:]}" if low_dr else "")
                crit["graphics"] = ("FAIL", crit["graphics"][1] + "; " + why); honest.append(why)
            if rend_frozen:
                why = f"rendered frames stopped at {rend[-1]} after input while flips continued"
                crit["stability"] = ("FAIL", crit["stability"][1] + "; " + why); honest.append(why)
        try:
            with open(log, "a", encoding="utf-8") as lf4:
                for w in honest:
                    lf4.write(f"[engine] play: {w}\n")
        except OSError:
            pass
        # summary lines in the test log, so the fix memory recognises these symptoms like any other log line
        try:
            with open(log, "a", encoding="utf-8") as lf2:
                if crit["audio"][0] == "FAIL":
                    lf2.write(f"[engine] play: audio silent (max output peak {max(peaks):.4f} over {len(peaks)} samples)\n")
                for m in silent_movies:
                    lf2.write(f"[engine] play: movie sound silent: {m['movie']} PCM peak {m['pcm']:.3f} handed to the game, "
                              f"output peak {m['out']:.4f}\n")
                for u in unsupported:
                    lf2.write(f"[engine] play: unsupported function called: {u['nid']} {u['lib']}:{u['name']} "
                              f"({u['calls']} call(s), answered with CELL_ERROR_ERROR)\n")
        except OSError:
            pass
        data = {"criteria": crit, "presses": st["presses"], "screens": st["hashes"][-20:], "test_seconds": dur,
                "movies": movies, "unsupported_functions": unsupported, "frames_csv": frames_csv, "mix": mix,
                "watchdog": dict(watch.summary(), verdict=(self.last_watch or {}).get("verdict") or watch.verdict()[0])}
        self.state["stages"]["play_test"]["criteria"] = crit
        for k, (v, why) in crit.items():
            self.log(f"   play_test {k:38} {v:12} {why}")
        # audio is a core criterion once it is measured (2026-12-02: SW3Z ran 60 fps with controls but in silence; a
        # silent game is not a working game, and the failure must reach the diagnose -> fix loop)
        core = ("graphics", "controls", "stability") + (("audio",) if crit["audio"][0] != "NOT_MEASURED" else ())
        core_ok = all(crit[k][0] == "PASS" for k in core)
        summary = ", ".join(f"{k.split(' (heuristic')[0].replace(' (movies)', '_movies')}={v[0]}" for k, v in crit.items())
        return Result("PASS" if core_ok else "FAIL", ("play test: " if core_ok else "play test failed: ") + summary,
                      log=log, data=data)

    # ------------------------------------------------------------------ SAUD feature layer (after the base boot passes)
    def st_features(self, attempt):
        if not self.features_on:
            return Result("PASS", "SAUD feature layer switched off in the settings (base build kept)")
        if self.state["stages"].get("run_test", {}).get("status") != "PASS":
            return Result("FAIL", "the base boot test has not passed: features are applied only after compatibility is proven",
                          data={"no_retry": True})
        if self._blocking_games():
            return Result("DEFERRED", "another game instance is running")
        sys.path.insert(0, WS)
        from saud import builder
        man = json.load(open(FEATURE_MANIFEST, encoding="utf-8"))
        comps = {c["name"]: c for c in man["components"]}
        fdir = self.W("features"); os.makedirs(fdir, exist_ok=True)
        L, swaps, incs = [], {}, set()
        for name, rel in FEATURE_SWAPS.items():
            c = json.loads(json.dumps(comps[name]))
            _, final = builder.prepare_source(PROJECT_ROOT, c, os.path.join(fdir, name))   # same patch chain as rc18
            swaps[rel] = final.replace("\\", "/")
            for x in c["build"].get("extra", []):
                if x.startswith("-I"):
                    incs.add(x[2:].replace("{root}", PROJECT_ROOT).replace("\\", "/"))
            L.append(f"{name}: {len(c['build'].get('patches', []))} patch(es) applied -> {final}")
        objs = [os.path.join(PROJECT_ROOT, comps[n]["obj"]).replace("\\", "/") for n in FEATURE_ADDS if n in comps]
        at3lib = os.path.join(PROJECT_ROOT, comps["at3.lib"]["obj"]).replace("\\", "/") if "at3.lib" in comps else None
        cm = ["# generated by saud.autoconv features stage: SAUD feature layer from Strikeforce rc18 (runtime components only)",
              "if(SAUD_FEATURES AND TARGET ps3recomp_runtime)",
              "  get_target_property(_s ps3recomp_runtime SOURCES)", "  set(_n \"\")",
              "  foreach(f IN LISTS _s)"]
        first = True
        for rel, path in swaps.items():
            cm.append(f"    {'if' if first else 'elseif'}(f MATCHES \"{re.escape(rel)}$\")"); cm.append(f"      list(APPEND _n \"{path}\")")
            first = False
        cm += ["    else()", "      list(APPEND _n \"${f}\")", "    endif()", "  endforeach()",
               "  set_property(TARGET ps3recomp_runtime PROPERTY SOURCES ${_n})"]
        cm += [f"  target_include_directories(ps3recomp_runtime PRIVATE \"{i}\")" for i in sorted(incs)]
        cm += [f"  target_sources(${{PROJECT_NAME}} PRIVATE \"{o}\")" for o in objs]
        if at3lib:
            cm.append(f"  target_link_libraries(${{PROJECT_NAME}} PRIVATE \"{at3lib}\")")
        cm.append("endif()")
        open(self.W("project", "saud_features.cmake"), "w").write("\n".join(cm) + "\n")
        cml = self.W("project", "CMakeLists.txt")
        s = open(cml, encoding="utf-8").read()
        if "saud_features.cmake" not in s:
            open(cml, "a", encoding="utf-8").write("\ninclude(${CMAKE_CURRENT_SOURCE_DIR}/saud_features.cmake OPTIONAL)\n")
        r = self._cmake_build("features", attempt, self.W("build_features"), ["SAUD_FEATURES=ON"])
        open(os.path.join(fdir, "features_prepare.log"), "w", encoding="utf-8").write("\n".join(L))
        if r.status != "PASS":
            r.message = "SAUD feature layer did not build for this game: " + r.message + " (base build kept and still valid)"
            return r
        bdir = os.path.dirname(r.data["exe"])
        for d in man.get("dlls", []):
            shutil.copyfile(os.path.join(PROJECT_ROOT, d["path"]), os.path.join(bdir, os.path.basename(d["path"])))
        for src, dst in man.get("files", []):
            p = os.path.join(PROJECT_ROOT, src)
            if os.path.isfile(p):
                os.makedirs(os.path.dirname(os.path.join(bdir, dst)), exist_ok=True); shutil.copyfile(p, os.path.join(bdir, dst))
        for src, dst in man.get("dirs", []):
            p = os.path.join(PROJECT_ROOT, src)
            if os.path.isdir(p):
                shutil.copytree(p, os.path.join(bdir, dst), dirs_exist_ok=True)
        b = self._boot({}, self.test_seconds, "features_test", exe=r.data["exe"])
        res = self._judge_boot("features", b)
        if b:
            res.data["feature_markers"] = sorted(set(re.findall(r"\[(sf-options|sf-nativeres|sf-dhx|sf-lrs|sf-bind|sf-controls)\]", b["text"])))
        if res.status == "PASS":
            self.state["stages"]["features"]["exe"] = r.data["exe"]
            res.message = ("SAUD feature layer built and the game still boots with it (F10 Options menu, native 4K, HDR, "
                           f"FPS limit, controls, at3 audio compiled in; runtime markers seen: {res.data['feature_markers'] or 'none'}). "
                           "4K/HDR/60 fps on this game are NOT measured yet")
        else:
            res.message = "SAUD feature layer built but the boot test failed with it: " + res.message + " (base build kept)"
            res.data["no_retry"] = True
        return res

    def st_system_ui(self, attempt):
        """SAUD System UI (on by default, --no-system-ui = off): the same project built a second time in build_system_ui/
        with the system_ui build extension (system_ui/README.md): Quick Menu (F10 / Guide / PS), settings (incl. render
        resolution and button prompts), exit, message dialogs, keyboard dialog, save view, trophy toasts; SDL3.dll next to
        it for PlayStation controllers. build/ and the base exe are not touched (PLAY_<ID>_Base.bat starts it). Boot-tested headless:
        the test environment (MSGDIALOG_ANSWER, SAUD_SETTINGS_OFF) keeps every dialog on its automatic answer."""
        if not self.system_ui_on:
            return Result("PASS", "SAUD System UI switched off (base build kept; --system-ui builds it)")
        if self.state["stages"].get("run_test", {}).get("status") != "PASS":
            return Result("FAIL", "the base boot test has not passed: the System UI is built only after the base game boots",
                          data={"no_retry": True})
        if not os.path.isfile(SYSTEM_UI_EXT):
            return Result("FAIL", f"SAUD System UI module missing: {SYSTEM_UI_EXT}", data={"no_retry": True})
        if self._blocking_games():
            return Result("DEFERRED", "another game instance is running")
        r = self._cmake_build("system_ui", attempt, self.W("build_system_ui"),
                              ["PORT_EXTENSIONS=" + SYSTEM_UI_EXT.replace("\\", "/"), "SAUD_SYSTEM_UI=ON"])
        if r.status != "PASS":
            r.message = "SAUD System UI did not build for this game: " + r.message + " (base build kept and still valid)"
            return r
        sdl_note = self._copy_sdl3(os.path.dirname(r.data["exe"]))
        b = self._boot({}, self.test_seconds, "system_ui_test", exe=r.data["exe"])
        res = self._judge_boot("system_ui", b)
        marks = re.findall(r"^\[saud-sysui\] (.*)$", b["text"], re.M) if b else []
        res.data["system_ui_log"] = marks[:16]
        if res.status != "PASS":
            if b:
                res.message = "SAUD System UI built but the boot test failed with it: " + res.message + " (base build kept)"
                res.data["no_retry"] = True
            return res
        if not any(m.startswith("ready") for m in marks):
            return Result("FAIL", "the System UI exe boots but its overlay never reported ready ([saud-sysui] ready missing)",
                          log=res.log, data=dict(res.data, no_retry=True))
        self.state["stages"]["system_ui"]["exe"] = r.data["exe"]
        self.state["stages"]["system_ui"]["src_hash"] = system_ui_src_hash()
        res.data["sdl3"] = sdl_note
        res.message = ("SAUD System UI built and the game boots with it (headless test: dialogs answered automatically as "
                       f"before; {len(marks)} [saud-sysui] lines; {sdl_note}). Quick Menu (F10 / Guide / PS), settings, "
                       f"button prompts, dialogs and keyboard show in a normal run: PLAY_{self.game_id}.bat "
                       f"(base exe: PLAY_{self.game_id}_Base.bat)")
        return res

    def _copy_sdl3(self, bdir):
        """SDL3.dll next to the System UI exe (see SDL3_DLL). Never replaces a different file already there."""
        dst = os.path.join(bdir, "SDL3.dll")
        if not os.path.isfile(SDL3_DLL):
            self.log(f"SDL3.dll not found at {SDL3_DLL}: XInput controllers only")
            return "SDL3.dll missing: XInput controllers only"
        if os.path.isfile(dst):
            if open(dst, "rb").read() == open(SDL3_DLL, "rb").read():
                return "SDL3.dll in place: PlayStation and other SDL3 controllers supported"
            self.log(f"{dst} differs from {SDL3_DLL}: kept as it is")
            return "a different SDL3.dll is next to the exe (kept)"
        shutil.copyfile(SDL3_DLL, dst)
        self.log(f"SDL3.dll copied next to the System UI exe: {dst}")
        return "SDL3.dll copied: PlayStation and other SDL3 controllers supported"

    # ================================================================================================ report
    def _local_ai_fallback(self, verdict):
        """rare-stall fallback: runs AFTER every deterministic step gave up; never raises, never blocks a passing run"""
        try:
            from saud import local_ai
            stop = getattr(self, "stop_at", None)
            if not self.local_ai_on or not stop:
                return
            st, res = stop
            ok, why = local_ai.should_consult(verdict, st, res.status, res.message, self.tried)
            if not ok:
                self.log(f"   local AI: not consulted ({why})")
                return
            self.log(f"   local AI: consulting the local Ollama model ({why})")
            ev = local_ai.collect_evidence(self.wdir, stage=st, message=res.message, logs=res.evidence,
                                           milestones=res.data.get("milestones"))
            ev["game"] = self.state.get("game") or {}; ev["status"] = res.status; ev["verdict"] = verdict
            ev["fixes_tried"] = [f"{t.get('entry')}: {t.get('result')}" for t in self.tried][:10]
            ev["notes"] = [str(n)[:220] for n in self.notes][:6]
            self.local_ai = local_ai.diagnose(self.wdir, log=self.log, evidence=ev)
            self.notes.append("local AI fallback: " + self.local_ai.get("summary", ""))
        except Exception as e:
            self.log(f"   local AI: skipped ({e})")

    def _write_report(self, verdict, src_ok):
        rd = self.W("reports", self.run_id); os.makedirs(rd, exist_ok=True)
        st = self.state["stages"]
        a = getattr(self, "analysis", None)
        if not a and os.path.isfile(self.W("analysis.json")):
            a = json.load(open(self.W("analysis.json"), encoding="utf-8"))
        stop = getattr(self, "stop_at", None)
        stop_stage, stop_res = (stop[0], stop[1]) if stop else (None, None)
        matched = (stop_res.data.get("matches") if stop_res else None) or []
        mem_details = []
        for eid, status, ex in matched:
            e = self.mem.get(eid)
            if e:
                mem_details.append({"id": eid, "status": status, "auto": bool(e["auto"]), "title": e["title"],
                                    "cause": e["cause"], "solution": e["solution"], "example": ex,
                                    "seen_in": self.mem.seen_in(eid), "proven_on": e.get("proven_on")})
        nxt = self._next_steps(verdict, stop_stage, stop_res, a)
        J = {"run_id": self.run_id, "verdict": verdict, "source": self.state["source"], "work": self.wdir,
             "game": self.state.get("game"), "stages": {s: {k: v for k, v in st.get(s, {}).items() if k != "history"} for s in STAGES},
             "stop": {"stage": stop_stage, "status": stop_res.status if stop_res else None,
                      "message": stop_res.message if stop_res else None,
                      "evidence": stop_res.evidence if stop_res else [], "data": (stop_res.data if stop_res else {})},
             "fixes_tried_this_run": self.tried, "fix_history_all_runs": self.state["fix_history"],
             "analyzers": getattr(self, "analyzers", []),
             "memory_consulted": mem_details, "notes": self.notes, "next_steps": nxt,
             "safety": {"source_unchanged": src_ok, "source_opened": "read-only",
                        "protected_folders_untouched": PROTECTED, "work_folder": self.wdir},
             "local_ai": getattr(self, "local_ai", None),
             "memory_stats": self.mem.stats(), "elapsed_min": round((time.time() - self.t0) / 60, 1)}
        json.dump(J, open(os.path.join(rd, "report.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False, default=str)
        icon = {"PASS": "✅", "FAIL": "❌", "NEEDS_USER": "⛔", "DEFERRED": "⏸", "RUNNING": "…", "PENDING": "·", "STOPPED": "■"}
        vtxt = {"COMPLETE": "All stages complete: the game boots and runs with the feature layer (a boot test, not a full play proof)",
                "COMPLETE_BASE_ONLY": "The base build boots and runs, but the SAUD feature layer did not succeed for this game yet",
                "COMPLETE_UNPROVEN": "Builds, boots and passed the core play checks, but some play-test items were NOT reached, NOT measured or FAILED (listed in the notes): not proof that the whole game works",
                "STOPPED_NEEDS_USER": "Stopped: a step from you is needed", "PAUSED_DEFERRED": "Deferred: another game is already running",
                "STOPPED_FAILED": "Stopped: a problem the engine could not fix automatically", "STOPPED_BY_USER": "Stopped by you",
                "ENGINE_ERROR": "Internal engine error"}[verdict]
        g = self.state.get("game") or {}
        src_flag = "yes" if src_ok else "not confirmed" if src_ok is None else "changed!"
        M = [f"# SAUD PS3 AutoConverter report", "",
             f"- Game: **{g.get('title', '?')}** `{g.get('title_id', '?')}` version {g.get('app_ver', '?')}",
             f"- Source: `{self.source_path}` (opened read-only; unchanged: {src_flag})",
             f"- Work folder: `{self.wdir}`", f"- Run: `{self.run_id}`, duration {J['elapsed_min']} min",
             f"- **Verdict: {vtxt}**" + (f" — at stage **{stop_stage}** ({STAGE_AR.get(stop_stage, '')})" if stop_stage else ""), "",
             "## Stages", "", "| # | Stage | Status | Attempts | Message |", "|---|---|---|---|---|"]
        for i, s in enumerate(STAGES, 1):
            x = st.get(s, {})
            M.append(f"| {i} | {s} — {STAGE_AR[s]} | {icon.get(x.get('status', 'PENDING'), '')} {x.get('status', 'PENDING')} | "
                     f"{x.get('attempts', 0)} | {str(x.get('message', '')).replace('|', '/')[:220]} |")
        if stop_res and verdict != "COMPLETE":
            M += ["", "## Where it stopped and why", "", f"- Stage: **{stop_stage}**", f"- Status: `{stop_res.status}`",
                  f"- Error: {stop_res.message}"]
            if stop_res.evidence:
                M.append("- Evidence (logs):")
                M += [f"  - `{e}`" for e in stop_res.evidence if e]
            ex = [d["example"] for d in mem_details if d.get("example")][:3]
            if ex:
                M.append("- Lines from the log:"); M += [f"  - `{x[:200]}`" for x in ex]
        M += ["", "## What the engine tried automatically", ""]
        if self.tried:
            for t in self.tried:
                M.append(f"- `{t['entry']}` in stage {t['stage']} (attempt {t['attempt']}): {t['title']} → result: **{t['result']}**")
        else:
            M.append("- Nothing: the fix memory had no automatic fix that applied to this failure (see the memory below).")
        M += ["", "## Fix memory (what the engine knows about this failure)", ""]
        if mem_details:
            for d in mem_details:
                M.append(f"- `{d['id']}` — {d['status']}{' (proven on ' + d['proven_on'] + ')' if d.get('proven_on') else ''}"
                         f"{', automatic' if d['auto'] else ', manual'}: {d['title']}")
                if d.get("cause"): M.append(f"  - Cause: {d['cause']}")
                if d.get("solution"): M.append(f"  - Solution: {d['solution']}")
                if d.get("seen_in"): M.append(f"  - Seen in: {', '.join(d['seen_in'])}")
        else:
            M.append("- No known entry matched." + (f" Recorded as a new failure `{stop_res.data.get('learned')}`." if stop_res and stop_res.data.get('learned') else ""))
        ms = self.mem.stats()
        M.append(f"- Memory stats: {ms['entries']} entries, proven {ms.get('proven', 0)}, candidate {ms.get('candidate', 0)}, "
                 f"open {ms.get('open', 0)}, failed {ms.get('failed', 0)}; automatic {ms['auto_applicable']}; games: {', '.join(ms['games']) or '-'}")
        an = getattr(self, "analyzers", [])
        if an:
            M += ["", "## Analyzer results (ran automatically on the log)", ""]
            for x in an:
                M.append(f"- Stage **{x['stage']}**, log `{x['log']}`")
                for f in x["found"]:
                    M.append(f"  - `{f['tool']}` (rc {f['rc']}): `{f['output']}`")
                    M += [f"    - {ln[:220]}" for ln in f["summary"]]
        la = getattr(self, "local_ai", None)
        if la:
            M += ["", "## Local AI fallback (Ollama on this PC, offline, rare stalls only)", ""]
            if la.get("status") == "ok":
                M += [f"- Model: `{la['model']}` ({la.get('model_seconds')} s), confidence {la.get('confidence')}, "
                      f"grounded on: {', '.join(la.get('grounded_on') or []) or 'nothing (treat with care)'}",
                      f"- Diagnosis: {la.get('diagnosis')}", f"- Root cause: {la.get('root_cause')}",
                      f"- Recommended: {la.get('recommended_action')}",
                      f"- Suggested safe actions (advice only, nothing applied): {', '.join(la.get('safe_auto_actions') or []) or 'none'}"]
            else:
                M.append(f"- Not used: {la.get('status')} ({str(la.get('error', ''))[:200]})")
            if la.get("path"):
                M.append(f"- Full answer: `{la['path']}`")
        M += ["", "## Suggested next steps", ""] + [f"{i}. {s}" for i, s in enumerate(nxt, 1)]
        if a:
            M += ["", "## Analysis facts", "", f"- Files: {a.get('files')}, size {a.get('total_bytes', 0) / 2**30:.1f} GB, "
                  f"update folder: {'yes' if a.get('has_update_folder') else 'no'}, SDAT/EDAT files: {a.get('npdrm_edata_files')}",
                  f"- EBOOT: {a.get('eboot', {}).get('format')}" + (
                      f", encrypted segments {a['eboot'].get('encrypted_segments')}/{len(a['eboot'].get('segments', []))}, "
                      f"key revision {a['eboot'].get('key_revision')}, auth {a['eboot'].get('auth_id')}" if a.get('eboot', {}).get('segments') else ""),
                  "- Executables: " + ", ".join(f"`{x['path']}`" for x in a.get("executables", [])),
                  "- Top extensions: " + ", ".join(f"{k}:{v}" for k, v in list(a.get("extensions", {}).items())[:10])]
        if self.notes:
            M += ["", "## Notes", ""] + [f"- {n}" for n in self.notes]
        M += ["", "## Safety", "", "- The source was opened read-only; all writes stayed inside the work folder.",
              "- Protected Strikeforce folders (sfauto, stable_backups, port, vfs, play_cwd, play_logs) were not touched: the engine refuses to write there.",
              "- No program the engine did not start was closed; the boot test does not start if another game is running.",
              "", f"To resume: press Convert again on the same game; stages that already passed are skipped. (JSON: `report.json` beside this file)"]
        p = os.path.join(rd, "report.md")
        open(p, "w", encoding="utf-8").write("\n".join(M) + "\n")
        shutil.copyfile(p, self.W("reports", "LATEST_report.md"))
        self.log(f"report -> {p}")
        return p

    # ------------------------------------------------------------------ Strikeforce analyzers (automatic, 2026-12-02)
    def _run_analyzers(self, stage, log, frames=None, mix=None):
        """Run the reusable Strikeforce analyzers (sfauto/tools, unchanged, read-only) on a failed or stalled test and
        keep their findings for the report. They read play_logs/<prefix>_stderr.log; an absolute prefix keeps them on our
        files (os.path.join keeps an absolute second part), and the inputs are hard links (no copy) in the report's own
        analysis folder. Outputs go only there.
          sf_native_coverage : native SPU/PPU code vs interpreter, run-time loaded code, what is left to convert (log)
          sf_stall_report    : every slow frame with its cause (needs the FRAMELOG csv the play test records)
          sf_audio_check     : the game's final mix: silence, dropouts, clipping (needs the AUDIO_WAV dump)"""
        if not log or not os.path.isfile(log) or not os.path.isdir(SF_TOOLS):
            return []
        out_dir = self.W("reports", self.run_id, "analysis"); os.makedirs(out_dir, exist_ok=True)
        prefix = os.path.join(out_dir, f"{stage}_{os.path.splitext(os.path.basename(log))[0]}")

        def link(src, dst):
            if os.path.exists(dst):
                return True
            try:
                os.link(src, dst)
            except OSError:
                try:
                    shutil.copyfile(src, dst)
                except OSError:
                    return False
            return True
        link(log, prefix + "_stderr.log")
        py = find_tool("python")
        jobs = [("sf_native_coverage", [py, "-B", os.path.join(SF_TOOLS, "sf_native_coverage.py"), prefix,
                                        "--out", os.path.join(out_dir, f"{stage}_native_coverage.md")])]
        if frames and os.path.isfile(frames) and os.path.getsize(frames) > 0 and link(frames, prefix + "_frames.csv"):
            jobs.append(("sf_stall_report", [py, "-B", os.path.join(SF_TOOLS, "sf_stall_report.py"), prefix, "--min", "100",
                                             "--out", os.path.join(out_dir, f"{stage}_stall_report.md")]))
        if mix and os.path.isfile(mix) and os.path.getsize(mix) > 0:
            jobs.append(("sf_audio_check", [py, "-B", os.path.join(SF_TOOLS, "sf_audio_check.py"), mix]))
        found = []
        for name, cmd in jobs:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   cwd=out_dir, timeout=600, stdin=subprocess.DEVNULL)
                text, rc = (r.stdout or "") + (("\n" + r.stderr) if r.returncode and r.stderr else ""), r.returncode
            except Exception as ex:
                text, rc = f"{type(ex).__name__}: {ex}", -1
            path = os.path.join(out_dir, f"{stage}_{name}.txt")
            open(path, "w", encoding="utf-8").write(text)
            lines = [ln.rstrip() for ln in text.splitlines() if ln.strip() and not ln.startswith("->")]
            if name == "sf_native_coverage":
                keep = [ln for ln in lines if ln.startswith(("| SPU", "| PPU", "| GPU", "- **")) or re.match(r"\d+\. ", ln)]
            else:
                keep = lines
            found.append({"tool": name, "rc": rc, "output": path, "summary": keep[:14]})
            self.log(f"   analyzer {name}: rc {rc} -> {path}")
        # SAUD Audio Tool (2026-12-02): when the play test's audio or movie-sound criterion failed, measure latency, stutter
        # and every movie's sound window, name the causes and append "[audio-tool] cause <id>" lines to the stage log, which
        # the audio rules of FixMemory (saud.audio_tool.AUDIO_RULES) match
        crit = self.state["stages"].get(stage, {}).get("criteria") or {}
        if stage == "play_test" and any((crit.get(k) or ("",))[0] == "FAIL" for k in ("audio", "audio (movies)")):
            try:
                from saud.audio_tool import engine_hook
                f = engine_hook(log, mix, out_dir, self.game_id, self.run_id)
                found.append(f)
                self.log(f"   analyzer saud_audio_tool: -> {f['output']}")
            except Exception as ex:
                self.log(f"   analyzer saud_audio_tool failed: {type(ex).__name__}: {ex}")
        self.state["stages"].setdefault(stage, {}).setdefault("analysis", []).append({"run": self.run_id, "log": log, "found": found})
        self.analyzers = getattr(self, "analyzers", []) + [{"stage": stage, "log": log, "found": found}]
        return found

    def _next_steps(self, verdict, st, res, a):
        if verdict in ("COMPLETE", "COMPLETE_UNPROVEN"):
            return ["A real play test (menus, saves, a battle) by hand or with test tools; a boot alone is not proof.",
                    "Strikeforce analyzer results (sf_native_coverage / sf_stall_report / sf_audio_check) are attached automatically on any failure or stall."]
        if verdict == "PAUSED_DEFERRED":
            return ["Close the game that is running (you close it — the engine never closes programs it did not start), then press Convert to resume from the test stage."]
        if verdict == "STOPPED_BY_USER":
            return ["Press Convert to resume from the same stage."]
        s = []
        msg = (res.message if res else "") or ""
        if st == "decrypt" and res and res.status == "NEEDS_USER":
            s += ["Automatic decryption through RPCS3 did not succeed, or RPCS3 was not found: confirm the path to rpcs3.exe (or set SAUD_RPCS3). "
                  "For a PSN game, the RAP file must also be inside RPCS3.",
                  f"Manual alternative: decrypt the copy `{res.data.get('eboot_copy')}` and place the result as EBOOT.elf in "
                  f"`{res.data.get('supplied_dir')}`, then press Convert; the engine checks that it matches this EBOOT's header exactly."]
            if a and a.get("has_update_folder"):
                s.append("The disc contains PS3_UPDATE (a system update only; not required). If a game patch is installed, use the update EBOOT instead of the disc EBOOT.")
        elif "DISK_LOW" in msg:
            s.append("Free some space on the C: drive yourself (the engine does not delete your files), then press Convert to resume.")
        elif st == "build":
            s += ["Open the build log (evidence above) and look for the first 'error:'.", "If the error is in lifted code: run lift_audit.py on the recompiled folder."]
        elif st == "run_test":
            s += ["Use the ps3-port-debugger skill on the run log (evidence above).",
                  "Compare the milestones the test reached with Strikeforce: elf_loaded → guest_running → hle_calls → gcm_init → window."]
        if res and res.data.get("limit"):
            s.append("The engine reached its attempt limit: the automatic fixes already tried were not enough; this needs a manual look.")
        if res and res.data.get("learned"):
            s.append(f"The failure was recorded in the fix memory as a new entry `{res.data['learned']}`; after you solve it, add a fix action to that entry so it can be applied automatically on later games.")
        return s or ["Review the attached log as evidence."]


# ================================================================================================================ CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog="saud convert", description="SAUD PS3 AutoConverter engine (no GUI)")
    ap.add_argument("source"); ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--max-attempts", type=int, default=3); ap.add_argument("--budget-min", type=int, default=480)
    ap.add_argument("--test-seconds", type=int, default=90); ap.add_argument("--memory", default=None)
    ap.add_argument("--play-seconds", type=int, default=420)
    ap.add_argument("--retest", action="store_true",
                    help="run run_test and play_test again even if they passed (a fresh verification of the current exe)")
    ap.add_argument("--system-ui", dest="system_ui", action="store_true", default=True,
                    help="build the SAUD System UI exe (default: on; stage system_ui, build_system_ui/, started by "
                         "PLAY_<ID>.bat once it boots)")
    ap.add_argument("--no-system-ui", dest="system_ui", action="store_false",
                    help="do not build the SAUD System UI exe (PLAY_<ID>.bat starts the base exe)")
    ap.add_argument("--no-local-ai", dest="local_ai", action="store_false", default=True,
                    help="never consult the local Ollama model (same as SAUD_LOCAL_AI=0)")
    a = ap.parse_args(argv)

    def ev(kind, *x):
        if kind in ("log", "tool"):
            print(x[0], flush=True)
        elif kind == "stage":
            print(f"### {x[0]}: {x[1]} (attempt {x[2]}) {x[3] if len(x) > 3 else ''}", flush=True)
    eng = Engine(a.source, a.work, ev, a.max_attempts, a.budget_min, a.test_seconds, a.memory, play_seconds=a.play_seconds,
                 system_ui=a.system_ui, local_ai=a.local_ai)
    eng.retest = a.retest
    verdict, report = eng.run()
    print("VERDICT", verdict, "REPORT", report)
    return 0 if verdict == "COMPLETE" else 2


if __name__ == "__main__":
    sys.path.insert(0, WS)
    sys.exit(main())
