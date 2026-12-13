# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""game_scanner.py -- SAUD Hub: find every PS3 game on this PC and read its name.

The name and TITLE_ID come from the game's own PARAM.SFO (binary), never from a folder name. Looks (depth-limited,
read-only) under the roots in default_roots(): C:\\ps3, Games\\PS3 Games, Desktop, the ps3recomp test folder
(incl. SAUD_Universal_Recomp\\<TITLE_ID>), the converter work folder and the RPCS3 dev_hdd0\\game folder.
Besides loose PARAM.SFO files it reads PARAM.SFO inside .iso disc images (ISO9660 directory walk, a few KB read).
Save-data PARAM.SFO files (CATEGORY SD, no TITLE_ID) are skipped. Nothing is written except the scan cache
(hub_cache\\game_scan.json, 10 minutes).

list_games() merges the scan with the games the hub has converter data for: has_map True = a function map can be
shown (converter output exists), False = only game files were found.
"""
import glob, json, os, re, struct, time

SCAN_VER = "game-scan-1"
CACHE_SECONDS = 600
TIME_BUDGET = 12.0                 # seconds, whole scan
MAX_DIRS = 60000
SKIP_DIRS = {"saves", "saves_slots", "savedata", "sandbox", "play_sandbox", "backups", "_backups", "hub_cache", "node_modules",
             ".git", "dev_flash", "dev_flash2", "dev_flash3", "shaderlog", "shaders_cache", "cache", "__pycache__", "trophy",
             "home", "captures", "logs", "temp", "tmp"}
SKIP_PREFIX = ("state_", "savedata_", "sandbox_")
RX_TID = re.compile(r"^[A-Z]{4}\d{5}$")
SKIP_CATEGORIES = {"SD", "MS", "PS", "SF"}      # save data and memory-card data are not games


def _parse_sfo(b):
    if b[:4] != b"\x00PSF":
        raise ValueError("not a PARAM.SFO")
    kt, dt, n = struct.unpack_from("<III", b, 8)
    out = {}
    for i in range(min(n, 256)):
        ko, fmt, ln, mx, do = struct.unpack_from("<HHIII", b, 20 + 16 * i)
        k = b[kt + ko:b.index(b"\0", kt + ko)].decode("utf-8", "replace")
        v = b[dt + do:dt + do + ln]
        out[k] = struct.unpack("<I", v[:4])[0] if fmt == 0x0404 else v.rstrip(b"\0").decode("utf-8", "replace")
    return out


def default_roots(home=None):
    """(folder, max depth below it). Missing folders are skipped."""
    home = home or os.path.expanduser("~")
    codex = os.environ.get("SAUD_CODEX_DIR") or os.path.join(home, "Documents", "Codex")   # override with SAUD_CODEX_DIR
    test = os.path.join(codex, "ps3recomp-v020-test")
    return [
        (r"C:\ps3", 7),
        (os.path.join(home, "Games", "PS3 Games"), 7),
        (os.path.join(home, "Desktop"), 6),
        (test, 5),
        (os.path.join(test, "SAUD_Universal_Recomp"), 6),
        (os.path.join(codex, "SAUD_PS3_AutoConverter_work"), 5),
        ((glob.glob(r"C:\ps3\rpcs3*\dev_hdd0\game") or [r"C:\ps3\rpcs3\dev_hdd0\game"])[0], 3),
    ]


def sfo_from_iso(path):
    """PARAM.SFO bytes from <iso>\\PS3_GAME\\PARAM.SFO (plain ISO9660 directory walk), or None."""
    try:
        with open(path, "rb") as f:
            f.seek(0x8000)
            pvd = f.read(2048)
            if len(pvd) < 190 or pvd[1:6] != b"CD001":
                return None
            lba, ln = struct.unpack_from("<I", pvd, 156 + 2)[0], struct.unpack_from("<I", pvd, 156 + 10)[0]

            def find(lba, ln, name):
                f.seek(lba * 2048)
                data = f.read(min(ln, 1 << 20))
                i = 0
                while i < len(data):
                    rl = data[i]
                    if rl == 0:
                        i = (i // 2048 + 1) * 2048
                        continue
                    nl = data[i + 32]
                    nm = data[i + 33:i + 33 + nl].decode("latin-1").split(";")[0]
                    if nm.upper() == name.upper():
                        return struct.unpack_from("<I", data, i + 2)[0], struct.unpack_from("<I", data, i + 10)[0]
                    i += rl
                return None
            d = find(lba, ln, "PS3_GAME")
            s = find(d[0], d[1], "PARAM.SFO") if d else None
            if not s:
                return None
            f.seek(s[0] * 2048)
            return f.read(min(s[1], 65536))
    except Exception:
        return None


def _entry(sfo_bytes, where, kind):
    try:
        d = _parse_sfo(sfo_bytes)
    except Exception:
        return None
    tid = str(d.get("TITLE_ID") or "").strip()
    cat = str(d.get("CATEGORY") or "").strip()
    if not RX_TID.match(tid) or cat in SKIP_CATEGORIES:
        return None
    title = str(d.get("TITLE") or "").replace("\n", " ").strip() or tid
    return {"title_id": tid, "title": title, "category": cat, "where": where, "kind": kind}


def scan(roots=None, budget=TIME_BUDGET):
    """Walk the roots (depth-limited, read-only). Returns {"found": [one per TITLE_ID], "seconds", "dirs", "complete"}."""
    t0 = time.time()
    roots = roots if roots is not None else default_roots()
    hits, seen, dirs, complete = [], set(), 0, True
    for root, depth in roots:
        if not os.path.isdir(root):
            continue
        stack = [(root, 0)]
        while stack:
            if time.time() - t0 > budget or dirs > MAX_DIRS:
                complete = False
                break
            d, lv = stack.pop()
            real = os.path.normcase(os.path.abspath(d))
            if real in seen:
                continue
            seen.add(real); dirs += 1
            try:
                with os.scandir(d) as it:
                    ents = sorted(it, key=lambda e: e.name.lower())
            except OSError:
                continue
            for e in ents:
                try:
                    low = e.name.lower()
                    if e.is_file(follow_symlinks=False):
                        if low == "param.sfo":
                            with open(e.path, "rb") as f:
                                x = _entry(f.read(65536), d, "folder")
                            if x:
                                hits.append(x)
                        elif low.endswith(".iso"):
                            b = sfo_from_iso(e.path)
                            x = _entry(b, e.path, "iso") if b else None
                            if x:
                                hits.append(x)
                    elif e.is_dir(follow_symlinks=False) and lv < depth and low not in SKIP_DIRS and not low.startswith(SKIP_PREFIX):
                        stack.append((e.path, lv + 1))
                except OSError:
                    continue
    by = {}
    for h in hits:                                      # one entry per TITLE_ID; every place it was found is kept
        g = by.setdefault(h["title_id"], {"title_id": h["title_id"], "title": h["title"], "category": h["category"], "where": []})
        if h["where"] not in g["where"]:
            g["where"].append(h["where"])
        if h["category"] in ("DG", "HG") and g["category"] not in ("DG", "HG"):
            g["title"], g["category"] = h["title"], h["category"]
    return {"found": sorted(by.values(), key=lambda g: g["title"].lower()), "seconds": round(time.time() - t0, 2), "dirs": dirs,
            "complete": complete}


def cached_scan(cache_dir, roots=None, refresh=False, now=None):
    now = now if now is not None else time.time()
    roots = roots if roots is not None else default_roots()
    p = os.path.join(cache_dir, "game_scan.json")
    sig = [[r, d] for r, d in roots]
    if not refresh:
        try:
            with open(p, encoding="utf-8") as f:
                c = json.load(f)
            if c.get("ver") == SCAN_VER and c.get("roots") == sig and now - c.get("time", 0) < CACHE_SECONDS:
                c["cached"] = True
                return c
        except Exception:
            pass
    r = scan(roots)
    c = {"ver": SCAN_VER, "time": now, "roots": sig, "found": r["found"], "seconds": r["seconds"], "dirs": r["dirs"],
         "complete": r["complete"], "cached": False}
    try:
        os.makedirs(cache_dir, exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(c, f, indent=1, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        pass
    return c


def list_games(hub_games, cache_dir, roots=None, refresh=False):
    """Scan result merged with the hub's converter-data games. One row per TITLE_ID:
    {title_id, title, label, has_map, key (hub game key or ""), where [...], category}.  Map games first."""
    sc = cached_scan(cache_dir, roots, refresh)
    rows = {}
    for g in sc["found"]:
        rows[g["title_id"]] = {"title_id": g["title_id"], "title": g["title"], "has_map": False, "key": "", "category": g["category"],
                               "where": g["where"][:3], "files": True}
    for h in hub_games:                                 # first hub game per TITLE_ID is the one the picker opens
        r = rows.get(h["title_id"])
        if r is None:
            r = rows[h["title_id"]] = {"title_id": h["title_id"], "title": h["title"], "has_map": False, "key": "", "category": "",
                                       "where": [], "files": False}
        if not r["has_map"]:
            r["has_map"], r["key"] = True, h["key"]
    out = sorted(rows.values(), key=lambda r: (not r["has_map"], r["title"].lower()))
    for r in out:
        r["label"] = f"{r['title']} ({r['title_id']})"
    return {"games": out, "scanned": sc["time"], "seconds": sc["seconds"], "cached": sc["cached"], "complete": sc["complete"],
            "roots": [r for r, _ in (roots if roots is not None else default_roots()) if os.path.isdir(r)]}


def no_map_message(row):
    return (f"{row['label']}: game files were found, but there is no converter data for it yet, so there is no function map to show. "
            "Run it through SAUD PS3 AutoConverter first (the hub needs the converter output: out\\EBOOT.functions.json and "
            "project\\recompiled), then pick it again.")
