# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_usersettings.py -- SAUD Sword user Settings panel backend (side copy settings_clean, 2026-12-14).

Three user settings, stored in hub_user_settings.json next to this file:
  backup_before_convert (default True): before the Hub opens SAUD PS3 AutoConverter for a game, COPY that game's
      original files (folder -> copytree, ISO/PKG/file -> copy2) into hub_backups/<TITLE_ID>_<YYYYmmdd_HHMMSS>/
      inside this Hub folder. The originals are only read: never moved, never written.
  game_folder (default ""): where converted games are saved. Stored here and handed to the AutoConverter window
      through the SAUD_HUB_GAME_FOLDER environment variable, which hub_autoconv_open.py puts into the window's
      "Work folder" field (the AutoConverter itself is not changed).
  recent (max 5): last games selected or opened for conversion, newest first.
"""
import datetime, json, os, shutil, stat, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
SETTINGS_FILE = os.path.join(HERE, "hub_user_settings.json")
BACKUP_ROOT = os.path.join(HERE, "hub_backups")
RECENT_MAX = 5


def _under_test():
    """Existing Hub tests call App.switch() on invented games; they must not write the real recent-games list."""
    return "unittest" in sys.modules or bool(os.environ.get("PYTEST_CURRENT_TEST"))
DEFAULTS = {"backup_before_convert": True, "game_folder": "", "recent": []}
_lock = threading.RLock()


def load(path=None):
    path = path or SETTINGS_FILE
    d = dict(DEFAULTS, recent=[])
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d["backup_before_convert"] = bool(raw.get("backup_before_convert", True))
            d["game_folder"] = str(raw.get("game_folder") or "")
            rec = raw.get("recent")
            d["recent"] = [x for x in rec if isinstance(x, dict) and x.get("id")][:RECENT_MAX] if isinstance(rec, list) else []
    except (OSError, ValueError):
        pass
    return d


def save(d, path=None):
    path = path or SETTINGS_FILE
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return d


def update(backup_before_convert=None, game_folder=None, path=None):
    with _lock:
        d = load(path)
        if backup_before_convert is not None:
            d["backup_before_convert"] = bool(backup_before_convert)
        if game_folder is not None:
            gf = str(game_folder).strip().strip('"')
            if gf and not os.path.isdir(gf):
                raise ValueError("folder not found: " + gf)
            d["game_folder"] = os.path.normpath(gf) if gf else ""
        return save(d, path)


def remember(gid, title="", title_id="", kind="title", path=None):
    """Put a game at the top of the recent list (max 5)."""
    gid = str(gid or "").strip()
    if not gid or (path is None and _under_test()):
        return load(path)
    with _lock:
        d = load(path)
        old = [x for x in d["recent"] if str(x.get("id", "")).upper() != gid.upper()]
        d["recent"] = [{"id": gid, "title": title or gid, "title_id": title_id or "", "kind": kind,
                        "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M")} ] + old
        d["recent"] = d["recent"][:RECENT_MAX]
        return save(d, path)


def _clear_readonly(func, p, exc):
    os.chmod(p, stat.S_IWRITE)
    func(p)


def backup_source(src, title_id="", backup_root=None):
    """Copy src (file or folder) into backup_root/<TITLE_ID>_<timestamp>/. Reads src only. Returns the backup path."""
    backup_root = backup_root or BACKUP_ROOT
    src = os.path.abspath(src)
    if not os.path.exists(src):
        raise RuntimeError("backup failed: original not found: " + src)
    root_abs = os.path.abspath(backup_root)
    if os.path.isdir(src) and (root_abs == src or root_abs.startswith(src.rstrip(os.sep) + os.sep)):
        raise RuntimeError("backup refused: the backup folder is inside the original game folder")
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    name = "%s_%s" % ((title_id or os.path.basename(src.rstrip(os.sep)) or "game").replace(os.sep, "_"), stamp)
    dst = os.path.join(root_abs, name)
    n = 1
    while os.path.exists(dst):
        n += 1
        dst = os.path.join(root_abs, "%s_%d" % (name, n))
    os.makedirs(root_abs, exist_ok=True)
    if os.path.isdir(src):
        shutil.copytree(src, dst)
    else:
        os.makedirs(dst)
        shutil.copy2(src, os.path.join(dst, os.path.basename(src)))
    return dst


def before_convert(game, hc, launch, path=None, backup_root=None):
    """Pre-step wrapper around the Hub's AutoConverter launch. launch(game, hc) opens the AutoConverter window."""
    import hub_core as HC
    s = load(path)
    info = {"backup": "", "backup_note": ""}
    src = ""
    try:
        src = HC.autoconverter_game_path(game, hc) if game else ""
    except Exception:
        src = ""
    if s["backup_before_convert"]:
        if src:
            info["backup"] = backup_source(src, (game or {}).get("title_id") or (game or {}).get("key") or "", backup_root)
            info["backup_note"] = "backup copy made: " + info["backup"]
        else:
            info["backup_note"] = "backup is ON, but no original PS3 folder/ISO/PKG is known for this game, so nothing was copied"
    else:
        info["backup_note"] = "backup is OFF"
    old = os.environ.get("SAUD_HUB_GAME_FOLDER")
    if s["game_folder"] and os.path.isdir(s["game_folder"]):
        os.environ["SAUD_HUB_GAME_FOLDER"] = s["game_folder"]
    else:
        os.environ.pop("SAUD_HUB_GAME_FOLDER", None)
    try:
        r = launch(game, hc)
    finally:
        if old is None:
            os.environ.pop("SAUD_HUB_GAME_FOLDER", None)
        else:
            os.environ["SAUD_HUB_GAME_FOLDER"] = old
    if game:
        remember(game.get("title_id") or game.get("key"), game.get("title") or game.get("label") or "", game.get("title_id") or "", "title", path)
    r = dict(r or {})
    r.update(info)
    r["game_folder"] = s["game_folder"]
    if info["backup_note"]:
        r["tip"] = ((r.get("tip") or "") + " | " + info["backup_note"]).strip(" |")
    return r


def public(path=None, backup_root=None):
    d = load(path)
    br = backup_root or BACKUP_ROOT
    try:
        bks = sorted(os.listdir(br), reverse=True) if os.path.isdir(br) else []
    except OSError:
        bks = []
    d.update({"settings_file": path or SETTINGS_FILE, "backup_root": br, "backups": bks[:10], "backup_count": len(bks),
              "game_folder_exists": bool(d["game_folder"]) and os.path.isdir(d["game_folder"])})
    return d
