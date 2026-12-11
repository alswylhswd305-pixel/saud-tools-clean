# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_toolbox.py -- SAUD Hub "Tools" panel backend: the manager's view of every tool, found by its manifest.

Auto-discovery: every `<tool>.saud_tool.json` (schema saud_tool/1, written by hub_toolmanifest.py or by hand) under the suite is a
tool. Drop a new manifest next to a new tool and it shows up here after a rescan; nothing in the hub has to be edited.
Per game: tools whose "games" list holds "*" or the game's TITLE_ID. The 8 areas Saud named are always shown; an area with no
tool says "missing".  A tool is only LAUNCHED from here when it is a GUI/monitor that does not start a game (`launch` allowed list
below, taken from the tools' own headers); everything else offers Info (purpose, how to run, inputs, outputs, verification),
Open folder, and a copy-able command. Games are never started from this module. Read-only except the discovery cache.
"""
import ctypes, json, os, re, subprocess, time

import hub_levels as HL

AREAS = ["Diagnose", "Auto Test", "Compare", "Memory", "Performance", "Graphics", "Recovery", "Manager"]
AREA_HELP = {
    "Diagnose": "find why a game freezes, crashes or misses code (logs, stacks, memory peeks, missing functions)",
    "Auto Test": "drive a game with scripted pad input and collect results",
    "Compare": "PC picture vs RPCS3 / before vs after, contact sheets, annotated screenshots",
    "Memory": "what is already known: tools index, hand-off notes, lessons, fix history",
    "Performance": "frame time, FPS and pacing monitors",
    "Graphics": "RenderDoc captures, draw/vertex/texture analysis, water boundary",
    "Recovery": "checkpoints and backups of a stable state",
    "Manager": "who holds the game lock, what the team wrote, what is running",
}
CACHE_SECONDS = 600
SKIP_DIRS = {"runs", "sandbox", "play_sandbox", "hub_cache", "node_modules", ".git", "__pycache__", "backups", "_backups", "logs",
             "saves", "saves_slots", "savedata", "dev_flash", "cache", "build", "out", "tmp", "temp"}
SKIP_PREFIX = ("state_", "savedata_", "sandbox_", "ab_", "bld_", "runs_")
# GUI / monitor tools that may be launched from the hub: their own header says they do not start a game.
LAUNCHABLE = {
    "START_frame_monitor": "header: 'Read-only: tails play_logs\\*_frames.csv. Does not start or touch the game.'",
    "CHECKPOINT_HUB": "header: 'Checkpoint Hub menu (test copy). Does not start the game.'",
}


def roots(c, hc):
    return [(hc.R, 8), (os.path.join(hc.CODEX, "SAUD_PS3_AutoConverter_work"), 5)]


def scan_manifests(root_list):
    found = []
    for root, depth in root_list:
        if not os.path.isdir(root):
            continue
        stack = [(root, 0)]
        while stack:
            d, lv = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        low = e.name.lower()
                        if e.is_file(follow_symlinks=False) and low.endswith(".saud_tool.json"):
                            found.append(e.path)
                        elif e.is_dir(follow_symlinks=False) and lv < depth and low not in SKIP_DIRS and not low.startswith(SKIP_PREFIX):
                            stack.append((e.path, lv + 1))
            except OSError:
                continue
    return sorted(found)


def discover(c, hc, refresh=False, root_list=None):
    """-> {"tools": [manifest + id, abs, manifest_path, exists], "scanned": ts, "cached": bool}"""
    HL.attach(hc)                                     # hub_core.check_tool_level / require_tool_level / PERMISSION_LEVELS
    rl = root_list if root_list is not None else roots(c, hc)
    cp = os.path.join(c["cache"], "tool_manifests.json")
    if not refresh:
        try:
            cj = json.load(open(cp, encoding="utf-8"))
            if cj.get("roots") == [list(x) for x in rl] and time.time() - cj["scanned"] < CACHE_SECONDS:
                cj["cached"] = True
                return cj
        except Exception:
            pass
    tools = []
    for mp in scan_manifests(rl):
        try:
            m = json.load(open(mp, encoding="utf-8-sig"))
        except Exception:
            continue
        if not isinstance(m, dict) or not str(m.get("schema", "")).startswith("saud_tool/"):
            continue
        d = os.path.dirname(mp)
        ab = os.path.join(d, m.get("file", ""))
        m = dict(m)
        m.update({"id": os.path.relpath(mp, hc.R) if mp.lower().startswith(hc.R.lower()) else mp, "abs": ab,
                  "manifest_path": mp, "exists": os.path.isfile(ab), "launch": m.get("name") in LAUNCHABLE})
        if m["launch"]:
            m["starts_game"] = False
        m["perm"] = HL.check(m)                       # permission level: declared in the manifest, else inferred; safety floors apply
        tools.append(m)
    res = {"tools": tools, "scanned": time.time(), "roots": [list(x) for x in rl], "cached": False}
    try:
        os.makedirs(c["cache"], exist_ok=True)
        json.dump(res, open(cp + ".tmp", "w", encoding="utf-8"), ensure_ascii=False)
        os.replace(cp + ".tmp", cp)
    except OSError:
        pass
    return res


def _lock_text(hc):
    p = os.path.join(hc.UR, "GAME_LOCK.txt")
    try:
        return open(p, encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return ""


def lock_is_free(text):
    return text.strip().lower().startswith("free")


def running_game_windows():
    """Visible top-level windows that look like a running SAUD game build (title starts with 'SAUD ', not a browser)."""
    if os.name != "nt":
        return []
    out = []
    try:
        u = ctypes.windll.user32
        from ctypes import wintypes
        cb_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def cb(h, _):
            if u.IsWindowVisible(h):
                n = u.GetWindowTextLengthW(h)
                if n:
                    b = ctypes.create_unicode_buffer(n + 1); u.GetWindowTextW(h, b, n + 1)
                    cls = ctypes.create_unicode_buffer(64); u.GetClassNameW(h, cls, 64)
                    t = b.value.strip("\u202a\u202b\u202c\u202d\u202e\u200e\u200f ")
                    if t.startswith("SAUD ") and not cls.value.startswith("Chrome_WidgetWin"):
                        pid = wintypes.DWORD(); u.GetWindowThreadProcessId(h, ctypes.byref(pid))
                        out.append({"title": t[:160], "pid": pid.value})
            return True
        u.EnumWindows(cb_t(cb), 0)
    except Exception:
        pass
    return out


def tail(path, n=3000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); sz = f.tell(); f.seek(max(0, sz - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def manager_status(hc):
    lock = _lock_text(hc)
    chat = os.path.join(hc.UR, "SALEM_CLAUDE_CHAT.md")
    heads = [l.strip() for l in tail(chat, 60000).splitlines() if l.startswith("## ")][-3:]
    return {"lock": lock, "lock_free": lock_is_free(lock), "running": running_game_windows(), "chat_file": chat,
            "chat_last_headings": heads}


def toolbox_for(game, c, hc, refresh=False, root_list=None):
    d = discover(c, hc, refresh, root_list)
    tid = (game or {}).get("title_id", "")
    areas = []
    for a in AREAS + ["Build", "Other"]:
        ts = [t for t in d["tools"] if t.get("area") == a and ("*" in t.get("games", ["*"]) or tid in t.get("games", []))]
        ts.sort(key=lambda t: (not t.get("verified"), t.get("name", "")))
        areas.append({"area": a, "help": AREA_HELP.get(a, ""), "count": len(ts), "verified": sum(1 for t in ts if t.get("verified")),
                      "missing": (a in AREAS and not ts),
                      "tools": [{k: t.get(k) for k in ("id", "name", "purpose", "level", "verified", "games", "starts_game", "kind", "launch", "exists", "perm")}
                                | {"verified_on": (t.get("verification") or {}).get("date", "")} for t in ts]})
    return {"game": tid, "areas": areas, "total": sum(a["count"] for a in areas), "scanned": d["scanned"], "cached": d["cached"],
            "manager": manager_status(hc), "levels": HL.levels_table(), "allowed_max": HL.ALLOWED_MAX}


def tool_info(tool_id, c, hc, root_list=None):
    for t in discover(c, hc, False, root_list)["tools"]:
        if t["id"] == tool_id:
            cmd = t.get("run") or ""
            return {k: t.get(k) for k in ("id", "name", "area", "purpose", "run", "inputs", "outputs", "games", "starts_game", "kind",
                                          "level", "verified", "verification", "usage", "abs", "exists", "launch", "notes", "source", "perm")} | {
                "how_to_start": ("Open from the hub (GUI tool): " + LAUNCHABLE[t["name"]]) if t.get("launch") else
                ("Not started from the hub" + (" (it starts a game)" if t.get("starts_game") else "") + ". Run it yourself: " + cmd)}
    raise KeyError("unknown tool " + tool_id)


def open_folder(tool_id, c, hc, popen=subprocess.Popen, root_list=None):
    t = tool_info(tool_id, c, hc, root_list)
    if not t["exists"]:
        raise RuntimeError("the tool file is not there any more: " + t["abs"])
    popen(["explorer.exe", "/select,", t["abs"]])
    return {"ok": True, "opened": t["abs"]}


def launch(tool_id, c, hc, popen=subprocess.Popen, root_list=None):
    """GUI / monitor tools from LAUNCHABLE only. Refuses anything that starts a game."""
    t = tool_info(tool_id, c, hc, root_list)
    if not t["perm"]["ok"]:                           # Level above the allowed one -> refused, nothing is started
        raise HL.LevelRefused("%s: %s" % (t["name"], t["perm"]["reason"]))
    if not t["launch"] or t["starts_game"]:
        raise RuntimeError("this tool is not launched from the hub: " + t["how_to_start"])
    if not t["exists"]:
        raise RuntimeError("the tool file is not there any more: " + t["abs"])
    popen(["cmd.exe", "/c", "start", "", t["abs"]], cwd=os.path.dirname(t["abs"]))
    return {"ok": True, "launched": t["abs"]}
