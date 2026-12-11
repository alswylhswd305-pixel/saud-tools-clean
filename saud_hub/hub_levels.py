# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_levels.py -- the 5 permission levels of SAUD Hub (set by Saud, 2026-12-08) and the check that enforces them.

  Level 1  Discovery                 discover / register functions and tools                         ALLOWED
  Level 2  Understanding & Diagnosis read logs, stacks, maps, notes; find what is wrong; write a report ALLOWED
  Level 3  Isolated Experiment       try fixes on a separate copy                                    LATER  (needs Saud's approval)
  Level 4  Verification              compare performance / graphics / audio / stability              LATER  (needs Saud's approval)
  Level 5  Self-Repair               apply confirmed fixes by itself                                  LOCKED (needs Saud's explicit approval)

Every tool manifest (<tool>.saud_tool.json) may declare  "perm_level": 1..5  (+ "perm_reason").  A manifest without it gets an
INFERRED level (shown as "inferred" everywhere) from what the tool is and does.  Two safety floors apply even to a declared level:
a tool that starts a game is never below 3, and a tool whose name/purpose says apply / restore / rollback / install / auto-fix is
never below 5.  The hub refuses to run anything above ALLOWED_MAX (check / require); chained pipelines call require() per tool.

The state of the levels is written here as constants on purpose: there is NO switch, environment variable or config file that
opens level 3-5.  Opening a level is a code change that only Saud's explicit approval justifies.
"""
import re

ALLOWED_MAX = 2            # Levels 1-2 allowed; Levels 3-4 need Saud's approval first; Level 5 locked (2026-12-09).
LEVELS = {
    1: {"name": "Discovery", "state": "allowed", "text": "discover and register functions and tools"},
    2: {"name": "Understanding & Diagnosis", "state": "allowed", "text": "read logs, stacks, maps and notes; find what is wrong; write a report"},
    3: {"name": "Isolated Experiment", "state": "later", "text": "try fixes on a separate copy; needs Saud's approval"},
    4: {"name": "Verification", "state": "later", "text": "compare performance, graphics, audio and stability; needs Saud's approval"},
    5: {"name": "Self-Repair", "state": "locked", "text": "apply confirmed fixes automatically; needs Saud's explicit approval"},
}
STATE_WORD = {"allowed": "ALLOWED", "later": "LATER (disabled)", "locked": "LOCKED (needs Saud's explicit approval)"}
RX_REPAIR = re.compile(r"apply[_ -]?fix|auto[_ -]?(fix|repair|restore|apply)|self[_ -]?repair|restore|rollback|roll_back|install|deploy|overwrite|replace_exe|patch_exe|revert", re.I)
RX_NOT_REPAIR = re.compile(r"\bno[- ]installs?\b|\bnot installed\b|\bnothing installed\b|\brestore\s*/\s*reproducibility\b", re.I)
RX_DISCOVER = re.compile(r"discover|scan|index|inventory|catalog|register|coverage|find_func|lift|list_|enumerate|\bmap\b", re.I)


def _is_repair_text(text):
    return bool(RX_REPAIR.search(RX_NOT_REPAIR.sub(" ", text or "")))


_OV = {}
OVERRIDES_PATH = None


def _overrides():
    """hub_level_overrides.json next to this file: {"tool name": {"level": 3, "reason": "..."}}. Floors only (can raise, never lower)."""
    import json, os
    p = OVERRIDES_PATH or os.path.join(os.path.dirname(os.path.abspath(__file__)), "hub_level_overrides.json")
    try:
        m = (p, os.path.getmtime(p))
    except OSError:
        return {}
    if _OV.get("m") != m:
        try:
            raw = json.load(open(p, encoding="utf-8-sig"))
            _OV["d"] = {k: {"level": int(v["level"]), "reason": str(v.get("reason", ""))} for k, v in raw.items()
                        if isinstance(v, dict) and 1 <= int(v.get("level", 0)) <= 5}
        except Exception:
            _OV["d"] = {}
        _OV["m"] = m
    return _OV.get("d", {})


class LevelRefused(PermissionError):
    pass


def levels_table():
    return [{"level": n, **v, "word": STATE_WORD[v["state"]], "allowed": n <= ALLOWED_MAX} for n, v in sorted(LEVELS.items())]


def infer(man):
    """-> (level, why). Used only when the manifest does not declare perm_level."""
    text = " ".join(str(man.get(k, "")) for k in ("name", "purpose", "path", "run")).lower()
    area = man.get("area", "")
    if _is_repair_text(text):
        return 5, "name/purpose mentions applying, restoring or installing"
    if area == "Recovery":
        return 3, "checkpoint / backup tool: writes copies"
    if man.get("starts_game"):
        return (4, "starts a game for a comparison / test run") if area in ("Auto Test", "Compare", "Performance") else (3, "starts a game or a test copy")
    if area == "Build":
        return 3, "builds a test copy"
    if RX_DISCOVER.search(text) and area in ("Diagnose", "Memory", "Graphics", "Other", "Manager"):
        return 1, "finds / lists / registers things, changes nothing"
    return 2, "reads files and reports"


def level_of(man):
    """-> {"level", "by": "author"|"inferred", "why", "floor_applied": bool}"""
    declared = man.get("perm_level")
    floor, fwhy = 0, ""
    if man.get("starts_game"):
        floor, fwhy = 3, "starts a game"
    text = " ".join(str(man.get(k, "")) for k in ("name", "purpose")).lower()
    if _is_repair_text(text):
        floor, fwhy = 5, "name/purpose says apply / restore / install"
    ov = _overrides().get(str(man.get("name", "")))
    if ov and ov["level"] > floor:                      # hand-set floors: they can only RAISE a level, never lower one
        floor, fwhy = ov["level"], "hub_level_overrides.json: " + ov["reason"]
    if isinstance(declared, int) and 1 <= declared <= 5 and man.get("perm_level_by") != "inferred":
        lv, by, why = declared, "author", str(man.get("perm_reason", "declared in the manifest"))
    else:
        lv, why = infer(man)
        by = "inferred"
    applied = lv < floor
    if applied:
        lv, why = floor, why + f" (raised to level {floor}: {fwhy})"
    return {"level": lv, "by": by, "why": why, "floor_applied": applied}


def check(man):
    """Is this tool allowed to run now? -> {"ok", "level", "state", "name", "by", "reason"}"""
    lv = level_of(man)
    n = lv["level"]
    st = LEVELS[n]["state"]
    ok = n <= ALLOWED_MAX
    reason = f"Level {n} ({LEVELS[n]['name']}) is allowed" if ok else \
        f"REFUSED: this tool is Level {n} ({LEVELS[n]['name']}), which is {STATE_WORD[st]}. The hub runs Levels 1-{ALLOWED_MAX} only."
    return {"ok": ok, "level": n, "state": st, "name": LEVELS[n]["name"], "by": lv["by"], "why": lv["why"], "reason": reason}


def require(man):
    r = check(man)
    if not r["ok"]:
        raise LevelRefused(f"{man.get('name', '?')}: {r['reason']}")
    return r


def attach(hc):
    """Make the check available as hub_core.check_tool_level / require_tool_level / PERMISSION_LEVELS without editing hub_core.py."""
    hc.PERMISSION_LEVELS = levels_table
    hc.check_tool_level = check
    hc.require_tool_level = require
    hc.LevelRefused = LevelRefused
    return hc
