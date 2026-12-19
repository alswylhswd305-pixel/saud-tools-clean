# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""salem_levels.py -- permission gate for the salem_side tools, matching Saud's directive of 2026-12-09:
Level 1 Discovery and Level 2 Understanding/Diagnosis allowed; Level 3 Isolated Experiment and Level 4 Verification need
Saud's approval first; Level 5 Self-Repair locked.

It reuses the hub's own hub_levels.py (levels, floors, overrides; not edited) and only adds a CAP: whatever hub_levels.py
allows, these tools stop at Level 2 unless SAUD_APPROVAL below holds Saud's own words + date for that level.
The switch is code on purpose (no env variable / config file can open it) and defaults to OFF. Level 5 never opens here.
One exception to the hub floor "a tool that starts a game is never below 3": starts_game == "normal_play" (the unchanged
latest build with its own play launcher switches, watched read-only) is Level 2, because Saud asked the hub to run
Ratchet "as a normal game"; any extra switch makes it Level 3.
"""
import os, sys

sys.path.insert(1, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hub_levels as _HL  # noqa: E402

SAUD_APPROVAL = {3: "", 4: ""}          # e.g. {3: "Saud 2026-12-09 10:00: 'Open Level 3'"} -- empty = OFF
LevelRefused = _HL.LevelRefused
LEVELS = _HL.LEVELS


def allowed_max():
    m = 2
    if SAUD_APPROVAL.get(3):
        m = 3
        if SAUD_APPROVAL.get(4):
            m = 4
    return min(m, 4)


def approval_state():
    return {str(k): (v or "OFF") for k, v in SAUD_APPROVAL.items()} | {"5": "LOCKED"}


def state_of(n):
    if n <= 2:
        return "allowed"
    if n == 5:
        return "locked"
    return "allowed" if n <= allowed_max() else "approval"


WORD = {"allowed": "ALLOWED", "approval": "NEEDS SAUD'S APPROVAL (switch off)", "locked": "LOCKED (needs Saud's explicit approval)"}


def levels_table():
    return [{"level": n, "name": v["name"], "text": v["text"], "state": state_of(n), "word": WORD[state_of(n)],
             "allowed": n <= allowed_max(), "hub_levels_state": v["state"]} for n, v in sorted(LEVELS.items())]


def level_of(man):
    if man.get("starts_game") == "normal_play":
        m = dict(man); m.pop("starts_game")
        lv = _HL.level_of(m)
        lv["why"] += " (normal play of the unchanged build: Level 2 by Saud's directive 2026-12-09)"
        return lv
    return _HL.level_of(man)


def check(man):
    lv = level_of(man)
    n = lv["level"]
    st = state_of(n)
    # salem_side has its own gate: Levels 1-2, plus Level 3/4 only while SAUD_APPROVAL holds Saud's approval (allowed_max()).
    # Level 5 is never opened here (allowed_max() <= 4).
    ok = n <= allowed_max()
    reason = (f"Level {n} ({LEVELS[n]['name']}) is allowed" if ok else
              f"REFUSED: Level {n} ({LEVELS[n]['name']}) is {WORD[st]}. Runs Levels 1-{allowed_max()} only.")
    return {"ok": ok, "level": n, "state": st, "name": LEVELS[n]["name"], "by": lv["by"], "why": lv["why"], "reason": reason}


def require(man):
    r = check(man)
    if not r["ok"]:
        raise LevelRefused(f"{man.get('name', '?')}: {r['reason']}")
    return r
