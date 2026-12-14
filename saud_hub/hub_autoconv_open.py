# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_autoconv_open.py -- open the SAUD PS3 AutoConverter window with the game already filled in (hub gap 4).

  pythonw hub_autoconv_open.py AUTOCONVERTER_DIR [GAME_PATH]

The AutoConverter itself (SAUD_Universal_Recomp\\saud\\autoconv_gui.py) is NOT changed: this file builds the same
window (autoconv_gui.App) and calls the window's own "game picked" step (App._set_source) with GAME_PATH, exactly
what its "Game folder..." button does after the folder dialog. Nothing is converted until Convert is pressed there.
If GAME_PATH is missing or does not exist, the window opens empty (as before) and says why in its status line.
The work folder is left at the AutoConverter's default on purpose (a game's own folder is never used as work folder).
"""
import os
import sys


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 2
    ac_dir, game = argv[0], (argv[1] if len(argv) > 1 else "")
    os.chdir(ac_dir)
    sys.path.insert(0, ac_dir)
    import tkinter as tk
    from saud import autoconv_gui as G           # the original module, used read-only
    root = tk.Tk()
    app = G.App(root)
    # [settings_clean 2026-12-14] user setting "game folder": pre-fill the window's Work folder field (window only)
    work = os.environ.get("SAUD_HUB_GAME_FOLDER", "").strip()
    if work and os.path.isdir(work) and hasattr(app, "work"):
        app.work.set(os.path.normpath(work))
    if game and os.path.exists(game) and hasattr(app, "_set_source"):
        root.after(200, lambda: app._set_source(game))
    elif game:
        why = "not found: " + game if not os.path.exists(game) else "this AutoConverter version has no _set_source"
        root.after(200, lambda: app.status.config(text="SAUD Hub: game not filled in (%s). Pick it with Game folder..." % why))
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
