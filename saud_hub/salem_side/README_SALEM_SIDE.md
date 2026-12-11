# salem_side (Salem, 2026-12-09)

New files only. No existing SAUD Hub source was edited here (Saud's Google Antigravity agent works in the hub at the same time).

- `SAUD_HUB_DIRECTIVE.md` -- Saud's directive (verbatim) + the context files to read first.
- `hub_gamewatch.py` -- Play & Watch: pre-launch board (`plan`, read-only) and `run` (start the newest build like a normal game, watch log/crash/hang/FPS/CPU/memory/screenshots, close it cleanly). Not run yet.
- `salem_levels.py` -- gate: Levels 1-2 allowed; 3 and 4 need Saud's approval switch (SAUD_APPROVAL, default OFF); 5 locked.
- `gamewatch_profiles\BCES00301.json` -- Ratchet profile (newest exe + switches read from cl1\PLAY_CL1K.bat).
- `hub_gamewatch.saud_tool.json` -- inputs/outputs manifest.
- `test_hub_gamewatch.py` -- tests (temp folders, no game).
Own code, AGPL-3.0-or-later OR LicenseRef-SAUD-Commercial. No third-party code.
