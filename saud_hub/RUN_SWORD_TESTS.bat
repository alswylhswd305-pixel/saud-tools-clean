@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Sword tests (temp folders only; no game, no Hermes, no real GAME_LOCK)
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
python -W ignore -m unittest test_hub_unified test_hub_zword -v
pause
