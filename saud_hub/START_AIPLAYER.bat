@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub AI PLAYER + BUG HUNTER: a local AI (Ollama) plays SW3Z on the side build and writes a bug report.
rem Needs GAME_LOCK.txt free. Max 300 s. Options: --mode lockstep  --seconds 200  --brain qwen3:14b  --eyes qwen3.5:4b
cd /d "%~dp0"
python hub_aiplayer.py run %*
echo.
echo Report: aiplayer_sessions\^<newest^>\bugs_*.md
pause
