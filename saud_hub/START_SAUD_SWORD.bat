@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Sword (unified window): SAUD Hub + Zword + 3D orbit + converter link + Run All + Live + Live Game + Sanad.
rem The single launcher: replaces START_FCG.bat, START_HUB.bat and START_HUB_ZWORD.bat (they now call this file).
rem Options are passed through, e.g.:  START_SAUD_SWORD.bat --game BLJM60313   (same as START_UNIFIED.bat)
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "SAUD Sword" pythonw "%~dp0fcg_app.pyw" %* & goto :eof)
where pyw >nul 2>nul && (start "SAUD Sword" pyw -3 "%~dp0fcg_app.pyw" %* & goto :eof)
echo Python 3.10 or newer is needed: https://www.python.org/downloads/
pause
