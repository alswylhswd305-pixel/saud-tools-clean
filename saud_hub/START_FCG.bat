@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem First Connection Game: the clickable map of every function in the Strikeforce port (green / yellow / red).
rem Reads port\recompiled\ppu_recomp_*.cpp and sf_explorer's index.db. Close the window to stop it.
rem Settings: copy fcg_config.example.json to fcg_config.json. Problems: see fcg_app.log next to this file.
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "" pythonw "%~dp0fcg_app.pyw" %* & goto :eof)
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0fcg_app.pyw" %* & goto :eof)
echo Python 3.10 or newer is needed: https://www.python.org/downloads/
pause
