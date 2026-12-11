@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub: one window for every game (function map, original vs converted, open/drop a file, Part Switch,
rem AutoConverter, screenshot -> functions, history). Close the window to stop it. Problems: hub_app.log next to this file.
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "" pythonw "%~dp0fcg_app.pyw" %* & goto :eof)
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0fcg_app.pyw" %* & goto :eof)
echo Python 3.10 or newer is needed.
pause
