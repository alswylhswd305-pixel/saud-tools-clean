@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem First Connection Game on an invented port (747 functions, no game code): writes .\demo and opens it.
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "" pythonw "%~dp0fcg_app.pyw" --demo %* & goto :eof)
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0fcg_app.pyw" --demo %* & goto :eof)
echo Python 3.10 or newer is needed: https://www.python.org/downloads/
pause
