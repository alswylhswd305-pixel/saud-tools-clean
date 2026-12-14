@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Sword UNIFIED build (side copy SAUD_Sword_Unified_20261211). Opens with the local key automatically.
rem Usage: START_FCG.bat [TITLE_ID or game key]   e.g. START_FCG.bat BLUS30471   (default BCES00301)
rem Every game resolves its verified funcmap: hub_cache\<key>\ first, else the best hub_cache\<TITLE_ID>*\ map.
cd /d "%~dp0"
set "G=%~1"
if "%G%"=="" set "G=BCES00301"
where pythonw >nul 2>nul && (start "SAUD Sword" pythonw "%~dp0fcg_app.pyw" --game %G% & goto :eof)
where pyw >nul 2>nul && (start "SAUD Sword" pyw -3 "%~dp0fcg_app.pyw" --game %G% & goto :eof)
echo Python 3.10 or newer is needed.
pause
