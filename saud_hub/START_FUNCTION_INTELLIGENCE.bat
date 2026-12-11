@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Function Intelligence: verified-green counter and per-function evidence (read-only)
cd /d "%~dp0"
set GAME=%1
if "%GAME%"=="" set GAME=BLUS30471
python saud_function_intelligence.py ui --game %GAME%
