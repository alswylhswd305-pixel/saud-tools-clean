@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem Part Switch tests (invented pictures, fake harness, no game).
cd /d "%~dp0"
where python >nul 2>nul && (python test_partswitch.py & pause & goto :eof)
py -3 test_partswitch.py
pause
