@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem First Connection Game tests (invented data only; writes to a temp folder).
cd /d "%~dp0"
where python >nul 2>nul && (python -m unittest test_fcg -v & pause & goto :eof)
py -3 -m unittest test_fcg -v
pause
