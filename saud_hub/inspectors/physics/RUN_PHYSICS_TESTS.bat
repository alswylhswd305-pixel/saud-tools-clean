@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Physics Inspector tests (no game is started; temp folders only).
cd /d "%~dp0"
python -W ignore test_physics_inspector.py
pause
