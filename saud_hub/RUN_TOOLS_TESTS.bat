@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem Tests of SAUD Hub Tools: permission levels, manifest auto-discovery, refusals, diagnosis chain, fix memory (temp folders only).
cd /d "%~dp0"
python -W ignore test_hubtools.py
pause
