@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
cd /d "%~dp0"
python -m unittest test_hub_preflight -v
python -m unittest test_hub_preflight -v
pause
