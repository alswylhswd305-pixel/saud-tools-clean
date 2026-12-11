@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub Pre-flight board: switches + checks BEFORE playing (1 offline checks, 2 silent boot, 3 Play).
rem Close the window and this console to stop it.
cd /d "%~dp0"
python hub_preflight.py %*
