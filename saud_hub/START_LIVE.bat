@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub LIVE board window (reads the files of the running game; starts nothing). Close the window and this console to stop it.
cd /d "%~dp0"
python hub_live.py window %*
