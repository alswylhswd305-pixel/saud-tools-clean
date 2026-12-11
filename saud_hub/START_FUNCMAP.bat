@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Function Identity Map window (read only; never starts the game). Close the window and this console to stop it.
cd /d "%~dp0"
python hub_funcmap.py ui %*
