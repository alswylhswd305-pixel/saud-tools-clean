@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Sword (unified side copy): SAUD Hub + Zword + 3D orbit + converter link + Run All + Live + Live Game + Sanad (Hermes) status.
rem Opens its own window (browser profile SaudHubUnified, sign-in/sync off). Writes only inside this folder's hub_cache
rem (and GAME_LOCK.txt only when you press Play and it is free). Does not touch the original SAUD Hub.
cd /d "%~dp0"
start "SAUD Sword" pythonw "%~dp0fcg_app.pyw" --game BLJM60313
