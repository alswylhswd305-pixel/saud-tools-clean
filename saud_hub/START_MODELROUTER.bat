@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub MODEL ROUTER. Usage:  START_MODELROUTER.bat "your prompt" [--category code] [--image shot.png]
rem                                START_MODELROUTER.bat bench     (real test of every category)
rem                                START_MODELROUTER.bat plan "prompt"   (shows the choice, loads nothing)
rem Route table (edit it): model_router.json     Log: hub_cache\model_router_log.jsonl
cd /d "%~dp0"
if /I "%~1"=="bench" ( python hub_modelrouter.py bench %2 %3 %4 & goto :end )
if /I "%~1"=="plan" ( python hub_modelrouter.py plan %2 %3 %4 %5 %6 & goto :end )
if /I "%~1"=="models" ( python hub_modelrouter.py models & goto :end )
python hub_modelrouter.py route %*
:end
echo.
pause
