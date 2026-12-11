@echo off
rem usage: run.bat <name> <queryfile> <maxturns>
if not defined HERMES_HOME set "HERMES_HOME=%USERPROFILE%\MudeerAgent\tester-hermes-20261118-1047\home\profiles\agent"
if not defined HERMES_EXE set "HERMES_EXE=%USERPROFILE%\MudeerAgent\tester-hermes-20261118-1047\src\.hermes\bin\hermes.exe"
set PYTHONIOENCODING=utf-8
if not defined HERMES_WRITE_SAFE_ROOT set "HERMES_WRITE_SAFE_ROOT=%~dp0.."
cd /d "%~dp0"
echo %TIME% > %1.start.txt
"%HERMES_EXE%" chat --query-file %2 --oneshot --format stream-json --max-turns %3 > %1.jsonl 2> %1.err.txt
echo %ERRORLEVEL% > %1.exit.txt
echo %TIME% > %1.end.txt
