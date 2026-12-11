@echo off
if not defined HERMES_HOME set "HERMES_HOME=%USERPROFILE%\MudeerAgent\tester-hermes-20261118-1047\home\profiles\agent"
if not defined HERMES_EXE set "HERMES_EXE=%USERPROFILE%\MudeerAgent\tester-hermes-20261118-1047\src\.hermes\bin\hermes.exe"
set PYTHONIOENCODING=utf-8
if not defined SAUD_V5_DIR set "SAUD_V5_DIR=%USERPROFILE%\SAUD_Strategic_Trial\v5_hermes"
cd /d "%SAUD_V5_DIR%"
"%HERMES_EXE%" chat --query-file hermes_prompt_try2.txt --oneshot --format stream-json --max-turns 20 > hermes_stream.jsonl 2> hermes_stderr.txt
echo exit %ERRORLEVEL% > hermes_exit.txt
