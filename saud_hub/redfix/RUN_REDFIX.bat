@echo off
rem First Connection Game - red function fixer. Edits a SIDE COPY only (never the original sources).
cd /d "%~dp0"
python fcg_redfix.py %*
echo.
pause
