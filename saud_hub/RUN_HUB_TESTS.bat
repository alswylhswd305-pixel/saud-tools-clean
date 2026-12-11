@echo off
REM SPDX-License-Identifier: AGPL-3.0-or-later
REM See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
rem SAUD Hub tests (invented data in a temp folder) + the First Connection Game and Part Switch tests of this copy.
cd /d "%~dp0"
python -m unittest test_hub test_gamescanner test_fcg test_partswitch test_waterboundary test_hub_audit test_hub_learned test_hub_live -v
rem Whole-suite audit (runs every safe self-test of all SAUD tools twice, about 1 minute): python hub_audit.py --run
pause
