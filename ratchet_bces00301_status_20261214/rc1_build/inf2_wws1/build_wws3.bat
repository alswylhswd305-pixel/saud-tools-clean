@echo off
rem [salem 2026-12-07 wws3] incremental SIDE build in inf2\wws1\bld after the jobmods_register.c loaded-size fix (backup .bak_20261207_pre_salem_wws3)
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 90
set "PATH=<HOME>\Documents\Codex\2026-10-28\task\llvm_portable\unpacked\clang+llvm-23.1.4-x86_64-pc-windows-msvc\bin;<HOME>\Documents\Codex\2026-11-01\aldad-1-2-3-timeout-4-3\outputs\PS3AIWorkbench\tools\native\cmake\bin;<HOME>\Documents\Codex\2026-11-01\aldad-1-2-3-timeout-4-3\outputs\PS3AIWorkbench\tools\native\ninja;<HOME>\AppData\Local\Programs\Python\Python312;%PATH%"
cmake --build "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\inf2\wws1\bld" -j 20 || exit /b 92
echo BUILD_OK
