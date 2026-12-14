@echo off

call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 90

set "PATH=<HOME>\Documents\Codex\2026-10-28\task\llvm_portable\unpacked\clang+llvm-23.1.4-x86_64-pc-windows-msvc\bin;<HOME>\Documents\Codex\2026-11-01\aldad-1-2-3-timeout-4-3\outputs\PS3AIWorkbench\tools\native\cmake\bin;<HOME>\Documents\Codex\2026-11-01\aldad-1-2-3-timeout-4-3\outputs\PS3AIWorkbench\tools\native\ninja;<HOME>\AppData\Local\Programs\Python\Python312;%PATH%"

cmake -S "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\project" -B "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\build_inf1" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl -DPS3RECOMP_DIR="<HOME>\Documents\Codex\ps3recomp-v020-test\ps3recomp" -DRECOMP_DIR="<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\project\recompiled" -DPython3_EXECUTABLE="<HOME>\AppData\Local\Programs\Python\Python312\python.exe"  || exit /b 91

cmake --build "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\build_inf1" -j 2 || exit /b 92



