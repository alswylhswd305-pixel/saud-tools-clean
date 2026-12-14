@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 90
set "RC=<HOME>\SAUD_Strategic_Trial\release_candidate"
echo START %TIME%
"<HOME>\Documents\Codex\2026-10-28\task\llvm_portable\unpacked\clang+llvm-23.1.4-x86_64-pc-windows-msvc\bin\lld-link.exe" /nologo @%RC%\tools\link_rc.rsp /out:%RC%\SAUD_PS3_BCES00301_rc1.exe /version:0.0 /machine:x64 /INCREMENTAL:NO /subsystem:console /MAP:%RC%\SAUD_PS3_BCES00301_rc1.map /order:@<HOME>/Documents/Codex/ps3recomp-v020-test/SAUD_Universal_Recomp/BCES00301/inf2/wws1/project/saud_link_order.txt
echo EXIT %ERRORLEVEL% %TIME%
