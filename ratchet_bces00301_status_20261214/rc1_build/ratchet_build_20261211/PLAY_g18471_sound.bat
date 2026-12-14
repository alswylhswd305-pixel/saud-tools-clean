@echo off
setlocal
rem Side launch of SAUD_PS3_BCES00301_g18471.exe (sound). Writable dirs go to the side sandbox.
set "PS3_VFS_ROOT=<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\game"
set "PS3_SAVEDATA_DIR=<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\sandbox\saves"
set "PS3_HDD0_ROOT=<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\sandbox\hdd0"
set "PS3_HDD1_ROOT=<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\sandbox\hdd1"
set "PS3_GAMEDATA_ROOT=<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\sandbox\gamedata"
set "PS3_TITLE=SAUD g18471 - BCES00301 (sound)"
set "SAUD_WINDOWED=1"
start "SAUD g18471 console" /MIN /D "<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\sandbox\cwd" cmd /c ""<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\SAUD_PS3_BCES00301_g18471.exe" "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\game\PS3_GAME\USRDIR\EBOOT.elf" > "<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\run_stdout_sound.txt" 2>&1"
