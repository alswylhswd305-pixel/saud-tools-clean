@echo off
setlocal
rem =====================================================================
rem  SIDE release_candidate (rc1) - Ratchet & Clank QfB BCES00301 - 2026-12-13
rem  Exe = side link of g18471 objects with 2 recompiled side copies (ppu_recomp_000/002)
rem  that add a runtime water switch. SAUD_NO_WATER bits (0 = identical to g18471):
rem    1 = 0x1B5100 platform_set_water   2 = 0x1C4188 hero_force_underwater_fx
rem    4 = 0x4B0AA0 WaterUpdate          8 = 0x4EE1D8 igCaustics
rem  4K: SF_HIDPI=1 + SF_RENDER_SCALE=3 (1280x720 x3 = 3840x2160). VSync off: D3D12_VSYNC=0.
rem  FPS_CAP=0 = pacing off (saud_rsx_d3d12_backend.c: "FPS_CAP=0 turns it off").
rem  Frame generation off (no SAUD_FG_TARGET) so the counter shows real game frames.
rem  Sound ON (no mute variable). SAUD_SETTINGS_OFF=1 so a saved F10 ini cannot override.
rem =====================================================================
rem Faithful to the original PS3 game (Saud 2026-12-13 07:53): water switch OFF, all water code runs as in g18471.
set "SAUD_NO_WATER=0"
set "RC=<HOME>\SAUD_Strategic_Trial\release_candidate"
set "PS3_VFS_ROOT=<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\game"
set "PS3_SAVEDATA_DIR=%RC%\sandbox\saves"
set "PS3_HDD0_ROOT=%RC%\sandbox\hdd0"
set "PS3_HDD1_ROOT=%RC%\sandbox\hdd1"
set "PS3_GAMEDATA_ROOT=%RC%\sandbox\gamedata"
set "SF_SHADERCACHE_DIR=%RC%\sandbox\cwd\shadercache"
set "PS3_ASYNC_SHADERS=0"
set "PS3_TITLE=SAUD rc1 release_candidate 4K uncapped - BCES00301 (sound)"
set "SF_HIDPI=1"
set "SF_RENDER_SCALE=3"
set "SAUD_DISPLAY_MODE=1"
set "D3D12_VSYNC=0"
set "FPS_CAP=0"
set "SAUD_FPS_HUD=1"
set "SAUD_SETTINGS_OFF=1"
set "SF_ANISO=16"
start "SAUD rc1 console" /MIN /D "%RC%\sandbox\cwd" cmd /c ""%RC%\SAUD_PS3_BCES00301_rc1.exe" "<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\game\PS3_GAME\USRDIR\EBOOT.elf" > "%RC%\rc_stdout.txt" 2> "%RC%\rc_stderr.txt""
