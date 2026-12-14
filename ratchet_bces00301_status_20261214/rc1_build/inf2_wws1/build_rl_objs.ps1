# [salem 2026-12-07 wws1] Rebuild the SAUD runtime-layer objects into a SIDE folder (inf2\wws1\rl_objs).
# Why: every .obj under ps3recomp-v020-test is gone since 2026-12-06 ~09:55 (runtime_layer\*.obj, sfauto\fix*\build\*.obj,
# build_inf1 objects + CMakeFiles), so the BCES00301 exe cannot be relinked. Each object is compiled from the source and
# with the same rule/flags/includes its original build script used (port\bld\build.ninja rules), as listed in
# runtime_layer\MANIFEST.json. Writes ONLY into rl_objs. Nothing shared is modified or deleted.
$ErrorActionPreference='Stop'
$t='<HOME>\Documents\Codex\ps3recomp-v020-test'; $S="$t\sfauto"; $RL="$t\SAUD_Universal_Recomp\runtime_layer"
$OUT='<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\inf2\wws1\rl_objs'
New-Item -ItemType Directory -Force $OUT | Out-Null
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && set' | % { if($_ -match '^([^=]+)=(.*)$'){ Set-Item "env:$($matches[1])" $matches[2] } }
$cl='<HOME>\Documents\Codex\2026-10-28\task\llvm_portable\unpacked\clang+llvm-23.1.4-x86_64-pc-windows-msvc\bin\clang-cl.exe'
$n2=[IO.File]::ReadAllLines("$t\port\bld\build.ninja")
function Get-RuleV($pat){ $ix=-1; foreach($q in 0..($n2.Count-1)){ if($ix -lt 0 -and $n2[$q] -like $pat){ $ix=$q } }; if($ix -lt 0){ throw "no rule $pat" }; $blk=$n2[($ix+1)..($ix+8)]
  $f=((@($blk | ? { $_ -match '^\s+FLAGS = ' }) -replace '^\s+FLAGS = ','') -join ' ').Split(' ') | ? { $_ }
  $i=((@($blk | ? { $_ -match '^\s+INCLUDES = ' }) -replace '^\s+INCLUDES = ','') -join ' ').Split(' ') | ? { $_ }
  $d=((@($blk | ? { $_ -match '^\s+DEFINES = ' }) -replace '^\s+DEFINES = ','') -join ' ').Split(' ') | ? { $_ }
  return ,@($f,$i,$d) }
$R='build ps3recomp_sdk\CMakeFiles\ps3recomp_runtime.dir\'
function Invoke-Cc($obj,$lang,$rule,$useD,$pre,$post,$src){ $v=Get-RuleV $rule; $defs=@(); if($useD){ $defs=$v[2] }
  $o="$OUT\$obj"; $ErrorActionPreference='Continue'; $r=& $cl /nologo $lang $v[0] $defs $pre $v[1] $post -w "/Fo$o" -c -- $src 2>&1; $rc=$LASTEXITCODE; $ErrorActionPreference='Stop'
  $r | % { "$_" } | ? { $_ -match 'error' } | select -First 10
  if($rc -or -not (Test-Path $o)){ "FAILED $obj (exit $rc)"; return }
  "OK $obj $((Get-FileHash $o -A SHA256).Hash.ToLower().Substring(0,16))" }
$only=$args
$jobs=@(
 @('ppu_sysprx.obj','-TP','build CMakeFiles\MyGameRecomp.dir\*\ppu_sysprx.cpp.obj:*',$false,@("-I$S\fixG2_lwcond2\src"),@(),"$S\fixG2_lwcond2\src\ppu_sysprx.cpp"),
 @('saud_spu_channels.obj','-TC',"${R}runtime\spu\spu_channels.c.obj:*",$true,@("-I$S\fixN19_spuentry\src","-I$S\fixN1_native\src","-I$S\fix1797\src","-I$t\ps3recomp\runtime\spu"),@(),"$RL\src\saud_spu_channels.c"),
 @('cellSpurs.obj','-TC',"${R}libs\spurs\cellSpurs.c.obj:*",$false,@("-I$S\fix1797\src"),@(),"$S\fix1797\src\cellSpurs.c"),
 @('spu_workload.obj','-TC',"${R}runtime\spu\spu_workload.c.obj:*",$false,@("-I$S\fix1797\src"),@(),"$S\fix1797\src\spu_workload.c"),
 @('cellGcmSys.obj','-TC',"${R}libs\video\cellGcmSys.c.obj:*",$false,@("-I$S\fixN13_flipcatch\src"),@(),"$S\fixN13_flipcatch\src\cellGcmSys.c"),
 @('saud_cellAudio.obj','-TC',"${R}libs\audio\cellAudio.c.obj:*",$false,@(),@(),"$RL\src\saud_cellAudio.c"),
 @('cellAtrac.obj','-TC',"${R}libs\codec\cellAtrac.c.obj:*",$false,@("-I$S\fixG1_voicedefault\src"),@(),"$S\fixG1_voicedefault\src\cellAtrac.c"),
 @('rsx_commands.obj','-TC',"${R}libs\video\rsx_commands.c.obj:*",$true,@("-I$S\fix1806\src"),@(),"$RL\src\saud_rsx_commands.c"),
 @('rsx_vp_decompiler.obj','-TC',"${R}libs\video\rsx_vp_decompiler.c.obj:*",$false,@("-I$S\fix1799_combo\src"),@(),"$S\fix1799_combo\src\rsx_vp_decompiler.c"),
 @('saud_rsx_d3d12_backend.obj','-TC',"${R}libs\video\rsx_d3d12_backend.c.obj:*",$true,@("-I$S\fixN60_async_pso\src"),@(),"$RL\src\saud_rsx_d3d12_backend.c"),
 @('sf_pso_library.obj','-TC',"${R}libs\video\rsx_d3d12_backend.c.obj:*",$true,@("-I$S\fixN60_async_pso\src"),@(),"$S\fixN60_async_pso\src\sf_pso_library.c"),
 @('cellPad.obj','-TC',"${R}libs\input\cellPad.c.obj:*",$true,@(),@("-I$t\ps3recomp\libs\input","-I$S\third_party\SDL3-3.4.20\SDL3-3.4.20\include"),"$S\fixN21_sdl3pad\src\cellPad.c"),
 @('saud_lv2_register.obj','-TC',"${R}runtime\syscalls\lv2_register.c.obj:*",$false,@("-I$t\ps3recomp\runtime\syscalls"),@(),"$RL\src\saud_lv2_register.c")
)
foreach($j in $jobs){ if($only.Count -and ($only -notcontains $j[0])){ continue }; Invoke-Cc $j[0] $j[1] $j[2] $j[3] $j[4] $j[5] $j[6] }
'EXIT_DONE'



