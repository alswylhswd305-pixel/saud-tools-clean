
# rc_orchestrate.ps1 -- build (wait compile, link), then launch + 600 s monitor. Own code 2026-12-13. Deletes nothing.
$ErrorActionPreference = 'Continue'
$rc = '<HOME>\SAUD_Strategic_Trial\release_candidate'
$st = "$rc\rc_status.txt"
function S($m) { Add-Content $st ("{0} {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }
S "orchestrator start"
$sum = [ordered]@{ generated_local = ''; build = [ordered]@{}; run = [ordered]@{} }
# 1. wait for compiles
$deadline = (Get-Date).AddMinutes(40)
while ((Get-Date) -lt $deadline) {
  $done = 0
  foreach ($n in '000','002') { if ((Get-Content "$rc\obj\compile_$n.log" -Raw -EA 0) -match 'EXIT (\d+)') { $done++ } }
  if ($done -eq 2) { break }
  Start-Sleep 10
}
$ok = $true
foreach ($n in '000','002') {
  $l = Get-Content "$rc\obj\compile_$n.log" -Raw -EA 0
  $m = [regex]::Match($l, 'EXIT (\d+)\s+(\S+)')
  $sum.build["compile_$n"] = if ($m.Success) { "exit $($m.Groups[1].Value) at $($m.Groups[2].Value)" } else { 'timeout' }
  if (-not $m.Success -or $m.Groups[1].Value -ne '0' -or -not (Test-Path "$rc\obj\ppu_recomp_$n.cpp.obj")) { $ok = $false; S "compile $n FAILED: $l" }
}
$exe = "$rc\SAUD_PS3_BCES00301_rc1.exe"
if ($ok) {
  S "compiles ok, linking"
  & cmd.exe /c "$rc\tools\run_link.bat"
  $ll = Get-Content "$rc\obj\link.log" -Raw -EA 0
  $sum.build.link_log_tail = ($ll -split "\r?\n" | Select -Last 6) -join ' | '
  if (-not ($ll -match 'EXIT 0') -or -not (Test-Path $exe)) { $ok = $false; S "link FAILED: $ll" }
}
$sum.build.fallback_used = $false
if (-not $ok) {
  S "BUILD FAILED -> fallback: copy of unchanged g18471 exe"
  Copy-Item '<HOME>\SAUD_Strategic_Trial\ratchet_build_20261211\SAUD_PS3_BCES00301_g18471.exe' $exe
  $sum.build.fallback_used = $true
}
$sum.build.exe = $exe
$sum.build.exe_bytes = (Get-Item $exe).Length
$sum.build.exe_sha256 = (Get-FileHash $exe -Algorithm SHA256).Hash
$sum.build.exe_time = (Get-Item $exe).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
S "exe ready sha256 $($sum.build.exe_sha256)"
# 2. stop old g18471 (allowed by Saud 07:51 once new exe is built)
$old = Get-Process -Name 'SAUD_PS3_BCES00301_g18471*' -EA 0
$sum.run.stopped_old = @($old | % { "$($_.Id) $($_.Path)" })
$old | % { Stop-Process -Id $_.Id -Force }
Start-Sleep 3
# 3. launch + monitor
function Launch() { Start-Process -FilePath "$rc\PLAY_release_candidate.bat" -WorkingDirectory $rc -WindowStyle Minimized; Start-Sleep 8; return (Get-Process -Name 'SAUD_PS3_BCES00301_rc1' -EA 0 | Select -First 1) }
$p = Launch
$sum.run.launch_time = (Get-Date -Format 'HH:mm:ss')
$sum.run.restarts = 0; $sum.run.crashes = @()
$csv = "$rc\rc_telemetry.csv"
'"t","sec","alive","responding","ws_mb","priv_mb","title_fps","gpu_pct","vram_mib","title"' | Set-Content $csv
$t0 = Get-Date
while (((Get-Date) - $t0).TotalSeconds -lt 600) {
  $sec = [int]((Get-Date) - $t0).TotalSeconds
  $q = if ($p) { Get-Process -Id $p.Id -EA 0 } else { $null }
  if (-not $q) {
    $info = "dead at sec $sec"; S $info
    $sum.run.crashes += $info
    if ($sum.run.restarts -lt 1) { $sum.run.restarts++; $p = Launch; continue } else { break }
  }
  $title = $q.MainWindowTitle
  $fps = ''; $mm = [regex]::Match($title, 'FPS: ([0-9.]+)'); if ($mm.Success) { $fps = $mm.Groups[1].Value }
  $g = (& nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader,nounits 2>$null) -split ','
  ('"{0}","{1}","True","{2}","{3}","{4}","{5}","{6}","{7}","{8}"' -f (Get-Date -Format 'HH:mm:ss'), $sec, $q.Responding, [math]::Round($q.WorkingSet64/1MB,1), [math]::Round($q.PrivateMemorySize64/1MB,1), $fps, ($g[0]).Trim(), ($g[1]).Trim(), ($title -replace '"','')) | Add-Content $csv
  Start-Sleep 2
}
$sum.run.monitor_seconds = [int]((Get-Date) - $t0).TotalSeconds
$rows = Import-Csv $csv
$f = $rows | ? { $_.title_fps -ne '' } | % { [double]$_.title_fps }
$after30 = $rows | ? { [int]$_.sec -ge 30 -and $_.title_fps -ne '' } | % { [double]$_.title_fps }
function St($a) { if (-not $a) { return $null }; $m = $a | Measure -Average -Minimum -Maximum; [ordered]@{ n = $m.Count; avg = [math]::Round($m.Average,2); min = $m.Minimum; max = $m.Maximum } }
$sum.run.title_fps_all = St $f
$sum.run.title_fps_after_30s = St $after30
$sum.run.ws_mb = St ($rows | % { [double]$_.ws_mb })
$sum.run.priv_mb = St ($rows | % { [double]$_.priv_mb })
$sum.run.gpu_pct = St ($rows | ? { $_.gpu_pct -ne '' } | % { [double]$_.gpu_pct })
$sum.run.vram_mib = St ($rows | ? { $_.vram_mib -ne '' } | % { [double]$_.vram_mib })
$sum.run.not_responding_samples = @($rows | ? { $_.responding -ne 'True' }).Count
$sum.run.samples = @($rows).Count
$alive = Get-Process -Name 'SAUD_PS3_BCES00301_rc1' -EA 0
$sum.run.alive_at_end = [bool]$alive
$sum.run.pid_at_end = if ($alive) { $alive[0].Id } else { $null }
$sum.run.last_title = if ($alive) { $alive[0].MainWindowTitle } else { '' }
$se = "$rc\rc_stderr.txt"; $so = "$rc\rc_stdout.txt"
$sum.run.log_pace = @(Select-String -Path $so,$se -Pattern 'FPS_CAP=|D3D12_VSYNC=0|render scale|hidpi|3840' -EA 0 | Select -First 8 | % { $_.Line.Substring(0,[math]::Min(180,$_.Line.Length)) })
$sum.run.log_shader_compile_lines = @(Select-String -Path $so,$se -Pattern 'compil' -EA 0).Count
$sum.run.log_shader_samples = @(Select-String -Path $so,$se -Pattern 'compil' -EA 0 | Select -Last 5 | % { $_.Line.Substring(0,[math]::Min(180,$_.Line.Length)) })
$sum.run.log_error_lines = @(Select-String -Path $so,$se -Pattern 'error|exception|crash|fatal|unhandled' -EA 0).Count
$sum.run.log_error_samples = @(Select-String -Path $so,$se -Pattern 'error|exception|crash|fatal|unhandled' -EA 0 | Select -First 6 | % { $_.Line.Substring(0,[math]::Min(180,$_.Line.Length)) })
$sum.run.audio_lines = @(Select-String -Path $so,$se -Pattern 'cellAudio|audio' -EA 0 | Select -First 4 | % { $_.Line.Substring(0,[math]::Min(160,$_.Line.Length)) })
$sum.generated_local = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
$sum | ConvertTo-Json -Depth 6 | Set-Content "$rc\rc_summary.json" -Encoding UTF8
S "DONE summary written"
