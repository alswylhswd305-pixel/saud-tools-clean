# test_annotate_shot.ps1 -- small test for annotate_shot.ps1: no game needed.
#   powershell -NoProfile -ExecutionPolicy Bypass -File test_annotate_shot.ps1     -> prints "ALL OK", exit code 0
# Makes a 320x200 test image in a new temp folder, annotates it with two boxes (English + Arabic labels; the second
# one with "label": "below"), and checks:
# the output exists, is 56 px taller than the input (caption bar), has a red pixel on the box edge, the input file is
# byte-identical afterwards, and the annotations file has the entry. Nothing is deleted (the temp folder is left).
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$d = Join-Path ([System.IO.Path]::GetTempPath()) ("annotate_test_" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $d | Out-Null
$in = Join-Path $d 'in.png'; $out = Join-Path $d 'out.png'; $af = Join-Path $d 'annotations.json'; $spec = Join-Path $d 'spec.json'
$b = New-Object System.Drawing.Bitmap 320, 200
$g = [System.Drawing.Graphics]::FromImage($b); $g.Clear([System.Drawing.Color]::FromArgb(0, 0, 80)); $g.Dispose()
$b.Save($in, [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
$h0 = (Get-FileHash -LiteralPath $in -Algorithm SHA256).Hash
$obj = [ordered]@{ in = $in; out = $out; annotations_file = $af; caption_en = 'test caption'; caption_ar = ([string][char]0x062A + [char]0x062C + [char]0x0631 + [char]0x0628 + [char]0x0629)
    boxes = @([ordered]@{ x = 100; y = 80; w = 120; h = 60; en = 'box'; ar = ([string][char]0x0645 + [char]0x0631 + [char]0x0628 + [char]0x0639) },
              [ordered]@{ x = 10; y = 120; w = 60; h = 30; en = 'b2'; ar = ([string][char]0x0645 + [char]0x0631); label = 'below' }) }
[System.IO.File]::WriteAllText($spec, ($obj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here 'annotate_shot.ps1') -Spec $spec | Out-Null
if (-not (Test-Path -LiteralPath $out)) { throw 'output image missing' }
$o = New-Object System.Drawing.Bitmap $out
if ($o.Width -ne 320 -or $o.Height -ne 256) { throw "unexpected size $($o.Width)x$($o.Height)" }
$px = $o.GetPixel(160, 80); $under = $o.GetPixel(11, 153); $over = $o.GetPixel(11, 105); $o.Dispose()
if (-not ($px.R -gt 200 -and $px.G -lt 60 -and $px.B -lt 60)) { throw "box edge pixel is not red: $px" }
Write-Output 'OK output image: 320x256, red box edge at (160,80)'
# second box has "label": "below": label background (dark red) under the box (y 150+), nothing drawn above it
if (-not ($under.R -gt 90 -and $under.B -lt 60)) { throw "label of the 'below' box is not under the box: $under" }
if (-not ($over.R -lt 30 -and $over.B -gt 60)) { throw "something was drawn above the 'below' box: $over" }
Write-Output "OK label = 'below' puts the label under the box"
if ((Get-FileHash -LiteralPath $in -Algorithm SHA256).Hash -ne $h0) { throw 'input image was modified' }
Write-Output 'OK input image untouched'
$a = Get-Content -Raw -Encoding UTF8 -LiteralPath $af | ConvertFrom-Json
if ($a.'out.png'.boxes[0].en -ne 'box') { throw 'annotations file entry missing' }
Write-Output 'OK annotations file has the entry'
# long captions (2026-12-08): the caption bar grows so every wrapped line is inside the picture, and text is drawn there
$ar1 = ([string][char]0x062A + [char]0x062C + [char]0x0631 + [char]0x0628 + [char]0x0629 + ' ')
$obj2 = [ordered]@{ in = $in; out = (Join-Path $d 'out_long.png'); caption_en = ('long caption words ' * 12).Trim(); caption_ar = ($ar1 * 25).Trim()
    boxes = @([ordered]@{ x = 100; y = 80; w = 120; h = 60; en = 'box'; ar = 'x' }) }
$spec2 = Join-Path $d 'spec_long.json'
[System.IO.File]::WriteAllText($spec2, ($obj2 | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here 'annotate_shot.ps1') -Spec $spec2 | Out-Null
$o2 = New-Object System.Drawing.Bitmap $obj2.out
$h2 = $o2.Height; $white2 = 0
for ($y = 256; $y -lt $h2; $y++) { for ($x = 0; $x -lt 320; $x += 2) { $p = $o2.GetPixel($x, $y); if ($p.R -gt 200 -and $p.G -gt 200 -and $p.B -gt 200) { $white2++ } } }
$o2.Dispose()
if ($h2 -le 256) { throw "long captions did not grow the caption bar: height $h2" }
if ($white2 -lt 20) { throw "no caption text drawn in the extra caption rows (white pixels $white2)" }
Write-Output "OK long captions: bar grew to $($h2 - 200) px, text drawn in the extra rows ($white2 white pixels)"
Write-Output "ALL OK (test files left in $d - nothing deleted)"
