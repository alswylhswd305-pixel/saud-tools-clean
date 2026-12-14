# test_annotate_shot_boxesfrom.ps1 -- test for annotate_shot.ps1's optional "boxes_from" (Salem 2026-12-08). No game needed.
#   powershell -NoProfile -ExecutionPolicy Bypass -File test_annotate_shot_boxesfrom.ps1   -> "ALL OK", exit 0
# Makes a 320x200 image in a new temp folder; spec has one own box and boxes_from with one more box; checks: both boxes
# drawn (red on both edges), annotations file lists 2 boxes, the input file is unchanged. Nothing is deleted.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$d = Join-Path ([System.IO.Path]::GetTempPath()) ("annotate_bf_test_" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $d | Out-Null
$in = Join-Path $d 'in.png'; $out = Join-Path $d 'out.png'; $af = Join-Path $d 'annotations.json'; $spec = Join-Path $d 'spec.json'; $bf = Join-Path $d 'boxes.json'
$b = New-Object System.Drawing.Bitmap 320, 200
$g = [System.Drawing.Graphics]::FromImage($b); $g.Clear([System.Drawing.Color]::FromArgb(0, 0, 80)); $g.Dispose()
$b.Save($in, [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
$h0 = (Get-FileHash -LiteralPath $in -Algorithm SHA256).Hash
$ar = [string][char]0x0645 + [char]0x0631
[System.IO.File]::WriteAllText($bf, (@{ annot_boxes = @(@{ x = 200; y = 120; w = 80; h = 50; en = 'from file'; ar = $ar; label = 'below' }) } | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding $false))
$obj = [ordered]@{ in = $in; out = $out; annotations_file = $af; caption_en = 'bf test'; caption_ar = $ar; boxes_from = $bf
    boxes = @([ordered]@{ x = 20; y = 60; w = 60; h = 40; en = 'own'; ar = $ar }) }
[System.IO.File]::WriteAllText($spec, ($obj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
$r = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here 'annotate_shot.ps1') -Spec $spec
if ("$r" -notmatch 'boxes=2') { throw "expected boxes=2, got: $r" }
$o = New-Object System.Drawing.Bitmap $out
$p1 = $o.GetPixel(50, 60); $p2 = $o.GetPixel(240, 120); $o.Dispose()
if ($p1.R -lt 200 -or $p1.G -gt 60) { throw "own box edge not red: $p1" }
if ($p2.R -lt 200 -or $p2.G -gt 60) { throw "boxes_from box edge not red: $p2" }
$a = Get-Content -Raw -Encoding UTF8 -LiteralPath $af | ConvertFrom-Json
if (@($a.'out.png'.boxes).Count -ne 2) { throw "annotations file does not list 2 boxes" }
if ((Get-FileHash -LiteralPath $in -Algorithm SHA256).Hash -ne $h0) { throw 'input image changed' }
Write-Output "ALL OK (boxes_from: 2 boxes drawn, annotations 2, input unchanged; temp $d)"
