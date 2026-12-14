# annotate_shot.ps1 -- draw red boxes with English + Arabic labels on a screenshot, and record them in an annotations file.
#   powershell -NoProfile -ExecutionPolicy Bypass -File annotate_shot.ps1 -Spec spec.json
# spec.json (UTF-8):
#   { "in": "C:\\...\\shot.png", "out": "C:\\...\\shot_annotated.png", "annotations_file": "C:\\...\\annotations.json",
#     "caption_en": "...", "caption_ar": "...",
#     "boxes": [ { "x": 10, "y": 20, "w": 300, "h": 200, "en": "stretched geometry", "ar": "..." } ] }
# A box label is drawn above its box (below when there is no room above). Optional per box: "label": "below" puts the
# label under the box, for boxes whose labels would otherwise cover each other (added 2026-12-07 22:25).
# The input image is never modified; the output is a new file (refuses to overwrite the input). Arabic is shaped by
# Windows GDI+ (no extra packages). Each run adds/replaces one entry (keyed by the output file name) in annotations_file.
# Own code (Claude, 2026-12-07). Test: test_annotate_shot.ps1. Optional "boxes_from" added by Salem 2026-12-08
# (test: test_annotate_shot_boxesfrom.ps1).
param([Parameter(Mandatory = $true)][string]$Spec)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$s = Get-Content -Raw -Encoding UTF8 -LiteralPath $Spec | ConvertFrom-Json
# Optional "boxes_from": a JSON file whose "annot_boxes" array (same box fields) is added after "boxes" (Salem 2026-12-08:
# imgdiff.py hidden mode writes one box per cull job with blocked objects). Without it the behaviour is unchanged.
if ($s.PSObject.Properties.Name -contains 'boxes_from' -and $s.boxes_from) {
    $bx = @((Get-Content -Raw -Encoding UTF8 -LiteralPath $s.boxes_from | ConvertFrom-Json).annot_boxes | Where-Object { $_ })
    $own = @($s.boxes | Where-Object { $_ })
    if ($s.PSObject.Properties.Name -contains 'boxes') { $s.boxes = @($own + $bx) } else { $s | Add-Member -NotePropertyName boxes -NotePropertyValue @($bx) }
}
if ((Resolve-Path -LiteralPath $s.in).Path -eq $s.out) { throw "out must differ from in (the original screenshot is never modified)" }
$src = [System.Drawing.Image]::FromFile((Resolve-Path -LiteralPath $s.in).Path)
$font = New-Object System.Drawing.Font 'Tahoma', 11, ([System.Drawing.FontStyle]::Bold)
$rtl = New-Object System.Drawing.StringFormat ([System.Drawing.StringFormatFlags]::DirectionRightToLeft)
# Caption bar: both captions are wrapped to the picture width and the bar grows to fit them (2026-12-08 14:31; before,
# the bar was always 56 px, so on a 1125 px picture a long English caption ran off the right edge and the 3rd Arabic
# line was cut). Short captions keep the old 56 px bar and the old positions (English at +4, Arabic at +28).
$capW = [Math]::Max($src.Width - 12, 50)
$mg = [System.Drawing.Graphics]::FromImage((New-Object System.Drawing.Bitmap 1, 1))
$mg.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAlias
$capEnH = [Math]::Ceiling($mg.MeasureString([string]$s.caption_en, $font, [int]$capW).Height)
$capArH = [Math]::Ceiling($mg.MeasureString([string]$s.caption_ar, $font, [int]$capW, $rtl).Height)
$mg.Dispose()
$capArY = 4 + [Math]::Max($capEnH, 24)
$band = [Math]::Max(56, $capArY + [Math]::Max($capArH, 22) + 4)
$bmp = New-Object System.Drawing.Bitmap $src.Width, ($src.Height + $band)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAlias
$g.Clear([System.Drawing.Color]::FromArgb(20, 20, 20))
$g.DrawImage($src, 0, 0, $src.Width, $src.Height)
$pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::Red), 3
$white = [System.Drawing.Brushes]::White
$back = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(215, 150, 0, 0))
$n = 0
foreach ($b in $s.boxes) {
    $n++
    $g.DrawRectangle($pen, [int]$b.x, [int]$b.y, [int]$b.w, [int]$b.h)
    $en = "$n. $($b.en)"; $ar = [string]$b.ar
    $se = $g.MeasureString($en, $font); $sa = $g.MeasureString($ar, $font)
    $w = [Math]::Max($se.Width, $sa.Width) + 8; $h = $se.Height + $sa.Height + 4
    $lx = [Math]::Min([Math]::Max([int]$b.x, 0), [Math]::Max($src.Width - $w, 0))
    $ly = [int]$b.y - $h; if ($ly -lt 0 -or $b.label -eq 'below') { $ly = [Math]::Min([int]$b.y + [int]$b.h, $src.Height - $h) }
    $g.FillRectangle($back, $lx, $ly, $w, $h)
    $g.DrawString($en, $font, $white, $lx + 4, $ly + 2)
    $g.DrawString($ar, $font, $white, (New-Object System.Drawing.RectangleF ($lx + 4), ($ly + 2 + $se.Height), ($w - 8), $sa.Height), $rtl)
}
$g.DrawString([string]$s.caption_en, $font, $white, (New-Object System.Drawing.RectangleF 6, ($src.Height + 4), $capW, ($capEnH + 2)))
$g.DrawString([string]$s.caption_ar, $font, $white, (New-Object System.Drawing.RectangleF 6, ($src.Height + $capArY), $capW, ($capArH + 2)), $rtl)
$g.Dispose(); $src.Dispose()
$bmp.Save($s.out, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
if ($s.annotations_file) {
    $all = [ordered]@{}
    if (Test-Path -LiteralPath $s.annotations_file) {
        $old = Get-Content -Raw -Encoding UTF8 -LiteralPath $s.annotations_file | ConvertFrom-Json
        foreach ($p in $old.PSObject.Properties) { $all[$p.Name] = $p.Value }
    }
    $all[[System.IO.Path]::GetFileName($s.out)] = [ordered]@{ source = $s.in; caption_en = $s.caption_en; caption_ar = $s.caption_ar; boxes = $s.boxes }
    $json = $all | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($s.annotations_file, $json, (New-Object System.Text.UTF8Encoding $false))
}
Write-Output "annotated $($s.out) boxes=$n"
