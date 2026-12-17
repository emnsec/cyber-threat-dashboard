# Cyber Threat Dashboard - checks the dashboard's app window gets the program's identity (taskbar icon)
# Copyright (c) 2026 EMN Security LLC.
# SPDX-License-Identifier: MIT
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Dir,      # dist/editions/<package>
    [Parameter(Mandatory)][string]$MetaFile, # build-out/<edition>/edition.json
    [string]$ShotDir = 'screenshots'
)
$ErrorActionPreference = 'Stop'
$meta = [IO.File]::ReadAllText((Resolve-Path $MetaFile).Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
$exe = (Resolve-Path (Join-Path $Dir 'CyberThreatDashboard.exe')).Path
$expected = "EMNSecurity.CyberThreatDashboard.$($meta.taskName)"
New-Item -ItemType Directory -Path $ShotDir -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic

# Use the same window helper the program uses
$src = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\powershell\CyberDashboard.ps1'))
$m = [regex]::Match($src, "(?s)\`$script:WindowHelper = @'\r?\n(.*?)\r?\n'@")
if (-not $m.Success) { throw 'Window helper not found' }
if (-not ('CtdWindow' -as [type])) { Add-Type -TypeDefinition $m.Groups[1].Value }

function Save-Taskbar([string]$Name) {
    $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $h = 64; $bmp = New-Object Drawing.Bitmap($b.Width, $h)
    $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Left, $b.Bottom - $h, 0, 0, $bmp.Size); $g.Dispose()
    $path = Join-Path $ShotDir $Name; $bmp.Save($path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Write-Host "  saved $Name"
}
$title = "$($meta.productName) - $($meta.edition)"   # each edition's window title
function Get-Window { @([CtdWindow]::Find($title)) | Select-Object -First 1 }

Write-Host "=== $($meta.edition): dashboard window identity ==="
$p = Start-Process -FilePath $exe -PassThru
if (-not $p.WaitForExit(300000)) { throw 'Dashboard did not finish within 5 minutes' }
$h = Get-Window
if (-not $h) { throw 'Dashboard app window not found (is Edge installed?)' }
$id = [CtdWindow]::GetAppId($h)
Write-Host "  window app ID after opening: $id"
if ($id -ne $expected) { throw "Expected app ID '$expected', got '$id'" }
Start-Sleep -Seconds 2; Save-Taskbar "taskbar-$($meta.taskName)-open.png"

# The page reloads itself on a timer; check the browser doesn't take the identity back
try { [Microsoft.VisualBasic.Interaction]::AppActivate($title) } catch { Write-Host "  (could not focus the window: $($_.Exception.Message))" }
Start-Sleep -Milliseconds 500; [Windows.Forms.SendKeys]::SendWait('{F5}'); Start-Sleep -Seconds 6
$id2 = [CtdWindow]::GetAppId($h)
Write-Host "  window app ID after a page reload: $id2"
Save-Taskbar "taskbar-$($meta.taskName)-reloaded.png"
if ($id2 -ne $expected) {
    Write-Host '  browser reset the identity on reload; checking that a background update claims it back'
    $p = Start-Process -FilePath $exe -ArgumentList '-NoOpen' -PassThru
    if (-not $p.WaitForExit(300000)) { throw 'Background update did not finish within 5 minutes' }
    $id3 = [CtdWindow]::GetAppId($h)
    Write-Host "  window app ID after a background update: $id3"
    if ($id3 -ne $expected) { throw 'Background update did not restore the window identity' }
}
Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host "=== $($meta.edition): window identity OK ==="
