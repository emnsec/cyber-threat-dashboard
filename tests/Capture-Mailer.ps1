# Cyber Threat Dashboard - Mailer screenshots (runs on the Windows build machine)
# Copyright (c) 2026 EMN Security LLC.
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Opens an edition's Mailer with sample data and fictional settings, and saves
  pictures of the main window and the Settings dialog, for documentation.
  Nothing is sent and nothing on the network is contacted.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MailerScript,   # build-out/<edition>/CyberDashboardMailer.ps1
    [Parameter(Mandatory)][string]$SampleData,     # tests/sample-data.json (fictional data)
    [Parameter(Mandatory)][string]$OutDir,
    [string]$IconFile = ''
)
$ErrorActionPreference = 'Stop'
$script:ShotDir = (New-Item -ItemType Directory -Path $OutDir -Force).FullName
$env:LOCALAPPDATA = Join-Path ([IO.Path]::GetTempPath()) ('mailer-shot-' + [guid]::NewGuid().ToString('N'))

# Load the Mailer's functions without starting it (everything above "# Main")
$src = [IO.File]::ReadAllText((Resolve-Path $MailerScript).Path, [Text.Encoding]::UTF8)
$cut = $src.IndexOf("`n# Main", [StringComparison]::Ordinal)
$start = $src.IndexOf('$ErrorActionPreference = ''Stop''', [StringComparison]::Ordinal)     # skip the help and param block
if ($cut -lt 0 -or $start -lt 0 -or $start -gt $cut) { throw 'Unexpected Mailer script layout' }
$headFile = Join-Path ([IO.Path]::GetTempPath()) ('mailer-functions-' + [guid]::NewGuid().ToString('N') + '.ps1')
$head = $src.Substring($start, $cut - $start)
# The Mailer stops early when dot-sourced (for unit tests); this script needs the window functions too
$guard = "if (`$MyInvocation.InvocationName -eq '.') { return }"
if ($head.IndexOf($guard, [StringComparison]::Ordinal) -lt 0) { throw 'Dot-source guard not found in the Mailer script' }
$head = $head.Replace($guard, '# (dot-source guard removed for screenshots)')
[IO.File]::WriteAllText($headFile, $head, (New-Object Text.UTF8Encoding($true)))
. $headFile
Remove-Item -LiteralPath $headFile -Force
if (-not (Get-Command New-MailerForm -ErrorAction SilentlyContinue)) { throw 'Mailer functions did not load' }

# Sample data and fictional settings (example.com only)
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
Copy-Item -LiteralPath $SampleData -Destination $DataFile
$settings = [ordered]@{
    SmtpHost = 'mail-relay.example.com'; SmtpPort = 25; RequireTls = $true
    FromAddress = 'security-alerts@example.com'; FromName = 'Cyber Threat Briefing'; MyAddress = 'it-lead@example.com'
    AllowedDomains = @('example.com')
    Groups = @(
        [ordered]@{ Name = 'IT team'; Addresses = 'helpdesk@example.com; sysadmins@example.com' },
        [ordered]@{ Name = 'Leadership'; Addresses = 'ops-director@example.com; finance@example.com' },
        [ordered]@{ Name = 'All staff'; Addresses = 'everyone@example.com' })
    LogoFile = ''; LogoAlt = ''
}
[IO.File]::WriteAllText($SettingsFile, ($settings | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class CtdShot {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr hwnd, int attr, out RECT rect, int size);
}
'@

function Test-Blank([Drawing.Bitmap]$Bmp) {
    $first = $Bmp.GetPixel([int]($Bmp.Width / 2), [int]($Bmp.Height / 2)).ToArgb(); $same = 0; $n = 0
    for ($x = 10; $x -lt $Bmp.Width; $x += [Math]::Max(1, [int]($Bmp.Width / 12))) {
        for ($y = 10; $y -lt $Bmp.Height; $y += [Math]::Max(1, [int]($Bmp.Height / 12))) {
            $n++; if ($Bmp.GetPixel($x, $y).ToArgb() -eq $first) { $same++ }
        }
    }
    return ($same -eq $n)
}

function Save-FormImage([Windows.Forms.Form]$Form, [string]$Name) {
    $path = Join-Path $script:ShotDir $Name
    $Form.Refresh(); for ($i = 0; $i -lt 10; $i++) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
    $wr = New-Object CtdShot+RECT; [void][CtdShot]::GetWindowRect($Form.Handle, [ref]$wr)
    $fr = New-Object CtdShot+RECT
    if ([CtdShot]::DwmGetWindowAttribute($Form.Handle, 9, [ref]$fr, 16) -ne 0) { $fr = $wr }   # 9 = visible frame bounds
    $bmp = New-Object Drawing.Bitmap(($wr.Right - $wr.Left), ($wr.Bottom - $wr.Top))
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    $ok = [CtdShot]::PrintWindow($Form.Handle, $hdc, 2)        # 2 = full content, as drawn on screen
    $g.ReleaseHdc($hdc); $g.Dispose()
    $how = 'PrintWindow'
    if (-not $ok -or (Test-Blank $bmp)) {
        $bmp.Dispose(); $bmp = New-Object Drawing.Bitmap($Form.Width, $Form.Height)
        $Form.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $Form.Width, $Form.Height)))
        $how = 'DrawToBitmap'; $fr = $wr
    }
    # Trim the invisible resize border around Windows 10/11 windows
    $crop = New-Object Drawing.Rectangle(($fr.Left - $wr.Left), ($fr.Top - $wr.Top), ($fr.Right - $fr.Left), ($fr.Bottom - $fr.Top))
    $crop = [Drawing.Rectangle]::Intersect($crop, (New-Object Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)))
    $out = $bmp.Clone($crop, $bmp.PixelFormat); $bmp.Dispose()
    $out.Save($path, [Drawing.Imaging.ImageFormat]::Png)
    Write-Host "  $Name  $($out.Width)x$($out.Height) ($how)"
    $out.Dispose()
}

$wa = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
Write-Host "Screen working area $($wa.Width)x$($wa.Height); interactive: $([Environment]::UserInteractive)"

$form = New-MailerForm
if ($IconFile) { $form.Icon = New-Object Drawing.Icon((Resolve-Path $IconFile).Path) }
$form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(0, 0)
$form.Size = New-Object Drawing.Size([Math]::Max(960, [Math]::Min(1200, $wa.Width)), [Math]::Max(660, [Math]::Min(820, $wa.Height)))
$form.Show()
for ($i = 0; $i -lt 10; $i++) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }

# A realistic moment: exploited vulns, critical CVEs and one breach ticked for the IT team
$ui = $script:ui
$ui.Group.SelectedIndex = 0
[Windows.Forms.Application]::DoEvents()
foreach ($li in $ui.List.Items) {
    $it = $li.Tag
    if ($it.Kind -eq 'kev' -or ($it.Kind -eq 'cves' -and $it.Severity -eq 'critical') -or $it.Title -like 'Contoso Retail*') { $li.Checked = $true }
}
if ($ui.List.Items.Count -gt 0) { [void]$ui.List.Focus(); $ui.List.Items[0].Selected = $true; $ui.List.Items[0].Focused = $true }
$ui.Subject.Text = 'Cyber Threat Briefing - Nov 5, 2026'
$ui.Note.Text = "Good morning - here are this week's highlights. Please patch the two actively exploited vulnerabilities first."
$ui.Bcc.Checked = $true
if ($ui.List.Items.Count -lt 1) { throw 'The article list is empty' }
Save-FormImage $form 'mailer-window.png'

# The Settings dialog is modal, so capture it from a timer while it is open
$script:ShotTimer = New-Object Windows.Forms.Timer
$script:ShotTimer.Interval = 900
$script:ShotTimer.Add_Tick({
    $script:ShotTimer.Stop()
    $dlg = @([Windows.Forms.Application]::OpenForms) | Where-Object { $_.Text -eq 'Mailer settings' } | Select-Object -First 1
    if ($dlg) { Save-FormImage $dlg 'mailer-settings.png'; $dlg.Close() }
})
$script:ShotTimer.Start()
Show-SettingsDialog
$form.Close(); $form.Dispose()
Remove-Item -LiteralPath $env:LOCALAPPDATA -Recurse -Force -ErrorAction SilentlyContinue
'Mailer screenshots saved.'
