# Cyber Threat Dashboard - edition test (runs on the Windows build machine)
# Copyright (c) 2026 EMN Security LLC.
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Tests one built edition: window type, file properties (credit), a live
  background run, branding on the page, the Mailer (real email to a local test
  mail server, with the edition's built-in logo) and automatic updates.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Dir,          # dist/editions/<package>
    [Parameter(Mandatory)][int]$SmtpPort
)
$ErrorActionPreference = 'Stop'
$meta = [IO.File]::ReadAllText((Join-Path $Dir 'edition.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
$dash = (Resolve-Path (Join-Path $Dir 'CyberThreatDashboard.exe')).Path
$mailer = (Resolve-Path (Join-Path $Dir 'CyberDashboardMailer.exe')).Path
$root = Join-Path $env:RUNNER_TEMP ("ed-" + $meta.packageName)
Write-Host "=== $($meta.edition) edition ==="

# 1) Both programs are windowless (PE subsystem 2) and carry the credit in their file properties
function Get-Subsystem($Path) { $b = [IO.File]::ReadAllBytes($Path); $pe = [BitConverter]::ToInt32($b, 0x3C); [BitConverter]::ToUInt16($b, $pe + 0x5C) }
foreach ($exe in $dash, $mailer) {
    $s = Get-Subsystem $exe
    $v = (Get-Item $exe).VersionInfo
    "  {0,-26} subsystem {1} | company '{2}' | copyright '{3}' | product '{4}' | version {5}" -f (Split-Path $exe -Leaf), $s, $v.CompanyName, $v.LegalCopyright, $v.ProductName, $v.FileVersion
    if ($s -ne 2) { throw "$exe must be windowless (subsystem 2), got $s" }
    # Windows stores a blank value as a single space, so compare without surrounding spaces
    if (([string]$v.CompanyName).Trim() -ne ([string]$meta.company).Trim()) { throw "$exe company is '$($v.CompanyName)', expected '$($meta.company)'" }
    if (([string]$v.LegalCopyright).Trim() -ne ([string]$meta.copyright).Trim()) { throw "$exe copyright is '$($v.LegalCopyright)', expected '$($meta.copyright)'" }
}

# 2) Background run: pulls live sources, writes this edition's folder, shows the branding, no task
$env:LOCALAPPDATA = Join-Path $root 'run'
$p = Start-Process -FilePath $dash -ArgumentList '-NoOpen' -PassThru -Wait
$data = Join-Path $env:LOCALAPPDATA $meta.dataFolder
if ($p.ExitCode -ne 0 -or -not (Test-Path "$data\dashboard.html") -or -not (Test-Path "$data\data.json")) { throw "Dashboard run failed (exit $($p.ExitCode))" }
$j = [IO.File]::ReadAllText("$data\data.json") | ConvertFrom-Json
foreach ($s in $j.sources) { "    {0,-5} {1,-22} {2,4} {3}" -f $(if ($s.ok) { 'OK' } else { 'FAIL' }), $s.name, $s.count, $s.error }
$ok = @($j.sources | Where-Object { $_.ok }).Count
"  live run: $ok/$(@($j.sources).Count) sources OK, $(@($j.news).Count) news, $(@($j.cves).Count) CVEs"
if ($ok -lt 8) { throw 'Too few sources loaded' }
$html = [IO.File]::ReadAllText("$data\dashboard.html")
if ($meta.showCredit -ne $false) {
    if ($html -notmatch [regex]::Escape([Net.WebUtility]::HtmlEncode($meta.credit))) { throw 'Credit line missing from the dashboard page' }
    if ($html -notmatch [regex]::Escape([Net.WebUtility]::HtmlEncode($meta.copyright))) { throw 'Copyright missing from the dashboard page' }
    $creditInfo = 'credit, copyright'
} else {
    if ($html -match 'class="credit"' -or $html -match 'EMN Security' -or $html -match 'All rights reserved') { throw 'This edition must not show the credit line on the page' }
    $creditInfo = 'no credit line (as configured)'
}
if ($meta.iconFile) {
    if ($html -notmatch '<link rel="icon" type="image/x-icon" href="data:image/x-icon;base64,') { throw 'Edition app icon missing from the dashboard page' }
    $creditInfo += ', edition icon'
}
if ($html -match 'unsafe-inline') { throw 'Page must not allow unsafe-inline' }
# Feed text must never be able to close the embedded data block (e.g. with '</script>')
$block = [regex]::Match($html, '(?s)<script id="dashboard-data" type="application/json">(.*?)</script>').Groups[1].Value
if (-not $block) { throw 'Embedded data block missing from the dashboard page' }
if ($block.IndexOfAny([char[]]'<>&') -ge 0) { throw 'Embedded data contains an unescaped <, > or &' }
if (Get-ScheduledTask -TaskName $meta.taskName -ErrorAction SilentlyContinue) { throw 'A background run must not turn on auto-update' }
"  page: $creditInfo, strict security policy and safely escaped data present"

# 3) Mailer: real email to a local test server, with the edition's built-in logo and palette
$inbox = Join-Path $root 'mail'
$sink = Start-Process python -ArgumentList @('tests/smtp_sink.py', "`"$inbox`"", '--port', "$SmtpPort") -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
try {
    $p = Start-Process -FilePath $mailer -ArgumentList @('-SelfTest', '-TestSmtpPort', "$SmtpPort") -PassThru -Wait
    "  " + (Get-Content "$data\mailer-selftest.txt")
    if ($p.ExitCode -ne 0) { throw "Mailer self-test failed (exit $($p.ExitCode))" }
    $eml = @(Get-ChildItem $inbox -Filter *.eml)
    if ($eml.Count -ne 1) { throw "Expected 1 email at the test server, got $($eml.Count)" }
    if (-not (Select-String -Path $eml[0].FullName -Pattern 'Content-ID:\s*<brandlogo>' -Quiet)) { throw 'Built-in logo missing from the email' }
    '  mailer: email delivered with the built-in logo'
} finally { Stop-Process -Id $sink.Id -Force -ErrorAction SilentlyContinue }

# 4) Automatic updates: on by default, off stays off, back on with a custom interval
$env:LOCALAPPDATA = Join-Path $root 'schedule'
$env:CTD_TEST_NO_BROWSER = '1'      # test seam: don't launch a browser on the build machine
$app = Join-Path $env:LOCALAPPDATA "$($meta.dataFolder)\app\CyberThreatDashboard.exe"
function Invoke-Dash([string[]]$Arguments) {
    if ($Arguments) { $q = Start-Process -FilePath $dash -ArgumentList $Arguments -PassThru -Wait }
    else { $q = Start-Process -FilePath $dash -PassThru -Wait }
    if ($q.ExitCode -ne 0) { throw "CyberThreatDashboard.exe $Arguments exited with $($q.ExitCode)" }
}
function Get-Task { Get-ScheduledTask -TaskName $meta.taskName -ErrorAction SilentlyContinue }
function Get-IntervalMinute($t) { [Xml.XmlConvert]::ToTimeSpan([string]$t.Triggers[0].Repetition.Interval).TotalMinutes }
Invoke-Dash
$t = Get-Task; if (-not $t) { throw 'Opening the dashboard did not turn on auto-update' }
"  auto-update: task '$($meta.taskName)' runs $($t.Actions[0].Execute) every $(Get-IntervalMinute $t) min ($($t.Principal.RunLevel))"
if ($t.Actions[0].Execute -ne $app) { throw 'Task must run the private copy' }
if ($t.Principal.RunLevel -ne 'Limited') { throw 'Task must run with a standard (non-admin) token' }
if ((Get-FileHash $app).Hash -ne (Get-FileHash $dash).Hash) { throw 'Private copy is not this version' }
if ((Get-IntervalMinute $t) -ne 30) { throw 'Default interval should be 30 minutes' }
Invoke-Dash @('-Unschedule', '-NoOpen')
if (Get-Task) { throw 'Task was not removed' }
Invoke-Dash
if (Get-Task) { throw 'Auto-update came back after being turned off' }
Invoke-Dash @('-Schedule', '-NoOpen', '-ScheduleMinutes', '60')
Invoke-Dash
$t = Get-Task; if (-not $t -or (Get-IntervalMinute $t) -ne 60) { throw 'Custom interval was not kept' }
Invoke-Dash @('-Unschedule', '-NoOpen')
'  auto-update: on by default, off stays off, custom interval kept'
Write-Host "=== $($meta.edition) edition: all checks passed ==="
