# Cyber Threat Dashboard - edition builder
# Copyright (c) 2026 EMN Security LLC. https://emnsecurity.com
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Stamps an edition's branding (brands/<edition>/brand.json + logos) into the
  dashboard and Mailer scripts, ready to compile with ps2exe.

.EXAMPLE
  ./build/Build-Edition.ps1 -BrandDir brands/emnsecurity -OutDir build-out/emnsecurity

  Writes CyberDashboard.ps1, CyberDashboardMailer.ps1 and edition.json (the
  file metadata to compile with) into OutDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BrandDir,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$SourceDir = (Join-Path $PSScriptRoot '../powershell')
)
$ErrorActionPreference = 'Stop'

$cfgPath = Join-Path $BrandDir 'brand.json'
$cfg = [IO.File]::ReadAllText((Resolve-Path $cfgPath), [Text.Encoding]::UTF8) | ConvertFrom-Json

# --- validation: brand files become code, so every value is checked ----------
function Assert-Match([string]$Name, $Value, [string]$Pattern) {
    if ([string]$Value -notmatch $Pattern) { throw "brand.json: invalid value for '$Name': $Value" }
}
function Assert-Text([string]$Name, $Value, [int]$Max = 120) {
    $v = [string]$Value
    if ($v.Length -gt $Max -or $v -match '[\x00-\x1F\x7F]') { throw "brand.json: invalid text for '$Name'" }
}
$color = '^#[0-9A-Fa-f]{6}$'
$fontRx = "^[A-Za-z0-9 ,'-]+$"
$urlRx = '^(|https://[A-Za-z0-9.-]+(/[^\s''"<>]*)?)$'

Assert-Match -Name 'edition' -Value $cfg.edition -Pattern '^[A-Za-z0-9 .-]{2,40}$'
Assert-Match -Name 'packageName' -Value $cfg.packageName -Pattern '^[A-Za-z0-9-]{3,60}$'
Assert-Match -Name 'dataFolder' -Value $cfg.dataFolder -Pattern '^[A-Za-z0-9]{3,60}$'
Assert-Match -Name 'taskName' -Value $cfg.taskName -Pattern '^[A-Za-z0-9]{3,60}$'
foreach ($k in 'productName', 'company', 'copyright', 'credit', 'tagline') { Assert-Text $k $cfg.$k }
Assert-Match -Name 'creditUrl' -Value $cfg.creditUrl -Pattern $urlRx
function Get-Flag([string]$Name) {
    $v = $cfg.$Name
    if ($null -eq $v) { return $true }
    if ($v -isnot [bool]) { throw "brand.json: '$Name' must be true or false" }
    return [bool]$v
}
$showCredit = Get-Flag 'showCredit'; $showAbout = Get-Flag 'showAbout'
# Windows file properties (Details tab); default to the company and copyright, '' leaves them blank
$fileCompany = $cfg.company; if ($null -ne $cfg.fileCompany) { $fileCompany = [string]$cfg.fileCompany }
$fileCopyright = $cfg.copyright; if ($null -ne $cfg.fileCopyright) { $fileCopyright = [string]$cfg.fileCopyright }
Assert-Text 'fileCompany' $fileCompany; Assert-Text 'fileCopyright' $fileCopyright
Assert-Match -Name 'contact' -Value $cfg.contact -Pattern '^(|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$'
$d = $cfg.dashboard; $e = $cfg.email
Assert-Match -Name 'dashboard.font' -Value $d.font -Pattern $fontRx
$monoFont = [string]$d.monoFont; if (-not $monoFont) { $monoFont = [string]$d.font }
Assert-Match -Name 'dashboard.monoFont' -Value $monoFont -Pattern $fontRx
Assert-Match -Name 'email.font' -Value $e.font -Pattern $fontRx
Assert-Match -Name 'dashboard.logoHeight' -Value $d.logoHeight -Pattern '^([1-7][0-9]|80)$'
Assert-Text -Name 'dashboard.logoAlt' -Value $d.logoAlt -Max 80
Assert-Text -Name 'email.logoAlt' -Value $e.logoAlt -Max 80
foreach ($p in $d.theme.PSObject.Properties) {
    if ($p.Name -notmatch '^[a-z0-9]{2,20}$') { throw "brand.json: invalid theme key '$($p.Name)'" }
    switch ($p.Name) {
        'scheme' { Assert-Match -Name 'theme.scheme' -Value $p.Value -Pattern '^(light|dark)$' }
        'hpad'   { Assert-Match -Name 'theme.hpad' -Value $p.Value -Pattern '^\d{1,3}px( \d{1,3}px){0,3}$' }
        'lblcase' { Assert-Match -Name 'theme.lblcase' -Value $p.Value -Pattern '^(uppercase|none)$' }
        { $_ -in 'hline', 'btnradius', 'cardradius', 'inputradius', 'lblspacing' } { Assert-Match -Name "theme.$($p.Name)" -Value $p.Value -Pattern '^\d{1,3}px$' }
        { $_ -notin 'scheme', 'hpad', 'lblcase', 'hline', 'btnradius', 'cardradius', 'inputradius', 'lblspacing' } { Assert-Match -Name "theme.$($p.Name)" -Value $p.Value -Pattern $color }
    }
}
foreach ($k in 'band', 'bandText', 'eyebrow', 'stripe', 'heading', 'title', 'panel', 'muted', 'rule') { Assert-Match -Name "email.$k" -Value $e.$k -Pattern $color }
Assert-Text 'email.footerCredit' $e.footerCredit
Assert-Match -Name 'email.footerUrl' -Value $e.footerUrl -Pattern $urlRx

function Get-LogoBase64([string]$Name) {
    if (-not $Name) { return '' }
    if ($Name -notmatch '^[A-Za-z0-9._-]+\.png$') { throw "brand.json: logo must be a .png file in the brand folder: $Name" }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path (Join-Path $BrandDir $Name)))
    if ($bytes.Length -gt 300KB) { throw "Logo $Name is larger than 300 KB" }
    if ($bytes.Length -lt 8 -or $bytes[0] -ne 0x89 -or $bytes[1] -ne 0x50 -or $bytes[2] -ne 0x4E -or $bytes[3] -ne 0x47) { throw "Logo $Name is not a PNG" }
    return [Convert]::ToBase64String($bytes)
}

function Get-IconFile([string]$Name) {
    if (-not $Name) { return '' }
    if ($Name -notmatch '^[A-Za-z0-9._-]+\.ico$') { throw "brand.json: icon must be a .ico file in the brand folder: $Name" }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path (Join-Path $BrandDir $Name)))
    if ($bytes.Length -gt 300KB) { throw "Icon $Name is larger than 300 KB" }
    if ($bytes.Length -lt 6 -or $bytes[0] -ne 0 -or $bytes[1] -ne 0 -or $bytes[2] -ne 1 -or $bytes[3] -ne 0) { throw "Icon $Name is not a Windows .ico file" }
    return $bytes
}

function Get-FaviconBase64([string]$Name) {
    # Multi-size .ico (16-64 px, each drawn for its size) so the page and app-window icon stay sharp
    if (-not $Name) { return '' }
    if ($Name -notmatch '^[A-Za-z0-9._-]+\.ico$') { throw "brand.json: favicon must be a .ico file in the brand folder: $Name" }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path (Join-Path $BrandDir $Name)))
    if ($bytes.Length -gt 100KB) { throw "Favicon $Name is larger than 100 KB" }
    if ($bytes.Length -lt 6 -or $bytes[0] -ne 0 -or $bytes[1] -ne 0 -or $bytes[2] -ne 1 -or $bytes[3] -ne 0) { throw "Favicon $Name is not a Windows .ico file" }
    return [Convert]::ToBase64String($bytes)
}

function Get-FontTable {
    $items = foreach ($f in @($d.fonts)) {
        if ($null -eq $f) { continue }
        Assert-Match -Name 'fonts.family' -Value $f.family -Pattern '^[A-Za-z0-9 -]{2,40}$'
        Assert-Match -Name 'fonts.weight' -Value $f.weight -Pattern '^\d{3}( \d{3,4})?$'
        Assert-Match -Name 'fonts.file' -Value $f.file -Pattern '^fonts/[A-Za-z0-9._-]+\.(woff|woff2)$'
        $bytes = [IO.File]::ReadAllBytes((Resolve-Path (Join-Path $BrandDir $f.file)))
        if ($bytes.Length -gt 200KB) { throw "Font $($f.file) is larger than 200 KB" }
        $magic = [Text.Encoding]::ASCII.GetString($bytes, 0, 4)
        $format = @{ 'wOFF' = 'woff'; 'wOF2' = 'woff2' }[$magic]
        if (-not $format) { throw "Font $($f.file) is not a WOFF/WOFF2 file" }
        "@{ family = $(Q $f.family); weight = $(Q $f.weight); format = $(Q $format); data = $(Q ([Convert]::ToBase64String($bytes))) }"
    }
    if (-not $items) { return '@()' }
    return '@(' + (@($items) -join ', ') + ')'
}

# --- generate the $Brand block -------------------------------------------------
function Q([string]$s) { return "'" + $s.Replace("'", "''") + "'" }   # PowerShell single-quoted literal
function Format-Table2($obj) {
    $pairs = foreach ($p in $obj.PSObject.Properties) { "$($p.Name) = $(Q ([string]$p.Value))" }
    return '@{ ' + ($pairs -join '; ') + ' }'
}
$lines = @(
    "# region BRAND - generated from $($cfgPath -replace '\\', '/') by build/Build-Edition.ps1"
    '$Brand = @{'
    "    Edition        = $(Q $cfg.edition)"
    "    ProductName    = $(Q $cfg.productName)"
    "    DataFolder     = $(Q $cfg.dataFolder)"
    "    TaskName       = $(Q $cfg.taskName)"
    "    Company        = $(Q $cfg.company)"
    "    Copyright      = $(Q $cfg.copyright)"
    "    Credit         = $(Q $cfg.credit)"
    "    CreditUrl      = $(Q $cfg.creditUrl)"
    "    Contact        = $(Q $cfg.contact)"
    "    Tagline        = $(Q $cfg.tagline)"
    "    ShowCredit     = `$$showCredit"
    "    ShowAbout      = `$$showAbout"
    "    DashLogo       = $(Q (Get-LogoBase64 $d.logo))"
    "    DashLogoAlt    = $(Q $d.logoAlt)"
    "    DashFavicon    = $(Q (Get-FaviconBase64 $cfg.favicon))"
    "    DashLogoHeight = $([int]$d.logoHeight)"
    "    DashFont       = $(Q $d.font)"
    "    DashMonoFont   = $(Q $monoFont)"
    "    DashFonts      = $(Get-FontTable)"
    "    Theme          = $(Format-Table2 $d.theme)"
    "    EmailLogo      = $(Q (Get-LogoBase64 $e.logo))"
    "    EmailLogoAlt   = $(Q $e.logoAlt)"
    "    EmailFont      = $(Q $e.font)"
    "    Email          = @{ band = $(Q $e.band); bandText = $(Q $e.bandText); eyebrow = $(Q $e.eyebrow); stripe = $(Q $e.stripe); heading = $(Q $e.heading); title = $(Q $e.title); panel = $(Q $e.panel); muted = $(Q $e.muted); rule = $(Q $e.rule); footerCredit = $(Q $e.footerCredit); footerUrl = $(Q $e.footerUrl) }"
    '}'
    '# endregion BRAND'
)
$block = $lines -join "`r`n"

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$utf8Bom = New-Object Text.UTF8Encoding($true)
foreach ($name in 'CyberDashboard.ps1', 'CyberDashboardMailer.ps1') {
    $src = [IO.File]::ReadAllText((Resolve-Path (Join-Path $SourceDir $name)), [Text.Encoding]::UTF8)
    $rx = [regex]'(?s)# region BRAND.*?# endregion BRAND'
    if ($rx.Matches($src).Count -ne 1) { throw "$name must contain exactly one BRAND region" }
    $out = $rx.Replace($src, [Text.RegularExpressions.MatchEvaluator] { param($m) $block })
    $out = $out.Replace("`r`n", "`n").Replace("`n", "`r`n")
    [IO.File]::WriteAllText((Join-Path $OutDir $name), $out, $utf8Bom)
}

# Program icon (taskbar, Start menu, Explorer)
$iconBytes = Get-IconFile $cfg.icon
$iconOut = ''
if ($iconBytes) { [IO.File]::WriteAllBytes((Join-Path $OutDir 'app.ico'), $iconBytes); $iconOut = 'app.ico' }

# Metadata for the compiler (file properties shown in Windows)
$meta = [ordered]@{
    edition = $cfg.edition; packageName = $cfg.packageName; productName = $cfg.productName
    company = $fileCompany; copyright = $fileCopyright; dataFolder = $cfg.dataFolder; taskName = $cfg.taskName
    credit = $cfg.credit; showCredit = $showCredit; showAbout = $showAbout; iconFile = $iconOut
}
[IO.File]::WriteAllText((Join-Path $OutDir 'edition.json'), (ConvertTo-Json $meta), (New-Object Text.UTF8Encoding($false)))
Write-Host "Built $($cfg.edition) edition into $OutDir"
