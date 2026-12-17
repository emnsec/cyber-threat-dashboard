# Cyber Threat Dashboard - Mailer
# Copyright (c) 2026 EMN Security LLC. https://emnsecurity.com
# SPDX-License-Identifier: MIT
# See LICENSE for terms. Unauthorized copying or distribution is prohibited.
<#
.SYNOPSIS
  Cyber Threat Dashboard - Mailer: pick articles and email them to your
  recipient groups through your internal mail relay.

.DESCRIPTION
  Reads the data saved by the dashboard (CyberThreatDashboard.exe or
  "Cyber Dashboard.cmd"), lets you filter and tick articles, choose a recipient
  group, preview, send a test to yourself, and send.

  Nothing is sent without your confirmation. The Mailer opens no network
  listener; it only makes outbound connections to the relay you configure.

  Easiest use: double-click CyberDashboardMailer.exe or "Cyber Dashboard Mailer.cmd".

.PARAMETER SelfTest
  Build check for the automated pipeline: loads the saved data, builds an email,
  sends it to a test mail server, builds the window without showing it, and
  writes the result to mailer-selftest.txt.

.NOTES
  Works in Windows PowerShell 5.1 (built into Windows 10/11) and PowerShell 7.
  Author: EMN Security LLC (https://emnsecurity.com). Copyright (c) 2026. Licensed under the MIT License (see LICENSE).
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$TestSmtpHost = '127.0.0.1',
    [ValidateRange(1, 65535)]
    [int]$TestSmtpPort = 2525,
    [string]$TestRecipient = 'selftest@example.test',
    [string]$TestLogo = ''
)

# ---------------------------------------------------------------------------
# SECURITY MODEL (summary - see SECURITY.md)
#  * No listener: the Mailer is a desktop window; nothing on the network or in
#    a browser can trigger a send. Every send needs your click + confirmation.
#  * Recipients are parsed strictly (no display names, no header tricks) and can
#    be restricted to approved domains, so a typo can't mail outside your organization.
#  * All article text is HTML-encoded; links must be absolute http(s); the email
#    has no scripts, remote images, or tracking. The subject is stripped of line
#    breaks and control characters (no header injection).
#  * Relay connection is encrypted (STARTTLS) with certificate checks by default.
#  * Each send is written to an audit log; a send history prevents repeats.
#  * Settings hold no passwords (IP-allowed relay).
#  * The optional logo is checked (PNG/JPEG only, size-limited), copied into the
#    app's folder, and embedded in the email - never loaded from the internet.
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'

# region BRAND - replaced for each edition by build/Build-Edition.ps1 (see brands/)
$Brand = @{
    Edition        = 'Standard'
    ProductName    = 'Cyber Threat Dashboard'
    DataFolder     = 'CyberThreatDashboard'
    TaskName       = 'CyberThreatDashboard'
    Company        = 'EMN Security LLC'
    Copyright      = '© 2026 EMN Security LLC. MIT License.'
    Credit         = 'Developed by EMN Security'
    CreditUrl      = ''
    Contact        = ''
    Tagline        = ''
    ShowCredit     = $true      # credit line on the page / About button in the Mailer
    ShowAbout      = $true
    DashLogo       = ''
    DashLogoAlt    = ''
    DashFavicon    = ''           # .ico (base64) for the page / app-window icon
    DashLogoHeight = 40
    DashFont       = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
    DashMonoFont   = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
    DashFonts      = @()
    Theme          = @{
        scheme = 'dark'; hpad = '12px 20px'
        bg = '#0d1117'; panel = '#161b22'; panel2 = '#1c2330'; line = '#30363d'
        text = '#e6edf3'; text2 = '#c9d1d9'; muted = '#8b949e'; accent = '#58a6ff'; accent2 = '#30363d'
        crit = '#f85149'; high = '#f0883e'; med = '#d29922'; low = '#3fb950'; sevtext = '#0d1117'
        new = '#a371f7'; newtext = '#a371f7'; headerbg = '#161b22'; headertext = '#e6edf3'; headermuted = '#8b949e'
    }
    EmailLogo      = ''
    EmailLogoAlt   = ''
    EmailFont      = "Roboto, 'Segoe UI', Arial, Helvetica, sans-serif"
    Email          = @{
        band = '#182F4A'; bandText = '#FFFFFF'; eyebrow = '#6BC62F'; stripe = '#6BC62F'; heading = '#24519D'
        title = '#182F4A'; panel = '#F2F1F0'; muted = '#4D5F73'; rule = '#E3E1DE'; footerCredit = ''; footerUrl = ''
    }
}
# endregion BRAND

$baseDir = $env:LOCALAPPDATA
if (-not $baseDir) { $baseDir = [IO.Path]::GetTempPath() }
$DataDir      = Join-Path $baseDir $Brand.DataFolder      # same folder as this edition's dashboard
$DataFile     = Join-Path $DataDir 'data.json'
$SettingsFile = Join-Path $DataDir 'mailer-settings.json'
$SentLogFile  = Join-Path $DataDir 'mailer-sent.json'
$AuditLog     = Join-Path $DataDir 'mailer.log'
$PreviewFile  = Join-Path $DataDir 'mailer-preview.html'
$SelfTestFile = Join-Path $DataDir 'mailer-selftest.txt'
$LogoBaseName = Join-Path $DataDir 'mailer-logo'      # + .png / .jpg
$MaxLogoBytes = 512KB
$LogoCid      = 'brandlogo'
$BrandLogoFile = Join-Path $DataDir 'brand-logo.png'     # the edition's built-in logo, written on demand

$MaxItemsPerEmail = 100
$MaxSentHistory   = 5000
$NoGroupLabel     = '(No group - use the addresses on the right)'

$KindInfo = [ordered]@{
    kev      = @{ Label = 'Exploited vuln'; Section = 'Actively exploited vulnerabilities (CISA KEV)'; Order = 1 }
    cves     = @{ Label = 'New CVE';        Section = 'New high and critical CVEs';                    Order = 2 }
    breaches = @{ Label = 'Data breach';    Section = 'Data breaches';                                 Order = 3 }
    news     = @{ Label = 'News';           Section = 'News';                                          Order = 4 }
}
$PreferredTags = @('Education', 'Ransomware', 'Exploited (KEV)', 'CISA Advisory', 'ICS/OT', 'Ransomware use', 'Zero-day', 'Breach',
                   'Phishing', 'Nation-state', 'Government', 'Healthcare', 'Privacy', 'Vulnerability')

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function V($Obj, [string]$Key) {
    # Safe lookup on parsed JSON (Windows PowerShell 5.1: Dictionary; PowerShell 7: Hashtable)
    if ($null -eq $Obj) { return }
    if ($Obj -is [Collections.Generic.IDictionary[string, object]]) {
        if ($Obj.ContainsKey($Key)) { $Obj[$Key] }
    } elseif ($Obj -is [Collections.IDictionary]) {
        if ($Obj.Contains($Key)) { $Obj[$Key] }
    }
}

function ConvertFrom-JsonText([string]$Text) {
    $Text = $Text.TrimStart([char]0xFEFF)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return , (ConvertFrom-Json -InputObject $Text -AsHashtable -NoEnumerate)
    }
    Add-Type -AssemblyName System.Web.Extensions
    $js = New-Object Web.Script.Serialization.JavaScriptSerializer
    $js.MaxJsonLength = [int]::MaxValue
    return , ($js.DeserializeObject($Text))
}

function ConvertTo-IsoString($Value) {
    # PowerShell 7 turns ISO date strings into DateTime while parsing JSON; normalise back
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
    return [string]$Value
}

function Get-ItemDate([string]$Iso) {
    if ([string]::IsNullOrWhiteSpace($Iso)) { return $null }
    $d = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($Iso, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    return $null
}

function Format-ItemDate([string]$Iso) {
    $d = Get-ItemDate $Iso
    if ($null -eq $d) { return '' }
    return $d.ToLocalTime().ToString('MMM d, yyyy', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SafeLink([string]$Link) {
    if ([string]::IsNullOrWhiteSpace($Link)) { return '' }
    $u = $null
    if ([Uri]::TryCreate($Link.Trim(), [UriKind]::Absolute, [ref]$u) -and ($u.Scheme -eq 'https' -or $u.Scheme -eq 'http')) {
        return $u.AbsoluteUri
    }
    return ''
}

function Get-SafeHeaderText([string]$Text, [int]$Max = 200) {
    # Subjects/names: no line breaks or control characters (prevents header injection)
    if ($null -eq $Text) { return '' }
    $t = [regex]::Replace($Text, '[\x00-\x1F\x7F  ]+', ' ')
    $t = [regex]::Replace($t, '\s{2,}', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).TrimEnd() }
    return $t
}

function ConvertTo-HtmlText([string]$Text) { return [Net.WebUtility]::HtmlEncode([string]$Text) }

function Write-FileAtomic([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText("$Path.tmp", $Text, (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath "$Path.tmp" -Destination $Path -Force
}

# ---------------------------------------------------------------------------
# Settings (no secrets: the relay is IP-allowed)
# ---------------------------------------------------------------------------
function Get-DefaultSetting {
    return [ordered]@{
        SmtpHost       = ''
        SmtpPort       = 25
        RequireTls     = $true
        FromAddress    = ''
        FromName       = 'Cyber Threat Briefing'
        MyAddress      = ''
        AllowedDomains = [string[]]@()
        Groups         = @()
        LogoFile       = ''
        LogoAlt        = ''
    }
}

function Read-MailerSetting {
    $s = Get-DefaultSetting
    if (Test-Path -LiteralPath $SettingsFile) {
        try {
            $j = ConvertFrom-JsonText ([IO.File]::ReadAllText($SettingsFile, [Text.Encoding]::UTF8))
            foreach ($k in 'SmtpHost', 'FromAddress', 'FromName', 'MyAddress', 'LogoFile', 'LogoAlt') {
                $v = V $j $k; if ($null -ne $v) { $s[$k] = [string]$v }
            }
            $port = V $j 'SmtpPort'; if ($null -ne $port) { $s.SmtpPort = [int]$port }
            $tls = V $j 'RequireTls'; if ($null -ne $tls) { $s.RequireTls = [bool]$tls }
            $s.AllowedDomains = [string[]]@(@(V $j 'AllowedDomains') | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $groups = New-Object Collections.Generic.List[object]
            foreach ($g in @(V $j 'Groups')) {
                $name = [string](V $g 'Name')
                if ($name) { $groups.Add([pscustomobject]@{ Name = $name; Addresses = [string](V $g 'Addresses') }) }
            }
            $s.Groups = $groups.ToArray()
        } catch {
            # Unreadable settings: start from defaults rather than fail
            $null = $_
        }
    }
    return $s
}

function Save-MailerSetting($Settings) {
    $out = [ordered]@{
        SmtpHost       = [string]$Settings.SmtpHost
        SmtpPort       = [int]$Settings.SmtpPort
        RequireTls     = [bool]$Settings.RequireTls
        FromAddress    = [string]$Settings.FromAddress
        FromName       = [string]$Settings.FromName
        MyAddress      = [string]$Settings.MyAddress
        AllowedDomains = [string[]]@($Settings.AllowedDomains)
        Groups         = @(@($Settings.Groups) | ForEach-Object { [ordered]@{ Name = $_.Name; Addresses = $_.Addresses } })
        LogoFile       = [string]$Settings.LogoFile
        LogoAlt        = [string]$Settings.LogoAlt
    }
    Write-FileAtomic $SettingsFile (ConvertTo-Json -InputObject $out -Depth 5)
}

# ---------------------------------------------------------------------------
# Recipients
# ---------------------------------------------------------------------------
function Get-NormalizedDomain($Domains) {
    return [string[]]@(@($Domains) | ForEach-Object { ([string]$_).Trim().TrimStart('@').ToLowerInvariant() } | Where-Object { $_ })
}

function Test-DomainAllowed([string]$HostName, $AllowedDomains) {
    $allowed = Get-NormalizedDomain $AllowedDomains
    if ($allowed.Count -eq 0) { return $true }
    $h = $HostName.ToLowerInvariant()
    foreach ($d in $allowed) { if ($h -eq $d -or $h.EndsWith(".$d")) { return $true } }
    return $false
}

function Get-RecipientList([string]$Text, $AllowedDomains) {
    # Plain addresses only, separated by ; , or spaces. Display names and anything
    # unusual are rejected so nothing can smuggle extra headers or recipients.
    $good = New-Object Collections.Generic.List[string]
    $bad = New-Object Collections.Generic.List[string]
    foreach ($p in ([string]$Text -split '[;,\s]+')) {
        $p = $p.Trim()
        if (-not $p) { continue }
        $m = $null
        try { $m = New-Object Net.Mail.MailAddress($p) } catch { $m = $null }
        if ($null -eq $m -or $m.Address -ne $p -or $p -notmatch '^[^@\s<>"]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') {
            $bad.Add($p); continue
        }
        if (-not (Test-DomainAllowed $m.Host $AllowedDomains)) { $bad.Add("$p (outside allowed domains)"); continue }
        if (-not ($good -contains $m.Address)) { $good.Add($m.Address) }
    }
    return [pscustomobject]@{ Good = [string[]]$good.ToArray(); Bad = [string[]]$bad.ToArray() }
}

# ---------------------------------------------------------------------------
# Dashboard data
# ---------------------------------------------------------------------------
function Read-DashboardData {
    if (-not (Test-Path -LiteralPath $DataFile)) { return $null }
    $raw = ConvertFrom-JsonText ([IO.File]::ReadAllText($DataFile, [Text.Encoding]::UTF8))
    $items = New-Object Collections.Generic.List[object]
    $seen = New-Object 'Collections.Generic.HashSet[string]'
    foreach ($kind in $KindInfo.Keys) {   # breaches before news: a breach story is kept as a breach
        foreach ($it in @(V $raw $kind)) {
            if ($null -eq $it) { continue }
            $link = Get-SafeLink ([string](V $it 'link'))
            $id = [string](V $it 'id')
            $key = $link; if (-not $key) { $key = $id }
            if (-not $key -or -not $seen.Add($key)) { continue }
            $scoreRaw = V $it 'score'
            $score = $null; if ($null -ne $scoreRaw) { $score = [double]$scoreRaw }
            $tags = [string[]]@(@(V $it 'tags') | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $items.Add([pscustomobject]@{
                Key       = $key
                Kind      = $kind
                KindLabel = $KindInfo[$kind].Label
                Order     = $KindInfo[$kind].Order
                Title     = [string](V $it 'title')
                Link      = $link
                Summary   = [string](V $it 'summary')
                Source    = [string](V $it 'source')
                Date      = ConvertTo-IsoString (V $it 'date')
                Severity  = [string](V $it 'severity')
                Score     = $score
                Tags      = $tags
                Extra     = [string](V $it 'extra')
            })
        }
    }
    return [pscustomobject]@{ Updated = ConvertTo-IsoString (V $raw 'updated'); Items = $items.ToArray() }
}

# ---------------------------------------------------------------------------
# Send history + audit log
# ---------------------------------------------------------------------------
function Get-GroupKey([string]$GroupName) {
    if (-not $GroupName -or $GroupName -eq $NoGroupLabel) { return '(custom)' }
    return $GroupName.Trim().ToLowerInvariant()
}

function Read-SentHistory {
    $list = New-Object Collections.Generic.List[object]
    if (Test-Path -LiteralPath $SentLogFile) {
        try {
            foreach ($e in @(ConvertFrom-JsonText ([IO.File]::ReadAllText($SentLogFile, [Text.Encoding]::UTF8)))) {
                foreach ($x in @($e)) {
                    $k = [string](V $x 'key'); $g = [string](V $x 'group')
                    if ($k -and $g) { $list.Add([ordered]@{ key = $k; group = $g; sentAt = ConvertTo-IsoString (V $x 'sentAt') }) }
                }
            }
        } catch { $null = $_ }
    }
    return , $list
}

function Get-SentSet($History) {
    $set = New-Object 'Collections.Generic.HashSet[string]'
    foreach ($e in $History) { $null = $set.Add("$($e.group)|$($e.key)") }
    return , $set
}

function Add-SentHistory([string[]]$Keys, [string]$GroupKey) {
    $hist = Read-SentHistory
    $now = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    foreach ($k in $Keys) { $hist.Add([ordered]@{ key = $k; group = $GroupKey; sentAt = $now }) }
    if ($hist.Count -gt $MaxSentHistory) { $hist.RemoveRange(0, $hist.Count - $MaxSentHistory) }
    Write-FileAtomic $SentLogFile (ConvertTo-Json -InputObject @($hist.ToArray()) -Depth 3 -Compress)
}

function Write-Audit([string]$Result, [string[]]$To, [int]$Count, [string]$Subject) {
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    $clean = { param($s) [regex]::Replace([string]$s, '[\x00-\x1F\x7F]+', ' ') }
    $line = "{0}`tuser={1}`tresult={2}`titems={3}`tto={4}`tsubject={5}" -f `
        [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"), (& $clean ([Environment]::UserName)),
        (& $clean $Result), $Count, (& $clean ($To -join ',')), (& $clean $Subject)
    Add-Content -LiteralPath $AuditLog -Value $line -Encoding UTF8
}

# ---------------------------------------------------------------------------
# Logo (optional; PNG or JPEG, embedded in the email)
# ---------------------------------------------------------------------------
function Get-LogoInfo([string]$Path) {
    # Reads only the image header: type and pixel size. Throws on anything else.
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Logo file not found.' }
    $len = (Get-Item -LiteralPath $Path).Length
    if ($len -gt $MaxLogoBytes) { throw "The logo is too large ($([Math]::Round($len / 1KB)) KB). Please use a PNG or JPEG under $($MaxLogoBytes / 1KB) KB." }
    $b = [IO.File]::ReadAllBytes($Path)
    $be = { param($i, $n) $v = 0; for ($k = 0; $k -lt $n; $k++) { $v = ($v * 256) + $b[$i + $k] }; $v }
    $type = $null; $w = 0; $h = 0
    if ($b.Length -gt 24 -and $b[0] -eq 0x89 -and $b[1] -eq 0x50 -and $b[2] -eq 0x4E -and $b[3] -eq 0x47) {
        $type = 'image/png'; $w = & $be 16 4; $h = & $be 20 4
    } elseif ($b.Length -gt 4 -and $b[0] -eq 0xFF -and $b[1] -eq 0xD8) {
        $type = 'image/jpeg'; $i = 2
        while ($i + 9 -lt $b.Length) {
            if ($b[$i] -ne 0xFF) { $i++; continue }
            $m = $b[$i + 1]
            if ($m -ge 0xC0 -and $m -le 0xCF -and $m -ne 0xC4 -and $m -ne 0xC8 -and $m -ne 0xCC) { $h = & $be ($i + 5) 2; $w = & $be ($i + 7) 2; break }
            if ($m -eq 0xD8 -or $m -eq 0x01 -or ($m -ge 0xD0 -and $m -le 0xD7)) { $i += 2; continue }
            $i += 2 + (& $be ($i + 2) 2)
        }
    }
    if (-not $type) { throw 'The logo must be a PNG or JPEG image.' }
    if ($w -lt 16 -or $h -lt 16 -or $w -gt 4000 -or $h -gt 4000) { throw 'The logo image size is not usable (16 to 4000 pixels per side).' }
    # Shown at most 200 px wide and 56 px tall, keeping its proportions
    $dw = [Math]::Min(200.0, [double]$w)
    $dh = $dw * $h / $w
    if ($dh -gt 56) { $dh = 56.0; $dw = $dh * $w / $h }
    return [pscustomobject]@{ Path = $Path; ContentType = $type; Width = $w; Height = $h
        DisplayWidth = [int][Math]::Round($dw); DisplayHeight = [int][Math]::Round($dh); Src = "cid:$LogoCid"; Alt = 'Logo' }
}

function Get-BrandLogoPath {
    # Writes the edition's built-in logo (embedded in this program) to the app folder when needed
    if (-not $Brand.EmailLogo) { return $null }
    $bytes = [Convert]::FromBase64String($Brand.EmailLogo)
    $current = $null
    if (Test-Path -LiteralPath $BrandLogoFile) { $current = [IO.File]::ReadAllBytes($BrandLogoFile) }
    if ($null -eq $current -or [Convert]::ToBase64String($current) -ne $Brand.EmailLogo) {
        if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
        [IO.File]::WriteAllBytes($BrandLogoFile, $bytes)
    }
    return $BrandLogoFile
}

function Get-ConfiguredLogo($Settings) {
    # LogoFile: '' = the edition's built-in logo, 'none' = no logo, otherwise a file you chose
    $file = [string]$Settings.LogoFile
    $alt = Get-SafeHeaderText ([string]$Settings.LogoAlt) 80
    if ($file -eq 'none') { return $null }
    if (-not $file) {
        try { $file = Get-BrandLogoPath } catch { return $null }
        if (-not $file) { return $null }
        if (-not $alt) { $alt = Get-SafeHeaderText ([string]$Brand.EmailLogoAlt) 80 }
    }
    try { $l = Get-LogoInfo $file } catch { return $null }
    if ($alt) { $l.Alt = $alt }
    return $l
}

function Install-Logo([string]$Source) {
    # Validates, then copies the logo into the app folder (later changes to the original don't matter)
    $info = Get-LogoInfo $Source
    $ext = '.png'; if ($info.ContentType -eq 'image/jpeg') { $ext = '.jpg' }
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    $dest = "$LogoBaseName$ext"
    $same = [IO.Path]::GetFullPath($Source) -eq [IO.Path]::GetFullPath($dest)
    foreach ($old in "$LogoBaseName.png", "$LogoBaseName.jpg") {
        if ($old -ne $dest -and (Test-Path -LiteralPath $old)) { Remove-Item -LiteralPath $old -Force }
    }
    if (-not $same) { Copy-Item -LiteralPath $Source -Destination $dest -Force }
    return $dest
}

# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------
function Get-DefaultSubject([int]$Count) {
    $date = (Get-Date).ToString('MMM d, yyyy', [Globalization.CultureInfo]::InvariantCulture)
    $noun = 'items'; if ($Count -eq 1) { $noun = 'item' }
    return "Cyber Threat Briefing - $date ($Count $noun)"
}

function New-BriefingEmail {
    param([object[]]$Items, [string]$Intro, [string]$Heading, [string]$FromName, $Logo)
    $sevColor = @{ critical = '#c62828'; high = '#B5530F'; medium = '#8a6d00'; low = '#2e7d32' }
    # Edition palette (see brands/<edition>/brand.json); values are validated as #RRGGBB
    $e = $Brand.Email
    foreach ($k in 'band', 'bandText', 'eyebrow', 'stripe', 'heading', 'title', 'panel', 'muted', 'rule') {
        if ([string]$e[$k] -notmatch '^#[0-9A-Fa-f]{6}$') { throw "Invalid email color: $k" }
    }
    $fontName = [string]$Brand.EmailFont
    if ($fontName -notmatch "^[A-Za-z0-9 ,'-]+$") { throw 'Invalid email font' }
    $font = "font-family:$fontName;"
    $navy = $e.band; $bandText = $e.bandText; $blue = $e.heading; $green = $e.eyebrow; $stripe = $e.stripe
    $titleColor = $e.title; $panel = $e.panel; $muted = $e.muted; $rule = $e.rule
    $html = New-Object Text.StringBuilder
    $text = New-Object Text.StringBuilder
    $h = ConvertTo-HtmlText $Heading

    [void]$html.Append("<!doctype html><html><head><meta charset=`"utf-8`"><meta name=`"viewport`" content=`"width=device-width,initial-scale=1`"><title>$h</title></head>")
    [void]$html.Append("<body style=`"margin:0;padding:0;background:$panel;`">")
    [void]$html.Append("<table role=`"presentation`" width=`"100%`" cellpadding=`"0`" cellspacing=`"0`" style=`"background:$panel;`"><tr><td align=`"center`" style=`"padding:24px 12px;`">")
    [void]$html.Append("<table role=`"presentation`" width=`"640`" cellpadding=`"0`" cellspacing=`"0`" style=`"width:100%;max-width:640px;background:#ffffff;border:1px solid $rule;`">")
    if ($Logo) {
        # Logo on white only, never on the dark band; generous clear space on every side
        [void]$html.Append("<tr><td style=`"background:#ffffff;padding:36px 32px 36px;`">")
        [void]$html.Append("<img src=`"$(ConvertTo-HtmlText $Logo.Src)`" width=`"$([int]$Logo.DisplayWidth)`" height=`"$([int]$Logo.DisplayHeight)`" alt=`"$(ConvertTo-HtmlText $Logo.Alt)`" style=`"display:block;border:0;width:$([int]$Logo.DisplayWidth)px;height:$([int]$Logo.DisplayHeight)px;`"></td></tr>")
    }
    [void]$html.Append("<tr><td style=`"background:$navy;padding:22px 32px;$font`">")
    [void]$html.Append("<div style=`"font-size:12px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:$green;`">Cyber Threat Briefing</div>")
    [void]$html.Append("<div style=`"font-size:22px;font-weight:700;line-height:1.3;color:$bandText;margin-top:4px;`">$h</div></td></tr>")
    [void]$html.Append("<tr><td style=`"background:$stripe;height:4px;line-height:4px;font-size:4px;`">&nbsp;</td></tr>")
    [void]$text.AppendLine($Heading).AppendLine(('=' * [Math]::Min(70, [Math]::Max(10, $Heading.Length)))).AppendLine()

    $intro = [string]$Intro
    if ($intro.Trim()) {
        $introHtml = (ConvertTo-HtmlText $intro.Trim()) -replace "`r?`n", '<br>'
        [void]$html.Append("<tr><td style=`"padding:22px 32px 4px;font-size:14px;line-height:1.5;color:#1f2937;$font`">$introHtml</td></tr>")
        [void]$text.AppendLine($intro.Trim()).AppendLine()
    }

    foreach ($kind in $KindInfo.Keys) {
        $group = @($Items | Where-Object { $_.Kind -eq $kind })
        if ($group.Count -eq 0) { continue }
        $section = "$($KindInfo[$kind].Section) ($($group.Count))"
        [void]$html.Append("<tr><td style=`"padding:22px 32px 6px;border-top:1px solid $rule;font-size:13px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;color:$blue;$font`">$(ConvertTo-HtmlText $section)</td></tr>")
        [void]$text.AppendLine("--- $section ---").AppendLine()
        foreach ($it in $group) {
            $title = ConvertTo-HtmlText $it.Title
            $link = Get-SafeLink $it.Link
            $titleHtml = $title
            if ($link) { $titleHtml = "<a href=`"$(ConvertTo-HtmlText $link)`" style=`"color:$blue;text-decoration:none;`">$title</a>" }
            $badge = ''
            if ($it.Severity -and $sevColor.ContainsKey($it.Severity)) {
                $label = $it.Severity.ToUpperInvariant()
                if ($null -ne $it.Score) { $label += ' ' + ([double]$it.Score).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
                $badge = "<span style=`"display:inline-block;background:$($sevColor[$it.Severity]);color:#fff;font-size:11px;font-weight:700;padding:1px 7px;border-radius:4px;margin-right:6px;`">$(ConvertTo-HtmlText $label)</span>"
            } elseif ($it.Kind -eq 'kev') {
                $badge = "<span style=`"display:inline-block;background:#c62828;color:#fff;font-size:11px;font-weight:700;padding:1px 7px;border-radius:4px;margin-right:6px;`">EXPLOITED</span>"
            }
            $metaParts = @($it.Source, (Format-ItemDate $it.Date)) | Where-Object { $_ }
            $meta = ConvertTo-HtmlText ($metaParts -join ' | ')
            $tags = @($it.Tags | Where-Object { $_ -notmatch '^CWE-' } | Select-Object -First 5)
            if ($tags.Count -gt 0) { $meta += ' | ' + (ConvertTo-HtmlText ($tags -join ', ')) }
            [void]$html.Append("<tr><td style=`"padding:10px 32px 12px;$font`">")
            [void]$html.Append("<div style=`"font-size:15px;font-weight:700;line-height:1.35;color:$titleColor;`">$badge$titleHtml</div>")
            [void]$html.Append("<div style=`"font-size:12px;color:$muted;margin-top:3px;`">$meta</div>")
            if ($it.Summary) { [void]$html.Append("<div style=`"font-size:14px;line-height:1.5;color:#1f2937;margin-top:6px;`">$(ConvertTo-HtmlText $it.Summary)</div>") }
            if ($it.Extra) { [void]$html.Append("<div style=`"font-size:12px;color:$muted;margin-top:4px;`">$(ConvertTo-HtmlText $it.Extra)</div>") }
            [void]$html.Append("</td></tr>")

            $sevText = ''
            if ($it.Severity) { $sevText = "[$($it.Severity.ToUpperInvariant())] " } elseif ($it.Kind -eq 'kev') { $sevText = '[EXPLOITED] ' }
            [void]$text.AppendLine("* $sevText$($it.Title)")
            [void]$text.AppendLine("  $($metaParts -join ' | ')")
            if ($it.Summary) { [void]$text.AppendLine("  $($it.Summary)") }
            if ($it.Extra) { [void]$text.AppendLine("  $($it.Extra)") }
            if ($link) { [void]$text.AppendLine("  $link") }
            [void]$text.AppendLine()
        }
    }

    $footer = 'Compiled from public sources (security news sites, CISA Known Exploited Vulnerabilities, NVD, Have I Been Pwned). Verify details with the original source before acting.'
    if ($FromName) { $footer += " Sent by $FromName." }
    $creditHtml = ''
    $creditText = ''
    if ($e.footerCredit) {
        $creditHtml = '<br>' + (ConvertTo-HtmlText ([string]$e.footerCredit))
        $creditText = [string]$e.footerCredit
        $u = Get-SafeLink ([string]$e.footerUrl)
        if ($u) {
            $creditHtml += " &middot; <a href=`"$(ConvertTo-HtmlText $u)`" style=`"color:$blue;text-decoration:none;`">$(ConvertTo-HtmlText ([Uri]$u).Host)</a>"
            $creditText += " - $u"
        }
    }
    [void]$html.Append("<tr><td style=`"padding:18px 32px 22px;background:$panel;border-top:1px solid $rule;font-size:12px;line-height:1.5;color:$muted;$font`">$(ConvertTo-HtmlText $footer)$creditHtml</td></tr>")
    [void]$html.Append("</table></td></tr></table></body></html>")
    [void]$text.AppendLine('--').AppendLine($footer)
    if ($creditText) { [void]$text.AppendLine($creditText) }

    return [pscustomobject]@{ Html = $html.ToString(); Text = $text.ToString(); Count = @($Items).Count }
}

function Send-Briefing {
    param($Settings, [string[]]$To, [string]$Subject, [string]$Html, [string]$Text, [switch]$Bcc, $Logo)
    if (-not $To -or $To.Count -eq 0) { throw 'No recipients.' }
    $msg = New-Object Net.Mail.MailMessage
    $smtp = $null
    try {
        $msg.From = New-Object Net.Mail.MailAddress([string]$Settings.FromAddress, (Get-SafeHeaderText ([string]$Settings.FromName) 80))
        if ($Bcc) {
            $msg.To.Add($msg.From)
            foreach ($a in $To) { $msg.Bcc.Add($a) }
        } else {
            foreach ($a in $To) { $msg.To.Add($a) }
        }
        $msg.Subject = Get-SafeHeaderText $Subject
        $msg.SubjectEncoding = [Text.Encoding]::UTF8
        $msg.HeadersEncoding = [Text.Encoding]::UTF8
        $plain = [Net.Mail.AlternateView]::CreateAlternateViewFromString($Text, [Text.Encoding]::UTF8, 'text/plain')
        $rich = [Net.Mail.AlternateView]::CreateAlternateViewFromString($Html, [Text.Encoding]::UTF8, 'text/html')
        if ($Logo) {
            # Embedded (cid:) image: shows without "download pictures" and can't be used to track opens
            $res = New-Object Net.Mail.LinkedResource($Logo.Path, $Logo.ContentType)
            $res.ContentId = $LogoCid
            $res.TransferEncoding = [Net.Mime.TransferEncoding]::Base64
            $rich.LinkedResources.Add($res)
        }
        $msg.AlternateViews.Add($plain)
        $msg.AlternateViews.Add($rich)

        $smtp = New-Object Net.Mail.SmtpClient([string]$Settings.SmtpHost, [int]$Settings.SmtpPort)
        $smtp.EnableSsl = [bool]$Settings.RequireTls        # STARTTLS; certificate is validated
        $smtp.UseDefaultCredentials = $false               # IP-allowed relay: no login is sent
        $smtp.Credentials = $null
        $smtp.DeliveryMethod = [Net.Mail.SmtpDeliveryMethod]::Network
        $smtp.Timeout = 60000
        $smtp.Send($msg)
    } finally {
        $msg.Dispose()
        if ($smtp) { $smtp.Dispose() }
    }
}

# ---------------------------------------------------------------------------
# Locating the dashboard program (for "Refresh data")
# ---------------------------------------------------------------------------
function Get-SelfInfo {
    $hostExe = (Get-Process -Id $PID).Path
    $compiled = -not $PSCommandPath -or ((Split-Path $hostExe -Leaf) -notmatch '^(powershell|pwsh)(\.exe)?$')
    $dir = $PSScriptRoot
    if ($compiled) { $dir = Split-Path -Parent $hostExe }
    return [pscustomobject]@{ HostExe = $hostExe; Compiled = $compiled; Dir = $dir }
}

function Find-DashboardProgram {
    $self = Get-SelfInfo
    foreach ($dir in @($self.Dir, (Join-Path $DataDir 'app'))) {
        if (-not $dir) { continue }
        foreach ($name in 'CyberThreatDashboard.exe', 'CyberDashboard.ps1') {
            $p = Join-Path $dir $name
            if (Test-Path -LiteralPath $p) { return $p }
        }
    }
    return $null
}

# Allow dot-sourcing for testing without running anything
if ($MyInvocation.InvocationName -eq '.') { return }

# ===========================================================================
# Window (Windows Forms)
# ===========================================================================
# Window/taskbar icon: the edition's multi-size icon, loaded at the size this display needs
# (Windows' own lookup only returns a 32 px icon, which gets stretched on scaled displays)
function Get-BrandIcon([string]$FallbackExe) {
    try {
        if ($Brand.DashFavicon) {
            $ms = New-Object IO.MemoryStream(, [Convert]::FromBase64String($Brand.DashFavicon))
            return New-Object Drawing.Icon($ms, [Windows.Forms.SystemInformation]::IconSize)
        }
    } catch { $null = $_ }
    try { if ($FallbackExe) { return [Drawing.Icon]::ExtractAssociatedIcon($FallbackExe) } } catch { $null = $_ }
    return $null
}

# ---------------------------------------------------------------------------
# Edition look: colors from the brand theme (validated), logo header band
# ---------------------------------------------------------------------------
function Get-ThemeHex([string]$Key, [string]$Fallback) {
    $v = [string]$Brand.Theme[$Key]
    if ($v -match '^#[0-9A-Fa-f]{6}$') { return $v }
    return $Fallback
}

function Get-MailerPalette {
    $dark = ([string]$Brand.Theme['scheme']) -ne 'light'
    $bg = Get-ThemeHex 'bg' '#0d1117'
    $accent = Get-ThemeHex 'accent' '#58a6ff'
    $btnTextDefault = '#FFFFFF'; if ($dark) { $btnTextDefault = $bg }
    $c = { param($hex) [Drawing.ColorTranslator]::FromHtml($hex) }
    return @{
        Dark        = $dark
        Bg          = & $c $bg
        Panel       = & $c (Get-ThemeHex 'panel' '#161b22')
        Panel2      = & $c (Get-ThemeHex 'panel2' '#1c2330')
        Line        = & $c (Get-ThemeHex 'line' '#30363d')
        Text        = & $c (Get-ThemeHex 'text' '#e6edf3')
        Muted       = & $c (Get-ThemeHex 'muted' '#8b949e')
        HeaderBg    = & $c (Get-ThemeHex 'headerbg' (Get-ThemeHex 'panel' '#161b22'))
        HeaderText  = & $c (Get-ThemeHex 'headertext' (Get-ThemeHex 'text' '#e6edf3'))
        HeaderMuted = & $c (Get-ThemeHex 'headermuted' (Get-ThemeHex 'muted' '#8b949e'))
        BtnBg       = & $c (Get-ThemeHex 'btnbg' $accent)
        BtnText     = & $c (Get-ThemeHex 'btntext' $btnTextDefault)
    }
}

function Set-MailerTheme($Control, $P) {
    $c = $Control
    if ($c.Tag -eq 'header') { return }       # the header band is colored when it is built
    if ($c -is [Windows.Forms.Button]) {
        $c.FlatStyle = 'Flat'; $c.UseVisualStyleBackColor = $false
        if ($c.Tag -eq 'primary') {
            $c.BackColor = $P.BtnBg; $c.ForeColor = $P.BtnText; $c.FlatAppearance.BorderColor = $P.BtnBg
        } else {
            $c.BackColor = $P.Panel2; $c.ForeColor = $P.Text; $c.FlatAppearance.BorderColor = $P.Line
        }
    } elseif ($c -is [Windows.Forms.TextBoxBase]) {
        $c.BorderStyle = 'FixedSingle'; $c.ForeColor = $P.Text
        if ($c.ReadOnly) { $c.BackColor = $P.Panel2 } else { $c.BackColor = $P.Panel }
    } elseif ($c -is [Windows.Forms.ListBox] -or $c -is [Windows.Forms.NumericUpDown]) {
        $c.BorderStyle = 'FixedSingle'; $c.BackColor = $P.Panel; $c.ForeColor = $P.Text
    } elseif ($c -is [Windows.Forms.ComboBox]) {
        $c.FlatStyle = 'Flat'; $c.BackColor = $P.Panel; $c.ForeColor = $P.Text
    } elseif ($c -is [Windows.Forms.ListView]) {
        $c.BorderStyle = 'FixedSingle'; $c.BackColor = $P.Panel; $c.ForeColor = $P.Text
        $c.OwnerDraw = $true      # only the column headers are drawn here; rows use the default drawing
        $c.Add_DrawColumnHeader({
            param($s, $e)
            $pal = $script:MailerPalette
            $b = New-Object Drawing.SolidBrush($pal.Panel2); $e.Graphics.FillRectangle($b, $e.Bounds); $b.Dispose()
            $pen = New-Object Drawing.Pen($pal.Line)
            $e.Graphics.DrawLine($pen, $e.Bounds.Left, $e.Bounds.Bottom - 1, $e.Bounds.Right, $e.Bounds.Bottom - 1)
            $e.Graphics.DrawLine($pen, $e.Bounds.Right - 1, $e.Bounds.Top + 4, $e.Bounds.Right - 1, $e.Bounds.Bottom - 5)
            $pen.Dispose()
            $r = New-Object Drawing.Rectangle(($e.Bounds.X + 6), $e.Bounds.Y, [Math]::Max(0, $e.Bounds.Width - 10), $e.Bounds.Height)
            [Windows.Forms.TextRenderer]::DrawText($e.Graphics, $e.Header.Text, $s.Font, $r, $pal.Muted,
                [Windows.Forms.TextFormatFlags]'Left, VerticalCenter, EndEllipsis, SingleLine')
        })
        $c.Add_DrawItem({ param($s, $e) $e.DrawDefault = $true })
        $c.Add_DrawSubItem({ param($s, $e) $e.DrawDefault = $true })
    } elseif ($c -is [Windows.Forms.DataGridView]) {
        $c.BackgroundColor = $P.Panel; $c.GridColor = $P.Line; $c.BorderStyle = 'FixedSingle'
        $c.EnableHeadersVisualStyles = $false
        foreach ($st in $c.DefaultCellStyle, $c.ColumnHeadersDefaultCellStyle, $c.RowHeadersDefaultCellStyle) { $st.ForeColor = $P.Text }
        $c.DefaultCellStyle.BackColor = $P.Panel
        $c.DefaultCellStyle.SelectionBackColor = $P.BtnBg; $c.DefaultCellStyle.SelectionForeColor = $P.BtnText
        foreach ($st in $c.ColumnHeadersDefaultCellStyle, $c.RowHeadersDefaultCellStyle) { $st.BackColor = $P.Panel2; $st.SelectionBackColor = $P.Panel2; $st.SelectionForeColor = $P.Text }
    } elseif ($c -is [Windows.Forms.StatusStrip]) {
        $c.RenderMode = 'System'; $c.BackColor = $P.HeaderBg
        foreach ($i in $c.Items) { $i.ForeColor = $P.HeaderMuted }
    } elseif ($c -is [Windows.Forms.Label]) {
        if ($c.ForeColor -eq [Drawing.SystemColors]::GrayText) { $c.ForeColor = $P.Muted } else { $c.ForeColor = $P.Text }
    } elseif ($c -is [Windows.Forms.CheckBox] -or $c -is [Windows.Forms.GroupBox]) {
        $c.ForeColor = $P.Text
    } else {
        $c.BackColor = $P.Bg; $c.ForeColor = $P.Text
    }
    foreach ($child in $c.Controls) { Set-MailerTheme $child $P }
}

function New-MailerHeader($P) {
    $h = New-Object Windows.Forms.Panel
    $h.Dock = 'Top'; $h.Height = 60; $h.BackColor = $P.HeaderBg; $h.Tag = 'header'
    $x = 16
    if ($Brand.DashLogo) {
        try {
            $ms = New-Object IO.MemoryStream(, [Convert]::FromBase64String($Brand.DashLogo))
            $src = [Drawing.Image]::FromStream($ms)
            $img = New-Object Drawing.Bitmap($src); $src.Dispose(); $ms.Dispose()
            $lh = [Math]::Min(34, [Math]::Max(16, [int]$Brand.DashLogoHeight))
            $lw = [int][Math]::Round($img.Width * $lh / [double]$img.Height)
            # Drawn with high-quality scaling at the window's real size (sharp at any display scaling)
            $pic = New-Object Windows.Forms.PictureBox
            $pic.Tag = $img; $pic.BackColor = $P.HeaderBg
            $pic.Add_Paint({
                param($s, $e)
                $e.Graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                $e.Graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
                $e.Graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::HighQuality
                $im = $s.Tag; $cr = $s.ClientRectangle
                $scale = [Math]::Min($cr.Width / [double]$im.Width, $cr.Height / [double]$im.Height)
                $w = [int]($im.Width * $scale); $hh = [int]($im.Height * $scale)
                $e.Graphics.DrawImage($im, (New-Object Drawing.Rectangle([int](($cr.Width - $w) / 2), [int](($cr.Height - $hh) / 2), $w, $hh)))
            })
            $pic.Size = New-Object Drawing.Size($lw, $lh); $pic.Location = New-Object Drawing.Point($x, [int]((60 - $lh) / 2))
            if ($Brand.DashLogoAlt) { $pic.AccessibleName = $Brand.DashLogoAlt }
            $h.Controls.Add($pic)
            $x += $lw + 16
            $sep = New-Object Windows.Forms.Panel
            $sep.BackColor = $P.Line; $sep.Size = New-Object Drawing.Size(1, 30); $sep.Location = New-Object Drawing.Point($x, 15)
            $h.Controls.Add($sep)
            $x += 17
        } catch { $null = $_ }   # a bad logo never stops the Mailer
    }
    $title = New-Object Windows.Forms.Label
    $title.AutoSize = $true; $title.BackColor = $P.HeaderBg; $title.ForeColor = $P.HeaderText
    $title.Font = New-Object Drawing.Font('Segoe UI Semibold', 12)
    $title.Text = "$($Brand.ProductName) - Mailer"
    $title.Location = New-Object Drawing.Point($x, 17)
    $h.Controls.Add($title)
    $rule = New-Object Windows.Forms.Panel
    $rule.Dock = 'Bottom'; $rule.Height = 1; $rule.BackColor = $P.Line
    $h.Controls.Add($rule)
    return $h
}

function New-Label([string]$Text, [switch]$Bold) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $Text; $l.AutoSize = $true
    $l.Margin = New-Object Windows.Forms.Padding(0, 10, 0, 3)
    if ($Bold) { $l.Font = New-Object Drawing.Font($script:ui.Font, [Drawing.FontStyle]::Bold) }
    return $l
}

function Set-Status([string]$Text) {
    $script:ui.Status.Text = $Text
    [Windows.Forms.Application]::DoEvents()
}

function Show-Message([string]$Text, [string]$Title = 'Cyber Dashboard Mailer', [string]$Icon = 'Information') {
    [void][Windows.Forms.MessageBox]::Show($script:ui.Form, $Text, $Title, [Windows.Forms.MessageBoxButtons]::OK,
        [Windows.Forms.MessageBoxIcon]::$Icon)
}

function Get-SelectedGroup {
    $name = [string]$script:ui.Group.SelectedItem
    foreach ($g in @($script:Settings.Groups)) { if ($g.Name -eq $name) { return $g } }
    return $null
}

function Update-GroupList {
    $cmb = $script:ui.Group
    $current = [string]$cmb.SelectedItem
    $cmb.Items.Clear()
    foreach ($g in @($script:Settings.Groups)) { [void]$cmb.Items.Add($g.Name) }
    [void]$cmb.Items.Add($NoGroupLabel)
    $idx = $cmb.Items.IndexOf($current)
    if ($idx -lt 0) { $idx = 0 }
    $cmb.SelectedIndex = $idx
}

function Update-TagList {
    $clb = $script:ui.Tags
    $keep = @($clb.CheckedItems | ForEach-Object { [string]$_ })
    $present = New-Object 'Collections.Generic.HashSet[string]'
    if ($script:Data) { foreach ($it in $script:Data.Items) { foreach ($t in $it.Tags) { $null = $present.Add($t) } } }
    $clb.Items.Clear()
    foreach ($t in $PreferredTags) {
        if ($present.Contains($t)) { $i = $clb.Items.Add($t); if ($keep -contains $t) { $clb.SetItemChecked($i, $true) } }
    }
}

function Get-TickedItem {
    if (-not $script:Data) { return @() }
    return @($script:Data.Items | Where-Object { $script:Checked.Contains($_.Key) } |
        Sort-Object -Property @{ Expression = { $_.Order } }, @{ Expression = { $_.Date }; Descending = $true })
}

function Update-CountLabel {
    $total = $script:Checked.Count
    $shownTicked = 0
    foreach ($li in $script:ui.List.Items) { if ($li.Checked) { $shownTicked++ } }
    $txt = "$total ticked"
    if ($total -gt $shownTicked) { $txt += " ($($total - $shownTicked) hidden by filters - still included)" }
    $script:ui.Count.Text = $txt
}

function Update-MailerList {
    $ui = $script:ui
    $lv = $ui.List
    $kinds = @($ui.Kinds.CheckedIndices | ForEach-Object { @($KindInfo.Keys)[$_] })
    $tags = @($ui.Tags.CheckedItems | ForEach-Object { [string]$_ })
    $minScore = @(0, 7.0, 9.0)[[Math]::Max(0, $ui.Severity.SelectedIndex)]
    $maxAge = @(0, 24, 72, 168, 720)[[Math]::Max(0, $ui.Age.SelectedIndex)]
    $q = $ui.Search.Text.Trim().ToLowerInvariant()
    $groupKey = Get-GroupKey ([string]$ui.Group.SelectedItem)
    $hideSent = $ui.HideSent.Checked
    $now = [DateTimeOffset]::UtcNow
    $shown = New-Object Collections.Generic.List[object]
    $items = @(); if ($script:Data) { $items = $script:Data.Items }
    foreach ($it in $items) {
        if ($kinds -notcontains $it.Kind) { continue }
        if ($tags.Count -gt 0) {
            $hit = $false; foreach ($t in $it.Tags) { if ($tags -contains $t) { $hit = $true; break } }
            if (-not $hit) { continue }
        }
        if ($minScore -gt 0 -and $null -ne $it.Score -and $it.Score -lt $minScore) { continue }
        if ($maxAge -gt 0) {
            $d = Get-ItemDate $it.Date
            if ($null -eq $d -or ($now - $d).TotalHours -gt $maxAge) { continue }
        }
        if ($q) {
            $hay = ("$($it.Title) $($it.Summary) $($it.Source) $($it.Extra) " + ($it.Tags -join ' ')).ToLowerInvariant()
            if (-not $hay.Contains($q)) { continue }
        }
        $sent = $script:SentSet.Contains("$groupKey|$($it.Key)")
        if ($hideSent -and $sent) { continue }
        $shown.Add([pscustomobject]@{ Item = $it; Sent = $sent })
    }
    $sorted = @($shown | Sort-Object -Property @{ Expression = { $_.Item.Order } }, @{ Expression = { $_.Item.Date }; Descending = $true })

    $script:Populating = $true
    $lv.BeginUpdate()
    try {
        $lv.Items.Clear()
        foreach ($s in $sorted) {
            $it = $s.Item
            $sev = ''
            if ($it.Severity) {
                $sev = $it.Severity
                if ($null -ne $it.Score) { $sev += ' ' + ([double]$it.Score).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
            } elseif ($it.Kind -eq 'kev') { $sev = 'exploited' }
            $li = New-Object Windows.Forms.ListViewItem([string]$it.KindLabel)
            [void]$li.SubItems.Add($sev)
            [void]$li.SubItems.Add([string]$it.Title)
            [void]$li.SubItems.Add([string]$it.Source)
            [void]$li.SubItems.Add((Format-ItemDate $it.Date))
            $sentMark = ''; if ($s.Sent) { $sentMark = [string][char]0x2713 }
            [void]$li.SubItems.Add($sentMark)
            $li.Tag = $it
            $li.Checked = $script:Checked.Contains($it.Key)
            if ($s.Sent) { $li.ForeColor = [Drawing.Color]::Gray }
            [void]$lv.Items.Add($li)
        }
    } finally {
        $lv.EndUpdate()
        $script:Populating = $false
    }
    Update-CountLabel
    if (-not $script:Data) {
        Set-Status 'No dashboard data yet - click "Refresh data".'
    } else {
        Set-Status "$($sorted.Count) of $(@($script:Data.Items).Count) items shown."
    }
}

function Import-MailerData {
    try {
        $script:Data = Read-DashboardData
    } catch {
        $script:Data = $null
        Show-Message "Couldn't read the dashboard data:`n$($_.Exception.GetBaseException().Message)" -Icon Warning
    }
    $script:SentSet = Get-SentSet (Read-SentHistory)
    $label = 'Data: none yet'
    if ($script:Data) {
        $d = Get-ItemDate $script:Data.Updated
        if ($d) { $label = 'Data from ' + $d.ToLocalTime().ToString('MMM d, h:mm tt', [Globalization.CultureInfo]::InvariantCulture) }
        # Forget ticks for items no longer in the data
        $keys = New-Object 'Collections.Generic.HashSet[string]'
        foreach ($it in $script:Data.Items) { $null = $keys.Add($it.Key) }
        $script:Checked.IntersectWith($keys)
    }
    $script:ui.DataLabel.Text = $label
    Update-TagList
    Update-MailerList
}

function Start-DataRefresh {
    if ($script:RefreshProc -and -not $script:RefreshProc.HasExited) { return }
    $prog = Find-DashboardProgram
    if (-not $prog) {
        Show-Message ("Couldn't find the dashboard program next to the Mailer.`n`n" +
            "Keep CyberDashboardMailer.exe in the same folder as CyberThreatDashboard.exe " +
            "(or the .ps1 scripts together), or run the dashboard yourself and then click Refresh data.") -Icon Warning
        Import-MailerData
        return
    }
    try {
        if ($prog.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase)) {
            $script:RefreshProc = Start-Process -FilePath $prog -ArgumentList '-NoOpen' -WindowStyle Hidden -PassThru
        } else {
            $psExe = Join-Path $PSHOME 'powershell.exe'
            if (-not (Test-Path -LiteralPath $psExe)) { $psExe = (Get-Process -Id $PID).Path }
            $script:RefreshProc = Start-Process -FilePath $psExe -WindowStyle Hidden -PassThru -ArgumentList @(
                '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
                '-File', "`"$prog`"", '-NoOpen')
        }
    } catch {
        Show-Message "Couldn't start the dashboard refresh:`n$($_.Exception.Message)" -Icon Warning
        return
    }
    $script:ui.Refresh.Enabled = $false
    $script:RefreshStarted = Get-Date
    Set-Status 'Pulling the latest sources (about 30 seconds)...'
    $script:ui.Timer.Start()
}

function Show-SettingsDialog {
    $s = $script:Settings
    $dlg = New-Object Windows.Forms.Form
    $dlg.Text = 'Mailer settings'
    $dlg.Font = $script:ui.Font
    $dlg.Size = New-Object Drawing.Size(760, 640)
    $dlg.MinimumSize = New-Object Drawing.Size(640, 560)
    $dlg.StartPosition = 'CenterParent'
    $dlg.MinimizeBox = $false; $dlg.MaximizeBox = $false; $dlg.ShowInTaskbar = $false

    $tl = New-Object Windows.Forms.TableLayoutPanel
    $tl.Dock = 'Fill'; $tl.Padding = New-Object Windows.Forms.Padding(14); $tl.ColumnCount = 2
    [void]$tl.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Absolute, 190)))
    [void]$tl.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 100)))

    $addRow = {
        param([string]$LabelText, $Control, [int]$Height = 0)
        $lbl = New-Object Windows.Forms.Label
        $lbl.Text = $LabelText; $lbl.AutoSize = $true; $lbl.Margin = New-Object Windows.Forms.Padding(0, 8, 8, 0)
        $Control.Anchor = 'Left,Right'
        $Control.Margin = New-Object Windows.Forms.Padding(0, 4, 0, 4)
        if ($Height -gt 0) { $Control.Height = $Height; $Control.Anchor = 'Left,Right,Top,Bottom' }
        $tl.Controls.Add($lbl); $tl.Controls.Add($Control)
    }

    $txtHost = New-Object Windows.Forms.TextBox; $txtHost.Text = $s.SmtpHost
    $numPort = New-Object Windows.Forms.NumericUpDown; $numPort.Minimum = 1; $numPort.Maximum = 65535; $numPort.Value = [Math]::Min(65535, [Math]::Max(1, [int]$s.SmtpPort))
    $chkTls = New-Object Windows.Forms.CheckBox; $chkTls.Text = 'Require an encrypted connection (STARTTLS) - recommended'; $chkTls.AutoSize = $true; $chkTls.Checked = [bool]$s.RequireTls
    $txtFrom = New-Object Windows.Forms.TextBox; $txtFrom.Text = $s.FromAddress
    $txtFromName = New-Object Windows.Forms.TextBox; $txtFromName.Text = $s.FromName
    $txtMe = New-Object Windows.Forms.TextBox; $txtMe.Text = $s.MyAddress
    $txtDomains = New-Object Windows.Forms.TextBox; $txtDomains.Text = (@($s.AllowedDomains) -join '; ')
    $grid = New-Object Windows.Forms.DataGridView
    $grid.AllowUserToAddRows = $true; $grid.AllowUserToDeleteRows = $true; $grid.RowHeadersWidth = 28
    $grid.AutoSizeColumnsMode = 'Fill'; $grid.BackgroundColor = [Drawing.SystemColors]::Window
    [void]$grid.Columns.Add('Name', 'Group name')
    [void]$grid.Columns.Add('Addresses', 'Addresses (separate with ;)')
    $grid.Columns[0].FillWeight = 35; $grid.Columns[1].FillWeight = 65
    foreach ($g in @($s.Groups)) { [void]$grid.Rows.Add($g.Name, $g.Addresses) }

    & $addRow 'Mail relay (server name)' $txtHost
    & $addRow 'Port' $numPort
    & $addRow '' $chkTls
    & $addRow 'From address' $txtFrom
    & $addRow 'From name' $txtFromName
    & $addRow 'Your address (for tests)' $txtMe
    & $addRow 'Allowed recipient domains' $txtDomains
    $hint = New-Object Windows.Forms.Label
    $hint.Text = 'Example: yourcompany.com; partner.org - sub-domains are included. Leave empty to allow any domain (not recommended).'
    $hint.AutoSize = $true; $hint.ForeColor = [Drawing.SystemColors]::GrayText; $hint.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 6)
    $tl.Controls.Add((New-Object Windows.Forms.Label)); $tl.Controls.Add($hint)
    & $addRow 'Recipient groups' $grid 200

    # Logo: chosen file is only validated/copied when you click Save
    $script:PendingLogo = $null
    $logoBar = New-Object Windows.Forms.FlowLayoutPanel
    $logoBar.AutoSize = $true; $logoBar.WrapContents = $false
    $logoName = New-Object Windows.Forms.Label; $logoName.AutoSize = $true; $logoName.Margin = New-Object Windows.Forms.Padding(0, 7, 10, 0)
    $builtInName = "Built-in ($($Brand.Edition))"
    if (-not $Brand.EmailLogo) { $builtInName = 'None' }
    if ($s.LogoFile -eq 'none') { $logoName.Text = 'None' }
    elseif (-not $s.LogoFile) { $logoName.Text = $builtInName }
    elseif (Test-Path -LiteralPath $s.LogoFile) { $logoName.Text = 'Your logo' }
    else { $logoName.Text = 'Missing - choose again' }
    $btnLogo = New-Object Windows.Forms.Button; $btnLogo.Text = 'Choose...'; $btnLogo.AutoSize = $true
    $btnNoLogo = New-Object Windows.Forms.Button; $btnNoLogo.Text = 'No logo'; $btnNoLogo.AutoSize = $true
    $btnBuiltIn = New-Object Windows.Forms.Button; $btnBuiltIn.Text = 'Use built-in'; $btnBuiltIn.AutoSize = $true
    $btnBuiltIn.Enabled = [bool]$Brand.EmailLogo
    $logoBar.Controls.AddRange(@($logoName, $btnLogo, $btnBuiltIn, $btnNoLogo))
    $script:LogoChoice = 'keep'
    & $addRow 'Email logo (PNG or JPEG)' $logoBar
    $txtLogoAlt = New-Object Windows.Forms.TextBox; $txtLogoAlt.Text = $s.LogoAlt; $txtLogoAlt.MaxLength = 80
    & $addRow 'Logo description' $txtLogoAlt
    $btnLogo.Add_Click({
        $ofd = New-Object Windows.Forms.OpenFileDialog
        $ofd.Title = 'Choose a logo for the emails'
        $ofd.Filter = 'Images (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg'
        if ($ofd.ShowDialog($dlg) -eq [Windows.Forms.DialogResult]::OK) {
            try {
                $null = Get-LogoInfo $ofd.FileName
                $script:PendingLogo = $ofd.FileName; $script:LogoChoice = 'file'
                $logoName.Text = [IO.Path]::GetFileName($ofd.FileName)
            } catch {
                [void][Windows.Forms.MessageBox]::Show($dlg, $_.Exception.Message, 'Email logo',
                    [Windows.Forms.MessageBoxButtons]::OK, [Windows.Forms.MessageBoxIcon]::Warning)
            }
        }
        $ofd.Dispose()
    })
    $btnNoLogo.Add_Click({ $script:PendingLogo = $null; $script:LogoChoice = 'none'; $logoName.Text = 'None' })
    $btnBuiltIn.Add_Click({ $script:PendingLogo = $null; $script:LogoChoice = 'builtin'; $logoName.Text = $builtInName })

    $buttons = New-Object Windows.Forms.FlowLayoutPanel
    $buttons.FlowDirection = 'RightToLeft'; $buttons.AutoSize = $true; $buttons.Anchor = 'Right'
    $btnCancel = New-Object Windows.Forms.Button; $btnCancel.Text = 'Cancel'; $btnCancel.AutoSize = $true
    $btnCancel.DialogResult = [Windows.Forms.DialogResult]::Cancel
    $btnSave = New-Object Windows.Forms.Button; $btnSave.Text = 'Save'; $btnSave.AutoSize = $true; $btnSave.Tag = 'primary'
    $buttons.Controls.Add($btnCancel); $buttons.Controls.Add($btnSave)
    $tl.Controls.Add((New-Object Windows.Forms.Label)); $tl.Controls.Add($buttons)
    $dlg.CancelButton = $btnCancel
    $dlg.Controls.Add($tl)

    $btnSave.Add_Click({
        $errors = New-Object Collections.Generic.List[string]
        $relay = $txtHost.Text.Trim()
        if ($relay -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$') { $errors.Add('Mail relay: enter a server name or IP address, e.g. relay.example.org') }
        $domains = Get-NormalizedDomain ($txtDomains.Text -split '[;,\s]+')
        foreach ($d in $domains) { if ($d -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$') { $errors.Add("Allowed domains: '$d' isn't a domain name") } }
        $from = Get-RecipientList $txtFrom.Text @()
        if ($from.Good.Count -ne 1 -or $from.Bad.Count -gt 0) { $errors.Add('From address: enter one valid email address') }
        $me = Get-RecipientList $txtMe.Text @()
        if ($me.Bad.Count -gt 0 -or $me.Good.Count -gt 1) { $errors.Add('Your address: enter one valid email address (or leave it empty)') }
        $groups = New-Object Collections.Generic.List[object]
        $names = New-Object 'Collections.Generic.HashSet[string]'
        foreach ($row in $grid.Rows) {
            if ($row.IsNewRow) { continue }
            $name = Get-SafeHeaderText ([string]$row.Cells[0].Value) 80
            $addr = [string]$row.Cells[1].Value
            if (-not $name -and -not $addr.Trim()) { continue }
            if (-not $name) { $errors.Add('Groups: every group needs a name'); continue }
            if ($name -eq $NoGroupLabel -or -not $names.Add($name.ToLowerInvariant())) { $errors.Add("Groups: '$name' is used twice"); continue }
            $r = Get-RecipientList $addr $domains
            if ($r.Good.Count -eq 0) { $errors.Add("Groups: '$name' has no valid addresses") }
            foreach ($b in $r.Bad) { $errors.Add("Groups: '$name' - $b") }
            $groups.Add([pscustomobject]@{ Name = $name; Addresses = ($r.Good -join '; ') })
        }
        if ($errors.Count -gt 0) {
            [void][Windows.Forms.MessageBox]::Show($dlg, ("Please fix:`n`n- " + ($errors -join "`n- ")), 'Mailer settings',
                [Windows.Forms.MessageBoxButtons]::OK, [Windows.Forms.MessageBoxIcon]::Warning)
            return
        }
        if (-not $chkTls.Checked) {
            $ans = [Windows.Forms.MessageBox]::Show($dlg, ("Without an encrypted connection, emails travel to the relay in plain text " +
                "and the relay's identity isn't verified.`n`nOnly turn this off if your relay doesn't support STARTTLS. Continue?"),
                'Mailer settings', [Windows.Forms.MessageBoxButtons]::YesNo, [Windows.Forms.MessageBoxIcon]::Warning,
                [Windows.Forms.MessageBoxDefaultButton]::Button2)
            if ($ans -ne [Windows.Forms.DialogResult]::Yes) { return }
        }
        $new = Get-DefaultSetting
        $new.SmtpHost = $relay
        $new.SmtpPort = [int]$numPort.Value
        $new.RequireTls = $chkTls.Checked
        $new.FromAddress = $from.Good[0]
        $new.FromName = Get-SafeHeaderText $txtFromName.Text 80
        $new.MyAddress = ''; if ($me.Good.Count -eq 1) { $new.MyAddress = $me.Good[0] }
        $new.AllowedDomains = $domains
        $new.Groups = $groups.ToArray()
        $new.LogoAlt = Get-SafeHeaderText $txtLogoAlt.Text 80
        $new.LogoFile = $s.LogoFile
        try {
            if ($script:LogoChoice -eq 'file' -and $script:PendingLogo) {
                $new.LogoFile = Install-Logo $script:PendingLogo
            } elseif ($script:LogoChoice -eq 'none' -or $script:LogoChoice -eq 'builtin') {
                foreach ($old in "$LogoBaseName.png", "$LogoBaseName.jpg") { if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force } }
                $new.LogoFile = ''; if ($script:LogoChoice -eq 'none') { $new.LogoFile = 'none' }
            }
            Save-MailerSetting $new
        } catch {
            [void][Windows.Forms.MessageBox]::Show($dlg, "Couldn't save settings: $($_.Exception.Message)", 'Mailer settings')
            return
        }
        $script:Settings = $new
        $dlg.DialogResult = [Windows.Forms.DialogResult]::OK
        $dlg.Close()
    })

    Set-MailerTheme $dlg $script:MailerPalette
    $result = $dlg.ShowDialog($script:ui.Form)
    $dlg.Dispose()
    if ($result -eq [Windows.Forms.DialogResult]::OK) {
        Update-GroupList
        Update-MailerList
        Set-Status 'Settings saved.'
    }
}

function Get-AppVersion {
    $self = Get-SelfInfo
    if ($self.Compiled) {
        try { return [string](Get-Item -LiteralPath $self.HostExe).VersionInfo.FileVersion } catch { $null = $_ }
    }
    return 'development build'
}

function Show-About {
    $lines = @("$($Brand.ProductName) Mailer", "$($Brand.Edition) edition - version $(Get-AppVersion)", '')
    if ($Brand.Credit) { $lines += $Brand.Credit }
    if ($Brand.Copyright) { $lines += $Brand.Copyright }
    if ($Brand.CreditUrl) { $lines += $Brand.CreditUrl }
    if ($Brand.Contact) { $lines += $Brand.Contact }
    Show-Message ($lines -join "`n") "About $($Brand.ProductName)"
}

function Test-MailerReady {
    $s = $script:Settings
    if (-not $s.SmtpHost -or -not $s.FromAddress) {
        Show-Message 'First, set up your mail relay and From address in Settings.'
        Show-SettingsDialog
        return ($script:Settings.SmtpHost -and $script:Settings.FromAddress)
    }
    return $true
}

function Get-ComposedEmail([object[]]$Items, [switch]$ForPreview) {
    $subject = Get-SafeHeaderText $script:ui.Subject.Text
    if (-not $subject) { $subject = Get-DefaultSubject $Items.Count }
    $note = $script:ui.Note.Text
    if ($note.Length -gt 4000) { $note = $note.Substring(0, 4000) }
    $logo = Get-ConfiguredLogo $script:Settings
    if ($ForPreview -and $logo) {
        $logo.Src = "data:$($logo.ContentType);base64," + [Convert]::ToBase64String([IO.File]::ReadAllBytes($logo.Path))
    }
    $mail = New-BriefingEmail -Items $Items -Intro $note -Heading $subject -FromName $script:Settings.FromName -Logo $logo
    return [pscustomobject]@{ Subject = $subject; Html = $mail.Html; Text = $mail.Text; Logo = $logo }
}

function Show-Preview {
    $items = Get-TickedItem
    if ($items.Count -eq 0) { Show-Message 'Tick at least one article to preview.'; return }
    $mail = Get-ComposedEmail $items -ForPreview
    # The preview page can't run scripts or load anything from the network
    $csp = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; style-src 'unsafe-inline'; img-src data:`">"
    Write-FileAtomic $PreviewFile ($mail.Html.Replace('<head>', "<head>$csp"))
    Start-Process -FilePath $PreviewFile
}

function Invoke-Send([switch]$Test) {
    if (-not (Test-MailerReady)) { return }
    $s = $script:Settings
    $items = Get-TickedItem
    if ($items.Count -eq 0) { Show-Message 'Tick at least one article to send.'; return }
    if ($items.Count -gt $MaxItemsPerEmail) { Show-Message "Please send at most $MaxItemsPerEmail articles per email (you have $($items.Count) ticked)."; return }

    $groupKey = Get-GroupKey ([string]$script:ui.Group.SelectedItem)
    if ($Test) {
        $r = Get-RecipientList $s.MyAddress @()
        if ($r.Good.Count -eq 0) { Show-Message 'Add "Your address (for tests)" in Settings first.'; Show-SettingsDialog; return }
        $to = $r.Good
        $who = "you ($($to[0]))"
    } else {
        $group = Get-SelectedGroup
        $text = $script:ui.Extra.Text
        if ($group) { $text = "$($group.Addresses); $text" }
        $r = Get-RecipientList $text $s.AllowedDomains
        if ($r.Bad.Count -gt 0) {
            Show-Message ("These addresses can't be used:`n`n- " + ($r.Bad -join "`n- ") +
                "`n`nFix them, or update the allowed domains in Settings.") -Icon Warning
            return
        }
        if ($r.Good.Count -eq 0) { Show-Message 'Choose a group or add at least one address.'; return }
        $to = $r.Good
        $who = "$($to.Count) address(es)"
        if ($group) { $who = "'$($group.Name)' ($who)" }
    }

    $mail = Get-ComposedEmail $items
    $subject = $mail.Subject
    if ($Test) { $subject = "[TEST] $subject" }

    if (-not $Test) {
        $list = @($items | Select-Object -First 8 | ForEach-Object {
            $t = $_.Title; if ($t.Length -gt 90) { $t = $t.Substring(0, 87) + '...' }; "  - $t" })
        if ($items.Count -gt 8) { $list += "  ...and $($items.Count - 8) more" }
        $bccNote = ''; if ($script:ui.Bcc.Checked) { $bccNote = "`n(Recipients will be hidden from each other - Bcc.)" }
        $ans = [Windows.Forms.MessageBox]::Show($script:ui.Form,
            ("Send $($items.Count) article(s) to $who?$bccNote`n`nSubject: $subject`n`n" + ($list -join "`n")),
            'Confirm send', [Windows.Forms.MessageBoxButtons]::YesNo, [Windows.Forms.MessageBoxIcon]::Question,
            [Windows.Forms.MessageBoxDefaultButton]::Button2)
        if ($ans -ne [Windows.Forms.DialogResult]::Yes) { Set-Status 'Send cancelled.'; return }
    }

    $script:ui.Form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    Set-Status "Sending to $who..."
    try {
        Send-Briefing -Settings $s -To $to -Subject $subject -Html $mail.Html -Text $mail.Text -Bcc:($script:ui.Bcc.Checked -and -not $Test) -Logo $mail.Logo
        $mode = 'sent'; if ($Test) { $mode = 'test' }
        Write-Audit -Result $mode -To $to -Count $items.Count -Subject $subject
        if (-not $Test) {
            $keys = [string[]]@($items | ForEach-Object { $_.Key })
            Add-SentHistory $keys $groupKey
            $script:SentSet = Get-SentSet (Read-SentHistory)
            foreach ($k in $keys) { $null = $script:Checked.Remove($k) }
            Update-MailerList
        }
        $stamp = (Get-Date).ToString('h:mm tt', [Globalization.CultureInfo]::InvariantCulture)
        Set-Status "Sent $($items.Count) article(s) to $who at $stamp."
        $ok = 'Sent.'; if ($Test) { $ok = "Test sent to $($to[0]). Check your inbox." }
        Show-Message $ok
    } catch {
        $err = $_.Exception.GetBaseException().Message
        try { Write-Audit -Result "failed: $err" -To $to -Count $items.Count -Subject $subject } catch { $null = $_ }
        $hint = ''
        if ($err -match 'secure connection|STARTTLS|SSL|TLS|certificate|authentication') {
            $hint = "`n`nThe relay may not support encrypted connections, or its certificate isn't trusted by this PC. " +
                    "Ask IT to enable STARTTLS on the relay (best), or turn off 'Require an encrypted connection' in Settings."
        } elseif ($err -match 'relay|5\.7\.|denied|not permitted|unable to relay') {
            $hint = "`n`nThe relay refused this PC. Ask IT to allow this computer's IP address on the relay."
        }
        Set-Status 'Send failed.'
        Show-Message "The email was not sent.`n`n$err$hint" -Icon Error
    } finally {
        $script:ui.Form.Cursor = [Windows.Forms.Cursors]::Default
    }
}

function New-MailerForm {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()

    $script:Settings = Read-MailerSetting
    $script:Data = $null
    $script:Checked = New-Object 'Collections.Generic.HashSet[string]'
    $script:SentSet = New-Object 'Collections.Generic.HashSet[string]'
    $script:Populating = $false
    $script:RefreshProc = $null
    $ui = @{}
    $script:ui = $ui
    $ui.Font = New-Object Drawing.Font('Segoe UI', 9)
    $script:MailerPalette = Get-MailerPalette

    $form = New-Object Windows.Forms.Form
    $form.Text = "$($Brand.ProductName) - Mailer"
    $form.Font = $ui.Font
    $form.AutoScaleMode = 'Dpi'
    $form.Size = New-Object Drawing.Size(1200, 820)
    $form.MinimumSize = New-Object Drawing.Size(960, 660)
    $form.StartPosition = 'CenterScreen'
    $exe = $null; try { $self = Get-SelfInfo; if ($self.Compiled) { $exe = $self.HostExe } } catch { $null = $_ }
    $ico = Get-BrandIcon $exe; if ($ico) { $form.Icon = $ico }
    $ui.Form = $form

    # --- Main area: filters | list ------------------------------------------
    $split = New-Object Windows.Forms.SplitContainer
    $split.Dock = 'Fill'
    $split.FixedPanel = 'Panel1'
    $ui.Split = $split

    $left = New-Object Windows.Forms.TableLayoutPanel
    $left.Dock = 'Fill'; $left.ColumnCount = 1; $left.AutoScroll = $true
    $left.Padding = New-Object Windows.Forms.Padding(10, 4, 6, 4)
    [void]$left.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 100)))
    $addLeft = { param($c) $c.Anchor = 'Left,Right'; $left.Controls.Add($c) }

    & $addLeft (New-Label 'Show' -Bold)
    $kinds = New-Object Windows.Forms.CheckedListBox
    $kinds.CheckOnClick = $true; $kinds.Height = 80; $kinds.IntegralHeight = $false
    foreach ($k in $KindInfo.Keys) { $i = $kinds.Items.Add($KindInfo[$k].Section); $kinds.SetItemChecked($i, $true) }
    & $addLeft $kinds; $ui.Kinds = $kinds

    & $addLeft (New-Label 'Tagged with any of' -Bold)
    $tags = New-Object Windows.Forms.CheckedListBox
    $tags.CheckOnClick = $true; $tags.Height = 190; $tags.IntegralHeight = $false
    & $addLeft $tags; $ui.Tags = $tags
    $tagHint = New-Label 'None ticked = all tags'
    $tagHint.ForeColor = [Drawing.SystemColors]::GrayText; $tagHint.Margin = New-Object Windows.Forms.Padding(0, 2, 0, 0)
    & $addLeft $tagHint

    & $addLeft (New-Label 'Minimum CVE severity' -Bold)
    $sev = New-Object Windows.Forms.ComboBox
    $sev.DropDownStyle = 'DropDownList'; [void]$sev.Items.AddRange(@('Any', 'High (7.0+)', 'Critical (9.0+)')); $sev.SelectedIndex = 0
    & $addLeft $sev; $ui.Severity = $sev

    & $addLeft (New-Label 'Published' -Bold)
    $age = New-Object Windows.Forms.ComboBox
    $age.DropDownStyle = 'DropDownList'; [void]$age.Items.AddRange(@('Any time', 'Last 24 hours', 'Last 3 days', 'Last 7 days', 'Last 30 days')); $age.SelectedIndex = 0
    & $addLeft $age; $ui.Age = $age

    & $addLeft (New-Label 'Search' -Bold)
    $search = New-Object Windows.Forms.TextBox
    & $addLeft $search; $ui.Search = $search

    $hideSent = New-Object Windows.Forms.CheckBox
    $hideSent.Text = 'Hide articles already sent to the selected group'; $hideSent.AutoSize = $true; $hideSent.Checked = $true
    $hideSent.MaximumSize = New-Object Drawing.Size(230, 0)
    $hideSent.Margin = New-Object Windows.Forms.Padding(0, 12, 0, 0)
    & $addLeft $hideSent; $ui.HideSent = $hideSent
    $split.Panel1.Controls.Add($left)

    $right = New-Object Windows.Forms.TableLayoutPanel
    $right.Dock = 'Fill'; $right.ColumnCount = 1; $right.RowCount = 3
    $right.Padding = New-Object Windows.Forms.Padding(4, 4, 10, 4)
    [void]$right.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 100)))
    [void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent, 100)))
    [void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute, 100)))
    [void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::AutoSize)))

    $lv = New-Object Windows.Forms.ListView
    $lv.Dock = 'Fill'; $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true
    $lv.HideSelection = $false; $lv.MultiSelect = $false
    foreach ($c in @(@('Type', 110), @('Severity', 90), @('Title', 480), @('Source', 140), @('Published', 100), @('Sent', 46))) {
        [void]$lv.Columns.Add($c[0], $c[1])
    }
    $right.Controls.Add($lv, 0, 0); $ui.List = $lv

    $detail = New-Object Windows.Forms.TextBox
    $detail.Dock = 'Fill'; $detail.Multiline = $true; $detail.ReadOnly = $true; $detail.ScrollBars = 'Vertical'
    $detail.BackColor = [Drawing.SystemColors]::Control
    $detail.Text = 'Select an article to see its summary. Double-click to open it in your browser.'
    $right.Controls.Add($detail, 0, 1); $ui.Detail = $detail

    $selBar = New-Object Windows.Forms.FlowLayoutPanel
    $selBar.AutoSize = $true; $selBar.Dock = 'Fill'; $selBar.WrapContents = $false
    $btnAll = New-Object Windows.Forms.Button; $btnAll.Text = 'Tick all shown'; $btnAll.AutoSize = $true
    $btnNone = New-Object Windows.Forms.Button; $btnNone.Text = 'Clear all ticks'; $btnNone.AutoSize = $true
    $count = New-Object Windows.Forms.Label; $count.AutoSize = $true; $count.Margin = New-Object Windows.Forms.Padding(10, 8, 0, 0)
    $selBar.Controls.AddRange(@($btnAll, $btnNone, $count))
    $right.Controls.Add($selBar, 0, 2); $ui.Count = $count
    $split.Panel2.Controls.Add($right)

    # --- Top bar ---------------------------------------------------------------
    $top = New-Object Windows.Forms.FlowLayoutPanel
    $top.Dock = 'Top'; $top.AutoSize = $true; $top.WrapContents = $false
    $top.Padding = New-Object Windows.Forms.Padding(8, 6, 8, 2)
    $btnRefresh = New-Object Windows.Forms.Button; $btnRefresh.Text = 'Refresh data'; $btnRefresh.AutoSize = $true
    $btnSettings = New-Object Windows.Forms.Button; $btnSettings.Text = 'Settings...'; $btnSettings.AutoSize = $true
    $dataLabel = New-Object Windows.Forms.Label; $dataLabel.AutoSize = $true; $dataLabel.Margin = New-Object Windows.Forms.Padding(10, 9, 0, 0)
    $btnAbout = New-Object Windows.Forms.Button; $btnAbout.Text = 'About'; $btnAbout.AutoSize = $true
    $btnAbout.Add_Click({ Show-About })
    if ($Brand.ShowAbout -ne $false) { $top.Controls.AddRange(@($btnRefresh, $btnSettings, $btnAbout, $dataLabel)) }
    else { $top.Controls.AddRange(@($btnRefresh, $btnSettings, $dataLabel)) }
    $ui.Refresh = $btnRefresh; $ui.DataLabel = $dataLabel

    # --- Compose area ------------------------------------------------------------
    $box = New-Object Windows.Forms.GroupBox
    $box.Text = 'Email'; $box.Dock = 'Bottom'; $box.Height = 214
    $box.Padding = New-Object Windows.Forms.Padding(10, 6, 10, 8)
    $ct = New-Object Windows.Forms.TableLayoutPanel
    $ct.Dock = 'Fill'; $ct.ColumnCount = 4; $ct.RowCount = 4
    [void]$ct.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Absolute, 70)))
    [void]$ct.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 45)))
    [void]$ct.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Absolute, 100)))
    [void]$ct.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 55)))
    [void]$ct.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute, 32)))
    [void]$ct.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute, 32)))
    [void]$ct.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent, 100)))
    [void]$ct.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::AutoSize)))
    $mkLabel = { param($t) $l = New-Object Windows.Forms.Label; $l.Text = $t; $l.AutoSize = $true; $l.Margin = New-Object Windows.Forms.Padding(0, 7, 6, 0); $l }

    $group = New-Object Windows.Forms.ComboBox; $group.DropDownStyle = 'DropDownList'; $group.Anchor = 'Left,Right'
    $extra = New-Object Windows.Forms.TextBox; $extra.Anchor = 'Left,Right'
    $subject = New-Object Windows.Forms.TextBox; $subject.Anchor = 'Left,Right'; $subject.MaxLength = 200
    $note = New-Object Windows.Forms.TextBox; $note.Multiline = $true; $note.ScrollBars = 'Vertical'; $note.Dock = 'Fill'; $note.MaxLength = 4000
    $ct.Controls.Add((& $mkLabel 'To group'), 0, 0); $ct.Controls.Add($group, 1, 0)
    $ct.Controls.Add((& $mkLabel 'Also send to'), 2, 0); $ct.Controls.Add($extra, 3, 0)
    $ct.Controls.Add((& $mkLabel 'Subject'), 0, 1); $ct.Controls.Add($subject, 1, 1); $ct.SetColumnSpan($subject, 3)
    $ct.Controls.Add((& $mkLabel 'Note'), 0, 2); $ct.Controls.Add($note, 1, 2); $ct.SetColumnSpan($note, 3)

    $bcc = New-Object Windows.Forms.CheckBox; $bcc.Text = 'Send as Bcc (hide recipients from each other)'; $bcc.AutoSize = $true
    $bcc.Margin = New-Object Windows.Forms.Padding(0, 8, 0, 0)
    $ct.Controls.Add($bcc, 1, 3)
    $actions = New-Object Windows.Forms.FlowLayoutPanel
    $actions.FlowDirection = 'RightToLeft'; $actions.AutoSize = $true; $actions.Dock = 'Fill'; $actions.WrapContents = $false
    $btnSend = New-Object Windows.Forms.Button; $btnSend.Text = 'Send...'; $btnSend.AutoSize = $true
    $btnSend.Font = New-Object Drawing.Font($ui.Font, [Drawing.FontStyle]::Bold); $btnSend.Tag = 'primary'
    $btnTest = New-Object Windows.Forms.Button; $btnTest.Text = 'Send test to me'; $btnTest.AutoSize = $true
    $btnPreview = New-Object Windows.Forms.Button; $btnPreview.Text = 'Preview'; $btnPreview.AutoSize = $true
    $actions.Controls.AddRange(@($btnSend, $btnTest, $btnPreview))
    $ct.Controls.Add($actions, 2, 3); $ct.SetColumnSpan($actions, 2)
    $box.Controls.Add($ct)
    $ui.Group = $group; $ui.Extra = $extra; $ui.Subject = $subject; $ui.Note = $note; $ui.Bcc = $bcc

    $tip = New-Object Windows.Forms.ToolTip
    $tip.SetToolTip($extra, 'Extra addresses, separated by ;  (must be in the allowed domains)')
    $tip.SetToolTip($subject, 'Leave empty for: Cyber Threat Briefing - <date> (<n> items)')
    $tip.SetToolTip($note, 'Optional message shown at the top of the email')

    $statusStrip = New-Object Windows.Forms.StatusStrip
    $status = New-Object Windows.Forms.ToolStripStatusLabel
    [void]$statusStrip.Items.Add($status); $ui.Status = $status

    # Docking order: the Fill control must be added first
    $form.Controls.Add($split)
    $form.Controls.Add($top)
    $form.Controls.Add((New-MailerHeader $script:MailerPalette))
    $form.Controls.Add($box)
    $form.Controls.Add($statusStrip)

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 700
    $ui.Timer = $timer

    # --- Events --------------------------------------------------------------------
    $refilter = { if (-not $script:Populating) { Update-MailerList } }
    # ItemCheck fires before the tick changes, so re-filter right after it
    $refilterLater = { if ($script:ui.Form.IsHandleCreated) { $script:ui.Form.BeginInvoke([Action] { Update-MailerList }) | Out-Null } }
    $kinds.Add_ItemCheck($refilterLater)
    $tags.Add_ItemCheck($refilterLater)
    $sev.Add_SelectedIndexChanged($refilter)
    $age.Add_SelectedIndexChanged($refilter)
    $search.Add_TextChanged($refilter)
    $hideSent.Add_CheckedChanged($refilter)
    $group.Add_SelectedIndexChanged($refilter)

    $lv.Add_ItemChecked({
        param($src, $e)
        if ($script:Populating) { return }
        $key = $e.Item.Tag.Key
        if ($e.Item.Checked) { $null = $script:Checked.Add($key) } else { $null = $script:Checked.Remove($key) }
        Update-CountLabel
    })
    $lv.Add_SelectedIndexChanged({
        $sel = $script:ui.List.SelectedItems
        if ($sel.Count -eq 0) { return }
        $it = $sel[0].Tag
        $lines = @($it.Title, ((@($it.Source, (Format-ItemDate $it.Date)) | Where-Object { $_ }) -join ' | '))
        if ($it.Tags.Count) { $lines += 'Tags: ' + ($it.Tags -join ', ') }
        $lines += ''
        if ($it.Summary) { $lines += $it.Summary }
        if ($it.Extra) { $lines += $it.Extra }
        if ($it.Link) { $lines += $it.Link }
        $script:ui.Detail.Text = $lines -join "`r`n"
    })
    $lv.Add_DoubleClick({
        $sel = $script:ui.List.SelectedItems
        if ($sel.Count -gt 0) { $link = Get-SafeLink $sel[0].Tag.Link; if ($link) { Start-Process $link } }
    })
    $lv.Add_Resize({
        $l = $script:ui.List; $other = 0
        for ($i = 0; $i -lt $l.Columns.Count; $i++) { if ($i -ne 2) { $other += $l.Columns[$i].Width } }
        $l.Columns[2].Width = [Math]::Max(200, $l.ClientSize.Width - $other - 4)
    })
    $btnAll.Add_Click({
        foreach ($li in $script:ui.List.Items) { $li.Checked = $true }
    })
    $btnNone.Add_Click({
        $script:Checked.Clear()
        $script:Populating = $true
        try { foreach ($li in $script:ui.List.Items) { $li.Checked = $false } } finally { $script:Populating = $false }
        Update-CountLabel
    })
    $btnRefresh.Add_Click({ Start-DataRefresh })
    $btnSettings.Add_Click({ Show-SettingsDialog })
    $btnPreview.Add_Click({ Show-Preview })
    $btnTest.Add_Click({ Invoke-Send -Test })
    $btnSend.Add_Click({ Invoke-Send })

    $timer.Add_Tick({
        $p = $script:RefreshProc
        if ($null -eq $p) { $script:ui.Timer.Stop(); return }
        $elapsed = ((Get-Date) - $script:RefreshStarted).TotalSeconds
        if ($p.HasExited -or $elapsed -gt 300) {
            $script:ui.Timer.Stop()
            $script:ui.Refresh.Enabled = $true
            $exitInfo = ''
            if (-not $p.HasExited) { $exitInfo = ' (timed out)' } elseif ($p.ExitCode -ne 0) { $exitInfo = " (finished with errors, code $($p.ExitCode))" }
            $script:RefreshProc = $null
            Import-MailerData
            Set-Status ("Data refreshed$exitInfo. " + $script:ui.Status.Text)
        } else {
            Set-Status ("Pulling the latest sources... {0:0}s" -f $elapsed)
        }
    })

    $form.Add_Load({
        $script:ui.Split.SplitterDistance = 260
        Update-GroupList
        Import-MailerData
        if (-not $script:Data) { Start-DataRefresh }
        if (-not $script:Settings.SmtpHost) { Set-Status 'Welcome! Start by opening Settings to add your mail relay and recipient groups.' }
    })
    $form.Add_FormClosed({ $script:ui.Timer.Stop() })
    Set-MailerTheme $form $script:MailerPalette
    return $form
}

# ===========================================================================
# Main
# ===========================================================================
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

if ($SelfTest) {
    $onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
    try {
        $data = Read-DashboardData
        if (-not $data -or @($data.Items).Count -eq 0) { throw "No dashboard data found at $DataFile" }
        $items = @($data.Items | Sort-Object Order | Select-Object -First 8)
        if ($TestLogo) { $logo = Get-LogoInfo $TestLogo; $logo.Alt = 'Self-test logo' }
        else { $logo = Get-ConfiguredLogo (Get-DefaultSetting) }      # the edition's built-in logo, if any
        $mail = New-BriefingEmail -Items $items -Intro "Self-test note with <b>markup</b> & line`nbreaks" -Heading 'Cyber Threat Briefing self-test' -FromName 'Self-test' -Logo $logo
        $settings = Get-DefaultSetting
        $settings.SmtpHost = $TestSmtpHost; $settings.SmtpPort = $TestSmtpPort; $settings.RequireTls = $false
        $settings.FromAddress = 'dashboard-selftest@example.test'
        $to = (Get-RecipientList $TestRecipient @()).Good
        Send-Briefing -Settings $settings -To $to -Subject "Cyber Threat Briefing self-test ($($items.Count) items)" -Html $mail.Html -Text $mail.Text -Logo $logo
        $uiInfo = 'window not built (not Windows)'
        if ($onWindows) {
            $form = New-MailerForm
            Import-MailerData
            $shownCount = $script:ui.List.Items.Count
            $form.Dispose()
            if ($shownCount -lt 1) { throw 'Window built but the article list is empty' }
            $uiInfo = "window built, $shownCount articles listed"
        }
        $logoInfo = 'no logo'; if ($logo) { $logoInfo = "logo $($logo.ContentType) $($logo.Width)x$($logo.Height) shown at $($logo.DisplayWidth)x$($logo.DisplayHeight)" }
        $logoInfo = "edition $($Brand.Edition); $logoInfo"
        Write-FileAtomic $SelfTestFile "SELFTEST OK: sent $($items.Count) items to $($to -join ','); $logoInfo; $uiInfo"
        exit 0
    } catch {
        try { Write-FileAtomic $SelfTestFile ("SELFTEST FAIL: " + $_.Exception.GetBaseException().Message) } catch { $null = $_ }
        exit 1
    }
}

$mainForm = New-MailerForm
[void]$mainForm.ShowDialog()
$mainForm.Dispose()
