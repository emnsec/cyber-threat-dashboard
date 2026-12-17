# Cyber Threat Dashboard
# Copyright (c) 2026 EMN Security LLC. https://emnsecurity.com
# SPDX-License-Identifier: MIT
# See LICENSE for terms. Unauthorized copying or distribution is prohibited.
<#
.SYNOPSIS
  Cyber Threat Dashboard - PowerShell edition (no Python or installs needed).

.DESCRIPTION
  Pulls cybersecurity news, data breaches, CISA Known Exploited Vulnerabilities
  and new High/Critical CVEs from the NVD, builds a dashboard page, and opens it
  in its own Edge (or Chrome) window.

  Easiest use: double-click "Cyber Dashboard.cmd".

.PARAMETER NoOpen
  Rebuild the dashboard page without opening a window (used by auto-update).

.PARAMETER Schedule
  Turn on auto-update: a Windows scheduled task rebuilds the page every
  -ScheduleMinutes minutes while you're logged in, and an open dashboard window
  reloads itself to show the new data.

.PARAMETER Unschedule
  Turn auto-update off.

.NOTES
  Works in Windows PowerShell 5.1 (built into Windows 10/11) and PowerShell 7.
  Optional: set an NVD_API_KEY environment variable for faster NVD pulls
  (free key: https://nvd.nist.gov/developers/request-an-api-key).
  Author: EMN Security LLC (https://emnsecurity.com). Copyright (c) 2026. Licensed under the MIT License (see LICENSE).
#>
[CmdletBinding()]
param(
    [switch]$NoOpen,
    [switch]$Schedule,
    [switch]$Unschedule,
    [ValidateRange(15, 1440)]
    [int]$ScheduleMinutes = 30
)

# ---------------------------------------------------------------------------
# SECURITY MODEL (summary - see SECURITY.md)
#  * Everything downloaded is treated as hostile: HTTPS-only (incl. redirects),
#    certificate validation always on, TLS 1.2+, size + time limits per source.
#  * XML parsed with DTDs ignored and no resolver (no XXE / entity expansion).
#  * JSON parsed with no type resolution (no deserialization gadgets).
#  * Output page: all text HTML-escaped, links restricted to http(s), data
#    embedded as inert JSON, strict Content-Security-Policy using SHA-256
#    hashes (no 'unsafe-inline' script), no network access from the page.
#  * No admin rights needed or used; scheduled task runs as you, limited token.
#  * The optional NVD API key is only ever sent to services.nvd.nist.gov and is
#    never written to disk, the page, or the log.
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

# ---------------------------------------------------------------------------
# CONFIG - add, remove, or swap sources here
# ---------------------------------------------------------------------------
$NewsFeeds = [ordered]@{
    'BleepingComputer'     = 'https://www.bleepingcomputer.com/feed/'
    'The Hacker News'      = 'https://feeds.feedburner.com/TheHackersNews'
    'Krebs on Security'    = 'https://krebsonsecurity.com/feed/'
    'The Record'           = 'https://therecord.media/feed'
    'SecurityWeek'         = 'https://www.securityweek.com/feed/'
    'Dark Reading'         = 'https://www.darkreading.com/rss.xml'
    'Schneier on Security' = 'https://www.schneier.com/feed/atom/'
    'SANS ISC'             = 'https://isc.sans.edu/rssfeed_full.xml'
}
$BreachFeeds = [ordered]@{
    'DataBreaches.net' = 'https://databreaches.net/feed/'
}
# CISA advisories come from CISA's official machine-readable CSAF repository
# (github.com/cisagov/CSAF). cisa.gov's own advisories RSS feed blocks automated
# readers (HTTP 403), so it is not used.
$CisaCsafFeeds = [ordered]@{
    'CISA ICS Advisories' = 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/'
    'CISA IT Advisories'  = 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/'
}
$HibpUrl = 'https://haveibeenpwned.com/api/v3/breaches'   # free, no key needed
$KevUrl  = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
$NvdUrl  = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

$MaxItemsPerFeed = 30     # per RSS feed
$HibpLatest      = 30     # most recently added HIBP breaches
$KevDays         = 30     # KEV entries added in the last N days
$NvdDays         = 3      # CVEs published in the last N days
$NvdMinCvss      = 7.0    # only keep CVEs at/above this score (High + Critical)
$CisaDays        = 30     # CISA advisories released/updated in the last N days
$CisaMaxPerFeed  = 15     # newest advisories to download per CISA feed
$NvdApiKey       = $env:NVD_API_KEY
$UserAgent       = 'CyberThreatDashboard/1.0 (local personal dashboard)'
$TaskName        = $Brand.TaskName      # edition-specific, so two editions can run side by side
$MaxDownloadMB   = 64     # hard cap per download (NVD pages are the largest)
$RequestTimeout  = 90     # seconds per request

$baseDir = $env:LOCALAPPDATA
if (-not $baseDir) { $baseDir = [IO.Path]::GetTempPath() }
$OutDir  = Join-Path $baseDir $Brand.DataFolder
$OutFile = Join-Path $OutDir 'dashboard.html'

$TagRules = @(
    @{ Label = 'Ransomware';    Rx = 'ransomware|extortion|lockbit|blackcat|akira|clop' }
    @{ Label = 'Zero-day';      Rx = 'zero[- ]day|0-day|actively exploited|in the wild' }
    @{ Label = 'Breach';        Rx = 'breach|leak(ed)?|stolen data|exposed data|data theft' }
    @{ Label = 'Phishing';      Rx = 'phishing|smishing|vishing|business email compromise|\bBEC\b' }
    @{ Label = 'Nation-state';  Rx = '\bAPT\d*|nation[- ]state|state[- ]sponsored|espionage' }
    @{ Label = 'Education';     Rx = '\beducat|\bschool|\bK-12|\bK12|universit|college|student|district' }
    @{ Label = 'Healthcare';    Rx = 'hospital|health ?care|medical|patient|HIPAA' }
    @{ Label = 'Government';    Rx = 'government|federal|municipal|city of|county|agency' }
    @{ Label = 'Vulnerability'; Rx = 'CVE-\d{4}-\d+|vulnerab|patch|exploit' }
    @{ Label = 'Privacy';       Rx = 'privacy|GDPR|CCPA|FERPA|surveillance|tracking' }
)
$rxOpt = [Text.RegularExpressions.RegexOptions]::IgnoreCase
foreach ($r in $TagRules) { $r.Regex = New-Object Text.RegularExpressions.Regex($r.Rx, $rxOpt) }
$BreachRegex = New-Object Text.RegularExpressions.Regex(
    '\b(breach(es|ed)?|data leak|leaked|ransomware|stolen data|exposed|data theft|extortion|hacked|compromised)\b', $rxOpt)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function V($Obj, [string]$Key) {
    # Safe lookup on a parsed-JSON dictionary (missing key -> no output).
    # Windows PowerShell 5.1 gives Dictionary[string,object] (ContainsKey);
    # PowerShell 7 gives a Hashtable/OrderedHashtable (Contains).
    if ($null -eq $Obj) { return }
    if ($Obj -is [Collections.Generic.IDictionary[string, object]]) {
        if ($Obj.ContainsKey($Key)) { $Obj[$Key] }
    } elseif ($Obj -is [Collections.IDictionary]) {
        if ($Obj.Contains($Key)) { $Obj[$Key] }
    }
}

function Get-SafeLink([string]$Link) {
    # Only absolute http(s) links make it into the page (no javascript:, data:, file:)
    if ([string]::IsNullOrWhiteSpace($Link)) { return $null }
    $u = $null
    if ([Uri]::TryCreate($Link.Trim(), [UriKind]::Absolute, [ref]$u) -and ($u.Scheme -eq 'https' -or $u.Scheme -eq 'http')) {
        return $u.AbsoluteUri
    }
    return $null
}

function ConvertTo-CleanText([string]$Text, [int]$Limit = 320) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    if ($Text.Length -gt 100000) { $Text = $Text.Substring(0, 100000) }   # bound work on huge inputs
    $t = [regex]::Replace($Text, '<[^>]+>', ' ')
    $t = [regex]::Replace($t, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '')     # strip control characters
    $t = [Net.WebUtility]::HtmlDecode($t)
    $t = [regex]::Replace($t, '\s+', ' ').Trim()
    if ($t.Length -gt $Limit) { $t = $t.Substring(0, $Limit).TrimEnd() + [char]0x2026 }
    return $t
}

function ConvertTo-IsoDate([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $s = $s.Trim()
    $s = [regex]::Replace($s, '\s(GMT|UTC|UT|Z)$', ' +00:00')
    $zones = @{ EST = '-05:00'; EDT = '-04:00'; CST = '-06:00'; CDT = '-05:00'
                MST = '-07:00'; MDT = '-06:00'; PST = '-08:00'; PDT = '-07:00' }
    $m = [regex]::Match($s, '\s([A-Z]{3})$')
    if ($m.Success -and $zones.ContainsKey($m.Groups[1].Value)) {
        $s = $s.Substring(0, $m.Index) + ' ' + $zones[$m.Groups[1].Value]
    }
    $s = [regex]::Replace($s, '\s([+-]\d{2})(\d{2})$', ' $1:$2')
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal
    $d = [DateTimeOffset]::MinValue
    foreach ($candidate in @($s, [regex]::Replace($s, '^[A-Za-z]{3},\s*', ''))) {
        if ([DateTimeOffset]::TryParse($candidate, $culture, $styles, [ref]$d)) {
            return $d.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        }
    }
    return $null
}

function Get-ItemTag([string]$Text) {
    $out = New-Object Collections.Generic.List[string]
    foreach ($r in $TagRules) { if ($r.Regex.IsMatch($Text)) { $out.Add($r.Label) } }
    return , $out.ToArray()
}

function Get-Severity($Score) {
    if ($null -eq $Score) { return $null }
    if ($Score -ge 9.0) { return 'critical' }
    if ($Score -ge 7.0) { return 'high' }
    if ($Score -ge 4.0) { return 'medium' }
    return 'low'
}

function Read-XmlDocument([byte[]]$Bytes) {
    # skip a BOM / leading whitespace that some feeds send before <?xml
    $i = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { $i = 3 }
    while ($i -lt $Bytes.Length -and @(0x20, 0x09, 0x0A, 0x0D) -contains $Bytes[$i]) { $i++ }
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Ignore          # no XXE / billion-laughs
    $settings.MaxCharactersFromEntities = 1024
    $settings.MaxCharactersInDocument = 50000000
    $settings.XmlResolver = $null
    $ms = [IO.MemoryStream]::new($Bytes, $i, ($Bytes.Length - $i))
    try {
        $reader = [Xml.XmlReader]::Create($ms, $settings)
        $doc = New-Object Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
        return , $doc
    } finally { $ms.Dispose() }
}

function ConvertFrom-JsonData([byte[]]$Bytes) {
    $text = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return , (ConvertFrom-Json -InputObject $text -AsHashtable -NoEnumerate)
    }
    # Windows PowerShell 5.1: ConvertFrom-Json chokes on large files, so use
    # the .NET serializer with the size limit lifted.
    Add-Type -AssemblyName System.Web.Extensions
    $js = New-Object Web.Script.Serialization.JavaScriptSerializer
    $js.MaxJsonLength = [int]::MaxValue
    return , ($js.DeserializeObject($text))
}

function New-Item2($Id, $Title, $Link, $Summary, $Source, $Date, $Tags) {
    $it = [ordered]@{ id = $Id; title = $Title; link = $Link; summary = $Summary
                      source = $Source; date = $Date; tags = [string[]]$Tags }
    if ($null -eq $it.tags) { $it.tags = [string[]]@() }
    return $it
}

# ---------------------------------------------------------------------------
# Source parsers
# ---------------------------------------------------------------------------
function ConvertFrom-Feed([byte[]]$Bytes, [string]$Source) {
    $doc = Read-XmlDocument $Bytes
    $items = New-Object Collections.Generic.List[object]
    foreach ($el in $doc.SelectNodes("//*[local-name()='item' or local-name()='entry']")) {
        $title = $null; $link = $null; $summary = $null; $date = $null
        foreach ($c in $el.ChildNodes) {
            if ($c.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            $n = $c.LocalName
            if ($n -eq 'title') { $title = $c.InnerText }
            elseif ($n -eq 'link') {
                $href = $c.GetAttribute('href')
                if ($href) {
                    $rel = $c.GetAttribute('rel')
                    if (-not $rel -or $rel -eq 'alternate' -or -not $link) { $link = $href }
                } elseif ($c.InnerText.Trim()) { $link = $c.InnerText.Trim() }
            }
            elseif (($n -eq 'description' -or $n -eq 'summary') -and -not $summary) { $summary = $c.InnerText }
            elseif (($n -eq 'encoded' -or $n -eq 'content') -and -not $summary) { $summary = $c.InnerText }
            elseif (($n -eq 'pubDate' -or $n -eq 'published' -or $n -eq 'date') -and -not $date) { $date = $c.InnerText }
            elseif ($n -eq 'updated' -and -not $date) { $date = $c.InnerText }
        }
        $title = ConvertTo-CleanText $title 300
        $link = Get-SafeLink $link
        if (-not $title -or -not $link) { continue }
        $summ = ConvertTo-CleanText $summary
        $items.Add((New-Item2 -Id $link -Title $title -Link $link -Summary $summ -Source $Source -Date (ConvertTo-IsoDate $date) -Tags (Get-ItemTag "$title $summ")))
        if ($items.Count -ge $MaxItemsPerFeed) { break }
    }
    return , $items.ToArray()
}

function ConvertFrom-Hibp([byte[]]$Bytes) {
    $data = @(ConvertFrom-JsonData $Bytes)
    if ($data.Count -eq 1 -and $data[0] -is [Collections.IList]) { $data = @($data[0]) }
    $latest = $data | Sort-Object -Property @{ Expression = { [string](V $_ 'AddedDate') } } -Descending |
              Select-Object -First $HibpLatest
    $items = New-Object Collections.Generic.List[object]
    $inv = [Globalization.CultureInfo]::InvariantCulture
    foreach ($b in $latest) {
        $name = [string](V $b 'Name')
        $title = [string](V $b 'Title'); if (-not $title) { $title = $name }
        $count = [int64](V $b 'PwnCount')
        $tags = @('Breach')
        if ((V $b 'IsSensitive') -eq $true) { $tags += 'Sensitive' }
        if ((V $b 'IsVerified') -eq $false) { $tags += 'Unverified' }
        $classes = (@(V $b 'DataClasses') | Where-Object { $_ }) -join ', '
        $domain = [string](V $b 'Domain'); if (-not $domain) { $domain = 'n/a' }
        $it = New-Item2 -Id "hibp:$name" -Title "$title - $($count.ToString('N0', $inv)) accounts" `
            -Link ('https://haveibeenpwned.com/PwnedWebsites#' + [Uri]::EscapeDataString($name)) `
            -Summary (ConvertTo-CleanText ([string](V $b 'Description'))) -Source 'Have I Been Pwned' `
            -Date (ConvertTo-IsoDate ([string](V $b 'AddedDate'))) -Tags $tags
        $it.extra = "Breach date: $(V $b 'BreachDate') · Domain: $domain · Data: $classes"
        $items.Add($it)
    }
    return , $items.ToArray()
}

function ConvertFrom-Kev([byte[]]$Bytes) {
    $data = ConvertFrom-JsonData $Bytes
    $cutoff = [DateTime]::UtcNow.AddDays(-$KevDays).ToString('yyyy-MM-dd')
    $items = New-Object Collections.Generic.List[object]
    foreach ($v in @(V $data 'vulnerabilities')) {
        $added = [string](V $v 'dateAdded')
        if ([string]::CompareOrdinal($added, $cutoff) -lt 0) { continue }
        $cve = [string](V $v 'cveID')
        if ($cve -notmatch '^CVE-\d{4}-\d{4,}$') { continue }   # only well-formed IDs become links
        $tags = @('Exploited (KEV)', [string](V $v 'vendorProject'), [string](V $v 'product')) | Where-Object { $_ }
        if (([string](V $v 'knownRansomwareCampaignUse')).ToLower() -eq 'known') { $tags = @($tags) + 'Ransomware use' }
        $it = New-Item2 -Id $cve -Title "$cve - $(V $v 'vulnerabilityName')" -Link "https://nvd.nist.gov/vuln/detail/$cve" `
            -Summary (ConvertTo-CleanText ([string](V $v 'shortDescription')) 500) -Source 'CISA KEV' -Date (ConvertTo-IsoDate $added) -Tags @($tags)
        $it.cve = $cve
        $it.extra = "Action: $(ConvertTo-CleanText ([string](V $v 'requiredAction')) 200) · Federal due date: $(V $v 'dueDate')"
        $items.Add($it)
    }
    return , $items.ToArray()
}

function Get-Cvss($Metrics) {
    foreach ($pair in @(@('cvssMetricV40', '4.0'), @('cvssMetricV31', '3.1'), @('cvssMetricV30', '3.0'), @('cvssMetricV2', '2.0'))) {
        $best = $null
        foreach ($m in @(V $Metrics $pair[0])) {
            if ($null -eq $m) { continue }
            $s = V (V $m 'cvssData') 'baseScore'
            if ($null -ne $s -and ($null -eq $best -or [double]$s -gt $best)) { $best = [double]$s }
        }
        if ($null -ne $best) { return @($best, $pair[1]) }
    }
    return @($null, $null)
}

function Get-NvdUrl([int]$StartIndex) {
    $end = [DateTime]::UtcNow
    $start = $end.AddDays(-$NvdDays)
    $fmt = "yyyy-MM-dd'T'HH:mm:ss'.000'"
    return "$($NvdUrl)?pubStartDate=$($start.ToString($fmt))&pubEndDate=$($end.ToString($fmt))&resultsPerPage=2000&startIndex=$StartIndex"
}

function ConvertFrom-Nvd([byte[]]$FirstPage) {
    $items = New-Object Collections.Generic.List[object]
    $bytes = $FirstPage; $idx = 0
    while ($true) {
        $data = ConvertFrom-JsonData $bytes
        foreach ($wrap in @(V $data 'vulnerabilities')) {
            $c = V $wrap 'cve'
            $score, $ver = Get-Cvss (V $c 'metrics')
            if ($null -eq $score -or $score -lt $NvdMinCvss) { continue }
            $desc = ''
            foreach ($d in @(V $c 'descriptions')) { if ((V $d 'lang') -eq 'en') { $desc = [string](V $d 'value'); break } }
            $cwes = New-Object Collections.Generic.SortedSet[string]
            foreach ($w in @(V $c 'weaknesses')) {
                foreach ($d in @(V $w 'description')) {
                    $val = [string](V $d 'value'); if ($val.StartsWith('CWE-')) { $null = $cwes.Add($val) }
                }
            }
            $cid = [string](V $c 'id')
            if ($cid -notmatch '^CVE-\d{4}-\d{4,}$') { continue }
            $it = New-Item2 -Id $cid -Title $cid -Link "https://nvd.nist.gov/vuln/detail/$cid" -Summary (ConvertTo-CleanText $desc 600) -Source 'NVD' `
                -Date (ConvertTo-IsoDate ([string](V $c 'published'))) -Tags @($cwes | Select-Object -First 4)
            $it.cve = $cid
            $it.score = $score
            $it.severity = Get-Severity $score
            $it.extra = "CVSS $ver base score $score · Status: $(V $c 'vulnStatus')"
            $items.Add($it)
        }
        $per = [int](V $data 'resultsPerPage'); $total = [int](V $data 'totalResults')
        $idx += $per
        if ($per -le 0 -or $idx -ge $total) { break }
        if ($NvdApiKey) { Start-Sleep -Seconds 1 } else { Start-Sleep -Seconds 6 }   # NVD rate limits
        $bytes = Complete-Fetch (Start-Fetch (Get-NvdUrl $idx) $NvdHeaders)
    }
    return , $items.ToArray()
}

function ConvertFrom-CsafChangeList([byte[]]$Bytes) {
    # changes.csv lists "year/file.json","timestamp", newest first. Only well-formed
    # relative paths are accepted, so the list can't point the app anywhere else.
    $cutoff = [DateTime]::UtcNow.AddDays(-$CisaDays).ToString('yyyy-MM-dd')
    $out = New-Object Collections.Generic.List[object]
    $seen = New-Object 'Collections.Generic.HashSet[string]'
    foreach ($line in ([Text.Encoding]::UTF8.GetString($Bytes) -split "`r?`n")) {
        $parts = $line.Split(',')
        if ($parts.Count -lt 2) { continue }
        $path = $parts[0].Trim().Trim('"')
        $date = $parts[1].Trim().Trim('"')
        if ($path -notmatch '^\d{4}/[a-z0-9][a-z0-9-]{2,60}\.json$') { continue }
        if ($date.Length -lt 10 -or [string]::CompareOrdinal($date.Substring(0, 10), $cutoff) -lt 0) { continue }
        if (-not $seen.Add($path)) { continue }
        $out.Add([pscustomobject]@{ Path = $path; Date = $date })
    }
    $sorted = @($out | Sort-Object -Property Date -Descending | Select-Object -First $CisaMaxPerFeed)
    return , $sorted
}

function ConvertFrom-CsafAdvisory([byte[]]$Bytes, [string]$Source, [string]$Area, [string]$FileUrl) {
    $d = ConvertFrom-JsonData $Bytes
    $doc = V $d 'document'
    $tracking = V $doc 'tracking'
    $id = [string](V $tracking 'id')
    if ($id -notmatch '^[A-Za-z0-9-]{4,40}$') { throw "Unexpected advisory id" }
    $title = ConvertTo-CleanText ("$id - " + [string](V $doc 'title')) 300
    $summary = ''; $sectors = ''
    foreach ($n in @(V $doc 'notes')) {
        $cat = [string](V $n 'category'); $ntitle = [string](V $n 'title')
        if ($cat -eq 'summary' -and -not $summary) { $summary = ConvertTo-CleanText ([string](V $n 'text')) 400 }
        if ($ntitle -match 'sectors' -and -not $sectors) { $sectors = ConvertTo-CleanText ([string](V $n 'text')) 160 }
    }
    # Link: the advisory page on cisa.gov when CISA lists one, otherwise the file on CISA's GitHub
    $link = $null
    foreach ($r in @(V $doc 'references')) {
        $u = Get-SafeLink ([string](V $r 'url'))
        if ((V $r 'category') -eq 'self' -and $u -and ([Uri]$u).Host -eq 'www.cisa.gov') { $link = $u; break }
    }
    if (-not $link) {
        $link = Get-SafeLink ($FileUrl.Replace('https://raw.githubusercontent.com/cisagov/CSAF/develop/', 'https://github.com/cisagov/CSAF/blob/develop/'))
    }
    $best = $null
    $cves = New-Object Collections.Generic.List[string]
    foreach ($v in @(V $d 'vulnerabilities')) {
        $cve = [string](V $v 'cve')
        if ($cve -match '^CVE-\d{4}-\d{4,}$' -and -not $cves.Contains($cve)) { $cves.Add($cve) }
        foreach ($s in @(V $v 'scores')) {
            foreach ($k in 'cvss_v4', 'cvss_v3') {
                $bs = V (V $s $k) 'baseScore'
                if ($null -ne $bs -and ($null -eq $best -or [double]$bs -gt $best)) { $best = [double]$bs }
            }
        }
    }
    $date = ConvertTo-IsoDate ([string](V $tracking 'current_release_date'))
    if (-not $date) { $date = ConvertTo-IsoDate ([string](V $tracking 'initial_release_date')) }
    $tags = [string[]](@('CISA Advisory', $Area) + (Get-ItemTag "$title $summary $sectors"))
    $it = New-Item2 -Id $link -Title $title -Link $link -Summary $summary -Source $Source -Date $date -Tags $tags
    $it.cves = [string[]]$cves.ToArray()
    if ($null -ne $best) { $it.score = $best; $it.severity = Get-Severity $best }
    $extraParts = @()
    if ($null -ne $best) { $extraParts += 'Highest CVSS ' + $best.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
    if ($cves.Count -gt 0) {
        $list = (@($cves | Select-Object -First 4) -join ', ')
        if ($cves.Count -gt 4) { $list += " (+$($cves.Count - 4) more)" }
        $extraParts += "CVEs: $list"
    }
    if ($sectors) { $extraParts += "Sectors: $sectors" }
    $it.extra = $extraParts -join ' · '
    return $it
}

function Get-CsafAdvisory([byte[]]$ChangesBytes, [string]$Source, [string]$BaseUrl) {
    $area = 'IT'; if ($BaseUrl -match '/OT/') { $area = 'ICS/OT' }
    $entries = ConvertFrom-CsafChangeList $ChangesBytes
    $pending = @(foreach ($e in $entries) {
        $url = $BaseUrl + $e.Path
        [pscustomobject]@{ Url = $url; Task = (Start-Fetch $url $null) }
    })
    $items = New-Object Collections.Generic.List[object]
    $failed = 0
    foreach ($p in $pending) {
        try { $items.Add((ConvertFrom-CsafAdvisory -Bytes (Complete-Fetch $p.Task) -Source $Source -Area $area -FileUrl $p.Url)) } catch { $failed++ }
    }
    if ($pending.Count -gt 0 -and $items.Count -eq 0) { throw "Could not read any of the $($pending.Count) latest advisories" }
    return , $items.ToArray()
}

# ---------------------------------------------------------------------------
# HTTP (all sources fetched in parallel)
# ---------------------------------------------------------------------------
function Start-Fetch([string]$Url, [hashtable]$Headers) {
    $req = New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Get, $Url)
    if ($Headers -and $Headers.Count -gt 0) {
        # Requests that carry a key (the optional NVD API key) never follow redirects,
        # so the key can't be forwarded to another host or over plain HTTP.
        foreach ($k in $Headers.Keys) { $null = $req.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) }
        return $script:HttpKeyed.SendAsync($req)
    }
    return $script:Http.SendAsync($req)
}

function Complete-Fetch($Task) {
    $resp = $Task.GetAwaiter().GetResult()
    # Refuse anything that ended up off HTTPS (e.g. a redirect downgrade)
    if ($resp.RequestMessage.RequestUri.Scheme -ne 'https') { throw "Refused non-HTTPS response from $($resp.RequestMessage.RequestUri.Host)" }
    if (-not $resp.IsSuccessStatusCode) { throw "HTTP $([int]$resp.StatusCode) $($resp.ReasonPhrase)" }
    $len = $resp.Content.Headers.ContentLength
    if ($null -ne $len -and $len -gt ($MaxDownloadMB * 1MB)) { throw "Response too large ($len bytes)" }
    return , ($resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult())
}

# Network blips, a slow site or a run right after the PC wakes up shouldn't count as a failure
function Test-TransientError($Err) {
    if ([string]$Err.Exception.Message -match '^HTTP (408|425|429|500|502|503|504)\b') { return 'server' }
    $ex = $Err.Exception
    while ($ex) {
        if ($ex -is [Net.WebException]) {
            if ([string]$ex.Status -in 'ConnectFailure', 'ReceiveFailure', 'SendFailure', 'ConnectionClosed', 'KeepAliveFailure',
                'NameResolutionFailure', 'PipelineFailure', 'Timeout', 'RequestCanceled', 'UnknownError') { return 'network' }
            return $null                     # e.g. TrustFailure (certificate problem): retrying won't help
        }
        if ($ex -is [OperationCanceledException] -or $ex -is [TimeoutException]) { return 'timeout' }
        if ($ex -is [Net.Sockets.SocketException] -or $ex -is [IO.IOException]) { return 'network' }
        $ex = $ex.InnerException
    }
    return $null
}

# Items saved by the last successful update, for sources that can't be reached right now
function Read-PreviousData([string]$Path) {
    $prev = @{}
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $prev }
        $old = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $when = [DateTime]::Parse([string]$old.updated, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
        if (([DateTime]::UtcNow - $when).TotalDays -gt 7) { return $prev }     # too old to show
        foreach ($b in 'news', 'breaches', 'kev', 'cves') {
            foreach ($it in @($old.$b)) {
                if ($null -eq $it) { continue }
                $h = [ordered]@{}
                foreach ($pr in $it.PSObject.Properties) {
                    if ($pr.Name -eq 'tags' -or $pr.Name -eq 'cves') { $h[$pr.Name] = [string[]]@($pr.Value) } else { $h[$pr.Name] = $pr.Value }
                }
                $key = "$b|$($h.source)"
                if (-not $prev.ContainsKey($key)) { $prev[$key] = New-Object Collections.Generic.List[object] }
                $prev[$key].Add($h)
            }
        }
    } catch { $prev = @{} }
    return $prev
}

function Select-UniqueSorted($List) {
    $seen = New-Object 'Collections.Generic.HashSet[string]'
    $out = New-Object Collections.Generic.List[object]
    foreach ($it in $List) {
        $k = [string]$it.link; if (-not $k) { $k = [string]$it.id }
        if ($seen.Add($k)) { $out.Add($it) }
    }
    $sorted = @($out | Sort-Object -Property @{ Expression = { [string]$_.date } } -Descending)
    return , $sorted
}

function Open-Dashboard([string]$Path) {
    if ($env:CTD_TEST_NO_BROWSER -eq '1') { return }   # automated tests only
    $uri = ([Uri]$Path).AbsoluteUri
    $candidates = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    foreach ($exe in $candidates) {
        if ($exe -and (Test-Path -LiteralPath $exe)) {
            Start-Process -FilePath $exe -ArgumentList "--app=`"$uri`"", '--window-size=1300,900'
            [void](Set-DashboardWindowIdentity 20)
            return
        }
    }
    Start-Process -FilePath $Path   # default browser
}

# The dashboard opens in an Edge/Chrome app window, and the browser builds that window's taskbar
# icon and pin from the page's 16 px icon (stretched, so blurry). Give the window this program's
# identity instead: Windows then reads the icon for the taskbar button and any pin straight from
# this program's .exe, at the exact size the display needs.
$script:WindowHelper = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class CtdWindow {
    delegate bool EnumProc(IntPtr h, IntPtr p);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr p);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
    [DllImport("shell32.dll")] static extern int SHGetPropertyStoreForWindow(IntPtr h, ref Guid iid, out IPropertyStore ps);
    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        [PreserveSig] int GetCount(out uint c);
        [PreserveSig] int GetAt(uint i, out PropertyKey k);
        [PreserveSig] int GetValue(ref PropertyKey k, out PropVariant v);
        [PreserveSig] int SetValue(ref PropertyKey k, ref PropVariant v);
        [PreserveSig] int Commit();
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)] struct PropertyKey { public Guid fmtid; public uint pid; }
    [StructLayout(LayoutKind.Explicit)] struct PropVariant { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr p; [FieldOffset(16)] public IntPtr pad; }
    static readonly Guid AppModel = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
    static readonly Guid StoreIid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");

    public static IntPtr[] Find(string title) {
        var found = new List<IntPtr>();
        EnumWindows(delegate (IntPtr h, IntPtr p) {
            if (!IsWindowVisible(h)) return true;
            var c = new StringBuilder(256); GetClassName(h, c, 256);
            if (c.ToString() != "Chrome_WidgetWin_1") return true;
            var t = new StringBuilder(512); GetWindowText(h, t, 512);
            if (t.ToString() == title) found.Add(h);
            return true;
        }, IntPtr.Zero);
        return found.ToArray();
    }
    public static void SetIcons(IntPtr h, IntPtr small, IntPtr big) {
        SendMessage(h, 0x80, (IntPtr)0, small);    // WM_SETICON, ICON_SMALL (title bar)
        SendMessage(h, 0x80, (IntPtr)1, big);      // ICON_BIG (taskbar, Alt+Tab)
    }
    public static IntPtr GetIcon(IntPtr h, int which) { return SendMessage(h, 0x7F, (IntPtr)which, IntPtr.Zero); }
    static void Set(IPropertyStore ps, uint pid, string s) {
        var k = new PropertyKey(); k.fmtid = AppModel; k.pid = pid;
        var v = new PropVariant(); v.vt = 31; v.p = Marshal.StringToCoTaskMemUni(s);   // VT_LPWSTR
        try { ps.SetValue(ref k, ref v); } finally { Marshal.FreeCoTaskMem(v.p); }
    }
    public static bool SetIdentity(IntPtr h, string appId, string relaunchCommand, string iconResource, string name) {
        Guid iid = StoreIid; IPropertyStore ps;
        if (SHGetPropertyStoreForWindow(h, ref iid, out ps) != 0 || ps == null) return false;
        try {
            Set(ps, 2, relaunchCommand); Set(ps, 3, iconResource); Set(ps, 4, name);   // relaunch details first,
            Set(ps, 5, appId);                                                        // then the app ID
            ps.Commit(); return true;
        } finally { Marshal.ReleaseComObject(ps); }
    }
    public static string GetAppId(IntPtr h) {
        Guid iid = StoreIid; IPropertyStore ps;
        if (SHGetPropertyStoreForWindow(h, ref iid, out ps) != 0 || ps == null) return null;
        try {
            var k = new PropertyKey(); k.fmtid = AppModel; k.pid = 5; PropVariant v;
            if (ps.GetValue(ref k, out v) != 0 || v.vt != 31) return null;
            return Marshal.PtrToStringUni(v.p);
        } finally { Marshal.ReleaseComObject(ps); }
    }
}
'@

# Each edition's window has its own title, so one edition never claims the other's window
function Get-WindowTitle {
    if ($Brand.Edition -and $Brand.Edition -ne 'Standard') { return "$($Brand.ProductName) - $($Brand.Edition)" }
    return [string]$Brand.ProductName
}

function Set-DashboardWindowIdentity([int]$WatchSeconds = 12) {
    try {
        $self = (Get-Process -Id $PID).Path
        if ($self -notmatch '\.exe$' -or $self -match '\\(powershell|pwsh)\.exe$') { return $false }   # script runs keep the browser's icon
        $exe = Join-Path $AppDir 'CyberThreatDashboard.exe'
        if (-not (Test-Path -LiteralPath $exe)) { $exe = $self }
        if (-not ('CtdWindow' -as [type])) { Add-Type -TypeDefinition $script:WindowHelper }
        $appId = "EMNSecurity.CyberThreatDashboard.$TaskName"
        $title = Get-WindowTitle
        $sw = [Diagnostics.Stopwatch]::StartNew(); $seen = $false
        while ($true) {
            foreach ($h in [CtdWindow]::Find($title)) {
                $seen = $true
                if ([CtdWindow]::GetAppId($h) -ne $appId) { [void][CtdWindow]::SetIdentity($h, $appId, "`"$exe`"", "$exe,0", $title) }
            }
            if ($WatchSeconds -le 0 -or $sw.Elapsed.TotalSeconds -ge $WatchSeconds) { break }
            Start-Sleep -Milliseconds 400
        }
        return $seen
    } catch { return $false }
}

function Test-Scheduled {
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return $false }
    return [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
}

$AppDir = Join-Path $OutDir 'app'
$AutoUpdateOffFile = Join-Path $OutDir 'autoupdate-off'   # written by -Unschedule; keeps auto-update off

function Get-HostInfo {
    $hostExe = (Get-Process -Id $PID).Path
    $compiled = -not $PSCommandPath -or ((Split-Path $hostExe -Leaf) -notmatch '^(powershell|pwsh)(\.exe)?$')
    return [pscustomobject]@{ HostExe = $hostExe; Compiled = $compiled }
}

function Get-FileSha256([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Stop-BackgroundRun {
    # A scheduled update may be running from the private copy (which locks the file):
    # stop it so the copy can be replaced or removed. Only touches our own app folder.
    if (Get-Command Stop-ScheduledTask -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -ne $PID -and $_.Path -and $_.Path.StartsWith($AppDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Remove-AppCopy {
    if (-not (Test-Path -LiteralPath $AppDir)) { return }
    Stop-BackgroundRun
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $AppDir); $i++) {
        try { Remove-Item -LiteralPath $AppDir -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 500 }
    }
}

function Install-AppCopy {
    # The scheduled task runs a private copy in your profile, so it never depends on
    # (or runs whatever later lands in) your Downloads folder. Kept on the version you run.
    $h = Get-HostInfo
    if (-not (Test-Path -LiteralPath $AppDir)) { New-Item -ItemType Directory -Path $AppDir -Force | Out-Null }
    if ($h.Compiled) { $src = $h.HostExe; $target = Join-Path $AppDir 'CyberThreatDashboard.exe' }
    else { $src = $PSCommandPath; $target = Join-Path $AppDir 'CyberDashboard.ps1' }
    if ([IO.Path]::GetFullPath($src) -ne [IO.Path]::GetFullPath($target) -and (Get-FileSha256 $src) -ne (Get-FileSha256 $target)) {
        try {
            Copy-Item -LiteralPath $src -Destination $target -Force -ErrorAction Stop
        } catch {
            Stop-BackgroundRun                  # a background update had the copy open
            Start-Sleep -Milliseconds 800
            Copy-Item -LiteralPath $src -Destination $target -Force -ErrorAction Stop
        }
    }
    Get-ChildItem -LiteralPath $AppDir -File | Where-Object { $_.FullName -ne $target } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    return [pscustomobject]@{ Target = $target; Compiled = $h.Compiled; HostExe = $h.HostExe }
}

function Get-ScheduleInterval {
    # The interval of the existing task (keeps a custom -ScheduleMinutes), else the default
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return $ScheduleMinutes }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        try { return [int][Xml.XmlConvert]::ToTimeSpan([string]$task.Triggers[0].Repetition.Interval).TotalMinutes } catch { $null = $_ }
    }
    return $ScheduleMinutes
}

function Register-AutoUpdate([int]$Minutes) {
    $copy = Install-AppCopy
    if ($copy.Compiled) {
        # The .exe is a windowless program: scheduled runs never open a window
        $action = New-ScheduledTaskAction -Execute $copy.Target -Argument "-NoOpen -ScheduleMinutes $Minutes"
    } else {
        $action = New-ScheduledTaskAction -Execute $copy.HostExe `
            -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$($copy.Target)`" -NoOpen -ScheduleMinutes $Minutes"
    }
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
    # Runs as you, only while you're logged on, with a standard (non-admin) token
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
        -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
        -Principal $principal -Description "Refreshes the $($Brand.ProductName) ($($Brand.Edition) edition) in the background." -Force | Out-Null
}

function Sync-AutoUpdate {
    # Opening the dashboard: automatic updates are on by default unless you turned them off.
    if (Test-Path -LiteralPath $AutoUpdateOffFile) { return }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) { Register-AutoUpdate $ScheduleMinutes; return }
    $copy = Install-AppCopy                      # background copy follows the version you run
    if ($copy.Compiled -and [string]$task.Actions[0].Execute -ne $copy.Target) { Register-AutoUpdate (Get-ScheduleInterval) }
}

function Show-Notice([string]$Text, [string]$Color = 'Green') {
    # Script version: console. Windowless .exe: a message box, only when someone is there to see it.
    if ((Get-HostInfo).Compiled) {
        if (-not $NoOpen) {
            Add-Type -AssemblyName System.Windows.Forms
            [void][Windows.Forms.MessageBox]::Show($Text, $Brand.ProductName)
        }
    } else { Write-Host $Text -ForegroundColor $Color }
}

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

# Small progress window for the .exe (it has no console window to show progress in)
$script:Progress = $null
function Open-ProgressWindow([int]$Total) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        [Windows.Forms.Application]::EnableVisualStyles()
        $f = New-Object Windows.Forms.Form
        $f.AutoScaleDimensions = New-Object Drawing.SizeF(96, 96); $f.AutoScaleMode = 'Dpi'
        $f.Text = $Brand.ProductName
        $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.StartPosition = 'CenterScreen'
        $f.ClientSize = New-Object Drawing.Size(440, 116)
        $f.Font = New-Object Drawing.Font('Segoe UI', 9)
        $ico = Get-BrandIcon (Get-Process -Id $PID).Path; if ($ico) { $f.Icon = $ico }
        $title = New-Object Windows.Forms.Label
        $title.Text = 'Pulling the latest cybersecurity sources...'
        $title.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
        $title.Location = New-Object Drawing.Point(16, 14); $title.Size = New-Object Drawing.Size(408, 22)
        $bar = New-Object Windows.Forms.ProgressBar
        $bar.Location = New-Object Drawing.Point(16, 44); $bar.Size = New-Object Drawing.Size(408, 18)
        $bar.Minimum = 0; $bar.Maximum = [Math]::Max(1, $Total); $bar.Style = 'Continuous'
        $status = New-Object Windows.Forms.Label
        $status.Text = 'Connecting...'; $status.ForeColor = [Drawing.SystemColors]::GrayText
        $status.Location = New-Object Drawing.Point(16, 72); $status.Size = New-Object Drawing.Size(408, 34)
        $f.Controls.AddRange(@($title, $bar, $status))
        $f.Show()
        [Windows.Forms.Application]::DoEvents()
        $script:Progress = @{ Form = $f; Bar = $bar; Status = $status }
    } catch { $script:Progress = $null }
}

function Update-ProgressWindow([string]$Text, [switch]$Step) {
    if (-not $script:Progress) { return }
    try {
        $bar = $script:Progress.Bar
        if ($Step -and $bar.Value -lt $bar.Maximum) { $bar.Value = $bar.Value + 1 }
        if ($Text) { $script:Progress.Status.Text = $Text }
        [Windows.Forms.Application]::DoEvents()
    } catch { $null = $_ }
}

function Close-ProgressWindow {
    if (-not $script:Progress) { return }
    try { $script:Progress.Form.Close(); $script:Progress.Form.Dispose() } catch { $null = $_ }
    $script:Progress = $null
}

# Allow dot-sourcing for testing without running anything
if ($MyInvocation.InvocationName -eq '.') { return }

$Interactive = (Get-HostInfo).Compiled -and -not $NoOpen

# The windowless .exe has no console for errors: show them in a message box instead
trap {
    Close-ProgressWindow
    if ($Interactive) {
        Add-Type -AssemblyName System.Windows.Forms
        [void][Windows.Forms.MessageBox]::Show("Something went wrong:`n`n$($_.Exception.GetBaseException().Message)",
            $Brand.ProductName, 'OK', 'Error')
    }
    break
}

# ---------------------------------------------------------------------------
# Auto-update: on by default for the .exe; -Schedule / -Unschedule to change
# ---------------------------------------------------------------------------
if ($Unschedule) {
    $was = Test-Scheduled
    if ($was) {
        Stop-BackgroundRun
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Remove-AppCopy
    # Remember the choice, so opening the dashboard doesn't switch it back on
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    Set-Content -LiteralPath $AutoUpdateOffFile -Value "Automatic updates turned off $(Get-Date -Format o)" -Encoding UTF8
    if ($was) { Show-Notice 'Automatic updates are turned off. To turn them back on, run: CyberThreatDashboard.exe -Schedule' }
    else { Show-Notice 'Automatic updates were already off.' }
    return
}
if ($Schedule) {
    try {
        if (Test-Path -LiteralPath $AutoUpdateOffFile) { Remove-Item -LiteralPath $AutoUpdateOffFile -Force }
        Register-AutoUpdate $ScheduleMinutes
        Show-Notice "Automatic updates are on: every $ScheduleMinutes minutes while you're logged in."
    } catch {
        Show-Notice "Couldn't turn on automatic updates: $($_.Exception.Message)" 'Yellow'
    }
} elseif ($Interactive) {
    try { Sync-AutoUpdate } catch { $null = $_ }     # never let this stop the dashboard from opening
}

if ($Interactive) { Open-ProgressWindow ($NewsFeeds.Count + $BreachFeeds.Count + $CisaCsafFeeds.Count + 3) }

# ---------------------------------------------------------------------------
# Fetch everything
# ---------------------------------------------------------------------------
# Every configured source must be HTTPS
$allUrls = @($NewsFeeds.Values) + @($BreachFeeds.Values) + @($CisaCsafFeeds.Values) + @($HibpUrl, $KevUrl, $NvdUrl)
foreach ($u in $allUrls) {
    if (-not ([string]$u).StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Config error: only https:// sources are allowed ($u)"
    }
}

# TLS 1.2 or newer only (older protocols are switched off for this process).
# Certificate validation is left fully on - it is never bypassed.
#  - Windows PowerShell 5.1 (.NET Framework): pin TLS 1.2 explicitly.
#  - PowerShell 7 (.NET): the OS default already excludes old protocols.
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
Add-Type -AssemblyName System.Net.Http
$handler = New-Object Net.Http.HttpClientHandler
$handler.AutomaticDecompression = [Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate
$handler.AllowAutoRedirect = $true
$handler.MaxAutomaticRedirections = 3
$handler.UseCookies = $false          # no cookies stored or sent
$script:Http = New-Object Net.Http.HttpClient($handler)
$keyedHandler = New-Object Net.Http.HttpClientHandler
$keyedHandler.AutomaticDecompression = $handler.AutomaticDecompression
$keyedHandler.AllowAutoRedirect = $false   # never forward the API key elsewhere
$keyedHandler.UseCookies = $false
$script:HttpKeyed = New-Object Net.Http.HttpClient($keyedHandler)
foreach ($client in $script:Http, $script:HttpKeyed) {
    $client.Timeout = [TimeSpan]::FromSeconds($RequestTimeout)
    $client.MaxResponseContentBufferSize = $MaxDownloadMB * 1MB   # also caps responses without a size header
    $null = $client.DefaultRequestHeaders.UserAgent.TryParseAdd($UserAgent)
}
$NvdHeaders = @{}
if ($NvdApiKey) { $NvdHeaders['apiKey'] = $NvdApiKey }

Write-Host 'Cyber Threat Dashboard - pulling sources...' -ForegroundColor Cyan
$jobs = New-Object Collections.Generic.List[object]
foreach ($k in $NewsFeeds.Keys) {
    $jobs.Add([pscustomobject]@{ Name = $k; Kind = 'rss'; Bucket = 'news'; Url = $NewsFeeds[$k]; Headers = $null; Task = (Start-Fetch $NewsFeeds[$k] $null) })
}
foreach ($k in $BreachFeeds.Keys) {
    $jobs.Add([pscustomobject]@{ Name = $k; Kind = 'rss'; Bucket = 'breaches'; Url = $BreachFeeds[$k]; Headers = $null; Task = (Start-Fetch $BreachFeeds[$k] $null) })
}
foreach ($k in $CisaCsafFeeds.Keys) {
    $jobs.Add([pscustomobject]@{ Name = $k; Kind = 'csaf'; Bucket = 'news'; Base = $CisaCsafFeeds[$k]
        Url = ($CisaCsafFeeds[$k] + 'changes.csv'); Headers = $null; Task = (Start-Fetch ($CisaCsafFeeds[$k] + 'changes.csv') $null) })
}
$jobs.Add([pscustomobject]@{ Name = 'Have I Been Pwned'; Kind = 'hibp'; Bucket = 'breaches'; Url = $HibpUrl; Headers = $null; Task = (Start-Fetch $HibpUrl $null) })
$jobs.Add([pscustomobject]@{ Name = 'CISA KEV'; Kind = 'kev'; Bucket = 'kev'; Url = $KevUrl; Headers = $null; Task = (Start-Fetch $KevUrl $null) })
$jobs.Add([pscustomobject]@{ Name = 'NVD'; Kind = 'nvd'; Bucket = 'cves'; Url = (Get-NvdUrl 0); Headers = $NvdHeaders; Task = (Start-Fetch (Get-NvdUrl 0) $NvdHeaders) })

$buckets = @{}
foreach ($b in 'news', 'breaches', 'kev', 'cves') { $buckets[$b] = New-Object Collections.Generic.List[object] }
$sources = New-Object Collections.Generic.List[object]

$previous = Read-PreviousData (Join-Path $OutDir 'data.json')
foreach ($j in $jobs) {
    $attempt = 0
    while ($true) {
        try {
            $bytes = Complete-Fetch $j.Task
            switch ($j.Kind) {
                'rss'  { $items = ConvertFrom-Feed $bytes $j.Name }
                'hibp' { $items = ConvertFrom-Hibp $bytes }
                'kev'  { $items = ConvertFrom-Kev $bytes }
                'nvd'  { $items = ConvertFrom-Nvd $bytes }
                'csaf' { $items = Get-CsafAdvisory -ChangesBytes $bytes -Source $j.Name -BaseUrl $j.Base }
            }
            foreach ($it in $items) { $buckets[$j.Bucket].Add($it) }
            $note = ''; if ($attempt -gt 0) { $note = " (after $attempt retr$(if ($attempt -eq 1) { 'y' } else { 'ies' }))" }
            $sources.Add([ordered]@{ name = $j.Name; ok = $true; count = @($items).Count })
            Write-Host ("  OK    {0,-22} {1,4} items{2}" -f $j.Name, @($items).Count, $note) -ForegroundColor Green
            Update-ProgressWindow "Loaded $($j.Name)" -Step
            break
        } catch {
            $kind = Test-TransientError $_
            $maxRetries = 2; if ($kind -eq 'timeout') { $maxRetries = 1 }   # a slow site already used up the timeout
            if ($kind -and $attempt -lt $maxRetries) {
                $attempt++
                Write-Host ("  ...   {0,-22} retrying ({1})" -f $j.Name, $kind) -ForegroundColor DarkYellow
                Update-ProgressWindow "Retrying $($j.Name)..."
                Start-Sleep -Seconds (4 * $attempt)
                $j.Task = Start-Fetch $j.Url $j.Headers
                continue
            }
            $msg = $_.Exception.GetBaseException().Message
            if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) }
            $kept = $previous["$($j.Bucket)|$($j.Name)"]
            $keptCount = 0
            if ($kept) { foreach ($it in $kept) { $buckets[$j.Bucket].Add($it) }; $keptCount = $kept.Count; $msg += " - showing $keptCount items from the last update" }
            $sources.Add([ordered]@{ name = $j.Name; ok = $false; count = $keptCount; error = $msg })
            Write-Host ("  FAIL  {0,-22} {1}" -f $j.Name, $msg) -ForegroundColor Yellow
            Update-ProgressWindow "Couldn't reach $($j.Name)" -Step
            break
        }
    }
}
$script:Http.Dispose()
$script:HttpKeyed.Dispose()

if (-not @($sources | Where-Object { $_.ok }).Count -and (Test-Path -LiteralPath $OutFile)) {
    Write-Host "Couldn't reach any sources - check the internet connection. Keeping the last dashboard." -ForegroundColor Yellow
    Update-ProgressWindow "Couldn't reach any sources - showing the last update"
    Start-Sleep -Seconds 2
    Close-ProgressWindow
    if (-not $NoOpen) { Open-Dashboard $OutFile }
    exit 1
}

# Breach-related news also shows on the Breaches tab
foreach ($it in $buckets['news']) { if ($BreachRegex.IsMatch([string]$it.title)) { $buckets['breaches'].Add($it) } }

# Flag new CVEs that CISA says are being actively exploited
$kevIds = New-Object 'Collections.Generic.HashSet[string]'
foreach ($k in $buckets['kev']) { $null = $kevIds.Add([string]$k.cve) }
foreach ($c in $buckets['cves']) { if ($kevIds.Contains([string]$c.cve)) { $c.tags = [string[]](@('Exploited (KEV)') + @($c.tags)) } }
foreach ($n in $buckets['news']) {
    if ($n.Contains('cves')) {
        foreach ($cv in @($n.cves)) { if ($kevIds.Contains($cv)) { $n.tags = [string[]](@('Exploited (KEV)') + @($n.tags)); break } }
    }
}

$state = [ordered]@{
    updated  = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    news     = Select-UniqueSorted $buckets['news']
    breaches = Select-UniqueSorted $buckets['breaches']
    kev      = Select-UniqueSorted $buckets['kev']
    cves     = Select-UniqueSorted $buckets['cves']
    sources  = $sources.ToArray()
    config   = [ordered]@{ nvd_days = $NvdDays; kev_days = $KevDays; nvd_min_cvss = $NvdMinCvss
                           refresh_minutes = (Get-ScheduleInterval); scheduled = (Test-Scheduled) }
}
$json = ConvertTo-Json -InputObject $state -Depth 8 -Compress
# Make the JSON safe to embed inside a <script> block, whatever PowerShell version serialized it:
# no '<', '>' or '&' can survive, so feed text can never close the block (e.g. '</script>').
# U+2028/U+2029 are escaped too (valid in JSON, line breaks to older JavaScript engines).
$json = $json.Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e').Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')

# ---------------------------------------------------------------------------
# Dashboard page
# ---------------------------------------------------------------------------
$page = @'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '__SCRIPT_HASH__'; style-src '__STYLE_HASH__'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
__FAVICON__
<title>__WINDOW_TITLE__</title>
<style>
__FONT_FACES__:root{__THEME_VARS__}
*{box-sizing:border-box}
html{color-scheme:var(--scheme)}
body{margin:0;font:14px/1.5 __FONT__;background:var(--bg);color:var(--text)}
header{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;
padding:var(--hpad);background:var(--headerbg);color:var(--headertext);border-bottom:var(--hline,3px) solid var(--accent2)}
header .muted{color:var(--headermuted)}
h1{font-size:18px;margin:0;letter-spacing:.2px;display:flex;align-items:center;gap:16px}
h1 .logo{display:block;width:auto;height:var(--logoh)}
h1 .sep{width:1px;align-self:stretch;background:var(--line)}
.muted{color:var(--muted);font-size:12.5px}
button{background:var(--btnbg,var(--panel2));color:var(--btntext,var(--text));border:1px solid var(--btnborder,var(--line));border-radius:var(--btnradius,6px);padding:7px 14px;cursor:pointer;font:inherit;font-weight:600}
button:hover{border-color:var(--accent);filter:brightness(1.06)}
.muted,.meta,.tag,.lbl,.tabs .cnt,footer,.credit,.newb,.extra,.sev{font-family:__MONOFONT__}
.lbl{text-transform:var(--lblcase,none);letter-spacing:var(--lblspacing,0px)}
main{max-width:1200px;margin:0 auto;padding:18px 20px 40px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:16px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:var(--cardradius,10px);padding:14px 16px;cursor:pointer}
.stat:hover{border-color:var(--accent)}
.stat .num{font-size:28px;font-weight:700}
.stat .lbl{color:var(--muted);font-size:12.5px}
.stat.crit .num{color:var(--crit)} .stat.kev .num{color:var(--high)}
.tabs{display:flex;gap:6px;flex-wrap:wrap;border-bottom:1px solid var(--line);margin-bottom:12px}
.tabs button{border:none;border-bottom:2px solid transparent;border-radius:0;background:none;padding:9px 14px;color:var(--muted);font-weight:500;filter:none}
.tabs button.active{color:var(--text);border-bottom-color:var(--accent)}
.tabs .cnt{display:inline-block;margin-left:6px;padding:0 7px;border-radius:10px;background:var(--panel2);font-size:11.5px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center}
.toolbar input[type=search]{flex:1 1 260px;min-width:0}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:var(--inputradius,6px);padding:7px 12px;font:inherit}
.chk{display:flex;gap:6px;align-items:center;color:var(--muted);font-size:13px}
.list{display:grid;gap:10px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--cardradius,10px);padding:12px 16px}
.card.new{border-left:3px solid var(--new)}
.card h3{margin:4px 0 4px;font-size:15px;line-height:1.35}
.card h3 a{color:var(--text);text-decoration:none}
.card h3 a:hover{color:var(--accent);text-decoration:underline}
.card p{margin:4px 0;color:var(--text2)}
.meta{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12px;color:var(--muted)}
.src{color:var(--accent);font-weight:600}
.extra{font-size:12.5px;color:var(--muted);margin-top:4px}
.tags{display:flex;flex-wrap:wrap;gap:5px;margin-top:6px}
.tag{font-size:11px;padding:1px 8px;border-radius:10px;background:var(--panel2);border:1px solid var(--line);color:var(--muted);cursor:pointer}
.tag.hot{color:var(--crit);border-color:var(--crit)}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;padding:1px 8px;border-radius:4px;color:var(--sevtext)}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}.sev.low{background:var(--low)}
.newb{font-size:10.5px;font-weight:700;color:var(--newtext)}
.empty{color:var(--muted);text-align:center;padding:40px}
footer{margin-top:24px;font-size:12px;color:var(--muted)}
footer .s{display:inline-block;margin:2px 10px 2px 0}
footer .bad{color:var(--crit)}
.credit{margin-top:14px;padding-top:12px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}
.credit a{color:var(--accent);text-decoration:none}
.credit a:hover{text-decoration:underline}
@media (max-width:600px){header,main{padding-left:16px;padding-right:16px}}
</style></head>
<body>
<header>
  <div><h1>__BRAND_HEADER__</h1><div id="updated" class="muted"></div></div>
  <button id="reload" title="Reload this page to pick up the latest data">&#x21BB; Reload</button>
</header>
<main>
  <section class="stats">
    <div class="stat" data-tab="news"><div class="num" id="s-news">-</div><div class="lbl">News stories · last 24h</div></div>
    <div class="stat" data-tab="breaches"><div class="num" id="s-breaches">-</div><div class="lbl">Breach reports · last 7 days</div></div>
    <div class="stat kev" data-tab="kev"><div class="num" id="s-kev">-</div><div class="lbl" id="l-kev">Actively exploited (CISA KEV)</div></div>
    <div class="stat crit" data-tab="cves"><div class="num" id="s-cves">-</div><div class="lbl" id="l-cves">Critical CVEs</div></div>
  </section>
  <nav class="tabs" id="tabs">
    <button data-tab="news" class="active">News<span class="cnt" id="c-news">0</span></button>
    <button data-tab="breaches">Data Breaches<span class="cnt" id="c-breaches">0</span></button>
    <button data-tab="kev">Exploited Vulns<span class="cnt" id="c-kev">0</span></button>
    <button data-tab="cves">New CVEs<span class="cnt" id="c-cves">0</span></button>
  </nav>
  <div class="toolbar">
    <input id="q" type="search" placeholder="Search titles, summaries, CVE IDs, vendors...">
    <select id="src"><option value="">All sources</option></select>
    <select id="tagf"><option value="">All tags</option></select>
    <select id="sort"><option value="date">Newest first</option><option value="sev">Highest severity</option></select>
    <label class="chk"><input type="checkbox" id="newonly"> New since last visit</label>
  </div>
  <div id="list" class="list"></div>
  <footer id="sources"></footer>
  __CREDIT_BLOCK__
</main>
<script id="dashboard-data" type="application/json">__DATA_JSON__</script>
<script>
"use strict";
const $ = s => document.querySelector(s);
const DATA = JSON.parse(document.getElementById("dashboard-data").textContent);
let TAB = "news", autoReloading = false;
let PREV_VISIT = 0;
try { PREV_VISIT = +localStorage.getItem("cd_lastVisit") || 0; } catch (e) {}
if (!PREV_VISIT) PREV_VISIT = Date.now() - 24 * 3600 * 1000;
window.addEventListener("beforeunload", () => {
  if (autoReloading) return;   // keep NEW markers across automatic reloads
  try { localStorage.setItem("cd_lastVisit", String(Date.now())); } catch (e) {}
});

const SEV_RANK = {critical: 4, high: 3, medium: 2, low: 1};
const HOT_TAGS = new Set(["Exploited (KEV)", "Ransomware use", "Zero-day", "Ransomware"]);
const arr = x => Array.isArray(x) ? x : (x == null ? [] : [x]);
for (const k of ["news", "breaches", "kev", "cves", "sources"]) DATA[k] = arr(DATA[k]);

function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function safeUrl(u) { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : "#"; } catch (e) { return "#"; } }
function ago(iso) {
  const t = Date.parse(iso); if (isNaN(t)) return "";
  const m = Math.round((Date.now() - t) / 60000);
  if (m < 1) return "just now"; if (m < 60) return m + "m ago";
  const h = Math.round(m / 60); if (h < 48) return h + "h ago";
  return Math.round(h / 24) + "d ago";
}
function within(iso, hours) { const t = Date.parse(iso); return !isNaN(t) && Date.now() - t <= hours * 3600 * 1000; }

function renderAll() {
  const c = DATA.config || {};
  $("#updated").title = c.scheduled ? "To turn automatic updates off, run: CyberThreatDashboard.exe -Unschedule" : "";
  $("#updated").textContent = `Updated ${new Date(DATA.updated).toLocaleString()} · ` +
    (c.scheduled ? `auto-updates every ${c.refresh_minutes} min` : "run Cyber Dashboard again for the latest");
  $("#s-news").textContent = DATA.news.filter(i => within(i.date, 24)).length;
  $("#s-breaches").textContent = DATA.breaches.filter(i => within(i.date, 24 * 7)).length;
  $("#s-kev").textContent = DATA.kev.length;
  $("#l-kev").textContent = `Actively exploited (CISA KEV) · last ${c.kev_days}d`;
  $("#s-cves").textContent = DATA.cves.filter(i => i.severity === "critical").length;
  $("#l-cves").textContent = `Critical CVEs (9.0+) · last ${c.nvd_days}d`;
  for (const k of ["news", "breaches", "kev", "cves"]) $("#c-" + k).textContent = DATA[k].length;
  buildFilters();
  renderList();
  $("#sources").innerHTML = "Sources: " + DATA.sources.map(s =>
    `<span class="s ${s.ok ? "" : "bad"}" title="${esc(s.error || (s.count + " items"))}">${s.ok ? "&#10003;" : "&#10007;"} ${esc(s.name)} (${s.count})</span>`).join("");
}

function buildFilters() {
  const items = DATA[TAB];
  const keep = (sel, values, label) => {
    const cur = sel.value;
    sel.innerHTML = `<option value="">${label}</option>` + values.map(v => `<option>${esc(v)}</option>`).join("");
    sel.value = values.includes(cur) ? cur : "";
  };
  keep($("#src"), [...new Set(items.map(i => i.source))].sort(), "All sources");
  const counts = {};
  items.forEach(i => arr(i.tags).forEach(t => counts[t] = (counts[t] || 0) + 1));
  keep($("#tagf"), Object.keys(counts).sort((a, b) => counts[b] - counts[a]).slice(0, 60), "All tags");
}

function renderList() {
  const q = $("#q").value.trim().toLowerCase();
  const src = $("#src").value, tag = $("#tagf").value, newOnly = $("#newonly").checked;
  let items = DATA[TAB].filter(i =>
    (!src || i.source === src) &&
    (!tag || arr(i.tags).includes(tag)) &&
    (!newOnly || Date.parse(i.date) > PREV_VISIT) &&
    (!q || [i.title, i.summary, i.extra, arr(i.tags).join(" ")].join(" ").toLowerCase().includes(q)));
  if ($("#sort").value === "sev") {
    items = [...items].sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0)
      || (b.score || 0) - (a.score || 0)
      || (arr(b.tags).includes("Exploited (KEV)") - arr(a.tags).includes("Exploited (KEV)")));
  }
  $("#list").innerHTML = items.length
    ? items.slice(0, 400).map(card).join("")
    : `<div class="empty">Nothing to show here. Check the source list at the bottom if a feed failed.</div>`;
}

function card(it) {
  const isNew = it.date && Date.parse(it.date) > PREV_VISIT;
  const sev = it.severity ? `<span class="sev ${esc(it.severity)}">${esc(it.severity)}${it.score != null ? " " + Number(it.score).toFixed(1) : ""}</span>` : "";
  const tags = arr(it.tags).map(t => `<span class="tag${HOT_TAGS.has(t) ? " hot" : ""}" data-tag="${esc(t)}">${esc(t)}</span>`).join("");
  return `<article class="card${isNew ? " new" : ""}">
    <div class="meta">${sev}<span class="src">${esc(it.source)}</span>
      <span title="${esc(it.date ? new Date(it.date).toLocaleString() : "")}">${it.date ? ago(it.date) : ""}</span>
      ${isNew ? '<span class="newb">&#9679; NEW</span>' : ""}</div>
    <h3><a href="${esc(safeUrl(it.link))}" target="_blank" rel="noopener noreferrer">${esc(it.title)}</a></h3>
    ${it.summary ? `<p>${esc(it.summary)}</p>` : ""}
    ${it.extra ? `<div class="extra">${esc(it.extra)}</div>` : ""}
    ${tags ? `<div class="tags">${tags}</div>` : ""}</article>`;
}

function setTab(t) {
  TAB = t;
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === t));
  $("#sort").value = (t === "cves") ? "sev" : "date";
  buildFilters(); renderList();
}

document.querySelectorAll("[data-tab]").forEach(el => el.addEventListener("click", () => setTab(el.dataset.tab)));
["#q", "#src", "#tagf", "#sort", "#newonly"].forEach(s => $(s).addEventListener("input", renderList));
$("#list").addEventListener("click", e => {
  const t = e.target.closest(".tag"); if (!t) return;
  $("#tagf").value = t.dataset.tag; renderList();
});
$("#reload").addEventListener("click", () => location.reload());
// With auto-update on, the page reloads itself to show freshly pulled data
if ((DATA.config || {}).scheduled) {
  setInterval(() => { autoReloading = true; location.reload(); }, Math.max(5, DATA.config.refresh_minutes) * 60 * 1000);
}
renderAll();
</script>
</body></html>
'@

# Brand: theme colors, header logo and credit (all values HTML-encoded; colors validated)
function ConvertTo-HtmlEncoded([string]$s) { return [Net.WebUtility]::HtmlEncode($s) }
$themeVars = New-Object Text.StringBuilder
foreach ($k in ($Brand.Theme.Keys | Sort-Object)) {
    $v = [string]$Brand.Theme[$k]
    if ($v -notmatch '^(#[0-9A-Fa-f]{6}|light|dark|uppercase|none|\d{1,3}px( \d{1,3}px){0,3})$') { throw "Invalid theme value for $k" }
    [void]$themeVars.Append("--$k`:$v;")
}
[void]$themeVars.Append("--logoh:$([int]$Brand.DashLogoHeight)px")
$font = [string]$Brand.DashFont
if ($font -notmatch "^[A-Za-z0-9 ,'-]+$") { throw 'Invalid dashboard font' }
$monoFont = [string]$Brand.DashMonoFont
if (-not $monoFont) { $monoFont = $font }
if ($monoFont -notmatch "^[A-Za-z0-9 ,'-]+$") { throw 'Invalid dashboard mono font' }
$fontFaces = New-Object Text.StringBuilder
foreach ($ff in @($Brand.DashFonts)) {
    if ($null -eq $ff) { continue }
    if ([string]$ff.family -notmatch '^[A-Za-z0-9 -]{2,40}$' -or [string]$ff.weight -notmatch '^\d{3}( \d{3,4})?$' -or [string]$ff.format -notmatch '^(woff|woff2)$') { throw 'Invalid embedded font' }
    $null = [Convert]::FromBase64String([string]$ff.data)      # must be valid base64
    [void]$fontFaces.Append("@font-face{font-family:'$($ff.family)';font-weight:$($ff.weight);font-style:normal;font-display:swap;src:url(data:font/$($ff.format);base64,$($ff.data)) format('$($ff.format)')}`n")
}
$product = ConvertTo-HtmlEncoded $Brand.ProductName
if ($Brand.DashLogo) {
    $null = [Convert]::FromBase64String($Brand.DashLogo)      # must be valid base64
    $brandHeader = "<img class=`"logo`" src=`"data:image/png;base64,$($Brand.DashLogo)`" alt=`"$(ConvertTo-HtmlEncoded $Brand.DashLogoAlt)`"><span class=`"sep`"></span><span>$product</span>"
} else {
    $brandHeader = "&#x1F6E1;&#xFE0F; $product"
}
$creditParts = @($product)
if ($Brand.Credit) { $creditParts += ConvertTo-HtmlEncoded $Brand.Credit }
$creditLink = Get-SafeLink $Brand.CreditUrl
if ($creditLink) { $creditParts += "<a href=`"$(ConvertTo-HtmlEncoded $creditLink)`" target=`"_blank`" rel=`"noopener noreferrer`">$(ConvertTo-HtmlEncoded ([Uri]$creditLink).Host)</a>" }
if ($Brand.Contact) { $creditParts += ConvertTo-HtmlEncoded $Brand.Contact }
if ($Brand.Copyright) { $creditParts += ConvertTo-HtmlEncoded $Brand.Copyright }
if ($Brand.Tagline) { $creditParts += "<em>$(ConvertTo-HtmlEncoded $Brand.Tagline)</em>" }
$page = $page.Replace('__FONT_FACES__', $fontFaces.ToString()).Replace('__THEME_VARS__', $themeVars.ToString())
$page = $page.Replace('__WINDOW_TITLE__', (ConvertTo-HtmlEncoded (Get-WindowTitle)))
$page = $page.Replace('__MONOFONT__', $monoFont).Replace('__FONT__', $font).Replace('__PRODUCT__', $product)
$creditBlock = ''
if ($Brand.ShowCredit -ne $false) { $creditBlock = '<div class="credit">' + ($creditParts -join ' &middot; ') + '</div>' }
$favicon = '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNTYgMjU2Ij48ZGVmcz48bGluZWFyR3JhZGllbnQgaWQ9InQiIHgxPSIwIiB5MT0iMCIgeDI9IjEiIHkyPSIxIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiMxNjIxM0IiLz48c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMwQTBGMUUiLz48L2xpbmVhckdyYWRpZW50PjxsaW5lYXJHcmFkaWVudCBpZD0ibiIgeDE9IjAiIHkxPSIwIiB4Mj0iMSIgeTI9IjEiPjxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iIzJFRTZENiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iIzVCNkNGRiIvPjwvbGluZWFyR3JhZGllbnQ+PC9kZWZzPjxyZWN0IHg9IjgiIHk9IjgiIHdpZHRoPSIyNDAiIGhlaWdodD0iMjQwIiByeD0iNTYiIGZpbGw9InVybCgjdCkiLz48ZyB0cmFuc2Zvcm09InRyYW5zbGF0ZSgxMjggMTMyKSBzY2FsZSguNzQpIHRyYW5zbGF0ZSgtMTI4IC0xMjkpIj48cGF0aCBkPSJNMTI4IDE2IEMxNTQgMzAgMTg2IDM4IDIxNCA0MCBDMjIxIDQwIDIyNiA0NiAyMjYgNTMgVjExNiBDMjI2IDE3NiAxODYgMjIyIDEyOCAyNDIgQzcwIDIyMiAzMCAxNzYgMzAgMTE2IFY1MyBDMzAgNDYgMzUgNDAgNDIgNDAgQzcwIDM4IDEwMiAzMCAxMjggMTYgWiIgZmlsbD0iIzJFRTZENiIgZmlsbC1vcGFjaXR5PSIuMTAiIHN0cm9rZT0idXJsKCNuKSIgc3Ryb2tlLXdpZHRoPSIyOCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIvPjxsaW5lIHgxPSIxMjgiIHkxPSIxNDAiIHgyPSIxODQiIHkyPSI5MiIgc3Ryb2tlPSIjMkVFNkQ2IiBzdHJva2Utd2lkdGg9IjI0IiBzdHJva2UtbGluZWNhcD0icm91bmQiLz48Y2lyY2xlIGN4PSIxMjgiIGN5PSIxNDAiIHI9IjIyIiBmaWxsPSIjZmZmIi8+PGNpcmNsZSBjeD0iMTcyIiBjeT0iMTc0IiByPSIyMiIgZmlsbD0iI0ZGNUM3QSIvPjwvZz48L3N2Zz4=">'
if ($Brand.DashFavicon -match '^[A-Za-z0-9+/=]+$') { $favicon = '<link rel="icon" type="image/x-icon" href="data:image/x-icon;base64,' + $Brand.DashFavicon + '">' }
$page = $page.Replace('__FAVICON__', $favicon).Replace('__BRAND_HEADER__', $brandHeader).Replace('__CREDIT_BLOCK__', $creditBlock)

# Browsers hash inline code after normalising line endings to LF, so do the same.
$page = $page.Replace("`r`n", "`n")
function Get-CspHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return 'sha256-' + [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) }
    finally { $sha.Dispose() }
}
$scriptBody = [regex]::Match($page, '(?s)<script>(.*?)</script>').Groups[1].Value
$styleBody  = [regex]::Match($page, '(?s)<style>(.*?)</style>').Groups[1].Value
$page = $page.Replace('__SCRIPT_HASH__', (Get-CspHash $scriptBody)).Replace('__STYLE_HASH__', (Get-CspHash $styleBody))
$html = $page.Replace('__DATA_JSON__', $json)

# Write atomically: a half-written page is never shown, even mid-refresh
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$tmp = "$OutFile.tmp"
[IO.File]::WriteAllText($tmp, $html, (New-Object Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmp -Destination $OutFile -Force

# Same data as plain JSON for the Mailer (nothing secret in it)
$dataFile = Join-Path $OutDir 'data.json'
[IO.File]::WriteAllText("$dataFile.tmp", $json, (New-Object Text.UTF8Encoding($false)))
Move-Item -LiteralPath "$dataFile.tmp" -Destination $dataFile -Force

$okCount = @($sources | Where-Object { $_.ok }).Count
Write-Host ("Done: {0}/{1} sources OK · {2} news · {3} breach items · {4} exploited · {5} CVEs" -f `
    $okCount, $sources.Count, $state.news.Count, $state.breaches.Count, $state.kev.Count, $state.cves.Count) -ForegroundColor Cyan
Write-Host "Saved to $OutFile"

Update-ProgressWindow 'Opening the dashboard...'
Close-ProgressWindow
if (-not $NoOpen) { Open-Dashboard $OutFile } else { [void](Set-DashboardWindowIdentity 0) }
