# Cyber Threat Dashboard - code signing (Azure Artifact Signing)
# Copyright (c) 2026 EMN Security LLC.
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Signs every .exe under -Root with Azure Artifact Signing and verifies the
  signatures. Runs in GitHub Actions only.

.DESCRIPTION
  No secrets are stored anywhere: GitHub issues a short-lived identity token
  (OIDC) for this one job, Azure trusts it through a federated credential, and
  the signing key never leaves Microsoft's hardware security modules.

  Needs these repository variables (identifiers, not secrets):
    AZURE_CLIENT_ID, AZURE_TENANT_ID,
    ARTIFACT_SIGNING_ENDPOINT, ARTIFACT_SIGNING_ACCOUNT, ARTIFACT_SIGNING_PROFILE
#>
[CmdletBinding()]
param([string]$Root = 'dist/editions')
$ErrorActionPreference = 'Stop'

# Pinned tool versions (update deliberately, like the pinned GitHub Actions)
$SdkBuildToolsVersion = '10.0.26100.7175'
$SigningClientVersion = '1.0.146'
$TimestampUrl = 'http://timestamp.acs.microsoft.com'   # RFC 3161; responses are signed

foreach ($n in 'AZURE_CLIENT_ID', 'AZURE_TENANT_ID', 'ARTIFACT_SIGNING_ENDPOINT', 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE') {
    if (-not [Environment]::GetEnvironmentVariable($n)) { throw "Repository variable $n is not set" }
}
if ($env:AZURE_CLIENT_ID -notmatch '^[0-9a-fA-F-]{36}$' -or $env:AZURE_TENANT_ID -notmatch '^[0-9a-fA-F-]{36}$') { throw 'AZURE_CLIENT_ID / AZURE_TENANT_ID must be GUIDs' }
if ($env:ARTIFACT_SIGNING_ENDPOINT -notmatch '^https://[a-z0-9]+\.codesigning\.azure\.net/?$') { throw 'ARTIFACT_SIGNING_ENDPOINT must look like https://eus.codesigning.azure.net' }
foreach ($n in 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE') {
    if ([Environment]::GetEnvironmentVariable($n) -notmatch '^[A-Za-z0-9-]{3,64}$') { throw "$n has unexpected characters" }
}

# 1) Sign in to Azure with this job's GitHub identity token (nothing stored)
if (-not $env:ACTIONS_ID_TOKEN_REQUEST_URL) { throw 'No GitHub identity token available (the job needs permissions: id-token: write)' }
$tokenUrl = "$($env:ACTIONS_ID_TOKEN_REQUEST_URL)&audience=api://AzureADTokenExchange"
$oidc = (Invoke-RestMethod -Uri $tokenUrl -Headers @{ Authorization = "Bearer $($env:ACTIONS_ID_TOKEN_REQUEST_TOKEN)" }).value
az login --service-principal --username $env:AZURE_CLIENT_ID --tenant $env:AZURE_TENANT_ID --federated-token $oidc --allow-no-subscriptions --output none
if ($LASTEXITCODE -ne 0) { throw 'Azure sign-in failed - check the federated credential on the app registration' }
Remove-Variable oidc

try {
    # 2) Signing tools: SignTool + the Artifact Signing client (pinned versions from nuget.org)
    if (-not (Get-Command nuget -ErrorAction SilentlyContinue)) { throw 'nuget is not available on this build machine' }
    $tools = Join-Path $env:RUNNER_TEMP 'signing-tools'
    nuget install Microsoft.Windows.SDK.BuildTools -Version $SdkBuildToolsVersion -OutputDirectory $tools -NonInteractive | Out-Null
    nuget install Microsoft.ArtifactSigning.Client -Version $SigningClientVersion -OutputDirectory $tools -NonInteractive | Out-Null
    $signtool = Get-ChildItem $tools -Recurse -Filter signtool.exe | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
    $dlib = Get-ChildItem $tools -Recurse -Filter Azure.CodeSigning.Dlib.dll | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
    if (-not $signtool -or -not $dlib) { throw 'Could not find signtool.exe or Azure.CodeSigning.Dlib.dll (x64)' }
    "SignTool: $($signtool.FullName)"
    "Signing client: $($dlib.FullName)"

    # 3) Which account and certificate profile to sign with; use only the Azure CLI sign-in above
    $metadata = Join-Path $tools 'metadata.json'
    $md = [ordered]@{
        Endpoint = $env:ARTIFACT_SIGNING_ENDPOINT.TrimEnd('/')
        CodeSigningAccountName = $env:ARTIFACT_SIGNING_ACCOUNT
        CertificateProfileName = $env:ARTIFACT_SIGNING_PROFILE
        CorrelationId = "github-$($env:GITHUB_RUN_ID)"
        ExcludeCredentials = @('EnvironmentCredential', 'ManagedIdentityCredential', 'WorkloadIdentityCredential',
            'SharedTokenCacheCredential', 'VisualStudioCredential', 'VisualStudioCodeCredential',
            'AzurePowerShellCredential', 'AzureDeveloperCliCredential', 'InteractiveBrowserCredential')
    }
    [IO.File]::WriteAllText($metadata, (ConvertTo-Json $md), (New-Object Text.UTF8Encoding($false)))

    # 4) Sign, then verify every file
    $files = @(Get-ChildItem $Root -Recurse -Filter *.exe | ForEach-Object { $_.FullName })
    if ($files.Count -eq 0) { throw "No .exe files found under $Root" }
    & $signtool.FullName sign /v /fd SHA256 /tr $TimestampUrl /td SHA256 /dlib $dlib.FullName /dmdf $metadata $files
    if ($LASTEXITCODE -ne 0) { throw "SignTool failed (exit $LASTEXITCODE)" }
    foreach ($f in $files) {
        $sig = Get-AuthenticodeSignature -LiteralPath $f
        "{0}: {1} | {2} | timestamped {3}" -f (Split-Path $f -Leaf), $sig.Status, $sig.SignerCertificate.Subject, [bool]$sig.TimeStamperCertificate
        if ($sig.Status -ne 'Valid') { throw "Signature on $f is $($sig.Status)" }
        if (-not $sig.TimeStamperCertificate) { throw "Signature on $f is not timestamped" }
    }
} finally {
    az logout 2>$null | Out-Null
}

# 5) Checksums change after signing: rewrite each edition's SHA256SUMS.txt
foreach ($d in Get-ChildItem $Root -Directory) {
    Get-ChildItem $d.FullName -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Get-FileHash -Algorithm SHA256 |
        ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(), (Split-Path $_.Path -Leaf) } |
        Set-Content (Join-Path $d.FullName 'SHA256SUMS.txt') -Encoding ascii
}
"Signed and verified $($files.Count) file(s)."
