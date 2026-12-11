# Build an isolated unified candidate from an already signed service payload.
# No signing secrets are accepted, no release asset is created, and no child
# installer is executed. Sign the resulting outer EXE separately and run the
# FinalBundle preflight before it is considered for acceptance.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$PublisherCertificateSha256,
    [string]$Compiler = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Windows build runner required.' }
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
& (Join-Path $PSScriptRoot 'check-unified-installer-signing.ps1') -Phase ServicePayload -PublisherCertificateSha256 $PublisherCertificateSha256 -BuildRoot $root
. (Join-Path $PSScriptRoot 'unified-build-inputs.ps1')
$before = Get-UnifiedInputSnapshot -Root $root
. (Join-Path $PSScriptRoot 'unified-desktop-staging.ps1')
Assert-UnifiedDesktopStaging -Root $root
$hash = $before['dist-service-candidate/adblock-listener-restore-candidate.exe']
$out = Join-Path $root 'dist-unified-candidate/adblock-unified-candidate.exe'
if (Test-Path -LiteralPath (Split-Path -Parent $out)) {
    throw 'Refusing to reuse an existing unified candidate output directory.'
}
$compilerPath = (Resolve-Path -LiteralPath $Compiler).Path
Push-Location $root
try {
    & $compilerPath '/DUnifiedRestoreBundle=1' "/DUnifiedRestorePayloadSha256=$hash" 'installer.iss'
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $out -PathType Leaf)) {
        throw 'Unified candidate compilation failed.'
    }
    Assert-UnifiedInputSnapshot -Expected $before -Actual (Get-UnifiedInputSnapshot -Root $root)
    & (Join-Path $PSScriptRoot 'check-unified-installer-signing.ps1') -Phase ServicePayload -PublisherCertificateSha256 $PublisherCertificateSha256 -BuildRoot $root
    Assert-UnifiedInputSnapshot -Expected $before -Actual (Get-UnifiedInputSnapshot -Root $root)
    $receiptPath = Join-Path (Split-Path -Parent $out) 'build-inputs.json'
    if (Test-Path -LiteralPath $receiptPath) { throw 'Refusing to overwrite build input receipt.' }
    [ordered]@{
        schema = 2
        publisherCertificateSha256 = $PublisherCertificateSha256.ToUpperInvariant()
        inputs = $before
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $receiptPath -Encoding utf8
    Read-UnifiedBuildReceipt -Root $root -PublisherCertificateSha256 $PublisherCertificateSha256
    Write-Output "Built isolated candidate: $out"
    Write-Output 'Outer Authenticode signing and FinalBundle preflight still required. Not a release asset.'
} finally {
    Pop-Location
}
