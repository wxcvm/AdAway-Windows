# Preflight for the future unified installer ONLY. The existing unsigned
# desktop packaging and ordinary update channel remain unchanged.
# Run in Windows PowerShell 7 on a trusted build runner.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('ServicePayload','FinalBundle')]
    [string]$Phase,
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$PublisherCertificateSha256,
    [string]$BuildRoot = (Join-Path $PSScriptRoot '..')
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Unified installer signing preflight requires Windows.' }
$root = (Resolve-Path -LiteralPath $BuildRoot).Path
$relativePaths = @(
    'listener_restore_service_candidate.exe',
    'listener_restore_setup_candidate.exe',
    'listener_restore_install_acl_candidate.exe',
    'dist-service-candidate/adblock-listener-restore-candidate.exe'
)
if ($Phase -eq 'FinalBundle') {
    $relativePaths += 'dist-unified-candidate/adblock-unified-candidate.exe'
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    foreach ($relative in $relativePaths) {
        $path = Join-Path $root $relative
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Missing unified installer signing input: $relative"
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or
            $signature.SignatureType -ne 'Authenticode' -or
            $null -eq $signature.SignerCertificate) {
            throw "Unified installer signing rejected: $relative ($($signature.Status), $($signature.SignatureType))"
        }
        $certificateHash = [BitConverter]::ToString(
            $sha.ComputeHash($signature.SignerCertificate.RawData)
        ).Replace('-','')
        if ($certificateHash -ine $PublisherCertificateSha256) {
            throw "Unified installer publisher mismatch: $relative"
        }
        Write-Output "Verified trusted publisher: $relative"
    }
} finally {
    $sha.Dispose()
}
if ($Phase -eq 'FinalBundle') {
    . (Join-Path $PSScriptRoot 'unified-build-inputs.ps1')
    Read-UnifiedBuildReceipt -Root $root -PublisherCertificateSha256 $PublisherCertificateSha256
    . (Join-Path $PSScriptRoot 'unified-desktop-staging.ps1')
    Assert-UnifiedDesktopStaging -Root $root
    $outer = Join-Path $root 'dist-unified-candidate/adblock-unified-candidate.exe'
    Write-Output "Signed outer SHA256: $((Get-FileHash -LiteralPath $outer -Algorithm SHA256).Hash)"
}
Write-Output "Unified installer signing preflight passed: $Phase"
# This verifies files at the build boundary, not the embedded bytes, install
# transaction, runtime publisher check, UAC observation, or release approval.
