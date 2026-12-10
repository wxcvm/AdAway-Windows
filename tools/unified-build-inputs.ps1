# Local build evidence only: this is not a signature or release attestation.
# Dot-source from the trusted build scripts. All paths are fixed.
function Get-UnifiedInputSnapshot {
    param([Parameter(Mandatory=$true)][string]$Root)
    $paths = @(
        'installer.iss',
        'listener_restore_service_candidate.exe',
        'listener_restore_setup_candidate.exe',
        'listener_restore_install_acl_candidate.exe',
        'dist-service-candidate/adblock-listener-restore-candidate.exe'
    )
    $files = [ordered]@{}
    foreach ($relative in $paths) {
        $path = Join-Path $Root $relative
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Missing unified build input: $relative"
        }
        $files[$relative] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    return $files
}
function Assert-UnifiedInputSnapshot {
    param(
        [Parameter(Mandatory=$true)][System.Collections.IDictionary]$Expected,
        [Parameter(Mandatory=$true)][System.Collections.IDictionary]$Actual
    )
    if ($Expected.Count -ne $Actual.Count) {
        throw 'Unified build input set changed'
    }
    foreach ($key in $Actual.Keys) {
        if (!$Expected.Contains($key) -or
            $Expected[$key] -isnot [string] -or
            $Expected[$key] -notmatch '^[0-9a-fA-F]{64}$' -or
            $Expected[$key] -ine $Actual[$key]) {
            throw "Unified build input changed: $key"
        }
    }
}
function Read-UnifiedBuildReceipt {
    param([Parameter(Mandatory=$true)][string]$Root,
          [Parameter(Mandatory=$true)][string]$PublisherCertificateSha256)
    $path = Join-Path $Root 'dist-unified-candidate/build-inputs.json'
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        throw 'Missing unified build input receipt'
    }
    $receipt = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if ($receipt -isnot [System.Collections.IDictionary] -or
        $receipt.schema -ne 1 -or
        $receipt.publisherCertificateSha256 -isnot [string] -or
        $receipt.publisherCertificateSha256 -ine $PublisherCertificateSha256 -or
        $receipt.inputs -isnot [System.Collections.IDictionary]) {
        throw 'Invalid unified build input receipt'
    }
    Assert-UnifiedInputSnapshot -Expected $receipt.inputs -Actual (Get-UnifiedInputSnapshot -Root $Root)
}
