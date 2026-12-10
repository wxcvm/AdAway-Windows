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
$payload = Join-Path $root 'dist-service-candidate/adblock-listener-restore-candidate.exe'
$hash = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash
$out = Join-Path $root 'dist-unified-candidate/adblock-unified-candidate.exe'
if (Test-Path -LiteralPath $out) { throw 'Refusing to overwrite an existing unified candidate.' }
$compilerPath = (Resolve-Path -LiteralPath $Compiler).Path
Push-Location $root
try {
    & $compilerPath '/DUnifiedRestoreBundle=1' "/DUnifiedRestorePayloadSha256=$hash" 'installer.iss'
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $out -PathType Leaf)) {
        throw 'Unified candidate compilation failed.'
    }
    if ((Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash -ne $hash) {
        throw 'Service payload changed during build; discard candidate.'
    }
    & (Join-Path $PSScriptRoot 'check-unified-installer-signing.ps1') -Phase ServicePayload -PublisherCertificateSha256 $PublisherCertificateSha256 -BuildRoot $root
    Write-Output "Built isolated candidate: $out"
    Write-Output 'Outer Authenticode signing and FinalBundle preflight still required. Not a release asset.'
} finally {
    Pop-Location
}
