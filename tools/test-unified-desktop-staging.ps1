# Runs on the actual freshly built GUI/staging tree. No program or installer is launched.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Dist)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'unified-desktop-staging.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('unified-stage-' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $root 'dist'
$checks = [Collections.Generic.List[string]]::new()
function Expect-Refusal([string]$label,[string]$fragment) {
    try { Assert-UnifiedDesktopStaging -Root $root }
    catch {
        if ($_.Exception.Message -notlike "*$fragment*") { throw }
        $checks.Add($label); return
    }
    throw "Admitted incomplete or mismatched desktop: $label"
}
try {
    [IO.Directory]::CreateDirectory((Join-Path $stage 'resources')) | Out-Null
    # No private/runtime files from a smoke-tested input directory are copied.
    foreach ($path in @('webserver.exe','start.bat','update_portable.ps1','README.txt','THIRD_PARTY_LICENSES.md','resources/test.html','resources/icon.png')) {
        [IO.File]::Copy((Join-Path $Dist $path),(Join-Path $stage $path))
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $Dist -File | Where-Object {$_.Extension -ieq '.dll'})) {
        [IO.File]::Copy($f.FullName,(Join-Path $stage $f.Name))
    }
    Assert-UnifiedDesktopStaging -Root $root; $checks.Add('complete actual staged desktop')
    foreach ($name in @('update_portable.ps1','resources/test.html','resources/icon.png','THIRD_PARTY_LICENSES.md')) {
        $file=Join-Path $stage $name
        [IO.File]::Move($file,($file+'.hold'))
        try { Expect-Refusal "missing $name" $name.Split('/')[-1] } finally { [IO.File]::Move(($file+'.hold'),$file) }
    }
    $file=Join-Path $stage 'start.bat'; [IO.File]::Move($file,($file+'.hold'))
    try {
        [IO.File]::WriteAllBytes($file,[byte[]]::new(0))
        Expect-Refusal 'empty launcher' 'Invalid mandatory unified desktop file'
    } finally { [IO.File]::Delete($file); [IO.File]::Move(($file+'.hold'),$file) }
    $exe=Join-Path $stage 'webserver.exe'
    $deps = @(Get-UnifiedDesktopImports $exe $false | Where-Object {Test-Path -LiteralPath (Join-Path $stage $_)})
    foreach ($name in $deps) {
        $file=Join-Path $stage $name
        [IO.File]::Move($file,($file+'.hold'))
        try {
            Expect-Refusal "missing direct dependency $name" 'Missing unified desktop DLL'
            [IO.File]::Copy($exe,$file)
            Expect-Refusal "EXE substituted for $name" 'Invalid unified desktop PE architecture or type'
        } finally { [IO.File]::Delete($file); [IO.File]::Move(($file+'.hold'),$file) }
    }
    # A bundled file with the name of an OS-provided import is not part of the approved closure.
    $system=Join-Path $stage 'kernel32.dll'; [IO.File]::WriteAllText($system,'inert')
    try { Expect-Refusal 'shadowed OS dependency' 'Unexpected bundled Windows system DLL' }
    finally { [IO.File]::Delete($system) }
    Assert-UnifiedDesktopStaging -Root $root; $checks.Add('original complete staging restored')
    [pscustomobject]@{ count=$checks.Count; checks=$checks.ToArray(); directLocalImports=$deps } | ConvertTo-Json -Depth 3
} finally { if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root,$true) } }
