# Portable candidate test. Only random, disposable files; no registry or installer.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'unified-build-inputs.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('unified-prefs-' + [guid]::NewGuid().ToString('N'))
$failures = [Collections.Generic.List[string]]::new()
try {
    $required = @('installer.iss','listener_restore_service_candidate.exe','listener_restore_setup_candidate.exe',
        'listener_restore_install_acl_candidate.exe','dist-service-candidate/adblock-listener-restore-candidate.exe',
        'dist/webserver.exe','dist/resources/test.html','dist/webserver.ini.example')
    foreach ($relative in $required) {
        $file = Join-Path $root $relative
        [IO.Directory]::CreateDirectory((Split-Path -Parent $file)) | Out-Null
        [IO.File]::WriteAllText($file, 'inert fixture')
    }
    $clean = Get-UnifiedInputSnapshot -Root $root
    if ($clean.Count -ne $required.Count) { throw 'Clean staging inventory changed' }
    foreach ($name in @('webserver.ini','WebServer.INI','webserver.ini.243.tmp','WEBSERVER.INI.981.TMP')) {
        $file = Join-Path $root ('dist/' + $name)
        [IO.File]::WriteAllText($file, "http_port=12345`n[settings]`nautomatic_update=0")
        $hash = (Get-FileHash -LiteralPath $file).Hash
        $rejected = $false
        try { $null = Get-UnifiedInputSnapshot -Root $root }
        catch {
            if ($_.Exception.Message -notlike 'User preferences found in unified desktop staging:*') { throw }
            $rejected = $true
        }
        if (!$rejected) { $failures.Add("admitted: $name") }
        if ((Get-FileHash -LiteralPath $file).Hash -ne $hash) { throw 'Preflight modified the staged fixture' }
        [IO.File]::Delete($file)
    }
    Assert-UnifiedInputSnapshot -Expected $clean -Actual (Get-UnifiedInputSnapshot -Root $root)
    # Separate static check: this does not execute ISCC or assert installer runtime results.
    $rows = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '../installer.iss') |
        Where-Object { $_ -like 'Source: "dist\*"; DestDir: "{app}";*' })
    if ($rows.Count -ne 1 -or $rows[0] -notmatch 'Excludes: "([^"]+)"') { throw 'Cannot identify desktop program file rule' }
    $excluded = $Matches[1].Split(',')
    foreach ($mask in @('\webserver.ini','\webserver.ini.*.tmp')) {
        if ($mask -notin $excluded) { $failures.Add("missing Inno root exclusion: $mask") }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
    Write-Output 'PASS: clean snapshot; four contaminated input cases rejected and preserved; clean snapshot restored; two Inno root exclusions present (static only).'
} finally {
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
}
