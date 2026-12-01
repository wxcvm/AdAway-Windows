# Exercise the actual Inno packaging and uninstall path on a disposable runner.
# Production candidate still refuses silent install. Fixture is a separate build.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires a disposable GitHub-hosted Windows runner'
}
$name = 'ADBlockListenerRestore'
$dir = Join-Path $env:ProgramFiles $name
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
$receipt = 'HKLM:\SOFTWARE\AdAway\ListenerAddresses'
$ip = 'fd42:96:abdc::79'
$installer = (Resolve-Path 'dist-service-candidate/adblock-listener-restore-ci-fixture.exe').Path
$production = (Resolve-Path 'dist-service-candidate/adblock-listener-restore-candidate.exe').Path
if ((Test-Path -LiteralPath $dir) -or (Test-Path $serviceKey) -or (Get-Service $name -ErrorAction SilentlyContinue)) {
    throw 'Pre-existing service or installation: refusing fixture'
}
if (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue) { throw 'Pre-existing fixture address' }
if ((Test-Path $receipt) -and ((Get-Item $receipt).GetValueNames() -contains $ip)) { throw 'Pre-existing fixture receipt' }
$log = Join-Path $env:RUNNER_TEMP 'listener-restore-installer.log'
function Invoke-Package([string] $File,[string[]] $Arguments) {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru
    return $p.ExitCode
}
function Assert-Installed {
    $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($null -eq $s -or $s.State -ne 'Running' -or $s.StartMode -ne 'Auto') { throw 'Installer did not leave a running automatic service' }
    $expected = '"'+(Join-Path $dir 'listener_restore_service.exe')+'"'
    if ($s.PathName -ne $expected) { throw "Unexpected registered service binary: $($s.PathName)" }
    if ((Get-ItemPropertyValue -Path "$serviceKey\Parameters" -Name ListenerPairV1) -ne "- $ip 18089 18449") { throw 'Wrong installed authorization' }
    $rows = @(Get-NetIPAddress -IPAddress $ip -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $rows[0].InterfaceIndex -ne 1 -or $rows[0].PrefixLength -ne 128 -or -not $rows[0].SkipAsSource) {
        throw 'Wrong restored address'
    }
    foreach ($p in @($dir,(Join-Path $dir 'listener_restore_setup.exe'),(Join-Path $dir 'listener_restore_service.exe'))) {
        $acl = Get-Acl -LiteralPath $p
        Write-Host "$p owner=$($acl.Owner) DACL=$($acl.Sddl)"
    }
}
try {
    $rc = Invoke-Package $production @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
    if ($rc -eq 0 -or (Test-Path -LiteralPath $dir) -or (Get-Service $name -ErrorAction SilentlyContinue)) {
        throw 'Production candidate accepted silent installation'
    }
    $rc = Invoke-Package $installer @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log")
    if ($rc -ne 0) { throw "Fixture installer failed: $rc" }
    Assert-Installed
    & "$PSScriptRoot/test-listener-restore-standard-user.ps1" -Ip $ip
    $uninstaller = @(Get-ChildItem -LiteralPath $dir -Filter 'unins*.exe' -File)
    if ($uninstaller.Count -ne 1) { throw 'Missing or ambiguous uninstaller' }
    $rc = Invoke-Package $uninstaller[0].FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
    if ($rc -ne 0) { throw "Fixture uninstaller failed: $rc" }
    if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Service remains after uninstall' }
    if ((Test-Path (Join-Path $dir 'listener_restore_service.exe')) -or (Test-Path (Join-Path $dir 'listener_restore_setup.exe'))) {
        throw 'Service binary remains after uninstall'
    }
} finally {
    if (Test-Path $log) { Get-Content -LiteralPath $log -Tail 100 | Write-Host }
    foreach ($p in @($env:ProgramFiles,$dir,(Join-Path $dir 'listener_restore_setup.exe'),(Join-Path $dir 'listener_restore_service.exe'))) {
        if (Test-Path -LiteralPath $p) {
            $acl=Get-Acl -LiteralPath $p
            Write-Host "Final ACL: $p owner=$($acl.Owner) DACL=$($acl.Sddl)"
        }
    }
    $helper = Join-Path $dir 'listener_restore_setup.exe'
    if ((Get-Service $name -ErrorAction SilentlyContinue) -and (Test-Path $helper)) {
        $p = Start-Process -FilePath $helper -ArgumentList '--remove' -Wait -PassThru
        if ($p.ExitCode -ne 0) { throw 'Fixture service cleanup failed; retain files' }
    }
    if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Service cleanup unconfirmed; retain files' }
    foreach ($row in @(Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue)) {
        if ($row.InterfaceIndex -ne 1 -or $row.PrefixLength -ne 128 -or -not $row.SkipAsSource) { throw 'Unexpected address; refusing cleanup' }
        Remove-NetIPAddress -IPAddress $ip -InterfaceIndex $row.InterfaceIndex -Confirm:$false
    }
    if ((Test-Path $receipt) -and ((Get-Item $receipt).GetValueNames() -contains $ip)) { Remove-ItemProperty -Path $receipt -Name $ip }
}

# Reaching this point requires the complete try block and cleanup to finish
# without a terminating error. Do not mask unexpected native or cmdlet errors.
if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Fixture service remains after cleanup' }
if (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue) { throw 'Fixture address remains after cleanup' }
if ((Test-Path $receipt) -and ((Get-Item $receipt).GetValueNames() -contains $ip)) { throw 'Fixture receipt remains after cleanup' }
Write-Host 'Actual Inno installation, protected-path validation, SCM configuration, standard-user receipts, uninstall and cleanup passed'

