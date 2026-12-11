# Hosted Windows CI only: real SCM install/start/stop/reconfigure/remove.
# Never run against a user's existing service or addresses.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This fixture requires an isolated GitHub-hosted runner'
}
$name = 'ADBlockListenerRestore'
$dir = Join-Path $env:ProgramFiles $name
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name\Parameters"
$receipt = 'HKLM:\SOFTWARE\AdAway\ListenerAddresses'
$ips = @('fd42:96:abdc::71','fd42:96:abdc::72')
$setup = Join-Path $dir 'listener_restore_setup.exe'
$worker = Join-Path $dir 'listener_restore_service.exe'
if ((Test-Path $dir) -or (Get-Service $name -ErrorAction SilentlyContinue) -or (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
    throw 'Refusing to touch a pre-existing service or directory'
}
foreach ($ip in $ips) {
    if (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue) { throw "Fixture address already present: $ip" }
    if ((Test-Path $receipt) -and ((Get-Item $receipt).GetValueNames() -contains $ip)) { throw "Fixture receipt already present: $ip" }
}
function Invoke-Setup([string[]] $Arguments, [bool] $Success = $true, [string] $ExpectedReason = '') {
    $errFile = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath $setup -ArgumentList $Arguments -WorkingDirectory $env:SystemRoot -RedirectStandardError $errFile -PassThru -Wait
        $trace = [IO.File]::ReadAllText($errFile)
        if ($trace) { Write-Host $trace.TrimEnd() }
        if (($p.ExitCode -eq 0) -ne $Success) { throw "Unexpected setup exit $($p.ExitCode): $Arguments" }
        if ($ExpectedReason -and -not $trace.Contains($ExpectedReason)) {
            throw "Setup rejected for the wrong reason; expected: $ExpectedReason"
        }
    } finally {
        [IO.File]::Delete($errFile)
    }
}
function Assert-Running([string] $Expected) {
    $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($s.State -ne 'Running' -or $s.StartMode -ne 'Auto') { throw "Service not running automatically: $($s.State)/$($s.StartMode)" }
    if ((Get-ItemPropertyValue -Path $key -Name ListenerPairV1) -ne $Expected) { throw 'Authorized tuple differs' }
}
function Assert-Address([string] $Ip) {
    $a = @(Get-NetIPAddress -IPAddress $Ip -ErrorAction Stop)
    if ($a.Count -ne 1 -or $a[0].PrefixLength -ne 128 -or -not $a[0].SkipAsSource) { throw "Wrong restored address: $Ip" }
    $adapter = Get-NetIPInterface -InterfaceIndex $a[0].InterfaceIndex -AddressFamily IPv6
    if ($adapter.InterfaceIndex -ne 1) { throw "Fixture not on Windows software loopback: $Ip" }
}
function Set-ProtectedAcl([string] $Path, [bool] $Directory) {
    $acl = Get-Acl -LiteralPath $Path
    $inherit = if ($Directory) { 'OICI' } else { '' }
    $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;$inherit;FA;;;SY)(A;$inherit;FA;;;BA)(A;$inherit;FRFX;;;BU)")
    Set-Acl -LiteralPath $Path -AclObject $acl
}
$listener = $null
try {
    New-Item -ItemType Directory -Path $dir | Out-Null
    Set-ProtectedAcl $dir $true
    Copy-Item -LiteralPath 'listener_restore_setup_candidate.exe' -Destination $setup
    Copy-Item -LiteralPath 'listener_restore_service_candidate.exe' -Destination $worker
    Set-ProtectedAcl $setup $false
    Set-ProtectedAcl $worker $false
    # The privileged helper rejects a writable binary before SCM changes.
    $acl = Get-Acl -LiteralPath $worker
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)')
    Set-Acl -LiteralPath $worker -AclObject $acl
    Invoke-Setup @('--install','-',$ips[0],'18080','18443') $false 'listener ACL stage=app-file reason=write role=builtin-users'
    if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Unsafe binary created a service' }
    Set-ProtectedAcl $worker $false
    Invoke-Setup @('--install','-',$ips[0],'18080','18443')
    Assert-Running "- $($ips[0]) 18080 18443"
    Assert-Address $ips[0]
    # Hold a real port on the first authorized address. Restarting the restore
    # worker must not interpret an active listener as failure.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($ips[0]),18080)
    $listener.Start()
    Restart-Service -Name $name -ErrorAction Stop
    (Get-Service $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(45))
    Assert-Running "- $($ips[0]) 18080 18443"
    Invoke-Setup @('--reconfigure','-',$ips[0],'18080','19443')
    Assert-Running "- $($ips[0]) 18080 19443"
    $listener.Stop(); $listener = $null
    Invoke-Setup @('--reconfigure','-',$ips[1],'18081','18444')
    Assert-Running "- $($ips[1]) 18081 18444"
    Assert-Address $ips[1]
    Invoke-Setup @('--reconfigure','-','2001:db8::1','18081','18444') $false
    Assert-Running "- $($ips[1]) 18081 18444"
    # Simulate a missing volatile address while the service is stopped.
    Stop-Service -Name $name
    Remove-NetIPAddress -IPAddress $ips[1] -InterfaceIndex 1 -Confirm:$false
    # The unchanged authorization must repair a stopped worker, not
    # report success just because the saved tuple already matches.
    Invoke-Setup @('--reconfigure','-',$ips[1],'18081','18444')
    Assert-Address $ips[1]
    Assert-Running "- $($ips[1]) 18081 18444"
    # Simulate interruption after switching SCM to demand-start, then
    # explicitly authorize the same validated tuple to repair boot mode.
    Set-Service -Name $name -StartupType Manual
    Stop-Service -Name $name
    # With an unfinished binary replacement, the old authorization must stay
    # manual/stopped. The file is owned by this disposable fixture.
    $pending = Join-Path $dir 'listener_restore_service.previous.exe'
    Copy-Item -LiteralPath $worker -Destination $pending -ErrorAction Stop
    try {
        Invoke-Setup @('--reconfigure','-',$ips[1],'18081','18444') $false
        $unchanged = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($unchanged.StartMode -ne 'Manual' -or $unchanged.State -ne 'Stopped') {
            throw 'Pending worker recovery changed the service'
        }
    } finally { Remove-Item -LiteralPath $pending -ErrorAction Stop }
    Invoke-Setup @('--reconfigure','-',$ips[1],'18081','18444')
    Assert-Running "- $($ips[1]) 18081 18444"
    Assert-Address $ips[1]
    # Candidate maintenance is manual and confined to the protected directory.
    $stage = Join-Path $dir 'listener_restore_service.next.exe'
    $backup = Join-Path $dir 'listener_restore_service.previous.exe'
    $originalHash = (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $worker -Destination $stage
    Set-ProtectedAcl $stage $false
    Invoke-Setup @('--upgrade-worker')
    Assert-Running "- $($ips[1]) 18081 18444"
    if ((Test-Path $stage) -or (Test-Path $backup)) { throw 'Successful upgrade left staging files' }
    if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $originalHash) { throw 'Unexpected binary after same-version upgrade' }
    # A bad candidate must fail to start and restore the previous working file.
    [IO.File]::WriteAllText($stage,'invalid executable fixture')
    Set-ProtectedAcl $stage $false
    Invoke-Setup @('--upgrade-worker') $false
    Assert-Running "- $($ips[1]) 18081 18444"
    if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $originalHash) { throw 'Rollback did not restore original worker' }
    if (Test-Path $backup) { throw 'Backup remained after verified rollback' }
    Assert-Address $ips[1]
    Invoke-Setup @('--remove')
    if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Service still registered after remove' }
    Write-Host 'Real SCM lifecycle, active-port restart, reauthorization and missing address recovery passed'
} finally {
    if ($listener) { $listener.Stop() }
    if (Test-Path $setup) {
        if (Get-Service $name -ErrorAction SilentlyContinue) { Invoke-Setup @('--remove') }
    }
    foreach ($ip in $ips) {
        $rows = @(Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue)
        foreach ($row in $rows) {
            if ($row.InterfaceIndex -ne 1 -or $row.PrefixLength -ne 128 -or -not $row.SkipAsSource) {
                throw "Refusing cleanup of unexpected address: $ip"
            }
            Remove-NetIPAddress -IPAddress $ip -InterfaceIndex $row.InterfaceIndex -Confirm:$false
        }
        if ((Test-Path $receipt) -and ((Get-Item $receipt).GetValueNames() -contains $ip)) {
            Remove-ItemProperty -Path $receipt -Name $ip
        }
    }
    if (Test-Path $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
}
