# Read-only evidence collector for a real Windows 11 restart. Run from the
# normal interactive account, not an elevated console. Does not start/stop
# services, create addresses, change trust stores, or repair configuration.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [string]$CaFile
)
$ErrorActionPreference='Stop'
# A valid application nonce proves the responding protocol, not which
# process owns the endpoint. Inspect the actual listening tuple read-only.
function Assert-ADBlockEndpointOwner {
    param([Net.IPAddress]$Address,[int]$Port,[int]$ExpectedProcessId)
    if ($ExpectedProcessId -le 0) { throw 'Missing expected Webserver PID.' }
    $connections=@(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop)
    $found=$false
    foreach ($c in $connections) {
        $local=[Net.IPAddress]::Parse([string]$c.LocalAddress)
        $ownerId=[int]$c.OwningProcess
        if ($ownerId -eq $ExpectedProcessId -and
            ($local.Equals([Net.IPAddress]::Any) -or $local.Equals([Net.IPAddress]::IPv6Any))) {
            throw "Webserver also has a wildcard listener on port $Port."
        }
        if (!$local.Equals($Address)) { continue }
        if ($ownerId -ne $ExpectedProcessId) { throw "Listener for requested tuple is not owned by the expected Webserver." }
        $found=$true
    }
    if (!$found) { throw 'Expected explicit Webserver listening endpoint was not found.' }
}
if (-not ('ADBlockBootEvidence' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ADBlockBootEvidence {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr token, int kind, out int value, uint size, out uint returned);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    public static bool Elevated(int pid) {
        IntPtr process=OpenProcess(0x1000,false,pid), token=IntPtr.Zero;
        if(process==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            if(!OpenProcessToken(process,8,out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
            int value; uint size;
            if(!GetTokenInformation(token,20,out value,4,out size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return value!=0;
        } finally {
            if(token!=IntPtr.Zero) CloseHandle(token);
            CloseHandle(process);
        }
    }
}
'@
}
if ([ADBlockBootEvidence]::Elevated($PID)) {
    throw 'Use a normal, non-elevated PowerShell window for this test.'
}
$exe=(Resolve-Path -LiteralPath $Executable).Path
$service=Get-CimInstance Win32_Service -Filter "Name='ADBlockListenerRestore'"
if (!$service -or $service.State -ne 'Running' -or $service.StartMode -ne 'Auto') {
    throw 'Restore service is absent, stopped, or not automatic.'
}
$expectedBinary='"'+(Join-Path $env:ProgramFiles 'ADBlockListenerRestore\listener_restore_service.exe')+'"'
if ($service.PathName -ne $expectedBinary) { throw 'Unexpected restore service binary path.' }
$key='HKLM:\SYSTEM\CurrentControlSet\Services\ADBlockListenerRestore\Parameters'
$tuple=Get-ItemPropertyValue -LiteralPath $key -Name ListenerPairV1
$parts=$tuple -split ' '
if ($parts.Count -ne 4) { throw 'Invalid authorization tuple.' }
$http=[int]$parts[2];$https=[int]$parts[3]
if ($http -lt 1 -or $http -gt 65535 -or $https -lt 1 -or $https -gt 65535 -or $http -eq $https) {
    throw 'Invalid authorized ports.'
}
$addresses=@($parts[0..1] | Where-Object { $_ -ne '-' })
if (!$addresses.Count) { throw 'Empty authorization tuple.' }
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$instances=@(Get-CimInstance Win32_Process -Filter "Name='webserver.exe'" |
    Where-Object { $_.ExecutablePath -eq $exe })
if ($instances.Count -ne 1) { throw 'Expected exactly one running Webserver at the specified path; do not launch it manually after reboot.' }
$server=$instances[0]
if ($server.CreationDate -lt $boot) { throw 'Process creation precedes reported boot.' }
$owner=Invoke-CimMethod -InputObject $server -MethodName GetOwnerSid
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $identity) { throw 'Webserver is not running under the interactive account.' }
if ([ADBlockBootEvidence]::Elevated([int]$server.ProcessId)) { throw 'Webserver process is elevated.' }
$runKey='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runEntries=@()
if (Test-Path $runKey) {
    $runEntries=@((Get-ItemProperty -LiteralPath $runKey).PSObject.Properties |
        Where-Object { $_.Name -notmatch '^PS' -and $_.Value -is [string] -and
            $_.Value.IndexOf($exe,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.Value -match '(?i)(?:^|\s)--minimized(?:\s|$)' })
}
if (!$runEntries.Count) { throw 'Expected ordinary HKCU Run entry for this executable with --minimized.' }
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
if (!(Test-Path -LiteralPath $curl)) { throw 'Windows curl.exe is required.' }
$caArgs=@()
if ($CaFile) { $caArgs=@('--cacert',(Resolve-Path -LiteralPath $CaFile).Path) }
$receipts=@()
foreach ($ip in $addresses) {
    $parsed=[Net.IPAddress]::Parse($ip)
    Assert-ADBlockEndpointOwner $parsed $http ([int]$server.ProcessId)
    Assert-ADBlockEndpointOwner $parsed $https ([int]$server.ProcessId)
    $hostPart=if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { "[$ip]" } else { $ip }
    $nonce=[Guid]::NewGuid().ToString('N')
    $reply=& $curl --silent --show-error --fail --noproxy '*' --connect-timeout 3 --max-time 8 "http://$($hostPart):$http/adaway-listener-probe/$nonce"
    if ($LASTEXITCODE -ne 0 -or ($reply -join '') -cne "adaway-listener:$nonce") {
        throw "HTTP receipt failed for $ip."
    }
    $nonce=[Guid]::NewGuid().ToString('N')
    $target="localhost:$($https):$hostPart"
    $reply=& $curl --silent --show-error --fail --noproxy '*' --connect-timeout 3 --max-time 8 @caArgs --resolve $target "https://localhost:$https/adaway-listener-probe/$nonce"
    if ($LASTEXITCODE -ne 0 -or ($reply -join '') -cne "adaway-listener:$nonce") {
        throw "Strict HTTPS receipt failed for $ip. Check the existing CA trust; this test will not import certificates."
    }
    # Check again after the probes; a stop/rebind must not produce a pass.
    Assert-ADBlockEndpointOwner $parsed $http ([int]$server.ProcessId)
    Assert-ADBlockEndpointOwner $parsed $https ([int]$server.ProcessId)
    $receipts+= [pscustomobject]@{Address=$ip;HttpPort=$http;HttpsPort=$https;HttpReceipt=$true;HttpsReceipt=$true;ListenerOwnerPid=[int]$server.ProcessId;OwnerObservedBeforeAndAfter=$true}
}
[pscustomobject]@{
    ObservedAt=(Get-Date).ToUniversalTime().ToString('o')
    BootTime=$boot.ToUniversalTime().ToString('o')
    ServiceState=$service.State
    ServiceStartMode=$service.StartMode
    ServicePid=$service.ProcessId
    WebserverPid=$server.ProcessId
    WebserverStartTime=$server.CreationDate.ToUniversalTime().ToString('o')
    WebserverElevated=$false
    SameInteractiveUser=$true
    HkcuAutostartPresent=$true
    AuthorizedListeners=$tuple
    Receipts=$receipts
    UacObservation='Manual observation required; this script cannot detect secure desktop prompts.'
} | ConvertTo-Json -Depth 5
