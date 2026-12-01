# Called only while the installed CI fixture service is running.
param([Parameter(Mandatory=$true)][string]$Ip)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $Ip -ne 'fd42:96:abdc::79') {
    throw 'Refusing non-fixture standard-user test'
}
$name='adbl'+[Guid]::NewGuid().ToString('N').Substring(0,12)
$fixture=Join-Path $env:PUBLIC $name
$user=$null
$server=$null
$child=$null
try {
    $password=ConvertTo-SecureString ('Z9!a'+[Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user=New-LocalUser -Name $name -Password $password -AccountNeverExpires -PasswordNeverExpires
    $users=Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object SID -eq $user.SID)) {
        Add-LocalGroupMember -Group $users.Name -Member $user
    }
    $admins=Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object SID -eq $user.SID) {
        throw 'Fixture account unexpectedly belongs to administrators'
    }
    $credential=[PSCredential]::new("$env:COMPUTERNAME\$name",$password)
    New-Item -ItemType Directory -Path $fixture | Out-Null
    & icacls.exe $fixture /grant "*$($user.SID.Value):(OI)(CI)M" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant fixture access' }
    Copy-Item -Path 'dist/*' -Destination $fixture -Recurse
    Copy-Item -LiteralPath 'listener_restore_unprivileged_test.exe' -Destination $fixture
    $ini=Join-Path $fixture 'webserver.ini'
    Set-Content -LiteralPath $ini -Encoding ascii -Value @('http_port=18089','https_port=18449','stats_port=18689','listen_ipv4=-',"listen_ipv6=$Ip",'listener_auto_create=1')
    $child=Start-Process -FilePath (Join-Path $fixture 'listener_restore_unprivileged_test.exe') -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -PassThru
    if (-not $child.WaitForExit(60000)) { throw 'Standard-user startup probe timed out' }
    if ($child.ExitCode -ne 0) { throw "Standard-user access or startup probe failed: $($child.ExitCode)" }
    $exe=Join-Path $fixture 'webserver.exe'
    $resources=Join-Path $fixture 'resources'
    $server=Start-Process -FilePath $exe -ArgumentList @('--resources',('"'+$resources+'"'),'--no-gui') -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -PassThru
    $deadline=(Get-Date).AddSeconds(30)
    $ok=$false
    do {
        if ($server.HasExited) { throw "Standard-user webserver exited: $($server.ExitCode)" }
        try {
            $nonce=[Guid]::NewGuid().ToString('N')
            $reply=Invoke-WebRequest "http://[$Ip]:18089/adaway-listener-probe/$nonce" -NoProxy -TimeoutSec 2
            $ok=$reply.StatusCode -eq 200 -and $reply.Content -eq "adaway-listener:$nonce"
        } catch { Start-Sleep -Milliseconds 200 }
    } until ($ok -or (Get-Date) -gt $deadline)
    if (-not $ok) { throw 'Standard-user HTTP listener never returned a fresh receipt' }
    $process=Get-CimInstance Win32_Process -Filter "ProcessId=$($server.Id)"
    $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
    if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $user.SID.Value) { throw 'Unexpected webserver process identity' }
    Write-Host 'Actual installed service + non-admin Webserver + fresh HTTP receipt passed'
} finally {
    foreach ($process in @($server,$child)) {
        if ($process -and -not $process.HasExited) {
            Stop-Process -Id $process.Id -Force
            $process.WaitForExit()
        }
    }
    if ($user) { Remove-LocalUser -SID $user.SID }
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
