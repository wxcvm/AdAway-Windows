# Runs only on the disposable CI runner. Never invoked on the user's host.
param([string]$UnifiedFixture)
$ErrorActionPreference='Stop'
$base=Join-Path $env:RUNNER_TEMP 'ADBlockProductionUpgrade'
$exe=Join-Path $base 'webserver.exe'
$resources=Join-Path $base 'resources'
New-Item -ItemType Directory -Force -Path $resources | Out-Null
$ini=Join-Path $base 'webserver.ini'
$marker=Join-Path $resources 'upgrade-user-data.txt'
Set-Content $ini "http_port=19580`nhttps_port=19543`nstats_port=19687`nbind_ip=127.0.0.2`nupdate_mode=portable`n[settings]`nautomatic_update=0" -Encoding ascii
Set-Content $marker 'retain-user-data' -Encoding ascii
$before=(Get-FileHash $ini -Algorithm SHA256).Hash
$installer=(Resolve-Path 'dist-installer/adblock-webserver-setup.exe').Path
function Stop-TestInstallation {
    Get-Process -Name webserver -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | Stop-Process -Force
}
$rounds = @(1,2)
if ($UnifiedFixture) {
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
        throw 'Unified runtime fixture is restricted to the disposable hosted CI runner'
    }
    $UnifiedFixture = (Resolve-Path -LiteralPath $UnifiedFixture).Path
    if (Get-Service -Name ADBlockListenerRestore -ErrorAction SilentlyContinue) {
        throw 'Expected service cleanup before unified silent upgrade test'
    }
    $rounds += 3
}
try {
    foreach ($iteration in $rounds) {
        $targetInstaller = $installer
        $installerArgs = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/CURRENTUSER',"/DIR=$base")
        if ($iteration -eq 3) {
            $targetInstaller = $UnifiedFixture
            # Even an explicitly requested export task must never execute
            # in silent mode. The embedded fixture is inert text, not code.
            $installerArgs += '/TASKS=restoreexport'
            $installerArgs += "/LOG=$(Join-Path $env:RUNNER_TEMP 'adblock-unified-silent.log')"
        }
        $install=Start-Process -WindowStyle Hidden -FilePath $targetInstaller -ArgumentList $installerArgs -PassThru
        if (!$install.WaitForExit(90000)) { Stop-Process -Id $install.Id -Force; throw 'Installer did not exit within 90 seconds' }
        if ($install.ExitCode -ne 0) { throw "In-place install $iteration failed: $($install.ExitCode)" }
        $stats=$null;$deadline=(Get-Date).AddSeconds(20)
        while (!$stats -and (Get-Date) -lt $deadline) {
            try { $stats=Invoke-RestMethod 'http://127.0.0.1:19687/internal-stats' -TimeoutSec 1 }
            catch { Start-Sleep -Milliseconds 200 }
        }
        if (!$stats) { throw 'Installed production identity did not restart on saved management port' }
        if ((Get-FileHash $ini -Algorithm SHA256).Hash -ne $before) { throw 'Upgrade overwrote listener/update settings' }
        if ((Get-Content $marker -Raw).Trim() -ne 'retain-user-data') { throw 'Upgrade lost resource data' }
        $key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{8F2A61D4-6C0B-4B3E-9E77-ADB10C1A5F27}_is1'
        $record=Get-ItemProperty $key
        if ($record.InstallLocation.TrimEnd('\') -ine $base) { throw 'Installer used a different application identity/location' }
        $ca=Join-Path $resources 'localhost-2410.key'
        if ($iteration -eq 1) { $caBefore=(Get-FileHash $ca -Algorithm SHA256).Hash }
        elseif ((Get-FileHash $ca -Algorithm SHA256).Hash -ne $caBefore) { throw 'Upgrade replaced the user CA key' }
        if ($iteration -eq 3) {
            if (Get-Service -Name ADBlockListenerRestore -ErrorAction SilentlyContinue) {
                throw 'Silent unified upgrade registered a service'
            }
            $log=Get-Content -LiteralPath (Join-Path $env:RUNNER_TEMP 'adblock-unified-silent.log') -Raw
            if ($log -match 'Optional service payload export|Extracting temporary file:.*adblock-listener-restore-candidate\.exe') {
                throw 'Silent unified upgrade entered the optional export path'
            }
            if (Get-ChildItem -LiteralPath $base -Filter 'adblock-listener-restore-candidate.exe' -Recurse -File) {
                throw 'Silent unified upgrade copied the service payload into the installed application'
            }
            Write-Output 'Inert unified silent upgrade preserved the existing AppId, settings, resources and CA; no service or export'
        }
        Stop-TestInstallation
    }
} finally { Stop-TestInstallation }
Write-Output 'Production AppId in-place install/reinstall preserved settings, resources and CA; saved listener config restarted correctly'
