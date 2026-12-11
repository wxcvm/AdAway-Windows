# Exercise the collector's actual receipt loop without accessing the OS or network.
param([string]$Collector = (Join-Path $PSScriptRoot 'verify-listener-restore-boot.ps1'))
$ErrorActionPreference='Stop'
$asts=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Collector),[ref]$null,[ref]$null)
$helper=$asts.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ADBlockEndpointOwner'},$true)
if ($helper) {. ([scriptblock]::Create($helper.Extent.Text))}
# Run the exact production probe and receipt block; only data providers and the
# curl executable are simulated. No real sockets, process table or registry.
$receiptLoop=@($asts.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.ForEachStatementAst] -and $_.Variable.VariablePath.UserPath -eq 'ip' -and $_.Condition.Extent.Text -eq '$addresses' })
if ($receiptLoop.Count -ne 1) { throw 'Unable to locate exact receipt loop.' }
$probe=[scriptblock]::Create($receiptLoop[0].Extent.Text)
$script:testCount=0
function Get-NetTCPConnection {
    param([string]$State,[int]$LocalPort,[string]$ErrorAction)
    if ($State -ne 'Listen') {throw 'unexpected socket query'}
    $script:tcpCount++
    $address=$script:addr
    $expected=2231
    switch ($script:case) {
        'wrongOwner' { if($LocalPort -eq 8443){$expected=4490} }
        'lostOwnership' { if($script:tcpCount -gt 2){$expected=4490} }
        'missingHttps' { if($LocalPort -eq 8443){return} }
        'wildcardOnly' { $address='0.0.0.0' }
        'extraWildcard' { [pscustomobject]@{LocalAddress='::';OwningProcess=2231} }
        'duplicateOwner' { [pscustomobject]@{LocalAddress=$address;OwningProcess=8129} }
        'unrelatedPortOwner' {[pscustomobject]@{LocalAddress='192.168.7.9';OwningProcess=4490}}
        'unreadable' {throw 'Socket table not readable'}
    }
    [pscustomobject]@{LocalAddress=$address;OwningProcess=$expected}
}
function FakeCurl {
    $script:curlCount++
    $script:LASTEXITCODE=0
    # A foreign responder can return the same protocol nonce; fixture exercises
    # evidence attribution, not protocol replay or a live connection.
    "adaway-listener:$(([string]$args[-1]).Split('/')[-1])"
}
$curl='FakeCurl';$caArgs=@();$http=8080;$https=8443;$server=[pscustomobject]@{ProcessId=2231}
foreach($scenario in 'valid4','valid6','wrongOwner','lostOwnership','missingHttps','wildcardOnly','extraWildcard','duplicateOwner','unrelatedPortOwner','unreadable'){
    $script:case=$scenario;$script:addr=if($scenario -eq 'valid6'){'fd00:0:0::9'}else{'10.0.0.9'}
    $addresses=if($scenario -eq 'valid6'){@('fd00::9')}else{@('10.0.0.9')}
    $script:tcpCount=0;$script:curlCount=0
    $receipts=@();$ok=$false;$why='';try { . $probe;$ok=$receipts.Count -eq 1 }catch{$why=$_.Exception.Message}
    $should=$scenario -in 'valid4','valid6','unrelatedPortOwner'
    if ($ok -ne $should) {throw "Incorrect outcome case=$scenario got=$ok expected=$should reason=$why"}
    if (!$ok) {
        $reason=switch($scenario) {
            {$_ -in 'wrongOwner','lostOwnership','duplicateOwner'} {'not owned by the expected'}
            'missingHttps' {'explicit Webserver listening endpoint was not found'}
            {$_ -in 'wildcardOnly','extraWildcard'} {'wildcard listener'}
            'unreadable' {'Socket table not readable'}
            default {throw "Unexpected failed case: $scenario ($why)"}
        }
        if ($why -notmatch $reason) {throw "Wrong failure case=$scenario reason=$why"}
    }
    if($ok -and $helper -and ($receipts[0].ListenerOwnerPid -ne 2231 -or $receipts[0].OwnerObservedBeforeAndAfter -ne $true -or $script:tcpCount -ne 4 -or $script:curlCount -ne 2)){throw 'Missing endpoint receipt observations'}
    $script:testCount++
}
"$script:testCount tests passed; no system probes executed"
