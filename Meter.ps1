param([int]$Collector)
$ErrorActionPreference='Stop'
$owner=(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 18743 -State Listen | Select-Object -First 1).OwningProcess
if(!$owner){throw 'Start TracePort first.'}
if($Collector -and $Collector -ne $owner){throw 'TracePort session changed'}
if(!(Get-Process TraceMeter -ErrorAction SilentlyContinue)){
    $flag=Join-Path $env:LOCALAPPDATA 'TracePort\meter.disabled'
    $wasOff=Test-Path -LiteralPath $flag
    if($wasOff){Remove-Item -LiteralPath $flag}
    try{
        Start-Process -FilePath (Join-Path $PSScriptRoot 'meter\TraceMeter.exe') -ArgumentList "$owner" -WindowStyle Hidden -Verb RunAs
    }catch{
        if($wasOff){New-Item -Path $flag -ItemType File -Force | Out-Null}
        throw
    }
}
