$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\scan3.out'
function Say($m){ Add-Content -Path $log -Value ("["+(Get-Date -Format HH:mm:ss)+"] "+$m) }
Set-Content -Path $log -Value "START"
try{
  [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
  $wc=New-Object System.Net.WebClient
  $wc.Headers.Add('User-Agent','Mozilla/5.0')
  $bytes=$wc.DownloadData('https://raw.githubusercontent.com/mikekommas/nemesiis-assets/main/q3.b64')
  Say ("LEN="+$bytes.Length)
  $mp="$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
  if(-not (Test-Path $mp)){ Say "NO MP"; exit }
  function Copy(){ $d=New-Object 'byte[]' $bytes.Length; [Array]::Copy($bytes,$d,$bytes.Length); return $d }
  function Run($name,$d){
    $f='C:\Windows\Temp\ck_'+$name+'.bin'
    [IO.File]::WriteAllBytes($f,$d)
    $pre=Test-Path $f
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$mp
    $psi.Arguments='-Scan -ScanType 3 -File "'+$f+'" -DisableRemediation'
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $p=New-Object Diagnostics.Process; $p.StartInfo=$psi
    [void]$p.Start()
    $done=$p.WaitForExit(20000)
    $rc='TIMEOUT'
    if($done){ $rc=$p.ExitCode }
    $post=Test-Path $f
    if(-not $done){ try{$p.Kill()}catch{} }
    Say ($name+" rc="+$rc+" pre="+$pre+" post="+$post)
  }
  Run "whole" $bytes
  $d=Copy; [Array]::Clear($d,0x400,0xBC000); Run "zero_text" $d
  $d=Copy; [Array]::Clear($d,0xBC400,0x3400); Run "zero_data" $d
  $d=Copy; [Array]::Clear($d,0xBF800,0x11800); Run "zero_rdata" $d
  $d=Copy; [Array]::Clear($d,0xEB000,0x1244); Run "zero_idata" $d
}catch{
  Say ("ERR "+$_.Exception.Message)
}
Say "DONE"
