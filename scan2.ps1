$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\scan2.out'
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
  $tmp='C:\Windows\Temp\chk.exe'
  function Det([byte[]]$d){
    [IO.File]::WriteAllBytes($tmp,$d)
    $p=Start-Process -FilePath $mp -ArgumentList @('-Scan','-ScanType','3','-File',$tmp,'-DisableRemediation') -Wait -PassThru -NoNewWindow -RedirectStandardOutput 'C:\Windows\Temp\mp.out' -RedirectStandardError 'C:\Windows\Temp\mp.err'
    return ($p.ExitCode -eq 2)
  }
  function Copy(){ $d=New-Object 'byte[]' $bytes.Length; [Array]::Copy($bytes,$d,$bytes.Length); return $d }
  function T($name,$d){ $r=Det $d; Say ($name+" = "+$r) }
  T "T1_whole" $bytes
  $d=Copy; [Array]::Clear($d,0x400,0xBC000); T "T2_zero_text" $d
  $d=Copy; [Array]::Clear($d,0xBC400,0x3400); T "T3_zero_data" $d
  $d=Copy; [Array]::Clear($d,0xBF800,0x11800); T "T4_zero_rdata" $d
  $d=Copy; [Array]::Clear($d,0xD1000,0xAF38); T "T5_zero_pdata" $d
  $d=Copy; [Array]::Clear($d,0xDC000,0xEE0C); T "T6_zero_xdata" $d
  $d=Copy; [Array]::Clear($d,0xEC600,0x10058); T "T7_zero_rsrc" $d
  $d=Copy; [Array]::Clear($d,0xEB000,0x1244); T "T8_zero_idata" $d
  $d=Copy; [Array]::Clear($d,0xFC800,0x16C8); T "T9_zero_reloc" $d
  $d=Copy; [Array]::Clear($d,0xC0000,0x340); T "T12_zero_cmdstr" $d
  $d=Copy; [Array]::Clear($d,0xC0000,0x11000); T "T13_zero_rdata_strings" $d
  $d=Copy; [Array]::Clear($d,0x400,0x5E000); T "T15_zero_text_1sthalf" $d
  $d=Copy; [Array]::Clear($d,0x5E000,0x5E400); T "T16_zero_text_2ndhalf" $d
  $d=Copy; [Array]::Clear($d,0xBC400,0xFE000-0xBC400); T "T14_zero_after_text" $d
  $d=New-Object 'byte[]' 0xC0000; [Array]::Copy($bytes,$d,0xC0000); T "T10_prefix_plus_zeros" $d
  $d=New-Object 'byte[]' 0xC0000; [Array]::Copy($bytes,$d,0xBFFF0); $rnd=New-Object System.Random; for($i=0xBFFF0;$i -lt 0xC0000;$i++){$d[$i]=$rnd.Next(0,256)}; T "T11_prefix_plus_rand" $d
  $d=New-Object 'byte[]' 0xBFFF0; [Array]::Copy($bytes,$d,0xBFFF0); T "T10b_prefix_only" $d
}catch{
  Say ("ERR "+$_.Exception.Message)
}
Say "DONE"
