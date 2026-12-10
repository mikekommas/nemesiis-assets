$out = 'C:\Windows\Temp\ids.out'
Set-Content $out "IDS"
function Hx($f, $o, $n) {
  $b = [IO.File]::ReadAllBytes($f)
  ($b[$o..($o+$n-1)] | ForEach-Object { $_.ToString('X2') }) -join ' '
}
function FindPat($f, [byte[]]$p) {
  $b = [IO.File]::ReadAllBytes($f)
  $hits = @()
  for ($i=0; $i -le $b.Length-$p.Length; $i++) {
    $m = $true
    for ($j=0; $j -lt $p.Length; $j++) { if ($b[$i+$j] -ne $p[$j]) { $m=$false; break } }
    if ($m) { $hits += ('0x{0:X}' -f $i) }
  }
  return ($hits -join ',')
}
Add-Content $out ("mylog 0x878: " + (Hx 'C:\Windows\Temp\testlog\mylogdddd.blf.blf' 0x878 16))
Add-Content $out ("gen1  0x878: " + (Hx 'C:\Windows\Temp\testlog\gen1.blf.blf' 0x878 16))
Add-Content $out ("master0x878: " + (Hx 'C:\Windows\Temp\master.blf' 0x878 16))
Add-Content $out ("mylog 0x1CB8: " + (Hx 'C:\Windows\Temp\testlog\mylogdddd.blf.blf' 0x1CB8 0x40))
Add-Content $out ("master0x1CB8: " + (Hx 'C:\Windows\Temp\master.blf' 0x1CB8 0x40))
$p1 = [byte[]]@(0)
$m = [IO.File]::ReadAllBytes('C:\Windows\Temp\testlog\mylogdddd.blf.blf')
$p1 = $m[0x878..0x887]
Add-Content $out ("cont1 hits mylogGUID: " + (FindPat 'C:\Windows\Temp\testlog\container1' $p1))
$c = [IO.File]::ReadAllBytes('C:\Windows\Temp\master.blf')
$p2 = $c[0x878..0x887]
Add-Content $out ("cont1 hits masterGUID: " + (FindPat 'C:\Windows\Temp\testlog\container1' $p2))
