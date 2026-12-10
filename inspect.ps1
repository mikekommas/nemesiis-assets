param([string]$file)
$b = [IO.File]::ReadAllBytes($file)
$log = 'C:\Windows\Temp\inspect.out'
Set-Content $log ("FILE=" + $file + " LEN=" + $b.Length)
$hex = { param($o,$n) ($b[$o..([Math]::Min($o+$n-1,$b.Length-1))] | ForEach-Object { $_.ToString('X2') }) -join ' ' }
foreach ($o in 0x0,0x400,0x800,0x8200,0xFC00,0xFE00) {
    if ($o -lt $b.Length) { Add-Content $log ("{0:X5}: {1}" -f $o, (&$hex $o 24)) }
}
$blocks = @()
for ($o = 0; $o + 2 -lt $b.Length; $o += 0x200) {
    if ($b[$o] -eq 0x15 -and $b[$o+1] -eq 0x00) {
        $tsc = [BitConverter]::ToUInt16($b, $o+4)
        $sig = [BitConverter]::ToUInt32($b, $o+0x64)
        $blocks += ("block {0:X5} tsc={1} sigoff=0x{2:X}" -f $o, $tsc, $sig)
    }
}
Add-Content $log ("BLOCKS: " + ($blocks -join ' | '))
function CountPat([string]$s) { $p=[Text.Encoding]::Unicode.GetBytes($s); $c=0; for($i=0;$i -le $b.Length-$p.Length;$i++){ $m=$true; for($j=0;$j -lt $p.Length;$j++){ if($b[$i+$j] -ne $p[$j]){$m=$false;break} }; if($m){$c++} }; return $c }
Add-Content $log ("WIN " + (CountPat "C:\Windows\Temp\testlog"))
Add-Content $log ("TEMP " + (CountPat "C:\temp\testlog"))
Add-Content $log ("CONT1 " + (CountPat "container1"))
Add-Content $log ("LOGNAME " + (CountPat "mylogdddd.blf"))
