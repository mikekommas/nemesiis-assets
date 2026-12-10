param([string]$a, [string]$b, [int]$max = 80)
$A = [IO.File]::ReadAllBytes($a)
$B = [IO.File]::ReadAllBytes($b)
$log = 'C:\Windows\Temp\diff.out'
Set-Content -Path $log -Value ("A=" + $a + " len " + $A.Length + "`nB=" + $b + " len " + $B.Length)
if ($A.Length -ne $B.Length) { Add-Content $log ("LEN DIFF " + $A.Length + " vs " + $B.Length) }
$n = [Math]::Min($A.Length, $B.Length)
$count = 0
for ($i = 0; $i -lt $n; $i++) {
    if ($A[$i] -ne $B[$i]) {
        $count++
        if ($count -le $max) { Add-Content $log ("{0:X6}: {1:X2} -> {2:X2}" -f $i, $A[$i], $B[$i]) }
    }
}
Add-Content $log ("TOTAL_DIFF=" + $count)
