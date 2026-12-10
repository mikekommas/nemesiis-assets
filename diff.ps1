param([string]$pa, [string]$pb, [int]$max = 60)
$bytesA = [IO.File]::ReadAllBytes($pa)
$bytesB = [IO.File]::ReadAllBytes($pb)
$log = 'C:\Windows\Temp\diff.out'
Set-Content -Path $log -Value ("A=" + $pa + " len " + $bytesA.Length)
Add-Content $log ("B=" + $pb + " len " + $bytesB.Length)
if ($bytesA.Length -ne $bytesB.Length) { Add-Content $log ("LEN DIFF " + $bytesA.Length + " vs " + $bytesB.Length) }
$n = [Math]::Min($bytesA.Length, $bytesB.Length)
$count = 0
for ($i = 0; $i -lt $n; $i++) {
    if ($bytesA[$i] -ne $bytesB[$i]) {
        $count++
        if ($count -le $max) { Add-Content $log ("{0:X6}: {1:X2} -> {2:X2}" -f $i, $bytesA[$i], $bytesB[$i]) }
    }
}
Add-Content $log ("TOTAL_DIFF=" + $count)
