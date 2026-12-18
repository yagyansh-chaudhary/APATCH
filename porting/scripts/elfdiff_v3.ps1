param([string]$Base)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$imgs = @('rtA-fixed.bzImage','rtB.bzImage','wsl2-kernel.bzImage')
$elfs = @()
foreach ($f in $imgs) {
    $b = [IO.File]::ReadAllBytes($Base + '\' + $f)
    $ps = (31+1)*512 + [BitConverter]::ToUInt16($b, 0x248)
    $plen = [BitConverter]::ToUInt32($b, 0x24c)
    $ms = [IO.MemoryStream]::new($b, $ps, $plen)
    $gz = [IO.Compression.GzipStream]::new($ms, [IO.Compression.CompressionMode]::Decompress)
    $out = [IO.MemoryStream]::new()
    $gz.CopyTo($out); $gz.Dispose()
    $e = $out.ToArray()
    $elfs += ,$e
    Write-Host ($f + ' elf len=0x' + $e.Length.ToString('x'))
}
$a = $elfs[0]; $c = $elfs[1]; $s = $elfs[2]
function DiffRegions($x, $y, $label) {
    $min = [Math]::Min($x.Length, $y.Length)
    $regions = @()
    $inDiff = $false; $start = 0
    for ($i = 0; $i -lt $min; $i++) {
        $d = ($x[$i] -ne $y[$i])
        if ($d -and -not $inDiff) { $inDiff = $true; $start = $i }
        if (-not $d -and $inDiff) { $inDiff = $false; $regions += ,@($start, ($i - $start)) }
    }
    if ($inDiff) { $regions += ,@($start, ($min - $start)) }
    Write-Host ($label + ': ' + $regions.Count + ' diff regions')
    $n = 0
    foreach ($r in $regions) {
        if ($n -ge 25) { Write-Host '  ...'; break }
        Write-Host ('  0x' + $r[0].ToString('x') + ' len=0x' + $r[1].ToString('x'))
        $n++
    }
}
DiffRegions $a $c 'rtA-fixed-elf vs rtB-elf'
DiffRegions $c $s 'rtB-elf vs stock-elf'
DiffRegions $a $s 'rtA-fixed-elf vs stock-elf'
