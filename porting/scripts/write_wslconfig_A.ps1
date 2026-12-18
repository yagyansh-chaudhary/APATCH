param([string]$CmdLine)
$lines = @("[wsl2]", "kernel=C:/Users/user/apatch-boot-test/bzImage", "kernelCommandLine=$CmdLine")
$lines | Set-Content -Path "C:\Users\user\.wslconfig" -Encoding ascii
Write-Host "=== .wslconfig content ==="
Get-Content "C:\Users\user\.wslconfig" | ForEach-Object { Write-Host ("CFG|" + $_) }
Write-Host "=== raw bytes ==="
$b = [System.IO.File]::ReadAllBytes("C:\Users\user\.wslconfig")
Write-Host (($b | ForEach-Object { "{0:x2}" -f $_ }) -join " ")
