param(
    [Parameter(Mandatory = $true)][string]$Iso,
    [Parameter(Mandatory = $true)][string]$Log,
    [int]$TimeoutSeconds = 120,
    [string]$DebugLog,
    [string]$DebugFlags = "guest_errors,cpu_reset",
    [string]$Machine = "pc",
    [string]$Cpu = "qemu64",
    [int]$MemoryMb = 4096
)
$ErrorActionPreference = "Stop"
$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"
$qemu = "C:\msys64\ucrt64\bin\qemu-system-x86_64.exe"
$isoPath = (Get-Item $Iso).FullName
$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Log)
$arguments = @(
    "-m", "$MemoryMb", "-smp", "2", "-cpu", $Cpu, "-machine", $Machine,
    "-cdrom", "`"$isoPath`"", "-boot", "d",
    "-serial", "`"file:$logPath`"", "-display", "none", "-no-reboot", "-net", "none"
)
if ($DebugLog) {
    $debugPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DebugLog)
    $arguments += @("-d", $DebugFlags, "-D", "`"$debugPath`"")
}
$process = Start-Process -FilePath $qemu -ArgumentList $arguments -PassThru -WindowStyle Hidden
if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
    Stop-Process -Id $process.Id -Force -Confirm:$false
    throw "QEMU ISO boot timed out; see $logPath"
}
$process.Refresh()
Write-Output "QEMU exit code: $($process.ExitCode); log: $logPath"
if (Test-Path $logPath) {
    $markers = Select-String -Path $logPath -Pattern "Bliss|Linux version|KP x86|KPTEST|Kernel panic|uncompression|error|failed"
    if ($markers) { $markers | Select-Object -Last 100 | ForEach-Object { $_.Line } }
}
