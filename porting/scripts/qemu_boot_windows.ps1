param(
    [Parameter(Mandatory = $true)][string]$Kernel,
    [Parameter(Mandatory = $true)][string]$Log,
    [string]$Initrd,
    [int]$TimeoutSeconds = 120,
    [string]$ExtraCmdline = "",
    [string]$Cpu = "max",
    [string]$DebugLog,
    [string]$DebugFlags = "guest_errors,cpu_reset"
)

$ErrorActionPreference = "Stop"
$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"
$qemu = "C:\msys64\ucrt64\bin\qemu-system-x86_64.exe"
$kernelPath = (Get-Item $Kernel).FullName
$logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Log)
$logParent = Split-Path -Parent $logPath
if (-not (Test-Path $logParent)) { New-Item -ItemType Directory -Path $logParent | Out-Null }

$cmdline = "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1"
if ($ExtraCmdline) { $cmdline += " $ExtraCmdline" }
$arguments = @(
    "-m", "2048", "-smp", "2", "-cpu", $Cpu, "-machine", "q35",
    "-kernel", "`"$kernelPath`"",
    "-append", "`"$cmdline`"",
    "-serial", "`"file:$logPath`"",
    "-display", "none", "-no-reboot", "-net", "none"
)
if ($Initrd) {
    $initrdPath = (Get-Item $Initrd).FullName
    $arguments += @("-initrd", "`"$initrdPath`"")
}
if ($DebugLog) {
    $debugPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DebugLog)
    $arguments += @("-d", $DebugFlags, "-D", "`"$debugPath`"")
}

$process = Start-Process -FilePath $qemu -ArgumentList $arguments -PassThru -WindowStyle Hidden
$finished = $process.WaitForExit($TimeoutSeconds * 1000)
if (-not $finished) {
    Stop-Process -Id $process.Id -Force -Confirm:$false
    throw "QEMU timed out after $TimeoutSeconds seconds; see $logPath"
}
$process.Refresh()
Write-Output "QEMU exit code: $($process.ExitCode); log: $logPath"
if (-not (Test-Path $logPath)) { throw "QEMU produced no serial log" }
$text = Get-Content $logPath -Raw
if ($text -notmatch "Linux version") { throw "Kernel did not report Linux version; see $logPath" }
$markers = Select-String -Path $logPath -Pattern "KP x86|KPTEST|hello init|Kernel panic|BUG:|Oops:"
if ($markers) { $markers | Select-Object -Last 80 | ForEach-Object { $_.Line } }
