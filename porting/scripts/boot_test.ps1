param(
    [Parameter(Mandatory=$true)][string]$KernelPath
)
# Boot-test a custom bzImage in WSL2, then ALWAYS restore the original .wslconfig.
# If the kernel fails to boot, `wsl` commands fail afterwards, but this script
# still restores the config because restoration happens from the Windows side.

$ErrorActionPreference = "Continue"
$wslconfig = "C:\Users\user\.wslconfig"
$backup = "C:\Users\user\.wslconfig.apatch-backup"

if (Test-Path $backup) {
    # a leftover backup from an interrupted run is always our own garbage
    Remove-Item $backup -Force -ErrorAction SilentlyContinue
    Write-Host "[+] removed stale apatch backup config"
}

if (Test-Path $wslconfig) {
    $existing = Get-Content $wslconfig -Raw -ErrorAction SilentlyContinue
    if ($existing -match "apatch-boot-test") {
        # our own stale test config from an interrupted run: discard it
        Remove-Item $wslconfig -Force
        Write-Host "[+] discarded stale apatch test config (interrupted run)"
        $hadConfig = $false
    } else {
        Copy-Item $wslconfig $backup -Force
        Write-Host "[+] backed up existing user .wslconfig"
        $hadConfig = $true
    }
} else {
    $hadConfig = $false
    Write-Host "[+] no existing .wslconfig"
}

# Shut WSL down BEFORE staging: a lingering VM (e.g. a boot-loop from a
# previous failed test) keeps the staged bzImage open and blocks the copy.
wsl --shutdown 2>$null
Start-Sleep -Seconds 3

# Stage the kernel at a space-free path for the .wslconfig parser
$stageDir = "C:\Users\user\apatch-boot-test"
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
Copy-Item $KernelPath "$stageDir\bzImage" -Force
Write-Host "[+] staged kernel: $stageDir\bzImage"

# Write the new .wslconfig, preserving any existing content sections is NOT attempted;
# the boot kernel line is the only setting we need for the test.
@"
[wsl2]
kernel=C:\\Users\\user\\apatch-boot-test\\bzImage
"@ | Set-Content -Path $wslconfig -Encoding ascii
Write-Host "[+] .wslconfig set to test kernel; booting test kernel..."

# Boot attempt with a hard timeout so a hung kernel cannot wedge the script
# Use explicit distro name "kali-linux" 
$bootJob = Start-Job -ScriptBlock {
    wsl -d kali-linux -- dmesg 2>&1
}
$null = Wait-Job $bootJob -Timeout 120
if ($bootJob.State -eq "Running") {
    Write-Host "[!!] BOOT TIMED OUT (120s) - kernel likely hung" -ForegroundColor Red
    Stop-Job $bootJob
    $bootOk = $false
    $dmesg = @()
} else {
    $dmesg = Receive-Job $bootJob
    Remove-Job $bootJob
    if ($LASTEXITCODE -eq 0 -and $dmesg.Count -gt 10) { $bootOk = $true } else { $bootOk = $false }
}

if ($bootOk) {
    Write-Host "[+] BOOT SUCCEEDED (dmesg has $($dmesg.Count) lines)" -ForegroundColor Green
    $kp = $dmesg | Select-String -SimpleMatch "KP x86"
    if ($kp) {
        Write-Host "[+] ===== PAYLOAD MESSAGES FOUND =====" -ForegroundColor Green
        $kp | ForEach-Object { Write-Host "    $_" }
    } else {
        Write-Host "[-] no 'KP x86' lines in dmesg" -ForegroundColor Yellow
        $dmesg | Select-Object -First 8 | ForEach-Object { Write-Host "    $_" }
    }
    $dmesg | Select-Object -Last 5 | ForEach-Object { Write-Host "    tail: $_" }
} else {
    Write-Host "[!!] BOOT FAILED or dmesg unavailable" -ForegroundColor Red
    $dmesg | Select-Object -First 20 | ForEach-Object { Write-Host "    $_" }
}

# ALWAYS restore
wsl --shutdown 2>$null
Start-Sleep -Seconds 2
if ($hadConfig) {
    Move-Item $backup $wslconfig -Force
    Write-Host "[+] original .wslconfig restored"
} else {
    Remove-Item $wslconfig -Force -ErrorAction SilentlyContinue
    Write-Host "[+] test .wslconfig removed"
}
Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "[+] cleanup done"
if ($bootOk) { exit 0 } else { exit 1 }
