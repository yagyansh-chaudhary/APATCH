param(
    [Parameter(Mandatory=$true)][string]$KernelPath,
    [string]$Superkey = "port-superkey-1158",
    [switch]$SkipSupercall,
    [int]$BootTimeoutSec = 120,
    [int]$ScTimeoutSec   = 90
)
# boot_test_v3.ps1 - boot-test a custom bzImage in WSL2 (kali-linux) and ALWAYS
# restore the original .wslconfig.
#
# Fixes vs boot_test.ps1 (v2 failures):
#   1. .wslconfig is written with Set-Content -Encoding ascii and a FORWARD-SLASH
#      kernel path (kernel=C:/Users/user/apatch-boot-test/bzImage) so WSL's parser
#      never sees a backslash escape ("Invalid escaped character: 'U'") that makes
#      it silently boot the stock kernel.
#   2. The boot is a plain synchronous wsl.exe call (Start-Process, polled with a
#      watchdog) instead of Start-Job, which was returning HCS E_INVALIDARG even for
#      known-good images.
#   3. After boot, the running kernel is verified from INSIDE the VM (Linux version
#      line + payload markers) before the result is trusted; the supercall test runs
#      in the same boot.

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$wslconfig = "C:\Users\user\.wslconfig"
$backup    = "C:\Users\user\.wslconfig.apatch-v3-backup"
$stageDir  = "C:\Users\user\apatch-boot-test"
$stageWsl  = "/mnt/c/Users/user/apatch-boot-test"
$logDir    = Join-Path $PSScriptRoot "..\build\boottest"

function Invoke-WslWatchdog {
    param([string[]]$ArgList, [string]$OutFile, [string]$ErrFile, [int]$TimeoutSec)
    if (Test-Path $OutFile) { Remove-Item $OutFile -Force }
    if (Test-Path $ErrFile) { Remove-Item $ErrFile -Force }
    $proc = Start-Process -FilePath "wsl.exe" -ArgumentList $ArgList `
        -RedirectStandardOutput $OutFile -RedirectStandardError $ErrFile `
        -NoNewWindow -PassThru
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $timedOut = $false
    while (-not $proc.HasExited) {
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) {
            try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
            $timedOut = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }
    $sw.Stop()
    $exit = if ($timedOut) { -999 } else { $proc.ExitCode }
    return @{ TimedOut = $timedOut; ExitCode = $exit; Elapsed = $sw.Elapsed.TotalSeconds }
}

# ---- 0. inputs -------------------------------------------------------------
$KernelPath = (Resolve-Path $KernelPath).Path
$kernelName = Split-Path $KernelPath -Leaf
Write-Host "[+] kernel under test: $KernelPath ($kernelName)"
$srcC = Join-Path $PSScriptRoot "supercall_userspace_test.c"
if (-not (Test-Path $srcC)) { Write-Host "[!!] missing supercall source: $srcC"; exit 2 }
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

# ---- 1. backup .wslconfig ---------------------------------------------------
if (Test-Path $backup) { Remove-Item $backup -Force -ErrorAction SilentlyContinue; Write-Host "[+] removed stale v3 backup" }
$hadConfig = $false
if (Test-Path $wslconfig) {
    $existing = Get-Content $wslconfig -Raw -ErrorAction SilentlyContinue
    if ($existing -match "apatch-boot-test") {
        Remove-Item $wslconfig -Force
        Write-Host "[+] discarded stale apatch test config (interrupted run)"
    } else {
        Copy-Item $wslconfig $backup -Force
        $hadConfig = $true
        Write-Host "[+] backed up existing user .wslconfig -> $backup"
    }
} else {
    Write-Host "[+] no existing .wslconfig"
}

# ---- 2. shut WSL down, stage kernel + test sources --------------------------
wsl.exe --shutdown 2>$null
Start-Sleep -Seconds 5

New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
Copy-Item $KernelPath "$stageDir\bzImage" -Force
Copy-Item $srcC     "$stageDir\sc_test.c" -Force
Write-Host "[+] staged: $stageDir\bzImage and $stageDir\sc_test.c"

# ---- 3. write .wslconfig (ascii, forward slashes) ---------------------------
"[wsl2]`nkernel=C:/Users/user/apatch-boot-test/bzImage`n" |
    Set-Content -Path $wslconfig -Encoding ascii
Write-Host "[+] .wslconfig written (ascii, forward-slash path):"
Get-Content $wslconfig | ForEach-Object { Write-Host "      $_" }

# ---- 4. boot synchronously with watchdog: wsl -d kali-linux -- dmesg --------
$outFile = Join-Path $env:TEMP "apatch-v3-dmesg.txt"
$errFile = Join-Path $env:TEMP "apatch-v3-dmesg.err"
Write-Host "[+] booting custom kernel: wsl -d kali-linux -- dmesg (watchdog ${BootTimeoutSec}s) ..."
$r = Invoke-WslWatchdog -ArgList @('-d','kali-linux','--','dmesg') -OutFile $outFile -ErrFile $errFile -TimeoutSec $BootTimeoutSec
$dmesg = @()
if (Test-Path $outFile) { $dmesg = @(Get-Content $outFile) }
$errTxt = ""
if (Test-Path $errFile) { $errTxt = (Get-Content $errFile -Raw) }
Write-Host ("[+] boot: timedOut={0} wsl_exit={1} elapsed={2:F1}s dmesg_lines={3}" -f $r.TimedOut, $r.ExitCode, $r.Elapsed, $dmesg.Count)
if ($errTxt.Trim()) { Write-Host "[!] wsl stderr during boot:"; Write-Host $errTxt.Trim() }

$bootOk = (-not $r.TimedOut) -and ($r.ExitCode -eq 0) -and ($dmesg.Count -gt 10)
if ($bootOk) {
    Write-Host "[+] BOOT OK (dmesg has $($dmesg.Count) lines)"
} else {
    Write-Host "[!!] BOOT FAILED (timedOut=$($r.TimedOut) exit=$($r.ExitCode) lines=$($dmesg.Count))"
}

# ---- 5. verify running kernel from inside the VM ----------------------------
$lv = $dmesg | Select-String -SimpleMatch "Linux version" | Select-Object -First 1
if ($lv) { Write-Host "[+] RUNNING KERNEL LINE: $lv" } else { Write-Host "[!!] no 'Linux version' line in dmesg" }
$markers = @($dmesg | Select-String -Pattern "KP x86|hello1158|supercall|kpm|panic|RIP:" )
if ($markers.Count -gt 0) {
    Write-Host "[+] ===== MARKER LINES (KP x86|hello1158|supercall|kpm|panic|RIP:) ====="
    $markers | ForEach-Object { Write-Host "    $_" }
} else {
    Write-Host "[-] no marker lines (KP x86|hello1158|supercall|kpm|panic|RIP:) in dmesg"
}
Write-Host "[+] dmesg head:"
$dmesg | Select-Object -First 5 | ForEach-Object { Write-Host "    $_" }
Write-Host "[+] dmesg tail:"
$dmesg | Select-Object -Last 5 | ForEach-Object { Write-Host "    $_" }

$kpLines = @($markers | Select-String -SimpleMatch "KP x86","hello1158")
$patchedConfirmed = ($kpLines.Count -gt 0)
if ($patchedConfirmed) {
    Write-Host "[+] PATCHED KERNEL CONFIRMED RUNNING (payload markers present in dmesg)"
} elseif ($bootOk) {
    Write-Host "[!] boot OK but NO payload markers - custom kernel may not have been used (silent fallback) or payload is silent"
}

# ---- 6. supercall userspace test in the SAME boot ----------------------------
$scOutFile = Join-Path $env:TEMP "apatch-v3-sc.txt"
$scErrFile = Join-Path $env:TEMP "apatch-v3-sc.err"
$scBlock = @'
gcc -O2 -o /tmp/sc_test /mnt/c/Users/user/apatch-boot-test/sc_test.c
if [ $? -ne 0 ]; then echo gcc_failed=$?; exit 3; fi
/tmp/sc_test "$1"
echo sc_exit=$?
uname -r
dmesg | grep -m1 "Linux version"
dmesg | grep -iE "hello1158|KP x86" | head -20
'@
$scBlock | Set-Content -Path "$stageDir\run_sc.sh" -Encoding ascii

if ($bootOk) {
    Write-Host "[+] running supercall test inside the same boot (watchdog ${ScTimeoutSec}s) ..."
    $r2 = Invoke-WslWatchdog -ArgList @('-d','kali-linux','--','bash',"$stageWsl/run_sc.sh",$Superkey) -OutFile $scOutFile -ErrFile $scErrFile -TimeoutSec $ScTimeoutSec
    Write-Host ("[+] supercall run: timedOut={0} wsl_exit={1} elapsed={2:F1}s" -f $r2.TimedOut, $r2.ExitCode, $r2.Elapsed)
    if (Test-Path $scOutFile) {
        Write-Host "[+] ===== SUPERCALL OUTPUT (verbatim) ====="
        Get-Content $scOutFile | ForEach-Object { Write-Host "    $_" }
    }
    if (Test-Path $scErrFile) {
        $e2 = (Get-Content $scErrFile -Raw)
        if ($e2.Trim()) { Write-Host "[!] supercall stderr:"; Write-Host $e2.Trim() }
    }
    $scText = if (Test-Path $scOutFile) { Get-Content $scOutFile -Raw } else { "" }
    if ($scText -match "0x11581158") {
        Write-Host "[+] SUPERCALL RETURNED SUPERCALL_HELLO_MAGIC 0x11581158 - supercall dispatch WORKS"
    } elseif ($scText -match "errno=2") {
        Write-Host "[-] supercall returned ENOENT (errno=2) - stock/unpatched syscall table (sys_ni_syscall)"
    }
} else {
    Write-Host "[-] skipping supercall (boot failed)"
}

# ---- 7. save logs, restore .wslconfig, cleanup ------------------------------
try {
    if (Test-Path $outFile)  { Copy-Item $outFile  (Join-Path $logDir ("v3_" + $kernelName + "_dmesg.txt")) -Force }
    if (Test-Path $errFile)  { Copy-Item $errFile  (Join-Path $logDir ("v3_" + $kernelName + "_dmesg.err")) -Force }
    if (Test-Path $scOutFile){ Copy-Item $scOutFile (Join-Path $logDir ("v3_" + $kernelName + "_supercall.txt")) -Force }
    Write-Host "[+] logs copied to $logDir (v3_${kernelName}_*)"
} catch { Write-Host "[!] log copy failed: $_" }

wsl.exe --shutdown 2>$null
Start-Sleep -Seconds 3
if ($hadConfig) {
    Move-Item $backup $wslconfig -Force
    Write-Host "[+] original .wslconfig restored"
} else {
    Remove-Item $wslconfig -Force -ErrorAction SilentlyContinue
    Write-Host "[+] test .wslconfig removed (none existed before)"
}
Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "[+] staging dir cleaned; .wslconfig now:"
if (Test-Path $wslconfig) { Get-Content $wslconfig | ForEach-Object { Write-Host "      $_" } } else { Write-Host "      (absent)" }
Write-Host "[+] cleanup done"

if ($bootOk) { exit 0 } else { exit 1 }
