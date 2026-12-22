<#
Copyright (c) 2026 Algod DAO
SPDX-License-Identifier: MIT
See the LICENSE-MIT file in the repository root for the full license text.

.SYNOPSIS
    Periodic disk-space maintenance for algod-rust on a Windows + WSL machine.

.DESCRIPTION
    1. Runs scripts/clean_rust_builds.sh on this checkout (Git Bash) and on the
       clone inside each WSL distro of -WslDistro: old cargo build directories
       and finished worktrees. That script documents what is kept.
    2. Removes this project's Docker images older than -ImageRetentionDays:
       algod-rust* / algod-upgradeprop-inject builds, algorand/algod tags other
       than the pinned one, and untagged leftovers of the mixed clusters. An
       image that a container uses is refused by Docker and stays.
    3. Prunes Docker build cache unused for -CacheRetentionDays. The build cache
       is shared by all projects on the machine; only cache is deleted.
       Volumes are never touched.
    4. Removes Claude session temp directories older than -TempRetentionDays.
    5. Logs to logs/cleanup_disk.log, with a warning when free space stays low.

    Windows only gets space freed inside WSL back when the distro's disk image
    is compacted, which stops that distro (no other one). Step 1 does it when
    the image holds over 50 GB of empty space, but only for a distro that was
    not running before this script started it; otherwise it logs the command.

    When free space is below -MinFreeGB, every build directory that has been
    idle for 2 hours is deleted, not only those over the age or size limit.

.PARAMETER Register
    Create or update the scheduled task "AlgodRust-DiskCleanup" (every 4 hours)
    for this checkout, then exit. Needs an administrator PowerShell.

.EXAMPLE
    powershell -File scripts/cleanup_disk.ps1 -DryRun
    powershell -File scripts/cleanup_disk.ps1 -Register
#>
param(
    [int]$MinFreeGB = 40,
    [int]$MaxBuildGB = 100,
    [int]$IdleHours = 24,
    [int]$WorktreeDays = 3,
    [int]$ImageRetentionDays = 14,
    [int]$CacheRetentionDays = 7,
    [int]$TempRetentionDays = 14,
    [string[]]$WslDistro = @('Ubuntu-24.04'),
    [string]$WslRepo = 'algod-rust',
    [switch]$DryRun,
    [switch]$Register
)

$ErrorActionPreference = 'Continue'
$env:WSL_UTF8 = '1'
$repoRoot = Split-Path -Parent $PSScriptRoot

if ($Register) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddHours(3.25) `
        -RepetitionInterval (New-TimeSpan -Hours 4)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2) `
        -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'AlgodRust-DiskCleanup' -Action $action `
        -Trigger $trigger -Settings $settings -Force -ErrorAction Stop | Out-Null
    Write-Output 'Registered AlgodRust-DiskCleanup (every 4 hours).'
    exit 0
}

$logDir = Join-Path $repoRoot 'logs'
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
$logFile = Join-Path $logDir 'cleanup_disk.log'

function Write-Log($msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Output $line
    Add-Content -Path $logFile -Value $line
}

function Get-FreeGB {
    [math]::Round((Get-PSDrive (Get-Item $repoRoot).PSDrive.Name).Free / 1GB, 2)
}

Write-Log '=== cleanup_disk.ps1 starting ==='
$freeBefore = Get-FreeGB
Write-Log "Free space before: $freeBefore GB"

if ($freeBefore -lt $MinFreeGB) {
    Write-Log "Below $MinFreeGB GB: deleting every build idle for 2 hours"
    $IdleHours = 2
}
$cleanArgs = @('--idle-hours', $IdleHours, '--max-gb', $MaxBuildGB, '--worktree-days', $WorktreeDays)
if ($DryRun) { $cleanArgs += '--dry-run' }

# 1a. This checkout.
$gitBash = Join-Path $env:ProgramFiles 'Git\bin\bash.exe'
if (Test-Path $gitBash) {
    & $gitBash "$PSScriptRoot/clean_rust_builds.sh" --repo $repoRoot @cleanArgs 2>&1 |
        ForEach-Object { Write-Log "  windows: $_" }
    if ($LASTEXITCODE -ne 0) { Write-Log "ERROR: Windows build cleanup failed ($LASTEXITCODE)" }
} else { Write-Log "ERROR: $gitBash not found, Windows builds not cleaned" }

# 1b. WSL clones. The script is run from this checkout, not from the clone,
# which may be older.
$installed = @(wsl.exe --list --quiet 2>$null | ForEach-Object { $_.Trim() })
$running = @(wsl.exe --list --running --quiet 2>$null | ForEach-Object { $_.Trim() })
$full = [IO.Path]::GetFullPath("$PSScriptRoot\clean_rust_builds.sh")
$wslScript = '/mnt/' + $full.Substring(0, 1).ToLower() + $full.Substring(2).Replace('\', '/')
foreach ($d in $WslDistro) {
    if ($installed -notcontains $d) { Write-Log "  $d is not installed, skipped"; continue }
    wsl.exe -d $d --cd '~' -- bash $wslScript --repo $WslRepo @cleanArgs 2>&1 |
        ForEach-Object { Write-Log "  ${d}: $_" }
    if ($LASTEXITCODE -ne 0) { Write-Log "ERROR: cleanup in $d failed ($LASTEXITCODE)"; continue }
    if (-not $DryRun) { wsl.exe -d $d -u root -- fstrim / 2>&1 | ForEach-Object { Write-Log "  ${d}: $_" } }

    $usedKB = (wsl.exe -d $d -- df -k --output=used / 2>$null | Select-Object -Last 1)
    $base = Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue |
        Get-ItemProperty | Where-Object DistributionName -eq $d | Select-Object -First 1 -ExpandProperty BasePath
    $image = if ($base) { Get-Item (Join-Path ($base -replace '^\\\\\?\\', '') 'ext4.vhdx') -ErrorAction SilentlyContinue }
    if ($image -and $usedKB) {
        $slack = [math]::Round($image.Length / 1GB - [double]$usedKB / 1MB)
        if ($slack -gt 50) {
            if ($DryRun -or $running -contains $d) {
                Write-Log "WARNING: $d image holds about $slack GB of empty space; to return it to Windows, close $d and run: wsl --terminate $d; wsl --manage $d --compact"
            } else {
                wsl.exe --terminate $d | Out-Null
                wsl.exe --manage $d --compact 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { Write-Log "  ${d}: compacted the disk image (about $slack GB)" }
                else { Write-Log "ERROR: compacting $d failed ($LASTEXITCODE)" }
            }
        }
    }
}

# 2 + 3. Docker, only when it is already running.
docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    $pin = Select-String -Path (Join-Path $repoRoot 'docker\docker-compose.yml') `
        -Pattern 'image:\s*(algorand/algod:\S+)' | Select-Object -First 1
    $pin = if ($pin) { $pin.Matches[0].Groups[1].Value }
    $cutoff = (Get-Date).AddDays(-$ImageRetentionDays)
    $ours = '^(algod-rust[^/:]*|algod-upgradeprop-inject|algorand/algod|ghcr\.io/xarmian/algod-rust):'
    $refs = @(docker images --format '{{.Repository}}:{{.Tag}}' |
        Where-Object { $_ -match $ours -and $_ -notmatch ':<none>$' -and $_ -ne $pin })
    if (-not $pin) { $refs = @($refs | Where-Object { $_ -notmatch '^algorand/algod:' }) }
    foreach ($p in 'mixed-cluster', 'mixed-cluster-3rust', 'mixed-cluster-p2p', 'mixed-cluster-p2p-1v1') {
        $refs += @(docker images -q -f dangling=true -f "label=com.docker.compose.project=$p")
    }
    foreach ($ref in ($refs | Where-Object { $_ } | Sort-Object -Unique)) {
        $created = docker image inspect $ref --format '{{.Created}}' 2>$null
        if (-not $created -or [datetime]$created -gt $cutoff) { continue }
        if ($DryRun) { Write-Log "  docker: WOULD REMOVE image $ref"; continue }
        docker rmi $ref 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Log "  docker: removed image $ref" }
        else { Write-Log "  docker: KEPT image $ref (in use)" }
    }
    if (-not $DryRun) {
        docker builder prune -f --filter "until=$($CacheRetentionDays * 24)h" 2>&1 |
            Select-Object -Last 1 | ForEach-Object { Write-Log "  docker build cache: $_" }
    }
} else { Write-Log '  Docker is not running, skipped' }

# 4. Old Claude session temp directories.
$claudeTemp = Join-Path $env:LOCALAPPDATA 'Temp\claude'
if (Test-Path $claudeTemp) {
    $cutoff = (Get-Date).AddDays(-$TempRetentionDays)
    Get-ChildItem $claudeTemp -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff } |
        ForEach-Object {
            if ($DryRun) { Write-Log "  WOULD REMOVE temp session dir: $($_.Name)"; return }
            $name = $_.Name
            try {
                Remove-Item $_.FullName -Recurse -Force -ErrorAction Stop
                Write-Log "  removed stale temp session dir: $name"
            } catch { Write-Log "  could not remove temp dir (busy): $name" }
        }
}

$freeAfter = Get-FreeGB
Write-Log "Free space after: $freeAfter GB (freed ~$([math]::Round($freeAfter - $freeBefore, 2)) GB)"
if ($freeAfter -lt $MinFreeGB) { Write-Log "WARNING: still below $MinFreeGB GB free" }
Write-Log '=== cleanup_disk.ps1 done ==='
