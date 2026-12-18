param(
    [string]$InstallDir = (Join-Path $HOME "syszen"),
    [string]$Branch = "windows",
    [string]$RepoUrl = "https://github.com/alexico30/syszen.git",
    [switch]$SkipTask,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
$script:BootstrapScriptRoot = $PSScriptRoot

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Test-Command {
    param([string]$Name)
    return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
}

function Refresh-Path {
    $entries = @()
    if ($env:Path) {
        $entries += $env:Path -split ";"
    }
    foreach ($scope in @("Machine", "User")) {
        $value = [Environment]::GetEnvironmentVariable("Path", $scope)
        if ($value) {
            $entries += $value -split ";"
        }
    }
    $entries += Join-Path $HOME ".cargo/bin"
    if ($env:ProgramFiles) {
        $entries += Join-Path $env:ProgramFiles "Git/cmd"
    }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if ($programFilesX86) {
        $entries += Join-Path $programFilesX86 "Git/cmd"
    }
    $env:Path = (($entries | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique) -join ";")
}

function Install-WingetPackage {
    param(
        [string]$Id,
        [string]$Name,
        [string]$Override
    )
    if (-not (Test-Command "winget")) {
        throw "winget was not found. Install Microsoft App Installer from https://apps.microsoft.com/detail/9nblggh4nns1, reopen PowerShell, and run the bootstrap command again."
    }
    $wingetArgs = @(
        "install", "--id", $Id, "--exact", "--source", "winget",
        "--accept-package-agreements", "--accept-source-agreements",
        "--disable-interactivity"
    )
    if ($Override) {
        $wingetArgs += @("--override", $Override)
    } else {
        $wingetArgs += "--silent"
    }
    Write-Step "Installing $Name with winget..."
    & winget @wingetArgs
    if ($LASTEXITCODE -ne 0) {
        throw "winget failed to install $Name ($Id), exit code $LASTEXITCODE."
    }
    Refresh-Path
}

function Ensure-Git {
    if (Test-Command "git") {
        return
    }
    Install-WingetPackage -Id "Git.Git" -Name "Git for Windows"
    if (-not (Test-Command "git")) {
        throw "Git was installed but is not visible in PATH yet. Reopen PowerShell and run the bootstrap command again."
    }
}

function Test-BuildTools {
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $programFilesX86) {
        return $false
    }
    $vswhere = Join-Path $programFilesX86 "Microsoft Visual Studio/Installer/vswhere.exe"
    if (-not (Test-Path -LiteralPath $vswhere)) {
        return $false
    }
    $found = & $vswhere -latest -products "*" -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    return [bool]$found
}

function Ensure-BuildTools {
    if (Test-BuildTools) {
        return
    }
    Install-WingetPackage -Id "Microsoft.VisualStudio.2022.BuildTools" -Name "Visual Studio 2022 Build Tools (C++ workload)" -Override "--wait --quiet --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    if (-not (Test-BuildTools)) {
        throw "MSVC Build Tools were installed, but the C++ x64 tools were not detected. Restart Windows if the installer asked for it, reopen PowerShell, and run the bootstrap command again."
    }
}

function Ensure-Rust {
    if (-not (Test-Command "rustup")) {
        if (Test-Command "cargo") {
            Write-Warning "cargo is available but rustup is not; continuing with the existing Rust installation."
            return
        }
        Install-WingetPackage -Id "Rustlang.Rustup" -Name "Rust (rustup)"
    }
    if (-not (Test-Command "rustup")) {
        throw "rustup was installed but is not visible in PATH yet. Reopen PowerShell and run the bootstrap command again."
    }
    Write-Step "Installing the stable MSVC Rust toolchain..."
    & rustup toolchain install stable-x86_64-pc-windows-msvc --profile default
    if ($LASTEXITCODE -ne 0) {
        throw "rustup failed to install stable-x86_64-pc-windows-msvc, exit code $LASTEXITCODE."
    }
    & rustup default stable-x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) {
        throw "rustup failed to select stable-x86_64-pc-windows-msvc, exit code $LASTEXITCODE."
    }
    Refresh-Path
}

function Get-LocalRepoRoot {
    if (-not $script:BootstrapScriptRoot) {
        return $null
    }
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $script:BootstrapScriptRoot "../.."))
    $cargoToml = Join-Path $candidate "Cargo.toml"
    $windowsDaemon = Join-Path $candidate "src/windows/daemon.rs"
    if ((Test-Path -LiteralPath $cargoToml) -and (Test-Path -LiteralPath $windowsDaemon)) {
        return $candidate
    }
    return $null
}

Write-Step "Checking prerequisites: Git, MSVC Build Tools, Rust"
Refresh-Path
Ensure-Git
Ensure-BuildTools
Ensure-Rust
Refresh-Path
if (-not (Test-Command "git")) {
    throw "git is still not available. Reopen PowerShell and run the bootstrap command again."
}
if (-not (Test-Command "cargo")) {
    throw "cargo is still not available. Reopen PowerShell and run the bootstrap command again."
}

$Root = Get-LocalRepoRoot
if ($Root) {
    Write-Step "Using existing checkout: $Root"
} else {
    $InstallDirFull = [System.IO.Path]::GetFullPath($InstallDir)
    if (Test-Path -LiteralPath (Join-Path $InstallDirFull ".git")) {
        Write-Step "Updating existing checkout: $InstallDirFull"
        $origin = (& git -C $InstallDirFull remote get-url origin).Trim()
        if ($LASTEXITCODE -ne 0 -or ($origin -ne $RepoUrl -and $origin -ne $RepoUrl.Replace(".git", ""))) {
            throw "$InstallDirFull is a Git checkout with a different origin ('$origin'). Choose another folder with -InstallDir."
        }
        $dirty = & git -C $InstallDirFull status --porcelain
        if ($LASTEXITCODE -ne 0) {
            throw "Could not inspect $InstallDirFull with git status."
        }
        if ($dirty) {
            throw "$InstallDirFull has uncommitted changes, so bootstrap will not update it. Commit/stash them or choose another folder with -InstallDir."
        }
        & git -C $InstallDirFull fetch origin $Branch
        if ($LASTEXITCODE -ne 0) { throw "git fetch failed for $InstallDirFull." }
        & git -C $InstallDirFull checkout $Branch
        if ($LASTEXITCODE -ne 0) { throw "git checkout $Branch failed for $InstallDirFull." }
        & git -C $InstallDirFull pull --ff-only origin $Branch
        if ($LASTEXITCODE -ne 0) { throw "git pull --ff-only failed for $InstallDirFull." }
    } elseif (Test-Path -LiteralPath $InstallDirFull) {
        $existing = Get-ChildItem -LiteralPath $InstallDirFull -Force | Select-Object -First 1
        if ($existing) {
            throw "$InstallDirFull already exists and is not a syszen Git checkout. Choose another folder with -InstallDir."
        }
        Write-Step "Cloning syszen ($Branch) into $InstallDirFull"
        & git clone --branch $Branch --single-branch $RepoUrl $InstallDirFull
        if ($LASTEXITCODE -ne 0) { throw "git clone failed." }
    } else {
        $parent = Split-Path $InstallDirFull -Parent
        if ($parent) {
            New-Item -ItemType Directory -Force $parent | Out-Null
        }
        Write-Step "Cloning syszen ($Branch) into $InstallDirFull"
        & git clone --branch $Branch --single-branch $RepoUrl $InstallDirFull
        if ($LASTEXITCODE -ne 0) { throw "git clone failed." }
    }
    $Root = $InstallDirFull
}

Set-Location $Root
Write-Step "Repository root: $Root"

$appData = $env:APPDATA
if (-not $appData) {
    $appData = Join-Path $HOME "AppData/Roaming"
}
$configDir = Join-Path $appData "syszen"
$configPath = Join-Path $configDir "config"
$configExample = Join-Path $Root "config/syszen.conf.example"
if (-not (Test-Path -LiteralPath $configPath)) {
    New-Item -ItemType Directory -Force $configDir | Out-Null
    Copy-Item -LiteralPath $configExample -Destination $configPath
    Write-Host "Created config: $configPath"
} else {
    Write-Host "Keeping existing config: $configPath"
}

$exePath = Join-Path $Root "target/release/syszen.exe"
$existingTask = Get-ScheduledTask -TaskName "syszen-user-daemon" -ErrorAction SilentlyContinue
$taskRunning = $existingTask -and $existingTask.State -eq "Running"
$exactProcs = @(Get-Process -Name "syszen" -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path -and [string]::Equals($_.Path, $exePath, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
})
if ($taskRunning -or $exactProcs.Count -gt 0) {
    Write-Step "Stopping running syszen daemon gracefully before rebuild..."
    $stopExe = $null
    if (Test-Path -LiteralPath $exePath -PathType Leaf) {
        $stopExe = $exePath
    } elseif ($existingTask) {
        $actions = @($existingTask.Actions)
        if ($actions.Count -gt 0 -and $actions[0].Execute -and (Test-Path -LiteralPath $actions[0].Execute -PathType Leaf)) {
            $stopExe = $actions[0].Execute
        }
    }
    $graceful = $false
    if ($stopExe) {
        & $stopExe daemon stop
        $graceful = ($LASTEXITCODE -eq 0)
    }
    if (-not $graceful) {
        Write-Warning "Graceful daemon stop was not confirmed; using the scheduled task / exact daemon executable as a fallback. Applied tweaks will be recovered from the journal on the next daemon start."
        if ($taskRunning) {
            Stop-ScheduledTask -TaskName "syszen-user-daemon" -ErrorAction SilentlyContinue
        }
        foreach ($proc in $exactProcs) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    $remaining = $exactProcs
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $remaining = @(Get-Process -Name "syszen" -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -and [string]::Equals($_.Path, $exePath, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
        })
        if ($remaining.Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    }
    if ($remaining.Count -gt 0) {
        throw "The syszen daemon executable is still running ($exePath), so it cannot be rebuilt safely. Stop it and run bootstrap again."
    }
}

Write-Step "Building syszen (release)..."
& cargo build --release --locked
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed, exit code $LASTEXITCODE."
}
if (-not (Test-Path -LiteralPath $exePath)) {
    throw "Build finished but $exePath was not produced."
}

if (-not $SkipTask) {
    Write-Step "Installing the logon Scheduled Task..."
    $installTask = Join-Path $Root "packaging/windows/install-task.ps1"
    $powerShellExe = (Get-Process -Id $PID).Path
    & $powerShellExe -NoProfile -ExecutionPolicy Bypass -File $installTask -ExePath $exePath
    if ($LASTEXITCODE -ne 0) {
        throw "install-task.ps1 failed, exit code $LASTEXITCODE."
    }
    if (-not $NoStart) {
        try {
            Start-ScheduledTask -TaskName "syszen-user-daemon"
            Write-Host "Started Scheduled Task 'syszen-user-daemon'."
        } catch {
            Write-Warning "The task was installed but could not be started now: $($_.Exception.Message)"
        }
    }
}

Write-Step "Done"
Write-Host "Repository: $Root"
Write-Host "Executable: $exePath"
Write-Host "Config:     $configPath"
Write-Host "Check it with:"
Write-Host "  cd '$Root'"
Write-Host "  ./target/release/syszen.exe doctor"
Write-Host "  ./target/release/syszen.exe status"
