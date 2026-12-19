param(
    # Optional override. By default the version is read from Cargo.toml so
    # the script never lags behind a release bump.
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$CargoBin = Join-Path $HOME ".cargo/bin"
if ((Test-Path $CargoBin) -and ($env:Path -notlike "*$CargoBin*")) {
    $env:Path = "$CargoBin;$env:Path"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo was not found. Install Rust via rustup, reopen PowerShell, or run packaging/windows/bootstrap.ps1 from the repository root."
}
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $Root
try {
    $CargoVersion = (Select-String -Path "Cargo.toml" -Pattern '^version = "([^"]+)"$').Matches[0].Groups[1].Value
    if (-not $Version) {
        $Version = "v$CargoVersion"
    }
    if ($Version -notmatch '^v?\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.-]+)?$') {
        throw "Invalid version '$Version' (expected something like v1.2.1)"
    }
    if ($Version.TrimStart('v') -ne $CargoVersion) {
        throw "Version $Version does not match Cargo.toml version $CargoVersion"
    }
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }

    cargo clippy --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

    cargo test --all-targets --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    if (-not (Test-Path "target\release\syszen.exe")) {
        throw "target\release\syszen.exe was not produced"
    }

    $ReportedVersion = & "target/release/syszen.exe" --version
    if ($ReportedVersion -notlike "*syszen $CargoVersion*") {
        throw "Unexpected syszen.exe version: $ReportedVersion"
    }

    $Dist = Join-Path $Root "dist"
    $DistFull = [System.IO.Path]::GetFullPath($Dist)
    $Stage = [System.IO.Path]::GetFullPath((Join-Path $Dist "syszen-$Version-windows-x86_64"))
    if (-not $Stage.StartsWith($DistFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean staging path outside dist: $Stage"
    }
    if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
    New-Item -ItemType Directory -Force $Stage | Out-Null
    Copy-Item "target\release\syszen.exe", "README.md", "README.windows.md", "CHANGELOG.md", "LICENSE" $Stage
    Copy-Item "config\syszen.conf.example" (Join-Path $Stage "syszen.conf.example")
    Copy-Item -Recurse "assets" (Join-Path $Stage "assets")
    New-Item -ItemType Directory -Force (Join-Path $Stage "packaging") | Out-Null
    Copy-Item -Recurse "packaging\windows" (Join-Path $Stage "packaging\windows")

    $ZipPath = [System.IO.Path]::GetFullPath((Join-Path $Dist "syszen-$Version-windows-x86_64.zip"))
    if (-not $ZipPath.StartsWith($DistFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean archive path outside dist: $ZipPath"
    }
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Compress-Archive -Path $Stage -DestinationPath $ZipPath

    $Hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
    $ShaFile = "$ZipPath.sha256"
    "$Hash  syszen-$Version-windows-x86_64.zip" | Set-Content -Encoding ascii $ShaFile
    Write-Host "Built $ZipPath"
    Write-Host "SHA256: $Hash"
} finally {
    Pop-Location
}
