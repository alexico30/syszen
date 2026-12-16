param(
    [string]$Version = "v1.0.0"
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $Root
try {
    cargo test --all-targets --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

    $Stage = Join-Path $Root "dist\syszen-$Version-windows-x86_64"
    New-Item -ItemType Directory -Force $Stage | Out-Null
    Copy-Item "target\release\syszen.exe", "README.md", "README.windows.md", "CHANGELOG.md", "LICENSE" $Stage
    Copy-Item -Recurse "assets" (Join-Path $Stage "assets")
    Copy-Item -Recurse "packaging\windows" (Join-Path $Stage "packaging-windows")

    $ZipPath = Join-Path $Root "dist\syszen-$Version-windows-x86_64.zip"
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
