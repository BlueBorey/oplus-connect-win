param(
    [switch]$Deploy
)

$ErrorActionPreference = "Stop"

# Prefer LLVM-MinGW UCRT bin installed via winget so windres/clang/lld match x86_64-pc-windows-gnullvm
$llvmMinGw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\MartinStorsjo.LLVM-MinGW.UCRT*\*\bin" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if ($llvmMinGw) {
    $env:PATH = "$($llvmMinGw.FullName);$env:PATH"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $repoRoot "oplus-connect-daemon\Cargo.toml"
$releaseExe = Join-Path $repoRoot "oplus-connect-daemon\target\release\oplus-connect-daemon.exe"

cargo +stable-x86_64-pc-windows-gnullvm test --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo +stable-x86_64-pc-windows-gnullvm build --release --bin oplus-connect-daemon --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Get-Item $releaseExe | Select-Object FullName, Length, LastWriteTime

if ($Deploy) {
    $targetDir = Join-Path $env:LOCALAPPDATA "OPlusConnect"
    $targetExe = Join-Path $targetDir "oplus-connect-daemon.exe"
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

    Stop-Process -Name "oplus-connect-daemon" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    Copy-Item -Force -LiteralPath $releaseExe -Destination $targetExe

    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "OPlusConnect" -Value ('"' + $targetExe + '"')
    Start-Process -FilePath $targetExe -WorkingDirectory $targetDir
    Write-Output "Deployed and launched: $targetExe"
}
