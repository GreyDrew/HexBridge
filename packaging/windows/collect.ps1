# Gathers a portable HexBridge folder from a Release build. Not an installer.
# Usage: .\packaging\windows\collect.ps1 -QtBin C:\Qt\6.x.x\msvc2022_64\bin
param(
    [Parameter(Mandatory)] [string] $QtBin,
    [string] $Build = "build",
    [string] $Out = "dist\HexBridge"
)
$ErrorActionPreference = "Stop"
$bin = Join-Path $Build "ui_layer\Release"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item (Join-Path $bin "HexBridge.exe"), (Join-Path $bin "hxb-cli.exe"), "LICENSE" $Out
& (Join-Path $QtBin "windeployqt.exe") --release (Join-Path $Out "HexBridge.exe")
if ($LASTEXITCODE -ne 0) { throw "windeployqt failed" }
Write-Host "Portable folder: $Out"
