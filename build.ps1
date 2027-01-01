$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "src\main.cpp"
$out = Join-Path $PSScriptRoot "..\bin\win_x64\plugins\ETS2-Optimizer.dll"

Write-Host "Building $out ..."
zig c++ -shared -O3 -std=c++20 -target x86_64-windows-gnu -static-libgcc -static-libstdc++ -Wall -Wextra -o $out $src -lkernel32 -lbcrypt
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}
Write-Host "Build succeeded: $out"
