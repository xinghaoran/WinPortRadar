$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sln = Join-Path $root 'WinPortRadar.sln'
$csproj = Join-Path $root 'src\WinPortRadar\WinPortRadar.csproj'
$testProj = Join-Path $root 'tests\WinPortRadar.Tests\WinPortRadar.Tests.csproj'
$dist = Join-Path $root 'dist'

Write-Host '=== [1/3] Running automated tests ===' -ForegroundColor Cyan
dotnet test $testProj -c Release
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed with exit code $LASTEXITCODE"
}

Write-Host '=== [2/3] Publishing single-file self-contained WinPortRadar.exe (win-x64) ===' -ForegroundColor Cyan
if (Test-Path $dist) {
    Remove-Item -Recurse -Force $dist
}
New-Item -ItemType Directory -Path $dist | Out-Null

dotnet publish $csproj `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:EnableCompressionInSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=none `
    -p:DebugSymbols=false `
    -o $dist

if ($LASTEXITCODE -ne 0) {
    throw "Publish failed with exit code $LASTEXITCODE"
}

Write-Host '=== [3/3] Copying deployment scripts ===' -ForegroundColor Cyan
Copy-Item (Join-Path $PSScriptRoot 'install-service.bat') $dist -Force
Copy-Item (Join-Path $PSScriptRoot 'uninstall-service.bat') $dist -Force
Copy-Item (Join-Path $root 'README.md') $dist -Force

$exe = Join-Path $dist 'WinPortRadar.exe'
if (-not (Test-Path $exe)) {
    throw "Expected artifact not found: $exe"
}
$sizeMb = [Math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host ""
Write-Host "Publish complete! Artifact: $exe ($sizeMb MB)" -ForegroundColor Green
Write-Host "Copy the entire 'dist' folder to your Windows Server and run install-service.bat as Administrator." -ForegroundColor Green
