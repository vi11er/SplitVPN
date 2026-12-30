$ErrorActionPreference = 'Stop'
$ProjRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
$localSdk = Join-Path $env:LOCALAPPDATA "Microsoft\dotnet-sdk\dotnet.exe"
if (Test-Path $localSdk) { $dotnet = $localSdk }
if (-not $dotnet) { throw "dotnet SDK not found" }

Write-Host "Publishing self-contained win-x64 release..." -ForegroundColor Cyan
$outDir = Join-Path $ProjRoot "dist\SplitVPN-win-x64"
& $dotnet publish (Join-Path $ProjRoot "src\SplitVPN.App\SplitVPN.App.csproj") `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=false `
    -o $outDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

Write-Host "Done! Portable build saved to: $outDir" -ForegroundColor Green
