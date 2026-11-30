# Opens two windows: the HydroGuard server and the Cloudflare quick tunnel.
$root = Split-Path -Parent $PSScriptRoot
$serverScript = Join-Path $root "deploy\start-production.ps1"
$tunnelScript = Join-Path $root "deploy\start-tunnel.ps1"

Start-Process powershell -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$serverScript`""
Start-Process powershell -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$tunnelScript`""

Write-Host "Two windows opened: HydroGuard server + Cloudflare tunnel." -ForegroundColor Green
Write-Host "Keep both open. The Arduino bridge is separate: npm run bridge" -ForegroundColor Yellow
