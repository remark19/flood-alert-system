# Runs HydroGuard with production security settings.
# Usage: powershell -ExecutionPolicy Bypass -File .\deploy\start-production.ps1
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# dotenv does not override variables already set in the process environment.
$env:NODE_ENV = "production"
$env:COOKIE_SECURE = "true"
if (-not $env:PORT) { $env:PORT = "3000" }

Write-Host "Starting HydroGuard on port $($env:PORT) (production mode)" -ForegroundColor Cyan
node server.js
