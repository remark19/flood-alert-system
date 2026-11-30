# Publishes the local HydroGuard server through Cloudflare Tunnel.
#
# Quick tunnel (default): no domain needed, URL changes on every restart.
#   powershell -ExecutionPolicy Bypass -File .\deploy\start-tunnel.ps1
#
# Named tunnel (after you add a domain to Cloudflare):
#   powershell -ExecutionPolicy Bypass -File .\deploy\start-tunnel.ps1 -Named -TunnelName hydroguard
param(
    [switch]$Named,
    [string]$TunnelName = "hydroguard",
    [string]$Port = "3000"
)

# winget installs to Program Files (x86); PATH may need a new terminal to refresh.
$cloudflared = (Get-Command cloudflared -ErrorAction SilentlyContinue).Source
if (-not $cloudflared) {
    $cloudflared = @(
        "C:\Program Files (x86)\cloudflared\cloudflared.exe",
        "C:\Program Files\cloudflared\cloudflared.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $cloudflared) {
    throw "cloudflared not found. Install it with: winget install --id Cloudflare.cloudflared"
}

if ($Named) {
    $config = Join-Path $PSScriptRoot "cloudflared\config.yml"
    if (-not (Test-Path $config)) {
        throw "Missing $config - copy config.example.yml and fill in your tunnel UUID and hostname."
    }
    Write-Host "Starting named Cloudflare tunnel '$TunnelName'..." -ForegroundColor Cyan
    & $cloudflared tunnel run --config $config $TunnelName
} else {
    Write-Host "Starting quick Cloudflare tunnel to http://localhost:$Port ..." -ForegroundColor Cyan
    Write-Host "Copy the https://*.trycloudflare.com URL printed below." -ForegroundColor Yellow
    & $cloudflared tunnel --url "http://localhost:$Port"
}
