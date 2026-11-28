# SecureOps AI - local dev startup
# Brings up infra, waits for Neo4j, seeds the graph, and launches backend + frontend.
# Prereq: Docker Desktop must be running first.
#
# Usage (from anywhere):
#   powershell -ExecutionPolicy Bypass -File C:\Users\iliri\Downloads\secureOps_AI_Platform\scripts\start-dev.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "backend\.venv\Scripts\python.exe"

Write-Host "==> Starting infra (Neo4j, Postgres/Timescale, Redis)..." -ForegroundColor Cyan
docker compose -f (Join-Path $root "infra\docker-compose.yml") up -d

Write-Host "==> Waiting for Neo4j to become healthy..." -ForegroundColor Cyan
$healthy = $false
for ($i = 0; $i -lt 40; $i++) {
    $status = docker inspect --format "{{.State.Health.Status}}" secureops-neo4j 2>$null
    if ($status -eq "healthy") { $healthy = $true; break }
    Start-Sleep -Seconds 3
}
if (-not $healthy) {
    Write-Host "Neo4j did not become healthy in time. Check 'docker ps'." -ForegroundColor Red
    exit 1
}
Write-Host "    Neo4j is healthy." -ForegroundColor Green

Write-Host "==> Seeding the identity graph..." -ForegroundColor Cyan
Push-Location (Join-Path $root "backend")
& $py -m app.seed.seed_graph
Pop-Location

Write-Host "==> Launching backend (:8000) and frontend (:5173) in new windows..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; & '$py' -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\web'; npm run dev"

Write-Host ""
Write-Host "All set:" -ForegroundColor Green
Write-Host "  Dashboard : http://localhost:5173"
Write-Host "  API docs  : http://localhost:8000/docs"
Write-Host "  Neo4j     : http://localhost:7474  (neo4j / secureops123)"
