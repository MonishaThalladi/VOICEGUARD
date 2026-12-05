<#
.SYNOPSIS
  Windows PowerShell management script for VOICEGUARD (run, test, benchmark, demo, clean).
.EXAMPLE
  .\scripts\manage.ps1 -Task run
  .\scripts\manage.ps1 -Task test
  .\scripts\manage.ps1 -Task benchmark
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("run", "test", "benchmark", "demo", "clean")]
    [string]$Task,
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

function Ensure-Environment {
    if (-not (Test-Path $VenvPython)) {
        Write-Host "[VOICEGUARD] Creating Python 3.12 virtual environment..."
        py -3.12 -m venv .venv
        & $VenvPython -m pip install --upgrade pip
        & $VenvPython -m pip install -r requirements.txt
    }
}

switch ($Task) {
    "run" {
        Ensure-Environment
        Write-Host "[VOICEGUARD] Initializing SQLite WAL database & idempotent demo data..."
        & $VenvPython -m src.backend.database.init_db
        Write-Host "============================================================" -ForegroundColor Cyan
        Write-Host "  VOICEGUARD running at: http://$($BindHost):$($Port)" -ForegroundColor Green
        Write-Host "  Swagger API Docs:      http://$($BindHost):$($Port)/docs" -ForegroundColor Green
        Write-Host "============================================================" -ForegroundColor Cyan
        & $VenvPython -m uvicorn src.backend.main:app --host $BindHost --port $Port
    }
    "test" {
        Ensure-Environment
        & $VenvPython -m pytest -v
    }
    "benchmark" {
        Ensure-Environment
        & $VenvPython scripts/benchmark.py
    }
    "demo" {
        Ensure-Environment
        & $VenvPython scripts/generate_data.py
        & $VenvPython -m src.backend.database.init_db
    }
    "clean" {
        Remove-Item -Force -ErrorAction SilentlyContinue "data\voiceguard.db*"
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue ".pytest_cache", ".hypothesis"
        Get-ChildItem -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "[VOICEGUARD] Cleaned runtime DB and caches."
    }
}
