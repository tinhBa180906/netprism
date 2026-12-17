param(
    [string]$InputCsv = "data\raw\Darknet.csv",
    [int]$NEstimators = 200,
    [switch]$SkipBenchmark
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if ([System.IO.Path]::IsPathRooted($InputCsv)) {
    $ResolvedCsv = $InputCsv
}
else {
    $ResolvedCsv = Join-Path $RepoRoot $InputCsv
}

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] Python virtual environment not found at: $PythonExe" -ForegroundColor Red
    Write-Host "Create it first: python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt" -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path $ResolvedCsv)) {
    Write-Host "[ERROR] Input dataset not found at: $ResolvedCsv" -ForegroundColor Red
    Write-Host "Download CIC-Darknet2020 (Darknet.csv) and place it at data\raw\Darknet.csv," -ForegroundColor Yellow
    Write-Host "or specify a custom path via: .\scripts\run_pipeline.ps1 -InputCsv <path>" -ForegroundColor Yellow
    exit 1
}

Push-Location $RepoRoot
try {
    Write-Host "[1/4] Preprocessing CIC-Darknet2020 dataset..." -ForegroundColor Cyan
    & $PythonExe -m ai_core.scripts.preprocess --input $ResolvedCsv
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Preprocessing failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }

    Write-Host "[2/4] Training supervised models (Anonymity & Behavior, n_estimators=$NEstimators)..." -ForegroundColor Cyan
    & $PythonExe -m ai_core.scripts.train_supervised --n-estimators $NEstimators
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Supervised training failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }

    Write-Host "[3/4] Training unsupervised anomaly detector (IsolationForest, n_estimators=$NEstimators)..." -ForegroundColor Cyan
    & $PythonExe -m ai_core.scripts.train_anomaly --n-estimators $NEstimators
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Anomaly training failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }

    if (-not $SkipBenchmark) {
        Write-Host "[4/4] Running full system benchmark against trained models..." -ForegroundColor Cyan
        & $PythonExe -m scripts.benchmark_system
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[ERROR] System benchmark failed (exit code $LASTEXITCODE)." -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }
    else {
        Write-Host "[4/4] Skipping system benchmark (-SkipBenchmark set)." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "=== Pipeline Complete: Generated Artifacts ===" -ForegroundColor Green
    $ModelsDir = Join-Path $RepoRoot "artifacts\models"
    $ReportsDir = Join-Path $RepoRoot "artifacts\reports"

    Write-Host "Models ($ModelsDir):" -ForegroundColor Cyan
    Get-ChildItem -Path $ModelsDir -File | Where-Object { $_.Name -ne ".gitkeep" } | ForEach-Object {
        Write-Host "  - $($_.Name) ($([Math]::Round($_.Length / 1KB, 1)) KB)"
    }

    Write-Host "Reports ($ReportsDir):" -ForegroundColor Cyan
    Get-ChildItem -Path $ReportsDir -File | Where-Object { $_.Name -ne ".gitkeep" } | ForEach-Object {
        Write-Host "  - $($_.Name) ($([Math]::Round($_.Length / 1KB, 1)) KB)"
    }
}
finally {
    Pop-Location
}
