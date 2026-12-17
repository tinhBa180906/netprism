param(
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 5173,
    [switch]$NoDemoPcap,
    [switch]$OpenBrowser
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RepoRoot "frontend"
$NodeModulesDir = Join-Path $FrontendDir "node_modules"
$DemoPcapPath = Join-Path $RepoRoot "data\sample_pcaps\demo_traffic.pcap"
$ModelsDir = Join-Path $RepoRoot "artifacts\models"

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] Python virtual environment not found at: $PythonExe" -ForegroundColor Red
    Write-Host "Create it first: python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt" -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path $NodeModulesDir)) {
    Write-Host "[ERROR] Frontend dependencies not installed ($NodeModulesDir missing)." -ForegroundColor Red
    Write-Host "Run: cd frontend; npm install" -ForegroundColor Yellow
    exit 1
}

if (-not $NoDemoPcap -and -not (Test-Path $DemoPcapPath)) {
    Write-Host "[INFO] Generating demo replay PCAP at data\sample_pcaps\demo_traffic.pcap..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        & $PythonExe -m scripts.generate_demo_pcap
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[WARN] Demo PCAP generation returned exit code $LASTEXITCODE; continuing." -ForegroundColor Yellow
        }
    }
    finally {
        Pop-Location
    }
}

$ExpectedModels = @("anonymity_model.joblib", "behavior_model.joblib", "anomaly_model.joblib")
$MissingModels = @()
foreach ($ModelFile in $ExpectedModels) {
    if (-not (Test-Path (Join-Path $ModelsDir $ModelFile))) {
        $MissingModels += $ModelFile
    }
}

if ($MissingModels.Count -gt 0) {
    Write-Host ""
    Write-Host "[WARN] Missing trained model bundle(s): $($MissingModels -join ', ')" -ForegroundColor Yellow
    Write-Host "       The Dashboard will launch in degraded mode ('Models Missing')." -ForegroundColor Yellow
    Write-Host "       To train real models on CIC-Darknet2020, run:" -ForegroundColor Yellow
    Write-Host "         .\scripts\run_pipeline.ps1" -ForegroundColor Gray
    Write-Host "       Or individually:" -ForegroundColor Yellow
    Write-Host "         .\.venv\Scripts\python.exe -m ai_core.scripts.preprocess" -ForegroundColor Gray
    Write-Host "         .\.venv\Scripts\python.exe -m ai_core.scripts.train_supervised" -ForegroundColor Gray
    Write-Host "         .\.venv\Scripts\python.exe -m ai_core.scripts.train_anomaly" -ForegroundColor Gray
    Write-Host ""
}

function Stop-ProcessTree {
    param([System.Diagnostics.Process]$Proc, [string]$Label)
    if ($null -eq $Proc) {
        return
    }
    try {
        if (-not $Proc.HasExited) {
            Write-Host "[INFO] Stopping $Label (PID $($Proc.Id))..." -ForegroundColor Cyan
            & taskkill /T /F /PID $Proc.Id 2>$null | Out-Null
            if (-not $Proc.HasExited) {
                Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
    catch {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
}

$BackendProc = $null
$FrontendProc = $null

try {
    Write-Host "[INFO] Starting FastAPI Backend on http://127.0.0.1:$BackendPort ..." -ForegroundColor Green
    $BackendProc = Start-Process `
        -FilePath $PythonExe `
        -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "$BackendPort" `
        -WorkingDirectory $RepoRoot `
        -PassThru `
        -NoNewWindow

    Write-Host "[INFO] Starting Vite Frontend on http://localhost:$FrontendPort ..." -ForegroundColor Green
    $FrontendProc = Start-Process `
        -FilePath "npm.cmd" `
        -ArgumentList "run", "dev", "--", "--port", "$FrontendPort" `
        -WorkingDirectory $FrontendDir `
        -PassThru `
        -NoNewWindow

    Write-Host ""
    Write-Host "=====================================================" -ForegroundColor Cyan
    Write-Host " NetPrism ETA Development Environment Running" -ForegroundColor Cyan
    Write-Host "=====================================================" -ForegroundColor Cyan
    Write-Host " Dashboard        : http://localhost:$FrontendPort" -ForegroundColor White
    Write-Host " Backend API Docs : http://127.0.0.1:$BackendPort/docs" -ForegroundColor White
    Write-Host " WebSocket Stream : ws://127.0.0.1:$BackendPort/ws/flows" -ForegroundColor White
    Write-Host " Press Ctrl+C to stop both services cleanly." -ForegroundColor Yellow
    Write-Host "=====================================================" -ForegroundColor Cyan
    Write-Host ""

    if ($OpenBrowser) {
        Start-Sleep -Seconds 2
        Start-Process "http://localhost:$FrontendPort"
    }

    while (-not $BackendProc.HasExited -and -not $FrontendProc.HasExited) {
        Start-Sleep -Milliseconds 500
    }

    if ($BackendProc.HasExited) {
        Write-Host "[WARN] Backend process exited unexpectedly (code $($BackendProc.ExitCode))." -ForegroundColor Yellow
    }
    if ($FrontendProc.HasExited) {
        Write-Host "[WARN] Frontend process exited unexpectedly (code $($FrontendProc.ExitCode))." -ForegroundColor Yellow
    }
}
finally {
    Stop-ProcessTree -Proc $FrontendProc -Label "Vite Frontend"
    Stop-ProcessTree -Proc $BackendProc -Label "FastAPI Backend"
    Write-Host "[INFO] All NetPrism dev services stopped." -ForegroundColor Green
}
