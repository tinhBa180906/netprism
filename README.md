# NetPrism ETA — Encrypted Traffic Analysis Platform

**NetPrism ETA** is an end-to-end encrypted network traffic analysis and research platform built as a Windows-friendly Python + TypeScript monorepo. It extracts **18 canonical microsecond-aligned bidirectional flow features** from network traffic (via **Replay Mode** `.pcap`/`.csv` or **Live Npcap** capture), runs **3 specialized AI models** in real time, persists predictions to SQLite (WAL mode), and streams live telemetry over WebSockets to a dark-mode SecOps React dashboard—**without decrypting payloads**.

> **What NetPrism Does / Does Not Do:** NetPrism classifies encrypted traffic patterns (tunnel type, application behavior, and statistical anomalies) purely from flow metadata. It does **not** perform TLS interception, payload decryption, or active network blocking.

---

## Key Capabilities

- **3-Model AI Inference Engine (`ai_core/` & `backend/app/inference/`):**
  1. **Anonymity / Tunnel Detector:** Classifies `normal` vs. `vpn` vs. `tor` (Random Forest / XGBoost selected on Validation Macro-F1).
  2. **Application Behavior Classifier:** Classifies 8 encrypted behaviors (`audio_streaming`, `video_streaming`, `browsing`, `chat`, `email`, `file_transfer`, `p2p`, `voip`).
  3. **Unsupervised Anomaly Detector:** `RobustScaler` + `IsolationForest` calibrated on validation normal traffic (`p95` warning / `p99` alert) with monotonic `[0, 1]` risk scoring.
- **Windows-First Capture & Deterministic Replay (`backend/app/sniffer/`):**
  - **Replay Mode:** Streams `.pcap`/`.pcapng` (via `PcapReader`) or processed 18-feature `.csv` files with zero Npcap or Administrator requirements.
  - **Live Mode:** Real-time packet capture via Scapy + Npcap with graceful error reporting if Npcap is unavailable.
- **Full-Stack SecOps Dashboard (`frontend/`):**
  - Real-time KPI cards, Recharts throughput/anonymity/behavior visualizations, pauseable Live Flow Stream table, 18-feature Forensic Detail Drawer, SQLite Alerts & History explorer, and Capture/Model Control Panel.

---

## System Overview

```mermaid
flowchart LR
    SRC["Live Npcap / PCAP & CSV Replay"] --> AGG["FlowAggregator (18 Features, us)"]
    AGG --> Q["Bounded asyncio.Queue (500)"]
    Q --> INF["3-Model Inference (RF / XGB / IForest)"]
    INF --> DB["SQLite (WAL)"]
    INF --> WS["WebSocket (/ws/flows)"]
    DB --> API["FastAPI REST (/api/v1/*)"]
    WS --> UI["React + Vite SecOps Dashboard"]
    API --> UI
```

Deep dive: [System Architecture](docs/architecture.md) · [Methodology & Research Notes](docs/methodology_and_research.md)

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **AI / ML Core** | Python 3.13, `pandas`, `numpy`, `scikit-learn`, `xgboost`, `joblib`, `matplotlib`, `seaborn` |
| **Packet & Flow Engine** | `scapy` (`PcapReader`, `sniff`), custom CICFlowMeter-aligned `FlowAggregator` |
| **Backend API & DB** | FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0, SQLite (WAL), WebSockets |
| **Frontend Dashboard** | React 19, TypeScript (strict), Vite 7, Tailwind CSS v4, Recharts, `lucide-react` |
| **Testing & Quality** | `pytest`, `pytest-cov`, `ruff`, `vitest`, `eslint` |

---

## Quick Start (Windows PowerShell)

### 1. Prerequisites
- **Python 3.10+** (verified on Python `3.13.15`)
- **Node.js 20+ & `npm`** (verified on Node `v24.21.0`, `npm 11.19.0`)
- *(Optional, Live Capture only)* **Npcap** installed with *WinPcap API-compatible Mode* enabled

### 2. Installation
```powershell
# Python virtual environment & dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# Frontend dependencies (npm only)
cd frontend
npm install
cd ..
```

### 3. Prepare Models & Demo Traffic

- **Option A — Train Real Models on `CIC-Darknet2020` (Recommended):**
  Download `Darknet.csv` from `CIC-Darknet2020`, place it at `data\raw\Darknet.csv`, and run:
  ```powershell
  .\scripts\run_pipeline.ps1
  ```
- **Option B — Generate Demo Replay PCAP (Quick Smoke Test):**
  ```powershell
  .\.venv\Scripts\python.exe -m scripts.generate_demo_pcap
  ```
  *(Note: If real `.joblib` models are not trained yet, the Dashboard still launches cleanly and displays a `Models Missing` indicator with training instructions.)*

### 4. Launch Backend + Frontend (One Command)
```powershell
.\scripts\start_dev.ps1
```
- **Web Dashboard:** `http://localhost:5173`
- **FastAPI OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **WebSocket Stream:** `ws://127.0.0.1:8000/ws/flows`
- Press `Ctrl+C` to terminate both backend and frontend cleanly.

---

## Verification & Benchmarking Commands

| Task | Command |
| --- | --- |
| **Python Unit & Integration Tests** | `.\.venv\Scripts\python.exe -m pytest --cov=ai_core --cov=backend/app` |
| **Python Lint (`ruff`)** | `.\.venv\Scripts\python.exe -m ruff check ai_core backend scripts` |
| **Frontend Unit Tests (`vitest`)** | `cd frontend; npm run test` |
| **Frontend Lint (`eslint`)** | `cd frontend; npm run lint` |
| **Frontend Production Build** | `cd frontend; npm run build` |
| **Generate Demo PCAP** | `.\.venv\Scripts\python.exe -m scripts.generate_demo_pcap` |
| **Evaluate PCAP & Feature Drift** | `.\.venv\Scripts\python.exe -m scripts.evaluate_pcap --pcap data\sample_pcaps\demo_traffic.pcap` |
| **System Benchmark (Synthetic)** | `.\.venv\Scripts\python.exe -m scripts.benchmark_system --use-synthetic-models` |
| **System Benchmark (Real Models)** | `.\.venv\Scripts\python.exe -m scripts.benchmark_system` |

---

## Verified Quality & Benchmark Summary

| Check / Benchmark | Verified Status | Scope |
| --- | --- | --- |
| **Python Test Suite** | `37 passed` (`92%` coverage, 0 failures) | Schema, preprocessing, 3 models, sniffer, API, WS, E2E tools |
| **Python Lint** | `0 errors` (`ruff check ai_core backend scripts`) | Full Python codebase |
| **Frontend Test / Lint / Build** | `14 passed` (`vitest`), `0` ESLint errors, `0` Vite chunk warnings | `vendor-charts` `434.66 kB`, `vendor-react` `221.96 kB`, `index` `65.48 kB` |
| **Aggregator Throughput** | `11,205.6 pkt/s` (`5,000` pkts -> `1,250` flows in `0.446s`) | Local synthetic benchmark |
| **Single-Flow Inference SLA** | `p50=16.92 ms` / `p95=22.76 ms` / `p99=26.06 ms` (`< 50ms` PASS) | Synthetic baseline (`n_estimators=15`); real `Darknet.csv` benchmark pending user dataset |
| **Batch Inference & E2E Burst** | `5,410.3 flows/s` (`n=100`); `WS=5`, `DB=5`, `Dropped=0` | Synthetic baseline (`472.4 ms` E2E burst) |

---

## Repository Structure

```text
netprism/
├── .agent/skills/          # Engineering & ML governance rules
├── ai_core/                # Feature schema, preprocessing, supervised & anomaly pipelines
├── backend/                # FastAPI, SQLite WAL, FlowAggregator, CaptureEngine, Inference
├── frontend/               # React 19 + TypeScript + Vite 7 SecOps Dashboard
├── scripts/                # Windows launchers (.ps1) & PCAP/benchmark CLIs (.py)
├── docs/                   # Architecture & research methodology docs
│   ├── architecture.md
│   └── methodology_and_research.md
├── data/                   # Local datasets & sample PCAPs (git-ignored)
├── artifacts/              # Trained models & reports (git-ignored)
├── .env.example            # Safe default runtime configuration
├── pyproject.toml          # pytest & ruff configuration
├── requirements.txt        # Runtime Python dependencies
├── requirements-dev.txt    # Dev/test Python dependencies
└── README.md
```

---

## Ethical & Legal Notice

> **Local Lab & Research Use Only:** NetPrism ETA is designed strictly for authorized local lab experiments, offline dataset evaluation (`CIC-Darknet2020`), and user-owned network interface monitoring. Do not run live packet capture on networks without explicit authorization.

---

## Future Roadmap

- **Supervised Malicious Classifier (`CICIDS2017`):** Add a supervised intrusion model aligned to the existing 18-feature contract alongside `IsolationForest`.
- **TLS Metadata Enrichment:** Extract JA3 / JA3S TLS handshake fingerprints and SNI metadata (without decrypting payloads) to improve modern TLS 1.3 classification.
- **Fresh Protocol Captures:** Collect and evaluate modern HTTP/3 (QUIC) and WireGuard datasets to mitigate 2016-era protocol drift.
