# NetPrism ETA — System Architecture

## 1. End-to-End Data Flow

```mermaid
flowchart LR
    subgraph Capture["Capture Layer (Background Thread)"]
        LIVE["Live Npcap (Scapy sniff)"]
        REPLAY["Replay Mode (.pcap / .pcapng / .csv)"]
        AGG["FlowAggregator (18 Canonical Features, us)"]
        LIVE --> AGG
        REPLAY --> AGG
    end

    subgraph Runtime["FastAPI Runtime (Asyncio Event Loop)"]
        BRIDGE["call_soon_threadsafe"]
        Q["asyncio.Queue (maxsize=500)"]
        WORKER["asyncio.to_thread Worker"]
        INF["MultiModelInferenceService (n_jobs=1)"]
        DB["SQLite (WAL Mode)"]
        WS["ConnectionManager (/ws/flows)"]
        REST["REST API (/api/v1/*)"]

        AGG --> BRIDGE --> Q --> WORKER --> INF
        INF --> DB
        INF --> WS
        DB --> REST
    end

    subgraph UI["React + TypeScript + Vite Dashboard"]
        HOOK["useFlowStream (300-row buffer, backoff)"]
        CLIENT["Typed REST Client"]
        VIEWS["Overview / Live Flows / Alerts / Controls"]
        WS --> HOOK --> VIEWS
        REST --> CLIENT --> VIEWS
    end
```

---

## 2. Monorepo Boundaries

| Directory | Responsibility | Dependency Rule |
| --- | --- | --- |
| `ai_core/` | Canonical feature schema (`feature_schema.json`, `loader.py`), preprocessing, supervised training (`anonymity`, `behavior`), unsupervised anomaly detection (`anomaly`). | **Standalone ML package.** Never imports `backend/` or `frontend/`. |
| `backend/` | Packet parsing, bidirectional flow aggregation, capture engine, 3-model inference service, SQLite persistence, FastAPI REST API, and WebSocket hub. | Imports `ai_core.schemas.loader`, `ai_core.training`, and `ai_core.anomaly`. |
| `frontend/` | React 19 + TypeScript + Vite 7 + Tailwind CSS v4 SecOps web dashboard. | Communicates with `backend/` exclusively via HTTP/JSON (`/api/v1/*`) and WebSocket (`/ws/flows`). |
| `scripts/` | Cross-cutting operational CLIs (`generate_demo_pcap.py`, `evaluate_pcap.py`, `benchmark_system.py`) and Windows PowerShell launchers (`start_dev.ps1`, `run_pipeline.ps1`). | Orchestrates `ai_core/`, `backend/`, and `frontend/` without breaking package boundaries. |
| `.agent/skills/` | Project governance rules (`architecture-rules.md`, `feature-contract.md`, `ml-standards.md`, `git-workflow.md`). | Documentation & AI-assisted engineering standards. |
| `data/` | Local datasets (`raw/`, `processed/`, `sample_pcaps/`). | Git-ignored except `.gitkeep`. |
| `artifacts/` | Trained `.joblib` model bundles (`models/`) and JSON/PNG evaluation reports (`reports/`). | Git-ignored except `.gitkeep`. |

---

## 3. Canonical 18-Feature Contract

Source of Truth: [`ai_core/schemas/feature_schema.json`](../ai_core/schemas/feature_schema.json) (`schema_version: "1.0.0"`, `time_unit: "us"`).

| Index | Canonical Name | Unit | CIC-Darknet2020 Column | Description |
| --- | --- | --- | --- | --- |
| 0 | `flow_duration` | `us` | `Flow Duration` | Total duration of the bidirectional flow in microseconds. |
| 1 | `total_fwd_packets` | `count` | `Total Fwd Packet` | Total number of packets in the forward direction. |
| 2 | `total_bwd_packets` | `count` | `Total Bwd packets` | Total number of packets in the backward direction. |
| 3 | `total_fwd_bytes` | `bytes` | `Total Length of Fwd Packet` | Total size of all packets in the forward direction in bytes. |
| 4 | `total_bwd_bytes` | `bytes` | `Total Length of Bwd Packet` | Total size of all packets in the backward direction in bytes. |
| 5 | `fwd_pkt_len_max` | `bytes` | `Fwd Packet Length Max` | Maximum packet length in the forward direction. |
| 6 | `fwd_pkt_len_mean` | `bytes` | `Fwd Packet Length Mean` | Mean packet length in the forward direction. |
| 7 | `bwd_pkt_len_max` | `bytes` | `Bwd Packet Length Max` | Maximum packet length in the backward direction. |
| 8 | `bwd_pkt_len_mean` | `bytes` | `Bwd Packet Length Mean` | Mean packet length in the backward direction. |
| 9 | `pkt_len_min` | `bytes` | `Packet Length Min` | Minimum packet length across the bidirectional flow. |
| 10 | `pkt_len_max` | `bytes` | `Packet Length Max` | Maximum packet length across the bidirectional flow. |
| 11 | `pkt_len_mean` | `bytes` | `Packet Length Mean` | Mean packet length across the bidirectional flow. |
| 12 | `pkt_len_std` | `bytes` | `Packet Length Std` | Standard deviation of packet lengths across the bidirectional flow. |
| 13 | `flow_bytes_per_sec` | `bytes/s` | `Flow Bytes/s` | Flow byte rate in bytes per second. |
| 14 | `flow_packets_per_sec` | `packets/s` | `Flow Packets/s` | Flow packet rate in packets per second. |
| 15 | `flow_iat_mean` | `us` | `Flow IAT Mean` | Mean inter-arrival time between packets in the flow in microseconds. |
| 16 | `flow_iat_std` | `us` | `Flow IAT Std` | Standard deviation of inter-arrival times between packets in the flow in microseconds. |
| 17 | `down_up_ratio` | `ratio` | `Down/Up Ratio` | Download to upload packet ratio (backward packets divided by forward packets). |

### Forbidden Leakage Columns
The following identifier/metadata columns are strictly stripped prior to model training and inference (`ai_core/schemas/loader.py`, `ai_core/preprocessing.py`, `ai_core/training.py`, `ai_core/anomaly.py`):
- `Flow ID`, `Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Timestamp`

---

## 4. Concurrency, Persistence & Serving Design

- **Thread-to-Asyncio Backpressure Bridge (`backend/app/core/runtime.py`):**
  - `CaptureEngine` runs in a dedicated daemon `threading.Thread` (`netprism-capture`) so Scapy packet parsing and `PcapReader` I/O never block FastAPI.
  - Emitted `FlowRecord` objects cross into the asyncio event loop via `loop.call_soon_threadsafe()` into a bounded `asyncio.Queue(maxsize=500)`. If full, overflow flows are dropped with `dropped_flows` telemetry instead of stalling capture or exhausting RAM.
  - The `_consumer_loop` task offloads 3-model inference and SQLite writes to a worker thread via `asyncio.to_thread()` before broadcasting JSON payloads to WebSocket clients.
- **SQLite WAL & Windows File-Handle Safety (`backend/app/core/database.py`):**
  - Configures `connect_args={"check_same_thread": False}` and enables `PRAGMA journal_mode=WAL` + `PRAGMA synchronous=NORMAL` on connect for concurrent read/write throughput.
  - Explicitly calls `engine.dispose()` in `NetPrismRuntime.shutdown()` so Windows releases `.db` locks cleanly.
- **Single-Flow Inference Optimization (`backend/app/inference/predictor.py`):**
  - Offline training uses `n_jobs=-1` for speed, while `MultiModelInferenceService.load_models()` sets `n_jobs=1` on loaded scikit-learn estimators (`RandomForestClassifier`, `IsolationForest`). This eliminates per-flow `joblib` thread-pool wake overhead on 1-row DataFrames (reducing local synthetic `p50` latency from `84.69 ms` to `16.92 ms`).

---

## 5. REST API & WebSocket Contract

All REST endpoints are mounted under `/api/v1` (`backend/app/api/routes.py`, `backend/app/models/schemas.py`):

| Method | Path | Request / Query Parameters | Responses & Status Codes |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | — | `200`: `HealthResponse` (`status`, `database_ok`, `models`, `capture`, `websocket_clients`) |
| `GET` | `/api/v1/stats` | — | `200`: `DashboardStatsResponse` (`total_flows`, `total_bytes`, `avg_inference_latency_ms`, `alert_counts`, distributions) |
| `GET` | `/api/v1/flows` | `limit` (1..500, default 50), `offset` (>=0), `alert_level`, `anonymity_label`, `behavior_label`, `protocol`, `search` | `200`: `PaginatedFlowsResponse` (newest first) |
| `GET` | `/api/v1/alerts` | `limit` (1..500, default 50), `offset` (>=0), `level` (`suspicious` \| `high`) | `200`: `PaginatedFlowsResponse` (`suspicious`/`high` only) |
| `DELETE` | `/api/v1/flows` | — | `200`: `ClearFlowsResponse` (`deleted_count`) |
| `GET` | `/api/v1/capture/status` | — | `200`: `CaptureStatusResponse` |
| `POST` | `/api/v1/capture/start` | `CaptureStartRequest` (`mode`, `source_path`, `interface`, `active_timeout_seconds`, `idle_timeout_seconds`, `replay_delay_seconds`, `replay_loop`) | `200`: started; `400`: invalid/missing file; `409`: already running; `503`: models not ready |
| `POST` | `/api/v1/capture/stop` | — | `200`: `CaptureStatusResponse` (idempotent when stopped) |
| `POST` | `/api/v1/models/reload` | — | `200`: `ModelReloadResponse`; `400`: schema mismatch; `409`: capture running |
| `WS` | `/ws/flows` | Client sends `"ping"` -> receives `{"type": "pong"}` | Server pushes `{"type": "status", "data": ...}` on connect/state change and `{"type": "flow_prediction", "data": ...}` per flow |

---

## 6. Windows Troubleshooting

- **Live Mode & Npcap:** Live packet capture requires [Npcap](https://npcap.com/) installed with **"Install Npcap in WinPcap API-compatible Mode"** checked, and running the terminal as **Administrator**. If Npcap is absent, `CaptureEngine` logs an actionable error and **Replay Mode** (`.pcap`/`.csv`) continues working normally without Admin rights.
- **Orphaned Ports (`8000` / `5173`):** Use `.\scripts\start_dev.ps1` and stop with `Ctrl+C` so its `finally` block terminates both Uvicorn and Vite process trees via `taskkill /T /F`. If a previous terminal crashed, check `netstat -ano | findstr :8000` and `taskkill /PID <pid> /F`.
- **SQLite File Locking:** If a database file cannot be deleted while idle, ensure no background `uvicorn` process is still holding `backend/netpulse_eta.db`.
- **`Darknet.csv` Column/Label Variants:** Different Kaggle mirrors of `CIC-Darknet2020` vary in header whitespace/casing (`Flow Duration` vs ` flow duration `) or label column names (`Label`/`Label.1` vs `Traffic_Type`/`Application_Type`). `ai_core/scripts/preprocess.py` resolves common variants automatically and supports `--anonymity-col` / `--behavior-col` overrides.
