# Architecture Rules — NetPulse ETA

## 1. Monorepo Boundaries
- `ai_core/`: Offline ML pipeline ONLY (data ingestion, preprocessing, training, evaluation, schema). Must NEVER import from `backend/` or `frontend/`.
- `backend/`: FastAPI REST/WebSocket server, SQLite persistence, packet sniffer/replayer, and model inference. Must load feature definitions from `ai_core/schemas/feature_schema.json` and model binaries from `MODEL_ARTIFACT_DIR` (`artifacts/models/`).
- `frontend/`: React + TypeScript + Vite dashboard. Communicates with `backend/` exclusively over HTTP/JSON and WebSocket. Must NEVER access SQLite or model files directly.
- `data/` and `artifacts/`: Local runtime/training storage only; never referenced as importable Python packages.

## 2. Stack Constraints
- **Backend:** Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLite (via SQLAlchemy or `aiosqlite`), Scapy/PyShark or Npcap bindings.
- **ML Core:** `scikit-learn`, `xgboost` / `lightgbm` (optional), `pandas`, `numpy`, `joblib`.
- **Frontend:** React, TypeScript, Vite (scaffolded in Phase 4).

## 3. Windows & Npcap Compatibility
- All file paths must use `pathlib.Path` (never hardcode POSIX `/` assumptions or Unix-only symlinks).
- All file reads/writes must specify `encoding="utf-8"`.
- Live packet capture on Windows requires **Npcap** (installed in WinPcap API-compatible mode). Wrap Npcap/Scapy imports with graceful error handling so the backend still boots in Replay Mode if Npcap is absent.

## 4. Mandatory Replay Mode
- Every capture, flow-extraction, and inference pipeline MUST support `CAPTURE_MODE=replay` (deterministic `.pcap` or `.csv` playback) alongside `CAPTURE_MODE=live`.
- Automated tests and CI must NEVER depend on live network interfaces or administrator privileges.

## 5. Configuration & Secrets
- Zero hardcoded secrets, API keys, or machine-specific absolute paths in source code.
- Load all runtime settings from environment variables (`.env` locally, `.env.example` as the documented template).
