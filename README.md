# NetPulse ETA (Encrypted Traffic Analysis Platform)

**NetPulse ETA** is an end-to-end encrypted network traffic analysis and research platform built as a Windows-friendly Python/TypeScript monorepo. It extracts canonical bidirectional flow statistics from network traffic (via Live Npcap capture or deterministic PCAP/CSV Replay Mode) and runs multi-model AI inference to classify application behavior, detect anonymity tunnels, and flag anomalous or malicious activity without decrypting payloads.

---

## Core Capabilities

1. **Multi-Model AI Classification**
   - **Tunnel / Anonymity Detection:** Normal vs. VPN vs. Tor.
   - **Application Behavior Classification:** Streaming, VoIP, Browsing, Chat, File-Transfer, etc.
   - **Malicious / Anomaly Detection:** Identification of suspicious or anomalous encrypted flow patterns.
2. **Real-Time & Deterministic Flow Extraction (Windows)**
   - **Live Mode:** Packet capture via Npcap on Windows network interfaces.
   - **Replay Mode:** Deterministic playback of `.pcap` / `.csv` files for reproducible testing, demos, and CI without requiring admin privileges or Npcap.
3. **Full-Stack Monitoring & Dashboard**
   - **Backend:** FastAPI REST API + WebSocket streaming + SQLite persistence.
   - **Frontend:** React + TypeScript + Vite interactive dashboard (planned in Phase 4).

---

## Architecture Layers

- **`ai_core/`** — Offline ML pipeline, canonical feature schema (`ai_core/schemas/feature_schema.json`), preprocessing, training, evaluation, and model export.
- **`backend/`** — FastAPI application (`backend/app/`), real-time packet sniffer/replayer (`sniffer/`), model serving (`inference/`), SQLite models (`models/`), and WebSocket/REST endpoints (`api/`).
- **`frontend/`** — Web dashboard (React + TypeScript + Vite; placeholder until Phase 4).
- **`data/`** — Local datasets (`raw/`, `processed/`, `sample_pcaps/`), git-ignored except `.gitkeep`.
- **`artifacts/`** — Trained model binaries (`models/`) and evaluation reports (`reports/`), git-ignored except `.gitkeep`.
- **`docs/`** — Architecture notes, benchmarks, and usage guides.
- **`.agent/skills/`** — Modular project rules and engineering standards for AI-assisted development.

---

## Repository Structure

```text
netprism/
├── .agent/skills/          # Project engineering & ML governance rules
├── ai_core/                # Feature schema, ML training/eval scripts & tests
│   ├── schemas/            # Single Source of Truth (feature_schema.json)
│   ├── scripts/
│   └── tests/
├── backend/                # FastAPI + WebSocket + SQLite + Sniffer/Inference
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── inference/
│   │   ├── models/
│   │   └── sniffer/
│   └── tests/
├── frontend/               # React + TypeScript + Vite dashboard (Phase 4)
├── data/                   # Local datasets & sample PCAPs (git-ignored)
│   ├── raw/
│   ├── processed/
│   └── sample_pcaps/
├── artifacts/              # Trained models & reports (git-ignored)
│   ├── models/
│   └── reports/
├── docs/                   # Project documentation
├── .env.example            # Safe default environment configuration
├── .gitignore
└── README.md
```

---

## Ethical & Legal Scope

> **Local Lab & Research Use Only:** NetPulse ETA is designed strictly for authorized local lab experiments, offline dataset evaluation (e.g., CIC-Darknet2020, CICIDS2017), and user-owned network interface monitoring. Do not deploy or run live packet capture on networks without explicit authorization.

---

## Planned Roadmap

- **Phase 1 — Foundation & Environment:** Monorepo skeleton, canonical 18-feature contract, Python virtual environment, and testing harness.
- **Phase 2 — AI Core & Multi-Model Pipeline:** Dataset ingestion, leakage-free preprocessing, stratified training/evaluation, and serialized model artifacts.
- **Phase 3 — Backend & Flow Engine:** Bidirectional flow aggregator (microsecond-aligned), Replay & Live Npcap capture modes, FastAPI + WebSocket + SQLite backend.
- **Phase 4 — Frontend Dashboard:** React + TypeScript + Vite real-time traffic visualization, model telemetry, and replay controls.
- **Phase 5 — Integration & Hardening:** End-to-end verification, performance profiling, and documentation.
