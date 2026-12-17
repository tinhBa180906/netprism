# NetPrism ETA — Methodology & Research Notes

## 1. Problem Statement

Modern network traffic is predominantly encrypted end-to-end (TLS 1.3, QUIC, VPN tunnels, Tor circuits, AES-256). Traditional Deep Packet Inspection (DPI) cannot read encrypted payloads without intrusive TLS interception. **Encrypted Traffic Analysis (ETA)** addresses this by classifying traffic strictly from **bidirectional flow metadata**—packet lengths, directionality ratios, byte/packet rates, and microsecond inter-arrival times (IAT)—without decrypting application payloads.

---

## 2. Dataset & Multi-Model Rationale

NetPrism separates inference into **three specialized models** sharing the exact 18 canonical features defined in [`ai_core/schemas/feature_schema.json`](../ai_core/schemas/feature_schema.json):

1. **Model 1 — Anonymity / Tunnel Detector (`anonymity_model.joblib`):**
   - Supervised multi-class classification (`normal`, `vpn`, `tor`) trained on `CIC-Darknet2020`.
   - Compares `RandomForestClassifier(class_weight="balanced")` vs. `XGBClassifier` (with `compute_sample_weight("balanced", ...)`), selecting the winner strictly on validation Macro-F1.
2. **Model 2 — Application Behavior Classifier (`behavior_model.joblib`):**
   - Supervised 8-class classification (`audio_streaming`, `browsing`, `chat`, `email`, `file_transfer`, `p2p`, `video_streaming`, `voip`) trained on `CIC-Darknet2020`.
   - Uses the same balanced candidate selection pipeline to protect minority classes (e.g., `email`, `chat`).
3. **Model 3 — Unsupervised Anomaly & Malicious Traffic Detector (`anomaly_model.joblib`):**
   - `CIC-Darknet2020` provides rich anonymity and application labels but does **not** include labeled attack/intrusion flows.
   - To detect out-of-distribution attacks (e.g., DDoS floods, PortScans, abnormal encrypted bursts) without requiring a separate labeled attack dataset in v1, NetPrism trains a `Pipeline([("scaler", RobustScaler()), ("detector", IsolationForest(contamination="auto"))])` strictly on `anonymity_label == "normal"` training flows.
   - Because all 18 features follow CICFlowMeter / `CICIDS2017` semantics, a future supervised malicious classifier trained on `CICIDS2017` can be integrated using the identical feature contract.

---

## 3. Data Hygiene & Anti-Leakage Controls

Implemented in [`ai_core/preprocessing.py`](../ai_core/preprocessing.py), [`ai_core/training.py`](../ai_core/training.py), and [`ai_core/anomaly.py`](../ai_core/anomaly.py):

- **Header Normalization & Schema Projection:** Strips/collapses whitespace and lowercases raw CSV headers before mapping to canonical feature indices `0..17`. Explicitly asserts zero forbidden leakage columns (`Flow ID`, `Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Timestamp`) survive projection.
- **Label Normalization:** Unifies real `CIC-Darknet2020` quirks (`Non-Tor`, `NonVPN`, `Non-VPN`, `Normal` -> `normal`; `AUDIO-STREAMING`, `Audio-Streaming`, `File-transfer`, `Video-streaming` -> lowercase `snake_case`). Drops unrecognized labels and logs exact drop counts in `preprocess_summary.json`.
- **Numeric & Physical Cleaning:** Converts all 18 features to `float64`, maps `±Inf` to `NaN`, drops missing rows, and removes physically invalid negative durations/counts/lengths/rates.
- **Pre-Split Deduplication:** Drops exact duplicate rows across the 18 features + 2 labels *before* splitting so identical flows cannot leak between train, validation, and test splits.
- **Composite Stratification (`70% / 15% / 15%`):** Stratifies deterministically (`random_state=42`) on `anonymity_label + "__" + behavior_label` with graceful fallback to `behavior_label` / `anonymity_label` if rare strata have `< 3` samples.
- **Validation-Only Selection & Calibration:**
  - Supervised winner selection uses **Validation `f1_macro`** exclusively (`test.csv` is evaluated once, unbiased).
  - Anomaly thresholds (`threshold_warning` at `p95`, `threshold_alert` at `p99`) are calibrated strictly on `val.csv` rows where `anonymity_label == "normal"`, using `anomaly_score = -decision_function(X)` (higher = more anomalous).
  - `compute_risk_score()` applies a clipped logistic sigmoid (`z` clipped to `[-50, 50]`) anchored so `threshold_warning` maps near `~0.65`, `threshold_alert` maps near `~0.85`, and extreme outliers remain strictly bounded in `[0.0, 1.0]`.

---

## 4. Quantitative System Benchmark (Synthetic Baseline)

Measured locally on Windows (Python `3.13.15`) using `python -m scripts.benchmark_system --use-synthetic-models` (`n_estimators=15` lightweight synthetic bundles — **not** real 200-tree `CIC-Darknet2020` models):

| Benchmark | Metric | Measured Result (Synthetic Baseline) | Notes |
| --- | --- | --- | --- |
| **FlowAggregator Throughput** | Packet Ingestion Rate | `11,205.6 pkt/s` | `5,000` packets -> `1,250` flows in `0.446s` (with `max_active_flows=200` eviction active, 100% finite features) |
| **Single-Flow Inference (Before Optimization)** | `p50` Latency | `84.69 ms` | Before `n_jobs=1` serving fix (`joblib` pool dispatch overhead per 1-row DataFrame) |
| **Single-Flow Inference (After `n_jobs=1` Fix)** | `p50` / `p95` / `p99` | `16.92 ms` / `22.76 ms` / `26.06 ms` | **PASS** vs. `< 50 ms` real-time SLA (`~5x` speedup) |
| **Batch Inference Throughput** | Batch (`n=100` flows) | `5,410.3 flows/s` | Combined 3-model batch prediction |
| **E2E Backend Burst** | WS / SQLite / Drops | `WS=5`, `DB=5`, `Dropped=0` | `472.4 ms` total across FastAPI + Replay PCAP + SQLite WAL + `/ws/flows` |

---

## 5. Real-Data Evaluation & Feature-Drift Workflow

Once `data/raw/Darknet.csv` is placed locally, run the end-to-end pipeline and real-world PCAP diagnostics:

```powershell
# 1. Preprocess, train all 3 models (200 trees), and run real-model system benchmark
.\scripts\run_pipeline.ps1

# 2. Evaluate a real or demo PCAP and compare extracted features against train_feature_stats
.\.venv\Scripts\python.exe -m scripts.evaluate_pcap --pcap data\sample_pcaps\demo_traffic.pcap
```

`scripts/evaluate_pcap.py` automatically compares extracted PCAP feature means against `train_feature_stats` in `data/processed/preprocess_summary.json` and reports `out_of_range_features` and `pcap_to_train_mean_ratio` to diagnose train/serving distribution drift.

---

## 6. Limitations & Threats to Validity

- **IP Total Length vs. L4 Payload Length Drift:** `backend/app/sniffer/packet_parser.py` extracts `len(pkt[IP])` (consistent across Ethernet/Wi-Fi/Loopback link layers), whereas certain CICFlowMeter builds measure packet length from L4 payload bytes. Always inspect `drift_comparison` in `pcap_evaluation_report.json` when evaluating live captures.
- **Temporal Protocol Drift (`CIC-Darknet2020`):** The underlying captures predate widespread TLS 1.3 and HTTP/3 (QUIC) adoption; modern QUIC/UDP traffic patterns may differ from historical training distributions.
- **Unsupervised False Positives:** `IsolationForest` flags statistical deviations from normal traffic—legitimate high-throughput bursts (e.g., OS updates) or VPN/Tor tunnels can trigger `suspicious`/`high` alerts.
- **Ethical & Legal Scope:** NetPrism is intended strictly for authorized local lab research, offline PCAP/CSV replay, and user-owned network interfaces.
