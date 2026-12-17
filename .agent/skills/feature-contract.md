# Feature Contract — NetPulse ETA

## 1. Single Source of Truth
- `ai_core/schemas/feature_schema.json` is the **sole authoritative definition** of the 18 canonical bidirectional flow features.
- Both `ai_core/` (training/evaluation) and `backend/app/sniffer/` + `backend/app/inference/` (serving) MUST load feature names, ordering, and metadata dynamically from `feature_schema.json` — never duplicate or hardcode feature lists across modules.

## 2. Exact Feature Ordering (18 Features)
1. `flow_duration` (`Flow Duration`, `us`)
2. `total_fwd_packets` (`Total Fwd Packet`)
3. `total_bwd_packets` (`Total Bwd packets`)
4. `total_fwd_bytes` (`Total Length of Fwd Packet`)
5. `total_bwd_bytes` (`Total Length of Bwd Packet`)
6. `fwd_pkt_len_max` (`Fwd Packet Length Max`)
7. `fwd_pkt_len_mean` (`Fwd Packet Length Mean`)
8. `bwd_pkt_len_max` (`Bwd Packet Length Max`)
9. `bwd_pkt_len_mean` (`Bwd Packet Length Mean`)
10. `pkt_len_min` (`Packet Length Min`)
11. `pkt_len_max` (`Packet Length Max`)
12. `pkt_len_mean` (`Packet Length Mean`)
13. `pkt_len_std` (`Packet Length Std`)
14. `flow_bytes_per_sec` (`Flow Bytes/s`)
15. `flow_packets_per_sec` (`Flow Packets/s`)
16. `flow_iat_mean` (`Flow IAT Mean`, `us`)
17. `flow_iat_std` (`Flow IAT Std`, `us`)
18. `down_up_ratio` (`Down/Up Ratio`)

- Inference input vectors MUST match this exact 0..17 index order.

## 3. Microsecond (`us`) Time Unit Rule
- All duration and inter-arrival time (IAT) fields (`flow_duration`, `flow_iat_mean`, `flow_iat_std`) MUST be expressed in **microseconds (`us`)**, matching CICFlowMeter / CIC-Darknet2020 & CICIDS2017 semantics.
- In `backend/app/sniffer/`, convert seconds-based timestamps (`float` epoch seconds from Scapy/Npcap) using `(t2 - t1) * 1_000_000.0` before computing duration, IAT mean/std, and rate denominators.
- For rate features (`flow_bytes_per_sec`, `flow_packets_per_sec`), guard against zero duration (`flow_duration <= 0`): clamp or return `0.0` safely rather than emitting `inf` or `NaN`.

## 4. Zero Data Leakage Policy
- The following identifier/metadata columns MUST NEVER enter model training or inference feature vectors:
  - `Flow ID`, `Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Timestamp`
- IP/port/timestamp metadata may be stored in SQLite or emitted to the dashboard for display, but MUST be stripped before passing vectors to any ML model.
- Dataset column mapping must strip whitespace and handle known CIC-Darknet2020 casing variants explicitly during ingestion.
