# ML Standards — NetPulse ETA

## 1. Multi-Model Separation
Maintain three distinct, independently trained and versioned models rather than a single monolithic classifier:
1. **Anonymity / Tunnel Detector (`anonymity`):** Classifies traffic tunnel type (e.g., `Normal`, `VPN`, `Tor`).
2. **Application Behavior Classifier (`behavior`):** Classifies encrypted application activity (e.g., `Streaming`, `VoIP`, `Browsing`, `Chat`, `File-Transfer`).
3. **Anomaly / Malicious Detector (`anomaly`):** Flags suspicious, anomalous, or malicious flow behavior.

## 2. Data Hygiene & Splitting
- **NaN / Inf Handling:** Replace `+/-inf` with `NaN`, then impute or drop rows deterministically BEFORE splitting/scaling. Log the exact count of dropped/imputed rows.
- **Stratified Splitting:** Always use stratified `train / val / test` splits (e.g., 70% / 15% / 15% or 80% / 10% / 10% with a fixed `random_state=42`) so minority traffic classes are preserved proportionally.
- **No Fit-Before-Split Leakage:** Fit all scalers, encoders, and imputers ONLY on the training split, then `.transform()` validation and test splits. Bundle preprocessing into a single `sklearn.pipeline.Pipeline` whenever possible.

## 3. Evaluation Standards
- Primary metric for multi-class imbalanced traffic: **Macro F1-Score (`f1_macro`)**, alongside **Weighted F1**, **Per-Class Precision/Recall/F1**, and a **Confusion Matrix**.
- Never rely solely on Accuracy for imbalanced datasets.
- Save evaluation metrics (JSON) and confusion matrices to `artifacts/reports/`.

## 4. Artifact Naming Convention
- Model binaries (`joblib` or `pkl`) saved to `artifacts/models/` MUST follow:
  `<task>_<algorithm>_v<major>.<minor>.joblib`
  Examples:
  - `anonymity_rf_v1.0.joblib`
  - `behavior_xgb_v1.0.joblib`
  - `anomaly_iforest_v1.0.joblib`
- Companion metadata/metrics reports saved to `artifacts/reports/` MUST share the same stem:
  `<task>_<algorithm>_v<major>.<minor>_metrics.json`
