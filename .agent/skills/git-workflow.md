# Git Workflow — NetPulse ETA

## 1. Conventional Commits
All commits MUST follow Conventional Commits (`<type>(<scope>): <subject>`):
- `feat:` — New feature or capability (e.g., `feat(sniffer): add PCAP replay flow aggregator`)
- `fix:` — Bug fix (e.g., `fix(inference): guard zero-duration division in flow_bytes_per_sec`)
- `chore:` — Tooling, config, dependencies, scaffolding (e.g., `chore(init): initialize project foundation`)
- `docs:` — Documentation updates only
- `test:` — Adding or updating unit/integration tests
- `refactor:` — Code restructuring without behavior change

## 2. Pre-Commit Verification
- ALWAYS run `git status` and review `git diff --staged` before committing.
- Verify no OS artifacts (`Thumbs.db`, `.DS_Store`), IDE folders (`.vscode/`), or virtual environments (`venv/`, `.venv/`) are staged.

## 3. Strict Commit Bans
NEVER commit any of the following to Git:
- Raw or processed datasets (`*.csv`, `*.parquet`, `data/raw/*`, `data/processed/*`)
- Network packet captures (`*.pcap`, `*.pcapng`, `data/sample_pcaps/*`)
- Trained model binaries (`*.joblib`, `*.pkl`, `*.onnx`, `artifacts/models/*`)
- Local databases (`*.db`, `*.sqlite`, `*.sqlite3`)
- Secrets or local environment files (`.env`, `.env.local`, API keys, tokens)
