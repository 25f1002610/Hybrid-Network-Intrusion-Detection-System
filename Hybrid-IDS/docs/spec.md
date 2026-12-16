# Project Specification

## Pipeline

1. Read the five base CICIDS-style CSV files and map labels into the configured taxonomy.
2. Select the 25 columns in `src/live_schema.py`, clean numeric values, sample rows, and remove duplicate feature vectors.
3. Split into supervised train/test arrays. Fit the scaler on training only. Remove any test rows that collide with training after float32 scaling.
4. Train XGBoost on the supervised training set and an autoencoder on its BENIGN subset.
5. Score flows with classifier probabilities and autoencoder reconstruction error. Flag low-confidence, high-error flows as `ZERO_DAY`.
6. Emit JSONL events from PCAP replay or live capture, expose them through FastAPI, and display them in React.

## Evidence and limits

- `docs/evaluation.json` contains the full held-out evaluation for the saved artifacts.
- `tests/test_pipeline.py` checks duplicate CSV selection and packet timestamps.
- The synthetic PCAP verifies wiring but is not a detection benchmark.
- Live capture defaults to TCP/UDP flows with at least two packets. Single-packet scan detection is therefore incomplete.
- BOTNET is absent from the current data. INFILTRATION and WEB_ATTACK have too few examples for strong class-level claims.
- Live detection and novel-attack detection need representative, labeled PCAP validation.
