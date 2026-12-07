# Hybrid Network Intrusion Detection System

This project combines an XGBoost classifier with a benign-traffic autoencoder. It supports offline `.npy`/`.csv` inference, JSONL replay, and live flow scoring from Windows network interfaces.

## Live capture on Windows

Install Wireshark with Npcap, then install the Python dependencies in the project environment:

```powershell
..\hybrid_ids_env\Scripts\python.exe -m pip install -r requirements.txt
```

List available capture interfaces:

```powershell
..\hybrid_ids_env\Scripts\python.exe src/live_capture.py --project-root .
```

Start capture using the displayed interface name or index:

```powershell
..\hybrid_ids_env\Scripts\python.exe src/live_capture.py `
  --project-root . `
  --interface 0 `
  --idle-timeout 15 `
  --log data/processed/live_events.jsonl
```

The process emits one enriched JSON event when a TCP flow closes or a flow has been idle for the configured timeout. The existing dashboard can read the resulting JSONL file by setting its log path to `data/processed/live_events.jsonl`.

The live extractor produces a reduced 25-column numeric shape designed for reliable packet-level calculation. Some application-specific and bulk-transfer fields are intentionally excluded because they require deeper protocol dissection. Validate the live extractor against representative PCAP files before treating alerts as production-grade detections.

For live-compatible retraining, build the reduced 25-feature artifacts first, then train both models from those artifacts:

```powershell
..\hybrid_ids_env\Scripts\python.exe src/preprocess.py --project-root . --feature-set live
..\hybrid_ids_env\Scripts\python.exe src/train_supervised.py --project-root .
..\hybrid_ids_env\Scripts\python.exe src/train_unsupervised.py --project-root .
```

The `live` preprocessing mode writes the feature order to `models/feature_schema.json`. Retrain before using live capture because the existing checked-out models were trained with the original full feature set.

Replay a capture file through the same extractor before using a live interface:

```powershell
..\hybrid_ids_env\Scripts\python.exe src/live_capture.py `
  --project-root . `
  --pcap data/pcap/sample.pcapng `
  --idle-timeout 5 `
  --log data/processed/pcap_events.jsonl
```

## Offline commands

```powershell
..\hybrid_ids_env\Scripts\python.exe src/infer.py --project-root . --input data/processed/X_test.npy --input-scaled
..\hybrid_ids_env\Scripts\python.exe src/stream.py --project-root . --input data/processed/X_test.npy --input-scaled --log data/processed/events.jsonl
streamlit run dashboard/app.py
```

## Modern dashboard

The current dashboard UI uses React and Vite. FastAPI serves event data from the same JSONL log used by the detector.

Start the API from the `Hybrid-IDS` directory:

```powershell
..\hybrid_ids_env\Scripts\python.exe -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8001
```

In a second terminal, start the UI:

```powershell
cd dashboard-ui
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`. The React dashboard uses plain-English event descriptions and refreshes automatically. Streamlit remains available as a legacy dashboard while the new interface is validated.
