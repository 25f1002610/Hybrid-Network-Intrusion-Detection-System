# Hybrid Network Intrusion Detection System

This project scores network flows with an XGBoost classifier and a benign-traffic autoencoder. It supports saved feature arrays, PCAP replay, and live Windows capture through Npcap. FastAPI reads JSONL events for a React dashboard.

The public GitHub Pages build of the React dashboard uses bundled, labeled sample events. It does not run packet capture, model inference, or the Python API. Run the local application below to test those components.

## Requirements

- Python 3.10 and the packages in `requirements.txt`
- Node.js and npm for the React dashboard
- Wireshark/Npcap for live Windows capture (PCAP replay does not require an interface)

From `Hybrid-IDS` in PowerShell, create and activate a Python environment, then install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cd dashboard-ui
npm install
cd ..
```

The commands below assume that environment is active.

## Run a PCAP through the detector

```powershell
python src/live_capture.py --project-root . --pcap examples/synthetic.pcap --log data/processed/live_events.jsonl
```

This sample PCAP has one benign TCP flow. The event timestamp comes from the packet capture. For another PCAP, replace the `--pcap` path. Output appends to the JSONL log.

To test alert cards without generating network attacks, replay four labeled examples copied from the held-out dataset into `examples/demo_flows.npz`:

```powershell
python src/demo_alerts.py --project-root .
```

The dashboard labels these as **Dataset replay** and shows the expected label. This tests saved-model inference and the alert display, not live attack detection.

## Start the dashboard

In separate terminals from `Hybrid-IDS`:

```powershell
python -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8001
```

```powershell
cd dashboard-ui
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`. The API reads `data/processed/live_events.jsonl` by default. Set `HYBRID_IDS_LOG` before starting the API to point it at another log. The dashboard's connection badge reports API availability; it does not claim that packet capture is running.

## Live Windows capture

List capture interfaces, then select one by name or index:

```powershell
python src/live_capture.py --project-root .
python src/live_capture.py --project-root . --interface 0 --idle-timeout 15 --log data/processed/live_events.jsonl
```

Live extraction and the saved models use the same ordered 25-feature schema in `src/live_schema.py` and `models/feature_schema.json`. Capture emits flows when TCP closes or a flow goes idle. Only TCP/UDP flows with at least two packets are scored by default. Set `--min-packets 1` to include single-packet flows, but expect more false alerts; a short local smoke capture produced false alerts from one-packet flows. This default can miss single-packet scans. Interface availability and capture privileges depend on the local Npcap installation.

## Model results

The saved models were evaluated on a 34,640-flow held-out set after removing exact duplicate feature vectors and any train/test collisions after float32 scaling. The classifier trained on 138,892 flows. The autoencoder trained on 116,438 benign flows and used 29,061 benign held-out flows for its reconstruction check. All models use the same 25 live-compatible features.

| Result on the held-out set | XGBoost classifier | Combined detector |
| --- | ---: | ---: |
| Accuracy | 99.708% | 99.708% |
| Macro F1 over classes present in the holdout | 89.077% | 89.106% |
| Attack recall | — | 99.803% |
| Benign false-alarm rate | — | 0.303% |

The combined detector's class-level results are:

| Class | Test flows | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| BENIGN | 29,061 | 99.96% | 99.70% | 99.83% |
| BRUTE_FORCE | 132 | 100.00% | 99.24% | 99.62% |
| DOS | 3,335 | 99.73% | 99.88% | 99.81% |
| DDOS | 1,831 | 100.00% | 100.00% | 100.00% |
| PORTSCAN | 240 | 95.58% | 99.17% | 97.34% |
| WEB_ATTACK | 39 | 32.67% | 84.62% | 47.14% |
| INFILTRATION | 2 | 66.67% | 100.00% | 80.00% |
| BOTNET | 0 | No result | No result | No result |

The autoencoder reconstructs benign flows rather than predicting attack classes, so classification accuracy does not apply to it. Its reconstruction mean squared errors were:

| Benign reconstruction error | Training | Held-out |
| --- | ---: | ---: |
| Mean | 0.009808 | 0.010497 |
| 95th percentile | 0.033994 | 0.034948 |
| 99th percentile | 0.109282 | 0.116640 |

The detector uses the **training** 95th and 99th percentile errors as anomaly-score reference points. It predicted one `ZERO_DAY` on the holdout, which contains no labeled novel attacks; this does not establish zero-day detection accuracy. The held-out results measure a random split of this dataset, not performance on a new capture day or live network. The full machine-readable report, including confusion matrix and standalone classifier metrics, is in `docs/evaluation.json`.

## Evaluate and retrain

The included model artifacts can run inference immediately. Retraining and reevaluation require the original CSVs under `data/training/`; those large source files and processed arrays are not included in Git. The current artifacts were trained from a 200,000-row random sample of the five base training CSVs. Their `*_plus.csv` counterparts duplicate the same flows and are excluded. Exact duplicate 25-feature vectors are removed before the train/test split. The autoencoder trains only on benign rows from the supervised training split.

```powershell
python src/preprocess.py --project-root . --feature-set live --max-rows 200000
python src/train_supervised.py --project-root . --n-estimators 150 --no-curves
python src/train_unsupervised.py --project-root . --epochs 12 --batch-size 512
python src/evaluate.py --project-root . --max-samples 0 --output docs/evaluation.json
python -m unittest discover -s tests -v
```

BOTNET has no examples in the current training data; INFILTRATION has only two test flows. The `ZERO_DAY` label is a heuristic for low-confidence classifier predictions with high reconstruction error; no novel-attack benchmark has validated it. The live extractor uses a reduced feature set and should be checked against representative PCAPs before operational use.

Offline inference on saved scaled test arrays:

```powershell
python src/infer.py --project-root . --input data/processed/X_test.npy --input-scaled
```
