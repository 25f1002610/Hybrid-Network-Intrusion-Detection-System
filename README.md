# Hybrid Network Intrusion Detection System

![Hybrid IDS dashboard showing labeled demo alerts](assets/dashboard-demo.png)

*Dashboard with labeled dataset replay events. The image shows the demo UI, not a live attack benchmark.*

**[Open the public dashboard demo](https://25f1002610.github.io/Hybrid-Network-Intrusion-Detection-System/)** · Read-only sample events; no live packet capture or Python API runs on the hosted page.

## Why I built this

I wanted to test whether a model trained on known attack classes could work alongside a benign-traffic autoencoder to surface unusual flows. I built the capture pipeline and dashboard so I could inspect the model's decisions on PCAP replays and live traffic.

A Windows network-flow IDS that combines an XGBoost attack classifier with a benign-traffic autoencoder. It scores saved flows, PCAP replays, and live TCP/UDP captures, then shows events in a React dashboard backed by FastAPI.

The application is in **[Hybrid-IDS](Hybrid-IDS/)**. The detailed setup guide is in [docs/SETUP.md](Hybrid-IDS/docs/SETUP.md).

## Results

On a deduplicated holdout of 34,640 flows using 25 live-compatible features:

| Metric | XGBoost | Combined detector |
| --- | ---: | ---: |
| Accuracy | 99.708% | 99.708% |
| Macro F1 across classes present in the holdout | 89.077% | 89.106% |
| Attack recall | — | 99.803% |
| Benign false-alarm rate | — | 0.303% |

The autoencoder uses reconstruction error rather than class predictions, so classification accuracy does not apply to it. The full per-class report, confusion matrix, and autoencoder statistics are in [evaluation.json](Hybrid-IDS/docs/evaluation.json).

These are held-out dataset results. BOTNET has no examples in this dataset; INFILTRATION has only two held-out flows, and WEB_ATTACK precision is 32.7% on 39 flows. Live and novel-attack detection need representative labeled PCAP validation.

## What I would improve next

- **WEB_ATTACK detection:** Precision is 32.7% on 39 held-out flows. I would collect more representative examples, test class-balanced sampling, and inspect false positives before tuning the model.
- **Stronger evaluation:** Test on a separate capture day and labeled PCAPs. The current random holdout does not establish live-network or novel-attack performance.
- **More class coverage:** Add BOTNET examples and a larger INFILTRATION test set.

## Quick start

From PowerShell on Windows:

```powershell
cd Hybrid-IDS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cd dashboard-ui
npm install
cd ..
```

Start the API and UI in separate terminals from `Hybrid-IDS`:

```powershell
python -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8001
```

```powershell
cd dashboard-ui
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`. To show safe, labeled examples on the dashboard, run `python src/demo_alerts.py --project-root .` from `Hybrid-IDS`. The included model files and compact examples support this demo without the original training CSVs.

See the [full guide](Hybrid-IDS/docs/SETUP.md) for PCAP replay, live capture, retraining, tests, and limitations.
