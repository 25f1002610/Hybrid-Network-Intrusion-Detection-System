"""Append labeled held-out examples to the dashboard log for a safe demo."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from fusion import LABEL_TO_ID
from infer import build_fusion_artifacts, infer_scores
from stream import format_event


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay held-out examples into the dashboard")
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args()

    root = args.project_root.resolve()
    log_path = args.log or root / "data" / "processed" / "live_events.jsonl"
    demo = np.load(root / "examples" / "demo_flows.npz")
    X, y = demo["X"], demo["y"]
    examples = []
    for label in ("BENIGN", "DOS", "PORTSCAN", "WEB_ATTACK"):
        matches = np.flatnonzero(y == LABEL_TO_ID[label])
        if not len(matches):
            print(f"Skipping {label}: no held-out examples")
            continue
        examples.append((label, int(matches[0])))

    log_path.parent.mkdir(parents=True, exist_ok=True)
    artifacts = build_fusion_artifacts(root)
    with log_path.open("a", encoding="utf-8", buffering=1) as handle:
        for expected_label, index in examples:
            result = infer_scores(np.asarray(X[index:index + 1]), artifacts=artifacts,
                                  input_scaled=True)
            probabilities = result["probabilities"][0]
            top = np.argsort(probabilities)[::-1][:3]
            line = format_event(
                label=str(result["labels"][0]), risk=float(result["risk"][0]),
                anomaly=float(result["anomaly_score"][0]),
                reconstruction_error=float(result["reconstruction_error"][0]),
                threshold_p95=float(result["threshold_p95"]),
                top_probs=[(int(i), float(probabilities[i])) for i in top],
            )
            event = json.loads(line)
            event["source"] = "held-out dataset replay"
            event["expected_label"] = expected_label
            handle.write(json.dumps(event) + "\n")
            print(f"Expected {expected_label:11s} detected {event['label']:11s} risk={event['risk']:.1%}")
    print(f"Appended {len(examples)} demo events to {log_path}")


if __name__ == "__main__":
    main()
