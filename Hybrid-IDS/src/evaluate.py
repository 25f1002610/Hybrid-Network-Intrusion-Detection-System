"""Evaluate saved hybrid artifacts on the held-out processed test set."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

from fusion import ID_TO_LABEL, load_artifacts, fuse_scores


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the saved hybrid detector")
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--max-samples", type=int, default=20000,
                        help="Random held-out sample size; use 0 for the full test set")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    root = args.project_root.resolve()
    processed = root / "data" / "processed"
    X = np.load(processed / "X_test.npy", mmap_mode="r")
    y = np.load(processed / "y_test.npy", mmap_mode="r")
    if len(X) != len(y):
        raise ValueError("X_test and y_test lengths differ")
    indices = np.arange(len(y))
    if args.max_samples > 0 and args.max_samples < len(y):
        indices = np.random.default_rng(args.seed).choice(indices, args.max_samples, replace=False)
    X_sample = np.asarray(X[indices], dtype=np.float32)
    y_sample = np.asarray(y[indices], dtype=np.int64)

    artifacts = load_artifacts(root / "models")
    if X_sample.shape[1] != artifacts.scaler.n_features_in_:
        raise ValueError("Test features do not match saved scaler")
    result = fuse_scores(X_sample, artifacts=artifacts, input_scaled=True, batch_size=512)
    labels = np.array([ID_TO_LABEL[int(value)] for value in y_sample])
    predicted = np.asarray(result["labels"], dtype=str)
    classifier_predicted = np.array([ID_TO_LABEL[int(value)] for value in
                                     np.argmax(result["probabilities"], axis=1)])
    attack_true = labels != "BENIGN"
    attack_predicted = predicted != "BENIGN"
    false_alarms = int(np.sum(~attack_true & attack_predicted))
    benign_count = int(np.sum(~attack_true))
    misses = int(np.sum(attack_true & ~attack_predicted))
    attack_count = int(np.sum(attack_true))
    names = [ID_TO_LABEL[i] for i in sorted(ID_TO_LABEL)] + ["ZERO_DAY"]
    report = {
        "sample_size": int(len(indices)), "test_set_size": int(len(y)), "seed": args.seed,
        "feature_count": int(X_sample.shape[1]),
        "accuracy": float(accuracy_score(labels, predicted)),
        "macro_f1_observed_classes": float(f1_score(
            labels, predicted, labels=sorted(set(labels)), average="macro", zero_division=0)),
        "attack_recall": float(1 - misses / attack_count) if attack_count else None,
        "benign_false_alarm_rate": float(false_alarms / benign_count) if benign_count else None,
        "zero_day_predictions": int(np.sum(predicted == "ZERO_DAY")),
        "classification_report": classification_report(labels, predicted, labels=names,
                                                       output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(labels, predicted, labels=names).tolist(),
        "labels": names,
        "classifier": {
            "accuracy": float(accuracy_score(labels, classifier_predicted)),
            "macro_f1_observed_classes": float(f1_score(
                labels, classifier_predicted, labels=sorted(set(labels)),
                average="macro", zero_division=0)),
            "classification_report": classification_report(
                labels, classifier_predicted, labels=names[:-1],
                output_dict=True, zero_division=0),
        },
        "autoencoder": artifacts.ae_stats,
    }
    output = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
