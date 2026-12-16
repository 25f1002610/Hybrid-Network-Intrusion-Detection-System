"""Fast checks for the replay and data contracts."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from live_capture import score_flows
from live_features import FlowTracker
from live_schema import LIVE_FEATURE_COLUMNS
from preprocess import iter_training_csvs
from config import severity_for_event


class PipelineTests(unittest.TestCase):
    def test_plus_csv_does_not_duplicate_base_flows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("monday.csv", "monday_plus.csv", "tuesday_plus.csv"):
                (root / name).touch()
            self.assertEqual([path.name for path in iter_training_csvs(root)],
                             ["monday.csv", "tuesday_plus.csv"])

    def test_replay_event_uses_packet_time(self):
        result = {"labels": np.array(["BENIGN"]), "risk": np.array([0.1]),
                  "anomaly_score": np.array([0.0]), "reconstruction_error": np.array([0.01]),
                  "threshold_p95": 0.2, "probabilities": np.array([[0.9, 0.1]])}
        output = io.StringIO()
        with patch("live_capture.infer_scores", return_value=result), contextlib.redirect_stdout(output):
            score_flows([(np.zeros((1, 25)), {"started": 1000.0, "ended": 1000.5,
                                                 "packets": 3})], None)
        self.assertEqual(json.loads(output.getvalue())["timestamp"], 1000.5)

    def test_tcp_flags_are_extracted_from_pcap(self):
        from scapy.all import rdpcap

        capture = Path(__file__).resolve().parents[1] / "examples/synthetic.pcap"
        tracker = FlowTracker()
        flows = []
        for packet in rdpcap(str(capture)):
            flows.extend(tracker.add_packet(packet, timestamp=float(packet.time)))
        flows.extend(tracker.flush())
        self.assertEqual(len(flows), 1)
        features, _ = flows[0]
        for column in ("SYN Flag Count", "ACK Flag Count"):
            self.assertGreater(features[0, LIVE_FEATURE_COLUMNS.index(column)], 0)

    def test_benign_label_does_not_generate_high_severity(self):
        self.assertEqual(severity_for_event(label="BENIGN", category="Benign", risk=0.25,
                                            anomaly=0.1, anomaly_threshold_p95=0.03), "LOW")

    def test_single_packet_flow_is_not_scored_by_default(self):
        output = io.StringIO()
        with patch("live_capture.infer_scores") as inference, contextlib.redirect_stdout(output):
            score_flows([(np.zeros((1, 25)), {"packets": 1})], None)
        inference.assert_not_called()
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
