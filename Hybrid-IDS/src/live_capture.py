"""Capture live Windows traffic through Npcap and score completed flows."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

from config import enrich_event
from infer import build_fusion_artifacts, infer_scores
from live_features import FlowTracker
from live_schema import LIVE_FEATURE_COLUMNS


def score_flows(flows, artifacts, log_handle=None, top_k: int = 3, min_packets: int = 2) -> None:
    for features, metadata in flows:
        if metadata["packets"] < min_packets:
            continue
        result = infer_scores(features, artifacts=artifacts)
        probabilities = result["probabilities"][0]
        top = np.argsort(probabilities)[::-1][:top_k]
        event = {
            "timestamp": float(metadata["ended"]), "label": str(result["labels"][0]),
            "risk": float(result["risk"][0]), "anomaly": float(result["anomaly_score"][0]),
            "reconstruction_error": float(result["reconstruction_error"][0]),
            "anomaly_threshold_p95": float(result["threshold_p95"]),
            "top_probs": [(int(i), float(probabilities[i])) for i in top],
            "flow": metadata,
        }
        enrich_event(event, anomaly_threshold_p95=float(result["threshold_p95"]))
        line = json.dumps(event)
        print(line, flush=True)
        if log_handle is not None:
            log_handle.write(line + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Hybrid-IDS live packet capture")
    parser.add_argument("--interface", help="Npcap interface name or index")
    parser.add_argument("--pcap", help="Replay a PCAP/PCAPNG file through the live flow extractor")
    parser.add_argument("--project-root", default=None)
    parser.add_argument("--filter", default="ip", help="BPF capture filter")
    parser.add_argument("--idle-timeout", type=float, default=15.0)
    parser.add_argument("--min-packets", type=int, default=2,
                        help="Minimum packets per flow to score (default: 2)")
    parser.add_argument("--log", default=None, help="JSONL event log path")
    parser.add_argument("--duration", type=float, default=None, help="Stop after N seconds")
    args = parser.parse_args()
    if args.min_packets < 1:
        parser.error("--min-packets must be at least 1")

    try:
        from scapy.all import AsyncSniffer, get_if_list, sniff
    except ImportError as exc:
        raise SystemExit("Install scapy and Npcap before using live capture: pip install scapy") from exc

    interfaces = get_if_list()
    if args.pcap:
        interface = None
    elif not args.interface:
        print("Available interfaces:")
        for index, name in enumerate(interfaces):
            print(f"  {index}: {name}")
        raise SystemExit("Re-run with --interface <name or index>")
    else:
        interface = interfaces[int(args.interface)] if args.interface.isdigit() else args.interface
    tracker = FlowTracker(idle_timeout=args.idle_timeout)
    artifacts = build_fusion_artifacts(Path(args.project_root).resolve() if args.project_root else None)
    expected = len(LIVE_FEATURE_COLUMNS)
    actual = int(getattr(artifacts.scaler, "n_features_in_", expected))
    if actual != expected:
        raise SystemExit(
            f"Live capture expects the {expected}-feature live model, but scaler.pkl expects {actual}. "
            "Run preprocess.py --feature-set live and retrain both models first."
        )
    log_path = Path(args.log) if args.log else None
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = log_path.open("a", encoding="utf-8", buffering=1) if log_path else None
    started = time.time()

    def on_packet(packet):
        packet_time = getattr(packet, "time", None)
        score_flows(tracker.add_packet(packet, timestamp=float(packet_time) if packet_time else None),
                    artifacts, log_handle, min_packets=args.min_packets)

    if args.pcap:
        sniff(offline=args.pcap, prn=on_packet, store=False)
        score_flows(tracker.flush(), artifacts, log_handle, min_packets=args.min_packets)
        if log_handle is not None:
            log_handle.close()
        return

    sniffer = AsyncSniffer(iface=interface, filter=args.filter, prn=on_packet, store=False)
    try:
        sniffer.start()
        print(f"Capturing on {interface}. Press Ctrl+C to stop.", flush=True)
        while True:
            time.sleep(1)
            score_flows(tracker.expire(), artifacts, log_handle, min_packets=args.min_packets)
            if args.duration is not None and time.time() - started >= args.duration:
                break
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        score_flows(tracker.flush(), artifacts, log_handle, min_packets=args.min_packets)
        if log_handle is not None:
            log_handle.close()


if __name__ == "__main__":
    main()
