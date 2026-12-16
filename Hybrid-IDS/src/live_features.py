"""Packet-to-flow aggregation for the 25-feature live model."""

from __future__ import annotations

import math
import socket
import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from live_schema import LIVE_FEATURE_COLUMNS


FEATURE_COLUMNS = [
    "Src IP dec", "Dst IP dec", "Flow Duration", "Total Fwd Packet", "Total Bwd packets",
    "Total Length of Fwd Packet", "Total Length of Bwd Packet", "Fwd Packet Length Max",
    "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean",
    "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean",
    "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags",
    "Fwd URG Flags", "Bwd URG Flags", "Fwd RST Flags", "Bwd RST Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Packet Length Min", "Packet Length Max", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance", "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "CWR Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Fwd Segment Size Avg", "Bwd Segment Size Avg",
    "Fwd Bytes/Bulk Avg", "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg", "Bwd Bulk Rate Avg", "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes", "FWD Init Win Bytes", "Bwd Init Win Bytes",
    "Fwd Act Data Pkts", "Fwd Seg Size Min", "Active Mean", "Active Std", "Active Max",
    "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "ICMP Code", "ICMP Type",
    "Total TCP Flow Time", "Attempted Category", *["Local" if i == 0 else f"Local_{i}" for i in range(15)],
]


def _safe_mean(values: list[float]) -> float:
    return float(np.mean(values)) if values else 0.0


def _safe_std(values: list[float]) -> float:
    return float(np.std(values)) if values else 0.0


def _ip_number(value: str) -> float:
    try:
        return float(int.from_bytes(socket.inet_aton(value), "big"))
    except (OSError, TypeError):
        return 0.0


@dataclass
class Flow:
    key: tuple[str, int, str, int, int]
    started: float
    last_seen: float
    packets: list[tuple[float, int, bool, Any]] = field(default_factory=list)

    def add(self, timestamp: float, length: int, forward: bool, packet: Any) -> None:
        self.packets.append((timestamp, length, forward, packet))
        self.last_seen = timestamp

    def as_features(self) -> tuple[np.ndarray, dict[str, Any]]:
        from scapy.layers.inet import TCP

        src, sport, dst, dport, proto = self.key
        duration_us = max(0.0, self.last_seen - self.started) * 1_000_000
        fwd = [p for p in self.packets if p[2]]
        bwd = [p for p in self.packets if not p[2]]
        all_lengths = [float(p[1]) for p in self.packets]
        fwd_lengths = [float(p[1]) for p in fwd]
        bwd_lengths = [float(p[1]) for p in bwd]
        fwd_iat = np.diff([p[0] for p in fwd]).tolist() if len(fwd) > 1 else []
        bwd_iat = np.diff([p[0] for p in bwd]).tolist() if len(bwd) > 1 else []
        all_iat = np.diff([p[0] for p in self.packets]).tolist() if len(self.packets) > 1 else []
        duration_s = max(duration_us / 1_000_000, 1e-9)
        tcp_flags = [int(packet[TCP].flags) for _, _, _, packet in self.packets
                     if packet.haslayer(TCP)]

        values = {name: 0.0 for name in FEATURE_COLUMNS}
        values.update({
            "Src IP dec": _ip_number(src), "Dst IP dec": _ip_number(dst),
            "Flow Duration": duration_us, "Total Fwd Packet": len(fwd),
            "Total Bwd packets": len(bwd), "Total Length of Fwd Packet": sum(fwd_lengths),
            "Total Length of Bwd Packet": sum(bwd_lengths), "Fwd Packet Length Max": max(fwd_lengths, default=0),
            "Fwd Packet Length Min": min(fwd_lengths, default=0), "Fwd Packet Length Mean": _safe_mean(fwd_lengths),
            "Fwd Packet Length Std": _safe_std(fwd_lengths), "Bwd Packet Length Max": max(bwd_lengths, default=0),
            "Bwd Packet Length Min": min(bwd_lengths, default=0), "Bwd Packet Length Mean": _safe_mean(bwd_lengths),
            "Bwd Packet Length Std": _safe_std(bwd_lengths), "Flow Bytes/s": sum(all_lengths) / duration_s,
            "Flow Packets/s": len(self.packets) / duration_s, "Flow IAT Mean": _safe_mean(all_iat) * 1_000_000,
            "Flow IAT Std": _safe_std(all_iat) * 1_000_000, "Flow IAT Max": max(all_iat, default=0) * 1_000_000,
            "Flow IAT Min": min(all_iat, default=0) * 1_000_000, "Fwd IAT Total": sum(fwd_iat) * 1_000_000,
            "Fwd IAT Mean": _safe_mean(fwd_iat) * 1_000_000, "Fwd IAT Std": _safe_std(fwd_iat) * 1_000_000,
            "Fwd IAT Max": max(fwd_iat, default=0) * 1_000_000, "Fwd IAT Min": min(fwd_iat, default=0) * 1_000_000,
            "Bwd IAT Total": sum(bwd_iat) * 1_000_000, "Bwd IAT Mean": _safe_mean(bwd_iat) * 1_000_000,
            "Bwd IAT Std": _safe_std(bwd_iat) * 1_000_000, "Bwd IAT Max": max(bwd_iat, default=0) * 1_000_000,
            "Bwd IAT Min": min(bwd_iat, default=0) * 1_000_000, "Fwd Packets/s": len(fwd) / duration_s,
            "Bwd Packets/s": len(bwd) / duration_s, "Packet Length Min": min(all_lengths, default=0),
            "Packet Length Max": max(all_lengths, default=0), "Packet Length Mean": _safe_mean(all_lengths),
            "Packet Length Std": _safe_std(all_lengths), "Packet Length Variance": float(np.var(all_lengths)) if all_lengths else 0.0,
            "SYN Flag Count": sum(bool(flags & 0x02) for flags in tcp_flags),
            "RST Flag Count": sum(bool(flags & 0x04) for flags in tcp_flags),
            "ACK Flag Count": sum(bool(flags & 0x10) for flags in tcp_flags),
            "Down/Up Ratio": len(bwd) / max(len(fwd), 1), "Average Packet Size": _safe_mean(all_lengths),
            "Fwd Segment Size Avg": _safe_mean(fwd_lengths), "Bwd Segment Size Avg": _safe_mean(bwd_lengths),
            "Subflow Fwd Packets": len(fwd), "Subflow Fwd Bytes": sum(fwd_lengths),
            "Subflow Bwd Packets": len(bwd), "Subflow Bwd Bytes": sum(bwd_lengths),
            "Fwd Seg Size Min": min(fwd_lengths, default=0), "Active Mean": duration_us,
            "Active Max": duration_us, "Active Min": duration_us, "Total TCP Flow Time": duration_us if proto == 6 else 0.0,
        })
        metadata = {"src": src, "src_port": sport, "dst": dst, "dst_port": dport, "protocol": proto,
                    "started": self.started, "ended": self.last_seen, "packets": len(self.packets)}
        return np.asarray([values[name] for name in LIVE_FEATURE_COLUMNS], dtype=np.float32).reshape(1, -1), metadata


class FlowTracker:
    def __init__(self, idle_timeout: float = 15.0):
        self.idle_timeout = idle_timeout
        self.flows: dict[tuple[str, int, str, int, int], Flow] = {}

    def add_packet(self, packet: Any, timestamp: float | None = None) -> list[tuple[np.ndarray, dict[str, Any]]]:
        now = float(timestamp if timestamp is not None else time.time())
        try:
            from scapy.layers.inet import IP, TCP, UDP
            if IP not in packet:
                return []
            ip = packet[IP]
            sport = int(getattr(ip.payload, "sport", 0))
            dport = int(getattr(ip.payload, "dport", 0))
            proto = int(ip.proto)
            if proto not in (6, 17):
                return []
            direct = (ip.src, sport, ip.dst, dport, proto)
            reverse = (ip.dst, dport, ip.src, sport, proto)
            key = direct if direct in self.flows or reverse not in self.flows else reverse
            forward = key == direct
            length = int(len(packet))
        except (AttributeError, TypeError, ValueError):
            return []
        completed = self.expire(now)
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(key=key, started=now, last_seen=now)
            self.flows[key] = flow
        flow.add(now, length, forward, packet)
        if proto == 6 and packet.haslayer(TCP) and (int(packet[TCP].flags) & 0x01 or int(packet[TCP].flags) & 0x04):
            completed.extend(self.close(key))
        return completed

    def expire(self, now: float | None = None) -> list[tuple[np.ndarray, dict[str, Any]]]:
        now = float(now if now is not None else time.time())
        return [result for key, flow in list(self.flows.items()) if now - flow.last_seen >= self.idle_timeout for result in self.close(key)]

    def close(self, key: tuple[str, int, str, int, int]) -> list[tuple[np.ndarray, dict[str, Any]]]:
        flow = self.flows.pop(key, None)
        return [flow.as_features()] if flow is not None and flow.packets else []

    def flush(self) -> list[tuple[np.ndarray, dict[str, Any]]]:
        return [result for key in list(self.flows) for result in self.close(key)]
