"""Small read-only API for the modern Hybrid IDS dashboard."""

from __future__ import annotations

import json
import os
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = PROJECT_ROOT / "data" / "processed" / "live_events.jsonl"

app = FastAPI(title="Hybrid IDS API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET"],
    allow_headers=["*"],
)


def _log_path() -> Path:
    return Path(os.getenv("HYBRID_IDS_LOG", str(DEFAULT_LOG)))


def _read_events(limit: int = 500) -> list[dict[str, Any]]:
    path = _log_path()
    if not path.exists():
        return []
    rows: deque[dict[str, Any]] = deque(maxlen=limit)
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append(event)
    return list(rows)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "log": str(_log_path())}


@app.get("/api/events")
def events(limit: int = Query(default=100, ge=1, le=5000)) -> list[dict[str, Any]]:
    return list(reversed(_read_events(limit)))


@app.get("/api/summary")
def summary() -> dict[str, Any]:
    rows = _read_events(5000)
    attacks = [row for row in rows if row.get("label") not in {"BENIGN", ""}]
    critical = [row for row in rows if row.get("severity") == "CRITICAL"]
    return {
        "events": len(rows),
        "attacks": len(attacks),
        "critical": len(critical),
        "average_risk": round(sum(float(row.get("risk", 0)) for row in rows) / len(rows), 4) if rows else 0,
        "latest": rows[-1] if rows else None,
    }
