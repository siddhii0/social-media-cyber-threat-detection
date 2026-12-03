"""Optional FastAPI service exposing ThreatLens hybrid detection."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from threatlens.engine import analyse, baseline_ready, models_ready, transformer_cached
from threatlens.storage import init_db, recent_scans, save_scan, scan_summary

app = FastAPI(
    title="ThreatLens API",
    version="1.1.0",
    description="Local/offline-first social-media cyber threat analysis API.",
)
init_db()


class AnalysisRequest(BaseModel):
    text: str = Field(default="", max_length=10000)
    url: str = Field(default="", max_length=2048)
    model_mode: Literal["transformer", "baseline"] | None = Field(default=None)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "models_ready": models_ready(),
        "baseline_ready": baseline_ready(),
        "transformer_cached": transformer_cached(),
        "mode": "local",
    }


@app.post("/analyse")
def analyse_endpoint(payload: AnalysisRequest) -> dict:
    if not payload.text.strip() and not payload.url.strip():
        raise HTTPException(status_code=400, detail="Provide text or URL.")
    if payload.text.strip() and not models_ready(payload.model_mode):
        raise HTTPException(
            status_code=503,
            detail="Requested model is not ready. Run scripts/train_models.py or warm transformer cache.",
        )
    try:
        result = analyse(payload.text, payload.url, model_mode=payload.model_mode)
        save_scan(result)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/history")
def history_endpoint(limit: int = 50) -> dict:
    safe_limit = max(1, min(200, limit))
    return {
        "summary": scan_summary(),
        "items": [dict(row) for row in recent_scans(safe_limit)],
    }
