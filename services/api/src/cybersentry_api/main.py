"""CyberSentry M4 API Gateway: Stories Queue, Story Workspace, Intel, and Coverage."""
from __future__ import annotations

import json
import os
import pathlib
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text

ROOT = pathlib.Path(__file__).resolve().parents[4]
REPORTS = ROOT / "reports"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://cybersentry:cybersentry@localhost:5432/cybersentry",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)

app = FastAPI(title="CyberSentry API", version="0.4.0-M4")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict[str, str]:
    with engine.connect() as cx:
        cx.execute(text("SELECT 1"))
    return {"status": "ok", "milestone": "M4"}


@app.get("/api/v1/stories")
def list_stories(
    status: str | None = Query(default=None),
    technique: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {"limit": limit}
    if status:
        clauses.append("status = :status")
        params["status"] = status
    if technique:
        clauses.append(":technique = ANY(techniques)")
        params["technique"] = technique
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
    SELECT id::text, story_key, title, severity, phase_map, techniques,
           entities, intel_hits, alert_count, status, opened_at, closed_at
    FROM stories
    {where}
    ORDER BY severity DESC, opened_at DESC
    LIMIT :limit
    """
    with engine.connect() as cx:
        rows = cx.execute(text(sql), params).mappings().all()
    items = [dict(r) for r in rows]
    return {"count": len(items), "stories": items}


@app.get("/api/v1/stories/{story_id}")
def get_story(story_id: str) -> dict[str, Any]:
    with engine.connect() as cx:
        st = cx.execute(
            text("""
            SELECT id::text, story_key, title, severity, phase_map, techniques,
                   entities, intel_hits, alert_count, status, opened_at, closed_at
            FROM stories
            WHERE id::text = :sid OR story_key = :sid
            """),
            {"sid": story_id},
        ).mappings().first()
        if not st:
            raise HTTPException(status_code=404, detail="Story not found")
        alerts = cx.execute(
            text("""
            SELECT event_ref, step, src_user, src_comp, dst_comp, score, techniques, rules
            FROM story_alerts
            WHERE story_id::text = :sid
            ORDER BY step ASC, event_ref ASC
            """),
            {"sid": st["id"]},
        ).mappings().all()
    return {**dict(st), "timeline": [dict(a) for a in alerts]}


@app.get("/api/v1/coverage")
def get_coverage() -> dict[str, Any]:
    p = REPORTS / "coverage_m4.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Coverage report not generated yet")
    return json.loads(p.read_text(encoding="utf-8"))


@app.get("/api/v1/intel")
def list_intel() -> dict[str, Any]:
    with engine.connect() as cx:
        rows = cx.execute(
            text("SELECT id::text, kind, value, source, confidence, valid_from FROM intel_records ORDER BY confidence DESC")
        ).mappings().all()
    return {"records": [dict(r) for r in rows]}
