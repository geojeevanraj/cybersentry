"""Local threat-intel store and entity enrichment (FR-11)."""
from __future__ import annotations

import fnmatch
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .config import ROOT
from . import db

FIXTURE_PATH = ROOT / "data" / "intel_fixtures.json"


def seed_intel(path: Path = FIXTURE_PATH) -> int:
    """Upsert local threat-intel fixtures into PostgreSQL intel_records."""
    records = json.loads(path.read_text(encoding="utf-8"))
    sql = """
    INSERT INTO intel_records (kind, value, source, confidence)
    VALUES (:kind, :value, :source, :confidence)
    ON CONFLICT (value) DO UPDATE
    SET kind = EXCLUDED.kind,
        source = EXCLUDED.source,
        confidence = EXCLUDED.confidence
    """
    from sqlalchemy import text
    with db.engine().begin() as cx:
        for r in records:
            cx.execute(text(sql), r)
    return len(records)


def load_intel(path: Path = FIXTURE_PATH) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def enrich_entities(entities: Iterable[str], intel: list[dict] | None = None) -> list[dict]:
    """Match story entities against local intel fixtures with source + timestamp."""
    records = intel if intel is not None else load_intel()
    now_iso = datetime.now(timezone.utc).isoformat()
    hits: list[dict] = []
    for ent in sorted(set(entities)):
        for rec in records:
            pat = rec["value"]
            if pat == ent or ("*" in pat and fnmatch.fnmatchcase(ent, pat)):
                hits.append({
                    "entity": ent,
                    "kind": rec["kind"],
                    "indicator": pat,
                    "source": rec["source"],
                    "confidence": float(rec["confidence"]),
                    "matched_at": now_iso,
                })
    return hits
