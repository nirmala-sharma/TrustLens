"""
GET  /api/history        — list last 20 analysis records (this session)
DELETE /api/history/{id} — delete one record

Storage: SQLite (browser-local alternative is handled in the frontend).
History is opt-in — only stored when the client sends X-Save-History: true.
Sensitive message text is truncated to 120 chars in storage.
"""

import sqlite3
import json
import logging
import time
import os

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter()

DB_PATH = os.environ.get("HISTORY_DB_PATH", "history.db")


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_history_db() -> None:
    with _get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                session   TEXT    NOT NULL,
                input_preview TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_history_session ON history(session)"
        )
        conn.commit()


def save_history_record(
    session: str, input_text: str, risk_level: str, risk_score: int, result: dict
) -> int:
    preview = input_text[:120] + ("…" if len(input_text) > 120 else "")
    with _get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO history (session, input_preview, risk_level, risk_score, result_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session, preview, risk_level, risk_score, json.dumps(result), int(time.time())),
        )
        conn.commit()
        return cur.lastrowid


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class HistoryItem(BaseModel):
    id: int
    input_preview: str
    risk_level: str
    risk_score: int
    created_at: int


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get("/history", response_model=list[HistoryItem])
async def list_history(x_session_id: str = Header(default="anonymous")) -> list[HistoryItem]:
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                """SELECT id, input_preview, risk_level, risk_score, created_at
                   FROM history WHERE session = ?
                   ORDER BY created_at DESC LIMIT 20""",
                (x_session_id,),
            ).fetchall()
        return [HistoryItem(**dict(r)) for r in rows]
    except Exception as e:
        logger.error("History fetch error: %s", e)
        return []


@router.delete("/history/{record_id}")
async def delete_history(
    record_id: int,
    x_session_id: str = Header(default="anonymous"),
) -> dict:
    with _get_conn() as conn:
        affected = conn.execute(
            "DELETE FROM history WHERE id = ? AND session = ?",
            (record_id, x_session_id),
        ).rowcount
        conn.commit()
    if affected == 0:
        raise HTTPException(status_code=404, detail="Record not found.")
    return {"deleted": record_id}
