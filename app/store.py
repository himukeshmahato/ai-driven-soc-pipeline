"""This file saves everything in a small database.

I use SQLite. It is one simple file, soc.db. No big database server
is needed for my small project. I use only the sqlite3 library that
already comes with Python. No extra ORM library.

We open a new small connection for every job, then close it. This is
simple and safe, because background tasks can run at the same time.

Two tables are here:
  incidents - every suspicious request we found
  ip_cache  - AbuseIPDB answers, saved for 24 hours
"""

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .config import PROJECT_ROOT, env

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at        TEXT NOT NULL,
    ip                 TEXT,
    method             TEXT,
    path               TEXT,
    status             INTEGER,
    user_agent         TEXT,
    matched_rules      TEXT,            -- JSON list
    abuse_score        INTEGER,         -- AbuseIPDB confidence, 0-100
    country            TEXT,
    isp                TEXT,
    enrichment_note    TEXT,            -- why enrichment is missing, if it is
    intent             TEXT,
    attack_type        TEXT,
    mitre_id           TEXT,
    mitre_name         TEXT,
    severity           TEXT,            -- Low / Medium / High / Critical
    confidence         REAL,            -- 0.0 - 1.0
    recommended_action TEXT,
    summary            TEXT,
    triage_source      TEXT,            -- "llm" or "rules"
    alerted            INTEGER DEFAULT 0,
    occurrences        INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS ip_cache (
    ip           TEXT PRIMARY KEY,
    abuse_score  INTEGER,
    country      TEXT,
    isp          TEXT,
    checked_at   TEXT NOT NULL
);
"""


def db_path():
    """Where is the database file? .env can change this place."""
    path = env("SOC_DB_PATH")
    if path:
        return Path(path)
    return PROJECT_ROOT / "soc.db"


def _connect():
    """Open the database. Make the tables if they are not there."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def now_iso():
    """Current time in UTC, as text. Example: 2026-12-12T06:00:00+00:00"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def insert_incident(incident):
    """Save one new incident. Return its id number."""
    incident = dict(incident)
    incident.setdefault("received_at", now_iso())
    if isinstance(incident.get("matched_rules"), (list, tuple)):
        incident["matched_rules"] = json.dumps(list(incident["matched_rules"]))
    incident["alerted"] = 1 if incident.get("alerted") else 0
    incident.setdefault("occurrences", 1)

    columns = [
        "received_at", "ip", "method", "path", "status", "user_agent",
        "matched_rules", "abuse_score", "country", "isp", "enrichment_note",
        "intent", "attack_type", "mitre_id", "mitre_name", "severity",
        "confidence", "recommended_action", "summary", "triage_source",
        "alerted", "occurrences",
    ]
    values = [incident.get(column) for column in columns]
    placeholders = ", ".join("?" for _ in columns)

    with _connect() as conn:
        cursor = conn.execute(
            f"INSERT INTO incidents ({', '.join(columns)}) VALUES ({placeholders})",
            values,
        )
        return cursor.lastrowid


def mark_alerted(incident_id):
    """Write in database: alert was sent for this incident."""
    with _connect() as conn:
        conn.execute("UPDATE incidents SET alerted = 1 WHERE id = ?", (incident_id,))


def increment_occurrences(incident_id):
    """Same attack came again. Only increase the counter by 1.

    We do not ask the AI again and we do not send alert again.
    """
    with _connect() as conn:
        conn.execute(
            "UPDATE incidents SET occurrences = occurrences + 1 WHERE id = ?",
            (incident_id,),
        )


def _row_to_dict(row):
    """Change one database row into a normal Python dict."""
    data = dict(row)
    try:
        data["matched_rules"] = json.loads(data.get("matched_rules") or "[]")
    except (TypeError, ValueError):
        data["matched_rules"] = []
    data["alerted"] = bool(data.get("alerted"))
    return data


def recent_incidents(limit=50):
    """Give the newest incidents first. Maximum 500 at one time."""
    limit = max(1, min(int(limit or 50), 500))
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def count_incidents():
    """How many incidents in total? The health page shows this."""
    with _connect() as conn:
        row = conn.execute("SELECT COUNT(*) AS total FROM incidents").fetchone()
    return row["total"]


# --- AbuseIPDB saved answers ----------------------------------------------
# We save AbuseIPDB answers here, so we do not ask again and again
# for the same IP. Free account has a daily limit.

def get_cached_ip(ip):
    """Give the saved AbuseIPDB answer for this IP, or None."""
    with _connect() as conn:
        row = conn.execute("SELECT * FROM ip_cache WHERE ip = ?", (ip,)).fetchone()
    return dict(row) if row else None


def cache_ip(ip, abuse_score, country, isp):
    """Save AbuseIPDB answer. If IP is already saved, update it."""
    with _connect() as conn:
        conn.execute(
            "INSERT INTO ip_cache (ip, abuse_score, country, isp, checked_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET abuse_score = excluded.abuse_score, "
            "country = excluded.country, isp = excluded.isp, "
            "checked_at = excluded.checked_at",
            (ip, abuse_score, country, isp, now_iso()),
        )
