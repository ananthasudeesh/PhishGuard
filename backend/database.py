"""Local SQLite storage for SOC investigation cases."""

import sqlite3
from pathlib import Path
from backend.storage_config import DATA_DIR
from contextlib import contextmanager

BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = DATA_DIR / "cases" / "phishguard.sqlite3"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,

    analyzer TEXT NOT NULL CHECK (
        analyzer IN ('url', 'email', 'qr', 'file', 'social')
    ),

    target TEXT NOT NULL,

    risk_score INTEGER NOT NULL CHECK (
        risk_score BETWEEN 0 AND 100
    ),

    verdict TEXT NOT NULL CHECK (
        verdict IN (
            'likely_safe', 'suspicious',
            'malicious', 'unknown'
        )
    ),

    confidence REAL NOT NULL CHECK (
        confidence BETWEEN 0 AND 1
    ),

    severity TEXT NOT NULL CHECK (
        severity IN (
            'low', 'medium', 'high',
            'critical', 'unknown'
        )
    ),

    priority TEXT NOT NULL CHECK (
        priority IN ('P1', 'P2', 'P3', 'P4')
    ),

    status TEXT NOT NULL DEFAULT 'open' CHECK (
        status IN (
            'open', 'investigating',
            'escalated', 'resolved', 'closed'
        )
    ),

    analyst_notes TEXT NOT NULL DEFAULT '',

    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_status
ON cases(status);

CREATE INDEX IF NOT EXISTS idx_cases_priority
ON cases(priority);

CREATE INDEX IF NOT EXISTS idx_cases_created_at
ON cases(created_at);
"""


@contextmanager
def get_connection(db_path=None):
    """Open a database connection and close it safely."""

    path = Path(db_path or DB_PATH)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700
    )

    connection = sqlite3.connect(
        str(path),
        timeout=10
    )

    try:
        path.chmod(0o600)

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")

        yield connection

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_database(db_path=None):
    """Create the investigation database and indexes."""

    with get_connection(db_path) as connection:
        connection.executescript(SCHEMA)
        connection.execute("BEGIN IMMEDIATE")

        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(cases)"
            )
        }

        migrations = {
            "incident_category":
                "TEXT NOT NULL DEFAULT 'unclassified'",
            "incident_label":
                "TEXT NOT NULL DEFAULT 'Not Classified'",
            "mitre_techniques":
                "TEXT NOT NULL DEFAULT '[]'",
        }

        for column, definition in migrations.items():
            if column not in columns:
                connection.execute(
                    f"ALTER TABLE cases ADD COLUMN "
                    f"{column} {definition}"
                )
