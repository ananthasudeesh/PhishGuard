"""SOC investigation case management."""

import json

from phishguard.classification import classify_incident
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4

from backend.database import (
    get_connection,
    initialize_database
)


def decode_case(row):
    case = dict(row)
    case["mitre_techniques"] = json.loads(
        case["mitre_techniques"]
    )
    return case


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def generate_case_id():
    return (
        "PG-"
        + datetime.now(timezone.utc).strftime("%Y%m%d")
        + "-"
        + uuid4().hex[:12].upper()
    )


def classify_case(score, verdict):

    if verdict == "unknown":
        return "unknown", "P3"

    if verdict == "malicious":
        if score >= 90:
            return "critical", "P1"
        return "high", "P2"

    if verdict == "suspicious":
        return "medium", "P3"

    if verdict == "likely_safe":
        return "low", "P4"

    raise ValueError("Invalid analysis verdict.")


def sanitize_target(analyzer, target):

    if analyzer == "url":
        try:
            parsed = urlsplit(target)
            host = parsed.hostname

            if parsed.scheme in ("http", "https") and host:
                return host[:253]

        except ValueError:
            pass

        return "[URL target redacted]"

    labels = {
        "email": "[Email investigation]",
        "qr": "[QR code investigation]",
        "file": "[File investigation]",
        "social": "[Social media investigation]"
    }

    return labels.get(
        analyzer,
        "[Target redacted]"
    )


def create_case(
    result,
    db_path=None,
    *,
    target_is_sanitized=False,
    classification=None
):

    if result.error:
        raise ValueError(
            "Cannot create a case from a failed analysis."
        )

    analyzer = normalize_analyzer(result.analyzer)
    verdict = str(result.verdict)
    score = int(result.score)
    confidence = float(result.confidence)

    if analyzer not in {
        "url", "email", "qr", "file", "social"
    }:
        raise ValueError("Unsupported analyzer.")

    if not 0 <= score <= 100:
        raise ValueError("Invalid risk score.")

    if not 0 <= confidence <= 1:
        raise ValueError("Invalid confidence.")

    severity, priority = classify_case(
        score,
        verdict
    )

    if classification is None:
        classification = classify_incident(result)

    timestamp = utc_now()

    case = {
        "case_id": generate_case_id(),
        "analyzer": analyzer,
        "target": (
            result.target
            if target_is_sanitized
            else sanitize_target(
                analyzer,
                result.target
            )
        ),
        "risk_score": score,
        "verdict": verdict,
        "confidence": confidence,
        "severity": severity,
        "priority": priority,
        "status": "open",
        "analyst_notes": "",
        "created_at": timestamp,
        "updated_at": timestamp,
        "incident_category": classification["category"],
        "incident_label": classification["label"],
        "mitre_techniques": classification["mitre_techniques"]
    }

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        connection.execute(
            """
            INSERT INTO cases (
                case_id, analyzer, target,
                risk_score, verdict, confidence,
                severity, priority, status,
                analyst_notes, created_at, updated_at,
                incident_category, incident_label,
                mitre_techniques
            )
            VALUES (
                :case_id, :analyzer, :target,
                :risk_score, :verdict, :confidence,
                :severity, :priority, :status,
                :analyst_notes, :created_at, :updated_at,
                :incident_category, :incident_label,
                :mitre_techniques
            )
            """,
            {
                **case,
                "mitre_techniques": json.dumps(
                    case["mitre_techniques"]
                )
            }
        )

    return case


VALID_STATUSES = {
    "open",
    "investigating",
    "escalated",
    "resolved",
    "closed"
}

STATUS_TRANSITIONS = {
    "open": {"investigating"},
    "investigating": {"escalated", "resolved"},
    "escalated": {"investigating", "resolved"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"}
}


def list_cases(status=None, limit=100, db_path=None):
    """Retrieve investigation records."""

    if not 1 <= limit <= 500:
        raise ValueError("Invalid case limit.")

    if status is not None and status not in VALID_STATUSES:
        raise ValueError("Invalid case status.")

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        if status is None:
            rows = connection.execute(
                """
                SELECT * FROM cases
                ORDER BY created_at DESC, case_id DESC
                LIMIT ?
                """,
                (limit,)
            ).fetchall()

        else:
            rows = connection.execute(
                """
                SELECT * FROM cases
                WHERE status = ?
                ORDER BY created_at DESC, case_id DESC
                LIMIT ?
                """,
                (status, limit)
            ).fetchall()

        return [decode_case(row) for row in rows]


def get_case(case_id, db_path=None):
    """Retrieve one investigation."""

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        row = connection.execute(
            "SELECT * FROM cases WHERE case_id = ?",
            (case_id,)
        ).fetchone()

        return decode_case(row) if row else None


def update_case(
    case_id,
    status=None,
    analyst_notes=None,
    db_path=None
):
    """Update investigation status and analyst notes."""

    if status is not None and status not in VALID_STATUSES:
        raise ValueError("Invalid case status.")

    if analyst_notes is not None:
        if len(analyst_notes) > 5000:
            raise ValueError("Analyst notes exceed 5000 characters.")

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute(
            "SELECT * FROM cases WHERE case_id = ?",
            (case_id,)
        ).fetchone()

        if row is None:
            return None

        case = decode_case(row)

        if status is not None:

            current = case["status"]

            if (
                status != current
                and status not in STATUS_TRANSITIONS[current]
            ):
                raise ValueError(
                    f"Invalid transition: {current} -> {status}"
                )

            case["status"] = status

        if analyst_notes is not None:
            case["analyst_notes"] = analyst_notes.strip()

        case["updated_at"] = utc_now()

        connection.execute(
            """
            UPDATE cases
            SET status = ?,
                analyst_notes = ?,
                updated_at = ?
            WHERE case_id = ?
            """,
            (
                case["status"],
                case["analyst_notes"],
                case["updated_at"],
                case_id
            )
        )

        return case


from backend.analyzer_registry import normalize_analyzer
