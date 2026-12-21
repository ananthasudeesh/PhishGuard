"""Filtered SOC investigation history using parameterized SQL."""

from datetime import date, timedelta

from backend.database import (
    get_connection,
    initialize_database,
)


def get_history(
    analyzer=None,
    verdict=None,
    severity=None,
    status=None,
    category=None,
    start_date=None,
    end_date=None,
    page=1,
    limit=25,
    db_path=None,
):

    if page < 1 or not 1 <= limit <= 100:
        raise ValueError("Invalid pagination.")

    if start_date:
        start_date = date.fromisoformat(start_date)

    if end_date:
        end_date = date.fromisoformat(end_date)

    if start_date and end_date and start_date > end_date:
        raise ValueError("Invalid date range.")

    start = start_date.isoformat() if start_date else None

    end = (
        (end_date + timedelta(days=1)).isoformat()
        if end_date else None
    )

    parameters = {
        "analyzer": analyzer or None,
        "verdict": verdict or None,
        "severity": severity or None,
        "status": status or None,
        "category": category or None,
        "start": start,
        "end": end,
        "limit": limit,
        "offset": (page - 1) * limit,
    }

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        connection.execute("BEGIN")

        total = connection.execute(
            """
            SELECT COUNT(*) FROM cases
            WHERE (:analyzer IS NULL OR analyzer = :analyzer)
              AND (:verdict IS NULL OR verdict = :verdict)
              AND (:severity IS NULL OR severity = :severity)
              AND (:status IS NULL OR status = :status)
              AND (:category IS NULL OR incident_category = :category)
              AND (:start IS NULL OR created_at >= :start)
              AND (:end IS NULL OR created_at < :end)
            """,
            parameters,
        ).fetchone()[0]

        rows = connection.execute(
            """
            SELECT
                case_id,
                analyzer,
                risk_score,
                verdict,
                severity,
                priority,
                status,
                incident_category,
                incident_label,
                created_at,
                updated_at
            FROM cases
            WHERE (:analyzer IS NULL OR analyzer = :analyzer)
              AND (:verdict IS NULL OR verdict = :verdict)
              AND (:severity IS NULL OR severity = :severity)
              AND (:status IS NULL OR status = :status)
              AND (:category IS NULL OR incident_category = :category)
              AND (:start IS NULL OR created_at >= :start)
              AND (:end IS NULL OR created_at < :end)
            ORDER BY created_at DESC, case_id DESC
            LIMIT :limit OFFSET :offset
            """,
            parameters,
        ).fetchall()

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit,
        "investigations": [dict(row) for row in rows],
    }
